package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeEureka reads a Eureka server's registry (8761). Eureka has no
// authentication unless Spring Security is added; then /eureka/apps
// answers 401. Open, anyone lists every registered instance (service
// names, pod addresses, ports, health URLs and metadata) and can register
// or deregister instances (POST/DELETE /eureka/apps/{app}, never sent
// here): clients that resolve through Eureka then send their calls — with
// their tokens — to an address the attacker names. Only the application
// and instance counts are recorded.
func probeEureka(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/eureka/apps", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	apps, instances, complete, ok := eurekaRegistry(body)
	if !ok {
		return nil, nil
	}
	count := fmt.Sprintf("%d application(s), %d instance(s) registered", apps, instances)
	if !complete {
		count = fmt.Sprintf("at least %d application(s), %d instance(s) registered; reply cut at the read limit", apps, instances)
	}
	return &check.Finding{
		ID:       "network.unauth_services.eureka",
		Severity: check.High,
		Title:    "Eureka service registry answers without authentication",
		Impact: "Anyone who reaches it lists every registered service instance (names, addresses, ports, metadata) and can " +
			"register or remove instances: clients that discover services through Eureka then send their requests, with " +
			"their credentials, to an address the attacker chooses, or lose their upstreams.",
		Evidence:    fmt.Sprintf("%s -> 200, %s (names and addresses not recorded)", url, count),
		Remediation: "Add Spring Security to the Eureka server and give clients credentials (eureka.client.service-url with user info or TLS client certificates), and restrict port 8761 with NetworkPolicy to the services that register.",
	}, nil
}

// eurekaRegistry counts applications and instances in a /eureka/apps reply.
// XML (the default without an Accept header):
// <applications><versions__delta>1</versions__delta><apps__hashcode>UP_2_</apps__hashcode><application><name>…</name><instance>…
// JSON: {"applications":{"versions__delta":"1","apps__hashcode":"UP_2_","application":[{"name":…,"instance":[…]}]}}.
// The apps__hashcode and versions__delta elements, which Eureka writes
// before the applications, are what mark the reply as Eureka's.
//
// An instance record is 1-2 KB, so a registry of a few dozen instances is
// cut at the read limit; both decoders stream and keep what came before the
// cut (complete is then false). As with jsonList, a cut is accepted only
// when the body is as long as the read limit.
func eurekaRegistry(body string) (apps, instances int, complete, ok bool) {
	if trimmed := strings.TrimSpace(body); strings.HasPrefix(trimmed, "{") {
		apps, instances, complete, ok = eurekaJSON(trimmed)
	} else {
		apps, instances, complete, ok = eurekaXML(trimmed)
	}
	if !ok || (!complete && len(body) < probeBodyLimit) {
		return 0, 0, false, false
	}
	return apps, instances, complete, true
}

func eurekaXML(body string) (apps, instances int, complete, ok bool) {
	dec := xml.NewDecoder(strings.NewReader(body))
	var path []string // open elements
	var hashcode, delta, rootClosed bool
	var name strings.Builder
	cut := func() (int, int, bool, bool) {
		return apps, instances, false, hashcode && delta
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if !rootClosed {
				return cut()
			}
			return apps, instances, true, hashcode && delta
		}
		if err != nil {
			var se *xml.SyntaxError
			if errors.As(err, &se) && se.Msg == "unexpected EOF" {
				return cut()
			}
			return 0, 0, false, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if rootClosed || (len(path) == 0 && t.Name.Local != "applications") {
				return 0, 0, false, false
			}
			path = append(path, t.Name.Local)
			switch strings.Join(path, "/") {
			case "applications/apps__hashcode":
				hashcode = true
			case "applications/versions__delta":
				delta = true
			case "applications/application":
				if !hashcode || !delta {
					return 0, 0, false, false
				}
				name.Reset()
			}
		case xml.CharData:
			if strings.Join(path, "/") == "applications/application/name" {
				name.Write(t)
			}
		case xml.EndElement:
			switch strings.Join(path, "/") {
			case "applications/application/name":
				if strings.TrimSpace(name.String()) == "" {
					return 0, 0, false, false
				}
				apps++
			case "applications/application/instance":
				instances++
			case "applications":
				rootClosed = true
			}
			path = path[:len(path)-1]
		}
	}
}

func eurekaJSON(body string) (apps, instances int, complete, ok bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	if !expectDelim(dec, '{') {
		return 0, 0, false, false
	}
	var hashcode, delta, found bool
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return 0, 0, false, false
		}
		if key, _ := tok.(string); key != "applications" || found {
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return 0, 0, false, false
			}
			continue
		}
		found = true
		if !expectDelim(dec, '{') {
			return 0, 0, false, false
		}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return apps, instances, false, hashcode && delta && truncatedJSON(err)
			}
			key, _ := tok.(string)
			if key != "application" {
				var v json.RawMessage
				if err := dec.Decode(&v); err != nil {
					return apps, instances, false, hashcode && delta && truncatedJSON(err)
				}
				switch {
				case key == "apps__hashcode" && len(v) > 0 && v[0] == '"':
					hashcode = true
				case key == "versions__delta" && string(v) != "null":
					delta = true
				}
				continue
			}
			if !hashcode || !delta {
				return 0, 0, false, false
			}
			// An array of applications, or (Jettison-style codecs) a single
			// object for a registry of one.
			tok, err = dec.Token()
			if err != nil {
				return apps, instances, false, truncatedJSON(err)
			}
			single := tok == json.Delim('{')
			if tok != json.Delim('[') && !single {
				return 0, 0, false, false
			}
			decodeApp := func(raw json.RawMessage) bool {
				var a struct {
					Name     string          `json:"name"`
					Instance json.RawMessage `json:"instance"`
				}
				if json.Unmarshal(raw, &a) != nil || a.Name == "" {
					return false
				}
				apps++
				switch inst := bytes.TrimSpace(a.Instance); {
				case len(inst) > 0 && inst[0] == '{':
					instances++
				case len(inst) > 0 && inst[0] == '[':
					var list []json.RawMessage
					if json.Unmarshal(inst, &list) != nil {
						return false
					}
					instances += len(list)
				}
				return true
			}
			if single {
				// Re-read the object whole: the '{' token is consumed, so
				// decode the members into a map and re-encode them.
				obj := map[string]json.RawMessage{}
				for dec.More() {
					k, err := dec.Token()
					if err != nil {
						return apps, instances, false, truncatedJSON(err)
					}
					var v json.RawMessage
					if err := dec.Decode(&v); err != nil {
						return apps, instances, false, truncatedJSON(err)
					}
					ks, _ := k.(string)
					obj[ks] = v
				}
				if _, err := dec.Token(); err != nil {
					return apps, instances, false, truncatedJSON(err)
				}
				raw, _ := json.Marshal(obj)
				if !decodeApp(raw) {
					return 0, 0, false, false
				}
				continue
			}
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return apps, instances, false, truncatedJSON(err)
				}
				if !decodeApp(raw) {
					return 0, 0, false, false
				}
			}
			if _, err := dec.Token(); err != nil { // ']'
				return apps, instances, false, truncatedJSON(err)
			}
		}
		if _, err := dec.Token(); err != nil { // '}' of applications
			return apps, instances, false, hashcode && delta && truncatedJSON(err)
		}
	}
	if !found || !hashcode || !delta {
		return 0, 0, false, false
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return apps, instances, false, truncatedJSON(err)
	}
	return apps, instances, true, true
}
