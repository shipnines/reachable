package checks

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"

	"github.com/rsk0-app/reachable/internal/check"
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
	apps, instances, ok := eurekaRegistry(body)
	if !ok {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.eureka",
		Severity: check.High,
		Title:    "Eureka service registry answers without authentication",
		Impact: "Anyone who reaches it lists every registered service instance (names, addresses, ports, metadata) and can " +
			"register or remove instances: clients that discover services through Eureka then send their requests, with " +
			"their credentials, to an address the attacker chooses, or lose their upstreams.",
		Evidence:    fmt.Sprintf("%s -> 200, %d application(s), %d instance(s) registered (names and addresses not recorded)", url, apps, instances),
		Remediation: "Add Spring Security to the Eureka server and give clients credentials (eureka.client.service-url with user info or TLS client certificates), and restrict port 8761 with NetworkPolicy to the services that register.",
	}, nil
}

// eurekaRegistry counts applications and instances in a /eureka/apps reply.
// XML (the default without an Accept header):
// <applications><versions__delta>1</versions__delta><apps__hashcode>UP_2_</apps__hashcode><application><name>…</name><instance>…
// JSON: {"applications":{"versions__delta":"1","apps__hashcode":"UP_2_","application":[{"name":…,"instance":[…]}]}}.
// The apps__hashcode element is what marks the reply as Eureka's.
func eurekaRegistry(body string) (apps, instances int, ok bool) {
	body = strings.TrimSpace(body)
	if strings.HasPrefix(body, "{") {
		var r struct {
			Applications *struct {
				Hashcode    *string           `json:"apps__hashcode"`
				Delta       json.RawMessage   `json:"versions__delta"`
				Application []json.RawMessage `json:"application"`
			} `json:"applications"`
		}
		if json.Unmarshal([]byte(body), &r) != nil || r.Applications == nil || r.Applications.Hashcode == nil || r.Applications.Delta == nil {
			return 0, 0, false
		}
		for _, raw := range r.Applications.Application {
			var a struct {
				Name     string            `json:"name"`
				Instance []json.RawMessage `json:"instance"`
			}
			if json.Unmarshal(raw, &a) != nil || a.Name == "" {
				return 0, 0, false
			}
			apps++
			instances += len(a.Instance)
		}
		return apps, instances, true
	}
	var r struct {
		XMLName     xml.Name `xml:"applications"`
		Hashcode    *string  `xml:"apps__hashcode"`
		Delta       *string  `xml:"versions__delta"`
		Application []struct {
			Name     string     `xml:"name"`
			Instance []struct{} `xml:"instance"`
		} `xml:"application"`
	}
	if xml.Unmarshal([]byte(body), &r) != nil || r.Hashcode == nil || r.Delta == nil {
		return 0, 0, false
	}
	for _, a := range r.Application {
		if a.Name == "" {
			return 0, 0, false
		}
		apps++
		instances += len(a.Instance)
	}
	return apps, instances, true
}
