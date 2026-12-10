package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeAKHQ asks AKHQ (8080) which rights the current visitor has. /api/me
// is public and, for a visitor who is not logged in, lists the rights of
// akhq.security.default-group — "admin" in the shipped configuration, so
// with security unconfigured every visitor reads and writes topic data,
// deletes topics and consumer groups, and manages Kafka Connect connectors
// and schemas. Only whether the anonymous rights read topic data or change
// anything is recorded; user names, patterns and clusters are not. No
// cluster, topic or connector endpoint is requested.
func probeAKHQ(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/me", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	readsData, writes, ok := akhqAnonymousRights(body)
	if !ok || (!readsData && !writes) && !akhqHasAnyRole(body) {
		return nil, nil
	}
	f := &check.Finding{
		ID:          "network.unauth_services.akhq",
		Severity:    check.Medium,
		Title:       "AKHQ grants rights to anonymous visitors",
		Impact:      "Anyone who reaches it browses the Kafka clusters it manages (topics, consumer groups, brokers, configs) without logging in.",
		Evidence:    url + " -> 200, not logged in, default-group rights read cluster metadata",
		Remediation: "Configure AKHQ security (basic auth, LDAP or OIDC) and set akhq.security.default-group to no-roles, connect it with a least-privilege Kafka principal, and restrict its port with NetworkPolicy.",
	}
	var what []string
	if readsData {
		what = append(what, "read topic data")
	}
	if writes {
		what = append(what, "create, change or delete resources")
	}
	if len(what) > 0 {
		f.Severity = check.High
		f.Impact = "Anyone who reaches it, without logging in, can " + strings.Join(what, " and ") + " on the Kafka clusters it " +
			"manages: every message of every topic (events, personal data, tokens in payloads), and with the shipped admin " +
			"default group also produce and delete records, delete topics and consumer groups, and create Kafka Connect connectors."
		f.Evidence = url + " -> 200, not logged in, default-group rights: " + strings.Join(what, ", ") + " (patterns and clusters not recorded)"
	}
	return f, nil
}

// akhqAnonymousRights reads /api/me. Current AKHQ: {"logged":false,"roles":
// [{"resources":["TOPIC_DATA",…],"actions":["READ","CREATE",…],"patterns":
// […],"clusters":[…]}]}; before 0.20: {"logged":false,"roles":
// ["topic/read","topic/data/read","topic/insert",…]}. ok is false when the
// reply is not AKHQ's or the visitor counts as logged in.
func akhqAnonymousRights(body string) (readsData, writes, ok bool) {
	var me struct {
		Logged *bool             `json:"logged"`
		Roles  []json.RawMessage `json:"roles"`
	}
	if json.Unmarshal([]byte(body), &me) != nil || me.Logged == nil || *me.Logged || me.Roles == nil {
		return false, false, false
	}
	for _, raw := range me.Roles {
		var name string
		if json.Unmarshal(raw, &name) == nil {
			if !strings.Contains(name, "/") {
				return false, false, false
			}
			readsData = readsData || name == "topic/data/read"
			for _, w := range []string{"/insert", "/delete", "/update", "/create"} {
				writes = writes || strings.HasSuffix(name, w)
			}
			continue
		}
		var role struct {
			Resources []string `json:"resources"`
			Actions   []string `json:"actions"`
		}
		if json.Unmarshal(raw, &role) != nil || len(role.Resources) == 0 || len(role.Actions) == 0 {
			return false, false, false
		}
		for _, a := range role.Actions {
			if a != "READ" && a != "READ_CONFIG" {
				writes = true
			}
			if a == "READ" {
				for _, r := range role.Resources {
					readsData = readsData || r == "TOPIC_DATA"
				}
			}
		}
	}
	return readsData, writes, true
}

// akhqHasAnyRole reports whether the anonymous visitor has any right at
// all (metadata only); an empty list is AKHQ with security on.
func akhqHasAnyRole(body string) bool {
	var me struct {
		Roles []json.RawMessage `json:"roles"`
	}
	return json.Unmarshal([]byte(body), &me) == nil && len(me.Roles) > 0
}
