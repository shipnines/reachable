package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeNacos reads a Nacos server's public console state (8848). Since
// 2.1 it reports auth_enabled; nacos.core.auth.enabled was false by default
// before 2.2.2 and stays false in many upgraded deployments. Then every
// visitor reads every configuration of every namespace (configurations
// routinely hold database passwords, cloud keys and tokens), changes the
// configurations other services load at runtime, and registers or removes
// service instances. Only the version is recorded; no configuration,
// namespace, user or service endpoint is requested.
//
// 1.x and 2.0.x servers report only version, standalone_mode and
// function_mode (auth_enabled arrived in 2.1). For them a second request asks for the service list with a page size of one
// (GET /nacos/v1/ns/service/list, @Secured READ in 1.2+, before which there
// was no authentication at all): Nacos's AuthFilter passes it only with
// authentication off and answers 403 otherwise. The reply holds at most one
// service name, which is not recorded; only the count is.
func probeNacos(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, nacosStatePath, "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"version":"2.2.0","standalone_mode":"standalone","function_mode":null,"login_page_enabled":"false","auth_enabled":"false","console_ui_enabled":"true","auth_system_type":"nacos",…}
	var st map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &st) != nil || st["standalone_mode"] == nil {
		return nil, nil
	}
	var version, auth string
	if json.Unmarshal(st["version"], &version) != nil || version == "" {
		return nil, nil
	}
	if st["auth_enabled"] == nil {
		return probeNacos1x(ctx, env, url, version, st)
	}
	if json.Unmarshal(st["auth_enabled"], &auth) != nil || auth != "false" {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.nacos",
		Severity: check.High,
		Title:    "Nacos runs with authentication disabled",
		Impact: "Anyone who reaches it reads every configuration of every namespace (database passwords, cloud keys and tokens " +
			"are routinely kept there), changes the configurations other services load at runtime, and registers or removes " +
			"service instances to redirect their traffic.",
		Evidence:    url + " -> 200, auth_enabled false (Nacos " + truncate(version, 20) + "; no configuration requested)",
		Remediation: nacosRemediation,
	}, nil
}

const nacosRemediation = "Set nacos.core.auth.enabled=true with a non-default nacos.core.auth.plugin.nacos.token.secret.key and server identity, change the nacos user's password, upgrade to a current release, and restrict ports 8848/9848 with NetworkPolicy to the services that use them."

const nacosStatePath = "/nacos/v1/console/server/state"

// probeNacos1x judges a 1.x or 2.0.x server, whose state has exactly version,
// standalone_mode and function_mode, by whether its service list answers
// without a token.
func probeNacos1x(ctx context.Context, env *check.Env, stateURL, version string, st map[string]json.RawMessage) (*check.Finding, error) {
	v20 := strings.HasPrefix(version, "2.0.")
	if !(strings.HasPrefix(version, "1.") || v20) || len(st) != 3 || st["function_mode"] == nil {
		return nil, nil
	}
	url := strings.TrimSuffix(stateURL, nacosStatePath) + "/nacos/v1/ns/service/list?pageNo=1&pageSize=1"
	code, body, err := httpProbe(ctx, env, url)
	if err != nil || code != http.StatusOK {
		return nil, nil // 403 "unknown user!": authentication is on
	}
	var list struct {
		Count *int              `json:"count"`
		Doms  []json.RawMessage `json:"doms"`
	}
	if json.Unmarshal([]byte(body), &list) != nil || list.Count == nil || *list.Count < 0 || list.Doms == nil || len(list.Doms) > 1 {
		return nil, nil
	}
	// 1.x counts every service of the group; 2.0.x pages first and
	// counts the page.
	services := fmt.Sprintf("%d service(s) in the public namespace's DEFAULT_GROUP", *list.Count)
	if v20 {
		services = "service list answered"
	}
	return &check.Finding{
		ID:       "network.unauth_services.nacos",
		Severity: check.High,
		Title:    "Nacos runs with authentication disabled",
		Impact: "Anyone who reaches it reads every configuration of every namespace (database passwords, cloud keys and tokens " +
			"are routinely kept there), changes the configurations other services load at runtime, and registers or removes " +
			"service instances to redirect their traffic.",
		Evidence: fmt.Sprintf("%s -> 200 without a token (Nacos %s; %s; names not recorded, no configuration requested)",
			url, truncate(version, 20), services),
		Remediation: nacosRemediation,
	}, nil
}
