package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/rsk0-app/reachable/internal/check"
)

// probeNacos reads a Nacos server's public console state (8848). Since
// 2.1 it reports auth_enabled; nacos.core.auth.enabled was false by default
// before 2.2.2 and stays false in many upgraded deployments. Then every
// visitor reads every configuration of every namespace (configurations
// routinely hold database passwords, cloud keys and tokens), changes the
// configurations other services load at runtime, and registers or removes
// service instances. Only the version is recorded; no configuration,
// namespace, user or service endpoint is requested. Servers that do not
// report auth_enabled (1.x) are not judged.
func probeNacos(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/nacos/v1/console/server/state", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"version":"2.2.0","standalone_mode":"standalone","function_mode":null,"login_page_enabled":"false","auth_enabled":"false","console_ui_enabled":"true","auth_system_type":"nacos",…}
	var st map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &st) != nil || st["standalone_mode"] == nil || st["auth_enabled"] == nil {
		return nil, nil
	}
	var version, auth string
	if json.Unmarshal(st["version"], &version) != nil || version == "" || json.Unmarshal(st["auth_enabled"], &auth) != nil || auth != "false" {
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
		Remediation: "Set nacos.core.auth.enabled=true with a non-default nacos.core.auth.plugin.nacos.token.secret.key and server identity, change the nacos user's password, upgrade to a current release, and restrict ports 8848/9848 with NetworkPolicy to the services that use them.",
	}, nil
}
