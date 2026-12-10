package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func openWebUIConfig(extra, features string) string {
	return `{` + extra + `"status":true,"name":"Secret Corp Chat","version":"0.6.5","default_locale":"",` +
		`"oauth":{"providers":{"oidc":"secret-idp"}},"features":{` + features + `}}`
}

func TestProbeOpenWebUI(t *testing.T) {
	for name, c := range map[string]struct {
		body  string
		sev   check.Severity
		title string
		evid  string
	}{
		"no auth": {openWebUIConfig("", `"auth":false,"auth_trusted_header":false,"enable_signup":true`),
			check.Critical, "without authentication", "features.auth false (version 0.6.5"},
		"onboarding": {openWebUIConfig(`"onboarding":true,`, `"auth":true,"auth_trusted_header":false,"enable_signup":true`),
			check.Critical, "no administrator yet", "onboarding true"},
		"trusted header": {openWebUIConfig("", `"auth":true,"auth_trusted_header":true,"enable_signup":false`),
			check.High, "trusts a login header", "auth_trusted_header true"},
		"hostile version": {strings.Replace(openWebUIConfig("", `"auth":false,"enable_signup":false`), "0.6.5", `0.6\n## pwned`, 1),
			check.Critical, "without authentication", "features.auth false (version 0.6"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/api/config": {200, "", c.body}})
		f, err := probeOpenWebUI(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.open_webui" || f.Severity != c.sev || !strings.Contains(f.Title, c.title) {
			t.Fatalf("%s: got %+v, %v", name, f, err)
		}
		if !strings.Contains(f.Evidence, c.evid) || strings.Contains(f.Evidence, "Secret") || strings.Contains(f.Evidence, "secret") ||
			strings.ContainsAny(f.Evidence, "\n\r") {
			t.Errorf("%s: evidence %q", name, f.Evidence)
		}
		if got := asked(); strings.Join(got, ",") != "/api/config" {
			t.Errorf("%s: requests %v", name, got)
		}
	}
}

func TestProbeOpenWebUILookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{200, openWebUIConfig("", `"auth":true,"auth_trusted_header":false,"enable_signup":true`)}, // normal, signed-up admin
		{200, openWebUIConfig(`"onboarding":false,`, `"auth":true,"enable_signup":false`)},
		{200, `{}`}, {200, `[]`}, {200, `null`},
		{200, `{"status":true,"name":"x","version":"1","features":{"enable_signup":true}}`},                   // auth missing
		{200, `{"status":true,"name":"x","version":"1","features":{"auth":false}}`},                           // enable_signup missing
		{200, `{"status":false,"name":"x","version":"1","features":{"auth":false,"enable_signup":true}}`},     // status false
		{200, `{"status":true,"version":"1","features":{"auth":false,"enable_signup":true}}`},                 // no name
		{200, `{"status":true,"name":"x","features":{"auth":false,"enable_signup":true}}`},                    // no version
		{200, `{"status":true,"name":"x","version":"1","features":{"auth":"false","enable_signup":true}}`},    // string
		{200, `{"onboarding":true,"status":true,"name":"x","version":"1","features":{"enable_signup":true}}`}, // no auth field
		{http.StatusUnauthorized, openWebUIConfig("", `"auth":false,"enable_signup":true`)},
		{http.StatusNotFound, `{"detail":"Not Found"}`},
	} {
		addr, _ := vscodeServer(t, map[string]vscodeReply{"/api/config": {c.status, "", c.body}})
		if f, _ := probeOpenWebUI(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %s: unexpected finding %+v", c.status, c.body, f)
		}
	}
}
