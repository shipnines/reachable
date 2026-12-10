package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const metabaseToken = "6e1d5bd3-9e6f-4b0f-8a1e-2f4b6f0c9d11"

func metabaseProps(hasUser, token string) string {
	return `{"engines":{"h2":{"driver-name":"H2"}},"application-name":"Metabase","has-user-setup":` + hasUser +
		`,"setup-token":` + token + `,"version":{"date":"2023-06-29","tag":"v0.46.6","hash":"x"},"site-name":"secret-site"}`
}

func TestProbeMetabase(t *testing.T) {
	for name, c := range map[string]struct{ hasUser, title string }{
		"before setup": {"false", "anyone can create the admin account"},
		"CVE":          {"true", "CVE-2023-38646"},
	} {
		addr := jsonServer(t, "/api/session/properties", 200, metabaseProps(c.hasUser, `"`+metabaseToken+`"`))
		f, err := probeMetabase(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.metabase_setup" || f.Severity != check.Critical {
			t.Fatalf("%s: got %+v, %v", name, f, err)
		}
		if !strings.Contains(f.Title, c.title) || strings.Contains(f.Evidence, metabaseToken) || strings.Contains(f.Evidence, "secret") {
			t.Errorf("%s: title %q evidence %q", name, f.Title, f.Evidence)
		}
	}
}

func TestProbeMetabaseLookalikes(t *testing.T) {
	for _, c := range []struct {
		code int
		body string
	}{
		{200, metabaseProps("true", "null")},                 // patched, set up
		{200, metabaseProps("false", "null")},                // no token
		{200, metabaseProps("true", `""`)},                   // empty token
		{200, metabaseProps("true", `"not-a-uuid"`)},         // not a UUID
		{200, metabaseProps(`"yes"`, `"`+metabaseToken+`"`)}, // flag not a bool
		{200, `{"setup-token":"` + metabaseToken + `"}`},     // no has-user-setup
		{401, metabaseProps("false", `"`+metabaseToken+`"`)},
		{404, `Not found.`},
	} {
		if f, _ := probeMetabase(context.Background(), testEnv(t), jsonServer(t, "/api/session/properties", c.code, c.body)); f != nil {
			t.Errorf("%d %.80s: unexpected finding", c.code, c.body)
		}
	}
}
