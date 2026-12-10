package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeKubeAPIHTTP(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		sev    check.Severity
		evid   string
	}{
		"open": {200, `{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[{"clientCIDR":"0.0.0.0/0","serverAddress":"10.9.8.7:6443"}]}`,
			check.Critical, "200 APIVersions"},
		"host filter": {403, "<h3>Unauthorized</h3>", check.Medium, "403 kubectl proxy Host filter"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/api": {c.status, "", c.body}})
		f, err := probeKubeAPIHTTP(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.kube_api_http" || f.Severity != c.sev {
			t.Fatalf("%s: got %+v, %v", name, f, err)
		}
		if !strings.Contains(f.Evidence, c.evid) || strings.Contains(f.Evidence, "10.9.8.7") {
			t.Errorf("%s: evidence %q", name, f.Evidence)
		}
		if got := asked(); strings.Join(got, ",") != "/api" {
			t.Errorf("%s: requests %v, want only /api", name, got)
		}
	}
}

func TestProbeKubeAPIHTTPLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{200, `{}`}, {200, `[]`}, {200, `{"kind":"APIVersions","versions":[]}`}, {200, `{"kind":"APIVersions","versions":["v2"]}`},
		{200, `{"kind":"APIGroupList","groups":[]}`}, {200, `{"kind":"apiversions","versions":["v1"]}`},
		{200, `{"paths":["/api","/api/v1"]}`}, {200, `<h3>Unauthorized</h3>`},
		{http.StatusUnauthorized, `{"kind":"Status","status":"Failure","code":401}`},
		{http.StatusForbidden, `{"kind":"Status","status":"Failure","code":403}`}, {http.StatusForbidden, "Forbidden"},
		{http.StatusBadRequest, "Client sent an HTTP request to an HTTPS server."},
		{http.StatusNotFound, "404 page not found"},
	} {
		addr, _ := vscodeServer(t, map[string]vscodeReply{"/api": {c.status, "", c.body}})
		if f, _ := probeKubeAPIHTTP(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %s: unexpected finding %+v", c.status, c.body, f)
		}
	}
}
