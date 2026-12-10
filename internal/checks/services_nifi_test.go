package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const nifiAbout = `{"about":{"title":"NiFi","version":"1.13.2","uri":"http://nifi-0.nifi:8080/nifi-api/",` +
	`"contentViewerUrl":"../nifi-content-viewer/","timezone":"UTC","buildTag":"nifi-1.13.2","buildRevision":"secret-rev",` +
	`"buildBranch":"UNKNOWN","buildTimestamp":"03/17/2021 20:45:53 UTC"}}`

func TestProbeNiFi(t *testing.T) {
	f, err := probeNiFi(context.Background(), testEnv(t), jsonServer(t, "/nifi-api/flow/about", 200, nifiAbout))
	if err != nil || f == nil || f.ID != "network.unauth_services.nifi" || f.Severity != check.Critical {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "NiFi 1.13.2; unsecured instance") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
	// HTTPS with anonymous access (the plain-HTTP attempt gets Go's 400).
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Replace(nifiAbout, "http://nifi-0.nifi:8080", "https://nifi:8443", 1)))
	}))
	defer srv.Close()
	env := testEnv(t)
	c := srv.Client()
	c.CheckRedirect = env.InsecureHTTP.CheckRedirect
	env.InsecureHTTP = c
	f, err = probeNiFi(context.Background(), env, strings.TrimPrefix(srv.URL, "https://"))
	if err != nil || f == nil || !strings.Contains(f.Evidence, "anonymous access granted") {
		t.Fatalf("https: got %+v, %v", f, err)
	}
}

func TestProbeNiFiLookalikes(t *testing.T) {
	for _, b := range []string{
		`{}`, `[]`, `null`, `{"about":null}`, `{"about":{}}`,
		strings.Replace(nifiAbout, `"title":"NiFi"`, `"title":"NiFi Registry"`, 1),
		strings.Replace(nifiAbout, `"title":"NiFi"`, `"title":"nifi"`, 1),
		strings.Replace(nifiAbout, `"version":"1.13.2"`, `"version":"1.13\n2"`, 1),
		strings.Replace(nifiAbout, `"version":"1.13.2",`, ``, 1),
		strings.Replace(nifiAbout, `/nifi-api/"`, `/nifi-registry-api/"`, 1),
		`{"title":"NiFi","version":"1.13.2"}`,
		`<html><title>NiFi</title></html>`,
	} {
		if f, _ := probeNiFi(context.Background(), testEnv(t), jsonServer(t, "/nifi-api/flow/about", 200, b)); f != nil {
			t.Errorf("%.70s: unexpected finding", b)
		}
	}
	// Secured NiFi: 401 for anonymous, 403 for a user without flow read.
	for _, code := range []int{401, 403, 409} {
		if f, _ := probeNiFi(context.Background(), testEnv(t), jsonServer(t, "/nifi-api/flow/about", code, nifiAbout)); f != nil {
			t.Errorf("HTTP %d: unexpected finding", code)
		}
	}
}
