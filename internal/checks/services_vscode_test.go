package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

type vscodeReply struct {
	status   int
	location string
	body     string
}

// vscodeServer answers the listed paths and 404s everything else; it
// records every path asked for.
func vscodeServer(t *testing.T, replies map[string]vscodeReply) (addr string, asked func() []string) {
	t.Helper()
	var (
		mu   sync.Mutex
		seen []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.RequestURI())
		mu.Unlock()
		rep, ok := replies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if rep.location != "" {
			w.Header().Set("Location", rep.location)
		}
		w.WriteHeader(rep.status)
		_, _ = w.Write([]byte(rep.body))
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

const (
	codeServerHealth = `{"status":"alive","lastHeartbeat":1765350000000}`
	// The workbench page as VS Code serves it, with a workspace path in its
	// configuration that must not reach the report.
	vscodeWorkbench = `<!DOCTYPE html><html><head><meta charset="utf-8" />` +
		`<meta id="vscode-workbench-web-configuration" data-settings="{&quot;folderUri&quot;:{&quot;path&quot;:&quot;/home/secret-project&quot;}}">` +
		`<meta id="vscode-workbench-auth-session" data-settings=""></head><body aria-label=""></body></html>`
	codeServerLogin = `<!DOCTYPE html><html><head><title>code-server login</title></head><body><form method="post"><input type="password" name="password"></form></body></html>`
)

func TestProbeVSCodeServerCodeServerAuthNone(t *testing.T) {
	for _, loc := range []string{"./", ".", "/", "../", "../../", "./?"} {
		for _, health := range []string{codeServerHealth, `{"lastHeartbeat":0,"status":"expired"}`} {
			addr, asked := vscodeServer(t, map[string]vscodeReply{
				"/healthz": {200, "", health},
				"/login":   {http.StatusFound, loc, ""},
				"/":        {200, "", vscodeWorkbench},
			})
			f, err := probeVSCodeServer(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.vscode_server" || f.Severity != check.Critical ||
				!strings.Contains(f.Title, "code-server") {
				t.Fatalf("Location %q: got %+v, %v", loc, f, err)
			}
			if !strings.Contains(f.Evidence, "/login -> Found") || strings.Contains(f.Evidence, "secret") {
				t.Errorf("Location %q: evidence %q", loc, f.Evidence)
			}
			// Serving the workbench writes code-server's settings file: it
			// must never be requested.
			if got := asked(); strings.Join(got, ",") != "/healthz,/login" {
				t.Errorf("Location %q: requests %v, want /healthz,/login", loc, got)
			}
		}
	}
}

func TestProbeVSCodeServerCodeServerProtected(t *testing.T) {
	for name, login := range map[string]vscodeReply{
		"password form":  {200, "", codeServerLogin},
		"oauth2-proxy":   {http.StatusFound, "/oauth2/start?rd=%2Flogin", ""},
		"idp":            {http.StatusFound, "https://idp.example.com/authorize?client_id=x", ""},
		"login redirect": {http.StatusFound, "./login?to=%2F", ""},
		"other path":     {http.StatusFound, "./app/", ""},
		"no location":    {http.StatusFound, "", ""},
		"forbidden":      {http.StatusForbidden, "", "Forbidden"},
		"not found":      {http.StatusNotFound, "", ""},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{
			"/healthz": {200, "", codeServerHealth},
			"/login":   login,
			"/":        {200, "", vscodeWorkbench},
		})
		if f, err := probeVSCodeServer(context.Background(), testEnv(t), addr); f != nil || err != nil {
			t.Errorf("%s: unexpected finding %+v, %v", name, f, err)
		}
		if got := asked(); strings.Join(got, ",") != "/healthz,/login" {
			t.Errorf("%s: requests %v, want /healthz,/login", name, got)
		}
	}
}

func TestProbeVSCodeServerWorkbench(t *testing.T) {
	addr, asked := vscodeServer(t, map[string]vscodeReply{"/": {200, "", vscodeWorkbench}})
	f, err := probeVSCodeServer(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.vscode_server" || f.Severity != check.Critical ||
		!strings.Contains(f.Title, "connection token") {
		t.Fatalf("got %+v, %v", f, err)
	}
	if strings.Contains(f.Evidence, "secret") || !strings.HasSuffix(strings.Fields(f.Evidence)[0], "/") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if got := asked(); strings.Join(got, ",") != "/healthz,/" {
		t.Errorf("requests %v", got)
	}
}

func TestProbeVSCodeServerLookalikes(t *testing.T) {
	for _, c := range []map[string]vscodeReply{
		// Connection token required: VS Code answers 403.
		{"/": {http.StatusForbidden, "", "Forbidden."}},
		{"/": {http.StatusUnauthorized, "", vscodeWorkbench}},
		{"/": {http.StatusFound, "./?folder=/home/x", vscodeWorkbench}},
		{"/": {200, "", `<html><title>Visual Studio Code</title><body>vscode-workbench</body></html>`}},
		{"/": {200, "", codeServerLogin}},
		// Health replies that are not code-server's fall through to GET /,
		// which serves no workbench here.
		{"/healthz": {200, "", `{"status":"alive"}`}, "/login": {302, "./", ""}},
		{"/healthz": {200, "", `{"status":"ok","lastHeartbeat":1}`}, "/login": {302, "./", ""}},
		{"/healthz": {200, "", `{"status":"alive","lastHeartbeat":"1"}`}, "/login": {302, "./", ""}},
		{"/healthz": {200, "", `{"status":"alive","lastHeartbeat":1,"version":"x"}`}, "/login": {302, "./", ""}},
		{"/healthz": {200, "", `{"status":"alive","lastHeartbeat":-1}`}, "/login": {302, "./", ""}},
		{"/healthz": {200, "", `["alive",1]`}, "/login": {302, "./", ""}},
		{"/healthz": {503, "", codeServerHealth}, "/login": {302, "./", ""}},
		{"/healthz": {200, "", "ok"}, "/": {200, "", "<html>ok</html>"}},
	} {
		addr, _ := vscodeServer(t, c)
		if f, _ := probeVSCodeServer(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%v: unexpected finding %+v", c, f)
		}
	}
}

func TestRedirectsToRoot(t *testing.T) {
	for loc, want := range map[string]bool{
		"./": true, ".": true, "/": true, "../": true, "..": true, "../../": true, "./?a=b": true,
		"": false, "./login": false, "/login?to=/": false, "./?to=login": false, "./app": false,
		"https://x/": false, "//evil/": false, ".../": false, "/oauth2/start": false,
	} {
		if got := redirectsToRoot(loc); got != want {
			t.Errorf("redirectsToRoot(%q) = %v, want %v", loc, got, want)
		}
	}
}
