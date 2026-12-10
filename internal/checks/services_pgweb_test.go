package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const (
	pgwebInfo    = `{"app":{"version":"0.16.2","git_sha":"7c1e0f3","build_time":"2024-12-01","build_arch":"linux/amd64","go_version":"go1.22"},"features":{"session_lock":false,"query_timeout":300,"local_queries":false,"bookmarks_only":false}}`
	pgwebInfoOld = `{"version":"0.11.12","git_sha":"","build_time":""}`
	pgwebConn    = `{"session_user":"orders_owner","current_user":"orders_owner","current_database":"orders","current_schemas":"{public}","inet_client_addr":"10.0.3.7","inet_client_port":51234,"inet_server_addr":"10.0.9.2","inet_server_port":5432,"version":"PostgreSQL 16.4","session_lock":false}`
)

func TestProbePgweb(t *testing.T) {
	for _, info := range []string{pgwebInfo, pgwebInfoOld} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{
			"/api/info": {200, "", info}, "/api/connection": {200, "", pgwebConn},
		})
		f, err := probePgweb(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.pgweb" || f.Severity != check.High {
			t.Fatalf("got %+v, %v", f, err)
		}
		for _, leak := range []string{"orders", "10.0.", "5432", "16.4"} {
			if strings.Contains(f.Evidence, leak) {
				t.Errorf("evidence leaks %q: %q", leak, f.Evidence)
			}
		}
		if got := asked(); strings.Join(got, ",") != "/api/info,/api/connection" {
			t.Errorf("requests %v", got)
		}
	}
}

func TestProbePgwebLookalikes(t *testing.T) {
	for _, c := range []struct {
		name       string
		info, conn vscodeReply
	}{
		{"not connected", vscodeReply{200, "", pgwebInfo}, vscodeReply{400, "", `{"error":"Not connected"}`}},
		{"sessions mode", vscodeReply{200, "", pgwebInfo}, vscodeReply{400, "", `{"error":"Session ID is required"}`}},
		{"basic auth", vscodeReply{401, "", "Unauthorized"}, vscodeReply{401, "", "Unauthorized"}},
		{"db down", vscodeReply{200, "", pgwebInfo}, vscodeReply{400, "", `{"error":"connection refused"}`}},
		{"other app info", vscodeReply{200, "", `{"version":"1.2.3"}`}, vscodeReply{200, "", pgwebConn}},
		{"app without features", vscodeReply{200, "", `{"app":{"version":"1","git_sha":"x"}}`}, vscodeReply{200, "", pgwebConn}},
		{"connection not pgweb's", vscodeReply{200, "", pgwebInfo}, vscodeReply{200, "", `{"status":"ok"}`}},
		{"html", vscodeReply{200, "", "<html>pgweb</html>"}, vscodeReply{200, "", pgwebConn}},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/api/info": c.info, "/api/connection": c.conn})
		if f, _ := probePgweb(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s: unexpected finding %+v", c.name, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%s: %d requests %v", c.name, len(got), got)
		}
	}
}
