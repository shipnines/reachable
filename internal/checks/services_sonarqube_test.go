package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const sonarStatus = `{"id":"secret-server-id","version":"9.9.0.65466","status":"UP"}`

func TestProbeSonarQube(t *testing.T) {
	addr, asked := vscodeServer(t, map[string]vscodeReply{
		"/api/system/status":     {200, "", sonarStatus},
		"/api/components/search": {200, "", `{"paging":{"pageIndex":1,"pageSize":1,"total":12},"components":[{"key":"secret-proj","name":"Secret","qualifier":"TRK"}]}`},
	})
	f, err := probeSonarQube(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.sonarqube" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "12 project(s)") || !strings.Contains(f.Evidence, "9.9.0.65466") ||
		strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "Secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if got := asked(); strings.Join(got, ",") != "/api/system/status,/api/components/search?qualifiers=TRK&ps=1" {
		t.Errorf("requests %v", got)
	}
}

func TestProbeSonarQubeLookalikes(t *testing.T) {
	for name, r := range map[string]map[string]vscodeReply{
		"force auth":   {"/api/system/status": {200, "", sonarStatus}, "/api/components/search": {http.StatusUnauthorized, "", `{"errors":[{"msg":"Authentication is required"}]}`}},
		"forbidden":    {"/api/system/status": {200, "", sonarStatus}, "/api/components/search": {http.StatusForbidden, "", `{"errors":[]}`}},
		"no projects":  {"/api/system/status": {200, "", sonarStatus}, "/api/components/search": {200, "", `{"paging":{"pageIndex":1,"pageSize":1,"total":0},"components":[]}`}},
		"no paging":    {"/api/system/status": {200, "", sonarStatus}, "/api/components/search": {200, "", `{"components":[{}]}`}},
		"starting":     {"/api/system/status": {200, "", `{"id":"x","version":"9.9","status":"STARTING"}`}, "/api/components/search": {200, "", `{"paging":{"total":3},"components":[{}]}`}},
		"other status": {"/api/system/status": {200, "", `{"status":"UP"}`}, "/api/components/search": {200, "", `{"paging":{"total":3},"components":[{}]}`}},
		"status 404":   {"/api/components/search": {200, "", `{"paging":{"total":3},"components":[{}]}`}},
	} {
		addr, _ := vscodeServer(t, r)
		if f, _ := probeSonarQube(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s: unexpected finding %+v", name, f)
		}
	}
}
