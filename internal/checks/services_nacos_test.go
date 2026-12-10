package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const nacosStateOpen = `{"version":"2.2.0","standalone_mode":"standalone","function_mode":null,"login_page_enabled":"false",` +
	`"auth_enabled":"false","console_ui_enabled":"true","auth_system_type":"nacos","startup_mode":"standalone"}`

func TestProbeNacos(t *testing.T) {
	addr, asked := vscodeServer(t, map[string]vscodeReply{"/nacos/v1/console/server/state": {200, "", nacosStateOpen}})
	f, err := probeNacos(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.nacos" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "Nacos 2.2.0") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if got := asked(); strings.Join(got, ",") != "/nacos/v1/console/server/state" {
		t.Errorf("requests %v", got)
	}
}

func TestProbeNacosLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{200, strings.Replace(nacosStateOpen, `"auth_enabled":"false"`, `"auth_enabled":"true"`, 1)},
		{200, `{"version":"1.4.1","standalone_mode":"standalone","function_mode":null}`}, // 1.x: not judged
		{200, `{"version":"2.2.0","auth_enabled":"false"}`},                              // not Nacos's map
		{200, `{"version":"","standalone_mode":"cluster","auth_enabled":"false"}`},
		{200, `{"version":"2.2.0","standalone_mode":"cluster","auth_enabled":false}`}, // not a string
		{403, nacosStateOpen},
		{404, `{"timestamp":"x","status":404,"error":"Not Found","path":"/nacos/v1/console/server/state"}`},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/nacos/v1/console/server/state": {c.status, "", c.body}})
		if f, _ := probeNacos(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.70s: unexpected finding %+v", c.status, c.body, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%d: %d requests %v", c.status, len(got), got)
		}
	}
}

// Nacos 1.x: the state reports only version, standalone_mode and
// function_mode (ServerStateController, 1.4.1).
const nacos1xState = `{"function_mode":null,"standalone_mode":"standalone","version":"1.4.1"}`

func TestProbeNacos1x(t *testing.T) {
	addr, asked := vscodeServer(t, map[string]vscodeReply{
		nacosStatePath:              {200, "", nacos1xState},
		"/nacos/v1/ns/service/list": {200, "", `{"doms":["order-service"],"count":7}`},
	})
	f, err := probeNacos(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.nacos" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "Nacos 1.4.1") || !strings.Contains(f.Evidence, "7 service(s)") || strings.Contains(f.Evidence, "order-service") {
		t.Errorf("evidence %q", f.Evidence)
	}
	want := nacosStatePath + ",/nacos/v1/ns/service/list?pageNo=1&pageSize=1"
	if got := asked(); strings.Join(got, ",") != want {
		t.Errorf("requests %v, want %s", got, want)
	}
}

func TestProbeNacos1xProtected(t *testing.T) {
	for _, c := range []struct {
		name, state  string
		listStatus   int
		list         string
		wantRequests int
	}{
		{"auth on (AuthFilter 403)", nacos1xState, 403, `{"timestamp":"x","status":403,"error":"Forbidden","message":"unknown user!"}`, 2},
		{"list without doms", nacos1xState, 200, `{"count":1}`, 2},
		{"list without count", nacos1xState, 200, `{"doms":[]}`, 2},
		{"more names than asked for", nacos1xState, 200, `{"doms":["a","b"],"count":2}`, 2},
		{"list not JSON", nacos1xState, 200, `<html>login</html>`, 2},
		// Not judged: no second request.
		{"2.0.x, auth on", `{"function_mode":null,"standalone_mode":"standalone","version":"2.0.3"}`, 403, `unknown user!`, 2},
		{"2.1+ state without auth_enabled", `{"function_mode":null,"standalone_mode":"standalone","version":"2.2.0"}`, 200, `{"doms":[],"count":0}`, 1},
		{"1.x-like state with extra keys", `{"function_mode":null,"standalone_mode":"standalone","version":"1.4.1","x":"y"}`, 200, `{"doms":[],"count":0}`, 1},
		{"1.x-like state without function_mode", `{"standalone_mode":"standalone","version":"1.4.1","x":null}`, 200, `{"doms":[],"count":0}`, 1},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{
			nacosStatePath:              {200, "", c.state},
			"/nacos/v1/ns/service/list": {c.listStatus, "", c.list},
		})
		if f, _ := probeNacos(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s: reported %+v", c.name, f)
		}
		if got := asked(); len(got) != c.wantRequests {
			t.Errorf("%s: requests %v, want %d", c.name, got, c.wantRequests)
		}
	}
}

// Nacos 2.0.x has the 1.x state (auth_enabled arrived in 2.1) and pages the
// service list before counting it (2.0.3 ServiceController.list).
func TestProbeNacos20(t *testing.T) {
	addr, asked := vscodeServer(t, map[string]vscodeReply{
		nacosStatePath:              {200, "", `{"function_mode":null,"standalone_mode":"cluster","version":"2.0.3"}`},
		"/nacos/v1/ns/service/list": {200, "", `{"doms":["order-service"],"count":1}`},
	})
	f, err := probeNacos(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.nacos" {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "Nacos 2.0.3; service list answered") || strings.Contains(f.Evidence, "order-service") {
		t.Errorf("evidence %q", f.Evidence)
	}
	if got := asked(); len(got) != 2 {
		t.Errorf("requests %v", got)
	}
}
