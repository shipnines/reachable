package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/rsk0-app/reachable/internal/check"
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
