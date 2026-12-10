package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/rsk0-app/reachable/internal/check"
)

const (
	eurekaAppsXML = `<applications>
  <versions__delta>1</versions__delta>
  <apps__hashcode>UP_3_</apps__hashcode>
  <application>
    <name>ORDER-SERVICE</name>
    <instance><instanceId>order-7d9f:order-service:8080</instanceId><hostName>10.1.4.17</hostName><app>ORDER-SERVICE</app><ipAddr>10.1.4.17</ipAddr><status>UP</status><port enabled="true">8080</port></instance>
    <instance><instanceId>order-8c1a:order-service:8080</instanceId><hostName>10.1.5.3</hostName><app>ORDER-SERVICE</app><ipAddr>10.1.5.3</ipAddr><status>UP</status><port enabled="true">8080</port></instance>
  </application>
  <application>
    <name>PAYMENT-GATEWAY</name>
    <instance><instanceId>pay-1</instanceId><hostName>10.1.6.9</hostName><app>PAYMENT-GATEWAY</app><metadata><management.port>8081</management.port></metadata></instance>
  </application>
</applications>`
	eurekaAppsJSON = `{"applications":{"versions__delta":"1","apps__hashcode":"UP_1_","application":[{"name":"ORDER-SERVICE","instance":[{"instanceId":"order-1","ipAddr":"10.1.4.17","status":"UP"}]}]}}`
)

func TestProbeEureka(t *testing.T) {
	for _, c := range []struct{ body, counts string }{
		{eurekaAppsXML, "2 application(s), 3 instance(s)"},
		{eurekaAppsJSON, "1 application(s), 1 instance(s)"},
		{`<applications><versions__delta>1</versions__delta><apps__hashcode></apps__hashcode></applications>`, "0 application(s), 0 instance(s)"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/eureka/apps": {200, "", c.body}})
		f, err := probeEureka(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.eureka" || f.Severity != check.High {
			t.Fatalf("got %+v, %v", f, err)
		}
		if !strings.Contains(f.Evidence, c.counts) {
			t.Errorf("evidence %q, want %q", f.Evidence, c.counts)
		}
		for _, leak := range []string{"ORDER", "PAYMENT", "10.1.", "order-"} {
			if strings.Contains(f.Evidence, leak) {
				t.Errorf("evidence leaks %q: %q", leak, f.Evidence)
			}
		}
		if got := asked(); strings.Join(got, ",") != "/eureka/apps" {
			t.Errorf("requests %v", got)
		}
	}
}

func TestProbeEurekaLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{401, `{"timestamp":"2026-12-10","status":401,"error":"Unauthorized","path":"/eureka/apps"}`}, // Spring Security
		{200, `<applications><application><name>A</name></application></applications>`},               // no hashcode
		{200, `<html><title>Eureka</title></html>`},
		{200, `{"applications":[]}`},
		{200, `{"applications":{"application":[]}}`},
		{200, `{"applications":{"versions__delta":"1","apps__hashcode":"","application":[{"instance":[]}]}}`}, // nameless app
		{200, `<applications><versions__delta>1</versions__delta><apps__hashcode>x</apps__hashcode><application><name></name></application></applications>`},
		{404, "Not Found"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/eureka/apps": {c.status, "", c.body}})
		if f, _ := probeEureka(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.60s: unexpected finding %+v", c.status, c.body, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%d: %d requests %v", c.status, len(got), got)
		}
	}
}
