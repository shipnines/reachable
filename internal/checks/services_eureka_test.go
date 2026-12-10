package checks

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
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

// eurekaBigXML is a registry of n instances shaped like a real Eureka
// reply (about 1.2 KB per instance), so a few dozen exceed the read limit.
func eurekaBigXML(n int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<applications>\n  <versions__delta>1</versions__delta>\n  <apps__hashcode>UP_%d_</apps__hashcode>\n", n)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `  <application><name>SECRET-SVC-%d</name><instance><instanceId>svc-%d</instanceId><hostName>10.1.2.%d</hostName><app>SECRET-SVC-%d</app><ipAddr>10.1.2.%d</ipAddr><status>UP</status><port enabled="true">8080</port><securePort enabled="false">443</securePort><countryId>1</countryId><dataCenterInfo class="com.netflix.appinfo.InstanceInfo$DefaultDataCenterInfo"><name>MyOwn</name></dataCenterInfo><leaseInfo><renewalIntervalInSecs>30</renewalIntervalInSecs><durationInSecs>90</durationInSecs><registrationTimestamp>1765350000000</registrationTimestamp><lastRenewalTimestamp>1765350000000</lastRenewalTimestamp><evictionTimestamp>0</evictionTimestamp><serviceUpTimestamp>1765350000000</serviceUpTimestamp></leaseInfo><metadata><management.port>8080</management.port></metadata><homePageUrl>http://10.1.2.%d:8080/</homePageUrl><statusPageUrl>http://10.1.2.%d:8080/actuator/info</statusPageUrl><healthCheckUrl>http://10.1.2.%d:8080/actuator/health</healthCheckUrl><vipAddress>svc-%d</vipAddress><secureVipAddress>svc-%d</secureVipAddress><isCoordinatingDiscoveryServer>false</isCoordinatingDiscoveryServer><lastUpdatedTimestamp>1765350000000</lastUpdatedTimestamp><lastDirtyTimestamp>1765350000000</lastDirtyTimestamp><actionType>ADDED</actionType></instance></application>`+"\n", i, i, i%250, i, i%250, i%250, i%250, i%250, i, i)
	}
	b.WriteString("</applications>\n")
	return b.String()
}

func eurekaBigJSON(n int) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"applications":{"versions__delta":"1","apps__hashcode":"UP_%d_","application":[`, n)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name":"SECRET-SVC-%d","instance":[{"instanceId":"svc-%d","hostName":"10.1.2.%d","app":"SECRET-SVC-%d","ipAddr":"10.1.2.%d","status":"UP","port":{"$":8080,"@enabled":"true"},"leaseInfo":{"renewalIntervalInSecs":30,"durationInSecs":90,"registrationTimestamp":1765350000000},"metadata":{"management.port":"8080"},"homePageUrl":"http://10.1.2.%d:8080/","statusPageUrl":"http://10.1.2.%d:8080/actuator/info","healthCheckUrl":"http://10.1.2.%d:8080/actuator/health","vipAddress":"svc-%d","secureVipAddress":"svc-%d","lastUpdatedTimestamp":"1765350000000","lastDirtyTimestamp":"1765350000000","actionType":"ADDED"}]}`, i, i, i%250, i, i%250, i%250, i%250, i%250, i, i)
	}
	b.WriteString("]}}")
	return b.String()
}

// A registry larger than the read limit arrives cut; it was not reported
// at all (the whole-document unmarshal failed). The cut must count what
// came before it and say so.
func TestProbeEurekaCutAtReadLimit(t *testing.T) {
	for _, c := range []struct{ name, body string }{
		{"xml", eurekaBigXML(120)},
		{"json", eurekaBigJSON(150)},
	} {
		t.Run(c.name, func(t *testing.T) {
			if len(c.body) <= probeBodyLimit {
				t.Fatalf("fixture is %d bytes, not past the read limit", len(c.body))
			}
			addr, asked := vscodeServer(t, map[string]vscodeReply{"/eureka/apps": {200, "", c.body}})
			f, err := probeEureka(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.eureka" {
				t.Fatalf("f=%+v err=%v", f, err)
			}
			if !strings.Contains(f.Evidence, "at least ") || !strings.Contains(f.Evidence, "reply cut at the read limit") {
				t.Errorf("evidence = %q", f.Evidence)
			}
			if strings.Contains(f.Evidence, "at least 0 ") || strings.Contains(f.Evidence, "SECRET-SVC") || strings.Contains(f.Evidence, "10.1.2.") {
				t.Errorf("evidence = %q", f.Evidence)
			}
			if got := asked(); strings.Join(got, ",") != "/eureka/apps" {
				t.Errorf("requests = %v", got)
			}
		})
	}
	// Under the limit the same registry is complete and counted exactly.
	if apps, inst, complete, ok := eurekaRegistry(eurekaBigXML(20)); !ok || !complete || apps != 20 || inst != 20 {
		t.Errorf("20-instance XML: %d %d %v %v", apps, inst, complete, ok)
	}
	if apps, inst, complete, ok := eurekaRegistry(eurekaBigJSON(20)); !ok || !complete || apps != 20 || inst != 20 {
		t.Errorf("20-instance JSON: %d %d %v %v", apps, inst, complete, ok)
	}
}

func TestEurekaRegistryShapes(t *testing.T) {
	for _, c := range []struct {
		name, body string
		apps, inst int
		ok         bool
	}{
		// Jettison-style JSON: a lone application or instance is an object.
		{"json single objects", `{"applications":{"versions__delta":"1","apps__hashcode":"UP_1_","application":{"name":"ORDER","instance":{"instanceId":"o-1"}}}}`, 1, 1, true},
		{"json empty", `{"applications":{"versions__delta":"1","apps__hashcode":"","application":[]}}`, 0, 0, true},
		{"xml empty", `<applications><versions__delta>1</versions__delta><apps__hashcode></apps__hashcode></applications>`, 0, 0, true},
		// Short and broken: not a cut at the read limit.
		{"xml short cut", eurekaBigXML(3)[:900], 0, 0, false},
		{"json short cut", eurekaBigJSON(3)[:900], 0, 0, false},
		{"xml without hashcode", `<applications><versions__delta>1</versions__delta><application><name>A</name></application></applications>`, 0, 0, false},
		{"xml application before markers", `<applications><application><name>A</name></application><versions__delta>1</versions__delta><apps__hashcode>UP_1_</apps__hashcode></applications>`, 0, 0, false},
		{"xml other root", `<registry><versions__delta>1</versions__delta><apps__hashcode>x</apps__hashcode></registry>`, 0, 0, false},
		{"xml unnamed application", `<applications><versions__delta>1</versions__delta><apps__hashcode>UP_1_</apps__hashcode><application><name> </name></application></applications>`, 0, 0, false},
		{"json unnamed application", `{"applications":{"versions__delta":"1","apps__hashcode":"UP_1_","application":[{"instance":[]}]}}`, 0, 0, false},
		{"json hashcode not a string", `{"applications":{"versions__delta":"1","apps__hashcode":7,"application":[]}}`, 0, 0, false},
	} {
		apps, inst, complete, ok := eurekaRegistry(c.body)
		if ok != c.ok || apps != c.apps || inst != c.inst || (ok && !complete) {
			t.Errorf("%s: got %d %d complete=%v ok=%v", c.name, apps, inst, complete, ok)
		}
	}
	// Cut at the limit but before the markers: not Eureka's.
	junk := "<applications>" + strings.Repeat("<x>1</x>", probeBodyLimit/8)
	if _, _, _, ok := eurekaRegistry(junk[:probeBodyLimit]); ok {
		t.Error("cut reply without apps__hashcode accepted")
	}
}
