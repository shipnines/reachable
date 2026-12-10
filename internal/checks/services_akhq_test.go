package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// /api/me of AKHQ 0.25 with the shipped default-group admin (security not
// configured), and of a pre-0.20 AKHQ with the old role names.
const (
	akhqMeAdmin = `{"logged":false,"roles":[` +
		`{"resources":["TOPIC","TOPIC_DATA"],"actions":["READ","CREATE","UPDATE","DELETE","READ_CONFIG","ALTER_CONFIG"],"patterns":["payments-.*"],"clusters":["prod-eu"]},` +
		`{"resources":["CONNECTOR"],"actions":["READ","CREATE","DELETE","UPDATE_STATE"],"patterns":[".*"],"clusters":["prod-eu"]}]}`
	akhqMeReader   = `{"logged":false,"roles":[{"resources":["TOPIC","TOPIC_DATA","CONSUMER_GROUP"],"actions":["READ"],"patterns":[".*"],"clusters":[".*"]}]}`
	akhqMeMetadata = `{"logged":false,"roles":[{"resources":["TOPIC","NODE"],"actions":["READ","READ_CONFIG"],"patterns":[".*"],"clusters":[".*"]}]}`
	akhqMeOld      = `{"logged":false,"roles":["topic/read","topic/data/read","topic/insert","topic/delete","node/read"]}`
)

func TestProbeAKHQ(t *testing.T) {
	for _, c := range []struct {
		body, evidence string
		sev            check.Severity
	}{
		{akhqMeAdmin, "read topic data, create, change or delete resources", check.High},
		{akhqMeReader, "read topic data (", check.High},
		{akhqMeOld, "read topic data, create, change or delete resources", check.High},
		{akhqMeMetadata, "read cluster metadata", check.Medium},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/api/me": {200, "", c.body}})
		f, err := probeAKHQ(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.akhq" || f.Severity != c.sev {
			t.Fatalf("%.40s: got %+v, %v", c.body, f, err)
		}
		if !strings.Contains(f.Evidence, c.evidence) {
			t.Errorf("evidence %q, want %q", f.Evidence, c.evidence)
		}
		for _, leak := range []string{"payments", "prod-eu"} {
			if strings.Contains(f.Evidence, leak) {
				t.Errorf("evidence leaks %q: %q", leak, f.Evidence)
			}
		}
		if got := asked(); strings.Join(got, ",") != "/api/me" {
			t.Errorf("requests %v", got)
		}
	}
}

func TestProbeAKHQLookalikes(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
	}{
		{200, `{"logged":false,"roles":[]}`}, // security on, default-group no-roles
		{200, `{"logged":true,"username":"x","roles":[{"resources":["TOPIC"],"actions":["READ"]}]}`}, // not anonymous
		{200, `{"logged":false}`},
		{200, `{"roles":[{"resources":["TOPIC"],"actions":["READ"]}]}`}, // no logged flag
		{200, `{"logged":false,"roles":["admin"]}`},                     // another app's role names
		{200, `{"logged":false,"roles":[{"name":"admin"}]}`},
		{200, `{"id":1,"login":"me"}`},
		{401, akhqMeAdmin},
		{404, "Not Found"},
	} {
		addr, asked := vscodeServer(t, map[string]vscodeReply{"/api/me": {c.status, "", c.body}})
		if f, _ := probeAKHQ(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d %.60s: unexpected finding %+v", c.status, c.body, f)
		}
		if got := asked(); len(got) > 2 {
			t.Errorf("%d: %d requests %v", c.status, len(got), got)
		}
	}
}
