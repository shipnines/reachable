package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const n8nSettings = `{"data":{"settingsMode":"public","endpointWebhook":"webhook","saveDataErrorExecution":"all",` +
	`"timezone":"America/New_York","urlBaseWebhook":"http://n8n:5678/","versionCli":"1.72.1","instanceId":"secret-instance",` +
	`"userManagement":{"quota":-1,"showSetupOnFirstLoad":%s,"smtpSetup":false,"authenticationMethod":"email"},` +
	`"authCookie":{"secure":false},"enterprise":{"sharing":false}}}`

func TestProbeN8n(t *testing.T) {
	body := strings.Replace(n8nSettings, "%s", "true", 1)
	f, err := probeN8n(context.Background(), testEnv(t), jsonServer(t, "/rest/settings", 200, body))
	if err != nil || f == nil || f.ID != "network.unauth_services.n8n_uninitialized" || f.Severity != check.Critical {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "n8n 1.72.1") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
}

func TestProbeN8nLookalikes(t *testing.T) {
	for _, b := range []string{
		strings.Replace(n8nSettings, "%s", "false", 1),
		strings.Replace(n8nSettings, "%s", `"true"`, 1),
		strings.Replace(n8nSettings, "%s", "null", 1),
		strings.Replace(strings.Replace(n8nSettings, "%s", "true", 1), `"versionCli":"1.72.1",`, "", 1),
		strings.Replace(strings.Replace(n8nSettings, "%s", "true", 1), `"1.72.1"`, `"1.72\n<script>"`, 1),
		strings.Replace(strings.Replace(n8nSettings, "%s", "true", 1), `"1.72.1"`, `"v1"`, 1),
		`{"data":{"versionCli":"1.0.0"}}`, `{"data":{"versionCli":"1.0.0","userManagement":{}}}`,
		`{"showSetupOnFirstLoad":true}`, `{}`, `[]`, `null`, `<html>n8n</html>`,
	} {
		if f, _ := probeN8n(context.Background(), testEnv(t), jsonServer(t, "/rest/settings", 200, b)); f != nil {
			t.Errorf("%.80s: unexpected finding", b)
		}
	}
	for _, code := range []int{401, 404} {
		if f, _ := probeN8n(context.Background(), testEnv(t),
			jsonServer(t, "/rest/settings", code, strings.Replace(n8nSettings, "%s", "true", 1))); f != nil {
			t.Errorf("HTTP %d: unexpected finding", code)
		}
	}
}

func TestPlainVersion(t *testing.T) {
	for _, v := range []string{"1.72.1", "0.236.3", "1.80.0-exp.0", "2.0.0+build"} {
		if !plainVersion(v) {
			t.Errorf("%q rejected", v)
		}
	}
	for _, v := range []string{"", "v1", "1 2", "1.2\n", strings.Repeat("1", 33), "1.2<"} {
		if plainVersion(v) {
			t.Errorf("%q accepted", v)
		}
	}
}
