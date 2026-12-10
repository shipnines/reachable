package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exp := write("exp.json", `{"findings":["a.x","b.y"]}`)
	ok := write("ok.json", `{"tool":"reachable","results":[{"findings":[{"id":"a.x"}]},{"findings":[{"id":"b.y"},{"id":"c.z"}]}]}`)
	short := write("short.json", `{"tool":"reachable","results":[{"findings":[{"id":"a.x"}]}]}`)
	other := write("other.json", `{"tool":"x"}`)
	var out bytes.Buffer
	if code := run(exp, ok, &out); code != 0 {
		t.Fatalf("ok: %d %s", code, out.String())
	}
	out.Reset()
	if code := run(exp, short, &out); code != 1 || !strings.Contains(out.String(), "missing finding b.y") {
		t.Fatalf("short: %d %s", code, out.String())
	}
	if code := run(exp, other, &out); code != 1 {
		t.Fatal("non-reachable report accepted")
	}
}

// The committed expectations must parse.
func TestExpectedFile(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	rep := filepath.Join(dir, "r.json")
	os.WriteFile(rep, []byte(`{"tool":"reachable","results":[]}`), 0o600)
	if code := run("../expected.json", rep, &out); code != 1 || !strings.Contains(out.String(), "missing") {
		t.Fatalf("expected.json unreadable or empty: %s", out.String())
	}
}

func TestCheckOpenProtectedQuiet(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exp := write("exp.json", `{
	  "open": [{"target": "redis:6379", "id": "network.unauth_services.redis"}],
	  "protected": [{"target": "redis-auth:6379"}, {"target": "vault:8200", "allow": ["network.unauth_services.vault_reachable"]}],
	  "quiet_hosts": [{"host": "10.9.0.2", "min_ports": 2}]
	}`)
	reach := `{"id":"network.unauth_services.reachable","targets":["redis:6379","redis-auth:6379","vault:8200","10.9.0.2:80","10.9.0.2:3000"]}`
	good := write("good.json", `{"tool":"reachable","results":[{"findings":[
	  {"id":"network.unauth_services.redis","subject":"redis:6379"},
	  {"id":"network.unauth_services.vault_reachable","subject":"vault:8200"}, `+reach+`]}]}`)
	var out bytes.Buffer
	if code := run(exp, good, &out); code != 0 {
		t.Fatalf("good: %d %s", code, out.String())
	}
	for name, body := range map[string]string{
		"missed open":       `{"id":"network.unauth_services.redis","subject":"redis-other:6379"}, ` + reach,
		"false positive":    `{"id":"network.unauth_services.redis","subject":"redis:6379"},{"id":"network.unauth_services.redis","subject":"redis-auth:6379"}, ` + reach,
		"not allowed":       `{"id":"network.unauth_services.redis","subject":"redis:6379"},{"id":"network.unauth_services.vault","subject":"vault:8200"}, ` + reach,
		"quiet host found":  `{"id":"network.unauth_services.redis","subject":"redis:6379"},{"id":"network.unauth_services.grafana","subject":"10.9.0.2:3000"}, ` + reach,
		"protected down":    `{"id":"network.unauth_services.redis","subject":"redis:6379"},{"id":"network.unauth_services.reachable","targets":["redis:6379","vault:8200","10.9.0.2:80","10.9.0.2:3000"]}`,
		"check errored":     `{"id":"network.unauth_services.redis","subject":"redis:6379"},` + reach + `]},{"check":"network.unauth_services","status":"error","note":"budget exceeded","findings":[`,
		"quiet host absent": `{"id":"network.unauth_services.redis","subject":"redis:6379"},{"id":"network.unauth_services.reachable","targets":["redis:6379","redis-auth:6379","vault:8200","10.9.0.2:80"]}`,
	} {
		rep := write("bad.json", `{"tool":"reachable","results":[{"findings":[`+body+`]}]}`)
		out.Reset()
		if code := run(exp, rep, &out); code != 1 {
			t.Errorf("%s: accepted: %s", name, out.String())
		}
	}
}
