package checks

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestExplainResolves(t *testing.T) {
	for _, c := range []struct{ query, check, finding string }{
		{"k8s.rbac", "k8s.rbac", ""},
		{"k8s.rbac.pods_exec", "k8s.rbac", "k8s.rbac.pods_exec"},
		{" `network.unauth_services.redis` ", "network.unauth_services", "network.unauth_services.redis"},
		{"network.unauth_services.redis@10.0.4.7:6379", "network.unauth_services", "network.unauth_services.redis"},
		{"host.runtime_socket./var/run/docker.sock", "host.runtime_socket", "host.runtime_socket./var/run/docker.sock"},
		{"host.kernel.cve_2022_0847", "host.kernel", "host.kernel.cve_2022_0847"},
		{"redis", "network.unauth_services", "network.unauth_services.redis"},
		{"JUPYTER", "network.unauth_services", "network.unauth_services.jupyter"},
		// Whole last segment wins over longer IDs that contain it.
		{"kubelet", "network.unauth_services", "network.unauth_services.kubelet"},
		{"vault", "network.unauth_services", "network.unauth_services.vault"},
	} {
		e, err := resolveExplain(All(), c.query)
		if err != nil {
			t.Errorf("%q: %v", c.query, err)
			continue
		}
		if e.check.ID() != c.check || e.finding != c.finding {
			t.Errorf("%q: got %s / %q, want %s / %q", c.query, e.check.ID(), e.finding, c.check, c.finding)
		}
	}
}

func TestExplainErrors(t *testing.T) {
	for _, q := range []string{"", "@x", "nope", "host.mounts.nope", "host.runtime_socket.", "k8s.rbac.pods_exec_extra"} {
		_, err := resolveExplain(All(), q)
		var ee *ExplainError
		if !errors.As(err, &ee) || len(ee.Candidates) != 0 {
			t.Errorf("%q: want unknown-ID error, got %v", q, err)
		}
	}
	_, err := resolveExplain(All(), "egress")
	var ee *ExplainError
	if !errors.As(err, &ee) || len(ee.Candidates) < 3 || !strings.Contains(err.Error(), "network.egress.dns") {
		t.Errorf("ambiguous query: %v", err)
	}
}

func TestExplainOutput(t *testing.T) {
	var b bytes.Buffer
	if err := Explain(&b, All(), "network.unauth_services.redis@redis:6379"); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"network.unauth_services.redis\n",
		"reported by network.unauth_services",
		"severity info – critical",
		"\nWhat the check does\n",
		"\nWhy it matters\n",
		"\nHow attackers use it\n",
		"\nHow to fix\n",
		"\nReferences\n  https://",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "`") || strings.Contains(out, "\nFindings\n") {
		t.Errorf("finding output has Markdown marks or the check's finding list:\n%s", out)
	}
	body := out[strings.Index(out, "\nWhat the check does\n"):]
	for _, line := range strings.Split(body, "\n") {
		if n := len([]rune(line)); n > 78 && !strings.Contains(line, "https://") && strings.Count(line, " ") > 2 {
			t.Errorf("line not wrapped (%d): %q", n, line)
		}
	}

	b.Reset()
	if err := Explain(&b, All(), "host.runtime_socket./run/containerd/containerd.sock"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "one of host.runtime_socket.<socket path>") {
		t.Errorf("family not named:\n%s", b.String())
	}

	b.Reset()
	if err := Explain(&b, All(), "host.sandbox"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "host.sandbox — ") || !strings.Contains(b.String(), "\nFindings\n  host.sandbox.no_seccomp\n") {
		t.Errorf("check output:\n%s", b.String())
	}
}

func TestWrap(t *testing.T) {
	got := wrap("aaa bbb ccc dddddddddd", 2, 10)
	if got != "  aaa bbb\n  ccc\n  dddddddddd\n" {
		t.Errorf("wrap: %q", got)
	}
	if wrap("   ", 2, 10) != "" {
		t.Error("wrap of blank text")
	}
}
