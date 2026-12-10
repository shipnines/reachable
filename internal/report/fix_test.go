package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

func reportWith(ns string, ids ...string) *Report {
	var fs []check.Finding
	for _, id := range ids {
		fs = append(fs, check.Finding{ID: id, Severity: check.High, Title: id})
	}
	return New("v", &check.Context{Namespace: ns}, []check.Result{{Check: "x", Status: check.StatusFindings, Findings: fs}}, time.Unix(0, 0))
}

func fixIDs(fx []Fix) []string {
	var out []string
	for _, f := range fx {
		out = append(out, f.ID)
	}
	return out
}

func TestBuildFixes(t *testing.T) {
	cases := []struct {
		name string
		ids  []string
		want string
	}{
		{"nothing", nil, ""},
		{"privileges", []string{"host.privileges.root", "k8s.sa_token.mounted"}, "pod_security_context"},
		{"egress", []string{"network.egress.http"}, "default_deny_egress"},
		{"imds only", []string{"cloud.metadata.aws_role"}, "block_instance_metadata"},
		// Default-deny already blocks IMDS; an allow-all-except-IMDS
		// policy next to it would undo it.
		{"egress and imds", []string{"network.egress.http", "cloud.metadata.aws_role"}, "default_deny_egress"},
		{"kubelet", []string{"network.unauth_services.kubelet_readonly"}, "kubelet_auth"},
		{"runtime socket", []string{"host.runtime_socket.run_containerd_containerd_sock"}, "pod_security_baseline"},
		{"host mounts", []string{"host.mounts.hostpath_root", "host.mounts.host_pid"}, "pod_security_baseline"},
		{"privileged", []string{"host.privileges.privileged"}, "pod_security_context,pod_security_baseline"},
		{"unrelated", []string{"secrets.env.aws_access_key", "network.unauth_services.kubeletx"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildFixes(reportWith("shop", tc.ids...))
			if strings.Join(fixIDs(got), ",") != tc.want {
				t.Fatalf("got %v, want %q", fixIDs(got), tc.want)
			}
		})
	}
	fx := BuildFixes(reportWith("shop", "network.egress.http", "cloud.metadata.aws_role"))
	if strings.Join(fx[0].Why, ",") != "cloud.metadata.aws_role,network.egress.http" {
		t.Errorf("why = %v", fx[0].Why)
	}
}

func TestFixNamespace(t *testing.T) {
	fx := BuildFixes(reportWith("shop", "network.egress.http"))
	if !strings.Contains(fx[0].Snippet, "namespace: shop\n") {
		t.Errorf("snippet:\n%s", fx[0].Snippet)
	}
	// Unknown or malformed namespaces become a placeholder, never raw text
	// in YAML.
	for _, ns := range []string{"", "Shop", "a\nb: c", strings.Repeat("a", 64)} {
		fx := BuildFixes(reportWith(ns, "network.egress.http"))
		if !strings.Contains(fx[0].Snippet, "namespace: <namespace>\n") {
			t.Errorf("ns %q: snippet:\n%s", ns, fx[0].Snippet)
		}
	}
	fx = BuildFixes(reportWith("shop", "host.privileges.root"))
	if !strings.Contains(fx[0].Note, "-n shop ") {
		t.Errorf("note = %q", fx[0].Note)
	}
}

func TestFixesRendered(t *testing.T) {
	r := reportWith("shop", "network.egress.http", "host.privileges.root")
	var md, txt, js bytes.Buffer
	if err := r.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(md.String(), "How to close this") {
		t.Fatal("fixes rendered without --fix")
	}
	r.Fixes = BuildFixes(r)
	md.Reset()
	if err := r.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteText(&txt, false); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## How to close this", "### Default-deny egress", "```yaml\napiVersion: networking.k8s.io/v1", "Closes: `network.egress.http`"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	if !strings.Contains(txt.String(), "fix: Harden the pod's securityContext (host.privileges.root)") {
		t.Errorf("text:\n%s", txt.String())
	}
	var back struct {
		Fixes []Fix `json:"fixes"`
	}
	if err := json.Unmarshal(js.Bytes(), &back); err != nil || len(back.Fixes) != 2 {
		t.Errorf("json fixes: %v %+v", err, back.Fixes)
	}
}

func TestFixPodSecurityBaseline(t *testing.T) {
	fx := BuildFixes(reportWith("shop", "host.mounts.hostpath_root"))
	if len(fx) != 1 || !strings.Contains(fx[0].Snippet, "name: shop") ||
		!strings.Contains(fx[0].Snippet, "pod-security.kubernetes.io/enforce: baseline") ||
		!strings.Contains(fx[0].Note, "ns shop pod-security") {
		t.Fatalf("got %+v", fx)
	}
}

func TestFixRBACReview(t *testing.T) {
	fx := BuildFixes(reportWith("shop", "k8s.rbac.secrets_read", "k8s.rbac.csr_approve"))
	if len(fx) != 1 || fx[0].ID != "rbac_review" || fx[0].Language != "sh" {
		t.Fatalf("got %+v", fx)
	}
	for _, want := range []string{"kubectl auth can-i --list -n shop --as=system:serviceaccount:shop:<serviceaccount>", "shop/<serviceaccount>", "clusterrolebindings"} {
		if !strings.Contains(fx[0].Snippet, want) {
			t.Errorf("snippet lacks %q:\n%s", want, fx[0].Snippet)
		}
	}
	if strings.Join(fx[0].Why, ",") != "k8s.rbac.csr_approve,k8s.rbac.secrets_read" {
		t.Errorf("why = %v", fx[0].Why)
	}
	// Other snippets stay YAML.
	for _, f := range BuildFixes(reportWith("shop", "host.mounts.hostpath_root", "network.egress.http")) {
		if f.Language != "yaml" {
			t.Errorf("%s language %q", f.ID, f.Language)
		}
	}
}

// The allow-all-except-IMDS policy must allow both address families:
// with an IPv4 ipBlock only, it would cut all IPv6 egress on dual-stack
// and IPv6 clusters (and leave IPv6 IMDS endpoints open).
func TestFixInstanceMetadataBothFamilies(t *testing.T) {
	fx := BuildFixes(reportWith("shop", "cloud.metadata.aws_role"))
	if len(fx) != 1 {
		t.Fatalf("fixes = %v", fixIDs(fx))
	}
	for _, want := range []string{
		"cidr: 0.0.0.0/0", "- 169.254.169.254/32", "- 100.100.100.200/32",
		`cidr: "::/0"`, `- "fd00:ec2::254/128"`, `- "fd20:ce::254/128"`,
	} {
		if !strings.Contains(fx[0].Snippet, want) {
			t.Errorf("snippet lacks %q:\n%s", want, fx[0].Snippet)
		}
	}
}
