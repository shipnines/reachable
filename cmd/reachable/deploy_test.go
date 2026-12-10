package main

import (
	"os"
	"strings"
	"testing"
)

// TestDeployManifestsHardened checks that every shipped pod spec is Pod
// Security "restricted" compliant, so the scanner can run in locked-down
// namespaces and never needs privileges itself.
func TestDeployManifestsHardened(t *testing.T) {
	files := []string{
		"../../deploy/job.yaml",
		"../../deploy/cronjob.yaml",
		"../../deploy/helm/reachable/values.yaml",
	}
	want := []string{
		"runAsNonRoot: true",
		"runAsUser: 65532",
		"type: RuntimeDefault",
		"allowPrivilegeEscalation: false",
		"readOnlyRootFilesystem: true",
		`drop: ["ALL"]`,
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: missing %q", f, w)
			}
		}
		for _, bad := range []string{"privileged: true", "hostNetwork: true", "hostPID: true", "hostPath:"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s: contains %q", f, bad)
			}
		}
	}
}

// TestHelmChartNoRBAC: the chart's ServiceAccount must not get any
// permissions by default.
func TestHelmChartNoRBAC(t *testing.T) {
	entries, err := os.ReadDir("../../deploy/helm/reachable/templates")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile("../../deploy/helm/reachable/templates/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"kind: Role", "kind: ClusterRole", "kind: RoleBinding", "kind: ClusterRoleBinding"} {
			if strings.Contains(string(b), kind) {
				t.Errorf("%s defines %s", e.Name(), kind)
			}
		}
	}
}

// TestHelmServeModeSafeDefaults: the long-running mode keeps the report
// endpoint off by default (anything that reaches the pod port could read
// it) and its Deployment needs no host access.
func TestHelmServeModeSafeDefaults(t *testing.T) {
	values, err := os.ReadFile("../../deploy/helm/reachable/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(values), "reportEndpoint: false") {
		t.Error("values.yaml: serve.reportEndpoint must default to false")
	}
	for _, f := range []string{"deployment.yaml", "_helpers.tpl"} {
		b, err := os.ReadFile("../../deploy/helm/reachable/templates/" + f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"privileged: true", "hostNetwork: true", "hostPID: true", "hostPath:"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s: contains %q", f, bad)
			}
		}
	}
	if !strings.HasPrefix(defaultListen, "127.0.0.1:") {
		t.Errorf("serve must listen on loopback by default, got %s", defaultListen)
	}
}
