package mirror

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func build(t *testing.T, fixture string, o Options) (obj, string) {
	t.Helper()
	f, err := os.Open("testdata/" + fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if o.Image == "" {
		o.Image = "ghcr.io/rsk0-app/reachable:test"
		o.Args = []string{"scan", "--format", "json"}
	}
	job, err := Build(f, o)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Write(&buf, job); err != nil {
		t.Fatal(err)
	}
	// Round-trip through JSON so assertions see what kubectl sees.
	var back obj
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	return back, buf.String()
}

func path(o obj, keys ...string) any {
	var v any = o
	for _, k := range keys {
		v = asObj(v)[k]
	}
	return v
}

func TestMirrorDeployment(t *testing.T) {
	job, raw := build(t, "deployment.json", Options{})
	if path(job, "kind") != "Job" || path(job, "metadata", "namespace") != "shop" || path(job, "metadata", "name") != "reachable-mirror-api" {
		t.Fatalf("job metadata: %v", path(job, "metadata"))
	}
	if path(job, "metadata", "annotations", MirrorAnnotation) != "Deployment/api" || path(job, "spec", "backoffLimit") != 0.0 {
		t.Errorf("annotations/backoff: %s", raw)
	}
	labels := asObj(path(job, "spec", "template", "metadata", "labels"))
	if labels["app"] != "api" || labels["tier"] != "backend" || labels["pod-template-hash"] != nil {
		t.Errorf("pod labels %v", labels)
	}
	spec := asObj(path(job, "spec", "template", "spec"))
	if spec["serviceAccountName"] != "api" || spec["automountServiceAccountToken"] != true || spec["restartPolicy"] != "Never" ||
		asObj(spec["nodeSelector"])["pool"] != "apps" || spec["tolerations"] == nil || spec["securityContext"] == nil {
		t.Errorf("pod spec %v", spec)
	}
	cs := asList(spec["containers"])
	if len(cs) != 1 {
		t.Fatalf("containers %v", cs)
	}
	c := asObj(cs[0])
	if c["image"] != "ghcr.io/rsk0-app/reachable:test" || c["ports"] != nil || c["livenessProbe"] != nil || c["readinessProbe"] == nil {
		t.Errorf("container %v", c)
	}
	if asObj(asObj(c["resources"])["limits"])["memory"] != "64Mi" || c["securityContext"] == nil {
		t.Errorf("resources/securityContext %v", c)
	}
	// Only the first container's mounts; the PVC is dropped and noted.
	if vs := asList(spec["volumes"]); len(vs) != 1 || asObj(vs[0])["name"] != "config" {
		t.Errorf("volumes %v", vs)
	}
	if path(job, "metadata", "annotations", "reachable.dev/dropped-volumes") != "data" {
		t.Errorf("dropped volumes not noted: %v", path(job, "metadata", "annotations"))
	}
	// Names only: no literal value, no secret reference, no envFrom.
	if strings.Contains(raw, "hunter2") || strings.Contains(raw, "secretKeyRef") || strings.Contains(raw, "envFrom") || !strings.Contains(raw, `"DB_PASSWORD"`) {
		t.Errorf("env leaked or missing:\n%s", raw)
	}
}

func TestMirrorCopyEnvReferences(t *testing.T) {
	_, raw := build(t, "deployment.json", Options{Image: "img", Args: []string{"scan"}, CopyEnv: true})
	if !strings.Contains(raw, "secretKeyRef") || !strings.Contains(raw, "api-env") {
		t.Errorf("references not copied:\n%s", raw)
	}
	if strings.Contains(raw, "hunter2") || !strings.Contains(raw, EnvPlaceholder) {
		t.Errorf("literal value copied:\n%s", raw)
	}
}

func TestMirrorDaemonSetHostAccess(t *testing.T) {
	job, _ := build(t, "daemonset.json", Options{})
	spec := asObj(path(job, "spec", "template", "spec"))
	if spec["hostNetwork"] != true || spec["hostPID"] != true || spec["dnsPolicy"] != "ClusterFirstWithHostNet" {
		t.Errorf("host namespaces %v", spec)
	}
	if vs := asList(spec["volumes"]); len(vs) != 2 {
		t.Errorf("hostPath volumes %v", vs)
	}
	c := asObj(asList(spec["containers"])[0])
	if asObj(c["securityContext"])["privileged"] != true || len(asList(c["volumeMounts"])) != 2 {
		t.Errorf("container %v", c)
	}
	labels := asObj(path(job, "spec", "template", "metadata", "labels"))
	if labels["controller-revision-hash"] != nil || labels["pod-template-generation"] != nil || labels["app"] != "node-agent" {
		t.Errorf("labels %v", labels)
	}
}

// IRSA: the webhook re-injects the role env and the projected token for
// the same ServiceAccount; copying them would duplicate the volume.
func TestMirrorPodIRSA(t *testing.T) {
	job, raw := build(t, "pod-irsa.json", Options{})
	spec := asObj(path(job, "spec", "template", "spec"))
	if spec["serviceAccountName"] != "worker" || path(job, "metadata", "name") != "reachable-mirror-worker-7c9" {
		t.Errorf("spec %v", spec)
	}
	if strings.Contains(raw, "aws-iam-token") || strings.Contains(raw, "AWS_ROLE_ARN") || strings.Contains(raw, "123456789012") {
		t.Errorf("webhook-injected env/volume copied:\n%s", raw)
	}
}

func TestMirrorRejects(t *testing.T) {
	for _, in := range []string{`not json`, `{"kind":"Service","metadata":{"name":"x"}}`, `{"kind":"List","metadata":{"name":"x"}}`,
		`{"kind":"Pod","metadata":{}}`, `{"kind":"Pod","metadata":{"name":"x"},"spec":{}}`} {
		if _, err := Build(strings.NewReader(in), Options{}); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
	long := `{"kind":"Pod","metadata":{"name":"` + strings.Repeat("a", 80) + `"},"spec":{"containers":[{"name":"c"}]}}`
	job, err := Build(strings.NewReader(long), Options{})
	if err != nil || len(asObj(job["metadata"])["name"].(string)) > 63 {
		t.Errorf("long name: %v %v", err, job["metadata"])
	}
}
