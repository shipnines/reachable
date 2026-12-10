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
		o.Image = "ghcr.io/shipnines/reachable:test"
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
	// User namespaces decide what root in the container means on the node;
	// hostAliases decide where names resolve.
	if spec["hostUsers"] != false || len(asList(spec["hostAliases"])) != 1 {
		t.Errorf("hostUsers/hostAliases not copied: %v", spec)
	}
	cs := asList(spec["containers"])
	if len(cs) != 1 {
		t.Fatalf("containers %v", cs)
	}
	c := asObj(cs[0])
	if c["image"] != "ghcr.io/shipnines/reachable:test" || c["ports"] != nil || c["livenessProbe"] != nil || c["readinessProbe"] == nil {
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

// StatefulSet data volumes come from volumeClaimTemplates, not from
// spec.volumes: their mounts are dropped and noted like other claims. The
// legacy AppArmor annotation follows the first container under our name.
func TestMirrorStatefulSetClaimsAndAppArmor(t *testing.T) {
	in := `{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db","namespace":"data"},
	 "spec":{"volumeClaimTemplates":[{"metadata":{"name":"pgdata"}}],
	  "template":{"metadata":{"labels":{"app":"db","controller-revision-hash":"db-6f"},
	   "annotations":{"container.apparmor.security.beta.kubernetes.io/postgres":"localhost/pg-profile",
	    "container.apparmor.security.beta.kubernetes.io/exporter":"unconfined","prometheus.io/scrape":"true"}},
	  "spec":{"volumes":[{"name":"conf","configMap":{"name":"db-conf"}}],
	   "containers":[{"name":"postgres","volumeMounts":[{"name":"pgdata","mountPath":"/var/lib/postgresql"},{"name":"conf","mountPath":"/etc/pg"}]},
	    {"name":"exporter"}]}}}}`
	job, err := Build(strings.NewReader(in), Options{Image: "img"})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_ = Write(&buf, job)
	raw := buf.String()
	if path(job, "metadata", "annotations", "reachable.dev/dropped-volumes") != "pgdata" {
		t.Errorf("claim template mount not noted: %v", path(job, "metadata", "annotations"))
	}
	c := asObj(asList(path(job, "spec", "template", "spec", "containers"))[0])
	if ms := asList(c["volumeMounts"]); len(ms) != 1 || asObj(ms[0])["name"] != "conf" {
		t.Errorf("mounts %v", ms)
	}
	ann := asObj(path(job, "spec", "template", "metadata", "annotations"))
	if ann[appArmorPrefix+"reachable"] != "localhost/pg-profile" || ann[MirrorAnnotation] != "StatefulSet/db" {
		t.Errorf("pod annotations %v", ann)
	}
	// Other containers' profiles and unrelated annotations are not copied.
	if strings.Contains(raw, "unconfined") || strings.Contains(raw, "prometheus.io") || strings.Contains(raw, appArmorPrefix+"postgres") {
		t.Errorf("unexpected annotations copied:\n%s", raw)
	}
}

// Generic ephemeral volumes (a new claim and disk per pod) and inline
// single-attach disks (the production disk itself) are dropped like claims;
// hostPath, configMap, secret, emptyDir and NFS keep their mounts.
func TestMirrorDropsEphemeralAndInlineDisks(t *testing.T) {
	in := `{"kind":"Pod","metadata":{"name":"etl","namespace":"batch"},"spec":{
	 "volumes":[
	  {"name":"scratch","ephemeral":{"volumeClaimTemplate":{"spec":{"accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"100Gi"}}}}}},
	  {"name":"ebs","awsElasticBlockStore":{"volumeID":"vol-0abc","fsType":"ext4"}},
	  {"name":"pd","gcePersistentDisk":{"pdName":"etl-disk"}},
	  {"name":"lun","iscsi":{"targetPortal":"10.0.0.5:3260","iqn":"iqn.2001-04.com.example:storage","lun":0}},
	  {"name":"cache","emptyDir":{}},
	  {"name":"logs","hostPath":{"path":"/var/log"}},
	  {"name":"share","nfs":{"server":"nfs.batch","path":"/exports"}}],
	 "containers":[{"name":"etl","volumeMounts":[
	  {"name":"scratch","mountPath":"/scratch"},{"name":"ebs","mountPath":"/ebs"},{"name":"pd","mountPath":"/pd"},
	  {"name":"lun","mountPath":"/lun"},{"name":"cache","mountPath":"/cache"},{"name":"logs","mountPath":"/host/log"},
	  {"name":"share","mountPath":"/share"}]}]}}`
	job, err := Build(strings.NewReader(in), Options{Image: "img"})
	if err != nil {
		t.Fatal(err)
	}
	if got := path(job, "metadata", "annotations", "reachable.dev/dropped-volumes"); got != "ebs,lun,pd,scratch" {
		t.Errorf("dropped = %v", got)
	}
	var names []string
	for _, v := range asList(path(job, "spec", "template", "spec", "volumes")) {
		names = append(names, asObj(v)["name"].(string))
	}
	if strings.Join(names, ",") != "cache,logs,share" {
		t.Errorf("volumes = %v", names)
	}
	c := asObj(asList(path(job, "spec", "template", "spec", "containers"))[0])
	if ms := asList(c["volumeMounts"]); len(ms) != 3 {
		t.Errorf("mounts = %v", ms)
	}
}
