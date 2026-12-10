// Package mirror turns a workload manifest into a one-shot Job that runs
// reachable with the same reachability-relevant settings: namespace,
// identity, labels (NetworkPolicy selection), node placement, host
// namespaces, security context and the first container's volumes and
// environment variable names. It only prints a manifest; nothing is
// applied.
package mirror

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Options control the generated Job.
type Options struct {
	Image string
	Args  []string
	// CopyEnv copies valueFrom/envFrom references (Secrets, ConfigMaps,
	// fieldRefs). Literal values are never copied either way.
	CopyEnv bool
}

// EnvPlaceholder replaces every literal env value: the scan sees the same
// variable names as the workload, never its values.
const EnvPlaceholder = "reachable-mirror-placeholder"

// MirrorAnnotation records which workload a Job mirrors.
const MirrorAnnotation = "reachable.dev/mirror-of"

type obj = map[string]any

// Labels that controllers own; copying them could confuse the controller.
var controllerLabels = []string{"pod-template-hash", "controller-revision-hash", "pod-template-generation",
	"statefulset.kubernetes.io/pod-name", "apps.kubernetes.io/pod-index", "batch.kubernetes.io/controller-uid",
	"batch.kubernetes.io/job-name", "controller-uid", "job-name"}

// Env variables and volumes that cloud identity webhooks (EKS IRSA and Pod
// Identity, Azure Workload Identity) inject for the ServiceAccount. The
// mirror runs as the same ServiceAccount, so the webhook injects the real
// ones again; copying them would duplicate the volume (the pod is rejected)
// or replace the real values with placeholders.
var webhookEnv = []string{"AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_REGION", "AWS_DEFAULT_REGION",
	"AWS_STS_REGIONAL_ENDPOINTS", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_FEDERATED_TOKEN_FILE", "AZURE_AUTHORITY_HOST"}

const appArmorPrefix = "container.apparmor.security.beta.kubernetes.io/"

var webhookVolumes = []string{"aws-iam-token", "eks-pod-identity-token", "azure-identity-token"}

// Pod spec fields copied as they are.
var podFields = []string{"serviceAccountName", "automountServiceAccountToken", "nodeSelector", "affinity", "tolerations",
	"hostNetwork", "hostPID", "hostIPC", "hostUsers", "hostAliases", "securityContext", "runtimeClassName", "dnsPolicy", "dnsConfig",
	"priorityClassName"}

// Build reads a Deployment, StatefulSet, DaemonSet, ReplicaSet or Pod as
// JSON and returns the mirror Job.
func Build(r io.Reader, o Options) (obj, error) {
	var in obj
	dec := json.NewDecoder(io.LimitReader(r, 4<<20))
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("--from: not a JSON manifest (use kubectl get ... -o json): %w", err)
	}
	kind, _ := in["kind"].(string)
	meta, _ := in["metadata"].(obj)
	name, _ := meta["name"].(string)
	ns, _ := meta["namespace"].(string)
	if name == "" {
		return nil, errors.New("--from: manifest has no metadata.name")
	}
	var podMeta, podSpec obj
	switch kind {
	case "Pod":
		podMeta, podSpec = meta, asObj(in["spec"])
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet":
		tmpl := asObj(asObj(in["spec"])["template"])
		podMeta, podSpec = asObj(tmpl["metadata"]), asObj(tmpl["spec"])
	case "List":
		return nil, errors.New("--from: got a List; pass a single object (kubectl get deploy/NAME -o json)")
	default:
		return nil, fmt.Errorf("--from: unsupported kind %q (want Deployment, StatefulSet, DaemonSet, ReplicaSet or Pod)", kind)
	}
	containers, _ := podSpec["containers"].([]any)
	if len(containers) == 0 {
		return nil, errors.New("--from: pod spec has no containers")
	}
	first := asObj(containers[0])

	spec := obj{"restartPolicy": "Never"}
	for _, f := range podFields {
		if v, ok := podSpec[f]; ok {
			spec[f] = v
		}
	}
	mounts, volumes, dropped := copyVolumes(first, podSpec)
	if len(volumes) > 0 {
		spec["volumes"] = volumes
	}
	c := obj{
		"name":  "reachable",
		"image": o.Image,
		"args":  append([]string{}, o.Args...),
		// Copied labels can match the workload's Service selector: a
		// readiness probe that never succeeds keeps this pod out of the
		// Service endpoints, so it never receives production traffic.
		"readinessProbe": obj{"exec": obj{"command": []string{"/reachable", "never-ready"}}, "periodSeconds": 3600},
		"resources": obj{
			"requests": obj{"cpu": "10m", "memory": "16Mi"},
			"limits":   obj{"cpu": "200m", "memory": "64Mi"},
		},
	}
	if sc, ok := first["securityContext"]; ok {
		c["securityContext"] = sc
	}
	if len(mounts) > 0 {
		c["volumeMounts"] = mounts
	}
	if env := copyEnv(first, o.CopyEnv); len(env) > 0 {
		c["env"] = env
	}
	if o.CopyEnv {
		if ef, ok := first["envFrom"]; ok {
			c["envFrom"] = ef
		}
	}
	spec["containers"] = []any{c}

	podAnnotations := obj{MirrorAnnotation: kind + "/" + name}
	// The legacy per-container AppArmor annotation is still honoured; it
	// names the container, so it is renamed to ours. Without it the mirror
	// would run under a different profile than the workload.
	if fn, _ := first["name"].(string); fn != "" {
		if v, ok := asObj(podMeta["annotations"])[appArmorPrefix+fn]; ok {
			podAnnotations[appArmorPrefix+"reachable"] = v
		}
	}

	labels := obj{}
	for k, v := range asObj(podMeta["labels"]) {
		if !contains(controllerLabels, k) {
			labels[k] = v
		}
	}
	jobName := "reachable-mirror-" + strings.ToLower(name)
	if len(jobName) > 63 {
		jobName = strings.TrimRight(jobName[:63], "-.")
	}
	annotations := obj{MirrorAnnotation: kind + "/" + name}
	if len(dropped) > 0 {
		annotations["reachable.dev/dropped-volumes"] = strings.Join(dropped, ",")
	}
	jobMeta := obj{"name": jobName, "annotations": annotations, "labels": obj{"app.kubernetes.io/name": "reachable", "app.kubernetes.io/component": "mirror"}}
	if ns != "" {
		jobMeta["namespace"] = ns
	}
	return obj{
		"apiVersion": "batch/v1",
		"kind":       "Job",
		"metadata":   jobMeta,
		"spec": obj{
			"backoffLimit":            0,
			"ttlSecondsAfterFinished": 3600,
			"activeDeadlineSeconds":   600,
			"template": obj{
				"metadata": obj{"labels": labels, "annotations": podAnnotations},
				"spec":     spec,
			},
		},
	}, nil
}

// Volume sources that are dropped like claims: generic ephemeral volumes
// provision a new claim and disk for every pod (a side effect, and an empty
// disk tells nothing about reachability), and inline single-attach disks are
// the production data disk itself, which would not attach a second time.
var droppedVolumeSources = []string{
	"persistentVolumeClaim", "ephemeral",
	"awsElasticBlockStore", "gcePersistentDisk", "azureDisk", "cinder",
	"iscsi", "rbd", "fc", "vsphereVolume", "portworxVolume", "photonPersistentDisk", "scaleIO",
}

// copyVolumes returns the first container's mounts and the volumes they
// use. PersistentVolumeClaims are dropped (with their mounts): a mirror must
// not attach production data volumes, and ReadWriteOnce claims would not
// schedule anyway. The same goes for droppedVolumeSources.
func copyVolumes(first, podSpec obj) (mounts, volumes []any, dropped []string) {
	byName := map[string]obj{}
	for _, v := range asList(podSpec["volumes"]) {
		vo := asObj(v)
		if n, _ := vo["name"].(string); n != "" {
			byName[n] = vo
		}
	}
	used := map[string]bool{}
	for _, m := range asList(first["volumeMounts"]) {
		mo := asObj(m)
		n, _ := mo["name"].(string)
		if n == "" || contains(webhookVolumes, n) {
			continue
		}
		v, ok := byName[n]
		// No pod volume of that name: a StatefulSet volumeClaimTemplate
		// (a PVC per replica). Dropped like any other claim.
		drop := false
		for _, src := range droppedVolumeSources {
			if _, has := v[src]; has {
				drop = true
				break
			}
		}
		if !ok || drop {
			if !contains(dropped, n) {
				dropped = append(dropped, n)
			}
			continue
		}
		mounts = append(mounts, mo)
		if !used[n] {
			used[n] = true
			volumes = append(volumes, v)
		}
	}
	sort.Strings(dropped)
	return mounts, volumes, dropped
}

// copyEnv keeps variable names; literal values become EnvPlaceholder.
// valueFrom references are copied only with copyRefs.
func copyEnv(first obj, copyRefs bool) []any {
	var out []any
	for _, e := range asList(first["env"]) {
		eo := asObj(e)
		n, _ := eo["name"].(string)
		if n == "" || contains(webhookEnv, n) {
			continue
		}
		if vf, ok := eo["valueFrom"]; ok && copyRefs {
			out = append(out, obj{"name": n, "valueFrom": vf})
			continue
		}
		out = append(out, obj{"name": n, "value": EnvPlaceholder})
	}
	return out
}

// Write prints the Job as indented JSON (kubectl apply -f - accepts it).
func Write(w io.Writer, job obj) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(job)
}

func asObj(v any) obj {
	if o, ok := v.(obj); ok {
		return o
	}
	return obj{}
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
