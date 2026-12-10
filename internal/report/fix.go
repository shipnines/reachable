package report

import (
	"regexp"
	"sort"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Fix is a ready-to-apply snippet generated from the findings (--fix).
// Snippets are templates: reachable never applies anything.
type Fix struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Why      []string `json:"why"` // finding IDs that triggered it
	Note     string   `json:"note,omitempty"`
	Language string   `json:"language"` // yaml or sh
	Snippet  string   `json:"snippet"`
}

var dns1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// fixNamespace returns the namespace to fill in, or a placeholder when it
// is unknown or not a valid namespace name.
func fixNamespace(c *check.Context) string {
	if c != nil && dns1123Label.MatchString(c.Namespace) {
		return c.Namespace
	}
	return "<namespace>"
}

type fixRule struct {
	id, title, note string
	triggers        []string // finding ID patterns (prefix when ending in ".")
	snippet         func(ns string) string
	lang            string // code block language; "" means yaml
}

var fixRules = []fixRule{
	{
		id:    "pod_security_context",
		title: "Harden the pod's securityContext",
		note: "Strategic merge patch for the Deployment (adapt for StatefulSet/DaemonSet): " +
			"kubectl patch deployment <name> -n NAMESPACE --patch-file securitycontext.yaml. " +
			"Drop automountServiceAccountToken only if the workload does not call the Kubernetes API; " +
			"readOnlyRootFilesystem needs an emptyDir for any path the app writes.",
		triggers: []string{"host.privileges.", "host.sandbox.", "host.cgroup_escape.", "k8s.sa_token.mounted"},
		snippet: func(string) string {
			return `spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: <container>
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
`
		},
	},
	{
		id:    "pod_security_baseline",
		title: "Enforce Pod Security baseline in the namespace (no host access)",
		note: "Remove the hostPath volume, runtime socket mount, privileged flag or hostPID/hostNetwork from the workload first, then " +
			"label the namespace so new pods cannot bring them back. Baseline rejects privileged containers, hostPath volumes, " +
			"hostPID/hostIPC/hostNetwork and added capabilities. Preview the pods that would be rejected with: " +
			"kubectl label --dry-run=server --overwrite ns NAMESPACE pod-security.kubernetes.io/enforce=baseline. " +
			"Node agents that need host access (CNI, CSI, log shippers) belong in their own namespace.",
		triggers: []string{"host.runtime_socket.", "host.mounts.", "host.privileges.privileged"},
		snippet: func(ns string) string {
			return `apiVersion: v1
kind: Namespace
metadata:
  name: ` + ns + `
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/warn-version: latest
`
		},
	},
	{
		id:    "default_deny_egress",
		title: "Default-deny egress for the namespace (DNS allowed)",
		note: "Allow-list the destinations the workloads need with further policies. This also blocks the cloud metadata " +
			"service. Needs a CNI that enforces NetworkPolicy; check the DNS labels match your cluster (CoreDNS usually k8s-app: kube-dns).",
		triggers: []string{"network.egress."},
		snippet: func(ns string) string {
			return `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: ` + ns + `
spec:
  podSelector: {}
  policyTypes: ["Egress"]
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
`
		},
	},
	{
		id:    "block_instance_metadata",
		title: "Block the cloud instance metadata service",
		note: "Use this only where egress stays open: NetworkPolicies add up, so next to a default-deny egress policy this one " +
			"would re-allow all other egress. On EKS also set the IMDSv2 hop limit to 1; on GKE use Workload Identity / the metadata server.",
		triggers: []string{"cloud.metadata."},
		snippet: func(ns string) string {
			return `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: block-instance-metadata
  namespace: ` + ns + `
spec:
  podSelector: {}
  policyTypes: ["Egress"]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32 # AWS, GCP, Azure, Oracle Cloud, DigitalOcean, Hetzner
              - 100.100.100.200/32 # Alibaba Cloud ECS
    # Without this rule the policy would also cut all IPv6 egress on
    # dual-stack and IPv6 clusters.
    - to:
        - ipBlock:
            cidr: "::/0"
            except:
              - "fd00:ec2::254/128" # AWS (Nitro, IPv6)
              - "fd20:ce::254/128" # GCP (IPv6)
`
		},
	},
	{
		id:    "rbac_review",
		title: "Find and narrow the RBAC bindings behind the ServiceAccount's permissions",
		note: "Run with your own admin credentials, with <serviceaccount> set to the pod's spec.serviceAccountName. Then remove the " +
			"verbs and resources named in each k8s.rbac finding's evidence from the bound Role/ClusterRole, or bind a narrower Role " +
			"instead. Do not edit built-in system:* roles; remove the binding to them. Read-only commands; nothing is changed.",
		triggers: []string{"k8s.rbac."},
		lang:     "sh",
		snippet: func(ns string) string {
			return `# Everything the pod's ServiceAccount may do in its namespace:
kubectl auth can-i --list -n ` + ns + ` --as=system:serviceaccount:` + ns + `:<serviceaccount>
# Bindings that grant it (the SERVICEACCOUNTS column shows namespace/name):
kubectl get rolebindings -n ` + ns + ` -o wide | grep -E '(^NAME|` + ns + `/<serviceaccount>)'
kubectl get clusterrolebindings -o wide | grep -E '(^NAME|` + ns + `/<serviceaccount>)'
`
		},
	},
	{
		id:    "kubelet_auth",
		title: "Require authentication on the kubelet",
		note: "KubeletConfiguration on every node (flags: --anonymous-auth=false --authorization-mode=Webhook --read-only-port=0). " +
			"Managed node pools set this already; a finding here usually means a self-managed or old node image.",
		triggers: []string{"network.unauth_services.kubelet", "network.unauth_services.kubelet_readonly"},
		snippet: func(string) string {
			return `apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true
authorization:
  mode: Webhook
readOnlyPort: 0
`
		},
	},
}

// BuildFixes returns the snippets the report's findings call for.
func BuildFixes(r *Report) []Fix {
	ns := fixNamespace(r.Context)
	findings := r.Findings()
	var out []Fix
	emitted := map[string]int{} // rule id -> index in out
	for _, rule := range fixRules {
		var why []string
		for _, f := range findings {
			for _, t := range rule.triggers {
				if matchPattern(f.ID, t) && !contains(why, f.ID) {
					why = append(why, f.ID)
				}
			}
		}
		if len(why) == 0 {
			continue
		}
		// Default-deny egress already blocks the metadata service, and an
		// allow-all-except-IMDS policy next to it would undo it.
		if i, ok := emitted["default_deny_egress"]; ok && rule.id == "block_instance_metadata" {
			out[i].Why = append(out[i].Why, why...)
			sort.Strings(out[i].Why)
			continue
		}
		sort.Strings(why)
		emitted[rule.id] = len(out)
		out = append(out, Fix{
			ID:       rule.id,
			Title:    rule.title,
			Why:      why,
			Note:     strings.ReplaceAll(rule.note, "NAMESPACE", ns),
			Language: fixLang(rule.lang),
			Snippet:  rule.snippet(ns),
		})
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func fixLang(l string) string {
	if l == "" {
		return "yaml"
	}
	return l
}
