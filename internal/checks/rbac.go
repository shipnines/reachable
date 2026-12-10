package checks

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shipnines/reachable/internal/check"
)

// RBAC asks the API server what the pod's ServiceAccount may do, using a
// SelfSubjectRulesReview. It only reads the permission list; it never
// tries any of the permissions it finds.
type RBAC struct{}

func (RBAC) ID() string       { return "k8s.rbac" }
func (RBAC) Title() string    { return "ServiceAccount RBAC permissions" }
func (RBAC) Category() string { return "kubernetes" }

// ResourceRule mirrors authorization.k8s.io/v1 ResourceRule.
type ResourceRule struct {
	Verbs         []string `json:"verbs"`
	APIGroups     []string `json:"apiGroups,omitempty"`
	Resources     []string `json:"resources,omitempty"`
	ResourceNames []string `json:"resourceNames,omitempty"`
}

// RulesReview is the part of a SelfSubjectRulesReview status we use.
type RulesReview struct {
	Namespace       string
	ResourceRules   []ResourceRule
	Incomplete      bool
	EvaluationError string
}

type ssrrBody struct {
	Status struct {
		ResourceRules   []ResourceRule `json:"resourceRules"`
		Incomplete      bool           `json:"incomplete"`
		EvaluationError string         `json:"evaluationError"`
	} `json:"status"`
}

const ssrrPath = "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews"

// FetchRules posts a SelfSubjectRulesReview with the mounted token. It
// refuses to send the token unless the server certificate verifies against
// the mounted ca.crt. Returns a SkipError when the check does not apply.
func FetchRules(ctx context.Context, env *check.Env) (*RulesReview, error) {
	token, pool, err := saCredentials(env)
	if err != nil {
		return nil, err
	}

	ns := env.Context.Namespace
	if ns == "" {
		ns = "default"
	}
	payload, err := json.Marshal(map[string]any{
		"apiVersion": "authorization.k8s.io/v1",
		"kind":       "SelfSubjectRulesReview",
		"spec":       map[string]string{"namespace": ns},
	})
	if err != nil {
		return nil, err
	}

	client := apiClient(env, pool)
	rctx, cancel := context.WithTimeout(ctx, timeoutOr(env, 2))
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, "https://"+env.Context.APIServer+ssrrPath, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		// Never echo the request; the error from net/http does not contain headers.
		return nil, check.Skip("API server not reachable: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read SelfSubjectRulesReview response: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, check.Skip("API server rejected the token (401): token expired or not valid for this cluster")
	case resp.StatusCode == http.StatusForbidden:
		return nil, check.Skip("API server refused SelfSubjectRulesReview (403)")
	case resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("SelfSubjectRulesReview: unexpected status %d", resp.StatusCode)
	}
	var out ssrrBody
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode SelfSubjectRulesReview: %w", err)
	}
	return &RulesReview{
		Namespace:       ns,
		ResourceRules:   out.Status.ResourceRules,
		Incomplete:      out.Status.Incomplete,
		EvaluationError: out.Status.EvaluationError,
	}, nil
}

// saCredentials returns the mounted ServiceAccount token and the CA pool
// to verify the API server with. It returns a SkipError when the token,
// the API server address or a usable ca.crt is missing: the token is never
// sent without TLS verification.
func saCredentials(env *check.Env) (string, *x509.CertPool, error) {
	if env.NoNetwork {
		return "", nil, check.Skip("network checks disabled")
	}
	tokenBytes, err := os.ReadFile(env.Path(ServiceAccountDir + "/token"))
	if err != nil {
		return "", nil, check.Skip("no ServiceAccount token mounted")
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return "", nil, check.Skip("ServiceAccount token is empty")
	}
	if env.Context == nil || env.Context.APIServer == "" {
		return "", nil, check.Skip("API server address unknown (KUBERNETES_SERVICE_HOST not set)")
	}
	caPEM, err := os.ReadFile(env.Path(ServiceAccountDir + "/ca.crt"))
	if err != nil {
		return "", nil, check.Skip("no ca.crt next to the token; refusing to send the token without TLS verification")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return "", nil, check.Skip("ca.crt has no usable certificates; refusing to send the token without TLS verification")
	}
	return token, pool, nil
}

func apiClient(env *check.Env, pool *x509.CertPool) *http.Client {
	t := timeoutOr(env, 1)
	tr := &http.Transport{
		Proxy:                  nil, // in-cluster traffic, never via an egress proxy
		TLSClientConfig:        &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    t,
		ResponseHeaderTimeout:  t,
		MaxResponseHeaderBytes: check.MaxResponseHeaderBytes,
		DisableKeepAlives:      true,
	}
	if env.Dial != nil {
		tr.DialContext = env.Dial
	}
	return &http.Client{Transport: tr, Timeout: 2 * t, CheckRedirect: noFollow}
}

func noFollow(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func timeoutOr(env *check.Env, mult int) time.Duration {
	if env.Timeout <= 0 {
		return time.Duration(mult) * 2 * time.Second
	}
	return env.Timeout * time.Duration(mult)
}

// rbacRule describes one dangerous permission pattern.
type rbacRule struct {
	id          string
	sev         check.Severity
	title       string
	impact      string
	remediation string
	verbs       []string
	group       string
	resources   []string
	// groupResources, when set, replaces group/resources: each entry is
	// matched with its own API group.
	groupResources []groupResource
	// namedStillFull keeps the severity for rules limited by
	// resourceNames: naming the object does not narrow the risk.
	namedStillFull bool
	// verbsFor overrides verbs for a groupResources entry, by resource.
	verbsFor map[string][]string
	// also, when set, is a second permission that some rule must grant
	// too before the finding applies.
	also *rbacRule
}

type groupResource struct{ group, resource string }

const rbacGroup = "rbac.authorization.k8s.io"

var dangerousRBAC = []rbacRule{
	{
		id: "wildcard", sev: check.Critical,
		title:       "ServiceAccount has wildcard RBAC permissions",
		impact:      "A `*` verb or resource grants every current and future permission in that scope, usually enough to take over the namespace or cluster.",
		remediation: "Replace wildcard rules with the explicit verbs and resources the workload needs.",
	},
	{
		id: "pods_create", sev: check.Critical,
		title:       "ServiceAccount can create pods",
		impact:      "Creating a pod lets an attacker mount any secret or ServiceAccount in the namespace and, without Pod Security admission, run a privileged pod that takes over the node.",
		remediation: "Remove create on pods (and on workload controllers) from this ServiceAccount; enforce the restricted Pod Security Standard.",
		verbs:       []string{"create"}, group: "", resources: []string{"pods"},
	},
	{
		id: "workloads_create", sev: check.Critical,
		title:       "ServiceAccount can create or modify workload controllers",
		impact:      "Creating or patching a Deployment, DaemonSet, StatefulSet, ReplicaSet, Job or CronJob makes the controller create pods from an attacker-chosen template: the same as creating pods, including privileged pods and any ServiceAccount or Secret in the namespace.",
		remediation: "Remove create/update/patch on workload controllers from this ServiceAccount (leave deployment to CI/GitOps identities outside the workload); enforce the restricted Pod Security Standard.",
		verbs:       []string{"create", "update", "patch"},
		groupResources: []groupResource{
			{"apps", "deployments"}, {"apps", "daemonsets"}, {"apps", "statefulsets"}, {"apps", "replicasets"},
			{"batch", "jobs"}, {"batch", "cronjobs"}, {"", "replicationcontrollers"},
		},
	},
	{
		// Operators that turn a custom resource into pods with a
		// ServiceAccount named in the resource (Argo Workflows, Tekton,
		// Spark, Ray), or that apply arbitrary manifests with their own,
		// usually cluster-admin, identity (Flux, Argo CD).
		id: "operator_workloads_create", sev: check.Critical,
		title:       "ServiceAccount can run workloads through operators (Argo, Tekton, Flux, Spark, Ray)",
		impact:      "Creating or patching a Workflow, TaskRun/PipelineRun, SparkApplication or RayJob makes the operator start pods from an attacker-chosen spec and ServiceAccount; a Flux Kustomization/HelmRelease or an Argo CD Application/ApplicationSet makes the GitOps controller apply attacker-chosen manifests with its own identity, typically cluster-admin.",
		remediation: "Remove create/update/patch on these resources from the workload's ServiceAccount; restrict the operators (Argo CD AppProjects, Flux --default-service-account, a dedicated low-privilege ServiceAccount for workflows and runs).",
		verbs:       []string{"create", "update", "patch"},
		groupResources: []groupResource{
			{"argoproj.io", "workflows"}, {"argoproj.io", "cronworkflows"},
			{"argoproj.io", "applications"}, {"argoproj.io", "applicationsets"},
			{"tekton.dev", "taskruns"}, {"tekton.dev", "pipelineruns"},
			{"kustomize.toolkit.fluxcd.io", "kustomizations"}, {"helm.toolkit.fluxcd.io", "helmreleases"},
			{"sparkoperator.k8s.io", "sparkapplications"}, {"sparkoperator.k8s.io", "scheduledsparkapplications"},
			{"ray.io", "rayjobs"}, {"ray.io", "rayclusters"},
		},
	},
	{
		id: "pods_exec", sev: check.Critical,
		title:       "ServiceAccount can exec into pods",
		impact:      "pods/exec runs commands inside other pods, with their tokens, secrets and network access.",
		remediation: "Remove pods/exec from this ServiceAccount's roles.",
		verbs:       []string{"create", "get"}, group: "", resources: []string{"pods/exec"},
	},
	{
		id: "pods_attach", sev: check.Critical,
		title:       "ServiceAccount can attach to pods",
		impact:      "pods/attach connects to the main process of other pods, often giving a shell in their context.",
		remediation: "Remove pods/attach from this ServiceAccount's roles.",
		verbs:       []string{"create", "get"}, group: "", resources: []string{"pods/attach"},
	},
	{
		id: "pods_modify", sev: check.Critical,
		title:       "ServiceAccount can update or patch pods",
		impact:      "A running pod's container image is mutable: patching it restarts the container with an attacker-chosen image that runs with that pod's ServiceAccount token, mounted Secrets and network access.",
		remediation: "Remove update/patch on pods from this ServiceAccount; workloads rarely need to modify pods (labels/annotations can usually move to the owning controller or a narrowly named rule).",
		verbs:       []string{"update", "patch"}, group: "", resources: []string{"pods"},
	},
	{
		id: "pods_portforward", sev: check.High,
		title:       "ServiceAccount can port-forward to pods",
		impact:      "pods/portforward tunnels through the API server to any port of any pod in scope, bypassing NetworkPolicy: databases, admin endpoints and localhost-only listeners of other workloads become reachable.",
		remediation: "Remove pods/portforward from this ServiceAccount's roles; grant port-forward to people, not workloads.",
		verbs:       []string{"create", "get"}, group: "", resources: []string{"pods/portforward"},
	},
	{
		// The API server proxies HTTP to pods and Services from its own
		// network position; any HTTP method maps to one of these verbs.
		id: "pods_proxy", sev: check.High,
		title:       "ServiceAccount can proxy HTTP to pods and Services through the API server",
		impact:      "pods/proxy and services/proxy send HTTP requests from the API server to any pod or Service in scope, usually past NetworkPolicy: admin endpoints, metrics and internal APIs of other workloads become reachable from this pod.",
		remediation: "Remove pods/proxy and services/proxy from this ServiceAccount's roles; grant them to people, not workloads.",
		verbs:       []string{"get", "create", "update", "patch", "delete"},
		groupResources: []groupResource{
			{"", "pods/proxy"}, {"", "services/proxy"},
		},
	},
	{
		// Pod Security admission inspects pod specs, not the volumes a
		// PersistentVolumeClaim binds to.
		id: "persistentvolumes_create", sev: check.High,
		title:       "ServiceAccount can create PersistentVolumes",
		impact:      "A PersistentVolume can be a hostPath or local volume on any node; Pod Security admission does not inspect PersistentVolumes, so a pod that claims it mounts the node's filesystem (kubelet credentials, other pods' tokens) even where privileged pods and hostPath are forbidden.",
		remediation: "Remove create on persistentvolumes; only storage provisioners and cluster operators should create PVs.",
		verbs:       []string{"create"}, group: "", resources: []string{"persistentvolumes"},
	},
	{
		id: "nodes_proxy", sev: check.Critical,
		title:       "ServiceAccount can use nodes/proxy",
		impact:      "nodes/proxy reaches the kubelet API of every node, which can run commands in any pod on it.",
		remediation: "Remove nodes/proxy; monitoring agents should scrape the kubelet via a dedicated, scoped identity.",
		verbs:       []string{"get", "create"}, group: "", resources: []string{"nodes/proxy"},
	},
	{
		id: "impersonate", sev: check.Critical,
		title:       "ServiceAccount can impersonate other identities",
		impact:      "Impersonation lets the attacker act as another user, group or ServiceAccount, including cluster admins.",
		remediation: "Remove the impersonate verb from this ServiceAccount's roles.",
		verbs:       []string{"impersonate"}, group: "*any*", resources: []string{"users", "groups", "serviceaccounts", "userextras", "uids"},
	},
	{
		id: "escalate", sev: check.Critical,
		title:       "ServiceAccount can escalate roles",
		impact:      "The escalate verb lets the attacker edit a role to grant permissions they do not hold.",
		remediation: "Remove escalate on roles/clusterroles.",
		verbs:       []string{"escalate"}, group: rbacGroup, resources: []string{"roles", "clusterroles"},
	},
	{
		id: "bind", sev: check.Critical,
		title:       "ServiceAccount can bind roles",
		impact:      "The bind verb lets the attacker bind any role, including cluster-admin, to an identity they control.",
		remediation: "Remove bind on roles/clusterroles.",
		verbs:       []string{"bind"}, group: rbacGroup, resources: []string{"roles", "clusterroles"},
	},
	{
		id: "rolebindings_create", sev: check.Critical,
		title:       "ServiceAccount can create role bindings",
		impact:      "Creating (cluster)rolebindings grants any role the attacker can bind, typically up to the permissions of existing roles in scope.",
		remediation: "Remove create/update/patch on rolebindings and clusterrolebindings.",
		verbs:       []string{"create", "update", "patch"}, group: rbacGroup, resources: []string{"rolebindings", "clusterrolebindings"},
	},
	{
		id: "serviceaccount_token", sev: check.Critical,
		title:       "ServiceAccount can mint tokens for other ServiceAccounts",
		impact:      "create on serviceaccounts/token issues a fresh token for any ServiceAccount in scope, so the attacker acts with the permissions of the most privileged one (controllers, CI deployers, operators).",
		remediation: "Remove create on serviceaccounts/token, or limit it with resourceNames to the ServiceAccounts the workload must act as.",
		verbs:       []string{"create"}, group: "", resources: []string{"serviceaccounts/token"},
	},
	{
		id: "secret_token_mint", sev: check.Critical,
		title:       "ServiceAccount can mint tokens through service-account-token Secrets",
		impact:      "Creating a Secret of type kubernetes.io/service-account-token annotated with any ServiceAccount's name makes the token controller fill in a long-lived, non-expiring token for that account, which the attacker then reads: the permissions of the most privileged ServiceAccount in scope.",
		remediation: "Remove create on secrets (or get/list/watch on secrets) from this ServiceAccount; with both, limit them with resourceNames to the Secrets the workload manages.",
		verbs:       []string{"create"}, group: "", resources: []string{"secrets"},
		also: &rbacRule{
			verbs: []string{"get", "list", "watch"}, group: "", resources: []string{"secrets"},
		},
	},
	{
		id: "ephemeral_containers", sev: check.Critical,
		title:       "ServiceAccount can add ephemeral containers to pods",
		impact:      "update/patch on pods/ephemeralcontainers injects a container with an attacker-chosen image and command into a running pod, which then runs with that pod's volumes, ServiceAccount token and network (and as privileged without Pod Security admission).",
		remediation: "Remove update/patch on pods/ephemeralcontainers; grant `kubectl debug` access to people, not workloads.",
		verbs:       []string{"update", "patch"}, group: "", resources: []string{"pods/ephemeralcontainers"},
	},
	{
		id: "admission_webhooks", sev: check.Critical,
		title:       "ServiceAccount can create or modify admission webhooks",
		impact:      "A mutating webhook rewrites every matching object the API server admits, e.g. adds a privileged container or a Secret mount to new pods cluster-wide; a validating webhook sees every object, Secrets included, and can block the cluster's writes.",
		remediation: "Remove create/update/patch on mutating/validatingwebhookconfigurations; only cluster operators should manage admission webhooks.",
		verbs:       []string{"create", "update", "patch"}, group: "admissionregistration.k8s.io", resources: []string{"mutatingwebhookconfigurations", "validatingwebhookconfigurations"},
	},
	{
		// MutatingAdmissionPolicy (beta since Kubernetes 1.34) mutates
		// objects in the API server with CEL, no webhook server needed. A
		// policy does nothing until a binding selects it, so both are
		// required here; update on an already bound policy alone is not
		// reported.
		id: "admission_policies", sev: check.Critical,
		title:       "ServiceAccount can create or modify mutating admission policies and their bindings",
		impact:      "A MutatingAdmissionPolicy with a binding rewrites every matching object the API server admits, cluster-wide and without a webhook server: e.g. adds a privileged container, a hostPath or a Secret mount, or another ServiceAccount to every new pod.",
		remediation: "Remove create/update/patch on mutatingadmissionpolicies and mutatingadmissionpolicybindings; only cluster operators should manage admission policies.",
		verbs:       []string{"create", "update", "patch"}, group: "admissionregistration.k8s.io", resources: []string{"mutatingadmissionpolicies"},
		also: &rbacRule{
			verbs: []string{"create", "update", "patch"}, group: "admissionregistration.k8s.io", resources: []string{"mutatingadmissionpolicybindings"},
		},
	},
	{
		id: "csr_approve", sev: check.Critical,
		title:       "ServiceAccount can approve certificate signing requests",
		impact:      "Approving CSRs for the kube-apiserver-client signer issues a client certificate for any user and group the attacker writes into the request, including system:masters (cluster-admin that cannot be revoked short of rotating the cluster CA).",
		remediation: "Remove update/patch on certificatesigningrequests/approval and approve on signers; only cluster operators and the node-approver controller should approve CSRs.",
		verbs:       []string{"update", "patch"}, group: "certificates.k8s.io", resources: []string{"certificatesigningrequests/approval"},
		also: &rbacRule{
			verbs: []string{"approve"}, group: "certificates.k8s.io", resources: []string{"signers"},
		},
	},
	{
		// kube-proxy programs a Service from every EndpointSlice labelled
		// with its name, whoever manages the slice, so creating one adds
		// backends to any Service in scope. Endpoints are rewritten by the
		// endpoints controller for Services with a selector, so only
		// update/patch counts there (create is the legacy leader-election
		// grant). Write access to both was removed from the edit/admin
		// roles in Kubernetes 1.22 for CVE-2021-25740.
		id: "endpoints_hijack", sev: check.High,
		title:       "ServiceAccount can redirect Service traffic (Endpoints/EndpointSlices)",
		impact:      "Writing EndpointSlices (or the Endpoints of a Service) adds attacker-chosen IPs as backends of existing Services in scope, so a share of their clients' requests, credentials and tokens included, reaches the attacker; the backend IPs may also point into other namespaces or at node-local addresses (CVE-2021-25740).",
		remediation: "Remove create/update/patch on endpointslices (discovery.k8s.io) and update/patch on endpoints; only the endpoint controllers and dedicated network operators need them.",
		verbs:       []string{"create", "update", "patch"},
		groupResources: []groupResource{
			{"discovery.k8s.io", "endpointslices"}, {"", "endpoints"},
		},
		verbsFor: map[string][]string{"endpoints": {"update", "patch"}},
	},
	{
		// A RoleBinding that grants update/patch on namespaces covers the
		// namespace object itself, typically by resourceNames: [own ns],
		// so naming it does not lower the rating.
		id: "namespaces_modify", sev: check.High, namedStillFull: true,
		title:       "ServiceAccount can change namespace labels",
		impact:      "Relabelling a namespace sets pod-security.kubernetes.io/enforce: privileged, which turns Pod Security admission off there (privileged and hostPath pods become possible for anyone who can create pods in it), and adds labels that other namespaces' NetworkPolicy namespaceSelectors allow, opening their ingress to this namespace.",
		remediation: "Remove update/patch on namespaces from this ServiceAccount; namespace labels belong to cluster operators (enforce Pod Security labels with a validating admission policy if teams own namespaces).",
		verbs:       []string{"update", "patch"}, group: "", resources: []string{"namespaces"},
	},
	{
		// Policies are additive: creating one that allows everything for
		// the pod's labels is enough, deleting a default-deny works too.
		id: "networkpolicies_modify", sev: check.Medium,
		title:       "ServiceAccount can change NetworkPolicies",
		impact:      "NetworkPolicies are additive, so creating an allow-all policy (or deleting the default-deny one) lifts the namespace's ingress and egress isolation: every segmentation control reachable reports on for this namespace can be switched off from this pod.",
		remediation: "Remove create/update/patch/delete on networkpolicies (and Cilium/Calico policy resources) from this ServiceAccount; manage policies through GitOps identities outside the workload.",
		verbs:       []string{"create", "update", "patch", "delete"},
		groupResources: []groupResource{
			{"networking.k8s.io", "networkpolicies"},
			{"cilium.io", "ciliumnetworkpolicies"},
			{"crd.projectcalico.org", "networkpolicies"},
			{"projectcalico.org", "networkpolicies"},
		},
	},
	{
		// Cluster-scoped policies are evaluated before (AdminNetworkPolicy,
		// Calico tiers) or next to every namespace's own policies.
		id: "cluster_networkpolicies_modify", sev: check.High,
		title:       "ServiceAccount can change cluster-wide network policies",
		impact:      "AdminNetworkPolicy, Cilium clusterwide and Calico global policies apply to every namespace and an Allow / Pass rule there overrides namespace NetworkPolicies, so the attacker can open any pod-to-pod or egress path in the cluster (or cut traffic cluster-wide).",
		remediation: "Remove write access to adminnetworkpolicies, baselineadminnetworkpolicies, ciliumclusterwidenetworkpolicies and Calico globalnetworkpolicies; only cluster operators should hold it.",
		verbs:       []string{"create", "update", "patch", "delete"},
		groupResources: []groupResource{
			{"policy.networking.k8s.io", "adminnetworkpolicies"},
			{"policy.networking.k8s.io", "baselineadminnetworkpolicies"},
			{"cilium.io", "ciliumclusterwidenetworkpolicies"},
			{"crd.projectcalico.org", "globalnetworkpolicies"},
			{"projectcalico.org", "globalnetworkpolicies"},
		},
	},
	{
		id: "secrets_read", sev: check.High,
		title:       "ServiceAccount can read secrets",
		impact:      "Reading secrets exposes credentials of other workloads, ServiceAccount tokens and TLS keys in scope.",
		remediation: "Remove get/list/watch on secrets, or restrict it with resourceNames to the secrets the workload needs.",
		verbs:       []string{"get", "list", "watch"}, group: "", resources: []string{"secrets"},
	},
	{
		// Writing a Secret replaces what its consumers trust: TLS keys,
		// webhook and client credentials, and GitOps repository/cluster
		// Secrets (an Argo CD repository Secret's url decides which
		// manifests get applied).
		id: "secrets_write", sev: check.Medium,
		title:       "ServiceAccount can modify secrets",
		impact:      "update/patch on Secrets replaces credentials other workloads consume: a TLS key (traffic interception), client or webhook credentials, or a GitOps repository Secret whose URL then points the controller at attacker-controlled manifests.",
		remediation: "Remove update/patch on secrets, or limit it with resourceNames to the Secrets the workload owns.",
		verbs:       []string{"update", "patch"}, group: "", resources: []string{"secrets"},
	},
	{
		id: "configmaps_list", sev: check.Low,
		title:       "ServiceAccount can list configmaps",
		impact:      "ConfigMaps often hold internal endpoints and sometimes credentials that were put there by mistake.",
		remediation: "Remove list/watch on configmaps unless the workload needs it.",
		verbs:       []string{"list", "watch"}, group: "", resources: []string{"configmaps"},
	},
}

func (RBAC) Run(ctx context.Context, env *check.Env) ([]check.Finding, error) {
	review, err := FetchRules(ctx, env)
	if err != nil {
		return nil, err
	}
	return analyzeRules(review), nil
}

func analyzeRules(r *RulesReview) []check.Finding {
	var out []check.Finding
	note := ""
	if r.Incomplete {
		note = " (rule list incomplete"
		if r.EvaluationError != "" {
			note += ": " + truncate(r.EvaluationError, 200)
		}
		note += ")"
	}
	for _, d := range dangerousRBAC {
		var matched []ResourceRule
		restricted := true
		for _, rule := range r.ResourceRules {
			if !d.matches(rule) {
				continue
			}
			matched = append(matched, rule)
			if len(rule.ResourceNames) == 0 {
				restricted = false
			}
		}
		if len(matched) == 0 {
			continue
		}
		if d.also != nil {
			alsoRestricted := true
			n := len(matched)
			for _, rule := range r.ResourceRules {
				if d.also.matches(rule) {
					matched = append(matched, rule)
					if len(rule.ResourceNames) == 0 {
						alsoRestricted = false
					}
				}
			}
			if len(matched) == n {
				continue // the second permission is missing
			}
			restricted = restricted || alsoRestricted
		}
		sev := d.sev
		impact := d.impact
		if d.id == "wildcard" {
			sev = wildcardSeverity(matched)
			if sev < check.Critical {
				impact = wildcardScopedImpact
			}
		} else if restricted && sev > check.Medium && !d.namedStillFull {
			sev = check.Medium // limited to named objects
		}
		ev := make([]string, 0, len(matched))
		for _, m := range matched {
			ev = append(ev, describeRule(m))
		}
		sort.Strings(ev)
		ev = dedupe(ev)
		out = append(out, check.Finding{
			ID:          "k8s.rbac." + d.id,
			Severity:    sev,
			Title:       d.title,
			Impact:      impact,
			Evidence:    fmt.Sprintf("namespace %q: %s%s", r.Namespace, strings.Join(ev, "; "), note),
			Remediation: d.remediation,
		})
	}
	return out
}

// wildcardScopedImpact replaces the wildcard impact when the wildcards
// cover none of the critical permissions (e.g. `*` verbs on leases or
// events, a common leader-election grant).
const wildcardScopedImpact = "A `*` verb or resource grants every current and future permission on the resources it covers. " +
	"None of them is a critical permission today (those are reported separately), but verbs and resources added to the group later are granted automatically."

// wildcardSeverity rates wildcard rules by what they cover: the highest
// severity of the specific dangerous permissions each rule also matches
// (capped at medium for rules limited by resourceNames), low when it
// covers none. `*` on leases is hygiene; `*` on `*` is cluster admin.
func wildcardSeverity(rules []ResourceRule) check.Severity {
	sev := check.Low
	for _, rule := range rules {
		for _, d := range dangerousRBAC {
			if d.id == "wildcard" || !d.matches(rule) || (d.also != nil && !d.also.matches(rule)) {
				continue
			}
			s := d.sev
			if len(rule.ResourceNames) > 0 && s > check.Medium && !d.namedStillFull {
				s = check.Medium
			}
			if s > sev {
				sev = s
			}
		}
	}
	return sev
}

func (d rbacRule) matches(rule ResourceRule) bool {
	if d.id == "wildcard" {
		return contains(rule.Verbs, "*") || contains(rule.Resources, "*")
	}
	if len(d.groupResources) > 0 {
		for _, gr := range d.groupResources {
			verbs := d.verbs
			if v, ok := d.verbsFor[gr.resource]; ok {
				verbs = v
			}
			if !anyVerb(rule.Verbs, verbs) {
				continue
			}
			// See below: a create-only rule with resourceNames grants nothing.
			if len(rule.ResourceNames) > 0 && !strings.Contains(gr.resource, "/") && onlyCreate(rule.Verbs, verbs) {
				continue
			}
			if (contains(rule.APIGroups, "*") || contains(rule.APIGroups, gr.group)) && resourceMatches(rule.Resources, gr.resource) {
				return true
			}
		}
		return false
	}
	if !anyVerb(rule.Verbs, d.verbs) {
		return false
	}
	// RBAC cannot restrict create of an object by name (the name is not
	// known when the request is authorized), so a create-only rule with
	// resourceNames grants nothing. Subresources (pods/exec,
	// serviceaccounts/token) are created on a named parent and do honour it.
	if len(rule.ResourceNames) > 0 && !d.hasSubresource() && onlyCreate(rule.Verbs, d.verbs) {
		return false
	}
	if d.group != "*any*" && !contains(rule.APIGroups, "*") && !contains(rule.APIGroups, d.group) {
		return false
	}
	for _, res := range d.resources {
		if resourceMatches(rule.Resources, res) {
			return true
		}
	}
	return false
}

func (d rbacRule) hasSubresource() bool {
	for _, r := range d.resources {
		if strings.Contains(r, "/") {
			return true
		}
	}
	for _, gr := range d.groupResources {
		if strings.Contains(gr.resource, "/") {
			return true
		}
	}
	return false
}

// onlyCreate reports whether "create" is the only verb in want that have
// grants.
func onlyCreate(have, want []string) bool {
	for _, w := range want {
		if w != "create" && (contains(have, "*") || contains(have, w)) {
			return false
		}
	}
	return true
}

func anyVerb(have, want []string) bool {
	if contains(have, "*") {
		return true
	}
	for _, w := range want {
		if contains(have, w) {
			return true
		}
	}
	return false
}

// resourceMatches follows RBAC semantics: "*" matches everything,
// "pods/*" matches every pods subresource and "*/exec" matches the exec
// subresource of every resource.
func resourceMatches(ruleResources []string, want string) bool {
	base, sub, hasSub := strings.Cut(want, "/")
	for _, r := range ruleResources {
		switch {
		case r == "*" || r == want:
			return true
		case hasSub && r == base+"/*":
			return true
		case hasSub && r == "*/"+sub:
			return true
		}
	}
	return false
}

func describeRule(r ResourceRule) string {
	groups := make([]string, len(r.APIGroups))
	for i, g := range r.APIGroups {
		if g == "" {
			g = "core"
		}
		groups[i] = g
	}
	s := fmt.Sprintf("verbs [%s] on [%s] in groups [%s]", strings.Join(r.Verbs, ","), strings.Join(r.Resources, ","), strings.Join(groups, ","))
	if len(r.ResourceNames) > 0 {
		s += fmt.Sprintf(" limited to names [%s]", strings.Join(r.ResourceNames, ","))
	}
	return s
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func dedupe(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// truncate makes s safe for one-line evidence: control characters
// (newlines, terminal escapes) and invalid UTF-8 from remote replies are
// dropped, and the result is cut to at most n bytes on a rune boundary.
func truncate(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
