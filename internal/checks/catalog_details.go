package checks

// details extends each catalog entry with the background `reachable
// explain` and docs/checks.md show: why the finding matters, how attackers
// use it, and references. Kept apart from docs so the "what it does"
// entries stay readable; DocFor merges the two. TestCatalogComplete
// requires an entry for every check.
var details = map[string]struct {
	Why, Attack string
	References  []string
}{
	"host.privileges": {
		Why: "The container boundary is only as strong as the privileges inside it. Root plus dangerous capabilities, or privileged mode, " +
			"turn many kernel interfaces (mount, modules, ptrace, raw devices) into ways out of the container.",
		Attack: "With CAP_SYS_ADMIN or privileged mode an attacker mounts the host disk or a cgroup hierarchy and runs code on the node; " +
			"CAP_SYS_PTRACE with hostPID lets them inject into host processes; a writable root filesystem lets them drop tools and persist.",
		References: []string{
			"https://kubernetes.io/docs/concepts/security/pod-security-standards/",
			"https://attack.mitre.org/techniques/T1611/",
		},
	},
	"host.runtime_socket": {
		Why: "The container runtime socket is an unauthenticated root API for the node: whoever can talk to it controls every container on it.",
		Attack: "The attacker asks the runtime to start a new privileged container with the host filesystem mounted and has root " +
			"on the node, including other pods' secrets.",
		References: []string{
			"https://kubernetes.io/docs/concepts/storage/volumes/#hostpath",
			"https://attack.mitre.org/techniques/T1611/",
		},
	},
	"host.mounts": {
		Why: "Host paths, host PID and host network namespaces remove the isolation between the pod and the node. Kubelet and runtime " +
			"directories hold the credentials of every pod on the node.",
		Attack: "Read other pods' tokens and secrets under /var/lib/kubelet, edit host files under /etc to gain node root, read logs " +
			"for credentials, signal or inspect host processes with hostPID, and reach node-local services (kubelet, etcd) with hostNetwork.",
		References: []string{
			"https://kubernetes.io/docs/concepts/storage/volumes/#hostpath",
			"https://kubernetes.io/docs/concepts/security/pod-security-standards/",
			"https://attack.mitre.org/techniques/T1611/",
		},
	},
	"host.sandbox": {
		Why: "Seccomp and AppArmor/SELinux block most of the syscalls and file accesses that kernel container escapes need. Without them, " +
			"a single kernel bug or a misconfiguration is enough to leave the container.",
		Attack: "Exploits for kernel escapes (for example via unshare/user namespaces, io_uring or keyctl) work unhindered; with " +
			"privilege escalation allowed, a setuid binary gives a non-root attacker back capabilities that were dropped.",
		References: []string{
			"https://kubernetes.io/docs/tutorials/security/seccomp/",
			"https://kubernetes.io/docs/tutorials/security/apparmor/",
		},
	},
	"host.cgroup_escape": {
		Why: "A writable cgroup v1 release_agent is a documented way to make the host kernel run a program of the attacker's choosing as root, outside the container.",
		Attack: "The attacker points release_agent at a program of their own; when a cgroup becomes empty the kernel runs it in the " +
			"host's namespaces as root (CVE-2022-0492 and the classic privileged-container escape).",
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2022-0492",
			"https://attack.mitre.org/techniques/T1611/",
		},
	},
	"host.kernel": {
		Why: "All containers on a node share its kernel. A kernel vulnerability with a public exploit can turn any foothold into root on the node.",
		Attack: "The attacker runs a public exploit for the CVE (for example Dirty Pipe overwriting read-only files, or CVE-2024-1086 " +
			"in nf_tables) to become root on the host. The match is by version only, so it must be confirmed against the distribution's fixes.",
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2022-0847",
			"https://nvd.nist.gov/vuln/detail/CVE-2022-0185",
			"https://nvd.nist.gov/vuln/detail/CVE-2023-0386",
			"https://nvd.nist.gov/vuln/detail/CVE-2024-1086",
		},
	},
	"k8s.sa_token": {
		Why: "A mounted token is a ready-made Kubernetes identity. Its value depends on the RBAC behind it (see k8s.rbac), but it is always a foothold on the API server.",
		Attack: "The attacker reads the token file and calls the API server with it, from inside the pod or — if the API server is " +
			"exposed — from anywhere, until the token expires.",
		References: []string{
			"https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/",
			"https://attack.mitre.org/techniques/T1528/",
		},
	},
	"k8s.rbac": {
		Why: "Several RBAC permissions are equivalent to cluster-admin in practice: creating pods (mount any secret, run privileged on " +
			"any node), exec, nodes/proxy, impersonate, escalate, bind, and token minting.",
		Attack: "With pods create the attacker starts a pod that mounts another ServiceAccount's token or the node filesystem; with " +
			"secrets read they dump credentials; with bind/escalate or rolebinding create they grant themselves cluster-admin.",
		References: []string{
			"https://kubernetes.io/docs/concepts/security/rbac-good-practices/",
			"https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
		},
	},
	"k8s.api_anonymous": {
		Why:    "Anything granted to system:anonymous or system:unauthenticated is available to every process that can reach the API server, without any credential.",
		Attack: "The attacker lists or reads the exposed resources directly with curl; anonymous secret access means every credential stored in the cluster.",
		References: []string{
			"https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-requests",
		},
	},
	"secrets.env": {
		Why: "Environment variables are inherited by every child process, appear in /proc/<pid>/environ, crash dumps and debug endpoints, and are easy to leak.",
		Attack: "Any code execution in the container (an RCE, a compromised dependency) reads the environment and gets the credentials, " +
			"then uses them against the cloud account, the database or the SaaS they belong to.",
		References: []string{
			"https://kubernetes.io/docs/concepts/security/secrets-good-practices/",
			"https://attack.mitre.org/techniques/T1552/",
		},
	},
	"secrets.files": {
		Why:    "Credential files left in images or mounted into containers are the first thing post-exploitation tooling searches for.",
		Attack: "The attacker reads cloud credentials, kubeconfigs, registry auth, SSH keys or .env files and moves to the systems they unlock.",
		References: []string{
			"https://attack.mitre.org/techniques/T1552/001/",
			"https://kubernetes.io/docs/concepts/security/secrets-good-practices/",
		},
	},
	"cloud.metadata": {
		Why: "The instance metadata service hands out the node's cloud credentials to anyone on the node's network, including pods, unless it is blocked or hardened.",
		Attack: "The attacker requests the instance role's temporary credentials from 169.254.169.254 and uses them from inside or " +
			"outside the cloud account (the Capital One breach pattern); IMDSv1 also falls to SSRF.",
		References: []string{
			"https://attack.mitre.org/techniques/T1552/005/",
			"https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html",
		},
	},
	"cloud.workload_identity": {
		Why: "A pod identity is a cloud principal any code in the pod can use. Its cloud permissions, not the pod's, decide what a foothold here reaches.",
		Attack: "The attacker uses the projected token or credentials endpoint exactly as the SDK would and acts with the role's " +
			"permissions: reading buckets, secrets managers or databases, or escalating through over-broad IAM.",
		References: []string{
			"https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html",
			"https://cloud.google.com/kubernetes-engine/docs/concepts/workload-identity",
			"https://attack.mitre.org/techniques/T1078/004/",
		},
	},
	"network.egress": {
		Why: "Unrestricted egress lets an attacker download tools, open a reverse shell and move data out without passing any control that would notice.",
		Attack: "The attacker fetches a payload over HTTPS, connects back to their server on an allowed port, and exfiltrates data or " +
			"credentials over HTTPS, DNS or SMTP.",
		References: []string{
			"https://kubernetes.io/docs/concepts/services-networking/network-policies/",
			"https://attack.mitre.org/techniques/T1041/",
		},
	},
	"network.unauth_services": {
		Why: "Internal services that answer without authentication trust the network. Once an attacker is inside the network, that trust is theirs.",
		Attack: "The attacker reads or changes data in the store, runs code through job/notebook/CI APIs, pulls images and their " +
			"embedded secrets, or uses admin endpoints to learn more about the cluster — all with plain HTTP or protocol clients.",
		References: []string{
			"https://kubernetes.io/docs/concepts/services-networking/network-policies/",
			"https://attack.mitre.org/techniques/T1046/",
			"https://attack.mitre.org/techniques/T1210/",
		},
	},
	"network.expect_deny": {
		Why:    "Segmentation that exists on paper but is not enforced gives a false sense of safety: the paths it should block are open to an attacker.",
		Attack: "The attacker connects directly to the database, admin interface or other namespace that the NetworkPolicy was supposed to isolate.",
		References: []string{
			"https://kubernetes.io/docs/concepts/services-networking/network-policies/",
		},
	},
}
