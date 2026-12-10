package checks

import (
	"bufio"
	"context"
	"fmt"
	"math/bits"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// ServiceAccountToken reports a mounted Kubernetes ServiceAccount token.
// What the token can actually do is checked by k8s.rbac.
type ServiceAccountToken struct{}

func (ServiceAccountToken) ID() string       { return "k8s.sa_token" }
func (ServiceAccountToken) Title() string    { return "Mounted ServiceAccount token" }
func (ServiceAccountToken) Category() string { return "kubernetes" }

func (ServiceAccountToken) Run(_ context.Context, env *check.Env) ([]check.Finding, error) {
	path := env.Path(ServiceAccountDir + "/token")
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if env.Context != nil && env.Context.InKubernetes {
				return nil, nil // in k8s with automount disabled: good
			}
			return nil, check.Skip("not running in Kubernetes")
		}
		return nil, fmt.Errorf("read token: %w", err)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, nil
	}
	ns := ""
	if env.Context != nil {
		ns = env.Context.Namespace
	}
	return []check.Finding{{
		ID:          "k8s.sa_token.mounted",
		Severity:    check.Medium,
		Title:       "ServiceAccount token is mounted into the pod",
		Impact:      "An attacker can call the Kubernetes API with this pod's ServiceAccount permissions.",
		Evidence:    fmt.Sprintf("%s/token present (namespace %q)", ServiceAccountDir, ns),
		Remediation: "Set automountServiceAccountToken: false unless the workload talks to the API; otherwise bind a minimal Role.",
	}}, nil
}

// RuntimeSocket reports container runtime sockets reachable from here.
// Access to any of them is equivalent to root on the node.
type RuntimeSocket struct{}

func (RuntimeSocket) ID() string       { return "host.runtime_socket" }
func (RuntimeSocket) Title() string    { return "Container runtime socket" }
func (RuntimeSocket) Category() string { return "host" }

var runtimeSockets = []string{
	"/var/run/docker.sock",
	"/run/docker.sock",
	"/run/containerd/containerd.sock",
	"/var/run/containerd/containerd.sock",
	"/run/k3s/containerd/containerd.sock",
	"/var/run/crio/crio.sock",
	"/run/crio/crio.sock",
	"/run/podman/podman.sock",
	// CRI endpoints also create containers (RunPodSandbox with a
	// privileged security context): cri-dockerd (Docker Engine as a CRI,
	// Mirantis), k0s and MicroK8s keep containerd elsewhere.
	"/var/run/cri-dockerd.sock",
	"/run/cri-dockerd.sock",
	"/run/k0s/containerd.sock",
	"/var/snap/microk8s/common/run/containerd.sock",
	// Docker 18.09–22.x ran its own containerd under /run/docker; nodes
	// on Kubernetes <= 1.23 expose the dockershim CRI; balena-engine is
	// Docker's API on IoT fleets.
	"/var/run/docker/containerd/containerd.sock",
	"/run/docker/containerd/containerd.sock",
	"/var/run/dockershim.sock",
	"/run/dockershim.sock",
	"/var/run/balena-engine.sock",
	"/run/balena-engine.sock",
	// LXD's API creates privileged containers with host paths attached.
	"/var/snap/lxd/common/lxd/unix.socket",
	"/var/lib/lxd/unix.socket",
	// NRI (containerd 2.0, CRI-O): a plugin adjusts every container the
	// node creates.
	"/var/run/nri/nri.sock",
	"/run/nri/nri.sock",
}

// nriImpact replaces the generic impact for the NRI socket, which does not
// start containers itself.
const nriImpact = "A Node Resource Interface plugin connected to this socket adjusts every container the node creates: it can add host " +
	"mounts, devices and OCI hooks, which run on the node as root, so the node is taken over."

func (RuntimeSocket) Run(_ context.Context, env *check.Env) ([]check.Finding, error) {
	var out []check.Finding
	// /var/run is usually a symlink to /run: report each socket once,
	// under the first path in runtimeSockets that reaches it.
	seen := map[string]bool{}
	for _, p := range append(append([]string{}, runtimeSockets...), mountedSocketCandidates(env)...) {
		fi, err := os.Stat(env.Path(p))
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSocket == 0 && !fi.Mode().IsRegular() {
			continue
		}
		key := env.Path(p)
		if real, err := filepath.EvalSymlinks(key); err == nil {
			key = real
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		// Connecting to a Unix socket needs write permission on it;
		// access(2) answers that without connecting.
		usable := "this process can connect (socket is writable)"
		if !accessWritable(env.Path(p)) {
			usable = "not writable by this process's user; the workload's own user or group may differ"
		}
		impact := "Whoever can talk to this socket can start a privileged container and take over the node."
		if path.Base(p) == "nri.sock" {
			impact = nriImpact
		}
		out = append(out, check.Finding{
			ID:          "host.runtime_socket." + slug(p),
			Severity:    check.Critical,
			Title:       "Container runtime socket is mounted",
			Impact:      impact,
			Evidence:    p + " (" + usable + ")",
			Remediation: "Remove the hostPath mount of the runtime socket; use a dedicated, isolated build service instead.",
		})
	}
	return append(out, hostBusFindings(env, seen)...), nil
}

// hostBusSockets are the node's D-Bus system bus and systemd's private
// manager socket. systemd accepts only UID 0 on its private socket and
// trusts it there; on the system bus a caller without CAP_SYS_ADMIN is
// checked by polkit, which always authorizes UID 0. So a process that is
// UID 0 in the initial user namespace can start a transient unit, i.e.
// run any command on the node as root (systemd-run). Monitoring agents
// (node-exporter's systemd collector) commonly mount them.
var hostBusSockets = []string{
	"/run/dbus/system_bus_socket",
	"/var/run/dbus/system_bus_socket",
	"/run/systemd/private",
}

// hostBusRel are the same sockets relative to a host /run mounted
// elsewhere. Only system_bus_socket is distinctive enough to match a
// bind-mounted socket file by its base name ("private" is not).
var hostBusRel = []string{"dbus/system_bus_socket", "systemd/private"}

func hostBusFindings(env *check.Env, seen map[string]bool) []check.Finding {
	cands := append([]string{}, hostBusSockets...)
	if mounts, err := ReadMountInfo(env); err == nil {
		for _, m := range mounts {
			if m.MountPoint == "/" || m.MountPoint == "" {
				continue
			}
			if path.Base(m.Root) == "system_bus_socket" {
				cands = append(cands, m.MountPoint)
				continue
			}
			for _, rel := range hostBusRel {
				cands = append(cands, path.Join(m.MountPoint, rel))
			}
		}
	}
	uid, uidKnown := procUID(env)
	_, userNS := userNamespaceRoot(env)
	root := uidKnown && uid == 0 && !userNS
	var out []check.Finding
	for _, p := range cands {
		fi, err := os.Stat(env.Path(p))
		if err != nil || (fi.Mode()&os.ModeSocket == 0 && !fi.Mode().IsRegular()) {
			continue
		}
		key := env.Path(p)
		if real, err := filepath.EvalSymlinks(key); err == nil {
			key = real
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		f := check.Finding{
			ID:          "host.runtime_socket." + slug(p),
			Severity:    check.Critical,
			Title:       "Host D-Bus / systemd socket is mounted",
			Impact:      "This process is root, and systemd trusts root peers (directly on its private socket, through polkit, which always authorizes UID 0, on the system bus): starting a transient unit (systemd-run) runs any command on the node as root.",
			Evidence:    p + " (process UID 0, initial user namespace)",
			Remediation: "Remove the hostPath mount of the D-Bus or systemd socket, or run the workload as non-root with allowPrivilegeEscalation: false and all capabilities dropped.",
		}
		if !root {
			f.Severity = check.Medium
			f.Impact = "systemd and other node services on this bus authorize by the caller's UID: as a non-root (or user-namespaced) process the attacker can list units and query node services, and becomes root on the node through it as soon as the container runs as UID 0."
			f.Evidence = p + " (process is not UID 0 in the initial user namespace)"
		}
		out = append(out, f)
	}
	return out
}

// runtimeSocketRel are socket paths relative to a runtime directory such
// as /run, used to look inside host directories mounted elsewhere.
var runtimeSocketRel = []string{
	"docker.sock",
	"containerd/containerd.sock",
	"k3s/containerd/containerd.sock",
	"crio/crio.sock",
	"podman/podman.sock",
	"cri-dockerd.sock",
	"k0s/containerd.sock",
	"containerd.sock", // MicroK8s run directory
	"docker/containerd/containerd.sock",
	"dockershim.sock",
	"balena-engine.sock",
	"nri/nri.sock",
}

// mountedSocketCandidates finds runtime sockets mounted at non-standard
// paths: a socket file bind-mounted anywhere (its host path in mountinfo
// ends in a known socket name), and host runtime directories such as /run
// mounted at e.g. /host/run.
func mountedSocketCandidates(env *check.Env) []string {
	mounts, err := ReadMountInfo(env)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range mounts {
		if m.MountPoint == "/" || m.MountPoint == "" {
			continue
		}
		base := path.Base(m.Root)
		matched := false
		for _, rel := range runtimeSocketRel {
			if base == path.Base(rel) {
				out = append(out, m.MountPoint)
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		for _, rel := range runtimeSocketRel {
			out = append(out, path.Join(m.MountPoint, rel))
		}
	}
	return out
}

// Privileges inspects UID, effective capabilities and the root mount.
type Privileges struct{}

func (Privileges) ID() string       { return "host.privileges" }
func (Privileges) Title() string    { return "Process privileges" }
func (Privileges) Category() string { return "host" }

// capability numbers from linux/capability.h
var dangerousCaps = map[int]struct {
	name string
	sev  check.Severity
}{
	1:  {"CAP_DAC_OVERRIDE", check.Low},
	2:  {"CAP_DAC_READ_SEARCH", check.High},
	12: {"CAP_NET_ADMIN", check.Medium},
	13: {"CAP_NET_RAW", check.Low},
	16: {"CAP_SYS_MODULE", check.Critical},
	17: {"CAP_SYS_RAWIO", check.High},
	19: {"CAP_SYS_PTRACE", check.High},
	21: {"CAP_SYS_ADMIN", check.Critical},
	// reboot(2) and kexec_load(2) check CAP_SYS_BOOT in the initial user
	// namespace; with hostPID the reboot hits the node itself.
	22: {"CAP_SYS_BOOT", check.Low},
	// Time namespaces do not cover CLOCK_REALTIME: setting it changes the
	// node's clock for every pod (certificate and token expiry, logs).
	25: {"CAP_SYS_TIME", check.Medium},
	// Loads or replaces AppArmor/Smack policy where securityfs is writable,
	// i.e. can lift the confinement of other containers on the node.
	33: {"CAP_MAC_ADMIN", check.Medium},
	// Reads kernel addresses (/proc/kallsyms, dmesg) despite kptr_restrict:
	// a KASLR bypass for kernel exploits.
	34: {"CAP_SYSLOG", check.Low},
	38: {"CAP_PERFMON", check.Medium},
	39: {"CAP_BPF", check.High},
}

func (Privileges) Run(_ context.Context, env *check.Env) ([]check.Finding, error) {
	status, err := readStatus(env)
	if err != nil {
		return nil, check.Skip("cannot read /proc/self/status: %v", err)
	}
	var out []check.Finding
	// In a user namespace (Kubernetes hostUsers: false, rootless runtimes)
	// UID 0 maps to an unprivileged host UID and capabilities only cover
	// resources the namespace owns.
	hostRoot, userNS := userNamespaceRoot(env)

	if uid, ok := status["Uid"]; ok {
		f := strings.Fields(uid)
		if len(f) >= 2 && f[1] == "0" {
			root := check.Finding{
				ID:          "host.privileges.root",
				Severity:    check.Medium,
				Title:       "Process runs as root (UID 0)",
				Impact:      "Container escapes and writable host mounts become much easier to abuse as root.",
				Evidence:    "effective UID 0",
				Remediation: "Set runAsNonRoot: true and a non-zero runAsUser.",
			}
			if userNS {
				root.Severity = check.Low
				root.Impact = "Root only inside a user namespace: on the node this process is unprivileged, but it still " +
					"owns everything in the container, and a kernel escape starts from the namespace's capabilities."
				root.Evidence = fmt.Sprintf("effective UID 0, host UID %d (user namespace, /proc/self/uid_map)", hostRoot)
			}
			out = append(out, root)
		}
	}

	if capHex, ok := status["CapEff"]; ok {
		capEff, err := strconv.ParseUint(strings.TrimSpace(capHex), 16, 64)
		// Outside a container a root process holds every capability by
		// design; the root finding above already covers it.
		if err == nil && env.Context != nil && env.Context.InContainer {
			fs := capabilityFindings(capEff)
			capBnd, berr := strconv.ParseUint(strings.TrimSpace(status["CapBnd"]), 16, 64)
			if berr == nil && !hasID(fs, "host.privileges.privileged") {
				fs = boundingFindings(fs, capEff, capBnd, strings.TrimSpace(status["NoNewPrivs"]) == "1")
			}
			if userNS {
				fs = inUserNamespace(fs, hostRoot)
			}
			out = append(out, fs...)
		}
	}

	if rw, ok := rootMountWritable(env); ok && rw {
		out = append(out, check.Finding{
			ID:          "host.privileges.rootfs_rw",
			Severity:    check.Low,
			Title:       "Root filesystem is writable",
			Impact:      "An attacker can drop tools and persist changes inside the container.",
			Evidence:    "/ mounted read-write",
			Remediation: "Set readOnlyRootFilesystem: true and mount emptyDir only where writes are needed.",
		})
	}
	return out, nil
}

// userNamespaceRoot reports whether this process is in a user namespace
// whose UID 0 maps to a non-root host UID. The initial namespace has the
// identity map "0 0 4294967295"; an unreadable map counts as no namespace.
func userNamespaceRoot(env *check.Env) (hostUID uint64, ok bool) {
	b, err := os.ReadFile(env.Path("/proc/self/uid_map"))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		inside, e1 := strconv.ParseUint(f[0], 10, 32)
		outside, e2 := strconv.ParseUint(f[1], 10, 32)
		count, e3 := strconv.ParseUint(f[2], 10, 33)
		if e1 != nil || e2 != nil || e3 != nil || inside != 0 || count == 0 {
			continue
		}
		return outside, outside != 0
	}
	return 0, false
}

// inUserNamespace caps capability findings at medium: in a non-initial user
// namespace they grant power over namespaced resources only (no host
// devices, modules or host mounts), but they still open kernel code paths
// that many escapes start from.
func inUserNamespace(fs []check.Finding, hostRoot uint64) []check.Finding {
	for i := range fs {
		if fs[i].Severity > check.Medium {
			fs[i].Severity = check.Medium
		}
		fs[i].Impact += fmt.Sprintf(" This process is in a user namespace (UID 0 is host UID %d): the capabilities cover "+
			"only resources the namespace owns, but they expose kernel code paths used by container-escape exploits.", hostRoot)
		fs[i].Evidence += "; user namespace"
	}
	return fs
}

func hasID(fs []check.Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}

// boundingFindings covers capabilities a non-root process does not hold
// right now but that sit in its bounding set. A privileged container run
// as a non-root user has an empty CapEff and the full bounding set: it is
// still privileged (all host devices, no seccomp/AppArmor), and without
// no_new_privs any setuid-root or file-capability binary hands the
// capabilities back.
func boundingFindings(fs []check.Finding, capEff, capBnd uint64, noNewPrivs bool) []check.Finding {
	const sysAdmin = uint64(1) << 21
	regain := "can be regained through setuid-root or file-capability binaries (no_new_privs is off)"
	if noNewPrivs {
		regain = "not usable through exec while no_new_privs is set"
	}
	if capBnd&sysAdmin != 0 && bits.OnesCount64(capBnd) >= 35 {
		return []check.Finding{{
			ID:       "host.privileges.privileged",
			Severity: check.Critical,
			Title:    "Container has the full capability set (likely privileged)",
			Impact: "A privileged container sees every host device and runs without seccomp/AppArmor confinement; " +
				"its full capability set " + regain + ", which leads to mounting the host disk and escaping to the node.",
			Evidence:    fmt.Sprintf("CapBnd=%016x, CapEff=%016x (process currently holds fewer capabilities)", capBnd, capEff),
			Remediation: "Remove privileged: true; drop ALL capabilities and add back only what is required.",
		}}
	}
	if noNewPrivs || hasID(fs, "host.privileges.capabilities") {
		return fs
	}
	var names []string
	for _, n := range sortedCapNums() {
		c := dangerousCaps[n]
		bit := uint64(1) << uint(n)
		if c.sev >= check.High && capBnd&bit != 0 && capEff&bit == 0 {
			names = append(names, c.name)
		}
	}
	if len(names) == 0 {
		return fs
	}
	return append(fs, check.Finding{
		ID:       "host.privileges.capabilities",
		Severity: check.Medium,
		Title:    "Dangerous Linux capabilities can be regained",
		Impact: "These capabilities are not effective for this non-root process, but they are in its bounding set and " +
			regain + "; an attacker who finds such a binary gets them.",
		Evidence:    strings.Join(names, ", ") + fmt.Sprintf(" in the bounding set only (CapBnd=%016x, CapEff=%016x)", capBnd, capEff),
		Remediation: "Drop the capabilities you do not need (capabilities: drop: [ALL]) and set allowPrivilegeEscalation: false.",
	})
}

func sortedCapNums() []int {
	nums := make([]int, 0, len(dangerousCaps))
	for n := range dangerousCaps {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	return nums
}

func capabilityFindings(capEff uint64) []check.Finding {
	// A default container has ~14 capabilities. CAP_SYS_ADMIN plus nearly
	// the full set (some runtimes drop one or two) means privileged.
	const sysAdmin = uint64(1) << 21
	if capEff&sysAdmin != 0 && bits.OnesCount64(capEff) >= 35 {
		return []check.Finding{{
			ID:          "host.privileges.privileged",
			Severity:    check.Critical,
			Title:       "Container has the full capability set (likely privileged)",
			Impact:      "A privileged container can mount the host disk, load kernel modules and escape to the node.",
			Evidence:    fmt.Sprintf("CapEff=%016x", capEff),
			Remediation: "Remove privileged: true; drop ALL capabilities and add back only what is required.",
		}}
	}
	var names []string
	worst := check.Info
	nums := make([]int, 0, len(dangerousCaps))
	for n := range dangerousCaps {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	for _, n := range nums {
		if capEff&(uint64(1)<<uint(n)) != 0 {
			c := dangerousCaps[n]
			names = append(names, c.name)
			if c.sev > worst {
				worst = c.sev
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return []check.Finding{{
		ID:          "host.privileges.capabilities",
		Severity:    worst,
		Title:       "Dangerous Linux capabilities are effective",
		Impact:      "These capabilities widen what an attacker can do on the node, up to a full container escape.",
		Evidence:    strings.Join(names, ", ") + fmt.Sprintf(" (CapEff=%016x)", capEff),
		Remediation: "securityContext.capabilities: drop: [ALL], then add back only what the workload needs.",
	}}
}

func readStatus(env *check.Env) (map[string]string, error) {
	f, err := os.Open(env.Path("/proc/self/status"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), ":")
		if ok {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out, s.Err()
}

func rootMountWritable(env *check.Env) (writable, ok bool) {
	f, err := os.Open(env.Path("/proc/self/mounts"))
	if err != nil {
		return false, false
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	found := false
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 4 || fields[1] != "/" {
			continue
		}
		found = true
		writable = false
		for _, opt := range strings.Split(fields[3], ",") {
			if opt == "rw" {
				writable = true
			}
		}
		// keep scanning: the last mount on / wins
	}
	return writable, found
}
