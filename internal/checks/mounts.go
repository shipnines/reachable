package checks

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// HostMounts looks for host paths, writable kernel interfaces, block
// devices and host namespaces that make a container escape easy.
type HostMounts struct{}

func (HostMounts) ID() string       { return "host.mounts" }
func (HostMounts) Title() string    { return "Host mounts and namespaces" }
func (HostMounts) Category() string { return "host" }

// MountInfo is one line of /proc/self/mountinfo.
type MountInfo struct {
	Device     string // major:minor of the filesystem
	Root       string // path inside the source filesystem (host path for bind mounts)
	MountPoint string
	Options    []string
	FSType     string
	Source     string
	// SuperOptions are the filesystem's own options (after " - "), e.g.
	// "rw,memory" for a cgroup v1 hierarchy.
	SuperOptions []string
}

// ReadOnly reports whether the mount is read-only.
func (m MountInfo) ReadOnly() bool { return contains(m.Options, "ro") }

type sensitiveHostPath struct {
	path   string
	sev    check.Severity
	impact string
}

// Ordered most specific first: the first match wins. For a mounted parent
// directory (/var/lib), ties in severity go to the earlier entry.
var sensitiveHostPaths = []sensitiveHostPath{
	{"/var/lib/kubelet", check.Critical, "Holds the kubelet's credentials and every pod's volumes, including other pods' Secrets and tokens."},
	{"/etc/kubernetes", check.Critical, "Kubeconfigs and cluster PKI live here: an attacker can act as the kubelet or an admin."},
	{"/etc/rancher", check.Critical, "k3s/RKE2 configuration: k3s.yaml / rke2.yaml is a cluster-admin kubeconfig, and config.yaml carries the cluster join token."},
	{"/var/lib/rancher", check.Critical, "k3s/RKE2 data: the server join token, cluster PKI, kubelet credentials and, on servers, the cluster datastore with every Secret."},
	{"/var/lib/etcd", check.Critical, "etcd's data directory: every Kubernetes object, including every Secret (unencrypted unless encryption at rest is configured)."},
	{"/var/snap/microk8s", check.Critical, "MicroK8s state: the admin kubeconfig (credentials/client.config), cluster PKI and tokens, and the cluster datastore."},
	{"/var/lib/k0s", check.Critical, "k0s state: the admin kubeconfig (pki/admin.conf), cluster PKI and, on controllers, the cluster datastore."},
	{"/srv/kubernetes", check.High, "Cluster certificates, keys and tokens that kops and older GCE setups install on nodes and control planes."},
	{"/var/lib/docker", check.High, "Container images, layers and runtime state of every container on the node."},
	{"/var/lib/containerd", check.High, "Container images, snapshots and runtime state of every container on the node."},
	{"/var/lib/containers", check.High, "CRI-O and Podman storage: images, layers and runtime state of every container on the node."},
	{"/var/run", check.High, "Runtime sockets (docker, containerd, kubelet) live here; talking to them means controlling the node."},
	{"/run", check.High, "Runtime sockets (docker, containerd, kubelet) live here; talking to them means controlling the node."},
	{"/var/log", check.High, "Logs of every pod on the node; combined with symlinks in a writable mount it is a known path to read arbitrary host files."},
	{"/etc", check.High, "Host configuration including /etc/shadow and SSH keys; writable means persistence and privilege escalation on the node."},
	{"/root", check.High, "The node's root home: SSH keys, shell history, cloud CLI credentials."},
	{"/home", check.High, "User home directories on the node: SSH keys and credentials."},
	{"/proc", check.Critical, "The host's /proc exposes every process's environment and memory and kernel tunables."},
	{"/sys", check.High, "Host /sys exposes kernel and device interfaces that can be abused for escapes."},
	{"/dev", check.High, "Host devices, including raw disks that can be mounted to read the whole node."},
	{"/boot", check.High, "Kernel and bootloader of the node; writable means persistence below the OS."},
}

// Bind mounts that every container gets and that are not interesting.
var benignMountPoints = map[string]bool{
	"/etc/hosts": true, "/etc/hostname": true, "/etc/resolv.conf": true,
	"/dev/termination-log": true, "/run/.containerenv": true,
}

var benignRootPrefixes = []string{
	"/var/lib/kubelet/pods/", // pod volumes: emptyDir, projected, etc.
	"/var/lib/docker/containers/",
	"/var/lib/containers/storage/overlay-containers/", // CRI-O/Podman container userdata
	"/var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/",
	"/run/containerd/io.containerd.runtime.v2.task/",
	"/var/run/containerd/io.containerd.runtime.v2.task/",
	"/var/lib/rancher/k3s/agent/containerd/",
	"/var/lib/rancher/rke2/agent/containerd/",
	// k3s local-path-provisioner default: PersistentVolume data, not node state.
	"/var/lib/rancher/k3s/storage/",
}

// Named volumes of Docker and Podman are data volumes, not runtime state:
// <prefix><name>/_data.
var volumeRootPrefixes = []string{
	"/var/lib/docker/volumes/",
	"/var/lib/containers/storage/volumes/",
}

func isNamedVolume(root string) bool {
	for _, p := range volumeRootPrefixes {
		if rest, ok := strings.CutPrefix(root, p); ok {
			name, sub, _ := strings.Cut(rest, "/")
			if name != "" && (sub == "_data" || strings.HasPrefix(sub, "_data/")) {
				return true
			}
		}
	}
	return false
}

// Filesystems that can carry a hostPath bind mount.
var diskFSTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"vfat": true, "f2fs": true, "overlay": false, "tmpfs": false,
}

func (HostMounts) Run(_ context.Context, env *check.Env) ([]check.Finding, error) {
	if env.Context == nil || !env.Context.InContainer {
		// On a VM or bare host, its own disks, devices and PID 1 are expected.
		return nil, check.Skip("not running in a container")
	}
	mounts, err := ReadMountInfo(env)
	if err != nil {
		return nil, check.Skip("cannot read /proc/self/mountinfo: %v", err)
	}
	var out []check.Finding
	out = append(out, hostPathFindings(env, mounts)...)
	out = append(out, kernelInterfaceFindings(mounts, env.Context != nil && env.Context.InContainer)...)
	if f := blockDeviceFinding(env); f != nil {
		out = append(out, *f)
	}
	if DetectHostPID(env) {
		out = append(out, check.Finding{
			ID:          "host.mounts.host_pid",
			Severity:    check.High,
			Title:       "Container shares the host PID namespace (hostPID)",
			Impact:      "Every process on the node is visible; with ptrace or root an attacker can read their environment and memory or inject into them.",
			Evidence:    "PID 1 / kthreadd of the host visible in /proc",
			Remediation: "Remove hostPID: true from the pod spec.",
		})
	}
	if ifaces, ok := DetectHostNetwork(env); ok {
		out = append(out, check.Finding{
			ID:          "host.mounts.host_network",
			Severity:    check.High,
			Title:       "Container shares the host network namespace (hostNetwork)",
			Impact:      "Node-local services on 127.0.0.1 (kubelet, etcd, metrics) are reachable and NetworkPolicies do not apply to this pod.",
			Evidence:    "node interfaces visible: " + strings.Join(ifaces, ", "),
			Remediation: "Remove hostNetwork: true unless the workload is a node agent that needs it.",
		})
	}
	return out, nil
}

// ReadMountInfo parses /proc/self/mountinfo.
func ReadMountInfo(env *check.Env) ([]MountInfo, error) {
	f, err := os.Open(env.Path("/proc/self/mountinfo"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []MountInfo
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64<<10), 1<<20)
	for s.Scan() {
		if m, ok := parseMountInfoLine(s.Text()); ok {
			out = append(out, m)
		}
	}
	return out, s.Err()
}

func parseMountInfoLine(line string) (MountInfo, bool) {
	pre, post, ok := strings.Cut(line, " - ")
	if !ok {
		return MountInfo{}, false
	}
	a := strings.Fields(pre)
	b := strings.Fields(post)
	if len(a) < 6 || len(b) < 2 {
		return MountInfo{}, false
	}
	m := MountInfo{
		Device:     a[2],
		Root:       unescapeMount(a[3]),
		MountPoint: unescapeMount(a[4]),
		Options:    strings.Split(a[5], ","),
		FSType:     b[0],
		Source:     b[1],
	}
	if len(b) >= 3 {
		m.SuperOptions = strings.Split(b[2], ",")
	}
	return m, true
}

// unescapeMount decodes the octal escapes the kernel uses for spaces etc.
func unescapeMount(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

// nodeDevices returns the devices whose filesystem shows node paths
// (kubelet or runtime directories, other hostPaths) at its root: the
// node's root filesystem.
func nodeDevices(env *check.Env, mounts []MountInfo) map[string]bool {
	devs := map[string]bool{}
	for _, m := range mounts {
		if !diskFSTypes[m.FSType] || m.Device == "" || m.Root == "/" {
			continue
		}
		if hasAnyPrefix(m.Root, benignRootPrefixes) || hasAnyPrefix(m.Root, volumeRootPrefixes) {
			devs[m.Device] = true
			continue
		}
		if _, ok := matchSensitive(env, m); ok {
			devs[m.Device] = true
		}
	}
	return devs
}

// matchSensitive maps a bind mount's host root to a sensitive node path:
// the root itself or a directory under one (/var/lib/kubelet/x), or a
// parent of one (/var, /var/lib) whose sensitive subdirectory exists under
// the mount point (stat only). For a parent, the most severe existing path
// wins, earlier entries first.
func matchSensitive(env *check.Env, m MountInfo) (sensitiveHostPath, bool) {
	for _, sp := range sensitiveHostPaths {
		if m.Root == sp.path || strings.HasPrefix(m.Root, sp.path+"/") {
			return sp, true
		}
	}
	if m.Root == "/" || env == nil {
		return sensitiveHostPath{}, false
	}
	var best sensitiveHostPath
	found := false
	for _, sp := range sensitiveHostPaths {
		rest, ok := strings.CutPrefix(sp.path, m.Root+"/")
		if !ok || (found && sp.sev <= best.sev) {
			continue
		}
		fi, err := os.Stat(env.Path(strings.TrimSuffix(m.MountPoint, "/") + "/" + rest))
		if err != nil || !fi.IsDir() {
			continue
		}
		best, found = sp, true
	}
	return best, found
}

// looksLikeOSRoot reports whether a mount point holds the etc and usr
// directories of an operating system root. Stat only; nothing is read.
func looksLikeOSRoot(env *check.Env, mountPoint string) bool {
	for _, d := range []string{"etc", "usr"} {
		fi, err := os.Stat(env.Path(strings.TrimSuffix(mountPoint, "/") + "/" + d))
		if err != nil || !fi.IsDir() {
			return false
		}
	}
	return true
}

// Files every container gets bind-mounted from a runtime directory on the
// node, and where that directory is on the host by default.
var runtimeFileSources = []struct{ mountPoint, marker, hostBase string }{
	{"/etc/hosts", "/pods/", "/var/lib/kubelet"},
	{"/dev/termination-log", "/pods/", "/var/lib/kubelet"},
	{"/etc/hosts", "/containers/", "/var/lib/docker"},
	{"/etc/hostname", "/containers/", "/var/lib/docker"},
	{"/etc/resolv.conf", "/containers/", "/var/lib/docker"},
}

// hostRoots rewrites mount roots to host paths. mountinfo's root is relative
// to the filesystem, so when /var (Talos) or the kubelet directory (a data
// disk) is its own partition, hostPath /var/lib/kubelet shows as /lib/kubelet
// or /. The container's own /etc/hosts, bind-mounted from
// <kubelet dir>/pods/<uid>/etc-hosts, shows where that filesystem sits; it is
// trusted only when it matches the default directory. Devices without such a
// mount, or with conflicting answers, keep their roots.
func hostRoots(mounts []MountInfo) []MountInfo {
	offsets := map[string]string{}
	conflict := map[string]bool{}
	for _, m := range mounts {
		if !diskFSTypes[m.FSType] || m.Device == "" {
			continue
		}
		for _, src := range runtimeFileSources {
			if m.MountPoint != src.mountPoint {
				continue
			}
			i := strings.Index(m.Root, src.marker)
			if i < 0 {
				continue
			}
			prefix := m.Root[:i] // the runtime directory, as seen on its filesystem
			if !strings.HasSuffix(src.hostBase, prefix) {
				continue
			}
			off := strings.TrimSuffix(src.hostBase, prefix)
			if prev, ok := offsets[m.Device]; ok && prev != off {
				conflict[m.Device] = true
			}
			offsets[m.Device] = off
			break
		}
	}
	out := make([]MountInfo, len(mounts))
	copy(out, mounts)
	for i, m := range out {
		off := offsets[m.Device]
		if off == "" || conflict[m.Device] || !diskFSTypes[m.FSType] {
			continue
		}
		if m.Root == "/" {
			out[i].Root = off
		} else {
			out[i].Root = off + m.Root
		}
	}
	return out
}

func hostPathFindings(env *check.Env, mounts []MountInfo) []check.Finding {
	mounts = hostRoots(mounts)
	nodeDevs := nodeDevices(env, mounts)
	type hit struct {
		m    MountInfo
		sp   sensitiveHostPath
		key  string
		host string // host path shown in title and evidence
	}
	var hits []hit
	for _, m := range mounts {
		if sp, ok := pseudoHostFS(m); ok {
			hits = append(hits, hit{m, sp, slug(sp.path), sp.path})
			continue
		}
		if m.FSType == "overlay" && m.Root == "/" && m.MountPoint != "/" &&
			!benignMountPoints[m.MountPoint] && looksLikeOSRoot(env, m.MountPoint) {
			// The node's root is itself an overlay: kind, k3d and minikube
			// nodes run in containers, Docker Desktop's engine runs in one
			// in its VM. Our own root is the overlay at "/".
			hits = append(hits, hit{m, sensitiveHostPath{"/", check.Critical,
				"The node's entire filesystem is mounted: kubelet credentials, other pods' secrets, SSH keys, everything."}, "root", "/"})
			continue
		}
		if benignMountPoints[m.MountPoint] || !diskFSTypes[m.FSType] {
			continue
		}
		if hasAnyPrefix(m.Root, benignRootPrefixes) || isNamedVolume(m.Root) {
			continue
		}
		if m.Root == "/" {
			// The whole host filesystem bind-mounted in, or a whole disk.
			if m.MountPoint == "/" {
				continue // our own root on a plain disk filesystem (VMs)
			}
			if !nodeDevs[m.Device] && !looksLikeOSRoot(env, m.MountPoint) {
				// A PersistentVolume on its own block device (EBS, PD,
				// Azure Disk CSI) also shows root "/": a data volume.
				continue
			}
			hits = append(hits, hit{m, sensitiveHostPath{"/", check.Critical,
				"The node's entire filesystem is mounted: kubelet credentials, other pods' secrets, SSH keys, everything."}, "root", "/"})
			continue
		}
		if sp, ok := matchSensitive(env, m); ok {
			if !strings.HasPrefix(m.Root+"/", sp.path+"/") {
				// A parent directory: say what it brings along.
				sp.impact = "Includes the host's " + sp.path + ". " + sp.impact
			}
			hits = append(hits, hit{m, sp, slug(sp.path), m.Root})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].sp.sev > hits[j].sp.sev })

	// A recursive bind of the host's / (docker -v /:/host, hostPath "/")
	// brings every host submount with it: /host/proc, /host/sys, ...
	// Report those inside the host-root finding instead of one each.
	var rootPoints []string
	for _, h := range hits {
		if h.key == "root" {
			rootPoints = append(rootPoints, h.m.MountPoint)
		}
	}
	under := func(mp string) (string, bool) {
		for _, rp := range rootPoints {
			if strings.HasPrefix(mp, strings.TrimSuffix(rp, "/")+"/") {
				return rp, true
			}
		}
		return "", false
	}
	included := map[string][]string{}
	var alsoRoot []string

	seen := map[string]bool{}
	var out []check.Finding
	for _, h := range hits {
		// A single runtime socket file is reported by host.runtime_socket.
		if contains(runtimeSockets, h.m.Root) {
			continue
		}
		if h.key != "root" {
			if rp, ok := under(h.m.MountPoint); ok {
				included[rp] = append(included[rp], h.host)
				continue
			}
		}
		id := "host.mounts.hostpath_" + h.key
		if seen[id] {
			if h.key == "root" {
				alsoRoot = append(alsoRoot, h.m.MountPoint)
			}
			continue
		}
		seen[id] = true
		mode := "read-write"
		if h.m.ReadOnly() {
			mode = "read-only"
		}
		out = append(out, check.Finding{
			ID:          id,
			Severity:    h.sp.sev,
			Title:       fmt.Sprintf("Host path %s is mounted into the container", h.host),
			Impact:      h.sp.impact,
			Evidence:    fmt.Sprintf("host %s -> %s (%s, %s)", h.host, h.m.MountPoint, h.m.FSType, mode),
			Remediation: "Remove the hostPath volume, or narrow it to the exact file the workload needs and mount it readOnly.",
		})
	}
	for i := range out {
		if out[i].ID != "host.mounts.hostpath_root" {
			continue
		}
		// There is one host-root finding; submounts under any of its
		// mount points belong to it.
		var paths []string
		for _, ps := range included {
			paths = append(paths, ps...)
		}
		if len(alsoRoot) > 0 {
			sort.Strings(alsoRoot)
			out[i].Evidence += "; also mounted at " + strings.Join(dedupe(alsoRoot), ", ")
		}
		if len(paths) > 0 {
			sort.Strings(paths)
			out[i].Evidence += "; includes host " + strings.Join(dedupe(paths), ", ")
		}
	}
	return out
}

// pseudoHostFS recognises hostPath mounts of the host's /proc, /sys and
// /dev. They are not disk filesystems, so mountinfo shows only the
// filesystem type with root "/": a procfs or sysfs mounted somewhere other
// than its usual place, or a whole devtmpfs (containers get a tmpfs /dev),
// is the host's. Single device nodes bind-mounted from devtmpfs (rootless
// and user-namespace runtimes do this for /dev/null etc.) do not count.
func pseudoHostFS(m MountInfo) (sensitiveHostPath, bool) {
	var want string
	switch {
	case m.FSType == "proc" && m.MountPoint != "/proc" && !strings.HasPrefix(m.MountPoint, "/proc/"):
		want = "/proc"
	case m.FSType == "sysfs" && m.MountPoint != "/sys" && !strings.HasPrefix(m.MountPoint, "/sys/"):
		want = "/sys"
	case m.FSType == "devtmpfs" && m.Root == "/":
		want = "/dev"
	default:
		return sensitiveHostPath{}, false
	}
	for _, sp := range sensitiveHostPaths {
		if sp.path == want {
			return sp, true
		}
	}
	return sensitiveHostPath{}, false
}

// kernelInterfaceFindings flags writable /proc/sys and /sys. Runtimes mount
// both read-only by default; in a privileged container /proc/sys is not
// separately mounted at all, so a rw /proc without a /proc/sys mount inside
// a container means /proc/sys is writable.
func kernelInterfaceFindings(mounts []MountInfo, inContainer bool) []check.Finding {
	var out []check.Finding
	procSysMounted, procSysRW, procRW := false, false, false
	for _, m := range mounts {
		switch {
		case m.MountPoint == "/proc/sys":
			procSysMounted = true
			procSysRW = !m.ReadOnly()
		case m.MountPoint == "/proc" && m.FSType == "proc":
			procRW = !m.ReadOnly()
		case m.MountPoint == "/sys" && m.FSType == "sysfs" && !m.ReadOnly() && inContainer:
			out = append(out, check.Finding{
				ID:          "host.mounts.sys_rw",
				Severity:    check.High,
				Title:       "/sys is writable",
				Impact:      "Writable sysfs exposes kernel and device controls (cgroups release_agent, uevent helpers) used in container escapes.",
				Evidence:    "/sys mounted rw",
				Remediation: "Do not run privileged; keep the runtime default that mounts /sys read-only.",
			})
		}
	}
	if procSysRW || (inContainer && !procSysMounted && procRW) {
		out = append(out, check.Finding{
			ID:          "host.mounts.proc_sys_rw",
			Severity:    check.High,
			Title:       "/proc/sys is writable",
			Impact:      "Writable kernel tunables (e.g. core_pattern) are a classic route to code execution on the node.",
			Evidence:    "/proc/sys is not mounted read-only",
			Remediation: "Do not run privileged; keep the runtime default that mounts /proc/sys read-only.",
		})
	}
	return out
}

func blockDeviceFinding(env *check.Env) *check.Finding {
	entries, err := os.ReadDir(env.Path("/dev"))
	if err != nil {
		return nil
	}
	var devs []string
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		mode := info.Mode()
		if mode&os.ModeDevice != 0 && mode&os.ModeCharDevice == 0 && !strings.HasPrefix(e.Name(), "loop") {
			devs = append(devs, e.Name())
		}
	}
	if len(devs) == 0 {
		return nil
	}
	sort.Strings(devs)
	return &check.Finding{
		ID:          "host.mounts.block_devices",
		Severity:    check.High,
		Title:       "Host block devices are visible in /dev",
		Impact:      "With enough privileges an attacker can mount the node's disk and read or modify everything on it.",
		Evidence:    "/dev: " + strings.Join(devs, ", "),
		Remediation: "Do not run privileged and do not mount /dev from the host.",
	}
}

// DetectHostPID reports whether the host PID namespace is shared: the
// kernel thread kthreadd (PID 2) or an init system as PID 1 is visible.
func DetectHostPID(env *check.Env) bool {
	if b, err := os.ReadFile(env.Path("/proc/2/comm")); err == nil && strings.TrimSpace(string(b)) == "kthreadd" {
		return true
	}
	b, err := os.ReadFile(env.Path("/proc/1/cmdline"))
	if err != nil {
		return false
	}
	argv0 := strings.SplitN(string(b), "\x00", 2)[0]
	base := argv0[strings.LastIndex(argv0, "/")+1:]
	if base != "systemd" && !(base == "init" && strings.HasPrefix(argv0, "/sbin/")) {
		return false
	}
	// System containers (LXD/LXC, sysbox, podman --systemd) run their own
	// systemd as PID 1. That PID 1 shares our mount namespace; the node's
	// init, seen through hostPID, does not. When the links cannot be read
	// (PID 1 belongs to another user), keep the init-system verdict.
	self, err1 := os.Readlink(env.Path("/proc/self/ns/mnt"))
	one, err2 := os.Readlink(env.Path("/proc/1/ns/mnt"))
	if err1 == nil && err2 == nil && self == one {
		return false
	}
	return true
}

var nodeIfacePrefixes = []string{"cni", "cbr", "azure", "docker", "flannel", "cali", "vxlan.calico", "cilium_", "kube-ipvs", "tunl", "weave", "kube-bridge", "virbr", "ens", "enp", "eno"}

// Host-side ends of pod veth pairs named by managed CNIs: Cilium (lxc),
// EKS VPC CNI (eni), Azure CNI (azv), GKE (gke). They exist only in the
// node's namespace, never inside a pod.
var podVethPrefixes = []string{"lxc", "eni", "azv", "gke"}

// The kernel creates these fallback tunnel devices in every new network
// namespace once the tunnel module is loaded (Calico IPIP loads ipip, so
// every pod shows tunl0), so they say nothing about the namespace.
var fallbackTunnels = map[string]bool{
	"tunl0": true, "gre0": true, "gretap0": true, "erspan0": true, "sit0": true,
	"ip6tnl0": true, "ip6gre0": true, "ip_vti0": true, "ip6_vti0": true,
}

// DetectHostNetwork reports whether the host network namespace is shared,
// judged by node-only interfaces (CNI bridges, overlay devices, many veths).
func DetectHostNetwork(env *check.Env) ([]string, bool) {
	inK8s := env.Getenv("KUBERNETES_SERVICE_HOST") != ""
	if env.Context != nil && env.Context.InKubernetes {
		inK8s = true
	}
	return detectHostNetwork(env, inK8s)
}

func detectHostNetwork(env *check.Env, inKubernetes bool) ([]string, bool) {
	f, err := os.Open(env.Path("/proc/net/dev"))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	var node []string
	veths, podVeths := 0, 0
	s := bufio.NewScanner(f)
	for s.Scan() {
		name, _, ok := strings.Cut(strings.TrimSpace(s.Text()), ":")
		if !ok || strings.Contains(name, "|") || fallbackTunnels[name] {
			continue // header lines, per-namespace fallback devices
		}
		switch {
		case hasAnyPrefix(name, podVethPrefixes):
			podVeths++
		case strings.HasPrefix(name, "veth"):
			veths++
		case hasAnyPrefix(name, nodeIfacePrefixes):
			node = append(node, name)
		}
	}
	// Only a CNI bridge, overlay or pod veth shows a Kubernetes node; a
	// docker0 bridge with veths in a pod is a Docker-in-Docker sidecar
	// (CI runners) sharing the pod's namespace, not the node's.
	cni, docker := false, false
	for _, n := range node {
		switch {
		case strings.HasPrefix(n, "docker"):
			docker = true
		case !hasAnyPrefix(n, []string{"ens", "enp", "eno"}):
			cni = true
		}
	}
	// Managed-CNI host veth names never exist inside a pod: one is enough.
	// Plain veths need two (one could be a pod's own nested container).
	all := veths + podVeths
	if all >= 2 || podVeths > 0 {
		node = append(node, fmt.Sprintf("%d veth interfaces", all))
	}
	if podVeths > 0 {
		cni = true
	}
	if inKubernetes && docker && !cni {
		return node, false
	}
	return node, len(node) > 0 && (all >= 2 || cni || docker)
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
