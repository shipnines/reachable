package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// A pod with typical k8s bind mounts plus a dangerous hostPath of the kubelet dir.
const mountinfoRisky = `2301 2200 0:310 / / rw,relatime master:900 - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
2302 2301 0:315 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
2303 2302 0:315 /sys /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc rw
2304 2301 0:316 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
2310 2301 259:1 /var/lib/kubelet/pods/abc/etc-hosts /etc/hosts rw,relatime - ext4 /dev/nvme0n1p1 rw
2311 2301 259:1 /var/lib/kubelet/pods/abc/containers/app/123 /dev/termination-log rw,relatime - ext4 /dev/nvme0n1p1 rw
2312 2301 259:1 /var/lib/kubelet/pods/abc/volumes/kubernetes.io~empty-dir/cache /cache rw,relatime - ext4 /dev/nvme0n1p1 rw
2313 2301 0:300 / /var/run/secrets/kubernetes.io/serviceaccount ro,relatime - tmpfs tmpfs rw
2314 2301 259:1 /var/lib/kubelet /host/kubelet rw,relatime - ext4 /dev/nvme0n1p1 rw
2315 2301 259:1 /var/log /host/log ro,relatime - ext4 /dev/nvme0n1p1 rw
2316 2301 259:1 /var/log/pods /host/podlogs ro,relatime - ext4 /dev/nvme0n1p1 rw
2317 2301 259:1 /my\040data /data rw,relatime - xfs /dev/sdb rw
`

const mountinfoPrivileged = `100 90 0:50 / / rw,relatime - overlay overlay rw
101 100 0:51 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
102 100 0:52 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw
103 100 8:1 / /host rw,relatime - ext4 /dev/sda1 rw
`

const mountinfoHardened = `100 90 0:50 / / ro,relatime - overlay overlay rw
101 100 0:51 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
102 101 0:51 /sys /proc/sys ro,relatime - proc proc rw
103 100 0:52 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
104 100 8:1 /var/lib/kubelet/pods/x/etc-hosts /etc/hosts rw,relatime - ext4 /dev/sda1 rw
`

// hostPath mounts of /proc, /sys and /dev show up only as their filesystem
// type, with root "/".
const mountinfoPseudoHostPaths = `100 90 0:50 / / rw,relatime - overlay overlay rw
101 100 0:51 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
102 101 0:51 /sys /proc/sys ro,relatime - proc proc rw
103 100 0:52 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
104 100 0:53 / /dev rw,nosuid - tmpfs tmpfs rw,mode=755
105 104 0:5 /null /dev/null rw,nosuid - devtmpfs udev rw
106 101 0:5 /null /proc/kcore rw,nosuid - devtmpfs udev rw
110 100 0:20 / /host/proc rw,nosuid,nodev,noexec,relatime - proc proc rw
111 100 0:21 / /host/sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs rw
112 100 0:5 / /host/dev rw,nosuid - devtmpfs udev rw
`

func TestHostMountsPseudoFilesystems(t *testing.T) {
	fs, err := HostMounts{}.Run(context.Background(), mountsEnv(t, mountinfoPseudoHostPaths))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]check.Severity{
		"host.mounts.hostpath_proc": check.Critical,
		"host.mounts.hostpath_sys":  check.High,
		"host.mounts.hostpath_dev":  check.High,
	}
	for id, sev := range want {
		f, ok := findingByID(fs, id)
		if !ok {
			t.Errorf("missing %s in %v", id, findingIDs(fs))
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s severity %v, want %v", id, f.Severity, sev)
		}
		if !strings.Contains(f.Evidence, "-> /host/") {
			t.Errorf("%s evidence %q", id, f.Evidence)
		}
	}
	if f, _ := findingByID(fs, "host.mounts.hostpath_proc"); !strings.Contains(f.Title, "/proc") {
		t.Errorf("title %q", f.Title)
	}

	// The container's own /proc, /sys, tmpfs /dev and single device binds
	// (user-namespace runtimes) are not host paths.
	fs, err = HostMounts{}.Run(context.Background(), mountsEnv(t, strings.Join(strings.SplitAfter(mountinfoPseudoHostPaths, "\n")[:7], "")))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if strings.HasPrefix(f.ID, "host.mounts.hostpath_") {
			t.Errorf("false positive %s: %s", f.ID, f.Evidence)
		}
	}
}

func findingByID(fs []check.Finding, id string) (check.Finding, bool) {
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return check.Finding{}, false
}

func mountsEnv(t *testing.T, mountinfo string) *check.Env {
	t.Helper()
	env := testEnv(t)
	env.Context.InContainer = true
	writeFile(t, env, "/proc/self/mountinfo", mountinfo)
	return env
}

func TestHostMountsRisky(t *testing.T) {
	env := mountsEnv(t, mountinfoRisky)
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "host.mounts.hostpath_var_lib_kubelet") || !hasFinding(fs, "host.mounts.hostpath_var_log") {
		t.Fatalf("got %v", findingIDs(fs))
	}
	for _, f := range fs {
		if strings.Contains(f.Evidence, "etc-hosts") || strings.Contains(f.Evidence, "empty-dir") || strings.Contains(f.Evidence, "termination") {
			t.Errorf("benign k8s mount reported: %+v", f)
		}
		if f.ID == "host.mounts.hostpath_var_lib_kubelet" && (f.Severity != check.Critical || !strings.Contains(f.Evidence, "read-write")) {
			t.Errorf("kubelet finding wrong: %+v", f)
		}
		if f.ID == "host.mounts.hostpath_var_log" && !strings.Contains(f.Evidence, "read-only") {
			t.Errorf("var_log mode wrong: %+v", f)
		}
	}
	if hasFinding(fs, "host.mounts.proc_sys_rw") || hasFinding(fs, "host.mounts.sys_rw") {
		t.Errorf("default ro kernel mounts reported: %v", findingIDs(fs))
	}
	// /var/log and /var/log/pods collapse into one finding
	n := 0
	for _, f := range fs {
		if f.ID == "host.mounts.hostpath_var_log" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("expected one var_log finding, got %d", n)
	}
}

func TestHostMountsPrivileged(t *testing.T) {
	env := mountsEnv(t, mountinfoPrivileged)
	// The host's / mounted at /host: an OS root with etc and usr.
	writeFile(t, env, "/host/etc/os-release", "")
	writeFile(t, env, "/host/usr/bin/sh", "")
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"host.mounts.hostpath_root", "host.mounts.proc_sys_rw", "host.mounts.sys_rw"} {
		if !hasFinding(fs, id) {
			t.Errorf("missing %s in %v", id, findingIDs(fs))
		}
	}
}

func TestHostMountsHardened(t *testing.T) {
	env := mountsEnv(t, mountinfoHardened)
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("expected clean, got %v", findingIDs(fs))
	}
}

func TestHostMountsSkipsOutsideContainers(t *testing.T) {
	// A VM with extra whole disks mounted, PID 1 init and real block devices
	// is not a container problem.
	env := testEnv(t)
	writeFile(t, env, "/proc/self/mountinfo", `20 1 8:1 / / rw,relatime - ext4 /dev/vda rw
21 20 8:16 / /opt/data rw,relatime - ext4 /dev/vdc rw
22 20 0:5 / /proc rw - proc proc rw
`)
	writeFile(t, env, "/proc/1/cmdline", "/sbin/init\x00")
	DetectContext(env)
	if env.Context.InContainer {
		t.Fatal("ext4 root detected as container")
	}
	var skip *check.SkipError
	if _, err := (HostMounts{}).Run(context.Background(), env); !errors.As(err, &skip) {
		t.Fatalf("expected skip on a VM, got %v", err)
	}
}

func TestHostMountsSkipWithoutMountinfo(t *testing.T) {
	env := testEnv(t)
	env.Context.InContainer = true
	var skip *check.SkipError
	if _, err := (HostMounts{}).Run(context.Background(), env); !errors.As(err, &skip) {
		t.Fatalf("expected skip, got %v", err)
	}
}

func TestOverlayRootMeansContainer(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/proc/self/mountinfo", mountinfoHardened)
	if !DetectContext(env).InContainer {
		t.Fatal("overlay root not detected as container")
	}
}

func TestParseMountInfoEscapes(t *testing.T) {
	m, ok := parseMountInfoLine(`2317 2301 259:1 /my\040data /data rw,relatime shared:1 master:2 - xfs /dev/sdb rw`)
	if !ok || m.Root != "/my data" || m.FSType != "xfs" || m.MountPoint != "/data" {
		t.Fatalf("parsed %+v ok=%v", m, ok)
	}
	if _, ok := parseMountInfoLine("garbage"); ok {
		t.Fatal("garbage parsed")
	}
}

func TestDetectHostPID(t *testing.T) {
	env := testEnv(t)
	if DetectHostPID(env) {
		t.Fatal("empty /proc detected as hostPID")
	}
	writeFile(t, env, "/proc/1/cmdline", "/app/server\x00--port\x008080\x00")
	if DetectHostPID(env) {
		t.Fatal("app as PID 1 detected as hostPID")
	}
	writeFile(t, env, "/proc/1/cmdline", "/usr/lib/systemd/systemd\x00--switched-root\x00")
	if !DetectHostPID(env) {
		t.Fatal("systemd PID 1 not detected")
	}

	env2 := testEnv(t)
	writeFile(t, env2, "/proc/2/comm", "kthreadd\n")
	if !DetectHostPID(env2) {
		t.Fatal("kthreadd not detected")
	}

	// System container (LXD, sysbox): its own systemd is PID 1, same mount ns.
	link := func(env *check.Env, p, target string) {
		t.Helper()
		_ = os.Remove(env.Path(p))
		if err := os.MkdirAll(filepath.Dir(env.Path(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, env.Path(p)); err != nil {
			t.Fatal(err)
		}
	}
	link(env, "/proc/self/ns/mnt", "mnt:[4026532301]")
	link(env, "/proc/1/ns/mnt", "mnt:[4026532301]")
	if DetectHostPID(env) {
		t.Fatal("systemd PID 1 of a system container detected as hostPID")
	}
	// hostPID: the node's systemd lives in another mount namespace.
	link(env, "/proc/1/ns/mnt", "mnt:[4026531841]")
	if !DetectHostPID(env) {
		t.Fatal("node systemd in another mount namespace not detected")
	}
	// kthreadd wins regardless of namespaces.
	writeFile(t, env, "/proc/2/comm", "kthreadd\n")
	link(env, "/proc/1/ns/mnt", "mnt:[4026532301]")
	if !DetectHostPID(env) {
		t.Fatal("kthreadd not detected with matching mount namespaces")
	}
}

func TestDetectHostNetwork(t *testing.T) {
	header := "Inter-|   Receive |  Transmit\n face |bytes    packets|bytes\n"
	env := testEnv(t)
	writeFile(t, env, "/proc/net/dev", header+"    lo: 1 2\n  eth0: 3 4\n")
	if _, ok := DetectHostNetwork(env); ok {
		t.Fatal("pod netns detected as hostNetwork")
	}
	writeFile(t, env, "/proc/net/dev", header+"    lo: 1\n  ens5: 1\n  cni0: 1\n vethabc: 1\n vethdef: 1\n flannel.1: 1\n")
	ifaces, ok := DetectHostNetwork(env)
	if !ok || !strings.Contains(strings.Join(ifaces, ","), "cni0") {
		t.Fatalf("hostNetwork not detected: %v", ifaces)
	}
	// A VM with only a physical NIC is not a hostNetwork pod.
	writeFile(t, env, "/proc/net/dev", header+"    lo: 1\n  ens5: 1\n")
	if _, ok := DetectHostNetwork(env); ok {
		t.Fatal("plain VM detected as hostNetwork")
	}
}

// Interface layouts seen from a pod and from the node, per CNI.
func TestDetectHostNetworkLayouts(t *testing.T) {
	header := "Inter-|   Receive |  Transmit\n face |bytes    packets|bytes\n"
	dev := func(names ...string) string {
		s := header
		for _, n := range names {
			s += "  " + n + ": 1 2 3\n"
		}
		return s
	}
	cases := []struct {
		name  string
		dev   string
		k8s   bool
		want  bool
		shows string
	}{
		// Calico IPIP loads ipip: every pod gets the fallback tunl0.
		{"calico ipip pod", dev("lo", "tunl0", "eth0"), true, false, ""},
		{"pod with all fallback tunnels", dev("lo", "tunl0", "gre0", "gretap0", "erspan0", "sit0", "ip6tnl0", "ip_vti0", "eth0"), true, false, ""},
		{"calico ipip node", dev("lo", "ens5", "tunl0", "cali1a2b3c4d5e6", "cali6e5d4c3b2a1"), true, true, "cali1a2b3c4d5e6"},
		{"eks vpc cni node", dev("lo", "eth0", "eth1", "eni1a2b3c4d5e6", "enif6e5d4c3b2a"), true, true, "2 veth interfaces"},
		{"aks azure cni node", dev("lo", "eth0", "azv1a2b3c4d5e6", "azv6e5d4c3b2a1"), true, true, "2 veth interfaces"},
		{"gke node", dev("lo", "eth0", "gke1a2b3c4d5e6", "gke6e5d4c3b2a1"), true, true, "2 veth interfaces"},
		{"kubenet node", dev("lo", "eth0", "cbr0", "veth1", "veth2"), true, true, "cbr0"},
		{"cilium node", dev("lo", "ens5", "cilium_host", "cilium_net", "lxc1a2b", "lxc3c4d"), true, true, "cilium_host"},
		{"kind node (ptp, no bridge)", dev("lo", "eth0", "veth1", "veth2"), true, true, "2 veth interfaces"},
		// Docker-in-Docker sidecar: docker0 and its veths live in the pod's namespace.
		{"dind pod", dev("lo", "eth0", "docker0", "veth1", "veth2"), true, false, ""},
		{"eks al2 node with docker0 and one pod", dev("lo", "eth0", "docker0", "eni1a2b3c4d5e6"), true, true, "1 veth interfaces"},
		{"pod with one nested-container veth", dev("lo", "eth0", "veth1"), true, false, ""},
		{"docker host --network host", dev("lo", "eth0", "docker0", "veth1", "veth2"), false, true, "docker0"},
		{"k8s node with docker0 and flannel", dev("lo", "eth0", "docker0", "cni0", "flannel.1", "veth1", "veth2"), true, true, "flannel.1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := testEnv(t)
			if c.k8s {
				env.Context = &check.Context{InContainer: true, InKubernetes: true}
			}
			writeFile(t, env, "/proc/net/dev", c.dev)
			ifaces, ok := DetectHostNetwork(env)
			if ok != c.want {
				t.Fatalf("hostNetwork = %v, want %v (%v)", ok, c.want, ifaces)
			}
			if c.shows != "" && !strings.Contains(strings.Join(ifaces, ","), c.shows) {
				t.Fatalf("evidence %v lacks %q", ifaces, c.shows)
			}
			if _, ok2 := detectHostNetwork(env, c.k8s); ok2 != ok {
				t.Fatalf("context path disagrees: %v vs %v", ok2, ok)
			}
		})
	}
}

func TestBlockDevices(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/dev/null.txt", "") // regular file, ignored
	if f := blockDeviceFinding(env); f != nil {
		t.Fatalf("regular files reported: %+v", f)
	}
	// Creating real device nodes needs root; only run that part when possible.
	if err := syscall.Mknod(env.Path("/dev/sda"), syscall.S_IFBLK|0o600, 8<<8); err != nil {
		t.Skipf("mknod not permitted: %v", err)
	}
	f := blockDeviceFinding(env)
	if f == nil || !strings.Contains(f.Evidence, "sda") {
		t.Fatalf("block device not reported: %+v", f)
	}
}

// A recursive bind of the host's / (docker -v /:/host) shows every host
// submount too; they belong in the one host-root finding. Seen on a real
// Docker host.
const mountinfoHostRootRbind = `500 400 0:50 / / rw,relatime - overlay overlay rw
501 500 0:51 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
502 501 0:51 /sys /proc/sys ro,relatime - proc proc rw
503 500 0:52 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
510 500 8:1 / /host ro,relatime - ext4 /dev/vda rw
511 510 0:5 / /host/proc ro,relatime - proc proc rw
512 510 0:6 / /host/sys ro,relatime - sysfs sysfs rw
513 510 0:7 / /host/dev ro,relatime - devtmpfs devtmpfs rw
514 510 8:1 /var/lib/docker /host/var/lib/docker ro,relatime - ext4 /dev/vda rw
`

func TestHostMountsHostRootFoldsSubmounts(t *testing.T) {
	env := mountsEnv(t, mountinfoHostRootRbind)
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "host.mounts.hostpath_root" {
		t.Fatalf("expected one host-root finding, got %v", findingIDs(fs))
	}
	for _, p := range []string{"/proc", "/sys", "/dev", "/var/lib/docker"} {
		if !strings.Contains(fs[0].Evidence, p) {
			t.Errorf("evidence %q does not mention included %s", fs[0].Evidence, p)
		}
	}
}

// docker -v /var/run/docker.sock:/var/run/docker.sock is reported by
// host.runtime_socket; host.mounts must not add a "/run" hostPath for it.
func TestHostMountsSkipsRuntimeSocketFile(t *testing.T) {
	env := mountsEnv(t, `600 590 0:50 / / rw,relatime - overlay overlay rw
601 600 0:51 / /proc rw - proc proc rw
602 601 0:51 /sys /proc/sys ro - proc proc rw
603 600 0:52 / /sys ro - sysfs sysfs ro
610 600 0:25 /docker.sock /var/run/docker.sock rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw
611 600 8:1 /run/docker.sock /run/docker.sock rw,relatime - ext4 /dev/vda rw
`)
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("socket file reported as hostPath: %v", findingIDs(fs))
	}
}

// A PersistentVolume on its own block device (EBS / PD CSI) is bind-mounted
// from the root of its filesystem, like a host-root hostPath. It is a data
// volume, as are Docker and Podman named volumes.
const mountinfoDataVolumes = `700 690 0:50 / / rw,relatime - overlay overlay rw
701 700 0:51 / /proc rw - proc proc rw
702 701 0:51 /sys /proc/sys ro - proc proc rw
703 700 0:52 / /sys ro - sysfs sysfs ro
710 700 259:1 /var/lib/kubelet/pods/abc/etc-hosts /etc/hosts rw,relatime - ext4 /dev/nvme0n1p1 rw
711 700 259:3 / /var/lib/postgresql/data rw,relatime - ext4 /dev/nvme1n1 rw
712 700 8:1 /var/lib/docker/volumes/pgdata/_data /pgdata rw,relatime - ext4 /dev/sda1 rw
713 700 8:1 /var/lib/containers/storage/volumes/cache/_data/sub /cache rw,relatime - xfs /dev/sda1 rw
`

func TestHostMountsIgnoresDataVolumes(t *testing.T) {
	env := mountsEnv(t, mountinfoDataVolumes)
	writeFile(t, env, "/var/lib/postgresql/data/PG_VERSION", "16")
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("data volumes reported as host paths: %v", findingIDs(fs))
	}
}

// The node's root filesystem is recognised by its device even when the
// mount point cannot be inspected: the same device carries /etc/hosts
// from the kubelet directory.
func TestHostMountsHostRootByDevice(t *testing.T) {
	env := mountsEnv(t, `700 690 0:50 / / rw,relatime - overlay overlay rw
701 700 0:51 / /proc rw - proc proc rw
702 701 0:51 /sys /proc/sys ro - proc proc rw
703 700 0:52 / /sys ro - sysfs sysfs ro
710 700 259:1 /var/lib/kubelet/pods/abc/etc-hosts /etc/hosts rw,relatime - ext4 /dev/nvme0n1p1 rw
711 700 259:1 / /node rw,relatime - ext4 /dev/nvme0n1p1 rw
`)
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "host.mounts.hostpath_root" {
		t.Fatalf("expected host root, got %v", findingIDs(fs))
	}
}

// Docker volumes are data, but the whole volumes directory is not.
func TestIsNamedVolume(t *testing.T) {
	for root, want := range map[string]bool{
		"/var/lib/docker/volumes/pg/_data":              true,
		"/var/lib/docker/volumes/pg/_data/x":            true,
		"/var/lib/containers/storage/volumes/c/_data":   true,
		"/var/lib/docker/volumes":                       false,
		"/var/lib/docker/volumes/pg":                    false,
		"/var/lib/docker/volumes//_data":                false,
		"/var/lib/docker/overlay2/abc/merged":           false,
		"/var/lib/docker/volumes/pg/_data_not_really/x": false,
	} {
		if got := isNamedVolume(root); got != want {
			t.Errorf("isNamedVolume(%q) = %v, want %v", root, got, want)
		}
	}
}

func TestHostMountsHostRootTwice(t *testing.T) {
	env := mountsEnv(t, mountinfoHostRootRbind+`520 500 8:1 / /host2 ro,relatime - ext4 /dev/vda rw
521 520 0:5 / /host2/proc ro,relatime - proc proc rw
522 520 8:1 /etc/kubernetes /host2/etc/kubernetes ro,relatime - ext4 /dev/vda rw
`)
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "host.mounts.hostpath_root" {
		t.Fatalf("expected one host-root finding, got %v", findingIDs(fs))
	}
	for _, p := range []string{"/host2", "/etc/kubernetes", "/var/lib/docker"} {
		if !strings.Contains(fs[0].Evidence, p) {
			t.Errorf("evidence %q does not mention %s", fs[0].Evidence, p)
		}
	}
}

// k3s/RKE2 and etcd keep cluster-admin material outside /etc/kubernetes
// and /var/lib/kubelet; their data directories were reported at most as
// the generic /etc (high) or not at all. k3s local-path PersistentVolumes
// live under /var/lib/rancher/k3s/storage and stay quiet.
func TestHostMountsDistributionStateDirs(t *testing.T) {
	const mi = `100 90 0:50 / / rw,relatime - overlay overlay rw
110 100 259:1 /etc/rancher/k3s /host/k3s-config ro,relatime - ext4 /dev/sda1 rw
111 100 259:1 /var/lib/rancher/k3s/server /host/k3s-server ro,relatime - ext4 /dev/sda1 rw
112 100 259:1 /var/lib/etcd /var/lib/etcd rw,relatime - ext4 /dev/sda1 rw
113 100 259:1 /var/lib/rancher/k3s/storage/pvc-1234_default_data /data rw,relatime - ext4 /dev/sda1 rw
114 100 259:1 /var/lib/rancher/rke2/agent/containerd/io.containerd.grpc.v1.cri/sandboxes/x/hosts /etc/hosts2 rw,relatime - ext4 /dev/sda1 rw
`
	fs, err := HostMounts{}.Run(context.Background(), mountsEnv(t, mi))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"host.mounts.hostpath_etc_rancher":     true,
		"host.mounts.hostpath_var_lib_rancher": true,
		"host.mounts.hostpath_var_lib_etcd":    true,
	}
	for _, f := range fs {
		if !want[f.ID] {
			t.Errorf("unexpected %s: %s", f.ID, f.Evidence)
			continue
		}
		if f.Severity != check.Critical {
			t.Errorf("%s severity %v, want critical", f.ID, f.Severity)
		}
		if strings.Contains(f.Evidence, "pvc-1234") || strings.Contains(f.Evidence, "sandboxes") {
			t.Errorf("data volume or sandbox file in %s: %q", f.ID, f.Evidence)
		}
		delete(want, f.ID)
	}
	for id := range want {
		t.Errorf("missing %s in %v", id, findingIDs(fs))
	}
}

// A hostPath that is a parent of node state (/var, /var/lib) carries that
// state along; node directories of CRI-O, MicroK8s, k0s and kops count too.
func TestHostMountsParentsAndDistros(t *testing.T) {
	const head = "2301 2200 0:310 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n"
	line := func(id int, root, mp, opts string) string {
		return fmt.Sprintf("%d 2301 259:1 %s %s %s,relatime - ext4 /dev/nvme0n1p1 rw\n", id, root, mp, opts)
	}
	cases := []struct {
		name    string
		mount   string
		dirs    []string // created inside the container, under the mount point
		wantID  string   // "" = no hostpath finding
		wantSev check.Severity
		impact  string
	}{
		{"var/lib with kubelet", line(2401, "/var/lib", "/host/varlib", "ro"), []string{"/host/varlib/kubelet", "/host/varlib/docker"},
			"host.mounts.hostpath_var_lib_kubelet", check.Critical, "Includes the host's /var/lib/kubelet."},
		{"var with docker and logs only", line(2402, "/var", "/host/var", "rw"), []string{"/host/var/log", "/host/var/lib/docker"},
			"host.mounts.hostpath_var_lib_docker", check.High, "Includes the host's /var/lib/docker."},
		{"srv data dir without node state", line(2403, "/srv", "/data", "rw"), []string{"/data/www"}, "", 0, ""},
		{"srv with kops PKI", line(2404, "/srv", "/data", "rw"), []string{"/data/kubernetes"},
			"host.mounts.hostpath_srv_kubernetes", check.High, ""},
		{"microk8s credentials", line(2405, "/var/snap/microk8s/current/credentials", "/creds", "ro"), nil,
			"host.mounts.hostpath_var_snap_microk8s", check.Critical, ""},
		{"k0s pki", line(2406, "/var/lib/k0s/pki", "/pki", "ro"), nil, "host.mounts.hostpath_var_lib_k0s", check.Critical, ""},
		{"cri-o storage", line(2407, "/var/lib/containers/storage", "/storage", "ro"), nil,
			"host.mounts.hostpath_var_lib_containers", check.High, ""},
		{"cri-o container userdata", line(2408, "/var/lib/containers/storage/overlay-containers/abc/userdata/run/secrets", "/run/secrets", "ro"), nil,
			"", 0, ""},
		{"podman named volume", line(2409, "/var/lib/containers/storage/volumes/pgdata/_data", "/var/lib/postgresql/data", "rw"), nil,
			"", 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := mountsEnv(t, head+c.mount)
			for _, d := range c.dirs {
				if err := os.MkdirAll(env.Path(d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			fs, err := HostMounts{}.Run(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			var got []check.Finding
			for _, f := range fs {
				if strings.HasPrefix(f.ID, "host.mounts.hostpath_") {
					got = append(got, f)
				}
			}
			if c.wantID == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected findings: %v", findingIDs(got))
				}
				return
			}
			if len(got) != 1 || got[0].ID != c.wantID || got[0].Severity != c.wantSev {
				t.Fatalf("got %+v, want %s (%v)", got, c.wantID, c.wantSev)
			}
			if !strings.Contains(got[0].Impact, c.impact) {
				t.Errorf("impact %q lacks %q", got[0].Impact, c.impact)
			}
		})
	}
}

// mountinfo roots are relative to their filesystem: with /var on its own
// partition (Talos) or a data disk at /var/lib/kubelet, the pod's own
// /etc/hosts shows where that filesystem sits on the host.
func TestHostMountsPartitionRelativeRoots(t *testing.T) {
	const head = "2301 2200 0:310 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n"
	cases := []struct {
		name     string
		mounts   string
		want     map[string]string // finding ID -> evidence substring
		wantNone bool
		dirs     []string
	}{
		{"talos: /var is a partition",
			"2310 2301 259:6 /lib/kubelet/pods/abc/etc-hosts /etc/hosts rw - xfs /dev/nvme0n1p6 rw\n" +
				"2311 2301 259:6 /lib/kubelet /host/kubelet rw - xfs /dev/nvme0n1p6 rw\n" +
				"2312 2301 259:6 /log /host/log ro - xfs /dev/nvme0n1p6 rw\n",
			map[string]string{
				"host.mounts.hostpath_var_lib_kubelet": "host /var/lib/kubelet -> /host/kubelet",
				"host.mounts.hostpath_var_log":         "host /var/log -> /host/log",
			}, false, nil},
		{"whole /var partition mounted",
			"2310 2301 259:6 /lib/kubelet/pods/abc/etc-hosts /etc/hosts rw - xfs /dev/nvme0n1p6 rw\n" +
				"2311 2301 259:6 / /host/var ro - xfs /dev/nvme0n1p6 rw\n",
			map[string]string{"host.mounts.hostpath_var_lib_kubelet": "host /var -> /host/var"}, false, []string{"/host/var/lib/kubelet"}},
		{"data disk at /var/lib/kubelet",
			"2310 2301 259:2 /pods/abc/etc-hosts /etc/hosts rw - ext4 /dev/nvme1n1 rw\n" +
				"2311 2301 259:2 / /kubelet rw - ext4 /dev/nvme1n1 rw\n" +
				"2312 2301 259:2 /pods/abc/volumes/kubernetes.io~empty-dir/cache /cache rw - ext4 /dev/nvme1n1 rw\n",
			map[string]string{"host.mounts.hostpath_var_lib_kubelet": "host /var/lib/kubelet -> /kubelet"}, false, nil},
		{"custom kubelet dir: roots left alone",
			"2310 2301 259:2 /data/kubelet/pods/abc/etc-hosts /etc/hosts rw - ext4 /dev/nvme1n1 rw\n" +
				"2311 2301 259:2 /lib/kubelet /x rw - ext4 /dev/nvme1n1 rw\n",
			nil, true, nil},
		{"other device not translated",
			"2310 2301 259:6 /lib/kubelet/pods/abc/etc-hosts /etc/hosts rw - xfs /dev/nvme0n1p6 rw\n" +
				"2311 2301 259:9 /lib/kubelet /x rw - xfs /dev/sdb rw\n",
			nil, true, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := mountsEnv(t, head+c.mounts)
			for _, d := range c.dirs {
				if err := os.MkdirAll(env.Path(d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			fs, err := HostMounts{}.Run(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			var got []check.Finding
			for _, f := range fs {
				if strings.HasPrefix(f.ID, "host.mounts.hostpath_") {
					got = append(got, f)
				}
			}
			if c.wantNone {
				if len(got) != 0 {
					t.Fatalf("unexpected: %+v", got)
				}
				return
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", findingIDs(got), c.want)
			}
			for _, f := range got {
				ev, ok := c.want[f.ID]
				if !ok || !strings.Contains(f.Evidence, ev) {
					t.Errorf("%s: evidence %q, want %q", f.ID, f.Evidence, ev)
				}
			}
		})
	}
}

// Nodes whose root is itself an overlay (kind, k3d and minikube nodes run
// in containers; Docker Desktop's engine runs in one inside its VM) show a
// host-root hostPath as an overlay with root "/". Taken from docker run
// -v /:/host on Docker Desktop 4.x.
const mountinfoOverlayHostRoot = `822 800 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
823 822 0:51 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
824 823 0:51 /sys /proc/sys ro,relatime - proc proc rw
825 822 0:52 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
860 822 0:60 / /host rw,relatime master:45 - overlay overlay rw,lowerdir=/containers/services/02-docker/lower,upperdir=/containers/services/02-docker/tmp/upper,workdir=/containers/services/02-docker/tmp/work
861 860 0:5 / /host/dev rw,relatime master:7 - devtmpfs dev rw,size=10240k,nr_inodes=248418,mode=755
868 860 254:1 /cni/conf /host/etc/cni/net.d rw,relatime master:30 - ext4 /dev/vda1 rw,discard
875 860 0:64 / /host/proc rw,nosuid,nodev,noexec,relatime - proc proc rw
880 860 0:65 / /host/sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw
881 860 254:1 /docker /host/var/lib/docker rw,relatime master:30 - ext4 /dev/vda1 rw,discard
`

func TestHostMountsOverlayHostRoot(t *testing.T) {
	env := mountsEnv(t, mountinfoOverlayHostRoot)
	for _, d := range []string{"/host/etc", "/host/usr"} {
		if err := os.MkdirAll(env.Path(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range fs {
		if strings.HasPrefix(f.ID, "host.mounts.hostpath_") {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) != 1 || ids[0] != "host.mounts.hostpath_root" {
		t.Fatalf("expected one host-root finding, got %v", findingIDs(fs))
	}
	for _, f := range fs {
		if f.ID == "host.mounts.hostpath_root" {
			for _, p := range []string{"/proc", "/sys", "/dev"} {
				if !strings.Contains(f.Evidence, p) {
					t.Errorf("evidence %q does not mention included %s", f.Evidence, p)
				}
			}
		}
	}
}

// An overlay mounted from its root somewhere that is not an OS root (no
// etc and usr directories) is not the host.
func TestHostMountsOverlayDataIsNotHostRoot(t *testing.T) {
	env := mountsEnv(t, `822 800 0:50 / / rw,relatime - overlay overlay rw
823 822 0:51 / /proc rw - proc proc rw
824 823 0:51 /sys /proc/sys ro - proc proc rw
825 822 0:52 / /sys ro - sysfs sysfs ro
860 822 0:60 / /data rw,relatime - overlay overlay rw,lowerdir=/a,upperdir=/b,workdir=/c
`)
	if err := os.MkdirAll(env.Path("/data/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs, err := HostMounts{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("overlay data mount reported: %v", findingIDs(fs))
	}
}
