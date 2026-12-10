package checks

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const statusRoot = `Name:	reachable
Uid:	0	0	0	0
Gid:	0	0	0	0
CapEff:	00000000a80425fb
`

const statusNonRoot = `Name:	reachable
Uid:	1000	1000	1000	1000
CapEff:	0000000000000000
`

func TestPrivilegesRootWithDefaultCaps(t *testing.T) {
	env := testEnv(t)
	env.Context.InContainer = true
	writeFile(t, env, "/proc/self/status", statusRoot)
	writeFile(t, env, "/proc/self/mounts", "overlay / overlay rw,relatime 0 0\n")

	fs, err := Privileges{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"host.privileges.root", "host.privileges.capabilities", "host.privileges.rootfs_rw"} {
		if !hasFinding(fs, id) {
			t.Errorf("missing %s in %v", id, findingIDs(fs))
		}
	}
	if hasFinding(fs, "host.privileges.privileged") {
		t.Error("default docker caps must not be reported as privileged")
	}
	for _, f := range fs {
		if f.ID == "host.privileges.capabilities" && !strings.Contains(f.Evidence, "CAP_NET_RAW") {
			t.Errorf("expected CAP_NET_RAW in evidence, got %q", f.Evidence)
		}
	}
}

func TestPrivilegesPrivileged(t *testing.T) {
	env := testEnv(t)
	env.Context.InContainer = true
	writeFile(t, env, "/proc/self/status", "Uid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n")
	fs, err := Privileges{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "host.privileges.privileged") {
		t.Fatalf("expected privileged finding, got %v", findingIDs(fs))
	}
	// Some runtimes drop a single capability from the privileged set.
	if f := capabilityFindings(0x000001fffeffffff); len(f) != 1 || f[0].ID != "host.privileges.privileged" {
		t.Fatalf("near-full set should count as privileged, got %+v", f)
	}
}

func TestPrivilegesHardened(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/proc/self/status", statusNonRoot)
	writeFile(t, env, "/proc/self/mounts", "overlay / overlay ro,relatime 0 0\n")
	fs, err := Privileges{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("expected no findings, got %v", findingIDs(fs))
	}
}

func TestPrivilegesSkipsWithoutProc(t *testing.T) {
	env := testEnv(t)
	_, err := Privileges{}.Run(context.Background(), env)
	var skip *check.SkipError
	if !errors.As(err, &skip) {
		t.Fatalf("expected skip, got %v", err)
	}
}

func TestRuntimeSocket(t *testing.T) {
	env := testEnv(t)
	fs, _ := RuntimeSocket{}.Run(context.Background(), env)
	if len(fs) != 0 {
		t.Fatalf("expected nothing, got %v", findingIDs(fs))
	}
	writeFile(t, env, "/var/run/docker.sock", "")
	fs, _ = RuntimeSocket{}.Run(context.Background(), env)
	if len(fs) != 1 || fs[0].Severity != check.Critical {
		t.Fatalf("expected one critical finding, got %+v", fs)
	}
}

func TestServiceAccountToken(t *testing.T) {
	env := testEnv(t)
	_, err := ServiceAccountToken{}.Run(context.Background(), env)
	var skip *check.SkipError
	if !errors.As(err, &skip) {
		t.Fatalf("outside k8s should skip, got %v", err)
	}

	env.Context.InKubernetes = true
	fs, err := ServiceAccountToken{}.Run(context.Background(), env)
	if err != nil || len(fs) != 0 {
		t.Fatalf("k8s without token should be clean, got %v %v", fs, err)
	}

	writeFile(t, env, ServiceAccountDir+"/token", "eyJhbGciOi...")
	writeFile(t, env, ServiceAccountDir+"/namespace", "payments\n")
	DetectContext(env)
	fs, err = ServiceAccountToken{}.Run(context.Background(), env)
	if err != nil || !hasFinding(fs, "k8s.sa_token.mounted") {
		t.Fatalf("expected token finding, got %v %v", fs, err)
	}
	if !strings.Contains(fs[0].Evidence, "payments") {
		t.Errorf("namespace missing from evidence: %q", fs[0].Evidence)
	}
}

func TestDetectContext(t *testing.T) {
	env := testEnv(t, "KUBERNETES_SERVICE_HOST=10.96.0.1", "KUBERNETES_SERVICE_PORT=443")
	writeFile(t, env, "/proc/self/status", statusNonRoot)
	writeFile(t, env, "/proc/net/route",
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"+
			"eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\n")
	c := DetectContext(env)
	if !c.InKubernetes || !c.InContainer {
		t.Errorf("expected k8s + container, got %+v", c)
	}
	if c.APIServer != "10.96.0.1:443" {
		t.Errorf("api server = %q", c.APIServer)
	}
	if c.DefaultGateway != "192.168.1.1" {
		t.Errorf("gateway = %q", c.DefaultGateway)
	}
	if c.UID != 1000 {
		t.Errorf("uid = %d", c.UID)
	}
}

func TestPrivilegesHostRootHasNoCapabilityFinding(t *testing.T) {
	env := testEnv(t) // not in a container
	writeFile(t, env, "/proc/self/status", "Uid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n")
	fs, err := Privileges{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(fs, "host.privileges.privileged") || hasFinding(fs, "host.privileges.capabilities") {
		t.Fatalf("capability findings on a host: %v", findingIDs(fs))
	}
	if !hasFinding(fs, "host.privileges.root") {
		t.Fatalf("root finding missing: %v", findingIDs(fs))
	}
}

// With /var/run -> /run (the norm in container images) one socket is
// visible under two paths; it must be reported once, under the first.
func TestRuntimeSocketViaVarRunSymlink(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/run/docker.sock", "")
	writeFile(t, env, "/run/containerd/containerd.sock", "")
	if err := os.MkdirAll(env.Path("/var"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env.Path("/run"), env.Path("/var/run")); err != nil {
		t.Fatal(err)
	}
	fs, _ := RuntimeSocket{}.Run(context.Background(), env)
	ids := findingIDs(fs)
	want := []string{"host.runtime_socket.var_run_docker_sock", "host.runtime_socket.run_containerd_containerd_sock"}
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", ids, want)
	}
}

// Sockets mounted at non-standard paths are found through mountinfo: a
// bind-mounted socket file anywhere, and a host runtime directory mounted
// elsewhere (e.g. /run at /host/run).
func TestRuntimeSocketNonStandardMounts(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/proc/self/mountinfo", `100 90 0:50 / / rw,relatime - overlay overlay rw
110 100 0:24 /docker.sock /ci/dockerd.sock rw,nosuid - tmpfs tmpfs rw
111 100 0:24 / /host/run rw,nosuid - tmpfs tmpfs rw
112 100 259:1 /var/lib/kubelet/pods/x/volumes/cache /cache rw - ext4 /dev/sda1 rw
`)
	writeFile(t, env, "/ci/dockerd.sock", "")
	writeFile(t, env, "/host/run/containerd/containerd.sock", "")
	if err := os.MkdirAll(env.Path("/cache"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs, _ := RuntimeSocket{}.Run(context.Background(), env)
	ids := strings.Join(findingIDs(fs), ",")
	want := "host.runtime_socket.ci_dockerd_sock,host.runtime_socket.host_run_containerd_containerd_sock"
	if ids != want {
		t.Fatalf("got %s, want %s", ids, want)
	}
}

// Non-root processes start with an empty CapEff; what matters then is the
// bounding set and whether no_new_privs blocks setuid/file capabilities.
func TestPrivilegesBoundingSet(t *testing.T) {
	const defaultBnd = "00000000a80425fb"
	const withSysAdmin = "00000000a82425fb" // default + CAP_SYS_ADMIN (bit 21)
	cases := []struct {
		name, bnd, nnp string
		want           string // finding ID, "" = none
		sev            check.Severity
	}{
		{"privileged non-root", "000001ffffffffff", "0", "host.privileges.privileged", check.Critical},
		{"privileged non-root nnp", "000001ffffffffff", "1", "host.privileges.privileged", check.Critical},
		{"sys_admin added", withSysAdmin, "0", "host.privileges.capabilities", check.Medium},
		{"sys_admin added nnp", withSysAdmin, "1", "", 0},
		{"default non-root", defaultBnd, "0", "", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := testEnv(t)
			env.Context.InContainer = true
			writeFile(t, env, "/proc/self/status", "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\nCapBnd:\t"+c.bnd+"\nNoNewPrivs:\t"+c.nnp+"\n")
			fs, err := Privileges{}.Run(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			if c.want == "" {
				if len(fs) != 0 {
					t.Fatalf("expected nothing, got %v", findingIDs(fs))
				}
				return
			}
			if len(fs) != 1 || fs[0].ID != c.want || fs[0].Severity != c.sev {
				t.Fatalf("got %+v", fs)
			}
			if c.want == "host.privileges.capabilities" && !strings.Contains(fs[0].Evidence, "CAP_SYS_ADMIN in the bounding set only") {
				t.Errorf("evidence %q", fs[0].Evidence)
			}
		})
	}
}

// The evidence says whether this process can use the socket: connecting
// to a Unix socket needs write permission on it.
func TestRuntimeSocketEvidenceSaysWhetherUsable(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/run/docker.sock", "")
	writeFile(t, env, "/run/crio/crio.sock", "")
	if err := os.Chmod(env.Path("/run/crio/crio.sock"), 0o444); err != nil {
		t.Fatal(err)
	}
	fs, _ := RuntimeSocket{}.Run(context.Background(), env)
	ev := map[string]string{}
	for _, f := range fs {
		ev[f.ID] = f.Evidence
	}
	if e := ev["host.runtime_socket.run_docker_sock"]; !strings.Contains(e, "can connect") {
		t.Errorf("writable socket evidence %q", e)
	}
	if os.Geteuid() == 0 {
		t.Skip("root passes access(2) for any mode")
	}
	if e := ev["host.runtime_socket.run_crio_crio_sock"]; !strings.Contains(e, "not writable") {
		t.Errorf("read-only socket evidence %q", e)
	}
}

// CRI sockets of cri-dockerd, k0s and MicroK8s live outside the docker /
// containerd / CRI-O paths and were missed, both at their standard path
// and inside a host runtime directory mounted elsewhere.
func TestRuntimeSocketOtherDistributions(t *testing.T) {
	cases := []struct {
		name, mountinfo, file, want string
	}{
		{"cri-dockerd", "", "/run/cri-dockerd.sock", "host.runtime_socket.run_cri_dockerd_sock"},
		{"cri-dockerd var/run", "", "/var/run/cri-dockerd.sock", "host.runtime_socket.var_run_cri_dockerd_sock"},
		{"k0s", "", "/run/k0s/containerd.sock", "host.runtime_socket.run_k0s_containerd_sock"},
		{"microk8s", "", "/var/snap/microk8s/common/run/containerd.sock", "host.runtime_socket.var_snap_microk8s_common_run_containerd_sock"},
		{"microk8s run dir mounted", "120 100 0:30 /var/snap/microk8s/common/run /host/mk8s rw - ext4 /dev/sda1 rw\n", "/host/mk8s/containerd.sock", "host.runtime_socket.host_mk8s_containerd_sock"},
		{"k0s run dir mounted", "121 100 0:24 / /host/run rw,nosuid - tmpfs tmpfs rw\n", "/host/run/k0s/containerd.sock", "host.runtime_socket.host_run_k0s_containerd_sock"},
		{"docker embedded containerd", "", "/var/run/docker/containerd/containerd.sock", "host.runtime_socket.var_run_docker_containerd_containerd_sock"},
		{"dockershim", "", "/var/run/dockershim.sock", "host.runtime_socket.var_run_dockershim_sock"},
		{"balena-engine", "", "/var/run/balena-engine.sock", "host.runtime_socket.var_run_balena_engine_sock"},
		{"lxd snap", "", "/var/snap/lxd/common/lxd/unix.socket", "host.runtime_socket.var_snap_lxd_common_lxd_unix_socket"},
		{"nri", "", "/var/run/nri/nri.sock", "host.runtime_socket.var_run_nri_nri_sock"},
		{"nri socket bind-mounted", "122 100 0:24 /nri/nri.sock /plugin/nri.sock rw - tmpfs tmpfs rw\n", "/plugin/nri.sock", "host.runtime_socket.plugin_nri_sock"},
		{"host run with old docker", "123 100 0:24 / /host/run rw - tmpfs tmpfs rw\n", "/host/run/docker/containerd/containerd.sock", "host.runtime_socket.host_run_docker_containerd_containerd_sock"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			writeFile(t, env, "/proc/self/mountinfo", "100 90 0:50 / / rw,relatime - overlay overlay rw\n"+tc.mountinfo)
			writeFile(t, env, tc.file, "")
			fs, _ := RuntimeSocket{}.Run(context.Background(), env)
			if ids := strings.Join(findingIDs(fs), ","); ids != tc.want {
				t.Fatalf("got %q, want %q", ids, tc.want)
			}
		})
	}
}

// hostUsers: false (or a rootless runtime): UID 0 and the capabilities are
// only namespaced. Findings keep their IDs, are capped at medium and say so.
func TestPrivilegesUserNamespace(t *testing.T) {
	for _, tc := range []struct {
		name, uidMap string
		userNS       bool
	}{
		{"initial namespace", "         0          0 4294967295\n", false},
		{"kubernetes hostUsers false", "         0 1879441408      65536\n", true},
		{"rootless podman", "         0       1000          1\n         1     100000      65536\n", true},
		{"root not mapped first", "      1000       1000          1\n         0     200000       1000\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			env.Context.InContainer = true
			writeFile(t, env, "/proc/self/status", "Uid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\n")
			writeFile(t, env, "/proc/self/uid_map", tc.uidMap)
			fs, err := Privileges{}.Run(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			if !hasFinding(fs, "host.privileges.root") || !hasFinding(fs, "host.privileges.privileged") {
				t.Fatalf("finding IDs must stay: %v", findingIDs(fs))
			}
			for _, f := range fs {
				capped := f.Severity <= check.Medium && strings.Contains(f.Evidence, "user namespace")
				if capped != tc.userNS {
					t.Errorf("%s: severity %v, evidence %q; user namespace %v", f.ID, f.Severity, f.Evidence, tc.userNS)
				}
				if f.ID == "host.privileges.root" && tc.userNS && f.Severity != check.Low {
					t.Errorf("root in a user namespace: severity %v, want low", f.Severity)
				}
			}
		})
	}
	// No uid_map (not Linux, or /proc not mounted): unchanged.
	env := testEnv(t)
	env.Context.InContainer = true
	writeFile(t, env, "/proc/self/status", "Uid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\n")
	fs, _ := Privileges{}.Run(context.Background(), env)
	for _, f := range fs {
		if f.ID == "host.privileges.privileged" && f.Severity != check.Critical {
			t.Errorf("without uid_map: %v", f.Severity)
		}
	}
}

// Capabilities that reach outside the container without a full escape:
// the node clock, LSM policy, kernel addresses, reboot/kexec. Each one
// added alone to the Docker default set must be named with its severity;
// the default set itself must stay at low.
func TestCapabilityFindingsNodeWideCaps(t *testing.T) {
	const dockerDefault = uint64(0xa80425fb)
	if fs := capabilityFindings(dockerDefault); len(fs) != 1 || fs[0].Severity != check.Low {
		t.Fatalf("docker default caps: got %+v", fs)
	}
	for _, c := range []struct {
		bit  int
		name string
		sev  check.Severity
	}{
		{22, "CAP_SYS_BOOT", check.Low},
		{25, "CAP_SYS_TIME", check.Medium},
		{33, "CAP_MAC_ADMIN", check.Medium},
		{34, "CAP_SYSLOG", check.Low},
	} {
		fs := capabilityFindings(uint64(1) << uint(c.bit))
		if len(fs) != 1 || fs[0].ID != "host.privileges.capabilities" {
			t.Errorf("%s alone: got %v", c.name, findingIDs(fs))
			continue
		}
		if fs[0].Severity != c.sev || !strings.Contains(fs[0].Evidence, c.name) {
			t.Errorf("%s alone: severity %v, evidence %q", c.name, fs[0].Severity, fs[0].Evidence)
		}
		fs = capabilityFindings(dockerDefault | uint64(1)<<uint(c.bit))
		if len(fs) != 1 || !strings.Contains(fs[0].Evidence, c.name) || fs[0].Severity != max(c.sev, check.Low) {
			t.Errorf("docker default + %s: got %+v", c.name, fs)
		}
	}
}

// The NRI socket does not start containers; its finding says what a plugin
// does instead.
func TestRuntimeSocketNRIImpact(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/var/run/nri/nri.sock", "")
	writeFile(t, env, "/run/containerd/containerd.sock", "")
	fs, _ := RuntimeSocket{}.Run(context.Background(), env)
	if len(fs) != 2 {
		t.Fatalf("got %v", findingIDs(fs))
	}
	for _, f := range fs {
		isNRI := strings.Contains(f.ID, "nri")
		if (f.Impact == nriImpact) != isNRI {
			t.Errorf("%s: impact %q", f.ID, f.Impact)
		}
	}
}

// A host D-Bus or systemd socket is a node takeover for a root process
// (systemd-run) and an information leak otherwise.
func TestRuntimeSocketHostBus(t *testing.T) {
	cases := []struct {
		name, mountinfo, file, status, uidMap string
		id                                    string
		sev                                   check.Severity
	}{
		{"system bus as root", "", "/run/dbus/system_bus_socket", "Uid:\t0\t0\t0\t0\n", "", "host.runtime_socket.run_dbus_system_bus_socket", check.Critical},
		{"system bus non-root", "", "/var/run/dbus/system_bus_socket", "Uid:\t1000\t1000\t1000\t1000\n", "", "host.runtime_socket.var_run_dbus_system_bus_socket", check.Medium},
		{"root in user namespace", "", "/run/dbus/system_bus_socket", "Uid:\t0\t0\t0\t0\n", "0 100000 65536\n", "host.runtime_socket.run_dbus_system_bus_socket", check.Medium},
		{"unknown uid", "", "/run/systemd/private", "", "", "host.runtime_socket.run_systemd_private", check.Medium},
		{"node-exporter bind mount", "120 100 0:24 /dbus/system_bus_socket /var/run/dbus/system_bus_socket ro - tmpfs tmpfs rw\n", "/var/run/dbus/system_bus_socket", "Uid:\t0\t0\t0\t0\n", "", "host.runtime_socket.var_run_dbus_system_bus_socket", check.Critical},
		{"host run elsewhere", "121 100 0:24 / /host/run rw - tmpfs tmpfs rw\n", "/host/run/systemd/private", "Uid:\t0\t0\t0\t0\n", "", "host.runtime_socket.host_run_systemd_private", check.Critical},
		{"renamed bus socket", "122 100 0:24 /dbus/system_bus_socket /bus rw - tmpfs tmpfs rw\n", "/bus", "Uid:\t0\t0\t0\t0\n", "", "host.runtime_socket.bus", check.Critical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			writeFile(t, env, "/proc/self/mountinfo", "100 90 0:50 / / rw,relatime - overlay overlay rw\n"+tc.mountinfo)
			writeFile(t, env, tc.file, "")
			if tc.status != "" {
				writeFile(t, env, "/proc/self/status", tc.status)
			}
			if tc.uidMap != "" {
				writeFile(t, env, "/proc/self/uid_map", tc.uidMap)
			}
			fs, _ := RuntimeSocket{}.Run(context.Background(), env)
			if len(fs) != 1 || fs[0].ID != tc.id || fs[0].Severity != tc.sev {
				t.Fatalf("got %+v, want %s %v", fs, tc.id, tc.sev)
			}
		})
	}
	// A mounted /etc/ssl/private directory is not systemd's socket.
	env := testEnv(t)
	writeFile(t, env, "/proc/self/mountinfo", "100 90 0:50 / / rw - overlay overlay rw\n130 100 0:24 /etc/ssl/private /certs/private ro - ext4 /dev/sda1 rw\n")
	writeFile(t, env, "/certs/private/tls.key", "")
	if fs, _ := (RuntimeSocket{}).Run(context.Background(), env); len(fs) != 0 {
		t.Fatalf("unexpected %v", findingIDs(fs))
	}
}
