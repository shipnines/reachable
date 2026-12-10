package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// Real-world shapes: a privileged Docker container on a cgroup v1 host sees
// every hierarchy rw; a default container sees them ro; cgroup v2 hosts
// have one cgroup2 mount.
const mountinfoCgroupV1RW = `100 90 0:50 / / rw,relatime - overlay overlay rw
110 100 0:60 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,mode=755
111 110 0:27 / /sys/fs/cgroup/systemd rw,nosuid,nodev,noexec,relatime - cgroup cgroup rw,xattr,name=systemd
112 110 0:31 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime - cgroup cgroup rw,memory
113 110 0:32 / /sys/fs/cgroup/rdma rw,nosuid,nodev,noexec,relatime - cgroup cgroup rw,rdma
114 110 0:33 /docker/abc /sys/fs/cgroup/cpu,cpuacct rw,nosuid,nodev,noexec,relatime - cgroup cgroup rw,cpu,cpuacct
`

const mountinfoCgroupV1RO = `100 90 0:50 / / rw,relatime - overlay overlay rw
110 100 0:60 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - tmpfs tmpfs ro,mode=755
112 110 0:31 /docker/abc /sys/fs/cgroup/memory ro,nosuid,nodev,noexec,relatime - cgroup cgroup rw,memory
113 110 0:32 / /mnt/rdma rw,nosuid,nodev,noexec,relatime - cgroup cgroup ro,rdma
`

const mountinfoCgroupV2 = `100 90 0:50 / / rw,relatime - overlay overlay rw
110 100 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate
`

func cgroupEnv(t *testing.T, mountinfo string, files ...string) *check.Env {
	t.Helper()
	env := testEnv(t)
	env.Context = &check.Context{InContainer: true}
	writeFile(t, env, "/proc/self/mountinfo", mountinfo)
	for _, f := range files {
		writeFile(t, env, f, "")
	}
	return env
}

// withWritable makes only the listed in-container paths writable.
func withWritable(t *testing.T, env *check.Env, paths ...string) {
	t.Helper()
	ok := map[string]bool{}
	for _, p := range paths {
		ok[env.Path(p)] = true
	}
	old := cgroupWritable
	cgroupWritable = func(p string) bool { return ok[p] }
	t.Cleanup(func() { cgroupWritable = old })
}

func TestCgroupEscapeReleaseAgent(t *testing.T) {
	env := cgroupEnv(t, mountinfoCgroupV1RW,
		"/sys/fs/cgroup/memory/release_agent", "/sys/fs/cgroup/memory/notify_on_release",
		"/sys/fs/cgroup/rdma/release_agent", "/sys/fs/cgroup/rdma/notify_on_release",
		"/sys/fs/cgroup/cpu,cpuacct/notify_on_release",
		"/sys/fs/cgroup/systemd/notify_on_release")
	withWritable(t, env,
		"/sys/fs/cgroup/rdma/release_agent", "/sys/fs/cgroup/rdma/notify_on_release",
		"/sys/fs/cgroup/memory/notify_on_release",
		"/sys/fs/cgroup/cpu,cpuacct/notify_on_release")
	fs, err := CgroupEscape{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 || fs[0].ID != "host.cgroup_escape.release_agent" || fs[1].ID != "host.cgroup_escape.notify_on_release" {
		t.Fatalf("got %v", findingIDs(fs))
	}
	if fs[0].Severity != check.High || fs[0].Evidence != "release_agent writable in cgroup v1 mount /sys/fs/cgroup/rdma (rdma)" {
		t.Errorf("release_agent: %+v", fs[0])
	}
	// memory: release_agent exists but is not writable, notify_on_release is.
	// systemd: nothing writable. rdma is reported once, under release_agent.
	ev := fs[1].Evidence
	if !strings.Contains(ev, "/sys/fs/cgroup/cpu,cpuacct (cpu,cpuacct)") || !strings.Contains(ev, "/sys/fs/cgroup/memory (memory)") ||
		strings.Contains(ev, "rdma") || strings.Contains(ev, "systemd") {
		t.Errorf("notify_on_release evidence = %q", ev)
	}
}

func TestCgroupEscapeQuiet(t *testing.T) {
	cases := []struct {
		name, mountinfo string
		files           []string
	}{
		// Even if access(2) said yes, read-only mounts (per-mount or
		// superblock) are skipped.
		{"v1 read-only", mountinfoCgroupV1RO, []string{"/sys/fs/cgroup/memory/notify_on_release", "/mnt/rdma/release_agent"}},
		{"v2", mountinfoCgroupV2, []string{"/sys/fs/cgroup/release_agent", "/sys/fs/cgroup/notify_on_release"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := cgroupEnv(t, tc.mountinfo, tc.files...)
			withWritable(t, env, tc.files...)
			fs, err := CgroupEscape{}.Run(context.Background(), env)
			if err != nil || len(fs) != 0 {
				t.Fatalf("got %v, %v", findingIDs(fs), err)
			}
		})
	}
}

func TestCgroupEscapeSkipsOutsideContainers(t *testing.T) {
	env := cgroupEnv(t, mountinfoCgroupV1RW, "/sys/fs/cgroup/rdma/release_agent")
	env.Context.InContainer = false
	withWritable(t, env, "/sys/fs/cgroup/rdma/release_agent")
	_, err := CgroupEscape{}.Run(context.Background(), env)
	if !strings.HasPrefix(err.Error(), "skipped:") {
		t.Fatalf("err = %v, want skip", err)
	}
}

func TestParseMountInfoSuperOptions(t *testing.T) {
	m, ok := parseMountInfoLine("112 110 0:31 / /sys/fs/cgroup/memory rw,nosuid - cgroup cgroup rw,memory")
	if !ok || strings.Join(m.SuperOptions, ",") != "rw,memory" || cgroupControllers(m.SuperOptions) != "memory" {
		t.Fatalf("got %+v", m)
	}
	if got := cgroupControllers([]string{"rw", "xattr", "name=systemd"}); got != "name=systemd" {
		t.Fatalf("controllers = %q", got)
	}
}

func TestAccessWritable(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/f", "")
	if !accessWritable(env.Path("/f")) {
		t.Error("temp file should be writable")
	}
	if accessWritable(env.Path("/missing")) {
		t.Error("missing file reported writable")
	}
}
