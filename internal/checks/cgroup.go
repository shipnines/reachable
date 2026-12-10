package checks

import (
	"context"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// CgroupEscape looks for the preconditions of the classic cgroup v1
// release_agent container escape (CVE-2022-0492 and the older privileged
// variant): a cgroup v1 hierarchy mounted read-write with a release_agent
// or notify_on_release file this process may write. It only stats files
// and asks the kernel whether they are writable (access(2)); it never
// opens anything for writing.
type CgroupEscape struct{}

func (CgroupEscape) ID() string       { return "host.cgroup_escape" }
func (CgroupEscape) Title() string    { return "cgroup v1 release_agent escape" }
func (CgroupEscape) Category() string { return "host" }

// cgroupWritable reports whether the file at p is writable by this process.
// A variable so tests do not depend on running as root.
var cgroupWritable = accessWritable

func (CgroupEscape) Run(_ context.Context, env *check.Env) ([]check.Finding, error) {
	if env.Context != nil && !env.Context.InContainer {
		// On a host, root writing its own cgroup files is not an escape.
		return nil, check.Skip("not running in a container")
	}
	mounts, err := ReadMountInfo(env)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, check.Skip("no /proc/self/mountinfo")
		}
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}

	var releaseAgent, notify []string
	seen := map[string]bool{}
	for _, m := range mounts {
		// cgroup2 has no release_agent; a read-only mount cannot be used.
		if m.FSType != "cgroup" || m.ReadOnly() || contains(m.SuperOptions, "ro") || seen[m.MountPoint] {
			continue
		}
		seen[m.MountPoint] = true
		label := m.MountPoint
		if c := cgroupControllers(m.SuperOptions); c != "" {
			label += " (" + c + ")"
		}
		ra := path.Join(m.MountPoint, "release_agent")
		if exists(env.Path(ra)) && cgroupWritable(env.Path(ra)) {
			releaseAgent = append(releaseAgent, label)
			continue
		}
		nr := path.Join(m.MountPoint, "notify_on_release")
		if exists(env.Path(nr)) && cgroupWritable(env.Path(nr)) {
			notify = append(notify, label)
		}
	}
	sort.Strings(releaseAgent)
	sort.Strings(notify)

	var out []check.Finding
	if len(releaseAgent) > 0 {
		out = append(out, check.Finding{
			ID:       "host.cgroup_escape.release_agent",
			Severity: check.High,
			Title:    "Writable cgroup v1 release_agent",
			Impact: "The release_agent is a program path the host kernel runs as root when a cgroup empties. Writing it (kernels before the CVE-2022-0492 fix, or with CAP_SYS_ADMIN) " +
				"and enabling notify_on_release runs any command as root on the node: a full container escape.",
			Evidence:    "release_agent writable in cgroup v1 mount " + strings.Join(releaseAgent, ", "),
			Remediation: "Do not mount the cgroup v1 hierarchy read-write into containers (drop privileged: true, do not bind /sys/fs/cgroup rw); keep the default seccomp/AppArmor profiles, which block mount and unshare; patch the kernel for CVE-2022-0492 or move to cgroup v2.",
		})
	}
	if len(notify) > 0 {
		out = append(out, check.Finding{
			ID:       "host.cgroup_escape.notify_on_release",
			Severity: check.High,
			Title:    "Writable cgroup v1 notify_on_release",
			Impact: "A writable cgroup v1 hierarchy lets this process create cgroups and enable notify_on_release, the trigger half of the release_agent escape. " +
				"With the hierarchy root (its release_agent) mounted or mountable elsewhere, that runs a command as root on the node.",
			Evidence:    "notify_on_release writable (release_agent not writable here) in cgroup v1 mount " + strings.Join(notify, ", "),
			Remediation: "Mount cgroups read-only in containers (the runtime default) or move to cgroup v2; drop privileged: true and CAP_SYS_ADMIN.",
		})
	}
	return out, nil
}

// cgroupControllers returns the cgroup v1 controllers named in the super
// options, e.g. "memory" or "cpu,cpuacct" ("name=systemd" is kept as is).
func cgroupControllers(opts []string) string {
	var cs []string
	for _, o := range opts {
		switch {
		case o == "rw" || o == "ro" || strings.HasPrefix(o, "relatime") || strings.HasPrefix(o, "no") ||
			(strings.Contains(o, "=") && !strings.HasPrefix(o, "name=")) || o == "xattr" || o == "clone_children" || o == "cpuset_v2_mode":
			continue
		}
		cs = append(cs, o)
	}
	return strings.Join(cs, ",")
}
