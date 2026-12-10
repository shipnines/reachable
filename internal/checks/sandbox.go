package checks

import (
	"context"
	"os"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Sandbox reports missing kernel sandboxing for this process: seccomp,
// AppArmor / SELinux confinement and no_new_privs. These are the layers
// that turn a kernel bug or a stray capability into a blocked syscall
// instead of a container escape.
type Sandbox struct{}

func (Sandbox) ID() string       { return "host.sandbox" }
func (Sandbox) Title() string    { return "Kernel sandboxing (seccomp, AppArmor/SELinux)" }
func (Sandbox) Category() string { return "host" }

// SELinux types that mean "not confined like a container".
var selinuxUnconfined = []string{"spc_t", "unconfined_t", "kernel_t", "initrc_t", "unconfined_service_t"}

func (Sandbox) Run(_ context.Context, env *check.Env) ([]check.Finding, error) {
	if env.Context == nil || !env.Context.InContainer {
		return nil, check.Skip("not running in a container")
	}
	status, err := readStatus(env)
	if err != nil {
		return nil, check.Skip("cannot read /proc/self/status: %v", err)
	}
	var out []check.Finding

	if v, ok := status["Seccomp"]; ok && strings.TrimSpace(v) == "0" {
		out = append(out, check.Finding{
			ID:          "host.sandbox.no_seccomp",
			Severity:    check.Medium,
			Title:       "No seccomp filter is applied",
			Impact:      "Every syscall is available, including the ones most kernel container escapes rely on (unshare, keyctl, bpf, io_uring, mount).",
			Evidence:    "Seccomp: 0 in /proc/self/status",
			Remediation: "Set securityContext.seccompProfile.type: RuntimeDefault (or enforce it cluster-wide with Pod Security Admission 'restricted').",
		})
	}

	if label, kind, ok := lsmLabel(env); ok {
		if f := lsmFinding(label, kind); f != nil {
			out = append(out, *f)
		}
	}

	nnp, hasNNP := status["NoNewPrivs"]
	uid := -1
	if f := strings.Fields(status["Uid"]); len(f) >= 2 {
		uid, _ = strconv.Atoi(f[1])
	}
	if hasNNP && strings.TrimSpace(nnp) == "0" && uid > 0 {
		out = append(out, check.Finding{
			ID:          "host.sandbox.privilege_escalation",
			Severity:    check.Low,
			Title:       "Privilege escalation is not blocked (no_new_privs is off)",
			Impact:      "setuid binaries or file capabilities in the image can raise this non-root process to root or add capabilities.",
			Evidence:    "NoNewPrivs: 0, effective UID " + strconv.Itoa(uid),
			Remediation: "Set securityContext.allowPrivilegeEscalation: false.",
		})
	}
	return out, nil
}

// lsmLabel returns the current AppArmor profile or SELinux context.
func lsmLabel(env *check.Env) (label, kind string, ok bool) {
	for _, p := range []string{"/proc/self/attr/apparmor/current", "/proc/self/attr/current"} {
		b, err := os.ReadFile(env.Path(p))
		if err != nil {
			continue
		}
		l := strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
		if l == "" {
			continue
		}
		if strings.Count(l, ":") >= 3 { // user:role:type:level
			return l, "selinux", true
		}
		return l, "apparmor", true
	}
	return "", "", false
}

func lsmFinding(label, kind string) *check.Finding {
	switch kind {
	case "apparmor":
		if label != "unconfined" && !strings.HasSuffix(label, "(unconfined)") && !strings.HasSuffix(label, "(complain)") {
			return nil
		}
		return &check.Finding{
			ID:          "host.sandbox.apparmor_unconfined",
			Severity:    check.Medium,
			Title:       "AppArmor does not confine this container",
			Impact:      "Mount, ptrace and /proc writes that the runtime's default profile blocks are allowed, which removes a common escape barrier.",
			Evidence:    "AppArmor profile: " + label,
			Remediation: "Remove appArmorProfile: Unconfined (or the unconfined annotation) and use RuntimeDefault.",
		}
	case "selinux":
		parts := strings.Split(label, ":")
		typ := parts[2]
		for _, u := range selinuxUnconfined {
			if typ == u {
				return &check.Finding{
					ID:          "host.sandbox.selinux_unconfined",
					Severity:    check.Medium,
					Title:       "SELinux does not confine this container",
					Impact:      "The process runs with an unconfined SELinux type, so host files and processes are not protected by container_t policy.",
					Evidence:    "SELinux context: " + label,
					Remediation: "Run with the default container_t type; avoid seLinuxOptions.type spc_t and privileged mode.",
				}
			}
		}
	}
	return nil
}
