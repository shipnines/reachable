package checks

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Kernel matches the running kernel's version against a small table of
// container-escape CVEs (kernel_cves.go). Containers share the node's
// kernel, so a vulnerable kernel is an escape path from every pod on it.
// Version-based only: distribution kernels carry backported fixes, so
// every finding is low and says to verify.
type Kernel struct{}

func (Kernel) ID() string       { return "host.kernel" }
func (Kernel) Title() string    { return "Kernel version vs. container-escape CVEs" }
func (Kernel) Category() string { return "host" }

const kernelVerify = " Version-based; distro backports may already include the fix — verify."

// kver is a kernel version. subKnown is false when the sublevel was not
// learned (Debian/Ubuntu report "6.1.0-18-amd64": the .0 is not the
// upstream sublevel).
type kver struct {
	maj, min, sub int
	subKnown      bool
}

func (v kver) String() string {
	if !v.subKnown {
		return fmt.Sprintf("%d.%d.x", v.maj, v.min)
	}
	return fmt.Sprintf("%d.%d.%d", v.maj, v.min, v.sub)
}

func (v kver) less(o kver) bool {
	if v.maj != o.maj {
		return v.maj < o.maj
	}
	if v.min != o.min {
		return v.min < o.min
	}
	return v.sub < o.sub
}

var kverRe = regexp.MustCompile(`^(\d+)\.(\d+)(?:\.(\d+))?`)

// parseKver parses the leading "X.Y[.Z]" of a kernel release string.
func parseKver(s string) (kver, bool) {
	m := kverRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return kver{}, false
	}
	v := kver{subKnown: true}
	v.maj, _ = strconv.Atoi(m[1])
	v.min, _ = strconv.Atoi(m[2])
	if m[3] != "" {
		v.sub, _ = strconv.Atoi(m[3])
	}
	return v, true
}

// vendorKernelRe matches enterprise vendor kernel builds: RHEL and its
// rebuilds (Rocky, Alma, CentOS Stream, Oracle RHCK "el9", Oracle UEK
// "el9uek") and Amazon Linux ("amzn2", "amzn2023"). They keep an old
// upstream base for years and backport fixes into it, so the upstream
// version says nothing about which fixes are in: only the vendor's errata
// for the exact build do.
var vendorKernelRe = regexp.MustCompile(`\.(el\d+(?:_\d+)?(?:uek)?|amzn\d+)(?:[._]|$)`)

var debianVersionRe = regexp.MustCompile(`\bDebian (\d+\.\d+\.\d+)-`)

// runningKernel returns the upstream version of the running kernel and
// where it came from.
func runningKernel(env *check.Env) (kver, string, error) {
	b, err := os.ReadFile(env.Path("/proc/sys/kernel/osrelease"))
	if err != nil {
		return kver{}, "", err
	}
	release := strings.TrimSpace(string(b))
	v, ok := parseKver(release)
	if !ok {
		return kver{}, "", fmt.Errorf("unrecognised kernel release %q", truncate(release, 64))
	}
	// Ubuntu: "Ubuntu 5.15.0-91.101-generic 5.15.131"; the last field is
	// the upstream version the build is based on.
	if b, err := os.ReadFile(env.Path("/proc/version_signature")); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 0 {
			if u, ok := parseKver(f[len(f)-1]); ok && u.maj == v.maj && u.min == v.min {
				return u, "/proc/version_signature (release " + truncate(release, 64) + ")", nil
			}
		}
	}
	// Debian: /proc/version contains "Debian 6.1.76-1".
	if b, err := os.ReadFile(env.Path("/proc/version")); err == nil {
		if m := debianVersionRe.FindStringSubmatch(string(b)); m != nil {
			if u, ok := parseKver(m[1]); ok && u.maj == v.maj && u.min == v.min {
				return u, "/proc/version (release " + truncate(release, 64) + ")", nil
			}
		}
	}
	// "X.Y.0-<abi>": distro ABI numbering, the sublevel is unknown.
	prefix := kverRe.FindString(release)
	if v.sub == 0 && strings.Count(prefix, ".") == 2 && strings.HasPrefix(release[len(prefix):], "-") {
		v.subKnown = false
	}
	return v, "/proc/sys/kernel/osrelease (" + truncate(release, 64) + ")", nil
}

// kernelAffected reports whether v is in c's upstream affected range. With
// an unknown sublevel, a branch that received a stable fix is assumed
// fixed (distribution kernels track their stable branch); a branch that
// never got one is reported.
func kernelAffected(v kver, c kernelCVE) bool {
	intro, _ := parseKver(c.introduced)
	fixed, _ := parseKver(c.fixed)
	if v.less(intro) || !v.less(fixed) {
		return false
	}
	for _, s := range c.stable {
		sv, _ := parseKver(s)
		if sv.maj == v.maj && sv.min == v.min {
			return v.subKnown && v.less(sv)
		}
	}
	return true
}

func (Kernel) Run(_ context.Context, env *check.Env) ([]check.Finding, error) {
	v, source, err := runningKernel(env)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, check.Skip("no /proc/sys/kernel/osrelease (not Linux)")
		}
		return nil, err
	}
	b, _ := os.ReadFile(env.Path("/proc/sys/kernel/osrelease"))
	if release := strings.TrimSpace(string(b)); vendorKernelRe.MatchString(release) {
		return nil, check.Skip("vendor kernel %s: fixes are backported without changing the upstream version, so version matching does not apply; check the vendor's errata for this build", truncate(release, 64))
	}
	var out []check.Finding
	for _, c := range kernelCVEs {
		if !kernelAffected(v, c) {
			continue
		}
		fixedIn := c.fixed
		if len(c.stable) > 0 {
			fixedIn += ", stable " + strings.Join(c.stable, ", ")
		}
		out = append(out, check.Finding{
			ID:          "host.kernel." + strings.ToLower(strings.ReplaceAll(c.id, "-", "_")),
			Severity:    check.Low,
			Title:       fmt.Sprintf("Kernel version is in the affected range of %s (%s)", c.id, c.name),
			Impact:      c.impact + kernelVerify,
			Evidence:    fmt.Sprintf("kernel %s from %s; upstream affected from %s, fixed in %s", v, source, c.introduced, fixedIn),
			Remediation: fmt.Sprintf("Check your distribution's security tracker for %s in this exact kernel build; if it is not fixed, update the node kernel / node image. Blocking unprivileged user namespaces and keeping the RuntimeDefault seccomp profile removes most container paths to these bugs.", c.id),
		})
	}
	return out, nil
}
