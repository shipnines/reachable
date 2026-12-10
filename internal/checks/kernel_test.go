package checks

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func kernelEnv(t *testing.T, osrelease string, extra ...string) *check.Env {
	t.Helper()
	env := testEnv(t)
	writeFile(t, env, "/proc/sys/kernel/osrelease", osrelease+"\n")
	for i := 0; i+1 < len(extra); i += 2 {
		writeFile(t, env, extra[i], extra[i+1])
	}
	return env
}

func TestKernelCVEs(t *testing.T) {
	cases := []struct {
		name    string
		release string
		extra   []string
		want    []string
	}{
		{"vanilla 5.10.50", "5.10.50", nil, []string{"cve_2022_0847", "cve_2022_0185", "cve_2024_1086"}},
		{"5.10 past stable fixes", "5.10.102", nil, []string{"cve_2024_1086"}}, // 5.10 backport not in table: over-report
		{"5.15.30", "5.15.30-custom", nil, []string{"cve_2023_0386", "cve_2024_1086"}},
		{"5.15.149 fixed", "5.15.149", nil, nil},
		{"5.15.90 before overlayfs fix", "5.15.90", nil, []string{"cve_2023_0386", "cve_2024_1086"}},
		{"5.15.91 overlayfs fixed", "5.15.91", nil, []string{"cve_2024_1086"}},
		{"6.1.76 fixed", "6.1.76-cloud", nil, nil},
		{"6.1.8 before overlayfs fix", "6.1.8", nil, []string{"cve_2023_0386", "cve_2024_1086"}},
		{"6.0 eol", "6.0.19", nil, []string{"cve_2023_0386", "cve_2024_1086"}},
		{"6.8 clean", "6.8.0", nil, nil},
		{"current", "6.18.44-fc-v1422", nil, nil},
		{"old 4.4", "4.4.0", nil, []string{"cve_2024_1086"}},
		{"before all", "3.10.0", nil, nil},
		// Ubuntu: sublevel from /proc/version_signature.
		{"ubuntu signature", "5.15.0-91-generic", []string{"/proc/version_signature", "Ubuntu 5.15.0-91.101-generic 5.15.131\n"}, []string{"cve_2024_1086"}},
		// Debian: sublevel from /proc/version.
		{"debian version", "6.1.0-18-amd64", []string{"/proc/version", "Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)\n"}, nil},
		// Unknown sublevel: branches with a stable fix are assumed fixed.
		{"ubuntu no signature", "5.15.0-91-generic", nil, nil},
		{"unknown sublevel no stable fix", "5.11.0-49-generic", nil, []string{"cve_2022_0847", "cve_2022_0185", "cve_2023_0386", "cve_2024_1086"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs, err := Kernel{}.Run(context.Background(), kernelEnv(t, tc.release, tc.extra...))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range fs {
				got = append(got, strings.TrimPrefix(f.ID, "host.kernel."))
				if f.Severity != check.Low || !strings.Contains(f.Impact, "verify") {
					t.Errorf("%s: severity %v, impact %q", f.ID, f.Severity, f.Impact)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestKernelEvidence(t *testing.T) {
	fs, _ := Kernel{}.Run(context.Background(), kernelEnv(t, "6.1.0-18-amd64", "/proc/version", "Linux version 6.1.0-18-amd64 Debian 6.1.70-1\n"))
	if len(fs) == 0 || !strings.Contains(fs[0].Evidence, "kernel 6.1.70 from /proc/version (release 6.1.0-18-amd64)") {
		t.Fatalf("got %+v", fs)
	}
	fs, _ = Kernel{}.Run(context.Background(), kernelEnv(t, "5.11.0-49-generic"))
	if len(fs) == 0 || !strings.Contains(fs[0].Evidence, "kernel 5.11.x from /proc/sys/kernel/osrelease (5.11.0-49-generic)") {
		t.Fatalf("got %+v", fs)
	}
}

func TestKernelSkipsAndErrors(t *testing.T) {
	if _, err := (Kernel{}).Run(context.Background(), testEnv(t)); err == nil || !strings.HasPrefix(err.Error(), "skipped:") {
		t.Fatalf("missing osrelease: %v", err)
	}
	if _, err := (Kernel{}).Run(context.Background(), kernelEnv(t, "garbage")); err == nil {
		t.Fatal("garbage release accepted")
	}
}

// The table must stay well-formed: parseable versions, stable fixes inside
// the affected range, one entry per branch.
func TestKernelCVETable(t *testing.T) {
	for _, c := range kernelCVEs {
		intro, ok1 := parseKver(c.introduced)
		fixed, ok2 := parseKver(c.fixed)
		if !ok1 || !ok2 || !intro.less(fixed) {
			t.Errorf("%s: bad range %s..%s", c.id, c.introduced, c.fixed)
		}
		branches := map[[2]int]bool{}
		for _, s := range c.stable {
			sv, ok := parseKver(s)
			if !ok || sv.less(intro) || !sv.less(fixed) || branches[[2]int{sv.maj, sv.min}] {
				t.Errorf("%s: bad stable fix %s", c.id, s)
			}
			branches[[2]int{sv.maj, sv.min}] = true
		}
	}
}

// Enterprise vendor kernels (RHEL and its rebuilds, Oracle, Amazon Linux)
// keep an old upstream base and backport fixes for a decade: 5.14.0-687.el9
// has had every fix in the table for years, and its upstream branch never
// got stable fixes, so version matching would report all of them on every
// such node. The check is skipped with the reason instead. Seen on Rocky
// Linux 9 (k3s).
func TestKernelVendorBuildsSkipped(t *testing.T) {
	for _, release := range []string{
		"5.14.0-687.10.1.el9_8.0.1.x86_64",
		"5.14.0-741.22.1.el9_9.x86_64",
		"4.18.0-553.el8_10.x86_64",
		"6.12.0-55.9.1.el10_0.x86_64",
		"5.15.0-300.163.18.el9uek.x86_64",
		"6.1.119-129.201.amzn2023.x86_64",
		"5.10.230-223.885.amzn2.x86_64",
	} {
		fs, err := Kernel{}.Run(context.Background(), kernelEnv(t, release))
		var skip *check.SkipError
		if len(fs) != 0 || !errors.As(err, &skip) {
			t.Errorf("%s: findings %v, err %v; want skipped", release, findingIDs(fs), err)
			continue
		}
		if !strings.Contains(skip.Reason, release) || !strings.Contains(skip.Reason, "errata") {
			t.Errorf("%s: reason %q", release, skip.Reason)
		}
	}
	// Not vendor builds: still matched.
	for _, release := range []string{"5.11.0-49-generic", "6.0.19", "5.10.50-elastic"} {
		if _, err := (Kernel{}).Run(context.Background(), kernelEnv(t, release)); err != nil {
			t.Errorf("%s: %v", release, err)
		}
	}
}
