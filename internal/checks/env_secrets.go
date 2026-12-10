package checks

import (
	"context"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// EnvSecrets looks for credentials in the process environment. Anyone who
// gets code execution in this process can read them with `env`.
type EnvSecrets struct{}

func (EnvSecrets) ID() string       { return "secrets.env" }
func (EnvSecrets) Title() string    { return "Credentials in environment variables" }
func (EnvSecrets) Category() string { return "secrets" }

type valuePattern struct {
	name     string
	re       *regexp.Regexp
	severity check.Severity
}

var secretValuePatterns = []valuePattern{
	{"AWS access key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), check.High},
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), check.High},
	{"GitHub token", regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b`), check.High},
	{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`), check.High},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`), check.High},
	{"Stripe secret key", regexp.MustCompile(`\b(sk|rk)_live_[A-Za-z0-9]{20,}\b`), check.High},
	// AI providers and package registries: the keys most often found in
	// 2026 workloads (inference gateways, notebooks, CI images).
	{"Anthropic API key", regexp.MustCompile(`\bsk-ant-[a-z]+[0-9]*-[A-Za-z0-9_\-]{40,}`), check.High},
	{"OpenAI API key", regexp.MustCompile(`\bsk-(proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b`), check.High},
	{"Hugging Face token", regexp.MustCompile(`\bhf_[A-Za-z0-9]{34,}\b`), check.High},
	{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), check.High},
	{"PyPI token", regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}`), check.High},
	{"Docker Hub token", regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_\-]{27,}`), check.High},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), check.Medium},
	{"JWT", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), check.Medium},
	{"connection string with password", regexp.MustCompile(`\b[a-z][a-z0-9+.-]*://[^\s:/@]*:[^\s@/]+@[^\s/]+`), check.High},
}

var secretNameRe = regexp.MustCompile(`(?i)(PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH)`)

// Names that match secretNameRe but are not secrets (GIT_AUTHOR_NAME,
// OAUTH_TOKEN_URL, SECRET_NAME, AUTH_MODE...). A URL with embedded
// credentials is still caught by the connection-string value pattern.
var benignNameRe = regexp.MustCompile(`(?i)(_FILE|_PATH|_DIR|_URL|_URI|_ENDPOINT|_HOST|_PORT|_ENABLED|_USER(NAME)?|_NAME|_EMAIL|_TTL|_EXPIRES?|_TIMEOUT|_TYPE|_MODE|_METHOD|_PROVIDER|^PWD$|^OLDPWD$)$`)

func (EnvSecrets) Run(_ context.Context, env *check.Env) ([]check.Finding, error) {
	vars := env.Environ()
	sort.Strings(vars)

	byPattern := map[string][]string{}
	sev := map[string]check.Severity{}
	var named []string

	for _, kv := range vars {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || value == "" {
			continue
		}
		matched := false
		for _, p := range secretValuePatterns {
			if p.re.MatchString(value) {
				byPattern[p.name] = append(byPattern[p.name], name)
				sev[p.name] = p.severity
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		if secretNameRe.MatchString(name) && !benignNameRe.MatchString(name) && len(value) >= 8 {
			named = append(named, name)
		}
	}

	var out []check.Finding
	kinds := make([]string, 0, len(byPattern))
	for k := range byPattern {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		names := byPattern[kind]
		out = append(out, check.Finding{
			ID:          "secrets.env." + slug(kind),
			Severity:    sev[kind],
			Title:       fmt.Sprintf("%s in environment", kind),
			Impact:      "Anyone with code execution in this process can read the credential with `env` and use it outside the cluster.",
			Evidence:    "variables: " + strings.Join(names, ", ") + " (values redacted)",
			Remediation: "Mount secrets as files with tight permissions or fetch them at runtime from a secret manager; prefer short-lived credentials.",
		})
	}
	if len(named) > 0 {
		out = append(out, check.Finding{
			ID:          "secrets.env.named",
			Severity:    check.Medium,
			Title:       "Secret-looking environment variables",
			Impact:      "Variable names suggest passwords or tokens that are readable by any code running in this process.",
			Evidence:    "variables: " + strings.Join(named, ", ") + " (values redacted)",
			Remediation: "Move secrets out of the environment, or confirm these are not credentials.",
		})
	}
	if f := sharedProcessFinding(env); f != nil {
		out = append(out, *f)
	}
	return out, nil
}

// sharedProcessFinding reports other containers' processes whose
// environment this process can open, in a pod with shareProcessNamespace
// (PID 1 is the pause container). Files are opened and closed, never read;
// only process names (comm) are reported. hostPID is host.mounts' finding.
func sharedProcessFinding(env *check.Env) *check.Finding {
	cmd, err := os.ReadFile(env.Path("/proc/1/cmdline"))
	if err != nil {
		return nil
	}
	if arg0, _, _ := strings.Cut(string(cmd), "\x00"); path.Base(arg0) != "pause" || DetectHostPID(env) {
		return nil
	}
	selfNS, err := os.Readlink(env.Path("/proc/self/ns/mnt"))
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(env.Path("/proc"))
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 1 {
			pids = append(pids, pid)
		}
	}
	sort.Ints(pids)
	var seen []string
	for _, pid := range pids {
		dir := "/proc/" + strconv.Itoa(pid)
		ns, err := os.Readlink(env.Path(dir + "/ns/mnt"))
		if err != nil || ns == selfNS {
			continue // not accessible, or this container's own process
		}
		f, err := os.Open(env.Path(dir + "/environ"))
		if err != nil {
			continue
		}
		_ = f.Close()
		comm := "?"
		if b, err := os.ReadFile(env.Path(dir + "/comm")); err == nil {
			comm = sanitizeComm(string(b))
		}
		seen = append(seen, fmt.Sprintf("%s (pid %d)", comm, pid))
		if len(seen) == 10 {
			seen = append(seen, "…")
			break
		}
	}
	if len(seen) == 0 {
		return nil
	}
	return &check.Finding{
		ID:          "secrets.env.other_containers",
		Severity:    check.Medium,
		Title:       "Other containers' environments are readable (shared process namespace)",
		Impact:      "The pod shares one process namespace, so its other containers' processes (sidecars, agents) are visible: their /proc/<pid>/environ and their filesystem through /proc/<pid>/root are readable from here, with any credentials in them.",
		Evidence:    "environ readable for: " + strings.Join(seen, ", ") + " (contents not read)",
		Remediation: "Remove shareProcessNamespace: true from the pod spec, or run the containers as different users so they cannot open each other's /proc entries.",
	}
}

// sanitizeComm keeps a process name printable and short; comm is set by
// the process itself.
func sanitizeComm(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
		if b.Len() >= 16 {
			break
		}
	}
	if b.Len() == 0 {
		return "?"
	}
	return b.String()
}

func slug(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
			b.WriteByte('_')
		}
	}
	return strings.TrimSuffix(b.String(), "_")
}
