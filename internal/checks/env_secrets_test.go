package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestEnvSecrets(t *testing.T) {
	env := testEnv(t,
		"PATH=/usr/bin",
		"HOME=/root",
		"AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP",
		"DATABASE_URL=postgres://app:s3cr3tpass@db:5432/app",
		"DB_PASSWORD=hunter2hunter2",
		"DB_PASSWORD_FILE=/run/secrets/db",
		"REDIS_HOST=redis",
		"API_TOKEN=short",
	)
	fs, err := EnvSecrets{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"secrets.env.aws_access_key", "secrets.env.connection_string_with_password", "secrets.env.named"} {
		if !hasFinding(fs, id) {
			t.Errorf("missing %s in %v", id, findingIDs(fs))
		}
	}
	for _, f := range fs {
		if strings.Contains(f.Evidence, "s3cr3t") || strings.Contains(f.Evidence, "AKIA") || strings.Contains(f.Evidence, "hunter2") {
			t.Errorf("secret value leaked into evidence: %q", f.Evidence)
		}
		if f.ID == "secrets.env.named" {
			if !strings.Contains(f.Evidence, "DB_PASSWORD") {
				t.Errorf("DB_PASSWORD not reported: %q", f.Evidence)
			}
			if strings.Contains(f.Evidence, "DB_PASSWORD_FILE") || strings.Contains(f.Evidence, "API_TOKEN") {
				t.Errorf("false positive in %q", f.Evidence)
			}
		}
	}
}

func TestEnvSecretsClean(t *testing.T) {
	env := testEnv(t, "PATH=/usr/bin", "LANG=C.UTF-8", "PWD=/app")
	fs, _ := EnvSecrets{}.Run(context.Background(), env)
	if len(fs) != 0 {
		t.Fatalf("expected no findings, got %v", findingIDs(fs))
	}
}

// Names that contain AUTH/TOKEN/SECRET but hold no credential must not be
// reported; a Redis URL with only a password must be.
func TestEnvSecretsNamesAndPasswordOnlyURL(t *testing.T) {
	env := testEnv(t,
		"GIT_AUTHOR_NAME=Jane Developer",
		"GIT_AUTHOR_EMAIL=jane@example.com",
		"OAUTH_TOKEN_URL=https://login.example.com/oauth/token",
		"SECRET_NAME=app-db-credentials",
		"AUTH_MODE=password",
		"VAULT_SECRET_ID=0f3c1a9e-1111-2222-3333-444455556666",
		"CACHE=redis://:r3dispass@cache:6379/0",
	)
	fs, err := EnvSecrets{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var named, conn string
	for _, f := range fs {
		switch f.ID {
		case "secrets.env.named":
			named = f.Evidence
		case "secrets.env.connection_string_with_password":
			conn = f.Evidence
		}
		if strings.Contains(f.Evidence, "r3dispass") {
			t.Errorf("secret value leaked: %q", f.Evidence)
		}
	}
	if !strings.Contains(conn, "CACHE") {
		t.Errorf("password-only redis URL not reported: %v", findingIDs(fs))
	}
	if !strings.Contains(named, "VAULT_SECRET_ID") {
		t.Errorf("VAULT_SECRET_ID not reported: %q", named)
	}
	for _, n := range []string{"GIT_AUTHOR", "OAUTH_TOKEN_URL", "SECRET_NAME", "AUTH_MODE"} {
		if strings.Contains(named, n) {
			t.Errorf("false positive %s in %q", n, named)
		}
	}
}

// AI provider and package registry keys. The values are assembled at run
// time so that no literal in the repository looks like a real key to
// secret scanners.
func TestEnvSecretsAIAndRegistryKeys(t *testing.T) {
	rep := strings.Repeat
	cases := []struct {
		name, value, want string
	}{
		{"anthropic", "sk-" + "ant-api03-" + rep("Ab3_-", 18), "secrets.env.anthropic_api_key"},
		{"openai project", "sk-" + "proj-" + rep("xY9_", 20), "secrets.env.openai_api_key"},
		{"openai legacy", "sk-" + rep("a1", 10) + "T3Blbk" + "FJ" + rep("b2", 10), "secrets.env.openai_api_key"},
		{"hugging face", "hf" + "_" + rep("Qz", 17), "secrets.env.hugging_face_token"},
		{"npm", "npm" + "_" + rep("k7", 18), "secrets.env.npm_token"},
		{"pypi", "pypi-" + "AgEIcHlwaS5vcmc" + rep("Zm9v", 15), "secrets.env.pypi_token"},
		{"docker hub", "dckr" + "_pat_" + rep("Hq-", 10), "secrets.env.docker_hub_token"},
		// Look-alikes that must not match a key pattern.
		{"short sk", "sk-test", ""},
		{"hf word", "hf_enabled", ""},
		{"npm config", "npm_config_cache", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// A neutral name, so only the value pattern can match.
			env := testEnv(t, "MODEL_CONF="+tc.value)
			fs, err := EnvSecrets{}.Run(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(fs) != 0 {
					t.Fatalf("got %v", findingIDs(fs))
				}
				return
			}
			if len(fs) != 1 || fs[0].ID != tc.want {
				t.Fatalf("got %v, want %s", findingIDs(fs), tc.want)
			}
			if strings.Contains(fs[0].Evidence, tc.value) || !strings.Contains(fs[0].Evidence, "MODEL_CONF") {
				t.Fatalf("evidence %q", fs[0].Evidence)
			}
		})
	}
}

// shareProcessNamespace: PID 1 is pause, other containers' processes are
// listed by name when their environ can be opened; this container's own
// processes (same mount namespace) and unreadable ones are not.
func TestEnvSecretsSharedProcessNamespace(t *testing.T) {
	setup := func(t *testing.T, init string) *check.Env {
		env := testEnv(t)
		writeFile(t, env, "/proc/1/cmdline", init+"\x00")
		link := func(p, target string) {
			full := env.Path(p)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, full); err != nil {
				t.Fatal(err)
			}
		}
		link("/proc/self/ns/mnt", "mnt:[100]")
		// pid 7: our own container; 12: envoy sidecar; 20: unreadable
		// (no ns link); 31: sidecar with an escape-laden name.
		link("/proc/7/ns/mnt", "mnt:[100]")
		writeFile(t, env, "/proc/7/environ", "X=1")
		link("/proc/12/ns/mnt", "mnt:[200]")
		writeFile(t, env, "/proc/12/environ", "SECRET="+fileSecretMarker)
		writeFile(t, env, "/proc/12/comm", "envoy\n")
		writeFile(t, env, "/proc/20/comm", "vault\n")
		link("/proc/31/ns/mnt", "mnt:[300]")
		writeFile(t, env, "/proc/31/environ", "A=b")
		writeFile(t, env, "/proc/31/comm", "agent\x1b[31m\n")
		return env
	}
	fs, err := EnvSecrets{}.Run(context.Background(), setup(t, "/pause"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "secrets.env.other_containers" {
		t.Fatalf("got %v", findingIDs(fs))
	}
	if want := "environ readable for: envoy (pid 12), agent[31m (pid 31) (contents not read)"; fs[0].Evidence != want {
		t.Fatalf("evidence %q, want %q", fs[0].Evidence, want)
	}
	// Without the pause container as PID 1 nothing is reported.
	if fs, _ := (EnvSecrets{}).Run(context.Background(), setup(t, "/usr/bin/app")); len(fs) != 0 {
		t.Fatalf("got %v", findingIDs(fs))
	}
}
