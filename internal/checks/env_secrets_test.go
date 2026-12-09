package checks

import (
	"context"
	"strings"
	"testing"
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
