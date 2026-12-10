package checks

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const fileSecretMarker = "SUPERSECRETVALUE"

func TestFileSecrets(t *testing.T) {
	env := testEnv(t, "HOME=/home/app", "PWD=/srv/web")
	files := []string{
		"/home/app/.aws/credentials",
		"/home/app/.kube/config",
		"/home/app/.docker/config.json",
		"/home/app/.ssh/id_ed25519",
		"/home/app/.git-credentials",
		"/root/.netrc",
		"/home/other/.pgpass",
		"/srv/web/.env",
		"/app/.env",
		"/etc/ssl/private/server.key",
		"/etc/ssl/private/sub/chain.pem",
		"/run/secrets/db_password",
		"/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
	}
	for _, f := range files {
		writeFile(t, env, f, fileSecretMarker)
	}
	// Must not be reported.
	writeFile(t, env, "/home/app/.ssh/id_ed25519.pub", "ssh-ed25519 AAAA")
	writeFile(t, env, "/home/app/.ssh/known_hosts", "host key")
	writeFile(t, env, "/etc/ssl/private/README", "not a key")
	writeFile(t, env, "/etc/ssl/private/ssl-cert-snakeoil.key", fileSecretMarker)
	writeFile(t, env, "/var/run/secrets/kubernetes.io/serviceaccount/token", fileSecretMarker)
	writeFile(t, env, "/run/secrets/..2026_12_09/db_password", fileSecretMarker)
	writeFile(t, env, "/app/.env.example", "")
	writeFile(t, env, "/home/app/.aws/config", "[default]")

	fs, err := FileSecrets{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]check.Severity{
		"secrets.files.aws_credentials": check.High,
		"secrets.files.kubeconfig":      check.High,
		"secrets.files.docker_config":   check.Medium,
		"secrets.files.ssh_private_key": check.High,
		"secrets.files.git_credentials": check.High,
		"secrets.files.netrc":           check.High,
		"secrets.files.pgpass":          check.High,
		"secrets.files.dotenv":          check.Medium,
		"secrets.files.tls_private_key": check.High,
		"secrets.files.mounted_secrets": check.Medium,
	}
	if len(fs) != len(want) {
		t.Errorf("got %d findings %v, want %d", len(fs), findingIDs(fs), len(want))
	}
	evidence := ""
	for _, f := range fs {
		sev, ok := want[f.ID]
		if !ok {
			t.Errorf("unexpected finding %s", f.ID)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s severity = %v, want %v", f.ID, f.Severity, sev)
		}
		if f.Title == "" || f.Impact == "" || f.Remediation == "" {
			t.Errorf("%s missing text fields", f.ID)
		}
		if strings.Contains(f.Evidence, fileSecretMarker) || strings.Contains(f.Evidence, env.Root) {
			t.Errorf("%s evidence leaks content or test root: %q", f.ID, f.Evidence)
		}
		evidence += f.Evidence + "\n"
	}
	for _, p := range files {
		if !strings.Contains(evidence, p) {
			t.Errorf("path %s not reported", p)
		}
	}
	for _, p := range []string{".pub", "known_hosts", "README", "kubernetes.io/serviceaccount", "..2026", ".env.example", ".aws/config", "snakeoil"} {
		if strings.Contains(evidence, p) {
			t.Errorf("false positive %q in evidence:\n%s", p, evidence)
		}
	}
}

func TestFileSecretsClean(t *testing.T) {
	env := testEnv(t, "HOME=/root")
	writeFile(t, env, "/var/run/secrets/kubernetes.io/serviceaccount/token", "x")
	writeFile(t, env, "/etc/hostname", "pod")
	fs, err := FileSecrets{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("expected no findings, got %v", findingIDs(fs))
	}
}

func TestFileSecretsUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read 0000 files")
	}
	env := testEnv(t, "HOME=/home/app")
	writeFile(t, env, "/home/app/.aws/credentials", fileSecretMarker)
	if err := os.Chmod(env.Path("/home/app/.aws/credentials"), 0); err != nil {
		t.Fatal(err)
	}
	fs, _ := FileSecrets{}.Run(context.Background(), env)
	if len(fs) != 0 {
		t.Fatalf("unreadable file reported: %v", findingIDs(fs))
	}
}

func TestFileSecretsSymlinkDedupAndNoDirFollow(t *testing.T) {
	env := testEnv(t)
	writeFile(t, env, "/run/secrets/api_key", fileSecretMarker)
	// /var/run -> /run, as on most distributions.
	if err := os.MkdirAll(env.Path("/var"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env.Path("/run"), env.Path("/var/run")); err != nil {
		t.Fatal(err)
	}
	// A symlinked directory inside a walked tree must not be followed.
	writeFile(t, env, "/outside/deep/key", fileSecretMarker)
	if err := os.Symlink(env.Path("/outside"), env.Path("/run/secrets/link")); err != nil {
		t.Fatal(err)
	}
	fs, _ := FileSecrets{}.Run(context.Background(), env)
	if len(fs) != 1 || fs[0].ID != "secrets.files.mounted_secrets" {
		t.Fatalf("got %v", findingIDs(fs))
	}
	if strings.Count(fs[0].Evidence, "api_key") != 1 || strings.Contains(fs[0].Evidence, "outside") || strings.Contains(fs[0].Evidence, "link") {
		t.Fatalf("evidence = %q", fs[0].Evidence)
	}
}

func TestFileSecretsWalkBounded(t *testing.T) {
	env := testEnv(t)
	// Deeper than fileSecretsMaxDepth: not reported.
	writeFile(t, env, "/run/secrets/a/b/c/d/e/deep", "x")
	for i := 0; i < fileSecretsMaxEntries+50; i++ {
		writeFile(t, env, fmt.Sprintf("/run/secrets/many/f%04d", i), "x")
	}
	fs, _ := FileSecrets{}.Run(context.Background(), env)
	if len(fs) != 1 {
		t.Fatalf("got %v", findingIDs(fs))
	}
	ev := fs[0].Evidence
	if strings.Contains(ev, "deep") {
		t.Errorf("walk went past max depth: %q", ev)
	}
	if !strings.Contains(ev, "more)") || !strings.Contains(ev, "walk stopped") {
		t.Errorf("expected truncation markers: %q", ev)
	}
	if n := strings.Count(ev, "/run/secrets/"); n != fileSecretsShowPaths {
		t.Errorf("shown %d paths, want %d", n, fileSecretsShowPaths)
	}
}

// In real pods /var/run is a symlink to /run, so walking /run/secrets
// reaches the ServiceAccount mount too; it must still be skipped.
func TestFileSecretsSkipsSATokenViaRun(t *testing.T) {
	env := testEnv(t, "HOME=/root")
	writeFile(t, env, "/run/secrets/kubernetes.io/serviceaccount/token", "x")
	writeFile(t, env, "/run/secrets/kubernetes.io/serviceaccount/ca.crt", "x")
	if err := os.MkdirAll(env.Path("/var"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env.Path("/run"), env.Path("/var/run")); err != nil {
		t.Fatal(err)
	}
	fs, err := FileSecrets{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("ServiceAccount token reported as mounted secret: %v %v", findingIDs(fs), fs)
	}

	// A real mounted secret next to it is still found, under /run.
	writeFile(t, env, "/run/secrets/db/password", "x")
	fs, _ = FileSecrets{}.Run(context.Background(), env)
	if len(fs) != 1 || fs[0].ID != "secrets.files.mounted_secrets" || !strings.Contains(fs[0].Evidence, "/run/secrets/db/password") {
		t.Fatalf("mounted secret not found: %v", fs)
	}
}

// The ServiceAccount dir is skipped even when only its resolved path
// matches (another symlinked alias of the mount).
func TestFileSecretsSkipsSATokenByRealPath(t *testing.T) {
	env := testEnv(t, "HOME=/root")
	writeFile(t, env, "/var/run/secrets/kubernetes.io/serviceaccount/token", "x")
	if err := os.MkdirAll(env.Path("/run/secrets/alias"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(env.Path("/var/run/secrets/kubernetes.io"), env.Path("/run/secrets/alias/kubernetes.io")); err != nil {
		t.Fatal(err)
	}
	s := &fileScan{env: env, seen: map[string]bool{}}
	if !s.isSATokenDir("/run/secrets/alias/kubernetes.io/serviceaccount", env.Path("/run/secrets/alias/kubernetes.io/serviceaccount")) {
		t.Fatal("aliased ServiceAccount dir not recognised")
	}
	if s.isSATokenDir("/run/secrets/db", env.Path("/run/secrets/db")) {
		t.Fatal("unrelated dir treated as ServiceAccount dir")
	}
}

// Cloud and tool CLIs keep long-lived credentials under the home directory;
// only the paths are reported.
func TestFileSecretsCLICredentialStores(t *testing.T) {
	env := testEnv(t, "HOME=/home/app")
	files := map[string]string{
		"/home/app/.config/gcloud/application_default_credentials.json": "secrets.files.gcloud_credentials",
		"/root/.config/gcloud/credentials.db":                           "secrets.files.gcloud_credentials",
		"/home/app/.azure/msal_token_cache.json":                        "secrets.files.azure_cli_credentials",
		"/home/ops/.azure/service_principal_entries.json":               "secrets.files.azure_cli_credentials",
		"/home/app/.config/gh/hosts.yml":                                "secrets.files.github_cli",
		"/root/.vault-token":                                            "secrets.files.vault_token",
		"/home/app/.terraform.d/credentials.tfrc.json":                  "secrets.files.terraform_credentials",
		"/home/app/.cache/huggingface/token":                            "secrets.files.huggingface_token",
		"/home/app/.npmrc":                                              "secrets.files.package_registry_config",
		"/home/ops/.pypirc":                                             "secrets.files.package_registry_config",
		"/home/app/.config/containers/auth.json":                        "secrets.files.container_registry_auth",
		"/run/containers/0/auth.json":                                   "secrets.files.container_registry_auth",
		"/home/ops/.config/helm/registry/config.json":                   "secrets.files.container_registry_auth",
		"/root/.my.cnf":                                                 "secrets.files.mysql_client_config",
		"/home/app/.s3cfg":                                              "secrets.files.object_storage_client",
		"/home/app/.mc/config.json":                                     "secrets.files.object_storage_client",
		"/home/ops/.config/rclone/rclone.conf":                          "secrets.files.object_storage_client",
		"/root/.boto":                                                   "secrets.files.object_storage_client",
		"/home/app/.oci/config":                                         "secrets.files.cloud_cli_credentials",
		"/home/app/.config/doctl/config.yaml":                           "secrets.files.cloud_cli_credentials",
		"/home/ops/.databrickscfg":                                      "secrets.files.cloud_cli_credentials",
		"/home/app/.m2/settings.xml":                                    "secrets.files.package_registry_config",
		"/home/app/.gradle/gradle.properties":                           "secrets.files.package_registry_config",
		"/root/.cargo/credentials.toml":                                 "secrets.files.package_registry_config",
		"/home/ops/.gem/credentials":                                    "secrets.files.package_registry_config",
		"/home/app/.yarnrc.yml":                                         "secrets.files.package_registry_config",
		"/home/app/.config/composer/auth.json":                          "secrets.files.package_registry_config",
		"/home/app/.nuget/NuGet/NuGet.Config":                           "secrets.files.package_registry_config",
		"/home/app/.config/glab-cli/config.yml":                         "secrets.files.gitlab_cli",
		"/home/app/.aws/cli/cache/3f2a9c.json":                          "secrets.files.aws_cli_cache",
		"/root/.aws/sso/cache/7d1e44.json":                              "secrets.files.aws_cli_cache",
	}
	for f := range files {
		writeFile(t, env, f, fileSecretMarker)
	}
	// Configuration next to the credentials is not a credential.
	writeFile(t, env, "/home/app/.config/gcloud/configurations/config_default", fileSecretMarker)
	writeFile(t, env, "/home/app/.azure/azureProfile.json", fileSecretMarker)
	writeFile(t, env, "/home/app/.config/gh/config.yml", fileSecretMarker)
	writeFile(t, env, "/home/app/.gradle/caches/modules-2/x.json", fileSecretMarker)
	writeFile(t, env, "/home/app/.aws/cli/cache/notes.txt", fileSecretMarker)
	writeFile(t, env, "/home/app/.aws/sso/cache/nested/x.json", fileSecretMarker)

	fs, err := FileSecrets{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fs {
		got[f.ID] = f.Evidence
		if strings.Contains(f.Evidence, fileSecretMarker) {
			t.Fatalf("file content in evidence: %q", f.Evidence)
		}
		for _, notCred := range []string{"config_default", "azureProfile", "gh/config.yml", "modules-2", "notes.txt", "nested"} {
			if strings.Contains(f.Evidence, notCred) {
				t.Fatalf("%s reported: %q", notCred, f.Evidence)
			}
		}
	}
	for path, id := range files {
		if !strings.Contains(got[id], path) {
			t.Errorf("%s: %s not in evidence %q", id, path, got[id])
		}
	}
	if len(got) != 13 {
		t.Errorf("got %d finding IDs, want 13: %v", len(got), findingIDs(fs))
	}
}
