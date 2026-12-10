package checks

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// FileSecrets looks for credential files that this process can read.
// It opens candidates read-only to test access and never reads their
// content; only paths end up in findings.
type FileSecrets struct{}

func (FileSecrets) ID() string       { return "secrets.files" }
func (FileSecrets) Title() string    { return "Readable credential files" }
func (FileSecrets) Category() string { return "secrets" }

// Walk limits keep the check fast and bounded on large mounts.
const (
	fileSecretsMaxDepth   = 4
	fileSecretsMaxEntries = 2000
	fileSecretsMaxHomes   = 32
	fileSecretsShowPaths  = 15
)

// snakeoilKey is the self-signed placeholder key that Debian/Ubuntu's
// ssl-cert package generates in many base images. No client trusts its
// certificate, so it is not a credential worth reporting as high.
const snakeoilKey = "ssl-cert-snakeoil.key"

// saTokenDir is the Kubernetes ServiceAccount mount, reported by k8s.sa_token.
const saTokenDir = "/var/run/secrets/kubernetes.io/serviceaccount"

type fileKind struct {
	id          string
	severity    check.Severity
	title       string
	impact      string
	remediation string
}

var (
	kindAWS = fileKind{"aws_credentials", check.High, "AWS credentials file readable",
		"Static AWS access keys can be used from anywhere until they are rotated.",
		"Use an instance/pod role (IRSA, Pod Identity) instead of static keys; never bake ~/.aws/credentials into images."}
	kindKubeconfig = fileKind{"kubeconfig", check.High, "kubeconfig readable",
		"A kubeconfig usually carries cluster credentials (token, client certificate or exec plugin) for a user other than this pod.",
		"Remove kubeconfig files from workloads; use the pod's own ServiceAccount with minimal RBAC."}
	kindDocker = fileKind{"docker_config", check.Medium, "Docker client config readable",
		"docker config.json often stores registry credentials that allow pulling or pushing images.",
		"Use imagePullSecrets on the node/ServiceAccount instead of a docker config inside the container."}
	kindSSH = fileKind{"ssh_private_key", check.High, "SSH private key readable",
		"An SSH private key may open other hosts or git remotes.",
		"Do not ship SSH keys in images or volumes; use deploy keys mounted only where needed, or short-lived certificates."}
	kindGit = fileKind{"git_credentials", check.High, "git credential store readable",
		".git-credentials stores git hosting tokens in plain text.",
		"Remove the credential store; use a credential helper with short-lived tokens."}
	kindNetrc = fileKind{"netrc", check.High, ".netrc readable",
		".netrc stores plain-text logins for HTTP/FTP hosts.",
		"Remove .netrc from the workload; inject credentials at runtime from a secret manager."}
	kindPgpass = fileKind{"pgpass", check.High, ".pgpass readable",
		".pgpass stores PostgreSQL passwords in plain text.",
		"Remove .pgpass; use a secret manager or IAM database authentication."}
	kindGcloud = fileKind{"gcloud_credentials", check.High, "gcloud credentials readable",
		"gcloud's application default credentials or credential database hold refresh tokens or service account keys that work from anywhere.",
		"Do not ship ~/.config/gcloud in images or volumes; use GKE Workload Identity for the pod's Google identity."}
	kindAzureCLI = fileKind{"azure_cli_credentials", check.High, "Azure CLI credentials readable",
		"The Azure CLI token cache and service principal entries hold refresh tokens or client secrets for Azure tenants.",
		"Do not ship ~/.azure in images or volumes; use Azure Workload Identity for the pod's Azure identity."}
	kindGHCLI = fileKind{"github_cli", check.High, "GitHub CLI credentials readable",
		"gh stores its OAuth token in ~/.config/gh/hosts.yml when no keyring is available, with access to the user's repositories.",
		"Remove the gh config from the workload; use a short-lived, narrowly scoped token injected at runtime."}
	kindVaultToken = fileKind{"vault_token", check.High, "Vault token file readable",
		"~/.vault-token is the Vault CLI's login token, valid for every secret its policies allow until it expires.",
		"Do not leave a CLI token in the workload; use the Vault agent or Kubernetes auth with short TTLs."}
	kindTerraform = fileKind{"terraform_credentials", check.High, "Terraform CLI credentials readable",
		"credentials.tfrc.json holds API tokens for HCP Terraform / Terraform Enterprise, which can run plans with the workspaces' cloud credentials.",
		"Remove the Terraform CLI credentials from the workload; use short-lived team or run tokens injected at runtime."}
	kindHFToken = fileKind{"huggingface_token", check.High, "Hugging Face token file readable",
		"The cached Hugging Face token gives access to the account's private models and datasets, and write access if the token allows it.",
		"Do not bake the token into images or volumes; inject a read-only fine-grained token at runtime."}
	kindRegistryRC = fileKind{"package_registry_config", check.Medium, "Package registry config readable",
		"Package manager configs (.npmrc, .pypirc, .yarnrc.yml, Maven settings.xml, gradle.properties, Cargo, RubyGems, Composer and NuGet credentials) " +
			"often carry publish tokens or repository passwords, which can push a malicious release of the organisation's packages.",
		"Keep registry tokens out of images; inject a read-only token at build time and never ship it in the final image."}
	kindGitLabCLI = fileKind{"gitlab_cli", check.High, "GitLab CLI credentials readable",
		"glab stores its personal access token in ~/.config/glab-cli/config.yml, with the user's access to GitLab projects, CI variables and runners.",
		"Remove the glab config from the workload; use a short-lived, narrowly scoped token (CI job token, project access token) injected at runtime."}
	kindAWSCache = fileKind{"aws_cli_cache", check.High, "AWS CLI credential cache readable",
		"The AWS CLI caches temporary role credentials (~/.aws/cli/cache) and IAM Identity Center access tokens (~/.aws/sso/cache), usable from anywhere until they expire, often hours.",
		"Do not ship or share ~/.aws caches; use the pod's own identity (IRSA, Pod Identity) and keep CLI sessions on workstations."}
	kindRegistryAuth = fileKind{"container_registry_auth", check.Medium, "Container registry credentials readable",
		"Podman, Buildah, Skopeo and Helm keep registry logins in auth.json / registry config.json, which allow pulling private images or pushing over them.",
		"Do not ship registry logins in images or volumes; use imagePullSecrets for pulls and short-lived CI tokens for pushes."}
	kindMyCnf = fileKind{"mysql_client_config", check.High, "MySQL client config readable",
		"~/.my.cnf usually holds a MySQL user and password in plain text for the client tools.",
		"Remove .my.cnf from the workload; inject database credentials at runtime from a secret manager or use IAM database authentication."}
	kindObjectStore = fileKind{"object_storage_client", check.High, "Object storage client credentials readable",
		"s3cmd, boto, the MinIO client and rclone store static access keys (and often several remotes) in their config files, usable from anywhere until rotated.",
		"Remove the client config from the workload; use the pod's cloud identity (IRSA, Workload Identity) or short-lived keys injected at runtime."}
	kindCloudCLI = fileKind{"cloud_cli_credentials", check.High, "Cloud CLI credentials readable",
		"The OCI CLI config (with its API signing key), the DigitalOcean doctl config and the Databricks CLI config hold long-lived API credentials for those accounts.",
		"Do not ship CLI configs or API keys in images or volumes; use workload identity or short-lived tokens injected at runtime."}
	kindDotenv = fileKind{"dotenv", check.Medium, ".env file readable",
		".env files commonly hold database passwords and API keys for the application.",
		"Do not ship .env files in images; inject configuration from Secrets at runtime and keep secrets out of the image."}
	kindTLSKey = fileKind{"tls_private_key", check.High, "TLS private key readable",
		"A TLS private key lets an attacker impersonate the service or decrypt captured traffic.",
		"Restrict key files to the owning user (0600) and run the workload as a different, unprivileged user where possible."}
	kindMounted = fileKind{"mounted_secrets", check.Medium, "Mounted secret files readable",
		"Secrets mounted into the container are readable by any code running as this user.",
		"Mount only the secrets this workload needs, with defaultMode 0400 and a non-root user; prefer short-lived credentials."}
)

type fileHit struct {
	kind fileKind
	path string
}

func (FileSecrets) Run(ctx context.Context, env *check.Env) ([]check.Finding, error) {
	s := &fileScan{env: env, seen: map[string]bool{}}

	for _, home := range homeDirs(env) {
		if ctx.Err() != nil {
			break
		}
		s.try(kindAWS, path.Join(home, ".aws/credentials"))
		s.try(kindKubeconfig, path.Join(home, ".kube/config"))
		s.try(kindDocker, path.Join(home, ".docker/config.json"))
		s.try(kindGit, path.Join(home, ".git-credentials"))
		s.try(kindNetrc, path.Join(home, ".netrc"))
		s.try(kindPgpass, path.Join(home, ".pgpass"))
		s.try(kindGcloud, path.Join(home, ".config/gcloud/application_default_credentials.json"))
		s.try(kindGcloud, path.Join(home, ".config/gcloud/credentials.db"))
		s.try(kindAzureCLI, path.Join(home, ".azure/msal_token_cache.json"))
		s.try(kindAzureCLI, path.Join(home, ".azure/accessTokens.json"))
		s.try(kindAzureCLI, path.Join(home, ".azure/service_principal_entries.json"))
		s.try(kindGHCLI, path.Join(home, ".config/gh/hosts.yml"))
		s.try(kindVaultToken, path.Join(home, ".vault-token"))
		s.try(kindTerraform, path.Join(home, ".terraform.d/credentials.tfrc.json"))
		s.try(kindHFToken, path.Join(home, ".cache/huggingface/token"))
		s.try(kindHFToken, path.Join(home, ".huggingface/token"))
		s.try(kindRegistryRC, path.Join(home, ".npmrc"))
		s.try(kindRegistryRC, path.Join(home, ".pypirc"))
		for _, f := range []string{".yarnrc.yml", ".m2/settings.xml", ".gradle/gradle.properties", ".cargo/credentials.toml",
			".cargo/credentials", ".gem/credentials", ".config/composer/auth.json", ".composer/auth.json", ".nuget/NuGet/NuGet.Config"} {
			s.try(kindRegistryRC, path.Join(home, f))
		}
		s.try(kindGitLabCLI, path.Join(home, ".config/glab-cli/config.yml"))
		for _, d := range []string{".aws/cli/cache", ".aws/sso/cache"} {
			s.walk(ctx, path.Join(home, d), 1, func(rel string) (fileKind, bool) {
				return kindAWSCache, strings.HasSuffix(rel, ".json")
			})
		}
		s.try(kindRegistryAuth, path.Join(home, ".config/containers/auth.json"))
		s.try(kindRegistryAuth, path.Join(home, ".config/helm/registry/config.json"))
		s.try(kindMyCnf, path.Join(home, ".my.cnf"))
		s.try(kindObjectStore, path.Join(home, ".s3cfg"))
		s.try(kindObjectStore, path.Join(home, ".boto"))
		s.try(kindObjectStore, path.Join(home, ".mc/config.json"))
		s.try(kindObjectStore, path.Join(home, ".config/rclone/rclone.conf"))
		s.try(kindCloudCLI, path.Join(home, ".oci/config"))
		s.try(kindCloudCLI, path.Join(home, ".config/doctl/config.yaml"))
		s.try(kindCloudCLI, path.Join(home, ".databrickscfg"))
		s.walk(ctx, path.Join(home, ".ssh"), 1, func(rel string) (fileKind, bool) {
			base := path.Base(rel)
			if strings.HasPrefix(base, "id_") && !strings.HasSuffix(base, ".pub") {
				return kindSSH, true
			}
			return fileKind{}, false
		})
	}

	// Rootful Podman/Buildah/Skopeo keep logins under /run (XDG_RUNTIME_DIR
	// for rootless users is /run/user/<uid>, also covered).
	s.try(kindRegistryAuth, "/run/containers/0/auth.json")
	if os.Getuid() > 0 {
		s.try(kindRegistryAuth, "/run/user/"+strconv.Itoa(os.Getuid())+"/containers/auth.json")
	}

	dotenvDirs := []string{"/app"}
	if wd := workDir(env); wd != "" {
		dotenvDirs = append([]string{wd}, dotenvDirs...)
	}
	for _, d := range dotenvDirs {
		s.try(kindDotenv, path.Join(d, ".env"))
	}

	s.walk(ctx, "/etc/ssl/private", fileSecretsMaxDepth, func(rel string) (fileKind, bool) {
		if path.Base(rel) == snakeoilKey {
			return fileKind{}, false
		}
		if strings.HasSuffix(rel, ".pem") || strings.HasSuffix(rel, ".key") {
			return kindTLSKey, true
		}
		return fileKind{}, false
	})
	for _, d := range []string{"/run/secrets", "/var/run/secrets"} {
		s.walk(ctx, d, fileSecretsMaxDepth, func(string) (fileKind, bool) { return kindMounted, true })
	}

	return s.findings(), nil
}

type fileScan struct {
	env       *check.Env
	seen      map[string]bool // resolved host paths already reported
	hits      []fileHit
	entries   int
	truncated bool
	saReal    string // resolved ServiceAccount dir; "-" when absent
}

// readable reports whether p (an in-system absolute path) is a non-empty
// regular file this process can open for reading. Content is never read.
func (s *fileScan) readable(p string) bool {
	full := s.env.Path(p)
	st, err := os.Stat(full)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return false
	}
	f, err := os.Open(full)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func (s *fileScan) try(k fileKind, p string) {
	if !s.readable(p) {
		return
	}
	key := s.env.Path(p)
	if real, err := filepath.EvalSymlinks(key); err == nil {
		key = real
	}
	if s.seen[key] {
		return
	}
	s.seen[key] = true
	s.hits = append(s.hits, fileHit{kind: k, path: p})
}

// walk visits files under dir (in-system path) up to maxDepth levels deep
// and reports the ones classify accepts. It does not descend into symlinked
// directories, skips Kubernetes "..data" bookkeeping entries and the
// ServiceAccount token directory, and stops after fileSecretsMaxEntries.
func (s *fileScan) walk(ctx context.Context, dir string, maxDepth int, classify func(rel string) (fileKind, bool)) {
	root := s.env.Path(dir)
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return
	}
	_ = filepath.WalkDir(root, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if ctx.Err() != nil {
			return fs.SkipAll
		}
		if s.entries >= fileSecretsMaxEntries {
			s.truncated = true
			return fs.SkipAll
		}
		s.entries++
		rel, rerr := filepath.Rel(root, full)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		inSystem := path.Join(dir, rel)
		if rel != "." && strings.HasPrefix(path.Base(rel), "..") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if s.isSATokenDir(inSystem, full) || (rel != "." && strings.Count(rel, "/")+1 >= maxDepth) {
				return fs.SkipDir
			}
			return nil
		}
		if k, ok := classify(rel); ok {
			s.try(k, inSystem)
		}
		return nil
	})
}

// isSATokenDir reports whether a directory is the ServiceAccount mount,
// which k8s.sa_token reports. /var/run is usually a symlink to /run, so the
// mount is also reached as /run/secrets/kubernetes.io/serviceaccount.
func (s *fileScan) isSATokenDir(inSystem, full string) bool {
	if inSystem == saTokenDir || inSystem == strings.TrimPrefix(saTokenDir, "/var") {
		return true
	}
	if s.saReal == "" {
		s.saReal = "-"
		if real, err := filepath.EvalSymlinks(s.env.Path(saTokenDir)); err == nil {
			s.saReal = real
		}
	}
	real, err := filepath.EvalSymlinks(full)
	return err == nil && real == s.saReal
}

func (s *fileScan) findings() []check.Finding {
	byKind := map[string][]string{}
	kinds := map[string]fileKind{}
	for _, h := range s.hits {
		byKind[h.kind.id] = append(byKind[h.kind.id], h.path)
		kinds[h.kind.id] = h.kind
	}
	ids := make([]string, 0, len(byKind))
	for id := range byKind {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var out []check.Finding
	for _, id := range ids {
		k := kinds[id]
		paths := byKind[id]
		sort.Strings(paths)
		shown := paths
		extra := ""
		if len(shown) > fileSecretsShowPaths {
			extra = fmt.Sprintf(" (+%d more)", len(shown)-fileSecretsShowPaths)
			shown = shown[:fileSecretsShowPaths]
		}
		ev := "readable: " + strings.Join(shown, ", ") + extra + " (contents not read)"
		if s.truncated {
			ev += fmt.Sprintf("; walk stopped after %d entries", fileSecretsMaxEntries)
		}
		out = append(out, check.Finding{
			ID:          "secrets.files." + k.id,
			Severity:    k.severity,
			Title:       k.title,
			Impact:      k.impact,
			Evidence:    ev,
			Remediation: k.remediation,
		})
	}
	return out
}

// homeDirs returns candidate home directories as in-system paths: $HOME,
// /root and every directory under /home (capped).
func homeDirs(env *check.Env) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		p = path.Clean(p)
		if p == "" || p == "." || p == "/" || seen[p] || len(out) >= fileSecretsMaxHomes {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	if h := env.Getenv("HOME"); strings.HasPrefix(h, "/") {
		add(h)
	}
	add("/root")
	if entries, err := os.ReadDir(env.Path("/home")); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				add(path.Join("/home", e.Name()))
			}
		}
	}
	return out
}

// workDir returns the current working directory as an in-system path.
func workDir(env *check.Env) string {
	if wd := env.Getenv("PWD"); strings.HasPrefix(wd, "/") {
		return path.Clean(wd)
	}
	if env.Root == "" || env.Root == "/" {
		if wd, err := os.Getwd(); err == nil {
			return wd
		}
	}
	return ""
}
