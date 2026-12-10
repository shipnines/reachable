package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Probes for container registries and CI/CD systems. Lists are requested
// with a page size of one and reduced to a yes/no; where a list could carry
// secrets (Argo workflow specs) only the status code is used.

func probeDockerRegistry(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v2/_catalog?n=1", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var cat struct {
		Repositories *[]string `json:"repositories"`
	}
	if json.Unmarshal([]byte(body), &cat) != nil || cat.Repositories == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.docker_registry",
		Severity: check.High,
		Title:    "Container registry lists repositories without authentication",
		Impact: "Anyone who reaches it can pull every image (with the credentials and source baked into layers) and, unless pushes are " +
			"restricted separately, push a backdoored image that the cluster later runs.",
		Evidence:    url + " -> 200 without credentials",
		Remediation: "Enable registry authentication (htpasswd/token auth) for pull and push, and restrict access with NetworkPolicy.",
	}, nil
}

func probeHarbor(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v2.0/projects?page_size=1", "https", "http")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var projects []struct {
		ProjectID *int `json:"project_id"`
	}
	// An empty list means no public projects: nothing to report.
	if json.Unmarshal([]byte(body), &projects) != nil || len(projects) == 0 || projects[0].ProjectID == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:          "network.unauth_services.harbor_public",
		Severity:    check.Medium,
		Title:       "Harbor has public projects readable anonymously",
		Impact:      "Images in public projects can be pulled by anyone who reaches Harbor, including secrets and internal code baked into their layers.",
		Evidence:    url + " -> 200 with at least one project, without credentials",
		Remediation: "Make projects private unless they are meant to be public, and restrict access with NetworkPolicy.",
	}, nil
}

func probeNexus(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/service/rest/v1/repositories", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// [{"name":…,"format":"maven2","type":"hosted",…},…]; a large instance
	// lists hundreds of repositories and the reply is cut at the read limit.
	repos, complete, ok := jsonList(body, "")
	if !ok || len(repos) == 0 || !jsonElemsHave(repos, map[string]string{"name": "", "format": ""}) {
		return nil, nil
	}
	return &check.Finding{
		ID:          "network.unauth_services.nexus",
		Severity:    check.Medium,
		Title:       "Nexus Repository is readable anonymously",
		Impact:      "Anonymous users can browse and download artifacts from every repository the anonymous role can read: internal libraries, builds and their embedded configuration.",
		Evidence:    url + " -> 200 without credentials " + countNote(len(repos), complete, "repositories"),
		Remediation: "Disable anonymous access (Security → Anonymous Access) or limit the anonymous role, and restrict access with NetworkPolicy.",
	}, nil
}

func probeArgoWorkflows(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/version", "https", "http")
	if err != nil || code != http.StatusOK || !strings.Contains(body, `"version"`) || !strings.Contains(body, `"gitCommit"`) {
		return nil, err
	}
	base := strings.TrimSuffix(url, "/api/v1/version")
	// Workflow specs carry parameters and sometimes inline credentials:
	// only the status code of the list is used.
	wcode, err := getStatus(ctx, env.InsecureHTTP, base+"/api/v1/workflows/?listOptions.limit=1")
	if err != nil || wcode != http.StatusOK {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.argo_workflows",
		Severity: check.Critical,
		Title:    "Argo Workflows API accepts requests without a token",
		Impact: "The server runs in server auth mode for anonymous callers: anyone who reaches it can submit workflows, i.e. run any " +
			"container with the workflow ServiceAccount, and read every workflow's parameters and logs.",
		Evidence:    base + "/api/v1/workflows/ -> 200 without a token (response body not read)",
		Remediation: "Use --auth-mode=client (or sso), never server alone, and restrict port 2746 with NetworkPolicy.",
	}, nil
}

func probeAirflow(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/dags?limit=1", "http", "https")
	if err == nil && code == http.StatusNotFound {
		// Airflow 3 removed /api/v1; the same DAG list lives under /api/v2
		// (same scheme as the reply just received).
		v2 := strings.Replace(url, "/api/v1/", "/api/v2/", 1)
		url = v2
		code, body, err = httpProbe(ctx, env, v2)
	}
	if err != nil || code != http.StatusOK || !strings.Contains(body, `"dags"`) || !strings.Contains(body, `"total_entries"`) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.airflow",
		Severity: check.Critical,
		Title:    "Airflow REST API answers without authentication",
		Impact: "Anyone who reaches it can trigger and change DAG runs, read variables and connections (database and cloud " +
			"credentials) and task logs.",
		Evidence:    url + " -> 200 without credentials",
		Remediation: "Airflow 2: set auth_backends to a real backend (never airflow.api.auth.backend.default). Airflow 3: use a real auth manager (never SimpleAuthManager with simple_auth_manager_all_admins). Restrict access with NetworkPolicy.",
	}, nil
}

func probeTektonDashboard(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/apis/tekton.dev", "http", "https")
	if err != nil || code != http.StatusOK || !strings.Contains(body, `"APIGroup"`) || !strings.Contains(body, `"tekton.dev"`) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.tekton_dashboard",
		Severity: check.High,
		Title:    "Tekton Dashboard proxies the Kubernetes API without authentication",
		Impact: "The dashboard forwards requests with its own ServiceAccount: anyone who reaches it can read pipelines, logs and " +
			"(in read-write mode) create PipelineRuns that run arbitrary steps.",
		Evidence:    url + " -> 200 without credentials",
		Remediation: "Install the dashboard read-only, put an authenticating proxy (oauth2-proxy) in front, and restrict access with NetworkPolicy.",
	}, nil
}

// probeArgoRollouts asks an Argo Rollouts dashboard for its version. The
// dashboard has no authentication and acts with its own ServiceAccount:
// anyone who reaches it can promote, abort, retry, restart or change the
// image of rollouts in the namespaces it can see, i.e. decide what runs in
// production. Nothing is changed.
func probeArgoRollouts(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/version", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var v struct {
		RolloutsVersion string `json:"rolloutsVersion"`
	}
	if json.Unmarshal([]byte(body), &v) != nil || v.RolloutsVersion == "" {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.argo_rollouts",
		Severity: check.High,
		Title:    "Argo Rollouts dashboard answers without authentication",
		Impact: "The dashboard acts with its own ServiceAccount: anyone who reaches it can promote, abort, retry or restart " +
			"rollouts and set a rollout's image, deciding which code runs in the namespaces it manages.",
		Evidence:    url + " -> 200 without credentials (Argo Rollouts " + truncate(v.RolloutsVersion, 40) + "; nothing changed)",
		Remediation: "Do not run the dashboard in the cluster unattended (use `kubectl argo rollouts dashboard` locally), or put it behind an authenticating proxy, and restrict port 3100 with NetworkPolicy.",
	}, nil
}

// probePrefect asks a Prefect server (2.x/3.x) for its version, which it
// returns as a bare JSON string. Without PREFECT_SERVER_API_AUTH_STRING (or
// a proxy) the API has no authentication: anyone who reaches it can change
// a deployment's job variables (image, command, environment) and start a
// flow run, i.e. run code on the workers with their credentials, and read
// every flow run's parameters and logs. Nothing is changed.
func probePrefect(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/admin/version", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var v string
	if json.Unmarshal([]byte(body), &v) != nil || !prefectVersion(v) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.prefect",
		Severity: check.Critical,
		Title:    "Prefect server API answers without authentication",
		Impact: "Anyone who reaches it can change a deployment's job variables (image, command, environment) and start a flow run, " +
			"which runs their code on the workers with the workers' credentials, and can read every run's parameters and logs.",
		Evidence:    url + " -> 200 without credentials (Prefect " + truncate(v, 20) + "; nothing changed)",
		Remediation: "Set PREFECT_SERVER_API_AUTH_STRING (basic auth) or put the server behind an authenticating proxy, keep secrets in Prefect blocks backed by a secret manager, and restrict port 4200 with NetworkPolicy.",
	}, nil
}

// prefectVersion accepts the major.minor[.patch][suffix] form Prefect
// reports, e.g. "3.1.4" or "2.20.16+12.g3e9a1b2".
func prefectVersion(v string) bool {
	if len(v) < 3 || len(v) > 40 || (v[0] != '2' && v[0] != '3') || v[1] != '.' || v[2] < '0' || v[2] > '9' {
		return false
	}
	return true
}

// probePortainer asks Portainer whether an administrator account exists.
// A fresh instance answers 404 "No administrator account found" until the
// first visitor creates one: whoever reaches it first becomes admin of the
// Docker and Kubernetes environments it manages (a container with the host
// mounted is then one click away). Recent releases stop an uninitialised
// instance after a few minutes, so one that still answers is claimable now.
// A 204 (admin exists) is not reported. Nothing is created.
func probePortainer(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/users/admin/check", "http", "https")
	if err != nil || code != http.StatusNotFound {
		return nil, err
	}
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal([]byte(body), &e) != nil || !strings.HasPrefix(e.Message, "No administrator account found") {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.portainer_uninitialized",
		Severity: check.Critical,
		Title:    "Portainer has no administrator yet: the first visitor becomes admin",
		Impact: "Anyone who reaches it can create the administrator account and then control every Docker and Kubernetes " +
			"environment Portainer manages: start privileged containers with the host filesystem mounted, read secrets, run anything.",
		Evidence:    url + " -> 404 \"No administrator account found\" (admin not created; nothing sent)",
		Remediation: "Create the administrator now (or deploy with --admin-password-file), restart Portainer to confirm it is initialised, and restrict ports 9000/9443 with NetworkPolicy to operators.",
	}, nil
}

// probeDagster asks a Dagster webserver (formerly dagit) for its version.
// Open-source Dagster has no authentication: whoever reaches the webserver
// uses its GraphQL API to launch runs of any job with run config of their
// choosing, re-execute, terminate and delete runs, wipe asset
// materializations, switch schedules and sensors, and read every run's
// logs. Only a webserver started with --read-only refuses the mutations,
// and its info endpoint does not say which; nothing is launched to find
// out. Dagit before 1.3 answers /dagit_info instead (the second request is
// made only when the first is a 404).
func probeDagster(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/server_info", "http", "https")
	if err != nil {
		return nil, err
	}
	key := "dagster_webserver_version"
	if code == http.StatusNotFound {
		key = "dagit_version"
		url, code, body, err = anonGET(ctx, env, addr, "/dagit_info", "http", "https")
		if err != nil {
			return nil, err
		}
	}
	if code != http.StatusOK {
		return nil, nil
	}
	var info map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &info) != nil {
		return nil, nil
	}
	var web, core string
	if json.Unmarshal(info[key], &web) != nil || json.Unmarshal(info["dagster_version"], &core) != nil ||
		!dagsterVersion(web) || !dagsterVersion(core) {
		return nil, nil
	}
	if _, ok := info["dagster_graphql_version"]; !ok {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.dagster",
		Severity: check.High,
		Title:    "Dagster webserver answers without authentication",
		Impact: "Open-source Dagster has no authentication: anyone who reaches it can launch any job with run config of their choosing " +
			"(often shell commands, SQL or paths), terminate and delete runs, wipe asset materializations, toggle schedules and sensors, " +
			"and read every run's logs. Only a webserver started with --read-only refuses the changes.",
		Evidence:    url + " -> 200 without credentials (Dagster " + truncate(core, 20) + "; nothing launched)",
		Remediation: "Put the webserver behind an authenticating proxy (OAuth2 Proxy, an ingress with SSO), run instances that only need viewing with --read-only, and restrict port 3000 with NetworkPolicy.",
	}, nil
}

// dagsterVersion accepts Dagster's version strings ("1.9.3", "0.15.8",
// "1!0+dev" on development installs).
func dagsterVersion(v string) bool {
	return len(v) >= 3 && len(v) <= 30 && v[0] >= '0' && v[0] <= '9' && strings.IndexAny(v, ".!") > 0 &&
		!strings.ContainsAny(v, "\r\n\t ")
}

// probeArtifactory lists JFrog Artifactory's repositories as the anonymous
// user. With anonymous access off the API answers 401; with it on, the list
// holds the repositories the anonymous user may read, and each one's
// artifacts can be downloaded. Repository keys are not recorded.
func probeArtifactory(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/artifactory/api/repositories", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// [{"key":"libs-release-local","type":"LOCAL","url":"http://…/artifactory/libs-release-local","packageType":"Maven"},…]
	repos, complete, ok := jsonList(body, "")
	if !ok || len(repos) == 0 || !jsonElemsHave(repos, map[string]string{"key": "", "type": "", "url": ""}) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.artifactory",
		Severity: check.Medium,
		Title:    "JFrog Artifactory is readable anonymously",
		Impact: "Anonymous users can browse and download artifacts from every repository the anonymous user can read: internal " +
			"libraries, release builds and container images with the configuration and secrets baked into them.",
		Evidence:    url + " -> 200 without credentials " + countNote(len(repos), complete, "repositories") + " (keys not recorded)",
		Remediation: "Turn off anonymous access (Administration → Security → General) or remove the anonymous user's read permissions, and restrict ports 8081/8082 with NetworkPolicy.",
	}, nil
}
