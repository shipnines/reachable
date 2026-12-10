package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Probes for AI/ML infrastructure: model servers, notebooks and job
// platforms that are often deployed without authentication. Each sends
// unauthenticated GETs only; where a body could hold secrets (Ray job
// specs carry runtime_env variables) the status code alone is used.

func probeOllama(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/tags", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"models":[{"name":"llama3.2:1b","model":…,"digest":…},…]}
	models, complete, ok := jsonList(body, "models")
	if !ok || !jsonElemsHave(models, map[string]string{"name": ""}) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.ollama",
		Severity: check.High,
		Title:    "Ollama API answers without authentication",
		Impact: "Anyone who reaches it can run the models (free GPU time, prompt data), pull arbitrary models onto the host's disk and delete " +
			"existing ones; Ollama has no authentication of its own.",
		Evidence:    url + " -> 200 without credentials " + countNote(len(models), complete, "model(s)"),
		Remediation: "Bind Ollama to 127.0.0.1 or put an authenticating proxy in front of it; restrict access with NetworkPolicy.",
	}, nil
}

// probeOpenAICompat checks an OpenAI-compatible server (vLLM, LiteLLM,
// LocalAI, text-generation-inference, …) for /v1/models without a key.
func probeOpenAICompat(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v1/models", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"object":"list","data":[{"id":"…","object":"model",…},…]}; LiteLLM
	// puts "data" first, so a reply cut at the read limit may never show
	// "object":"list" — then every element must say "object":"model".
	models, complete, ok := jsonList(body, "data")
	if !ok || !jsonElemsHave(models, map[string]string{"id": ""}) {
		return nil, nil
	}
	if complete {
		var list struct {
			Object string `json:"object"`
		}
		if json.Unmarshal([]byte(body), &list) != nil || list.Object != "list" {
			return nil, nil
		}
	} else if !jsonElemsHave(models, map[string]string{"object": "model"}) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.openai_api",
		Severity: check.Medium,
		Title:    "OpenAI-compatible model API answers without an API key",
		Impact: "Anyone who reaches it can run inference on your GPUs or, for a gateway such as LiteLLM, spend the upstream provider " +
			"keys it holds; prompts and completions of other users may be logged behind it.",
		Evidence:    url + " -> 200 without an API key " + countNote(len(models), complete, "model(s)"),
		Remediation: "Require an API key (vLLM --api-key, LiteLLM master_key, LocalAI API_KEY) and restrict access with NetworkPolicy.",
	}, nil
}

func probeJupyter(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/kernels", "http", "https")
	if err != nil {
		return nil, err
	}
	if code == http.StatusForbidden {
		// Jupyter Kernel Gateway and Enterprise Gateway refuse kernel
		// listing by default (list_kernels=False) but, without an
		// auth_token, still start kernels for anyone.
		return probeJupyterGateway(ctx, env, addr)
	}
	if code != http.StatusOK {
		return nil, nil
	}
	// [{"id":"…","name":"python3","execution_state":"idle",…},…]; a fresh
	// server answers []. null or other arrays are not Jupyter.
	kernels, complete, ok := jsonList(body, "")
	if !ok || !jsonElemsHave(kernels, map[string]string{"id": "", "name": ""}) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.jupyter",
		Severity: check.Critical,
		Title:    "Jupyter server answers without a token",
		Impact: "Jupyter runs code by design: anyone who reaches it can start a kernel and execute commands with the notebook's " +
			"credentials, mounted data and cloud identity.",
		Evidence:    url + " -> 200 without a token " + countNote(len(kernels), complete, "running kernel(s)"),
		Remediation: "Never set an empty token/password (ServerApp.token); put JupyterHub or an authenticating proxy in front and restrict access with NetworkPolicy.",
	}, nil
}

// probeJupyterGateway asks for the kernel specs after /api/kernels was
// refused. A Jupyter server with a token refuses this too; a 200 with
// kernel specs means kernels can be started without a token (POST
// /api/kernels, then code over the kernel's websocket). Spec names are
// counted, not recorded; nothing is started.
func probeJupyterGateway(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/kernelspecs", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"default":"python3","kernelspecs":{"python3":{"name":"python3","spec":{…},"resources":{…}}}}
	var specs struct {
		Default     *string                    `json:"default"`
		Kernelspecs map[string]json.RawMessage `json:"kernelspecs"`
	}
	if json.Unmarshal([]byte(body), &specs) != nil || specs.Default == nil || len(specs.Kernelspecs) == 0 {
		return nil, nil
	}
	for _, raw := range specs.Kernelspecs {
		if !jsonObjectHas(raw, map[string]string{"name": "", "spec": ""}) {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.jupyter",
		Severity: check.Critical,
		Title:    "Jupyter kernel gateway starts kernels without a token",
		Impact: "Kernel listing is turned off, but kernel creation is not: anyone who reaches it can start a kernel and execute " +
			"commands with the gateway's credentials, mounted data and cloud identity.",
		Evidence:    url + " -> 200 without a token after /api/kernels -> 403 (" + strconv.Itoa(len(specs.Kernelspecs)) + " kernel spec(s); nothing started)",
		Remediation: "Set an auth token (KG_AUTH_TOKEN / EG_AUTH_TOKEN, sent by the client in the Authorization header), keep the gateway reachable only from its notebook front end with NetworkPolicy, and do not expose it through a Service other workloads can reach.",
	}, nil
}

func probeRay(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/version", "http", "https")
	if err != nil || code != http.StatusOK || !strings.Contains(body, `"ray_version"`) {
		return nil, err
	}
	base := strings.TrimSuffix(url, "/api/version")
	// The job list carries entrypoints and runtime_env variables (often
	// credentials): only its status code is used, the body is not read.
	jobsCode, err := getStatus(ctx, env.InsecureHTTP, base+"/api/jobs/")
	if err != nil || jobsCode != http.StatusOK {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.ray",
		Severity: check.Critical,
		Title:    "Ray dashboard accepts job API requests without authentication",
		Impact: "The Ray Jobs API submits arbitrary shell commands to the cluster (exploited at scale as ShadowRay, CVE-2023-48022): " +
			"code execution on every Ray node with its GPUs, data and cloud credentials.",
		Evidence:    base + "/api/jobs/ -> 200 without credentials (response body not read)",
		Remediation: "Never expose the Ray dashboard (8265) beyond the cluster's own nodes; restrict it with NetworkPolicy and put an authenticating proxy in front for people.",
	}, nil
}

func probeMLflow(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/2.0/mlflow/experiments/search?max_results=1", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// An empty search returns {}; otherwise {"experiments":[{"experiment_id":…},…]}.
	var res map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &res) != nil || res == nil {
		return nil, nil
	}
	if len(res) != 0 {
		exps, complete, ok := jsonList(body, "experiments")
		if !ok || !complete || len(exps) == 0 || !jsonElemsHave(exps, map[string]string{"experiment_id": ""}) {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.mlflow",
		Severity: check.Medium,
		Title:    "MLflow tracking server answers without authentication",
		Impact: "Anyone who reaches it can read and change experiments, runs and registered models — including replacing a model " +
			"that production later loads — and learn the artifact store locations.",
		Evidence:    url + " -> 200 without credentials",
		Remediation: "Enable MLflow authentication (mlflow server --app-name basic-auth) or an authenticating proxy, and restrict access with NetworkPolicy.",
	}, nil
}

// probeKubeflowPipelines asks the Kubeflow Pipelines API server for its
// health, which states whether it runs in multi-user mode. In standalone
// mode (multi_user false, the default of standalone and many platform
// installs) the API has no authentication: anyone who reaches ml-pipeline
// can create a run whose steps are arbitrary containers, executed as the
// pipeline runner ServiceAccount. Multi-user mode relies on Istio to inject
// and check the user header and is not reported. Nothing is created.
func probeKubeflowPipelines(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/apis/v1beta1/healthz", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var h struct {
		CommitSHA string `json:"commit_sha"`
		TagName   string `json:"tag_name"`
		MultiUser *bool  `json:"multi_user"`
	}
	if json.Unmarshal([]byte(body), &h) != nil || h.MultiUser == nil || *h.MultiUser || (h.CommitSHA == "" && h.TagName == "") {
		return nil, nil
	}
	version := ""
	if h.TagName != "" {
		version = " " + truncate(h.TagName, 20)
	}
	return &check.Finding{
		ID:       "network.unauth_services.kubeflow_pipelines",
		Severity: check.Critical,
		Title:    "Kubeflow Pipelines API runs in standalone mode without authentication",
		Impact: "Anyone who reaches ml-pipeline can upload a pipeline and start a run whose steps are containers of their choice, " +
			"executed in the cluster as the pipeline runner ServiceAccount (often broadly privileged), and can read or delete every run and artifact.",
		Evidence:    url + " -> 200 without credentials (Kubeflow Pipelines" + version + ", multi_user=false; nothing created)",
		Remediation: "Run Kubeflow Pipelines in multi-user mode behind Istio with an AuthorizationPolicy (or put an authenticating proxy in front), narrow the pipeline runner ServiceAccount's RBAC, and restrict port 8888 of ml-pipeline with NetworkPolicy.",
	}, nil
}

// probeZeppelin asks an Apache Zeppelin server who the caller is. Without
// Shiro authentication (the default) every visitor is "anonymous" and can
// create notebooks whose paragraphs run shell, Python or Spark code on the
// server. Only the principal is used; the ticket field is not recorded.
func probeZeppelin(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/security/ticket", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var resp struct {
		Status string `json:"status"`
		Body   *struct {
			Principal string `json:"principal"`
		} `json:"body"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil || resp.Status != "OK" || resp.Body == nil || resp.Body.Principal != "anonymous" {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.zeppelin",
		Severity: check.Critical,
		Title:    "Apache Zeppelin allows anonymous access",
		Impact: "Zeppelin runs code by design: anyone who reaches it can create a notebook and run shell, Python or Spark " +
			"paragraphs on the server with its credentials, data access and cloud identity, and read every existing notebook.",
		Evidence:    url + " -> 200, principal \"anonymous\" (Shiro authentication off; ticket not recorded)",
		Remediation: "Enable Shiro authentication (conf/shiro.ini with a real realm, zeppelin.anonymous.allowed=false), disable the shell interpreter where it is not needed, and restrict the port with NetworkPolicy.",
	}, nil
}

// probeComfyUI asks a ComfyUI server for its system stats (OS, Python and
// ComfyUI versions, GPU list). ComfyUI has no authentication of its own:
// anyone who reaches it can queue workflows on its GPUs, upload files, and
// read every input and generated image; with ComfyUI-Manager (installed
// almost everywhere) at a weak security level, or with one of the many
// custom nodes that evaluate code, that becomes code execution, and exposed
// servers have been hijacked this way. The reply's argv (command line) and
// device names are not recorded. Nothing is queued.
func probeComfyUI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/system_stats", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var st struct {
		System *struct {
			OS             string `json:"os"`
			PythonVersion  string `json:"python_version"`
			EmbeddedPython *bool  `json:"embedded_python"`
			ComfyUIVersion string `json:"comfyui_version"`
		} `json:"system"`
		Devices []json.RawMessage `json:"devices"`
	}
	if json.Unmarshal([]byte(body), &st) != nil || st.System == nil || st.System.OS == "" ||
		st.System.PythonVersion == "" || st.System.EmbeddedPython == nil || st.Devices == nil {
		return nil, nil
	}
	version := ""
	if v := truncate(st.System.ComfyUIVersion, 20); v != "" {
		version = " " + v
	}
	return &check.Finding{
		ID:       "network.unauth_services.comfyui",
		Severity: check.High,
		Title:    "ComfyUI answers without authentication",
		Impact: "Anyone who reaches it can run workflows on its GPUs (cryptomining, abuse), upload files and read every input and " +
			"generated image; through ComfyUI-Manager node installs or custom nodes that evaluate code, exposed servers have been " +
			"turned into code execution with the server's credentials.",
		Evidence:    fmt.Sprintf("%s -> 200 without credentials (ComfyUI%s, %d device(s); command line and device names not recorded; nothing queued)", url, version, len(st.Devices)),
		Remediation: "Put ComfyUI behind an authenticating proxy, bind it to localhost (no --listen 0.0.0.0) where it is used by one person, keep ComfyUI-Manager at security_level normal or stricter, and restrict port 8188 with NetworkPolicy.",
	}, nil
}

// probeLangflow asks a Langflow server for its version, which it reports
// without authentication. Releases before 1.3.0 let anyone run Python on
// the server through the code validation endpoint (CVE-2025-3248, exploited
// in the wild); that endpoint is never called. Newer releases are reported
// as info only: whether they need a login (AUTO_LOGIN) cannot be told
// without fetching a session token, which is never done.
func probeLangflow(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/version", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var v struct {
		Version     string `json:"version"`
		MainVersion string `json:"main_version"`
		Package     string `json:"package"`
	}
	if json.Unmarshal([]byte(body), &v) != nil || v.Version == "" || v.MainVersion == "" ||
		!strings.HasPrefix(strings.ToLower(v.Package), "langflow") {
		return nil, nil
	}
	version := truncate(v.MainVersion, 20)
	if langflowBefore13(v.MainVersion) {
		return &check.Finding{
			ID:       "network.unauth_services.langflow_rce",
			Severity: check.Critical,
			Title:    "Langflow version allows unauthenticated code execution (CVE-2025-3248)",
			Impact: "Langflow before 1.3.0 runs Python sent to its code validation endpoint without authentication: anyone who reaches it " +
				"executes code on the server with its API keys for LLM providers, vector stores and databases (exploited in the wild).",
			Evidence:    url + " -> 200, Langflow " + version + " (version-based; the vulnerable endpoint was not called)",
			Remediation: "Upgrade Langflow to 1.3.0 or later, turn AUTO_LOGIN off and require API keys, rotate the credentials stored in its flows, and restrict port 7860 with NetworkPolicy.",
		}, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.langflow",
		Severity: check.Info,
		Title:    "Langflow server is reachable",
		Impact: "Langflow runs flows that call code and LLM providers with stored API keys; with AUTO_LOGIN on (its default in many " +
			"releases) anyone who reaches it is logged in as a superuser and can edit and run flows.",
		Evidence:    url + " -> 200, Langflow " + version + " (login requirement not tested; no token fetched)",
		Remediation: "Set LANGFLOW_AUTO_LOGIN=false with a superuser password, require API keys for the API, and restrict port 7860 with NetworkPolicy to the clients that need it.",
	}, nil
}

// langflowBefore13 reports whether a Langflow version such as "1.2.0" or
// "1.0.19.post2" is older than 1.3.0. Unparseable versions are not.
func langflowBefore13(v string) bool {
	major, minor, ok := majorMinor(v)
	return ok && (major < 1 || (major == 1 && minor < 3))
}

// probeTorchServe lists the models registered with a TorchServe management
// API (names counted, not recorded). Without token authorization (absent
// before 0.11, switched off later with disable_token_authorization) anyone
// who reaches the management port can unregister and rescale models and,
// where model registration is allowed (always before 0.11, with
// --enable-model-api since), register a model archive from a URL whose
// Python handler the server runs (the ShellTorch chain, CVE-2023-43654).
// The list does not tell which, so a second GET reads the version from
// TorchServe's API description: a server confirmed older than 0.11 is
// critical, 0.11+ or an unknown version high. With tokens on the API
// refuses with 400/401. An empty list is accepted only as the exact
// {"models": []} shape. Nothing is registered.
func probeTorchServe(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/models", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"models":[{"modelName":"…","modelUrl":"….mar"},…],"nextPageToken":"…"}
	models, complete, ok := jsonList(body, "models")
	if !ok || !jsonElemsHave(models, map[string]string{"modelName": "", "modelUrl": ""}) {
		return nil, nil
	}
	if len(models) == 0 {
		var top map[string]json.RawMessage
		if json.Unmarshal([]byte(body), &top) != nil || len(top) != 1 {
			return nil, nil
		}
	}
	evidence := url + " -> 200 without a token " + countNote(len(models), complete, "model(s)") + "; names not recorded, nothing registered"
	remediation := "Run TorchServe 0.11+ with token authorization on (do not set disable_token_authorization), bind the management API to localhost (management_address=http://127.0.0.1:8081), set allowed_urls to your model store, and restrict port 8081 with NetworkPolicy."
	// A second GET of TorchServe's own API description, for its version:
	// the answer decides whether registration is on by default.
	version := torchServeVersion(ctx, env, strings.TrimSuffix(url, "/models")+"/api-description")
	if version != "" {
		evidence += "; TorchServe " + truncate(version, 20)
	}
	if major, minor, ok := majorMinor(version); ok && major == 0 && minor < 11 {
		return &check.Finding{
			ID:       "network.unauth_services.torchserve",
			Severity: check.Critical,
			Title:    "TorchServe management API answers without token authorization",
			Impact: "Anyone who reaches the management port can register a model archive from a URL (always allowed before 0.11); " +
				"its handler is Python that TorchServe runs, so this is code execution on the model server with its credentials " +
				"and data (ShellTorch), besides unregistering or rescaling every model.",
			Evidence:    evidence,
			Remediation: remediation,
		}, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.torchserve",
		Severity: check.High,
		Title:    "TorchServe management API answers without token authorization",
		Impact: "Anyone who reaches the management port can unregister or rescale every model and, where model registration is " +
			"allowed (always before 0.11, with --enable-model-api since; not visible from here), register an archive from a URL " +
			"whose Python handler TorchServe runs: code execution on the model server with its credentials and data (ShellTorch).",
		Evidence:    evidence + " (model registration not tested)",
		Remediation: remediation + " Keep --enable-model-api off unless a deploy pipeline needs it.",
	}, nil
}

// torchServeVersion reads info.version from TorchServe's OpenAPI
// description ({"openapi":"3.0.1","info":{"title":"TorchServe APIs",
// "version":"0.10.0",…},"paths":{…}}). The description is long and the
// body may be cut at the read limit, so the object is streamed and
// decoding stops at "info". It returns "" when the reply is not
// TorchServe's or has no version.
func torchServeVersion(ctx context.Context, env *check.Env, url string) string {
	code, body, err := httpProbe(ctx, env, url)
	if err != nil || code != http.StatusOK {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return ""
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return ""
		}
		if key != "info" {
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return ""
			}
			continue
		}
		var info struct {
			Title   string `json:"title"`
			Version string `json:"version"`
		}
		if dec.Decode(&info) != nil || !strings.Contains(info.Title, "TorchServe") {
			return ""
		}
		return info.Version
	}
	return ""
}

// majorMinor parses the first two numeric parts of a version such as
// "0.11.1" or "1.0rc1".
func majorMinor(v string) (major, minor int, ok bool) {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	digits := parts[1]
	if i := strings.IndexFunc(digits, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		digits = digits[:i]
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(digits)
	if err1 != nil || err2 != nil || major < 0 || minor < 0 {
		return 0, 0, false
	}
	return major, minor, true
}
