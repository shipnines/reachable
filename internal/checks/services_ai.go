package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/rsk0-app/reachable/internal/check"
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
	var tags struct {
		Models *[]json.RawMessage `json:"models"`
	}
	if json.Unmarshal([]byte(body), &tags) != nil || tags.Models == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.ollama",
		Severity: check.High,
		Title:    "Ollama API answers without authentication",
		Impact: "Anyone who reaches it can run the models (free GPU time, prompt data), pull arbitrary models onto the host's disk and delete " +
			"existing ones; Ollama has no authentication of its own.",
		Evidence:    fmt.Sprintf("%s -> 200 without credentials (%d model(s))", url, len(*tags.Models)),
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
	var list struct {
		Object string             `json:"object"`
		Data   *[]json.RawMessage `json:"data"`
	}
	if json.Unmarshal([]byte(body), &list) != nil || list.Object != "list" || list.Data == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.openai_api",
		Severity: check.Medium,
		Title:    "OpenAI-compatible model API answers without an API key",
		Impact: "Anyone who reaches it can run inference on your GPUs or, for a gateway such as LiteLLM, spend the upstream provider " +
			"keys it holds; prompts and completions of other users may be logged behind it.",
		Evidence:    fmt.Sprintf("%s -> 200 without an API key (%d model(s))", url, len(*list.Data)),
		Remediation: "Require an API key (vLLM --api-key, LiteLLM master_key, LocalAI API_KEY) and restrict access with NetworkPolicy.",
	}, nil
}

func probeJupyter(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/kernels", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var kernels []json.RawMessage
	if json.Unmarshal([]byte(body), &kernels) != nil {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.jupyter",
		Severity: check.Critical,
		Title:    "Jupyter server answers without a token",
		Impact: "Jupyter runs code by design: anyone who reaches it can start a kernel and execute commands with the notebook's " +
			"credentials, mounted data and cloud identity.",
		Evidence:    fmt.Sprintf("%s -> 200 without a token (%d running kernel(s))", url, len(kernels)),
		Remediation: "Never set an empty token/password (ServerApp.token); put JupyterHub or an authenticating proxy in front and restrict access with NetworkPolicy.",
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
	// An empty search returns {}; otherwise {"experiments":[...]}.
	var res map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &res) != nil {
		return nil, nil
	}
	if _, ok := res["experiments"]; !ok && len(res) != 0 {
		return nil, nil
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
