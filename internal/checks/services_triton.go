package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeTriton reads the server metadata of an NVIDIA Triton Inference
// Server (KServe v2 protocol). Triton has no authentication; only
// --http-restricted-api can put protocols behind a header. Whoever reaches
// it runs inference on every model (GPU time, model extraction) and, when
// the model_repository extension is listed, loads and unloads models
// (unloading takes serving down; with --model-control-mode=explicit, a
// load can override a model's configuration). The shared-memory APIs have
// been the entry point of unauthenticated code-execution chains in the
// Python backend. Only the version and the repository flag are kept.
func probeTriton(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v2", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"name":"triton","version":"2.50.0","extensions":["classification","sequence","model_repository",…]}
	var m struct {
		Name       string    `json:"name"`
		Version    string    `json:"version"`
		Extensions *[]string `json:"extensions"`
	}
	if json.Unmarshal([]byte(body), &m) != nil || m.Name != "triton" || !plainVersion(m.Version) || m.Extensions == nil {
		return nil, nil
	}
	repo, shm := false, false
	for _, e := range *m.Extensions {
		switch {
		case e == "model_repository":
			repo = true
		case strings.HasSuffix(e, "_shared_memory"):
			shm = true
		}
	}
	f := &check.Finding{
		ID:       "network.unauth_services.triton",
		Severity: check.Medium,
		Title:    "NVIDIA Triton Inference Server answers without authentication",
		Impact: "Anyone who reaches it can run inference on every loaded model (GPU time, model extraction) and read model " +
			"metadata and statistics.",
		Evidence:    url + " -> 200 without credentials (Triton " + m.Version,
		Remediation: "Put Triton behind an authenticating proxy or use --http-restricted-api/--grpc-restricted-protocol for model-repository, shared-memory and statistics, keep it current, and restrict ports 8000-8002 with NetworkPolicy to the clients that need inference.",
	}
	if repo {
		f.Severity = check.High
		f.Impact += " The model repository API is on: they can unload models (taking serving down) and load models, " +
			"which with explicit model control can override a model's configuration."
		f.Evidence += "; model repository API listed"
	}
	if shm {
		f.Impact += " Its shared-memory registration APIs are reachable too; they were the entry point of unauthenticated " +
			"code-execution chains in the Python backend (fixed in 25.07)."
		f.Evidence += "; shared-memory API listed"
	}
	f.Evidence += "; models not listed)"
	return f, nil
}
