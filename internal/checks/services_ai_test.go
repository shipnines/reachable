package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeAIServices(t *testing.T) {
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name   string
		probe  probeFn
		path   string
		body   string
		id     string
		sev    check.Severity
		secret string
		count  string
	}{
		{"ollama", probeOllama, "/api/tags", `{"models":[{"name":"secret-model:7b"},{"name":"b"}]}`, "network.unauth_services.ollama", check.High, "secret-model", "(2 model(s))"},
		{"ollama empty", probeOllama, "/api/tags", `{"models":[]}`, "network.unauth_services.ollama", check.High, "", "(0 model(s))"},
		{"openai", probeOpenAICompat, "/v1/models", `{"object":"list","data":[{"id":"secret-llama","object":"model"}]}`, "network.unauth_services.openai_api", check.Medium, "secret-llama", "(1 model(s))"},
		{"jupyter", probeJupyter, "/api/kernels", `[{"id":"k1","name":"python3","execution_state":"secret-state"}]`, "network.unauth_services.jupyter", check.Critical, "secret-state", "(1 running kernel(s))"},
		{"jupyter idle", probeJupyter, "/api/kernels", `[]`, "network.unauth_services.jupyter", check.Critical, "", "(0 running kernel(s))"},
		{"mlflow", probeMLflow, "/api/2.0/mlflow/experiments/search", `{"experiments":[{"experiment_id":"0","name":"secret-exp","artifact_location":"s3://b"}],"next_page_token":"x"}`, "network.unauth_services.mlflow", check.Medium, "secret-exp", ""},
		{"mlflow empty", probeMLflow, "/api/2.0/mlflow/experiments/search", `{}`, "network.unauth_services.mlflow", check.Medium, "", ""},
		{"zeppelin", probeZeppelin, "/api/security/ticket", `{"status":"OK","message":"","body":{"principal":"anonymous","ticket":"secret-ticket","roles":"[]"}}`, "network.unauth_services.zeppelin", check.Critical, "secret-ticket", "principal \"anonymous\""},
		{"comfyui", probeComfyUI, "/system_stats", `{"system":{"os":"posix","ram_total":67108864,"ram_free":1,"comfyui_version":"0.3.40","python_version":"3.12.3 (main) [GCC 13.2.0]","pytorch_version":"2.7.0+cu128","embedded_python":false,"argv":["main.py","--listen","0.0.0.0","--secret-arg"]},"devices":[{"name":"cuda:0 secret-gpu-name","type":"cuda","index":0,"vram_total":1,"vram_free":1}]}`, "network.unauth_services.comfyui", check.High, "secret-", "(ComfyUI 0.3.40, 1 device(s);"},
		{"comfyui old", probeComfyUI, "/system_stats", `{"system":{"os":"nt","python_version":"3.10.9","embedded_python":true},"devices":[]}`, "network.unauth_services.comfyui", check.High, "", "(ComfyUI, 0 device(s);"},
		{"langflow vulnerable", probeLangflow, "/api/v1/version", `{"version":"1.2.0","main_version":"1.2.0","package":"Langflow"}`, "network.unauth_services.langflow_rce", check.Critical, "", "Langflow 1.2.0 (version-based"},
		{"langflow base", probeLangflow, "/api/v1/version", `{"version":"0.0.99","main_version":"1.0.19.post2","package":"Langflow Base"}`, "network.unauth_services.langflow_rce", check.Critical, "", "Langflow 1.0.19.post2"},
		{"langflow fixed", probeLangflow, "/api/v1/version", `{"version":"1.4.2","main_version":"1.4.2","package":"Langflow"}`, "network.unauth_services.langflow", check.Info, "", "Langflow 1.4.2 (login requirement not tested"},
		{"torchserve", probeTorchServe, "/models", `{"models":[{"modelName":"secret-squeezenet","modelUrl":"secret-squeezenet.mar"},{"modelName":"b","modelUrl":"https://example.com/b.mar"}]}`, "network.unauth_services.torchserve", check.High, "secret-", "(2 model(s)); names not recorded"},
		{"torchserve empty", probeTorchServe, "/models", `{"models": []}`, "network.unauth_services.torchserve", check.High, "", "(0 model(s))"},
		{"kubeflow pipelines", probeKubeflowPipelines, "/apis/v1beta1/healthz", `{"commit_sha":"secret-sha","tag_name":"2.2.0","multi_user":false,"pipeline_store":"database"}`, "network.unauth_services.kubeflow_pipelines", check.Critical, "secret-sha", "Pipelines 2.2.0, multi_user=false"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			addr, auth := httpFixture(t, tc.path, http.StatusOK, tc.body)
			f, err := tc.probe(context.Background(), env, addr)
			if err != nil || f == nil || f.ID != tc.id || f.Severity != tc.sev {
				t.Fatalf("open: %+v %v", f, err)
			}
			if tc.secret != "" && strings.Contains(f.Evidence, tc.secret) {
				t.Errorf("response body leaked into evidence: %q", f.Evidence)
			}
			if !strings.Contains(f.Evidence, tc.count) {
				t.Errorf("evidence %q, want %q", f.Evidence, tc.count)
			}
			if f.Title == "" || f.Impact == "" || f.Remediation == "" {
				t.Errorf("missing text fields: %+v", f)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}
			locked, _ := httpFixture(t, "/nothing-open", http.StatusOK, tc.body)
			if f, _ := tc.probe(context.Background(), env, locked); f != nil {
				t.Errorf("401 reported: %+v", f)
			}
			for _, other := range []string{`<html>some other app</html>`, `{"status":"ok","version":"1"}`} {
				addr, _ := httpFixture(t, tc.path, http.StatusOK, other)
				if f, _ := tc.probe(context.Background(), env, addr); f != nil {
					t.Errorf("unrelated 200 %q reported: %+v", other, f)
				}
			}
		})
	}
}

// Jupyter with a token answers 403; an OpenAI-style server with a key 401.
func TestProbeAIServicesLocked(t *testing.T) {
	env := testEnv(t)
	addr, _ := httpFixture(t, "/api/kernels", http.StatusForbidden, `{"message":"Forbidden"}`)
	if f, _ := probeJupyter(context.Background(), env, addr); f != nil {
		t.Errorf("jupyter 403 reported: %+v", f)
	}
	addr, _ = httpFixture(t, "/v1/models", http.StatusUnauthorized, `{"object":"list","data":[]}`)
	if f, _ := probeOpenAICompat(context.Background(), env, addr); f != nil {
		t.Errorf("openai 401 reported: %+v", f)
	}
}

func rayFixture(t *testing.T, jobsStatus int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected request %s auth=%q", r.Method, r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/api/version":
			w.Write([]byte(`{"version":"4","ray_version":"2.9.0","ray_commit":"abc"}`))
		case "/api/jobs/":
			w.WriteHeader(jobsStatus)
			// A body with a secret: it must never reach the evidence.
			w.Write([]byte(`[{"entrypoint":"python train.py","runtime_env":{"env_vars":{"AWS_SECRET_ACCESS_KEY":"s3cr3t"}}}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestProbeRay(t *testing.T) {
	env := testEnv(t)
	addr := rayFixture(t, http.StatusOK)
	f, err := probeRay(context.Background(), env, addr)
	if err != nil || f == nil || f.ID != "network.unauth_services.ray" || f.Severity != check.Critical {
		t.Fatalf("open: %+v %v", f, err)
	}
	if strings.Contains(f.Evidence, "s3cr3t") || strings.Contains(f.Evidence, "train.py") || !strings.Contains(f.Evidence, "/api/jobs/ -> 200") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	locked := rayFixture(t, http.StatusUnauthorized)
	if f, _ := probeRay(context.Background(), env, locked); f != nil {
		t.Errorf("jobs 401 reported: %+v", f)
	}
	other, _ := httpFixture(t, "/api/version", http.StatusOK, `{"version":"1"}`)
	if f, _ := probeRay(context.Background(), env, other); f != nil {
		t.Errorf("non-Ray /api/version reported: %+v", f)
	}
}

func TestAIProbesRegistered(t *testing.T) {
	want := map[string]int{"ollama": 11434, "openai-api": 8000, "jupyter": 8888, "ray": 8265, "mlflow": 5000, "kubeflow-pipelines": 8888, "zeppelin": 8080}
	for _, p := range probes {
		for _, port := range p.ports {
			if want[p.name] == port {
				delete(want, p.name)
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("probes not registered on their default ports: %v", want)
	}
}

// Bodies that parse as JSON of the right outer type but are not the
// service: null lists, arrays of other things, an object with the key
// holding something else. The 8888, 8000 and 5000 ports are shared with
// ordinary web apps.
func TestProbeAIServicesShapes(t *testing.T) {
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name  string
		probe probeFn
		path  string
		body  string
	}{
		{"jupyter null", probeJupyter, "/api/kernels", `null`},
		{"jupyter other array", probeJupyter, "/api/kernels", `[1,2,3]`},
		{"jupyter other objects", probeJupyter, "/api/kernels", `[{"user":"a"}]`},
		{"ollama null", probeOllama, "/api/tags", `{"models":null}`},
		{"ollama strings", probeOllama, "/api/tags", `{"models":["a","b"]}`},
		{"openai no list", probeOpenAICompat, "/v1/models", `{"data":[{"id":"a"}]}`},
		{"openai other data", probeOpenAICompat, "/v1/models", `{"object":"list","data":[{"name":"a"}]}`},
		{"mlflow other key", probeMLflow, "/api/2.0/mlflow/experiments/search", `{"items":[]}`},
		{"mlflow other experiments", probeMLflow, "/api/2.0/mlflow/experiments/search", `{"experiments":"none"}`},
		{"mlflow null", probeMLflow, "/api/2.0/mlflow/experiments/search", `null`},
		{"zeppelin logged-in user", probeZeppelin, "/api/security/ticket", `{"status":"OK","body":{"principal":"admin","ticket":"t"}}`},
		{"zeppelin no status", probeZeppelin, "/api/security/ticket", `{"body":{"principal":"anonymous"}}`},
		{"kubeflow multi-user", probeKubeflowPipelines, "/apis/v1beta1/healthz", `{"commit_sha":"abc","tag_name":"2.2.0","multi_user":true}`},
		{"kubeflow no mode", probeKubeflowPipelines, "/apis/v1beta1/healthz", `{"commit_sha":"abc","tag_name":"2.2.0"}`},
		{"other healthz", probeKubeflowPipelines, "/apis/v1beta1/healthz", `{"multi_user":false}`},
		{"comfyui no devices", probeComfyUI, "/system_stats", `{"system":{"os":"posix","python_version":"3.12","embedded_python":false}}`},
		{"comfyui no python", probeComfyUI, "/system_stats", `{"system":{"os":"posix","embedded_python":false},"devices":[]}`},
		{"comfyui no embedded flag", probeComfyUI, "/system_stats", `{"system":{"os":"posix","python_version":"3.12"},"devices":[]}`},
		{"other system stats", probeComfyUI, "/system_stats", `{"cpu":1,"memory":2}`},
		{"comfyui null", probeComfyUI, "/system_stats", `null`},
		{"langflow other package", probeLangflow, "/api/v1/version", `{"version":"1.2.0","main_version":"1.2.0","package":"flowise"}`},
		{"langflow no main version", probeLangflow, "/api/v1/version", `{"version":"1.2.0","package":"Langflow"}`},
		{"other version reply", probeLangflow, "/api/v1/version", `{"version":"1.2.0"}`},
		{"torchserve other empty object", probeTorchServe, "/models", `{"models":[],"total":0}`},
		{"torchserve other models", probeTorchServe, "/models", `{"models":[{"name":"a","url":"b"}]}`},
		{"torchserve null", probeTorchServe, "/models", `{"models":null}`},
		{"torchserve token error", probeTorchServe, "/models", `{"code":400,"type":"InvalidKeyException","message":"Token Authorization failed. Token either incorrect, expired, or not provided correctly"}`},
		{"short broken list", probeJupyter, "/api/kernels", `[{"id":"k1","name":"python3"},{"id":`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := httpFixture(t, tc.path, http.StatusOK, tc.body)
			if f, _ := tc.probe(context.Background(), testEnv(t), addr); f != nil {
				t.Errorf("reported: %+v", f)
			}
		})
	}
}

// A long model or kernel list is cut at the read limit and no longer
// parses as a whole (a LiteLLM gateway can list thousands of models).
// The probe must still recognise the service from the elements it got.
func TestProbeAIServicesLongReplies(t *testing.T) {
	list := func(prefix, elem, suffix string) string {
		var b strings.Builder
		b.WriteString(prefix)
		for i := 0; b.Len() < 3*probeBodyLimit; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, elem, i)
		}
		b.WriteString(suffix)
		return b.String()
	}
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name  string
		probe probeFn
		path  string
		body  string
	}{
		{"litellm data first", probeOpenAICompat, "/v1/models", list(`{"data":[`, `{"id":"secret-model-%d","object":"model","created":1,"owned_by":"openai"}`, `],"object":"list"}`)},
		{"vllm object first", probeOpenAICompat, "/v1/models", list(`{"object":"list","data":[`, `{"id":"m-%d","object":"model"}`, `]}`)},
		{"ollama", probeOllama, "/api/tags", list(`{"models":[`, `{"name":"secret-%d:7b","model":"m","digest":"abc"}`, `]}`)},
		{"torchserve", probeTorchServe, "/models", list(`{"models":[`, `{"modelName":"secret-%d","modelUrl":"secret.mar"}`, `],"nextPageToken":"100"}`)},
		{"jupyter", probeJupyter, "/api/kernels", list(`[`, `{"id":"k%d","name":"python3","execution_state":"idle"}`, `]`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := httpFixture(t, tc.path, http.StatusOK, tc.body)
			f, err := tc.probe(context.Background(), testEnv(t), addr)
			if err != nil || f == nil {
				t.Fatalf("long reply not recognised: %+v %v", f, err)
			}
			if !strings.Contains(f.Evidence, "at least") || strings.Contains(f.Evidence, "secret-") {
				t.Errorf("evidence = %q", f.Evidence)
			}
		})
	}
	// A cut list of something else is still not the service.
	addr, _ := httpFixture(t, "/v1/models", http.StatusOK, list(`{"data":[`, `{"id":"x%d","object":"row"}`, `]}`))
	if f, _ := probeOpenAICompat(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("cut non-model list reported: %+v", f)
	}
}

func TestJSONList(t *testing.T) {
	cases := []struct {
		body, key    string
		n            int
		complete, ok bool
	}{
		{`[]`, "", 0, true, true},
		{` [ {"a":1} , {"b":2} ] `, "", 2, true, true},
		{`null`, "", 0, false, false},
		{`{"x":[1]}`, "", 0, false, false},
		{`{"a":{"b":[1,2]},"x":[1,2,3],"z":true}`, "x", 3, true, true},
		{`{"a":1}`, "x", 0, false, false},
		{`{"x":null}`, "x", 0, false, false},
		{`{"x":[1,2]`, "x", 2, false, false}, // short: not at the read limit
		{`[1,2] trailing`, "", 2, true, true},
	}
	for _, tc := range cases {
		elems, complete, ok := jsonList(tc.body, tc.key)
		if len(elems) != tc.n || complete != tc.complete || ok != tc.ok {
			if !(tc.ok == false && ok == false) {
				t.Errorf("jsonList(%q, %q) = %d, %v, %v; want %d, %v, %v", tc.body, tc.key, len(elems), complete, ok, tc.n, tc.complete, tc.ok)
			}
		}
	}
}

func TestLangflowBefore13(t *testing.T) {
	for v, want := range map[string]bool{
		"1.2.0": true, "1.0.19.post2": true, "0.6.19": true, "1.3.0": false, "1.3": false, "1.10.1": false,
		"2.0.0": false, "1.2rc1": true, "": false, "1": false, "x.y": false, "-1.2.0": false,
	} {
		if got := langflowBefore13(v); got != want {
			t.Errorf("langflowBefore13(%q) = %v, want %v", v, got, want)
		}
	}
}

// TorchServe 0.11+ keeps model registration off unless --enable-model-api
// is set, so only a server confirmed as older is critical; a version the
// description does not give (or a description that is not TorchServe's)
// stays high.
func TestProbeTorchServeVersion(t *testing.T) {
	desc := func(title, version string) string {
		return `{"openapi":"3.0.1","info":{"title":"` + title + `","description":"x","version":"` + version + `"},"paths":{}}`
	}
	longPaths := `{"openapi":"3.0.1","paths":{"/x":"` + strings.Repeat("a", probeBodyLimit) + `"},"info":{"title":"TorchServe APIs","version":"0.12.0"}}`
	for _, tc := range []struct {
		name, desc string
		status     int
		sev        check.Severity
		evidence   string
	}{
		{"0.8.2", desc("TorchServe APIs", "0.8.2"), http.StatusOK, check.Critical, "; TorchServe 0.8.2"},
		{"0.10.0", desc("TorchServe APIs", "0.10.0"), http.StatusOK, check.Critical, "; TorchServe 0.10.0"},
		{"0.11.0", desc("TorchServe APIs", "0.11.0"), http.StatusOK, check.High, "; TorchServe 0.11.0 (model registration not tested)"},
		{"0.12.0", desc("TorchServe APIs", "0.12.0"), http.StatusOK, check.High, "; TorchServe 0.12.0"},
		{"1.0.0rc1", desc("TorchServe APIs", "1.0.0rc1"), http.StatusOK, check.High, "; TorchServe 1.0.0rc1"},
		{"info after paths", `{"openapi":"3.0.1","paths":{"/models":{"get":{}}},"info":{"title":"TorchServe APIs","version":"0.11.1"}}`, http.StatusOK, check.High, "; TorchServe 0.11.1"},
		{"unparseable version", desc("TorchServe APIs", "dev"), http.StatusOK, check.High, "; TorchServe dev"},
		{"other title", desc("Some API", "0.12.0"), http.StatusOK, check.High, "names not recorded, nothing registered"},
		{"no description", "", http.StatusNotFound, check.High, "names not recorded, nothing registered"},
		{"not json", "<html>", http.StatusOK, check.High, "names not recorded, nothing registered"},
		{"cut before info", longPaths, http.StatusOK, check.High, "names not recorded, nothing registered"},
		{"control characters", desc("TorchServe APIs", `0.11.0\u001b[31m`), http.StatusOK, check.High, "; TorchServe 0.11.0[31m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gets int32
			addr := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&gets, 1)
				switch {
				case r.Method != http.MethodGet:
					t.Errorf("%s %s", r.Method, r.URL)
				case r.URL.Path == "/models":
					_, _ = w.Write([]byte(`{"models":[{"modelName":"secret-m","modelUrl":"m.mar"}]}`))
				case r.URL.Path == "/api-description" && tc.status == http.StatusOK:
					_, _ = w.Write([]byte(tc.desc))
				default:
					http.NotFound(w, r)
				}
			})
			f, err := probeTorchServe(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.torchserve" || f.Severity != tc.sev {
				t.Fatalf("got %+v %v, want severity %v", f, err, tc.sev)
			}
			if !strings.Contains(f.Evidence, tc.evidence) || strings.Contains(f.Evidence, "secret-") || strings.ContainsRune(f.Evidence, 0x1b) {
				t.Errorf("evidence %q, want %q", f.Evidence, tc.evidence)
			}
			if tc.sev == check.High && !strings.Contains(f.Impact, "enable-model-api") {
				t.Errorf("0.11+ impact does not name enable_model_api: %q", f.Impact)
			}
			if n := atomic.LoadInt32(&gets); n != 2 {
				t.Errorf("%d requests, want 2 (models, api-description)", n)
			}
		})
	}
}

func TestMajorMinor(t *testing.T) {
	for _, tc := range []struct {
		v            string
		major, minor int
		ok           bool
	}{
		{"0.11.1", 0, 11, true}, {"1.3", 1, 3, true}, {"1.0rc1", 1, 0, true}, {"2.20.16+12.g3e9a1b2", 2, 20, true},
		{"", 0, 0, false}, {"1", 0, 0, false}, {"v1.2", 0, 0, false}, {"1.x", 0, 0, false}, {"-1.2", 0, 0, false},
	} {
		major, minor, ok := majorMinor(tc.v)
		if major != tc.major || minor != tc.minor || ok != tc.ok {
			t.Errorf("majorMinor(%q) = %d, %d, %v; want %d, %d, %v", tc.v, major, minor, ok, tc.major, tc.minor, tc.ok)
		}
	}
}
