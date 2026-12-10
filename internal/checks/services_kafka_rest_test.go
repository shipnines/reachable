package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func jsonServer(t *testing.T, path string, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestProbeKafkaREST(t *testing.T) {
	body := `{"kind":"KafkaClusterList","metadata":{"self":"http://x/v3/clusters","next":null},"data":[` +
		`{"kind":"KafkaCluster","metadata":{"self":"http://x/v3/clusters/secret-cluster-id"},"cluster_id":"secret-cluster-id",` +
		`"controller":{"related":"http://x/v3/clusters/secret-cluster-id/brokers/1"},"brokers":{"related":"x"},"topics":{"related":"x"}}]}`
	f, err := probeKafkaREST(context.Background(), testEnv(t), jsonServer(t, "/v3/clusters", 200, body))
	if err != nil || f == nil || f.ID != "network.unauth_services.kafka_rest" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "1 cluster(s)") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}
	for _, b := range []string{
		`{}`, `[]`, `null`, `{"kind":"KafkaClusterList"`, `{"kind":"KafkaTopicList","data":[]}`,
		`{"kind":"KafkaClusterList","data":[{"kind":"KafkaTopic","cluster_id":"x"}]}`,
		`{"kind":"KafkaClusterList","data":[{"kind":"KafkaCluster"}]}`,
		`{"error_code":40101,"message":"Unauthorized"}`,
	} {
		if f, _ := probeKafkaREST(context.Background(), testEnv(t), jsonServer(t, "/v3/clusters", 200, b)); f != nil {
			t.Errorf("%s: unexpected finding", b)
		}
	}
	if f, _ := probeKafkaREST(context.Background(), testEnv(t), jsonServer(t, "/v3/clusters", 401, body)); f != nil {
		t.Error("401: unexpected finding")
	}
}

func TestProbeSchemaRegistry(t *testing.T) {
	for _, b := range []string{`{"compatibilityLevel":"BACKWARD"}`, `{"compatibilityLevel":"NONE","normalize":false}`,
		`{"compatibilityLevel":"FULL_TRANSITIVE","compatibilityGroup":null}`} {
		f, err := probeSchemaRegistry(context.Background(), testEnv(t), jsonServer(t, "/config", 200, b))
		if err != nil || f == nil || f.ID != "network.unauth_services.schema_registry" || f.Severity != check.Medium {
			t.Fatalf("%s: got %+v, %v", b, f, err)
		}
	}
	for _, b := range []string{
		`{}`, `[]`, `null`, `{"compatibilityLevel":null}`, `{"compatibilityLevel":"backward"}`,
		`{"compatibilityLevel":"BACKWARD\n"}`, `{"compatibilityLevel":3}`, `{"status":"ok"}`,
	} {
		if f, _ := probeSchemaRegistry(context.Background(), testEnv(t), jsonServer(t, "/config", 200, b)); f != nil {
			t.Errorf("%s: unexpected finding", b)
		}
	}
	if f, _ := probeSchemaRegistry(context.Background(), testEnv(t),
		jsonServer(t, "/config", 401, `{"error_code":401,"message":"Unauthorized"}`)); f != nil {
		t.Error("401: unexpected finding")
	}
}
