package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const tritonMeta = `{"name":"triton","version":"2.50.0","extensions":["classification","sequence","model_repository",` +
	`"model_repository(unload_dependents)","schedule_policy","model_configuration","system_shared_memory",` +
	`"cuda_shared_memory","binary_tensor_data","parameters","statistics","trace","logging"]}`

func TestProbeTriton(t *testing.T) {
	f, err := probeTriton(context.Background(), testEnv(t), jsonServer(t, "/v2", 200, tritonMeta))
	if err != nil || f == nil || f.ID != "network.unauth_services.triton" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(Triton 2.50.0; model repository API listed; shared-memory API listed; models not listed)") {
		t.Errorf("evidence %q", f.Evidence)
	}
	// Restricted build: no repository or shared-memory extensions.
	f, _ = probeTriton(context.Background(), testEnv(t), jsonServer(t, "/v2", 200,
		`{"name":"triton","version":"2.41.0","extensions":["classification","binary_tensor_data"]}`))
	if f == nil || f.Severity != check.Medium || !strings.HasSuffix(f.Evidence, "(Triton 2.41.0; models not listed)") {
		t.Errorf("restricted: got %+v", f)
	}
}

func TestProbeTritonLookalikes(t *testing.T) {
	for _, b := range []string{
		`{}`, `[]`, `null`, `{"name":"triton","version":"2.50.0"}`,
		`{"name":"triton","version":"2.50.0","extensions":null}`,
		`{"name":"Triton","version":"2.50.0","extensions":[]}`,
		`{"name":"triton","version":"2.50\n0","extensions":[]}`,
		`{"name":"kserve","version":"0.13.0","extensions":[]}`,
		`{"name":"triton","version":"2.50.0","extensions":"model_repository"}`,
		`{"name":"triton","version":"2.50.0","extensions":[1]}`,
	} {
		if f, _ := probeTriton(context.Background(), testEnv(t), jsonServer(t, "/v2", 200, b)); f != nil {
			t.Errorf("%s: unexpected finding", b)
		}
	}
	for _, code := range []int{401, 403, 404} {
		if f, _ := probeTriton(context.Background(), testEnv(t), jsonServer(t, "/v2", code, tritonMeta)); f != nil {
			t.Errorf("HTTP %d: unexpected finding", code)
		}
	}
}
