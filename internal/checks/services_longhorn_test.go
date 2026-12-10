package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func longhornVolume(name string) string {
	return `{"actions":{"attach":"x"},"id":"` + name + `","links":{"self":"x"},"type":"volume","name":"` + name + `",` +
		`"size":"10737418240","state":"attached","robustness":"healthy","replicas":[{"hostId":"node-1"}],` +
		`"kubernetesStatus":{"namespace":"secret-ns","pvcName":"secret-db"}}`
}

func TestProbeLonghorn(t *testing.T) {
	body := `{"type":"collection","resourceType":"volume","links":{"self":"http://x/v1/volumes"},"createTypes":{"volume":"x"},` +
		`"actions":{},"data":[` + longhornVolume("pvc-secret-1") + `,` + longhornVolume("pvc-secret-2") + `]}`
	f, err := probeLonghorn(context.Background(), testEnv(t), jsonServer(t, "/v1/volumes", 200, body))
	if err != nil || f == nil || f.ID != "network.unauth_services.longhorn" || f.Severity != check.High {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(2 volume(s))") || strings.Contains(f.Evidence, "secret") {
		t.Errorf("evidence %q", f.Evidence)
	}

	empty := `{"type":"collection","resourceType":"volume","links":{},"data":[]}`
	if f, _ := probeLonghorn(context.Background(), testEnv(t), jsonServer(t, "/v1/volumes", 200, empty)); f == nil ||
		!strings.Contains(f.Evidence, "(0 volume(s))") {
		t.Errorf("no volumes: got %+v", f)
	}

	long := `{"type":"collection","resourceType":"volume","links":{},"data":[` +
		strings.Repeat(longhornVolume("pvc-x")+",", probeBodyLimit/100)
	if f, _ := probeLonghorn(context.Background(), testEnv(t), jsonServer(t, "/v1/volumes", 200, long)); f == nil ||
		!strings.Contains(f.Evidence, "at least") {
		t.Errorf("cut list: got %+v", f)
	}
}

func TestProbeLonghornLookalikes(t *testing.T) {
	for _, body := range []string{
		`{}`, `[]`, `null`, `{"data":[]}`,
		`{"type":"collection","resourceType":"node","data":[]}`,
		`{"type":"collection","resourceType":"volume","data":[{"type":"node","name":"x"}]}`,
		`{"type":"collection","resourceType":"volume","data":[{"type":"volume"}]}`,
		`{"type":"error","status":401,"message":"Unauthorized"}`,
		`{"type":"collection","resourceType":"volume","data":[` + longhornVolume("a"), // short and broken
	} {
		if f, _ := probeLonghorn(context.Background(), testEnv(t), jsonServer(t, "/v1/volumes", 200, body)); f != nil {
			t.Errorf("%.60s: unexpected finding %+v", body, f)
		}
	}
	if f, _ := probeLonghorn(context.Background(), testEnv(t), jsonServer(t, "/v1/volumes", http.StatusUnauthorized, `{}`)); f != nil {
		t.Errorf("401: unexpected finding %+v", f)
	}
}
