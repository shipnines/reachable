package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeCruiseControl(t *testing.T) {
	for _, b := range []string{
		`{"ExecutorState":{"state":"NO_TASK_IN_PROGRESS"},"version":1}`,
		`{"ExecutorState":{"state":"INTER_BROKER_REPLICA_MOVEMENT_TASK_IN_PROGRESS","numTotalPartitionMovements":12,` +
			`"triggeredUserTaskId":"secret-task"},"version":1}`,
	} {
		f, err := probeCruiseControl(context.Background(), testEnv(t), jsonServer(t, "/kafkacruisecontrol/state", 200, b))
		if err != nil || f == nil || f.ID != "network.unauth_services.cruise_control" || f.Severity != check.High {
			t.Fatalf("%s: got %+v, %v", b, f, err)
		}
		if !strings.Contains(f.Evidence, "_IN_PROGRESS)") || strings.Contains(f.Evidence, "secret") {
			t.Errorf("evidence %q", f.Evidence)
		}
	}
}

func TestProbeCruiseControlLookalikes(t *testing.T) {
	for _, b := range []string{
		`{}`, `[]`, `null`, `{"version":1}`, `{"ExecutorState":{"state":"NO_TASK_IN_PROGRESS"}}`,
		`{"ExecutorState":{},"version":1}`, `{"ExecutorState":{"state":"no task"},"version":1}`,
		`{"ExecutorState":{"state":"NO_TASK\n"},"version":1}`, `{"ExecutorState":{"state":1},"version":1}`,
		`{"ExecutorState":{"state":"NO_TASK_IN_PROGRESS"},"version":"1"}`,
		`{"errorMessage":"Unauthorized","version":1}`,
	} {
		if f, _ := probeCruiseControl(context.Background(), testEnv(t), jsonServer(t, "/kafkacruisecontrol/state", 200, b)); f != nil {
			t.Errorf("%s: unexpected finding", b)
		}
	}
	for _, code := range []int{401, 403, 404} {
		if f, _ := probeCruiseControl(context.Background(), testEnv(t), jsonServer(t, "/kafkacruisecontrol/state", code,
			`{"ExecutorState":{"state":"NO_TASK_IN_PROGRESS"},"version":1}`)); f != nil {
			t.Errorf("HTTP %d: unexpected finding", code)
		}
	}
}
