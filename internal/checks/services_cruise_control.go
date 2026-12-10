package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeCruiseControl asks LinkedIn Kafka Cruise Control for its executor
// state only (the cheapest substate). Its REST API has no authentication
// unless webserver.security.enable is set (Strimzi adds it; plain
// deployments rarely do), and the same API rebalances the cluster, removes,
// demotes or adds brokers, changes replication factors and stops running
// executions: anyone who reaches it can move every partition at once or
// drain brokers. Nothing beyond the executor state is read.
func probeCruiseControl(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/kafkacruisecontrol/state?json=true&substates=executor", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"ExecutorState":{"state":"NO_TASK_IN_PROGRESS"},"version":1}
	var s struct {
		Executor *struct {
			State string `json:"state"`
		} `json:"ExecutorState"`
		Version *int `json:"version"`
	}
	if json.Unmarshal([]byte(body), &s) != nil || s.Executor == nil || s.Version == nil || !executorState(s.Executor.State) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.cruise_control",
		Severity: check.High,
		Title:    "Kafka Cruise Control answers without authentication",
		Impact: "Anyone who reaches it can start rebalances, remove, demote or add brokers, change topic replication factors and " +
			"stop executions: moving every partition at once or draining brokers takes the Kafka cluster down or loses redundancy.",
		Evidence:    url + " -> 200 without credentials (executor " + s.Executor.State + ")",
		Remediation: "Enable webserver.security.enable with Basic, JWT or mTLS authentication and the admin/user roles, keep two.step.verification.enabled on, and restrict port 9090 with NetworkPolicy to operators.",
	}, nil
}

// executorState accepts Cruise Control's executor states, such as
// NO_TASK_IN_PROGRESS or INTER_BROKER_REPLICA_MOVEMENT_TASK_IN_PROGRESS.
func executorState(s string) bool {
	if len(s) < 4 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < 'A' || r > 'Z') && r != '_' {
			return false
		}
	}
	return true
}
