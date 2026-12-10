package checks

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shipnines/reachable/internal/check"
)

// probeSparkUI lists the applications of a Spark web UI: a driver's
// application UI (4040, one entry) or a History Server (18080, every
// application whose event log it reads). Neither has authentication unless
// a servlet filter is configured (spark.ui.filters) and spark.acls.enable
// is on. Whoever reaches it reads each application's environment (Spark
// and Hadoop configuration, JVM properties; values matching
// spark.redaction.regex are hidden, others such as JDBC URLs are not), SQL
// query text and plans, and executor stdout/stderr logs; on a live driver
// with spark.ui.killEnabled (the default) they can kill jobs and stages.
// Only the application count is kept; names and IDs are not recorded.
func probeSparkUI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/applications", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// [{"id":"app-20241203101500-0001","name":"etl","attempts":[{"startTime":"…","completed":false,…}]}]
	apps, complete, ok := jsonList(body, "")
	if !ok || len(apps) == 0 || !jsonElemsHave(apps, map[string]string{"id": "", "name": "", "attempts": ""}) {
		return nil, nil
	}
	for _, a := range apps {
		if !jsonAttemptsList(a) {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.spark_ui",
		Severity: check.Medium,
		Title:    "Spark web UI answers without authentication",
		Impact: "Anyone who reaches it reads every listed application's configuration (Spark/Hadoop settings and JVM properties; " +
			"only values matching spark.redaction.regex are hidden), SQL query text and executor logs, and on a running driver " +
			"with spark.ui.killEnabled (the default) can kill its jobs and stages.",
		Evidence:    url + " -> 200 without credentials " + countNote(len(apps), complete, "application(s)") + "; names and IDs not recorded",
		Remediation: "Put the UI and History Server behind authentication (spark.ui.filters with an authentication filter, or an authenticating proxy) with spark.acls.enable=true, set spark.ui.killEnabled=false, and restrict ports 4040/18080 with NetworkPolicy.",
	}, nil
}

// jsonAttemptsList reports whether an application's "attempts" member is
// a JSON array (a Spark application always has at least one attempt).
func jsonAttemptsList(raw json.RawMessage) bool {
	elems, _, ok := decodeJSONList(string(raw), "attempts")
	return ok && len(elems) > 0
}
