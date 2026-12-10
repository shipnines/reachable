package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/shipnines/reachable/internal/check"
)

// probeLivy asks an Apache Livy server for its interactive sessions with a
// page size of zero, so the reply carries only the paging header and the
// session count ({"from":0,"total":N,"sessions":[]}), never session owners,
// code or logs. Livy has no authentication unless Kerberos (SPNEGO) or an
// authenticating proxy is configured: anyone who reaches it can create a
// Spark, PySpark or SparkR session and send it code, which runs on the
// cluster with the Livy server's (or a proxyUser's) Hadoop and cloud
// credentials. Nothing is created and no statement is sent.
func probeLivy(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/sessions?from=0&size=0", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	total, ok := livySessionPage(body)
	if !ok {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.livy",
		Severity: check.Critical,
		Title:    "Apache Livy REST API answers without authentication",
		Impact: "Anyone who reaches it can start a Spark, PySpark or SparkR session (or a batch job) and send it code, which " +
			"runs on the Spark cluster with the credentials and network access of Livy's user or any proxyUser it may impersonate: " +
			"remote code execution and every dataset those credentials can read.",
		Evidence:    url + " -> 200 without credentials (" + strconv.Itoa(total) + " interactive session(s); none listed, nothing created)",
		Remediation: "Enable Kerberos authentication (livy.server.auth.type = kerberos) and livy.server.access-control, or put Livy behind an authenticating proxy, and restrict port 8998 with NetworkPolicy to the notebooks that need it.",
	}, nil
}

// livySessionPage reports the session count of a Livy session list page.
// The page must have exactly Livy's shape: numeric from and total and a
// sessions array.
func livySessionPage(body string) (int, bool) {
	var page struct {
		From     *int               `json:"from"`
		Total    *int               `json:"total"`
		Sessions *[]json.RawMessage `json:"sessions"`
	}
	if json.Unmarshal([]byte(body), &page) != nil || page.From == nil || page.Total == nil || page.Sessions == nil ||
		*page.From != 0 || *page.Total < 0 || *page.Total < len(*page.Sessions) {
		return 0, false
	}
	return *page.Total, true
}
