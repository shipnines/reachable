package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeChartMuseum lists the charts of a ChartMuseum Helm repository
// through its API. ChartMuseum has no authentication unless basic auth or
// bearer auth is configured, and its API (on unless --disable-api) uploads
// chart versions and, unless --disable-delete, deletes them: whoever
// reaches it can publish a chart version that every `helm upgrade` from
// this repository then installs, with their images, hooks and RBAC. Charts
// are counted; names, versions and URLs are not recorded.
func probeChartMuseum(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/charts", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	n, complete, ok := chartMuseumCharts(body)
	if !ok {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.chartmuseum",
		Severity: check.High,
		Title:    "ChartMuseum API answers without authentication",
		Impact: "Anyone who reaches it can upload chart versions (and, unless --disable-delete, delete them): the next helm install " +
			"or upgrade from this repository, or a GitOps controller tracking it, deploys their images, hooks and RBAC into the cluster.",
		Evidence:    url + " -> 200 without credentials " + countNote(n, complete, "chart(s)") + "; names and versions not recorded",
		Remediation: "Enable authentication (--basic-auth-user/--basic-auth-pass or --bearer-auth) with --auth-anonymous-get only if reads must stay public, run read-only mirrors with --disable-api, and restrict port 8080 with NetworkPolicy to CI.",
	}, nil
}

// chartMuseumCharts decodes ChartMuseum's chart map, {"name":[{chart
// version}, …], …}, member by member, so a reply cut at the read limit
// keeps the charts before the cut. Every version must carry name, version,
// digest and urls. An empty map proves nothing and is not accepted.
func chartMuseumCharts(body string) (n int, complete, ok bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	if !expectDelim(dec, '{') {
		return 0, false, false
	}
	for dec.More() {
		if _, err := dec.Token(); err != nil { // chart name
			return n, false, n > 0 && truncatedJSON(err) && len(body) >= probeBodyLimit
		}
		var versions []json.RawMessage
		if err := dec.Decode(&versions); err != nil {
			return n, false, n > 0 && truncatedJSON(err) && len(body) >= probeBodyLimit
		}
		if len(versions) == 0 || !jsonElemsHave(versions, map[string]string{"name": "", "version": "", "digest": "", "urls": ""}) {
			return 0, false, false
		}
		n++
	}
	if !expectDelim(dec, '}') || n == 0 {
		return 0, false, false
	}
	return n, true, true
}
