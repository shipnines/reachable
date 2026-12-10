package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeSonarQube finds SonarQube that lets anonymous users browse
// projects (sonar.forceAuthentication=false, the default before 8.6 and
// kept by many upgraded servers). SonarQube is recognised by its public
// /api/system/status; one project search with page size 1 then reports
// how many projects an anonymous caller sees. Project keys and names are
// not recorded; no source, issue or hotspot is requested.
func probeSonarQube(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	surl, code, body, err := anonGET(ctx, env, addr, "/api/system/status", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"id":"…","version":"9.9.0.65466","status":"UP"}
	var st struct {
		ID      string `json:"id"`
		Version string `json:"version"`
		Status  string `json:"status"`
	}
	if json.Unmarshal([]byte(body), &st) != nil || st.ID == "" || st.Version == "" || st.Status != "UP" {
		return nil, nil
	}
	url := strings.TrimSuffix(surl, "/api/system/status") + "/api/components/search?qualifiers=TRK&ps=1"
	code, body, err = httpProbe(ctx, env, url)
	if err != nil || code != http.StatusOK {
		return nil, err // 401/403: login required
	}
	// {"paging":{"pageIndex":1,"pageSize":1,"total":12},"components":[{"key":"…","name":"…","qualifier":"TRK",…}]}
	var res struct {
		Paging *struct {
			Total *int `json:"total"`
		} `json:"paging"`
		Components []json.RawMessage `json:"components"`
	}
	if json.Unmarshal([]byte(body), &res) != nil || res.Paging == nil || res.Paging.Total == nil || *res.Paging.Total <= 0 ||
		res.Components == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.sonarqube",
		Severity: check.High,
		Title:    "SonarQube shows projects without a login",
		Impact: "Anonymous users can browse every project they see: full source code, the security hotspots and vulnerabilities " +
			"found in it, and often hard-coded secrets flagged by the analysis.",
		Evidence: fmt.Sprintf("%s -> 200 without credentials (%d project(s) visible; keys not recorded, no source read; SonarQube %s)",
			url, *res.Paging.Total, truncate(oneLineASCII(st.Version), 24)),
		Remediation: "Set sonar.forceAuthentication=true (Administration > Security), remove Browse and See Source Code from the Anyone group, and restrict port 9000 with NetworkPolicy.",
	}, nil
}
