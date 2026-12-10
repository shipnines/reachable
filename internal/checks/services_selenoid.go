package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/shipnines/reachable/internal/check"
)

// probeSelenoid asks a Selenoid (Aerokube) browser server for its quota
// status: total, used, queued and pending sessions and a browsers map
// (browser → version → user → sessions). Selenoid has no authentication of
// its own (Ggr adds it in front); anyone who reaches it can start browsers
// inside the cluster and drive them to internal services and cloud
// metadata, and read files the sessions download. Only the slot counts
// and the number of browser types are recorded; user names and session IDs
// are not. No session is created.
func probeSelenoid(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/status", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var st struct {
		Total    *int                       `json:"total"`
		Used     *int                       `json:"used"`
		Queued   *int                       `json:"queued"`
		Pending  *int                       `json:"pending"`
		Browsers map[string]json.RawMessage `json:"browsers"`
	}
	if json.Unmarshal([]byte(body), &st) != nil || st.Total == nil || st.Used == nil || st.Queued == nil ||
		st.Pending == nil || st.Browsers == nil || *st.Total < 0 || *st.Used < 0 || *st.Queued < 0 || *st.Pending < 0 {
		return nil, nil
	}
	for _, versions := range st.Browsers {
		var m map[string]json.RawMessage
		if json.Unmarshal(versions, &m) != nil || m == nil {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.selenoid",
		Severity: check.High,
		Title:    "Selenoid starts browsers without authentication",
		Impact: "Anyone who reaches it can start browser sessions inside the cluster and drive them to internal services and " +
			"cloud metadata (SSRF with a full browser), watch or take over other users' sessions where VNC is on, and read " +
			"the files sessions download.",
		Evidence: url + " -> 200 without credentials (" + strconv.Itoa(*st.Total) + " session slot(s), " +
			strconv.Itoa(len(st.Browsers)) + " browser type(s); users and sessions not recorded, no session created)",
		Remediation: "Put Ggr (or another authenticating proxy) in front of Selenoid, keep it off shared networks, and restrict port 4444 with NetworkPolicy to the test runners that need it.",
	}, nil
}
