package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeFlower checks a Celery Flower monitor. Flower has no authentication
// unless --basic_auth or --auth (OAuth) is set. Its REST API, when enabled
// (always before 2.0; with FLOWER_UNAUTHENTICATED_API since), runs any
// registered task with chosen arguments (/api/task/async-apply), revokes
// and terminates tasks and shuts workers down. Flower 2.x turns the API off
// without authentication (401) but still serves the UI, where every task's
// arguments, result and traceback are readable.
//
// First request: the task type list (names counted, not recorded). Only
// after a 401 there, the UI root, recognised by its title and navigation.
func probeFlower(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/task/types", "http", "https")
	if err != nil {
		return nil, err
	}
	if code == http.StatusOK {
		var types struct {
			Types *[]string `json:"task-types"`
		}
		if json.Unmarshal([]byte(body), &types) != nil || types.Types == nil {
			return nil, nil
		}
		return &check.Finding{
			ID:       "network.unauth_services.flower",
			Severity: check.High,
			Title:    "Celery Flower API answers without authentication",
			Impact: "Anyone who reaches it can run any registered Celery task with arguments of their choosing (/api/task/async-apply), " +
				"revoke or terminate running tasks, shut workers down, and read every task's arguments and results " +
				"(often personal data, tokens or URLs with credentials).",
			Evidence:    url + " -> 200 without credentials (" + strconv.Itoa(len(*types.Types)) + " task type(s); names not recorded)",
			Remediation: "Run Flower with --basic_auth or --auth (OAuth), never set FLOWER_UNAUTHENTICATED_API, and restrict port 5555 with NetworkPolicy to operators.",
		}, nil
	}
	if code != http.StatusUnauthorized {
		return nil, nil
	}
	root := strings.TrimSuffix(url, "/api/task/types") + "/"
	code, body, err = httpProbe(ctx, env, root)
	if err != nil || code != http.StatusOK || !flowerUI(body) {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.flower",
		Severity: check.Medium,
		Title:    "Celery Flower UI answers without authentication",
		Impact: "Its API is off (Flower 2.x without authentication), but the UI shows every worker and every task's arguments, " +
			"result and traceback, which often hold personal data, tokens or URLs with credentials.",
		Evidence:    root + " -> 200 without credentials (Flower UI; API refused without authentication; no tasks read)",
		Remediation: "Run Flower with --basic_auth or --auth (OAuth) and restrict port 5555 with NetworkPolicy to operators.",
	}, nil
}

// flowerUI recognises Flower's HTML page: its title and its navigation to
// the tasks and broker (1.x) or workers (2.x) pages.
func flowerUI(body string) bool {
	low := strings.ToLower(body)
	return strings.Contains(low, "<title>flower</title>") && strings.Contains(low, `/tasks"`) &&
		(strings.Contains(low, `/broker"`) || strings.Contains(low, `/workers"`))
}
