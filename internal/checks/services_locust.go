package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// probeLocust reads the Locust web UI's statistics (8089). Its routes share
// one decorator that requires a login only when Locust runs with
// --web-login (then this request is redirected to /login), so a 200 means
// anyone can start a swarm (POST /swarm, never sent here) with any user
// count against any host the form names: request forgery and load from the
// workers' network position, past this pod's NetworkPolicy, and stopping
// or resetting a running test. Only the runner state is recorded; request
// names and errors (target URLs and paths) are not.
func probeLocust(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/stats/requests", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	state, complete, ok := parseLocustStats(body)
	if !ok {
		return nil, nil
	}
	cut := ""
	if !complete {
		cut = ", reply cut at the read limit"
	}
	stateNote := "runner state " + state
	if state == "" {
		stateNote = "runner state after the cut"
	}
	return &check.Finding{
		ID:       "network.unauth_services.locust",
		Severity: check.Medium,
		Title:    "Locust web UI answers without login",
		Impact: "Anyone who reaches it starts load tests with any number of users against any host it names — request forgery and " +
			"denial of service from the Locust workers' network position, past the NetworkPolicy that restricts this pod — " +
			"and stops or resets running tests.",
		Evidence:    url + " -> 200 (" + stateNote + cut + "; request names and errors not recorded)",
		Remediation: "Run Locust with --web-login (or behind an authenticating proxy), fix the target with --host and restrict the workers' egress to it, remove the web UI when it is not used (--headless), and restrict port 8089 with NetworkPolicy.",
	}, nil
}

// isLocustState accepts the runner states locust/runners.py defines.
func isLocustState(s string) bool {
	switch s {
	case "ready", "spawning", "running", "cleanup", "stopping", "stopped", "missing":
		return true
	}
	return false
}

// parseLocustStats checks a /stats/requests reply and returns the runner state.
// The stats and errors arrays (up to 500 entries each) often take the
// reply past the read limit. Flask sorts the keys, so errors, fail_ratio
// and state come before stats, and a reply cut inside stats (or later) is
// accepted when those were seen, stats had begun and the body is as long
// as the read limit; complete is then false. A complete reply also needs
// the numeric user_count and total_rps.
//
// A long errors array can be cut before state is reached; that cut is
// accepted (state "") when the keys sorted before errors were seen:
// numeric current_fail_per_sec and current_rps and a
// current_response_time_percentile* member, which together are Locust's.
func parseLocustStats(body string) (state string, complete, ok bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	if !expectDelim(dec, '{') {
		return "", false, false
	}
	var stats, errs, errsBegun, failRatio, userCount, totalRPS bool
	var curFail, curRPS, curPct bool
	atLimit := len(body) >= probeBodyLimit
	cut := func(err error) (string, bool, bool) {
		if atLimit && truncatedJSON(err) && stats && errs && failRatio && isLocustState(state) {
			return state, false, true
		}
		if atLimit && truncatedJSON(err) && errsBegun && !errs && curFail && curRPS && curPct && state == "" {
			return "", false, true
		}
		return "", false, false
	}
	number := func(raw json.RawMessage) bool {
		var f float64
		return json.Unmarshal(raw, &f) == nil && string(raw) != "null"
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return cut(err)
		}
		key, _ := tok.(string)
		if key == "stats" || key == "errors" {
			tok, err := dec.Token()
			if err != nil {
				return cut(err)
			}
			if tok != json.Delim('[') {
				return "", false, false
			}
			if key == "stats" {
				stats = true // begun; may be cut below
			} else {
				errsBegun = true
			}
			for dec.More() {
				var e json.RawMessage
				if err := dec.Decode(&e); err != nil {
					return cut(err)
				}
			}
			if _, err := dec.Token(); err != nil { // ']'
				return cut(err)
			}
			if key == "errors" {
				errs = true
			}
			continue
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return cut(err)
		}
		switch key {
		case "state":
			if json.Unmarshal(raw, &state) != nil {
				return "", false, false
			}
		case "fail_ratio":
			failRatio = number(raw)
		case "user_count":
			userCount = number(raw)
		case "total_rps":
			totalRPS = number(raw)
		case "current_fail_per_sec":
			curFail = number(raw)
		case "current_rps":
			curRPS = number(raw)
		}
		if strings.HasPrefix(key, "current_response_time_percentile") {
			curPct = true
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return cut(err)
	}
	if !stats || !errs || !failRatio || !userCount || !totalRPS || !isLocustState(state) {
		return "", false, false
	}
	return state, true, true
}
