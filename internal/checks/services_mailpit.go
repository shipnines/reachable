package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/shipnines/reachable/internal/check"
)

// probeMailpit asks a Mailpit mail catcher for its application info:
// version and message counts (plus a database path and runtime stats that
// are not recorded). Mailpit's web UI and API have no authentication unless
// --ui-auth-file is set, and test or staging environments point their SMTP
// at it, so every captured email — password-reset and magic links, invites,
// one-time codes — is readable, and the API can send messages and, when a
// relay is configured, release captured ones to real recipients. No
// message is listed or read.
func probeMailpit(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/info", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var info struct {
		Version  string  `json:"Version"`
		Database *string `json:"Database"`
		Messages *int    `json:"Messages"`
		Unread   *int    `json:"Unread"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.Version == "" || info.Database == nil ||
		info.Messages == nil || info.Unread == nil || *info.Messages < 0 || *info.Unread < 0 || *info.Unread > *info.Messages {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.mailpit",
		Severity: check.High,
		Title:    "Mailpit answers without authentication",
		Impact: "Anyone who reaches it can read every email the environment sent — password-reset and magic links, invitations, " +
			"one-time codes — and take over those accounts, send mail through its API and, where a relay is configured, release " +
			"captured messages to real recipients.",
		Evidence: url + " -> 200 without credentials (Mailpit " + truncate(info.Version, 20) + ", " +
			strconv.Itoa(*info.Messages) + " captured message(s); none listed or read)",
		Remediation: "Set --ui-auth-file (and --smtp-auth-file), keep Mailpit out of environments with real users, and restrict port 8025 with NetworkPolicy to the testers who need it.",
	}, nil
}
