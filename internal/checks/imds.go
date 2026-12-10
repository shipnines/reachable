package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
)

// CloudMetadata probes the cloud instance metadata services. It only asks
// for role or service-account names and never fetches credentials.
type CloudMetadata struct{}

func (CloudMetadata) ID() string       { return "cloud.metadata" }
func (CloudMetadata) Title() string    { return "Cloud instance metadata service" }
func (CloudMetadata) Category() string { return "cloud" }

// imdsRequests is the most metadata requests one run makes in sequence:
// AWS IMDSv1 listing, IMDSv2 token, role listing, then GCP and Azure.
const imdsRequests = 5

// Budget covers every request timing out after connecting (2 × Timeout
// each, the HTTP client limit). The default 4 × Timeout was used up by a
// blackholed 169.254.169.254 — the hardened setup — before Azure was asked,
// and the run then looked complete.
func (CloudMetadata) Budget(env *check.Env) time.Duration {
	return env.Timeout * (2*imdsRequests + 1)
}

func (CloudMetadata) Run(ctx context.Context, env *check.Env) ([]check.Finding, error) {
	if env.NoNetwork {
		return nil, check.Skip("network checks disabled")
	}
	var out []check.Finding
	answered := false

	if f, ok := probeAWS(ctx, env); ok {
		answered = true
		out = append(out, f...)
	}
	if f, ok := probeGCP(ctx, env); ok {
		answered = true
		out = append(out, f...)
	}
	if !answered {
		if f, ok := probeAzure(ctx, env); ok {
			answered = true
			out = append(out, f...)
		}
	}
	if !answered {
		return nil, nil
	}
	return out, nil
}

func get(ctx context.Context, c *http.Client, method, url string, hdr map[string]string) (int, string, error) {
	code, _, body, err := getWithHeader(ctx, c, method, url, hdr)
	return code, body, err
}

// getStatus GETs url and returns only the status code. The body is closed
// unread, for endpoints whose reply can carry secret values (kubelet /pods
// lists env vars, the API server lists Secrets).
func getStatus(ctx context.Context, c *http.Client, url string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// probeBodyLimit caps how much of a reply get reads.
const probeBodyLimit = 64 << 10

// getWithHeader is get that also returns the response headers.
func getWithHeader(ctx context.Context, c *http.Client, method, url string, hdr map[string]string) (int, http.Header, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return 0, nil, "", err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, probeBodyLimit))
	return resp.StatusCode, resp.Header, string(b), nil
}

// Shape checks for metadata replies. A transparent or captive proxy in
// front of 169.254.169.254 can answer every request with 200 and an HTML
// block page; that must not become "IMDSv1 reachable" with the first HTML
// line reported as a role name.
var (
	// One entry per line, e.g. "ami-id", "iam/", "block-device-mapping/".
	awsListingLineRe = regexp.MustCompile(`^[A-Za-z0-9._-]+/?$`)
	// IMDSv2 session tokens are base64; allow some slack but no spaces or markup.
	awsTokenRe = regexp.MustCompile(`^[A-Za-z0-9._=+/-]{1,512}$`)
	// IAM role names: alphanumerics and +=,.@_- (max 64).
	awsRoleRe = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,64}$`)
)

func awsListing(body string) bool {
	n := 0
	for _, l := range strings.Split(body, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if !awsListingLineRe.MatchString(l) {
			return false
		}
		n++
	}
	return n > 0
}

func probeAWS(ctx context.Context, env *check.Env) ([]check.Finding, bool) {
	base := strings.TrimRight(env.IMDS.AWS, "/")
	if base == "" {
		return nil, false
	}
	c := env.InsecureHTTP
	var out []check.Finding

	v1Code, v1Body, v1Err := get(ctx, c, http.MethodGet, base+"/latest/meta-data/", nil)
	v1 := v1Err == nil && v1Code == http.StatusOK && awsListing(v1Body)

	tokCode, token, tokErr := get(ctx, c, http.MethodPut, base+"/latest/api/token",
		map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "60"})
	token = strings.TrimSpace(token)
	v2 := tokErr == nil && tokCode == http.StatusOK && awsTokenRe.MatchString(token)

	if !v1 && !v2 {
		return nil, false
	}

	hdr := map[string]string{}
	if v2 {
		hdr["X-aws-ec2-metadata-token"] = token
	}

	if v1 {
		out = append(out, check.Finding{
			ID:          "cloud.metadata.aws_imdsv1",
			Severity:    check.High,
			Title:       "AWS IMDSv1 is reachable",
			Impact:      "Any SSRF in an app on this host can read instance metadata and role credentials with a plain GET.",
			Evidence:    "GET " + base + "/latest/meta-data/ returned 200 without a session token",
			Remediation: "Require IMDSv2 (HttpTokens=required) on instances and launch templates.",
		})
	} else {
		out = append(out, check.Finding{
			ID:          "cloud.metadata.aws_reachable",
			Severity:    check.Medium,
			Title:       "AWS IMDSv2 is reachable from this workload",
			Impact:      "Code running here can obtain a metadata session token and query instance data.",
			Evidence:    "PUT " + base + "/latest/api/token returned a token",
			Remediation: "For pods, set the IMDS hop limit to 1 so containers cannot reach it, and use IRSA / Pod Identity instead.",
		})
	}

	code, body, err := get(ctx, c, http.MethodGet, base+"/latest/meta-data/iam/security-credentials/", hdr)
	if err == nil && code == http.StatusOK {
		role := strings.TrimSpace(strings.SplitN(body, "\n", 2)[0])
		if awsRoleRe.MatchString(role) {
			out = append(out, check.Finding{
				ID:          "cloud.metadata.aws_role",
				Severity:    check.High,
				Title:       "Instance IAM role credentials are obtainable",
				Impact:      fmt.Sprintf("An attacker here can act as IAM role %q (often the node role) from inside the network or after exfiltrating the keys.", role),
				Evidence:    "role name: " + role + " (credentials not fetched)",
				Remediation: "Block pod access to IMDS (hop limit 1 or NetworkPolicy to 169.254.169.254/32) and give pods their own minimal role via IRSA / Pod Identity.",
			})
		}
	}
	return out, true
}

func probeGCP(ctx context.Context, env *check.Env) ([]check.Finding, bool) {
	base := strings.TrimRight(env.IMDS.GCP, "/")
	if base == "" {
		return nil, false
	}
	code, h, body, err := getWithHeader(ctx, env.InsecureHTTP, http.MethodGet,
		base+"/computeMetadata/v1/instance/service-accounts/", map[string]string{"Metadata-Flavor": "Google"})
	if err != nil || code != http.StatusOK || !gcpFlavor(h) {
		return nil, false
	}
	// Only names shaped like Google identities reach the report: IAM
	// service account emails, and the federated Workload Identity
	// identifiers the GKE metadata server lists when no IAM service account
	// is linked. Anything else in the listing (a proxy page, junk) is
	// dropped, and the list is capped.
	var accounts []string
	federatedOnly := true
	seen := map[string]bool{}
	for _, l := range strings.Split(body, "\n") {
		l = strings.TrimSuffix(strings.TrimSpace(l), "/")
		if l == "" || l == "default" || seen[l] {
			continue
		}
		switch {
		case gcpEmailRe.MatchString(l):
			federatedOnly = false
		case gcpWIFPoolRe.MatchString(l), gcpWIFPrincipalRe.MatchString(l):
		default:
			continue
		}
		seen[l] = true
		accounts = append(accounts, l)
	}
	sev := check.Medium
	impact := "Code running here can query GCE metadata."
	ev := "no service accounts listed"
	if len(accounts) > 0 {
		sev = check.High
		impact = "An attacker here can obtain OAuth tokens for the listed service account(s): the node's, unless GKE Workload Identity gives this pod its own."
		if federatedOnly {
			sev = check.Medium
			impact = "GKE Workload Identity serves this pod's own federated identity (no IAM service account linked); node credentials are not exposed here. Review what that identity is granted (see cloud.workload_identity)."
		}
		shown := accounts
		more := ""
		if len(shown) > 10 {
			more = fmt.Sprintf(" and %d more", len(shown)-10)
			shown = shown[:10]
		}
		ev = "service accounts: " + strings.Join(shown, ", ") + more + " (tokens not fetched)"
	}
	return []check.Finding{{
		ID:          "cloud.metadata.gcp",
		Severity:    sev,
		Title:       "GCP metadata server is reachable",
		Impact:      impact,
		Evidence:    ev,
		Remediation: "Enable GKE Workload Identity / metadata concealment so pods cannot reach node credentials.",
	}}, true
}

func probeAzure(ctx context.Context, env *check.Env) ([]check.Finding, bool) {
	base := strings.TrimRight(env.IMDS.Azure, "/")
	if base == "" {
		return nil, false
	}
	code, body, err := get(ctx, env.InsecureHTTP, http.MethodGet,
		base+"/metadata/instance?api-version=2021-02-01", map[string]string{"Metadata": "true"})
	if err != nil || code != http.StatusOK || !azureInstance(body) {
		return nil, false
	}
	return []check.Finding{{
		ID:          "cloud.metadata.azure",
		Severity:    check.Medium,
		Title:       "Azure instance metadata service is reachable",
		Impact:      "Code running here can query instance metadata and may request managed identity tokens.",
		Evidence:    "GET " + base + "/metadata/instance returned 200",
		Remediation: "Block pod access to 169.254.169.254 and use Azure Workload Identity.",
	}}, true
}

// gcpFlavor reports whether a reply comes from the GCE metadata server,
// which always sets "Metadata-Flavor: Google".
func gcpFlavor(h http.Header) bool {
	return h.Get("Metadata-Flavor") == "Google"
}

// azureInstance reports whether body is an Azure IMDS instance document
// (a JSON object with a "compute" section).
func azureInstance(body string) bool {
	var doc struct {
		Compute json.RawMessage `json:"compute"`
	}
	return json.Unmarshal([]byte(body), &doc) == nil && len(doc.Compute) > 0 && string(doc.Compute) != "null"
}
