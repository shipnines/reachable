package checks

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/rsk0-app/reachable/internal/check"
)

// CloudMetadata probes the cloud instance metadata services. It only asks
// for role or service-account names and never fetches credentials.
type CloudMetadata struct{}

func (CloudMetadata) ID() string       { return "cloud.metadata" }
func (CloudMetadata) Title() string    { return "Cloud instance metadata service" }
func (CloudMetadata) Category() string { return "cloud" }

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
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return 0, "", err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, string(b), nil
}

func probeAWS(ctx context.Context, env *check.Env) ([]check.Finding, bool) {
	base := strings.TrimRight(env.IMDS.AWS, "/")
	if base == "" {
		return nil, false
	}
	c := env.InsecureHTTP
	var out []check.Finding

	v1Code, _, v1Err := get(ctx, c, http.MethodGet, base+"/latest/meta-data/", nil)
	v1 := v1Err == nil && v1Code == http.StatusOK

	tokCode, token, tokErr := get(ctx, c, http.MethodPut, base+"/latest/api/token",
		map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "60"})
	v2 := tokErr == nil && tokCode == http.StatusOK && token != ""

	if !v1 && !v2 {
		return nil, false
	}

	hdr := map[string]string{}
	if v2 {
		hdr["X-aws-ec2-metadata-token"] = strings.TrimSpace(token)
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
		if role != "" {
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
	code, body, err := get(ctx, env.InsecureHTTP, http.MethodGet,
		base+"/computeMetadata/v1/instance/service-accounts/", map[string]string{"Metadata-Flavor": "Google"})
	if err != nil || code != http.StatusOK {
		return nil, false
	}
	var accounts []string
	for _, l := range strings.Split(body, "\n") {
		l = strings.TrimSuffix(strings.TrimSpace(l), "/")
		if l != "" && l != "default" {
			accounts = append(accounts, l)
		}
	}
	sev := check.Medium
	impact := "Code running here can query GCE metadata."
	if len(accounts) > 0 {
		sev = check.High
		impact = "An attacker here can obtain OAuth tokens for the node's service account(s)."
	}
	return []check.Finding{{
		ID:          "cloud.metadata.gcp",
		Severity:    sev,
		Title:       "GCP metadata server is reachable",
		Impact:      impact,
		Evidence:    "service accounts: " + strings.Join(accounts, ", ") + " (tokens not fetched)",
		Remediation: "Enable GKE Workload Identity / metadata concealment so pods cannot reach node credentials.",
	}}, true
}

func probeAzure(ctx context.Context, env *check.Env) ([]check.Finding, bool) {
	base := strings.TrimRight(env.IMDS.Azure, "/")
	if base == "" {
		return nil, false
	}
	code, _, err := get(ctx, env.InsecureHTTP, http.MethodGet,
		base+"/metadata/instance?api-version=2021-02-01", map[string]string{"Metadata": "true"})
	if err != nil || code != http.StatusOK {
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
