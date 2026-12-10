package checks

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// CloudMetadata probes the cloud instance metadata services. It only asks
// for role or service-account names and never fetches credentials.
type CloudMetadata struct{}

func (CloudMetadata) ID() string       { return "cloud.metadata" }
func (CloudMetadata) Title() string    { return "Cloud instance metadata service" }
func (CloudMetadata) Category() string { return "cloud" }

// imdsRequests is the most metadata requests one run makes in sequence:
// AWS IMDSv1 listing, IMDSv2 token, role listing (over IPv4, then the same
// three over IPv6), GCP, Azure, OCI, then Alibaba's listing, token, token
// listing and role listing.
const imdsRequests = 15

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

	f, ok, awsHostDown := probeAWS(ctx, env)
	if ok {
		answered = true
		out = append(out, f...)
	} else if awsHostDown != "" {
		// 169.254.169.254 could not be reached at all (blocked, or an
		// IPv6-only pod). A NetworkPolicy or iptables rule for
		// 169.254.169.254/32 does not cover the IPv6 endpoint. When the
		// IPv4 address answers as another cloud (Azure, OCI), AWS's IPv6
		// endpoint is not asked.
		if f, ok, _ := probeAWSAt(ctx, env, env.IMDS.AWSv6); ok {
			answered = true
			out = append(out, viaIPv6(f, env.IMDS.AWSv6, true)...)
		}
	}
	if f, ok := probeGCP(ctx, env); ok {
		answered = true
		out = append(out, f...)
	}
	// Azure and OCI share 169.254.169.254 with AWS: when AWS's requests
	// could not even connect there (blackholed, the hardened setup), asking
	// again only spends the budget.
	down := func(base string) bool {
		return awsHostDown != "" && sameHost(base, awsHostDown)
	}
	for _, p := range []struct {
		base  string
		probe func(context.Context, *check.Env) ([]check.Finding, bool)
	}{
		{env.IMDS.Azure, probeAzure},
		{env.IMDS.OCI, probeOCI},
		{env.IMDS.Alibaba, probeAlibaba},
		{env.IMDS.DigitalOcean, probeDigitalOcean},
		{env.IMDS.Hetzner, probeHetzner},
	} {
		if answered || down(p.base) {
			continue
		}
		if f, ok := p.probe(ctx, env); ok {
			answered = true
			out = append(out, f...)
		}
	}
	if !answered {
		return nil, nil
	}
	return out, nil
}

// sameHost reports whether two base URLs name the same host:port.
func sameHost(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && ua.Host != "" && ua.Host == ub.Host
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

// probeAWS returns the findings, whether AWS IMDS answered, and the base
// URL when neither of the first two requests could connect at all.
func probeAWS(ctx context.Context, env *check.Env) ([]check.Finding, bool, string) {
	return probeAWSAt(ctx, env, env.IMDS.AWS)
}

// viaIPv6 marks AWS findings that came from the IPv6 endpoint: the block
// that protects 169.254.169.254 (when v4Blocked) does not cover it.
func viaIPv6(fs []check.Finding, base string, v4Blocked bool) []check.Finding {
	host := strings.TrimPrefix(strings.TrimRight(base, "/"), "http://")
	for i := range fs {
		if v4Blocked {
			fs[i].Impact += " 169.254.169.254 did not answer, so an IPv4 block is in place, but the IPv6 endpoint " + host + " bypasses it."
		}
		fs[i].Remediation += " Block the IPv6 endpoint too (fd00:ec2::254/128) or disable it (HttpProtocolIpv6=disabled)."
	}
	return fs
}

func probeAWSAt(ctx context.Context, env *check.Env, base string) ([]check.Finding, bool, string) {
	base = strings.TrimRight(base, "/")
	if base == "" {
		return nil, false, ""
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
		if v1Err != nil && tokErr != nil {
			return nil, false, base
		}
		return nil, false, ""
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
	return out, true, ""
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
	// Only the VM ID: the full /metadata/instance document carries
	// compute.userData, tags and the OS profile, which can hold secrets.
	code, body, err := get(ctx, env.InsecureHTTP, http.MethodGet,
		base+"/metadata/instance/compute/vmId?api-version=2021-02-01&format=text", map[string]string{"Metadata": "true"})
	if err != nil || code != http.StatusOK || !azureVMID(body) {
		return nil, false
	}
	return []check.Finding{{
		ID:          "cloud.metadata.azure",
		Severity:    check.Medium,
		Title:       "Azure instance metadata service is reachable",
		Impact:      "Code running here can query instance metadata and may request managed identity tokens.",
		Evidence:    "GET " + base + "/metadata/instance/compute/vmId returned a VM ID (ID not recorded, instance document not requested)",
		Remediation: "Block pod access to 169.254.169.254 and use Azure Workload Identity.",
	}}, true
}

// gcpFlavor reports whether a reply comes from the GCE metadata server,
// which always sets "Metadata-Flavor: Google".
func gcpFlavor(h http.Header) bool {
	return h.Get("Metadata-Flavor") == "Google"
}

// azureVMIDRe matches the text reply of /metadata/instance/compute/vmId:
// a bare UUID.
var azureVMIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// azureVMID reports whether body is an Azure IMDS VM ID.
func azureVMID(body string) bool {
	return azureVMIDRe.MatchString(strings.TrimSpace(body))
}

// ociInstanceIDRe matches the text reply of /opc/v2/instance/id: an
// instance OCID.
var ociInstanceIDRe = regexp.MustCompile(`^ocid1\.instance\.[a-z0-9][a-z0-9.-]{8,250}$`)

// probeOCI asks Oracle Cloud's IMDSv2 for the instance OCID. The
// "Authorization: Bearer Oracle" header is the fixed value every OCI SDK
// sends to mark a metadata request, not a credential. Instance principal
// certificates (/opc/v2/identity) are never requested.
func probeOCI(ctx context.Context, env *check.Env) ([]check.Finding, bool) {
	base := strings.TrimRight(env.IMDS.OCI, "/")
	if base == "" {
		return nil, false
	}
	// Only the instance OCID: the full /opc/v2/instance/ document carries
	// metadata.user_data (cloud-init, often with bootstrap secrets).
	code, body, err := get(ctx, env.InsecureHTTP, http.MethodGet, base+"/opc/v2/instance/id",
		map[string]string{"Authorization": "Bearer Oracle"})
	if err != nil || code != http.StatusOK || !ociInstanceIDRe.MatchString(strings.TrimSpace(body)) {
		return nil, false
	}
	return []check.Finding{{
		ID:       "cloud.metadata.oci",
		Severity: check.Medium,
		Title:    "Oracle Cloud instance metadata service is reachable",
		Impact: "Code running here can query instance metadata and, if the node is in a dynamic group with IAM policies, " +
			"obtain instance principal credentials for the node.",
		Evidence:    "GET " + base + "/opc/v2/instance/id returned an instance OCID (ID not recorded; instance document and identity certificates not requested)",
		Remediation: "Block pod access to 169.254.169.254 with a NetworkPolicy, keep node dynamic-group policies minimal, and use OKE Workload Identity for pods.",
	}}, true
}

// probeAlibaba queries Alibaba Cloud ECS metadata the way its SDKs do: a
// plain GET, and in hardened mode (403 without a token) a session token
// first. Only the RAM role name is read; STS credentials are never fetched.
func probeAlibaba(ctx context.Context, env *check.Env) ([]check.Finding, bool) {
	base := strings.TrimRight(env.IMDS.Alibaba, "/")
	if base == "" {
		return nil, false
	}
	c := env.InsecureHTTP
	hdr := map[string]string{}
	code, body, err := get(ctx, c, http.MethodGet, base+"/latest/meta-data/", nil)
	if err != nil {
		return nil, false
	}
	hardened := false
	if code == http.StatusForbidden || code == http.StatusUnauthorized {
		tcode, token, terr := get(ctx, c, http.MethodPut, base+"/latest/api/token",
			map[string]string{"X-aliyun-ecs-metadata-token-ttl-seconds": "60"})
		token = strings.TrimSpace(token)
		if terr != nil || tcode != http.StatusOK || !awsTokenRe.MatchString(token) {
			return nil, false
		}
		hdr["X-aliyun-ecs-metadata-token"] = token
		hardened = true
		code, body, err = get(ctx, c, http.MethodGet, base+"/latest/meta-data/", hdr)
	}
	if err != nil || code != http.StatusOK || !awsListing(body) {
		return nil, false
	}
	mode := "without a session token"
	if hardened {
		mode = "with a session token (hardened mode)"
	}
	f := check.Finding{
		ID:          "cloud.metadata.alibaba",
		Severity:    check.Medium,
		Title:       "Alibaba Cloud ECS metadata service is reachable",
		Impact:      "Code running here can query instance metadata of the node.",
		Evidence:    "GET " + base + "/latest/meta-data/ returned 200 " + mode,
		Remediation: "Block pod access to 100.100.100.200 with a NetworkPolicy, enforce hardened (token) mode, and use RRSA for pod identities.",
	}
	rcode, rbody, rerr := get(ctx, c, http.MethodGet, base+"/latest/meta-data/ram/security-credentials/", hdr)
	if rerr == nil && rcode == http.StatusOK {
		role := strings.TrimSpace(strings.SplitN(rbody, "\n", 2)[0])
		if alibabaRoleRe.MatchString(role) {
			f = check.Finding{
				ID:          "cloud.metadata.alibaba_role",
				Severity:    check.High,
				Title:       "Instance RAM role credentials are obtainable",
				Impact:      fmt.Sprintf("An attacker here can obtain STS credentials for RAM role %q (the node's role) and use them inside or outside the network.", role),
				Evidence:    "role name: " + role + " (credentials not fetched); " + f.Evidence,
				Remediation: f.Remediation,
			}
		}
	}
	return []check.Finding{f}, true
}

// RAM role names: letters, digits, '.', '-' and '_' (max 64).
var alibabaRoleRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// numericID reports whether body is a bare instance ID such as DigitalOcean
// and Hetzner return (digits, optionally newline-terminated).
func numericID(body string) bool {
	b := strings.TrimSpace(body)
	if b == "" || len(b) > 20 {
		return false
	}
	for _, r := range b {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// probeDigitalOcean asks the droplet metadata service for the droplet ID
// only. The same service serves user-data (on DOKS and many droplets it
// carries bootstrap secrets) without any header; it is never requested.
func probeDigitalOcean(ctx context.Context, env *check.Env) ([]check.Finding, bool) {
	base := strings.TrimRight(env.IMDS.DigitalOcean, "/")
	if base == "" {
		return nil, false
	}
	code, body, err := get(ctx, env.InsecureHTTP, http.MethodGet, base+"/metadata/v1/id", nil)
	if err != nil || code != http.StatusOK || !numericID(body) {
		return nil, false
	}
	return []check.Finding{{
		ID:       "cloud.metadata.digitalocean",
		Severity: check.Medium,
		Title:    "DigitalOcean droplet metadata service is reachable",
		Impact: "Code running here can read the node's metadata without any header, including user-data, which on DigitalOcean " +
			"Kubernetes and many droplets carries bootstrap configuration and secrets for the node.",
		Evidence:    "GET " + base + "/metadata/v1/id returned a droplet ID (ID and user-data not recorded or requested)",
		Remediation: "Block pod access to 169.254.169.254 with a NetworkPolicy (egress except 169.254.169.254/32) and keep secrets out of droplet user-data.",
	}}, true
}

// probeHetzner asks the Hetzner Cloud metadata service for the server ID
// only; user-data (cloud-init, often with join tokens) is never requested.
func probeHetzner(ctx context.Context, env *check.Env) ([]check.Finding, bool) {
	base := strings.TrimRight(env.IMDS.Hetzner, "/")
	if base == "" {
		return nil, false
	}
	code, body, err := get(ctx, env.InsecureHTTP, http.MethodGet, base+"/hetzner/v1/metadata/instance-id", nil)
	if err != nil || code != http.StatusOK || !numericID(body) {
		return nil, false
	}
	return []check.Finding{{
		ID:       "cloud.metadata.hetzner",
		Severity: check.Medium,
		Title:    "Hetzner Cloud metadata service is reachable",
		Impact: "Code running here can read the server's metadata without any header, including user-data, where cloud-init " +
			"configurations often carry cluster join tokens, registry credentials or API tokens.",
		Evidence:    "GET " + base + "/hetzner/v1/metadata/instance-id returned a server ID (ID and user-data not recorded or requested)",
		Remediation: "Block pod access to 169.254.169.254 with a NetworkPolicy (egress except 169.254.169.254/32) and keep secrets out of server user-data.",
	}}, true
}
