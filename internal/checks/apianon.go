package checks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// APIAnonymous checks what the Kubernetes API server allows without any
// credentials. It sends no token, so it is safe to run even when TLS
// cannot be verified.
type APIAnonymous struct{}

func (APIAnonymous) ID() string       { return "k8s.api_anonymous" }
func (APIAnonymous) Title() string    { return "Anonymous access to the Kubernetes API" }
func (APIAnonymous) Category() string { return "kubernetes" }

type anonProbe struct {
	id, path, title, impact string
	sev                     check.Severity
	// nsResource, when set, is also asked in the pod's own namespace if
	// the cluster-wide list is refused: a RoleBinding that grants
	// system:anonymous or system:unauthenticated access in one namespace
	// does not open the cluster-wide list.
	nsResource string
}

var anonProbes = []anonProbe{
	{
		id: "secrets", path: "/api/v1/secrets", sev: check.Critical, nsResource: "secrets",
		title:  "Anonymous users can list Secrets cluster-wide",
		impact: "Anyone who can reach the API server can read every Secret in the cluster: tokens, passwords and TLS keys.",
	},
	{
		id: "pods", path: "/api/v1/pods", sev: check.High, nsResource: "pods",
		title:  "Anonymous users can list pods cluster-wide",
		impact: "Anyone who can reach the API server can map every workload, image and environment variable in the cluster.",
	},
	{
		id: "namespaces", path: "/api/v1/namespaces", sev: check.High,
		title:  "Anonymous users can list namespaces",
		impact: "system:anonymous is bound to a role that grants read access; other resources are likely exposed the same way.",
	},
}

// anonListQuery restricts anonymous list probes to an object name that
// cannot exist (authorization is checked before the selector applies).
const anonListQuery = "?limit=1&fieldSelector=metadata.name%3Dreachable-probe-no-such-object"

const anonRemediation = "Remove RoleBindings/ClusterRoleBindings that grant permissions to system:anonymous or system:unauthenticated, and consider --anonymous-auth=false on the API server."

// Budget covers /version plus every list probe, cluster-wide and in the
// pod's namespace, timing out after connecting (2 × Timeout each, the HTTP
// client limit).
func (APIAnonymous) Budget(env *check.Env) time.Duration {
	n := 1 + len(anonProbes)
	for _, p := range anonProbes {
		if p.nsResource != "" {
			n++
		}
	}
	return env.Timeout * time.Duration(2*n+1)
}

func (APIAnonymous) Run(ctx context.Context, env *check.Env) ([]check.Finding, error) {
	if env.NoNetwork {
		return nil, check.Skip("network checks disabled")
	}
	if env.Context == nil || env.Context.APIServer == "" {
		return nil, check.Skip("API server address unknown (KUBERNETES_SERVICE_HOST not set)")
	}
	client := anonClient(env)
	base := "https://" + env.Context.APIServer

	// If even /version is unreachable the API server is not reachable at all.
	code, _, err := get(ctx, client, http.MethodGet, base+"/version", nil)
	if err != nil {
		return nil, check.Skip("API server not reachable: %v", err)
	}
	var out []check.Finding
	versionOpen := code == http.StatusOK

	for _, p := range anonProbes {
		// The selector matches no object, so a 200 proves list access
		// without the server sending any Secret or pod spec; the body is
		// not read either.
		code, err := getStatus(ctx, client, base+p.path+anonListQuery)
		if err == nil && code == http.StatusOK {
			out = append(out, check.Finding{
				ID:          "k8s.api_anonymous." + p.id,
				Severity:    p.sev,
				Title:       p.title,
				Impact:      p.impact,
				Evidence:    fmt.Sprintf("GET %s%s -> 200 without credentials (response body not read into the report)", base, p.path),
				Remediation: anonRemediation,
			})
			continue
		}
		ns := env.Context.Namespace
		if p.nsResource == "" || ns == "" || err != nil {
			continue
		}
		path := "/api/v1/namespaces/" + url.PathEscape(ns) + "/" + p.nsResource
		code, err = getStatus(ctx, client, base+path+anonListQuery)
		if err != nil || code != http.StatusOK {
			continue
		}
		out = append(out, check.Finding{
			ID:          "k8s.api_anonymous." + p.id,
			Severity:    p.sev,
			Title:       fmt.Sprintf("Anonymous users can list %s in namespace %s", p.nsResource, ns),
			Impact:      fmt.Sprintf("A RoleBinding grants system:anonymous or system:unauthenticated access in this namespace: anyone who can reach the API server can list its %s.", p.nsResource),
			Evidence:    fmt.Sprintf("GET %s%s -> 200 without credentials (cluster-wide list refused; response body not read into the report)", base, path),
			Remediation: anonRemediation,
		})
	}
	if versionOpen && len(out) == 0 {
		out = append(out, check.Finding{
			ID:       "k8s.api_anonymous.version",
			Severity: check.Info,
			Title:    "API server answers anonymous /version",
			Impact:   "Reveals the exact Kubernetes version, which helps pick known CVEs. Default behaviour on most clusters.",
			Evidence: "GET " + base + "/version -> 200",
		})
	}
	return out, nil
}

// anonClient verifies TLS against the mounted ca.crt when available and
// otherwise skips verification: no credentials are ever sent with it.
func anonClient(env *check.Env) *http.Client {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPEM, err := os.ReadFile(env.Path(ServiceAccountDir + "/ca.crt")); err == nil {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caPEM) {
			cfg.RootCAs = pool
		}
	}
	if cfg.RootCAs == nil {
		cfg.InsecureSkipVerify = true //nolint:gosec // anonymous probe, no credentials sent
	}
	t := timeoutOr(env, 1)
	tr := &http.Transport{
		Proxy:                  nil,
		TLSClientConfig:        cfg,
		TLSHandshakeTimeout:    t,
		ResponseHeaderTimeout:  t,
		MaxResponseHeaderBytes: check.MaxResponseHeaderBytes,
		DisableKeepAlives:      true,
	}
	if env.Dial != nil {
		tr.DialContext = env.Dial
	}
	return &http.Client{Transport: tr, Timeout: 2 * t, CheckRedirect: noFollow}
}
