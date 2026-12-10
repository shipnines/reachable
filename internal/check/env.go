package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Resolver is the subset of *net.Resolver that checks use.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Dialer opens network connections.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// IMDSEndpoints holds base URLs of cloud metadata services. Tests point
// them at local fakes.
type IMDSEndpoints struct {
	AWS string
	// AWSv6 is the IPv6 IMDS endpoint of Nitro instances (enabled per
	// instance with HttpProtocolIpv6).
	AWSv6   string
	GCP     string
	Azure   string
	OCI     string
	Alibaba string
	// DigitalOcean and Hetzner Cloud also serve 169.254.169.254.
	DigitalOcean string
	Hetzner      string
}

// Env is everything a check may touch. Production values come from
// NewEnv; tests substitute fakes field by field.
type Env struct {
	// Root is the filesystem root used to read /proc, sockets and mounted
	// secrets. "/" in production, a temp dir in tests.
	Root string

	Getenv  func(string) string
	Environ func() []string

	HTTP *http.Client
	// InsecureHTTP skips TLS verification. Only used to ask "does this
	// endpoint answer without credentials", never to send secrets.
	InsecureHTTP *http.Client
	Dial         Dialer
	Resolver     Resolver

	// Timeout bounds a single network operation.
	Timeout time.Duration
	// NoNetwork disables every check that sends packets.
	NoNetwork bool
	// NetworkReadyAt holds back checks that send packets (see Networked)
	// until this time. A CNI applies NetworkPolicy to a new pod a moment
	// after it starts; a scan inside that window reports egress and
	// reachability the workload does not have. Zero = no wait.
	NetworkReadyAt time.Time
	// Concurrency bounds parallel network probes within a check
	// (0 = DefaultConcurrency).
	Concurrency int

	// Targets are extra host:port pairs to probe for unauthenticated services.
	Targets []string
	// ExpectDeny are host:port pairs that must NOT be reachable; each one
	// that accepts a TCP connection is a finding.
	ExpectDeny []string
	// ScanCIDRs are opt-in ranges (at most /22 in total) whose hosts are probed
	// on the known service ports plus ScanPorts.
	ScanCIDRs []string
	// ScanPorts are extra TCP ports probed on ScanCIDRs hosts.
	ScanPorts []int
	// EgressURLs are fetched to test outbound internet access.
	EgressURLs []string
	// EgressDNSName is resolved to test outbound DNS.
	EgressDNSName string
	// EgressDirectIP is an ip:port dialled to test egress without DNS.
	EgressDirectIP string
	// EgressTLSRoots verifies the EgressDirectIP certificate (nil = system
	// roots). Tests substitute their own CA.
	EgressTLSRoots *x509.CertPool
	// EgressPortHost accepts TCP on every port; it is dialled on common
	// exfiltration ports.
	EgressPortHost string

	IMDS IMDSEndpoints

	// Context is filled in by DetectContext before checks run.
	Context *Context
}

// Context describes where reachable is running.
type Context struct {
	Hostname           string `json:"hostname,omitempty"`
	UID                int    `json:"uid"`
	InContainer        bool   `json:"in_container"`
	InKubernetes       bool   `json:"in_kubernetes"`
	Namespace          string `json:"namespace,omitempty"`
	ServiceAccountPath string `json:"service_account_path,omitempty"`
	APIServer          string `json:"api_server,omitempty"`
	DefaultGateway     string `json:"default_gateway,omitempty"`
	// HostNetwork is true when the node's network namespace is shared
	// (hostNetwork: true); node-local services are then probed on 127.0.0.1.
	HostNetwork bool `json:"host_network,omitempty"`
}

// Path resolves an absolute in-system path against Root.
func (e *Env) Path(p string) string {
	if e.Root == "" || e.Root == "/" {
		return p
	}
	return filepath.Join(e.Root, p)
}

// MaxResponseHeaderBytes bounds the response headers every HTTP client of
// reachable accepts. Go's default (10 MiB) lets a hostile service on the
// network make each probe hold megabytes: 16 parallel probes of a server
// that streams 10 MiB of headers measured 143 MiB of heap, past the 64Mi
// limit of the shipped manifests (OOM kill = no report). Real services
// send a few KiB.
const MaxResponseHeaderBytes = 64 << 10

// NewEnv returns an Env wired to the real system.
func NewEnv(timeout time.Duration) *Env {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	base := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		DialContext:            dialer.DialContext,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: MaxResponseHeaderBytes,
		MaxIdleConns:           10,
		IdleConnTimeout:        5 * time.Second,
	}
	insecure := base.Clone()
	insecure.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // probe only, no credentials sent
	// Metadata and in-cluster probes must not go through an egress proxy.
	insecure.Proxy = nil

	hostname, _ := os.Hostname()
	return &Env{
		Root:           "/",
		Getenv:         os.Getenv,
		Environ:        os.Environ,
		HTTP:           &http.Client{Transport: base, Timeout: timeout * 2, CheckRedirect: noRedirect},
		InsecureHTTP:   &http.Client{Transport: insecure, Timeout: timeout * 2, CheckRedirect: noRedirect},
		Dial:           dialer.DialContext,
		Resolver:       net.DefaultResolver,
		Timeout:        timeout,
		Concurrency:    DefaultConcurrency,
		EgressURLs:     []string{"https://example.com/", "http://example.com/"},
		EgressDNSName:  "example.com",
		EgressDirectIP: "1.1.1.1:443",
		EgressPortHost: "portquiz.net",
		IMDS: IMDSEndpoints{
			AWS:     "http://169.254.169.254",
			AWSv6:   "http://[fd00:ec2::254]",
			GCP:     "http://metadata.google.internal",
			Azure:   "http://169.254.169.254",
			OCI:     "http://169.254.169.254",
			Alibaba: "http://100.100.100.200",
			// Same link-local address as AWS, Azure and OCI.
			DigitalOcean: "http://169.254.169.254",
			Hetzner:      "http://169.254.169.254",
		},
		Context: &Context{Hostname: hostname},
	}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
