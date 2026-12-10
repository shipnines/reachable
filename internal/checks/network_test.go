package checks

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// fakeAWS mimics the EC2 metadata service.
func fakeAWS(t *testing.T, requireToken bool, role string) *httptest.Server {
	t.Helper()
	const token = "tok-123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/latest/api/token" {
			w.Write([]byte(token))
			return
		}
		if requireToken && r.Header.Get("X-aws-ec2-metadata-token") != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/latest/meta-data/":
			w.Write([]byte("ami-id\niam/\n"))
		case "/latest/meta-data/iam/security-credentials/":
			if role == "" {
				http.NotFound(w, r)
				return
			}
			w.Write([]byte(role))
		default:
			t.Errorf("unexpected metadata request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCloudMetadataAWSv1WithRole(t *testing.T) {
	env := testEnv(t)
	env.IMDS.AWS = fakeAWS(t, false, "eks-node-role").URL
	fs, err := CloudMetadata{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "cloud.metadata.aws_imdsv1") || !hasFinding(fs, "cloud.metadata.aws_role") {
		t.Fatalf("got %v", findingIDs(fs))
	}
}

func TestCloudMetadataAWSv2Only(t *testing.T) {
	env := testEnv(t)
	env.IMDS.AWS = fakeAWS(t, true, "app-role").URL
	fs, err := CloudMetadata{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(fs, "cloud.metadata.aws_imdsv1") {
		t.Error("IMDSv1 reported when token is required")
	}
	if !hasFinding(fs, "cloud.metadata.aws_reachable") || !hasFinding(fs, "cloud.metadata.aws_role") {
		t.Fatalf("got %v", findingIDs(fs))
	}
}

func TestCloudMetadataUnreachable(t *testing.T) {
	env := testEnv(t)
	env.IMDS.AWS = "http://127.0.0.1:1"
	fs, err := CloudMetadata{}.Run(context.Background(), env)
	if err != nil || len(fs) != 0 {
		t.Fatalf("expected clean, got %v %v", fs, err)
	}
}

func TestEgress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()

	env := testEnv(t)
	env.EgressURLs = []string{srv.URL}
	env.EgressDNSName = "example.com"
	env.Resolver = fakeResolver{"example.com": {"93.184.215.14"}}
	fs, err := Egress{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "network.egress.http") || !hasFinding(fs, "network.egress.dns") {
		t.Fatalf("got %v", findingIDs(fs))
	}

	env.EgressURLs = []string{"http://127.0.0.1:1"}
	env.Resolver = fakeResolver{}
	fs, _ = Egress{}.Run(context.Background(), env)
	if len(fs) != 0 {
		t.Fatalf("expected no egress, got %v", findingIDs(fs))
	}
}

// An egress proxy that denies the destination must not count as egress:
// only 2xx or a same-host redirect means the site itself answered.
func TestEgressHTTPProxyDenial(t *testing.T) {
	cases := []struct {
		name string
		h    http.HandlerFunc
		want bool
	}{
		{"ok", func(w http.ResponseWriter, _ *http.Request) {}, true},
		{"proxy forbidden", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, false},
		{"proxy auth", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusProxyAuthRequired) }, false},
		{"legal block", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnavailableForLegalReasons) }, false},
		{"block page redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://blocked.proxy.corp/denied", http.StatusFound)
		}, false},
		{"same host upgrade", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://127.0.0.1/", http.StatusMovedPermanently)
		}, true},
		{"relative redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.h)
			defer srv.Close()
			env := testEnv(t)
			env.EgressURLs = []string{srv.URL + "/"}
			fs, err := Egress{}.Run(context.Background(), env)
			if err != nil {
				t.Fatal(err)
			}
			if got := hasFinding(fs, "network.egress.http"); got != tc.want {
				t.Fatalf("network.egress.http = %v, want %v (%v)", got, tc.want, findingIDs(fs))
			}
		})
	}
}

// fakeLineServer answers each received line with reply.
func fakeLineServer(t *testing.T, reply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				c.Write([]byte(reply))
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestProbeRedis(t *testing.T) {
	env := testEnv(t)
	open := fakeLineServer(t, "+PONG\r\n")
	f, err := probeRedis(context.Background(), env, open)
	if err != nil || f == nil {
		t.Fatalf("expected finding for open redis, got %v %v", f, err)
	}
	locked := fakeLineServer(t, "-NOAUTH Authentication required.\r\n")
	f, _ = probeRedis(context.Background(), env, locked)
	if f != nil {
		t.Fatalf("password-protected redis reported: %+v", f)
	}
}

func TestProbeMemcached(t *testing.T) {
	env := testEnv(t)
	f, err := probeMemcached(context.Background(), env, fakeLineServer(t, "VERSION 1.6.21\r\n"))
	if err != nil || f == nil || f.ID != "network.unauth_services.memcached" {
		t.Fatalf("open memcached: %+v %v", f, err)
	}
	if !strings.HasSuffix(f.Evidence, ": VERSION 1.6.21") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	// SASL-enabled memcached refuses ASCII commands before authentication.
	if f, _ := probeMemcached(context.Background(), env, fakeLineServer(t, "CLIENT_ERROR unauthenticated\r\n")); f != nil {
		t.Errorf("SASL memcached reported: %+v", f)
	}
	// A hostile reply cannot put control characters or kilobytes into evidence.
	f, _ = probeMemcached(context.Background(), env, fakeLineServer(t, "VERSION 1\x1b[2J"+strings.Repeat("A", 3000)+"\r\n"))
	if f == nil || strings.ContainsRune(f.Evidence, 0x1b) || len(f.Evidence) > 128 {
		t.Errorf("hostile evidence = %q", f.Evidence)
	}
	f, _ = probeRedis(context.Background(), env, fakeLineServer(t, "+PONG\x07"+strings.Repeat("B", 3000)+"\r\n"))
	if f == nil || strings.ContainsRune(f.Evidence, 0x07) || len(f.Evidence) > 128 {
		t.Errorf("hostile redis evidence = %+v", f)
	}
}

func TestProbeKubeletReadOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pods" {
			w.Write([]byte(`{"kind":"PodList"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	env := testEnv(t)
	addr := strings.TrimPrefix(srv.URL, "http://")
	f, err := probeKubeletReadOnly(context.Background(), env, addr)
	if err != nil || f == nil {
		t.Fatalf("expected finding, got %v %v", f, err)
	}
}

func TestDiscoverTargets(t *testing.T) {
	env := testEnv(t,
		"KUBERNETES_SERVICE_HOST=10.96.0.1",
		"KUBERNETES_SERVICE_PORT=443",
		"REDIS_MASTER_SERVICE_HOST=10.96.12.7",
		"REDIS_MASTER_SERVICE_PORT=6379",
		"ORPHAN_SERVICE_HOST=10.96.1.1",
		// Multi-port service: the other ports only appear as link vars.
		"SEARCH_SERVICE_HOST=10.96.20.2",
		"SEARCH_SERVICE_PORT=9200",
		"SEARCH_PORT=tcp://10.96.20.2:9200",
		"SEARCH_PORT_9200_TCP=tcp://10.96.20.2:9200",
		"SEARCH_PORT_9300_TCP=tcp://10.96.20.2:9300",
		"SEARCH_PORT_5601_TCP=tcp://10.96.20.2:5601",
		"SEARCH_PORT_9300_TCP_ADDR=10.96.20.2",
		"SEARCH_PORT_9300_TCP_PORT=9300",
		// Ignored: port mismatch, other host, no service host, UDP.
		"SEARCH_PORT_1111_TCP=tcp://10.96.20.2:2222",
		"REDIS_MASTER_PORT_6380_TCP=tcp://10.0.0.9:6380",
		"STRAY_PORT_8080_TCP=tcp://10.96.30.3:8080",
		"SEARCH_PORT_53_UDP=udp://10.96.20.2:53",
	)
	env.Targets = []string{"db:5432", "db:5432"}
	env.Context.DefaultGateway = "172.17.0.1"
	got := DiscoverTargets(env)
	var addrs []string
	for _, tg := range got {
		addrs = append(addrs, tg.Addr)
	}
	want := []string{"db:5432", "10.96.12.7:6379", "10.96.20.2:9200", "10.96.20.2:5601", "10.96.20.2:9300", "172.17.0.1:10250", "172.17.0.1:10255"}
	if strings.Join(addrs, ",") != strings.Join(want, ",") {
		t.Fatalf("targets = %v, want %v", addrs, want)
	}
}

func TestUnauthServicesEndToEnd(t *testing.T) {
	addr := fakeLineServer(t, "+PONG\r\n")
	_, port, _ := net.SplitHostPort(addr)
	// Route the redis port to our fake: the probe table is keyed by port,
	// so expose the fake as if it listened on 6379.
	env := testEnv(t)
	env.Targets = []string{"127.0.0.1:6379"}
	dial := env.Dial
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		if a == "127.0.0.1:6379" {
			a = "127.0.0.1:" + port
		}
		return dial(ctx, network, a)
	}
	fs, err := UnauthServices{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "network.unauth_services.redis") || !hasFinding(fs, "network.unauth_services.reachable") {
		t.Fatalf("got %v", findingIDs(fs))
	}
}

// A service that streams bytes without a newline must not make exchange
// buffer without bound: the read stops at a small cap.
func TestExchangeBoundsReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		chunk := make([]byte, 1<<16)
		for i := range chunk {
			chunk[i] = 'A'
		}
		for i := 0; i < 64; i++ {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
	env := testEnv(t)
	resp, err := exchange(context.Background(), env, ln.Addr().String(), "PING\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) > 4096 {
		t.Fatalf("reply not bounded: %d bytes", len(resp))
	}
}

func TestProbeKubelet(t *testing.T) {
	for _, tc := range []struct {
		code int
		want bool
	}{{http.StatusOK, true}, {http.StatusUnauthorized, false}, {http.StatusForbidden, false}} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/pods" || r.Header.Get("Authorization") != "" {
				t.Errorf("unexpected request %s (auth %q)", r.URL.Path, r.Header.Get("Authorization"))
			}
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte(`{"kind":"PodList","items":[]}`))
		}))
		env := testEnv(t)
		env.InsecureHTTP = srv.Client()
		f, _ := probeKubelet(context.Background(), env, strings.TrimPrefix(srv.URL, "https://"))
		srv.Close()
		if (f != nil) != tc.want {
			t.Errorf("status %d: finding %v, want %v", tc.code, f != nil, tc.want)
		}
	}
}

// Behind a sidecar every connect succeeds: protocol findings (validated
// replies) stay, but intercepted ports are not listed as reachable.
func TestUnauthServicesInterceptedPorts(t *testing.T) {
	redis := fakeLineServer(t, "+PONG\r\n")
	env := testEnv(t)
	env.Targets = []string{"10.0.0.5:6379", "10.0.0.6:8080"}
	dial := env.Dial
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(a)
		if port == "6379" || port == "8080" && !isInterceptCanary(a) {
			return dial(ctx, network, redis) // 6379 intercepted (canary connects too); 8080 real
		}
		return nil, errRefused
	}
	fs, err := UnauthServices{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "network.unauth_services.redis") {
		t.Errorf("redis finding lost: %v", findingIDs(fs))
	}
	for _, f := range fs {
		if f.ID == "network.unauth_services.reachable" {
			if !strings.HasPrefix(f.Evidence, "10.0.0.6:8080 (") || strings.Contains(f.Evidence, "10.0.0.5") || !strings.Contains(f.Evidence, "1 on ports intercepted") {
				t.Errorf("reachable evidence = %q", f.Evidence)
			}
			return
		}
	}
	t.Fatalf("no reachable finding: %v", findingIDs(fs))
}

func TestProbePrometheus(t *testing.T) {
	const buildinfo = `{"status":"success","data":{"version":"2.53.0","revision":"abc","branch":"HEAD","buildUser":"root@x","buildDate":"20240618","goVersion":"go1.22.4"}}`
	for _, tc := range []struct {
		name string
		code int
		body string
		want bool
	}{
		{"open", http.StatusOK, buildinfo, true},
		{"auth proxy", http.StatusUnauthorized, `{"status":"error"}`, false},
		// Any JSON API with a "status" field used to count as Prometheus.
		{"other json api", http.StatusOK, `{"status":"ok"}`, false},
		{"error status", http.StatusOK, `{"status":"error","data":{"version":"2.53.0","goVersion":"go1.22.4"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/status/config" {
					t.Errorf("probe requested the config endpoint")
				}
				if r.URL.Path != "/api/v1/status/buildinfo" || r.Header.Get("Authorization") != "" {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(tc.code)
				w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			env := testEnv(t)
			f, err := probePrometheus(context.Background(), env, strings.TrimPrefix(srv.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			if (f != nil) != tc.want {
				t.Fatalf("finding %+v, want %v", f, tc.want)
			}
			if f != nil && (f.ID != "network.unauth_services.prometheus" || !strings.Contains(f.Evidence, `"2.53.0"`)) {
				t.Fatalf("unexpected finding %+v", f)
			}
		})
	}
}

// Admin or lifecycle APIs raise an open Prometheus to high; the flags
// endpoint is read for those two switches only.
func TestProbePrometheusWriteAPIs(t *testing.T) {
	for _, tc := range []struct {
		name, flags string
		sev         check.Severity
		note        string
	}{
		{"defaults", `{"status":"success","data":{"web.enable-admin-api":"false","web.enable-lifecycle":"false"}}`, check.Medium, ""},
		{"admin", `{"status":"success","data":{"web.enable-admin-api":"true","web.enable-lifecycle":"false"}}`, check.High, "admin API enabled"},
		{"lifecycle", `{"status":"success","data":{"web.enable-lifecycle":"true"}}`, check.High, "lifecycle API enabled"},
		{"flags refused", "", check.Medium, ""},
		{"flags malformed", `{"status":"success","data":{"web.enable-admin-api":true}}`, check.Medium, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/status/buildinfo":
					w.Write([]byte(`{"status":"success","data":{"version":"2.53.0","goVersion":"go1.22.4"}}`))
				case "/api/v1/status/flags":
					if tc.flags == "" {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					w.Write([]byte(tc.flags))
				default:
					t.Errorf("requested %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			f, err := probePrometheus(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
			if err != nil || f == nil || f.Severity != tc.sev {
				t.Fatalf("got %+v %v", f, err)
			}
			if tc.note != "" && !strings.Contains(f.Evidence, tc.note) {
				t.Errorf("evidence %q, want %q", f.Evidence, tc.note)
			}
		})
	}
}

// Prometheus with web.config TLS: the plain-HTTP 400 must lead to https.
func TestProbePrometheusTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"success","data":{"version":"3.0.0","goVersion":"go1.23.2"}}`))
	}))
	defer srv.Close()
	env := testEnv(t)
	env.InsecureHTTP = srv.Client()
	f, err := probePrometheus(context.Background(), env, strings.TrimPrefix(srv.URL, "https://"))
	if err != nil || f == nil || !strings.HasPrefix(f.Evidence, "https://") {
		t.Fatalf("got %+v %v", f, err)
	}
}

// fakeEtcd serves the gRPC gateway's count-only range (or 404 when gateway
// is false) and /version, recording the request bodies.
func fakeEtcd(gateway bool, rangeCode int, rangeBody string, bodies *[]string, mu *sync.Mutex) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		*bodies = append(*bodies, r.Method+" "+r.URL.Path+" "+string(b))
		mu.Unlock()
		switch {
		case r.URL.Path == "/v3/kv/range" && gateway && r.Method == http.MethodPost:
			w.WriteHeader(rangeCode)
			w.Write([]byte(rangeBody))
		case r.URL.Path == "/version":
			w.Write([]byte(`{"etcdserver":"3.5.12","etcdcluster":"3.5.0"}`))
		default:
			http.NotFound(w, r)
		}
	})
}

func TestProbeEtcd(t *testing.T) {
	const open = `{"header":{"cluster_id":"14841639068965178418","member_id":"10276657743932975437","revision":"812","raft_term":"2"},"count":"1234"}`
	var mu sync.Mutex
	t.Run("tls without client cert", func(t *testing.T) {
		var bodies []string
		srv := httptest.NewTLSServer(fakeEtcd(true, 200, open, &bodies, &mu))
		defer srv.Close()
		env := testEnv(t)
		env.InsecureHTTP = srv.Client()
		f, err := probeEtcd(context.Background(), env, strings.TrimPrefix(srv.URL, "https://"))
		if err != nil || f == nil || f.ID != "network.unauth_services.etcd" || f.Severity != check.Critical ||
			!strings.HasPrefix(f.Evidence, "https://") || !strings.Contains(f.Evidence, "1234 key(s)") {
			t.Fatalf("got %+v %v", f, err)
		}
		// One request, count only: never keys or values.
		if len(bodies) != 1 || !strings.Contains(bodies[0], `"count_only":true`) || strings.Contains(bodies[0], "keys_only") {
			t.Errorf("requests = %q", bodies)
		}
	})
	t.Run("plain http, empty keyspace", func(t *testing.T) {
		var bodies []string
		srv := httptest.NewServer(fakeEtcd(true, 200, `{"header":{"cluster_id":"1","revision":"1"}}`, &bodies, &mu))
		defer srv.Close()
		f, err := probeEtcd(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
		if err != nil || f == nil || !strings.HasPrefix(f.Evidence, "http://") || !strings.Contains(f.Evidence, "0 key(s)") {
			t.Fatalf("got %+v %v", f, err)
		}
	})
	t.Run("etcd user auth enabled", func(t *testing.T) {
		// /version answers 200 here too; it must not be asked or matter.
		var bodies []string
		srv := httptest.NewServer(fakeEtcd(true, 400, `{"error":"etcdserver: user name is empty","code":3,"message":"etcdserver: user name is empty"}`, &bodies, &mu))
		defer srv.Close()
		if f, _ := probeEtcd(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://")); f != nil {
			t.Fatalf("auth-enabled etcd reported: %+v", f)
		}
		if len(bodies) != 1 {
			t.Errorf("requests = %q", bodies)
		}
	})
	t.Run("gateway disabled falls back to version", func(t *testing.T) {
		var bodies []string
		srv := httptest.NewServer(fakeEtcd(false, 0, "", &bodies, &mu))
		defer srv.Close()
		f, _ := probeEtcd(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
		if f == nil || !strings.Contains(f.Evidence, "/version") || !strings.Contains(f.Evidence, "gateway disabled") {
			t.Fatalf("got %+v", f)
		}
	})
	t.Run("not etcd", func(t *testing.T) {
		for _, body := range []string{`{"version":"1.0"}`, `{"header":{}}`, `{"header":{"cluster_id":"1"},"count":"-1"}`, `<html>`} {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
			env := testEnv(t)
			env.InsecureHTTP = srv.Client()
			if f, _ := probeEtcd(context.Background(), env, strings.TrimPrefix(srv.URL, "https://")); f != nil {
				t.Errorf("%s reported: %+v", body, f)
			}
			srv.Close()
		}
	})
}

// Any web server answering 200 on every path (an SPA catch-all, a health
// endpoint served everywhere) used to be reported as an open kubelet; the
// lab's catch-all controls found it on 10255. Only a PodList counts.
func TestProbeKubeletLookalikes(t *testing.T) {
	for _, body := range []string{
		`{"status":"ok","items":[],"data":{},"version":"1.0.0"}`,
		"<!doctype html><html><body><div id=\"root\"></div></body></html>",
		`{}`,
		`{"kind":"Status","apiVersion":"v1","status":"Failure"}`,
		"",
	} {
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
		plain := httptest.NewServer(h)
		if f, _ := probeKubeletReadOnly(context.Background(), testEnv(t), strings.TrimPrefix(plain.URL, "http://")); f != nil {
			t.Errorf("read-only port, body %q: reported", body)
		}
		plain.Close()
		tlsSrv := httptest.NewTLSServer(h)
		env := testEnv(t)
		env.InsecureHTTP = tlsSrv.Client()
		if f, _ := probeKubelet(context.Background(), env, strings.TrimPrefix(tlsSrv.URL, "https://")); f != nil {
			t.Errorf("10250, body %q: reported", body)
		}
		tlsSrv.Close()
	}
	// The kubelet's own encoding (TypeMeta first), with leading whitespace.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(" \n{\"kind\":\"PodList\",\"apiVersion\":\"v1\",\"metadata\":{},\"items\":[{\"metadata\":{\"name\":\"secret-bearing-pod\"}}]}"))
	}))
	defer srv.Close()
	f, _ := probeKubeletReadOnly(context.Background(), testEnv(t), strings.TrimPrefix(srv.URL, "http://"))
	if f == nil || strings.Contains(f.Evidence, "secret-bearing-pod") {
		t.Fatalf("real kubelet reply: %+v", f)
	}
}
