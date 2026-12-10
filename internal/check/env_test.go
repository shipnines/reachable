package check

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Probes must never follow redirects: a probed service could otherwise
// send the request (and anything it carries) to a host of its choosing,
// and one request per service would become several. The insecure client
// must skip certificate checks and bypass any egress proxy.
func TestNewEnvClients(t *testing.T) {
	var followed atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	defer other.Close()
	redir := func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/next", http.StatusFound) }
	plain := httptest.NewServer(http.HandlerFunc(redir))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(redir))
	defer tlsSrv.Close()

	env := NewEnv(time.Second)
	for name, c := range map[string]*http.Client{"HTTP": env.HTTP, "InsecureHTTP": env.InsecureHTTP} {
		resp, err := c.Get(plain.URL)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Errorf("%s: status %d, want the 302 itself", name, resp.StatusCode)
		}
	}
	resp, err := env.InsecureHTTP.Get(tlsSrv.URL)
	if err != nil {
		t.Fatalf("InsecureHTTP over self-signed TLS: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("InsecureHTTP TLS: status %d", resp.StatusCode)
	}
	if _, err := env.HTTP.Get(tlsSrv.URL); err == nil {
		t.Error("HTTP accepted a self-signed certificate")
	}
	if n := followed.Load(); n != 0 {
		t.Errorf("redirect followed %d times", n)
	}
	if tr, ok := env.InsecureHTTP.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Error("InsecureHTTP must not use an egress proxy")
	}
	if env.Timeout != time.Second || NewEnv(0).Timeout <= 0 {
		t.Errorf("timeouts: %s, %s", env.Timeout, NewEnv(0).Timeout)
	}
}

func TestEnvPath(t *testing.T) {
	for _, c := range []struct{ root, p, want string }{
		{"", "/proc/1/cmdline", "/proc/1/cmdline"},
		{"/", "/proc/1/cmdline", "/proc/1/cmdline"},
		{"/tmp/root", "/proc/1/cmdline", "/tmp/root/proc/1/cmdline"},
	} {
		if got := (&Env{Root: c.root}).Path(c.p); got != c.want {
			t.Errorf("Path(%q) with root %q = %q, want %q", c.p, c.root, got, c.want)
		}
	}
}

// A hostile service must not make a probe hold megabytes of headers: both
// clients refuse a reply whose headers exceed MaxResponseHeaderBytes and
// still accept ordinary ones.
func TestNewEnvClientsBoundResponseHeaders(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 2*MaxResponseHeaderBytes/1024; i++ {
			w.Header().Add("X-Pad", strings.Repeat("a", 1024))
		}
	}))
	defer big.Close()
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Pad", strings.Repeat("a", 8<<10))
	}))
	defer small.Close()
	env := NewEnv(time.Second)
	for name, c := range map[string]*http.Client{"HTTP": env.HTTP, "InsecureHTTP": env.InsecureHTTP} {
		if c == env.HTTP {
			// The secure client honours HTTP(S)_PROXY; reach the fixture directly.
			tr := c.Transport.(*http.Transport).Clone()
			tr.Proxy = nil
			c = &http.Client{Transport: tr, Timeout: c.Timeout}
		}
		if resp, err := c.Get(big.URL); err == nil {
			resp.Body.Close()
			t.Errorf("%s accepted %d KiB of headers", name, 2*MaxResponseHeaderBytes>>10)
		}
		resp, err := c.Get(small.URL)
		if err != nil {
			t.Fatalf("%s refused 8 KiB of headers: %v", name, err)
		}
		resp.Body.Close()
	}
}
