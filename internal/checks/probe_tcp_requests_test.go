package checks

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// forbiddenProbeCommands are commands that change state, read secrets or
// try credentials on Redis, Memcached, ZooKeeper, NATS and the SQL/NoSQL
// stores. None may appear in what a raw TCP probe sends (safety rules 2
// and 5). Matched case-insensitively on the bytes sent.
var forbiddenProbeCommands = []string{
	"flushall", "flushdb", "config ", "shutdown", "debug ", "slaveof", "replicaof", "module ", "save\r",
	"bgsave", "auth ", "keys ", "scan 0", "get ", "set ", "del ", "flush_all", "delete ", "kill",
	"password", "dropdatabase", "\"drop\"", "insert", "update ", "eval ", "script ", "wchc", "wchp",
	"cons\n", "dump", "envi", "conf\n", "sub ", "pub ",
}

// silentRecorder accepts connections, answers nothing and records every
// byte it receives.
type silentRecorder struct {
	ln  net.Listener
	mu  sync.Mutex
	buf bytes.Buffer
	wg  sync.WaitGroup
}

func newSilentRecorder(t *testing.T) *silentRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &silentRecorder{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.wg.Add(1)
			go func(c net.Conn) {
				defer r.wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				b, _ := io.ReadAll(io.LimitReader(c, 1<<16))
				r.mu.Lock()
				r.buf.Write(b)
				r.mu.Unlock()
			}(c)
		}
	}()
	return r
}

// sent closes the listener, waits for open connections to finish and
// returns everything received.
func (r *silentRecorder) sent() string {
	r.ln.Close()
	r.wg.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

// Every probe that speaks raw TCP sends at most a few small handshake
// messages to a listener that accepts and answers nothing, and none of
// them is a state-changing, secret-reading or credential command.
func TestProbeTCPRequestsAreSafe(t *testing.T) {
	env := testEnv(t)
	env.Timeout = 200 * time.Millisecond
	sent := make([]string, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := newSilentRecorder(t)
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			_, _ = p.run(ctx, env, rec.ln.Addr().String())
			cancel()
			sent[i] = rec.sent()
		}()
	}
	wg.Wait()

	tcpProbes := 0
	for i, p := range probes {
		s := sent[i]
		if s == "" || strings.HasPrefix(s, "GET ") || strings.HasPrefix(s, "POST ") || strings.HasPrefix(s, "\x16\x03") {
			continue // nothing sent, or an HTTP/TLS probe (TestProbeRequestsAreSafe)
		}
		tcpProbes++
		if len(s) > 4096 {
			t.Errorf("%s: sent %d bytes to a silent listener", p.name, len(s))
		}
		low := strings.ToLower(s)
		for _, bad := range forbiddenProbeCommands {
			if strings.Contains(low, bad) {
				t.Errorf("%s: sent %q, which contains forbidden %q", p.name, s, bad)
			}
		}
	}
	if tcpProbes < 5 {
		t.Errorf("only %d raw TCP probes sent anything; harness broken?", tcpProbes)
	}
}
