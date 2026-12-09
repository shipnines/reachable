package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rsk0-app/reachable/internal/check"
)

// fakeConnServer runs handle for every accepted connection.
func fakeConnServer(t *testing.T, handle func(c net.Conn)) string {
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
				handle(c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// fakeKafka answers Metadata v1 requests. With sasl=true it behaves like a
// SASL listener and drops the connection instead.
func fakeKafka(t *testing.T, sasl bool, requests *int32) string {
	return fakeConnServer(t, func(c net.Conn) {
		var size int32
		if err := binary.Read(c, binary.BigEndian, &size); err != nil {
			return
		}
		req := make([]byte, size)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		atomic.AddInt32(requests, 1)
		apiKey := int16(binary.BigEndian.Uint16(req[0:2]))
		apiVer := int16(binary.BigEndian.Uint16(req[2:4]))
		corr := binary.BigEndian.Uint32(req[4:8])
		clientLen := int(binary.BigEndian.Uint16(req[8:10]))
		topics := int32(binary.BigEndian.Uint32(req[10+clientLen:]))
		if apiKey != 3 || apiVer != 1 || topics != 0 {
			t.Errorf("unexpected request key=%d ver=%d topics=%d", apiKey, apiVer, topics)
			return
		}
		if sasl {
			return
		}
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, corr)
		_ = binary.Write(&b, binary.BigEndian, int32(1)) // one broker
		_ = binary.Write(&b, binary.BigEndian, int32(1)) // node id
		_ = binary.Write(&b, binary.BigEndian, int16(5))
		b.WriteString("kafka")
		_ = binary.Write(&b, binary.BigEndian, int32(9092))
		_ = binary.Write(&b, binary.BigEndian, int16(-1)) // rack null
		_ = binary.Write(&b, binary.BigEndian, int32(1))  // controller
		_ = binary.Write(&b, binary.BigEndian, int32(0))  // topics
		_ = binary.Write(c, binary.BigEndian, int32(b.Len()))
		c.Write(b.Bytes())
	})
}

func TestProbeKafka(t *testing.T) {
	env := testEnv(t)
	var n int32
	f, err := probeKafka(context.Background(), env, fakeKafka(t, false, &n))
	if err != nil || f == nil || f.ID != "network.unauth_services.kafka" || f.Severity != check.High {
		t.Fatalf("open kafka: %+v %v", f, err)
	}
	if !strings.Contains(f.Evidence, "1 broker") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	if n != 1 {
		t.Errorf("sent %d requests, want exactly 1", n)
	}

	f, _ = probeKafka(context.Background(), env, fakeKafka(t, true, &n))
	if f != nil {
		t.Fatalf("SASL kafka reported: %+v", f)
	}

	// A non-Kafka service that echoes junk must not be reported.
	junk := fakeConnServer(t, func(c net.Conn) { c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) })
	if f, _ := probeKafka(context.Background(), env, junk); f != nil {
		t.Fatalf("non-kafka reported: %+v", f)
	}
}

func TestProbeZooKeeper(t *testing.T) {
	env := testEnv(t)
	var got atomic.Value
	open := fakeConnServer(t, func(c net.Conn) {
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		got.Store(string(buf[:n]))
		c.Write([]byte("Zookeeper version: 3.8.4-9316c2a7a97e1666d8f4593f34dd6fc36ecc436c, built on 2024-02-12 22:16 UTC\nLatency min/avg/max: 0/0.0/0\nMode: standalone\n"))
	})
	f, err := probeZooKeeper(context.Background(), env, open)
	if err != nil || f == nil || f.ID != "network.unauth_services.zookeeper" {
		t.Fatalf("open zookeeper: %+v %v", f, err)
	}
	if got.Load() != "srvr" {
		t.Errorf("sent %q, want srvr", got.Load())
	}
	if !strings.Contains(f.Evidence, "3.8.4") || strings.Contains(f.Evidence, "built on") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	denied := fakeConnServer(t, func(c net.Conn) {
		c.Read(make([]byte, 16))
		c.Write([]byte("srvr is not executed because it is not in the whitelist.\n"))
	})
	if f, _ := probeZooKeeper(context.Background(), env, denied); f != nil {
		t.Fatalf("whitelisted-out zookeeper reported: %+v", f)
	}
}

// httpFixture serves body with status on path, 401 elsewhere, and records
// whether any request carried credentials.
func httpFixture(t *testing.T, path string, status int, body string) (string, *int32) {
	t.Helper()
	var authSeen int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Consul-Token") != "" {
			atomic.StoreInt32(&authSeen, 1)
		}
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		if r.URL.Path != path {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), &authSeen
}

func TestProbeHTTPBrokers(t *testing.T) {
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name   string
		probe  probeFn
		path   string
		body   string
		id     string
		sev    check.Severity
		secret string
	}{
		{"rabbitmq", probeRabbitMQ, "/api/overview", `{"rabbitmq_version":"3.13.0","cluster_name":"rabbit@mq"}`, "network.unauth_services.rabbitmq", check.High, "rabbit@mq"},
		{"consul", probeConsul, "/v1/agent/self", `{"Config":{"Datacenter":"dc1","NodeName":"node-secret-name"}}`, "network.unauth_services.consul", check.High, "node-secret-name"},
		{"docker", probeDockerAPI, "/version", `{"Version":"26.1.0","ApiVersion":"1.45","KernelVersion":"6.1-secret"}`, "network.unauth_services.docker_api", check.Critical, "6.1-secret"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			addr, auth := httpFixture(t, tc.path, http.StatusOK, tc.body)
			f, err := tc.probe(context.Background(), env, addr)
			if err != nil || f == nil || f.ID != tc.id || f.Severity != tc.sev {
				t.Fatalf("open: %+v %v", f, err)
			}
			if strings.Contains(f.Evidence, tc.secret) {
				t.Errorf("response body leaked into evidence: %q", f.Evidence)
			}
			if f.Title == "" || f.Impact == "" || f.Remediation == "" {
				t.Errorf("missing text fields: %+v", f)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}

			locked, _ := httpFixture(t, "/nothing-open", http.StatusOK, tc.body)
			if f, _ := tc.probe(context.Background(), env, locked); f != nil {
				t.Errorf("401 reported: %+v", f)
			}
			other, _ := httpFixture(t, tc.path, http.StatusOK, `<html>some other app</html>`)
			if f, _ := tc.probe(context.Background(), env, other); f != nil {
				t.Errorf("unrelated 200 reported: %+v", f)
			}
		})
	}
}

func TestBrokerProbesRegistered(t *testing.T) {
	want := map[string]int{"kafka": 9092, "zookeeper": 2181, "rabbitmq": 15672, "consul": 8500, "docker-api": 2375}
	for _, p := range probes {
		if port, ok := want[p.name]; ok {
			if !containsInt(p.ports, port) {
				t.Errorf("%s not on port %d", p.name, port)
			}
			delete(want, p.name)
		}
	}
	if len(want) != 0 {
		t.Errorf("probes not registered: %v", want)
	}
}
