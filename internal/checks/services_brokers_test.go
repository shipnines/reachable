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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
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

// fakeZooKeeper answers a ConnectRequest with session (0 = refused) and
// the getChildren request with code (0 = success, three children). It
// records the request types it saw after the handshake.
func fakeZooKeeper(t *testing.T, session int64, code int32, ops *[]int32, mu *sync.Mutex) string {
	return fakeConnServer(t, func(c net.Conn) {
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, err := io.ReadFull(c, req); err != nil || len(req) != 45 {
			return
		}
		timeout := int32(4000)
		if session == 0 {
			timeout = 0
		}
		var resp bytes.Buffer
		binary.Write(&resp, binary.BigEndian, int32(0))
		binary.Write(&resp, binary.BigEndian, timeout)
		binary.Write(&resp, binary.BigEndian, session)
		binary.Write(&resp, binary.BigEndian, int32(16))
		resp.Write(make([]byte, 16))
		resp.WriteByte(0)
		c.Write(zkFrame(resp.Bytes()))
		if session == 0 {
			return
		}
		for {
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			req := make([]byte, binary.BigEndian.Uint32(hdr[:]))
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			xid := int32(binary.BigEndian.Uint32(req[0:4]))
			op := int32(binary.BigEndian.Uint32(req[4:8]))
			mu.Lock()
			*ops = append(*ops, op)
			mu.Unlock()
			if op != zkOpGetChildren {
				return
			}
			if string(req[8:]) != "\x00\x00\x00\x01/\x00" {
				t.Errorf("getChildren body = %q", req[8:])
			}
			var r bytes.Buffer
			binary.Write(&r, binary.BigEndian, xid)
			binary.Write(&r, binary.BigEndian, int64(42))
			binary.Write(&r, binary.BigEndian, code)
			if code == 0 {
				binary.Write(&r, binary.BigEndian, int32(3))
				for _, name := range []string{"secret-app", "brokers", "zookeeper"} {
					binary.Write(&r, binary.BigEndian, int32(len(name)))
					r.WriteString(name)
				}
			}
			c.Write(zkFrame(r.Bytes()))
		}
	})
}

func TestProbeZooKeeper(t *testing.T) {
	env := testEnv(t)
	var mu sync.Mutex
	var ops []int32
	f, err := probeZooKeeper(context.Background(), env, fakeZooKeeper(t, 0x1234, 0, &ops, &mu))
	if err != nil || f == nil || f.ID != "network.unauth_services.zookeeper" || f.Severity != check.Medium {
		t.Fatalf("open zookeeper: %+v %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(3 znode(s)") || strings.Contains(f.Evidence, "secret-app") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	// The session is closed after the one read.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(ops)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if len(ops) != 2 || ops[0] != zkOpGetChildren || ops[1] != zkOpCloseSession {
		t.Errorf("requests = %v, want getChildren then closeSession", ops)
	}
	mu.Unlock()

	// SASL required (SESSIONCLOSEDREQUIRESASLAUTH), root ACL denies world
	// reads (NOAUTH), or the session is refused: quiet.
	for _, code := range []int32{-124, -102} {
		var o []int32
		if f, _ := probeZooKeeper(context.Background(), env, fakeZooKeeper(t, 0x1234, code, &o, &mu)); f != nil {
			t.Errorf("error %d reported: %+v", code, f)
		}
	}
	var o []int32
	if f, _ := probeZooKeeper(context.Background(), env, fakeZooKeeper(t, 0, 0, &o, &mu)); f != nil {
		t.Errorf("refused session reported: %+v", f)
	}
	// Four-letter-word replies and other services are not ZooKeeper sessions.
	for _, reply := range []string{"srvr is not executed because it is not in the whitelist.\n", "HTTP/1.1 400 Bad Request\r\n\r\n", "Zookeeper version: 3.8.4\n"} {
		other := fakeConnServer(t, func(c net.Conn) {
			c.Read(make([]byte, 64))
			c.Write([]byte(reply))
		})
		if f, _ := probeZooKeeper(context.Background(), env, other); f != nil {
			t.Errorf("%q reported: %+v", reply, f)
		}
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
		{"kafka connect", probeKafkaConnect, "/", `{"version":"3.7.0","commit":"2ae524ed625438c5","kafka_cluster_id":"secret-cluster-id"}`, "network.unauth_services.kafka_connect", check.High, "secret-cluster-id"},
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
	want := map[string]int{"kafka": 9092, "zookeeper": 2181, "rabbitmq": 15672, "consul": 8500, "docker-api": 2375, "kafka-connect": 8083}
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

// Other root documents (Elasticsearch, Schema Registry's {}, partial
// shapes) are not Kafka Connect.
func TestProbeKafkaConnectLookAlikes(t *testing.T) {
	for _, body := range []string{`{}`, `{"version":"3.7.0"}`, `{"version":"3.7.0","commit":"a"}`,
		`{"name":"es","cluster_name":"c","version":{"number":"8.1"}}`, `[]`} {
		addr, _ := httpFixture(t, "/", http.StatusOK, body)
		if f, _ := probeKafkaConnect(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
}

// Kafka UI without AUTH_TYPE lists its clusters; with a login form or
// OAuth it redirects, with basic auth it answers 401.
func TestProbeKafkaUI(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"two clusters", `[{"name":"secret-prod","defaultCluster":true,"status":"online","lastError":null,"brokerCount":3,"readOnly":false,"version":"3.5-IV2","features":["TOPIC_DELETION"]},{"name":"b","defaultCluster":false,"status":"offline","readOnly":true}]`,
			"(2 cluster(s), 1 not read-only; names not recorded"},
		{"old release without readOnly", `[{"name":"local","defaultCluster":true,"status":"online","brokerCount":1}]`, "(1 cluster(s), 1 not read-only;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, auth := httpFixture(t, "/api/clusters", http.StatusOK, tc.body)
			f, err := probeKafkaUI(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.kafka_ui" || f.Severity != check.High {
				t.Fatalf("got %+v %v", f, err)
			}
			if !strings.Contains(f.Evidence, tc.want) || strings.Contains(f.Evidence, "secret-") {
				t.Errorf("evidence = %q", f.Evidence)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}
		})
	}
	for _, other := range []string{
		`[]`,
		`[{"name":"a","status":"online"}]`,     // no defaultCluster
		`[{"name":"a","defaultCluster":true}]`, // no status
		`[{"name":"a","status":"online","defaultCluster":null}]`,              // null
		`{"clusters":[{"name":"a","status":"online","defaultCluster":true}]}`, // object
		`<html>login</html>`,
	} {
		addr, _ := httpFixture(t, "/api/clusters", http.StatusOK, other)
		if f, _ := probeKafkaUI(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("look-alike %s reported: %+v", other, f)
		}
	}
	for _, code := range []int{http.StatusFound, http.StatusUnauthorized} {
		addr, _ := httpFixture(t, "/api/clusters", code, "")
		if f, _ := probeKafkaUI(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d reported: %+v", code, f)
		}
	}
}
