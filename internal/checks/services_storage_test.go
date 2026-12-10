package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeStorageHTTP(t *testing.T) {
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name   string
		probe  probeFn
		path   string
		body   string
		id     string
		secret string
		want   string
	}{
		{"s3", probeS3Anonymous, "/", `<?xml version="1.0"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>x</ID></Owner><Buckets><Bucket><Name>secret-backups</Name></Bucket><Bucket><Name>b</Name></Bucket></Buckets></ListAllMyBucketsResult>`,
			"network.unauth_services.s3_anonymous", "secret-backups", "(2 bucket(s))"},
		{"clickhouse", probeClickHouse, "/", "1\n", "network.unauth_services.clickhouse", "", "SELECT 1"},
		{"influxdb", probeInfluxDB, "/query", `{"results":[{"statement_id":0,"series":[{"name":"databases","columns":["name"],"values":[["_internal"],["secret-db"]]}]}]}`,
			"network.unauth_services.influxdb", "secret-db", "(2 database(s))"},
		{"druid", probeDruid, "/status", `{"version":"28.0.1","modules":[{"name":"org.apache.druid.secret.Module","artifact":"secret-ext","version":"28.0.1"}],"memory":{"maxMemory":4294967296,"totalMemory":1073741824,"freeMemory":1,"usedMemory":2,"directMemory":3}}`,
			"network.unauth_services.druid", "secret-ext", "(Druid 28.0.1;"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			addr, auth := httpFixture(t, tc.path, http.StatusOK, tc.body)
			f, err := tc.probe(context.Background(), env, addr)
			if err != nil || f == nil || f.ID != tc.id || f.Severity != check.High {
				t.Fatalf("open: %+v %v", f, err)
			}
			if (tc.secret != "" && strings.Contains(f.Evidence, tc.secret)) || !strings.Contains(f.Evidence, tc.want) {
				t.Errorf("evidence = %q", f.Evidence)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}
			for _, other := range []string{`<html>other app</html>`, `{"status":"ok"}`, "10\n"} {
				addr, _ := httpFixture(t, tc.path, http.StatusOK, other)
				if f, _ := tc.probe(context.Background(), env, addr); f != nil {
					t.Errorf("unrelated 200 %q reported: %+v", other, f)
				}
			}
		})
	}
}

func TestProbeStorageHTTPLocked(t *testing.T) {
	env := testEnv(t)
	// MinIO without anonymous access: 403 AccessDenied.
	addr, _ := httpFixture(t, "/", http.StatusForbidden, `<Error><Code>AccessDenied</Code></Error>`)
	if f, _ := probeS3Anonymous(context.Background(), env, addr); f != nil {
		t.Errorf("s3 403 reported: %+v", f)
	}
	// ClickHouse with a password: 516 / 401 with an auth error.
	addr, _ = httpFixture(t, "/", http.StatusUnauthorized, "Code: 516. DB::Exception: default: Authentication failed")
	if f, _ := probeClickHouse(context.Background(), env, addr); f != nil {
		t.Errorf("clickhouse 401 reported: %+v", f)
	}
	// InfluxDB with auth-enabled answers 401; some versions 200 with an error.
	addr, _ = httpFixture(t, "/query", http.StatusOK, `{"results":[{"error":"unable to parse authentication credentials"}]}`)
	if f, _ := probeInfluxDB(context.Background(), env, addr); f != nil {
		t.Errorf("influx error reported: %+v", f)
	}
}

// cassandraFake answers a STARTUP frame with the given opcode and records
// every frame it receives.
func cassandraFake(t *testing.T, reply byte, frames *int32) string {
	return fakeTCP(t, func(c net.Conn) {
		for {
			var h [9]byte
			if _, err := io.ReadFull(c, h[:]); err != nil {
				return
			}
			atomic.AddInt32(frames, 1)
			body := make([]byte, binary.BigEndian.Uint32(h[5:]))
			if _, err := io.ReadFull(c, body); err != nil {
				return
			}
			if h[0] != 0x04 || h[4] != cqlOpStartup || !bytes.Contains(body, []byte("CQL_VERSION")) {
				t.Errorf("unexpected frame %x %q", h, body)
				return
			}
			resp := []byte{0x84, 0, h[2], h[3], reply, 0, 0, 0, 0}
			if reply == cqlOpAuthenticate {
				authn := "org.apache.cassandra.auth.PasswordAuthenticator"
				resp[8] = byte(2 + len(authn))
				resp = append(resp, 0, byte(len(authn)))
				resp = append(resp, authn...)
			}
			c.Write(resp)
		}
	})
}

func TestProbeCassandra(t *testing.T) {
	env := testEnv(t)
	var frames int32
	f, err := probeCassandra(context.Background(), env, cassandraFake(t, cqlOpReady, &frames))
	if err != nil || f == nil || f.ID != "network.unauth_services.cassandra" || f.Severity != check.High {
		t.Fatalf("open: %+v %v", f, err)
	}
	if n := atomic.LoadInt32(&frames); n != 1 {
		t.Errorf("sent %d frames, want exactly one STARTUP", n)
	}
	if f, _ := probeCassandra(context.Background(), env, cassandraFake(t, cqlOpAuthenticate, &frames)); f != nil {
		t.Errorf("AUTHENTICATE reported: %+v", f)
	}
	// Something else on the port that answers garbage.
	other := fakeTCP(t, func(c net.Conn) { c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) })
	if f, _ := probeCassandra(context.Background(), env, other); f != nil {
		t.Errorf("non-CQL reply reported: %+v", f)
	}
}

func TestProbeNATS(t *testing.T) {
	env := testEnv(t)
	nats := func(info string) string {
		return fakeTCP(t, func(c net.Conn) {
			c.Write([]byte("INFO " + info + "\r\n"))
			c.SetReadDeadline(timeNowPlus(200))
			buf := make([]byte, 1)
			if n, _ := c.Read(buf); n > 0 {
				t.Errorf("probe sent data to NATS")
			}
		})
	}
	f, err := probeNATS(context.Background(), env, nats(`{"server_id":"NABC","version":"2.10.7\u001b[2J","proto":1,"max_payload":1048576}`))
	if err != nil || f == nil || f.ID != "network.unauth_services.nats" || f.Severity != check.Medium {
		t.Fatalf("open: %+v %v", f, err)
	}
	if strings.Contains(f.Evidence, "\x1b") || !strings.Contains(f.Evidence, "version 2.10.7[2J") {
		t.Errorf("evidence = %q", f.Evidence)
	}
	if f, _ := probeNATS(context.Background(), env, nats(`{"server_id":"NABC","version":"2.10.7","auth_required":true}`)); f != nil {
		t.Errorf("auth_required reported: %+v", f)
	}
	// Mutual TLS (tls { verify: true }) authenticates clients by certificate.
	if f, _ := probeNATS(context.Background(), env, nats(`{"server_id":"NABC","version":"2.10.7","tls_required":true,"tls_verify":true}`)); f != nil {
		t.Errorf("tls_verify reported: %+v", f)
	}
	// TLS without client certificates is still open to anyone.
	f, _ = probeNATS(context.Background(), env, nats(`{"server_id":"NABC","version":"2.10.7","tls_required":true}`))
	if f == nil || !strings.Contains(f.Evidence, "TLS required but no client certificate") {
		t.Errorf("tls_required without verify: %+v", f)
	}
	redis := fakeTCP(t, func(c net.Conn) { c.Write([]byte("-ERR unknown\r\n")) })
	if f, _ := probeNATS(context.Background(), env, redis); f != nil {
		t.Errorf("non-NATS reported: %+v", f)
	}
}

func timeNowPlus(ms int) time.Time { return time.Now().Add(time.Duration(ms) * time.Millisecond) }

// Ceph RGW answers every unsigned GET / with the anonymous user's own empty
// listing; that is not bucket access. An empty listing owned by someone
// else (SeaweedFS without identities) is still reported, and a listing cut
// at the read limit says "at least".
func TestProbeS3AnonymousOwner(t *testing.T) {
	rgw := `<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>anonymous</ID><DisplayName></DisplayName></Owner><Buckets></Buckets></ListAllMyBucketsResult>`
	addr, _ := httpFixture(t, "/", http.StatusOK, rgw)
	if f, _ := probeS3Anonymous(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("RGW anonymous listing reported: %+v", f)
	}
	empty := `<ListAllMyBucketsResult><Owner><ID>admin</ID></Owner><Buckets></Buckets></ListAllMyBucketsResult>`
	addr, _ = httpFixture(t, "/", http.StatusOK, empty)
	if f, _ := probeS3Anonymous(context.Background(), testEnv(t), addr); f == nil || !strings.Contains(f.Evidence, "(0 bucket(s))") {
		t.Errorf("empty non-anonymous listing: %+v", f)
	}
	cut := `<ListAllMyBucketsResult><Owner><ID>anonymous</ID></Owner><Buckets>` + strings.Repeat("<Bucket><Name>b</Name></Bucket>", 3000)
	addr, _ = httpFixture(t, "/", http.StatusOK, cut)
	f, _ := probeS3Anonymous(context.Background(), testEnv(t), addr)
	if f == nil || !strings.Contains(f.Evidence, "at least ") {
		t.Errorf("cut listing: %+v", f)
	}
}

// Other /status replies on Druid's ports (Selenium, Flink's neighbours,
// Spring-style health) are not Druid.
func TestProbeDruidLookAlikes(t *testing.T) {
	for _, body := range []string{`{"version":"1.0"}`, `{"version":"1.0","modules":[]}`, `{"version":"1.0","modules":[],"memory":{}}`,
		`{"modules":[],"memory":{"maxMemory":1}}`, `{"value":{"ready":true,"message":"Selenium Grid ready."}}`} {
		addr, _ := httpFixture(t, "/status", http.StatusOK, body)
		if f, _ := probeDruid(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%s reported: %+v", body, f)
		}
	}
	want := map[int]bool{8888: true, 8082: true, 8081: true}
	for _, p := range probes {
		if p.name == "druid" {
			for _, port := range p.ports {
				delete(want, port)
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("druid missing ports %v", want)
	}
}

// Qdrant without an API key answers /collections; names are counted, not
// recorded. With a key it answers 401; look-alikes with another shape are
// not Qdrant.
func TestProbeQdrant(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"two", `{"result":{"collections":[{"name":"secret-contracts"},{"name":"b"}]},"status":"ok","time":1.2e-05}`, "(2 collection(s)); names not recorded"},
		{"empty", `{"result":{"collections":[]},"status":"ok","time":0.000004}`, "(0 collection(s));"},
		{"time first", `{"time":0.1,"status":"ok","result":{"collections":[{"name":"secret-a"}]}}`, "(1 collection(s));"},
		{"cut", `{"result":{"collections":[` + qdrantCollections(4000) + `]},"status":"ok","time":0.1}`, "(at least "},
		{"cut, status first", `{"status":"ok","time":0.1,"result":{"collections":[` + qdrantCollections(4000) + `]}}`, "(at least "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, auth := httpFixture(t, "/collections", http.StatusOK, tc.body)
			f, err := probeQdrant(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.qdrant" || f.Severity != check.High {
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
		`{"result":{"collections":null},"status":"ok","time":0.1}`,
		`{"result":{"collections":[{"name":null}]},"status":"ok","time":0.1}`,
		`{"result":{"collections":[]},"status":"ok","time":null}`,
		// Cut replies: status seen and not ok; elements with more than a
		// name; a short broken reply is not a cut one.
		`{"status":"error","result":{"collections":[` + qdrantCollections(4000) + `]}}`,
		`{"result":{"collections":[` + strings.ReplaceAll(qdrantCollections(4000), `"}`, `","id":1}`) + `]}}`,
		`{"result":{"collections":[{"name":"a"},{"name":"b"}`,
		`{"result":{"collections":[{"id":"a"}]},"status":"ok","time":0.1}`,
		`{"result":{"collections":[]},"status":"ok"}`,
		`{"result":{"collections":[]},"status":{"error":"x"},"time":0.1}`,
		`{"collections":[{"name":"a"}]}`,
		`{"status":"ok"}`,
		`<html>other app</html>`,
	} {
		addr, _ := httpFixture(t, "/collections", http.StatusOK, other)
		if f, _ := probeQdrant(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("look-alike %s reported: %+v", other, f)
		}
	}
	addr, _ := httpFixture(t, "/collections", http.StatusUnauthorized, "Must provide an API key or an Authorization bearer token")
	if f, _ := probeQdrant(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("API key required but reported: %+v", f)
	}
}

// qdrantCollections is n collection descriptions, comma-separated.
func qdrantCollections(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`{"name":"secret-tenant-%d"}`, i)
	}
	return strings.Join(parts, ",")
}

// Weaviate answers /v1/schema to anonymous users unless anonymous access is
// off (401) or authorization denies it (403). Class names are counted, not
// recorded; a schema longer than the read limit is counted up to the cut.
func TestProbeWeaviate(t *testing.T) {
	class := func(name string) string {
		return `{"class":"` + name + `","description":"x","invertedIndexConfig":{"bm25":{"b":0.75,"k1":1.2}},"properties":[{"name":"secret-prop","dataType":["text"]}],"vectorIndexType":"hnsw","vectorizer":"none"}`
	}
	var many []string
	for i := 0; len(strings.Join(many, ",")) < 2*probeBodyLimit; i++ {
		many = append(many, class(fmt.Sprintf("SecretClass%d", i)))
	}
	for _, tc := range []struct {
		name, body, want string
	}{
		{"two", `{"classes":[` + class("SecretArticle") + `,` + class("B") + `]}`, "(2 class(es)); names not recorded"},
		{"empty", `{"classes":[]}`, "(0 class(es))"},
		{"empty null", `{"classes":null}`, "(0 class(es))"},
		{"cut", `{"classes":[` + strings.Join(many, ",") + `]}`, "(at least "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, auth := httpFixture(t, "/v1/schema", http.StatusOK, tc.body)
			f, err := probeWeaviate(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.weaviate" || f.Severity != check.High {
				t.Fatalf("got %+v %v", f, err)
			}
			if !strings.Contains(f.Evidence, tc.want) || strings.Contains(f.Evidence, "Secret") || strings.Contains(f.Evidence, "secret-") {
				t.Errorf("evidence = %q", f.Evidence)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}
		})
	}
	for _, other := range []string{
		`{"classes":[{"class":"A"}]}`,                         // no invertedIndexConfig
		`{"classes":[{"name":"A","invertedIndexConfig":{}}]}`, // no class
		`{"classes":[],"total":0}`,
		`{"classes":{}}`,
		`{}`,
		`[]`,
		`{"classes":[` + class("A"), // short broken reply, not a cut one
		`<html>other app</html>`,
	} {
		addr, _ := httpFixture(t, "/v1/schema", http.StatusOK, other)
		if f, _ := probeWeaviate(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("look-alike %.60s reported: %+v", other, f)
		}
	}
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		addr, _ := httpFixture(t, "/v1/schema", code, `{"error":[{"message":"anonymous access not enabled"}]}`)
		if f, _ := probeWeaviate(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("%d reported: %+v", code, f)
		}
	}
}

// Chroma: the v2 collection list first; /api/v1/collections only when the
// v2 path is unknown (404), never after 401/403. Names are not recorded.
func TestProbeChroma(t *testing.T) {
	v1 := `[{"name":"secret-docs","id":"7c1a","metadata":null,"tenant":"default_tenant","database":"default_database"}]`
	v2 := `[{"id":"7c1a","name":"secret-docs","configuration_json":{},"metadata":{"hnsw:space":"cosine"},"dimension":384,"tenant":"default_tenant","database":"default_database","log_position":0,"version":0},{"id":"9","name":"b","metadata":null}]`
	for _, tc := range []struct {
		name           string
		v2Code         int
		v2Body, v1Body string
		want           string // "" = not reported
		wantRequests   int
	}{
		{"v2", http.StatusOK, v2, "", "/api/v2/tenants/default_tenant/databases/default_database/collections -> 200 without credentials (2 collection(s))", 1},
		{"v2 empty", http.StatusOK, `[]`, "", "(0 collection(s))", 1},
		{"v1 fallback", http.StatusNotFound, "", v1, "/api/v1/collections -> 200 without credentials (1 collection(s))", 2},
		{"v2 auth", http.StatusUnauthorized, `{"error":"Unauthorized"}`, v1, "", 1},
		{"v2 forbidden", http.StatusForbidden, `{"error":"Forbidden"}`, v1, "", 1},
		{"v1 auth", http.StatusNotFound, "", "", "", 2},
		{"v2 look-alike", http.StatusOK, `[{"id":"a","name":"b"}]`, "", "", 1},
		{"v2 objects", http.StatusOK, `{"collections":[]}`, "", "", 1},
		{"v1 look-alike", http.StatusNotFound, "", `[{"name":"a","metadata":null}]`, "", 2},
		{"v1 broken", http.StatusNotFound, "", `[{"id":"a","name":"b","metadata":null}`, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reqs int32
			addr := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&reqs, 1)
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.Header.Get("X-Chroma-Token") != "" {
					t.Errorf("%s %s with %v", r.Method, r.URL, r.Header)
				}
				switch r.URL.Path {
				case chromaV2Collections:
					w.WriteHeader(tc.v2Code)
					_, _ = w.Write([]byte(tc.v2Body))
				case "/api/v1/collections":
					if tc.v1Body == "" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = w.Write([]byte(tc.v1Body))
				default:
					http.NotFound(w, r)
				}
			})
			f, err := probeChroma(context.Background(), testEnv(t), addr)
			if err != nil {
				t.Fatal(err)
			}
			if n := atomic.LoadInt32(&reqs); n != int32(tc.wantRequests) {
				t.Errorf("%d requests, want %d", n, tc.wantRequests)
			}
			if tc.want == "" {
				if f != nil {
					t.Errorf("reported: %+v", f)
				}
				return
			}
			if f == nil || f.ID != "network.unauth_services.chroma" || f.Severity != check.High {
				t.Fatalf("got %+v", f)
			}
			if !strings.Contains(f.Evidence, tc.want) || strings.Contains(f.Evidence, "secret-") {
				t.Errorf("evidence = %q, want %q", f.Evidence, tc.want)
			}
		})
	}
}

// Meilisearch without a master key lists its indexes; with one it answers
// 401. The count comes from "total"; uids are not recorded.
func TestProbeMeilisearch(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"indexes", `{"results":[{"uid":"secret-customers","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-02T00:00:00Z","primaryKey":"id"}],"offset":0,"limit":1,"total":7}`, "(7 index(es); uids not recorded"},
		{"no primary key", `{"results":[{"uid":"a","createdAt":"x","updatedAt":"y","primaryKey":null}],"offset":0,"limit":1,"total":1}`, "(1 index(es);"},
		{"empty", `{"results":[],"offset":0,"limit":1,"total":0}`, "(0 index(es);"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, auth := httpFixture(t, "/indexes", http.StatusOK, tc.body)
			f, err := probeMeilisearch(context.Background(), testEnv(t), addr)
			if err != nil || f == nil || f.ID != "network.unauth_services.meilisearch" || f.Severity != check.High {
				t.Fatalf("got %+v %v", f, err)
			}
			if !strings.Contains(f.Evidence, tc.want) || strings.Contains(f.Evidence, "secret-") || !strings.Contains(f.Evidence, "/indexes?limit=1") {
				t.Errorf("evidence = %q", f.Evidence)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}
		})
	}
	for _, other := range []string{
		`{"results":[{"uid":"a"}],"offset":0,"limit":1,"total":1}`,                                 // no timestamps
		`{"results":[{"uid":"a","createdAt":"x","updatedAt":"y"}],"offset":0,"limit":1,"total":0}`, // total < results
		`{"results":[],"offset":0,"limit":1}`,                                                      // no total
		`{"results":null,"offset":0,"limit":1,"total":0}`,
		`{"results":[],"total":0}`,
		`<html>other app</html>`,
	} {
		addr, _ := httpFixture(t, "/indexes", http.StatusOK, other)
		if f, _ := probeMeilisearch(context.Background(), testEnv(t), addr); f != nil {
			t.Errorf("look-alike %s reported: %+v", other, f)
		}
	}
	addr, _ := httpFixture(t, "/indexes", http.StatusUnauthorized, `{"message":"The Authorization header is missing.","code":"missing_authorization_header","type":"auth","link":"https://docs.meilisearch.com/errors#missing_authorization_header"}`)
	if f, _ := probeMeilisearch(context.Background(), testEnv(t), addr); f != nil {
		t.Errorf("master key set but reported: %+v", f)
	}
}
