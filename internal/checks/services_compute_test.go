package checks

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestProbeComputeAndDocumentStores(t *testing.T) {
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name   string
		probe  probeFn
		path   string
		status int
		body   string
		id     string
		sev    check.Severity
		secret string // must never reach the evidence
	}{
		{"yarn", probeYARN, "/ws/v1/cluster/info", http.StatusOK,
			`{"clusterInfo":{"id":1,"state":"STARTED","haState":"ACTIVE","resourceManagerVersion":"3.3.6","hadoopVersion":"3.3.6"}}`,
			"network.unauth_services.yarn", check.Critical, ""},
		{"spark status", probeSparkREST, "/v1/submissions/status/reachable-probe-no-such-driver", http.StatusOK,
			`{"action":"SubmissionStatusResponse","serverSparkVersion":"3.5.1","submissionId":"reachable-probe-no-such-driver","success":false}`,
			"network.unauth_services.spark_rest", check.Critical, ""},
		{"spark error", probeSparkREST, "/v1/submissions/status/reachable-probe-no-such-driver", http.StatusBadRequest,
			`{"action":"ErrorResponse","message":"Unknown submission","serverSparkVersion":"3.4.0"}`,
			"network.unauth_services.spark_rest", check.Critical, ""},
		{"nomad", probeNomad, "/v1/acl/token/self", http.StatusBadRequest, "ACL support disabled",
			"network.unauth_services.nomad", check.Critical, ""},
		{"couchdb", probeCouchDB, "/_all_dbs", http.StatusOK, `["_replicator","_users","secret-customers"]`,
			"network.unauth_services.couchdb", check.High, "secret-customers"},
		{"solr", probeSolr, "/solr/admin/cores", http.StatusOK,
			`{"responseHeader":{"status":0,"QTime":1},"initFailures":{},"status":{"secret-core":{"name":"secret-core","instanceDir":"/var/solr/data/secret-core"}}}`,
			"network.unauth_services.solr", check.High, "secret-core"},
		{"selenium grid 4", probeSeleniumGrid, "/status", http.StatusOK,
			`{"value":{"ready":true,"message":"Selenium Grid ready.","nodes":[{"id":"secret-node","uri":"http://10.0.0.7:5555"}]}}`,
			"network.unauth_services.selenium_grid", check.Critical, "secret-node"},
		{"selenium grid busy", probeSeleniumGrid, "/status", http.StatusOK,
			`{"value":{"ready":false,"message":"Selenium Grid not ready."}}`,
			"network.unauth_services.selenium_grid", check.Critical, ""},
		{"flink web submit", probeFlink, "/config", http.StatusOK,
			`{"refresh-interval":3000,"timezone-name":"Coordinated Universal Time","timezone-offset":0,"flink-version":"1.18.1","flink-revision":"a8c8b1c @ 2024-01-11T16:00:00+01:00","features":{"web-submit":true,"web-cancel":false,"web-rescale":false,"web-history":false}}`,
			"network.unauth_services.flink", check.Critical, ""},
		{"flink submit disabled", probeFlink, "/config", http.StatusOK,
			`{"refresh-interval":3000,"flink-version":"1.17.2","features":{"web-submit":false,"web-history":false}}`,
			"network.unauth_services.flink", check.Critical, ""},
		{"flink old without features", probeFlink, "/config", http.StatusOK,
			`{"refresh-interval":3000,"timezone-offset":0,"flink-version":"1.9.3"}`,
			"network.unauth_services.flink", check.Critical, ""},
		{"webhdfs namenode", probeWebHDFS, "/webhdfs/v1/", http.StatusOK,
			`{"FileStatus":{"accessTime":0,"blockSize":0,"childrenNum":4,"fileId":16385,"group":"supergroup","length":0,"modificationTime":1700000000000,"owner":"hdfs","pathSuffix":"","permission":"755","replication":0,"storagePolicy":0,"type":"DIRECTORY"}}`,
			"network.unauth_services.webhdfs", check.High, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := testEnv(t)
			addr, auth := httpFixture(t, tc.path, tc.status, tc.body)
			f, err := tc.probe(context.Background(), env, addr)
			if err != nil || f == nil || f.ID != tc.id || f.Severity != tc.sev {
				t.Fatalf("open: %+v %v", f, err)
			}
			if tc.secret != "" && strings.Contains(f.Evidence, tc.secret) {
				t.Errorf("response body leaked into evidence: %q", f.Evidence)
			}
			if f.Title == "" || f.Impact == "" || f.Remediation == "" {
				t.Errorf("missing text fields: %+v", f)
			}
			if atomic.LoadInt32(auth) != 0 {
				t.Errorf("probe sent credentials")
			}
			// Other applications answering on the same port.
			for _, other := range []string{`<html>other app</html>`, `{"status":"ok"}`, `[]`, `[{"id":1}]`, `{}`} {
				for _, code := range []int{http.StatusOK, http.StatusBadRequest} {
					addr, _ := httpFixture(t, tc.path, code, other)
					if f, _ := tc.probe(context.Background(), env, addr); f != nil {
						t.Errorf("unrelated %d %q reported: %+v", code, other, f)
					}
				}
			}
			// Authentication required (the fixture answers 401 elsewhere).
			locked, _ := httpFixture(t, "/nothing-open", tc.status, tc.body)
			if f, _ := tc.probe(context.Background(), env, locked); f != nil {
				t.Errorf("401 reported: %+v", f)
			}
		})
	}
}

// Nomad with ACLs enabled answers 403 (or the anonymous token); Solr with
// an error status in the header, YARN without a version, Spark's other
// JSON actions and CouchDB lists of non-names stay quiet.
func TestProbeComputeLookalikes(t *testing.T) {
	type probeFn func(context.Context, *check.Env, string) (*check.Finding, error)
	cases := []struct {
		name   string
		probe  probeFn
		path   string
		status int
		body   string
	}{
		{"nomad acl on", probeNomad, "/v1/acl/token/self", http.StatusForbidden, "Permission denied"},
		{"nomad anonymous token", probeNomad, "/v1/acl/token/self", http.StatusOK, `{"AccessorID":"anonymous","Name":"Anonymous Token","Type":"client"}`},
		{"solr error status", probeSolr, "/solr/admin/cores", http.StatusOK, `{"responseHeader":{"status":401},"status":{}}`},
		{"solr no header", probeSolr, "/solr/admin/cores", http.StatusOK, `{"status":{"a":{}}}`},
		{"yarn no version", probeYARN, "/ws/v1/cluster/info", http.StatusOK, `{"clusterInfo":{"state":"STARTED"}}`},
		{"spark other action", probeSparkREST, "/v1/submissions/status/reachable-probe-no-such-driver", http.StatusOK, `{"action":"CreateSubmissionResponse","serverSparkVersion":"3.5.1"}`},
		{"spark no version", probeSparkREST, "/v1/submissions/status/reachable-probe-no-such-driver", http.StatusOK, `{"action":"SubmissionStatusResponse"}`},
		{"other webdriver status", probeSeleniumGrid, "/status", http.StatusOK, `{"value":{"ready":true,"message":"ChromeDriver ready for new sessions."}}`},
		{"health status", probeSeleniumGrid, "/status", http.StatusOK, `{"value":{"message":"selenium"}}`},
		{"flink history server", probeFlink, "/config", http.StatusOK, `{"refresh-interval":10000,"flink-version":"1.18.1","features":{"web-submit":false,"web-history":true}}`},
		{"flink no version", probeFlink, "/config", http.StatusOK, `{"refresh-interval":3000,"features":{"web-submit":true}}`},
		{"other app config", probeFlink, "/config", http.StatusOK, `{"flink-version":"1.18.1"}`},
		{"webhdfs file", probeWebHDFS, "/webhdfs/v1/", http.StatusOK, `{"FileStatus":{"type":"FILE","permission":"644"}}`},
		{"webhdfs remote exception", probeWebHDFS, "/webhdfs/v1/", http.StatusOK, `{"RemoteException":{"exception":"SecurityException","message":"Failed to obtain user group information"}}`},
		{"webhdfs no permission", probeWebHDFS, "/webhdfs/v1/", http.StatusOK, `{"FileStatus":{"type":"DIRECTORY"}}`},
		{"couchdb objects", probeCouchDB, "/_all_dbs", http.StatusOK, `[{"name":"a"}]`},
		{"couchdb empty names", probeCouchDB, "/_all_dbs", http.StatusOK, `["",""]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := httpFixture(t, tc.path, tc.status, tc.body)
			if f, _ := tc.probe(context.Background(), testEnv(t), addr); f != nil {
				t.Fatalf("reported: %+v", f)
			}
		})
	}
}

func TestComputeProbesRegistered(t *testing.T) {
	want := map[string]int{"yarn": 8088, "spark-rest": 6066, "nomad": 4646, "couchdb": 5984, "solr": 8983, "selenium-grid": 4444, "flink": 8081, "webhdfs": 9870}
	for _, p := range probes {
		if port, ok := want[p.name]; ok {
			if !containsInt(p.ports, port) {
				t.Errorf("%s not on port %d: %v", p.name, port, p.ports)
			}
			delete(want, p.name)
		}
	}
	for name := range want {
		t.Errorf("probe %s not registered", name)
	}
}

// Remote version strings reach evidence through truncate: control
// characters must not survive, and cuts must not split a rune.
func TestTruncateOneLine(t *testing.T) {
	cases := []struct {
		in   string
		n    int
		want string
	}{
		{"3.3.6", 40, "3.3.6"},
		{"3.3.6\n\x1b[31mINJECTED\r", 40, "3.3.6[31mINJECTED"},
		{"abcdef", 3, "abc…"},
		{"abécd", 3, "ab…"},
		{"a\xffb", 10, "ab"},
		{"x\u0085y z", 10, "xy z"},
	}
	for _, c := range cases {
		if got := truncate(c.in, c.n); got != c.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
	addr, _ := httpFixture(t, "/ws/v1/cluster/info", http.StatusOK, `{"clusterInfo":{"resourceManagerVersion":"3.3.6\n## fake heading"}}`)
	f, err := probeYARN(context.Background(), testEnv(t), addr)
	if err != nil || f == nil || strings.ContainsAny(f.Evidence, "\r\n") {
		t.Fatalf("yarn evidence: %+v %v", f, err)
	}
}

// The WebHDFS probe must never name a user (that would be impersonation)
// and must only ask for the root's status.
func TestProbeWebHDFSNoUserName(t *testing.T) {
	var query string
	addr := httpFixtureFunc(t, func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		w.Write([]byte(`{"FileStatus":{"type":"DIRECTORY","permission":"755"}}`))
	})
	f, err := probeWebHDFS(context.Background(), testEnv(t), addr)
	if err != nil || f == nil {
		t.Fatalf("open: %+v %v", f, err)
	}
	if query != "op=GETFILESTATUS" {
		t.Errorf("query %q", query)
	}
	if strings.Contains(f.Evidence, "entries") {
		t.Errorf("child count invented: %q", f.Evidence)
	}
}
