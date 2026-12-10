package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Probes for compute schedulers that run whatever is submitted to them and
// for document stores with an "open by default" history. These are the
// services cryptominer campaigns scan for. Each probe sends one read-only
// GET; nothing is ever submitted.

// probeYARN asks a Hadoop YARN ResourceManager for its cluster info. With
// the default simple authentication and anonymous access allowed, the same
// REST API accepts new applications from anyone, i.e. runs their commands
// on the cluster's NodeManagers.
func probeYARN(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/ws/v1/cluster/info", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var info struct {
		ClusterInfo *struct {
			ResourceManagerVersion string `json:"resourceManagerVersion"`
			HAState                string `json:"haState"`
		} `json:"clusterInfo"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.ClusterInfo == nil || info.ClusterInfo.ResourceManagerVersion == "" {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.yarn",
		Severity: check.Critical,
		Title:    "Hadoop YARN ResourceManager REST API answers without authentication",
		Impact: "With simple authentication and anonymous access (the defaults) anyone who reaches it can submit an application " +
			"whose container command runs on the cluster's NodeManagers: remote code execution, a long-standing cryptominer target.",
		Evidence:    url + " -> 200 without credentials (YARN " + truncate(info.ClusterInfo.ResourceManagerVersion, 40) + ")",
		Remediation: "Enable Kerberos (hadoop.security.authentication=kerberos) and SPNEGO for the web UI/REST API, set hadoop.http.authentication.simple.anonymous.allowed=false, and restrict port 8088 with NetworkPolicy.",
	}, nil
}

// probeSparkREST asks the Spark standalone master's REST submission server
// for the status of a submission that does not exist. The reply proves the
// server accepts unauthenticated requests; the same endpoint creates
// submissions (driver commands run on the workers).
func probeSparkREST(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v1/submissions/status/reachable-probe-no-such-driver", "http", "https")
	if err != nil || (code != http.StatusOK && code != http.StatusNotFound && code != http.StatusBadRequest) {
		return nil, err
	}
	var resp struct {
		Action             string `json:"action"`
		ServerSparkVersion string `json:"serverSparkVersion"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil || resp.ServerSparkVersion == "" ||
		(resp.Action != "SubmissionStatusResponse" && resp.Action != "ErrorResponse") {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.spark_rest",
		Severity: check.Critical,
		Title:    "Spark standalone REST submission server answers without authentication",
		Impact: "Anyone who reaches it can submit a driver with an attacker-chosen jar or class and arguments, which the master " +
			"launches on a worker: remote code execution on the Spark cluster.",
		Evidence:    url + " -> " + strconv.Itoa(code) + " from Spark " + truncate(resp.ServerSparkVersion, 20) + " without credentials (unknown submission ID; nothing submitted)",
		Remediation: "Disable the REST server (spark.master.rest.enabled=false, the default since Spark 4) or protect it (spark.master.rest.filters with authentication), enable spark.authenticate, and restrict port 6066 with NetworkPolicy.",
	}, nil
}

// probeNomad asks for the caller's own ACL token. A Nomad agent without
// ACLs answers "ACL support disabled": every API call is then allowed,
// including registering a job, which runs any command with the exec or
// raw_exec driver or any container.
func probeNomad(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v1/acl/token/self", "http", "https")
	if err != nil || code != http.StatusBadRequest || !strings.Contains(strings.ToLower(body), "acl support disabled") {
		return nil, err
	}
	return &check.Finding{
		ID:       "network.unauth_services.nomad",
		Severity: check.Critical,
		Title:    "Nomad API runs without ACLs",
		Impact: "Every API call is allowed without a token: anyone who reaches it can register a job that runs any command " +
			"or container on the cluster's clients, and read every job's specification and variables.",
		Evidence:    url + " -> 400 \"ACL support disabled\"",
		Remediation: "Enable ACLs (acl { enabled = true } on servers and clients, then nomad acl bootstrap) with a deny-by-default anonymous policy, enable mTLS, and restrict port 4646 with NetworkPolicy.",
	}, nil
}

// probeCouchDB lists databases. CouchDB 3 restricts _all_dbs to admins by
// default; a 200 means an admin party (pre-3.0 default, no admin
// configured) or admin_only_all_dbs turned off. Names are counted, never
// recorded.
func probeCouchDB(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/_all_dbs?limit=1000", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	dbs, complete, ok := jsonList(body, "")
	if !ok || len(dbs) == 0 {
		return nil, nil
	}
	for _, d := range dbs {
		var name string
		if json.Unmarshal(d, &name) != nil || name == "" {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.couchdb",
		Severity: check.High,
		Title:    "CouchDB lists databases without authentication",
		Impact: "Anonymous requests are allowed to list databases, which on CouchDB means an admin party or opened-up defaults: " +
			"documents can be read, and with an admin party changed, deleted, and the server reconfigured (a known path to code execution).",
		Evidence:    url + " -> 200 without credentials " + countNote(len(dbs), complete, "databases") + " (names not recorded)",
		Remediation: "Create an admin user (CouchDB 3 refuses to start without one), keep admin_only_all_dbs=true and require_valid_user=true, and restrict port 5984 with NetworkPolicy.",
	}, nil
}

// probeSolr asks the core admin API for the core list without index
// details. Solr without an authentication plugin answers; the same admin
// APIs change configuration (the route to remote code execution in
// several Solr CVEs) and every core is queryable.
func probeSolr(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/solr/admin/cores?action=STATUS&indexInfo=false&wt=json", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var resp struct {
		ResponseHeader *struct {
			Status *int `json:"status"`
		} `json:"responseHeader"`
		Status map[string]json.RawMessage `json:"status"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil || resp.ResponseHeader == nil || resp.ResponseHeader.Status == nil ||
		*resp.ResponseHeader.Status != 0 || resp.Status == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.solr",
		Severity: check.High,
		Title:    "Solr admin API answers without authentication",
		Impact: "Anyone who reaches it can query every core and use the admin and config APIs, which several Solr vulnerabilities " +
			"turn into file reads or remote code execution.",
		Evidence:    url + " -> 200 without credentials (" + strconv.Itoa(len(resp.Status)) + " core(s); names not recorded)",
		Remediation: "Enable an authentication and authorization plugin (security.json with BasicAuth or JWT), keep Solr patched, and restrict port 8983 with NetworkPolicy.",
	}, nil
}

// probeSeleniumGrid asks a Selenium Grid (3 or 4) for its status. Grid has
// no authentication unless basic auth is configured; anyone who can create
// a session controls a browser on the node and, through browser binary and
// argument capabilities, runs commands there (the "SeleniumGreed"
// cryptomining campaign). No session is created.
func probeSeleniumGrid(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/status", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var st struct {
		Value *struct {
			Ready   *bool  `json:"ready"`
			Message string `json:"message"`
		} `json:"value"`
	}
	if json.Unmarshal([]byte(body), &st) != nil || st.Value == nil || st.Value.Ready == nil ||
		!strings.Contains(strings.ToLower(st.Value.Message), "selenium") {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.selenium_grid",
		Severity: check.Critical,
		Title:    "Selenium Grid accepts requests without authentication",
		Impact: "Anyone who reaches it can start a browser session and, by choosing the browser binary and its arguments, run " +
			"commands on the Grid node: remote code execution exploited by cryptomining campaigns.",
		Evidence:    url + " -> 200 without credentials (no session created)",
		Remediation: "Enable Grid basic authentication (--username/--password on the router), keep the Grid off shared networks, and restrict port 4444 with NetworkPolicy.",
	}, nil
}

// probeFlink asks an Apache Flink JobManager for its web UI configuration
// (version and feature flags, nothing secret). Flink's REST API has no
// authentication at all: anyone who reaches it can submit a job graph with
// its jars (POST /jobs, always enabled) or upload and run a jar through the
// web submission endpoints, i.e. run code on every TaskManager. The Flink
// History Server answers the same path with web-history set; it only
// serves archived jobs and is not reported. Nothing is uploaded or run.
func probeFlink(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/config", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var cfg struct {
		Version  string `json:"flink-version"`
		Refresh  *int   `json:"refresh-interval"`
		Features *struct {
			WebSubmit  *bool `json:"web-submit"`
			WebHistory bool  `json:"web-history"`
		} `json:"features"`
	}
	if json.Unmarshal([]byte(body), &cfg) != nil || cfg.Version == "" || cfg.Refresh == nil ||
		(cfg.Features != nil && cfg.Features.WebHistory) {
		return nil, nil
	}
	note := "job submission via POST /jobs"
	if cfg.Features != nil && cfg.Features.WebSubmit != nil && *cfg.Features.WebSubmit {
		note += " and jar upload (web.submit.enable=true)"
	}
	return &check.Finding{
		ID:       "network.unauth_services.flink",
		Severity: check.Critical,
		Title:    "Apache Flink JobManager REST API answers without authentication",
		Impact: "Flink's REST API has no authentication: anyone who reaches it can submit a job with their own jar, whose code " +
			"runs on every TaskManager with the cluster's credentials and network access (remote code execution, a cryptominer target).",
		Evidence:    url + " -> 200 without credentials (Flink " + truncate(cfg.Version, 20) + "; open: " + note + "; nothing submitted)",
		Remediation: "Put the REST endpoint behind an authenticating proxy or enable mutual TLS (security.ssl.rest.enabled and security.ssl.rest.authentication-enabled), set web.submit.enable=false, and restrict port 8081 with NetworkPolicy so only operators reach it.",
	}, nil
}

// probeWebHDFS asks a Hadoop NameNode (or HttpFS gateway) for the status of
// the root directory: type, owner and child count, no file names. With
// simple authentication (the default without Kerberos) the caller names
// itself with the user.name parameter, so any client that reaches the API
// can act as any HDFS user, including the superuser. A 200 without
// user.name means anonymous access is also allowed. A 401 is not reported:
// it may be Kerberos, or simple auth with anonymous access off (still
// impersonable, but telling them apart would need a request as some user).
func probeWebHDFS(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/webhdfs/v1/?op=GETFILESTATUS", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var st struct {
		FileStatus *struct {
			Type        string `json:"type"`
			Permission  string `json:"permission"`
			ChildrenNum *int   `json:"childrenNum"`
		} `json:"FileStatus"`
	}
	if json.Unmarshal([]byte(body), &st) != nil || st.FileStatus == nil || st.FileStatus.Type != "DIRECTORY" || st.FileStatus.Permission == "" {
		return nil, nil
	}
	children := ""
	if n := st.FileStatus.ChildrenNum; n != nil && *n >= 0 {
		children = ", " + strconv.Itoa(*n) + " top-level entries"
	}
	return &check.Finding{
		ID:       "network.unauth_services.webhdfs",
		Severity: check.High,
		Title:    "Hadoop WebHDFS answers without authentication",
		Impact: "Without Kerberos, WebHDFS trusts the user.name parameter: anyone who reaches it can read, overwrite and delete " +
			"any file in HDFS as any user, including the HDFS superuser, and plant jars that YARN or Spark jobs later run.",
		Evidence:    url + " -> 200 without credentials (root directory status" + children + "; names not requested)",
		Remediation: "Enable Kerberos (hadoop.security.authentication=kerberos) with SPNEGO for the NameNode and HttpFS HTTP endpoints, set hadoop.http.authentication.simple.anonymous.allowed=false meanwhile, and restrict ports 9870/50070/14000 with NetworkPolicy.",
	}, nil
}

// probeDask asks a Dask distributed dashboard (Bokeh, 8787) for the
// scheduler's identity: its class, the address it listens on and the
// worker count. The dashboard itself only shows tasks and workers, but
// Dask's scheduler protocol has no authentication of its own: without TLS
// (mutual TLS with client certificates is Dask's only access control) any
// client that reaches the scheduler port can submit pickled Python
// functions, which the workers run. When the scheduler listens on plain
// TCP, one connect without data to that port on the dashboard's host tells
// whether it is reachable from here; the scheduler's advertised IP is not
// dialled (a hostile reply must not choose where we connect). The ID,
// worker addresses and task names are not recorded.
func probeDask(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/json/identity.json", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"type":"Scheduler","id":"Scheduler-…","address":"tcp://10.0.0.5:8786","services":{"dashboard":8787},…,"n_workers":3,…,"workers":{…}}
	dec := json.NewDecoder(strings.NewReader(body))
	if !expectDelim(dec, '{') {
		return nil, nil
	}
	var kind, address string
	workers := -1
	for (kind == "" || address == "" || workers < 0) && dec.More() {
		key, err := dec.Token()
		if err != nil {
			break // cut at the read limit: keep what came before
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			break
		}
		switch key {
		case "type":
			_ = json.Unmarshal(raw, &kind)
		case "address":
			_ = json.Unmarshal(raw, &address)
		case "n_workers":
			var n int
			if json.Unmarshal(raw, &n) == nil && n >= 0 {
				workers = n
			}
		case "workers":
			var m map[string]json.RawMessage
			if workers < 0 && json.Unmarshal(raw, &m) == nil && m != nil {
				workers = len(m)
			}
		}
	}
	scheme, hostPort, found := strings.Cut(address, "://")
	if !strings.Contains(kind, "Scheduler") || !found || scheme == "" {
		return nil, nil
	}
	count := ""
	if workers >= 0 {
		count = fmt.Sprintf("%d worker(s), ", workers)
	}
	evidence := url + " -> 200 without credentials (" + truncate(kind, 30) + ", " + count + "scheduler listens on " + truncate(scheme, 10) + "://"
	f := &check.Finding{
		ID:          "network.unauth_services.dask",
		Remediation: "Run the scheduler with TLS and client certificates (distributed.comm.require-encryption plus tls ca-file/cert/key, or dask-gateway), keep the dashboard behind an authenticating proxy, and restrict ports 8786/8787 with NetworkPolicy.",
	}
	_, schedPort, perr := net.SplitHostPort(hostPort)
	if p, aerr := strconv.Atoi(schedPort); perr != nil || aerr != nil || p < 1 || p > 65535 {
		schedPort = ""
	}
	switch scheme {
	case "tcp", "ws", "ucx":
		dashHost, _, err := net.SplitHostPort(addr)
		if err != nil || schedPort == "" {
			return nil, nil
		}
		target := net.JoinHostPort(dashHost, schedPort)
		dctx, cancel := context.WithTimeout(ctx, env.Timeout)
		c, derr := env.Dial(dctx, "tcp", target)
		cancel()
		if derr == nil {
			_ = c.Close()
			f.Severity = check.Critical
			f.Title = "Dask scheduler without TLS is reachable: submitted Python runs on its workers"
			f.Impact = "Dask's scheduler protocol has no authentication without mutual TLS: anyone who reaches it can connect a " +
				"client and submit any pickled Python function, which the workers run with their data, credentials and network access."
			f.Evidence = evidence + "…:" + schedPort + ", " + "no TLS; " + target + " accepts connections; nothing submitted)"
			return f, nil
		}
		f.Severity = check.Medium
		f.Title = "Dask dashboard answers without authentication; its scheduler listens without TLS"
		f.Impact = "The dashboard shows every task and worker. The scheduler it serves uses plain " + truncate(scheme, 10) + " without " +
			"authentication: whoever reaches the scheduler's own address can submit Python that the workers run. It was not reachable " +
			"on the dashboard's host from here."
		f.Evidence = evidence + "…:" + schedPort + ", no TLS; " + target + " not reachable from here)"
		return f, nil
	default:
		// tls/wss: mutual TLS with client certificates; inproc: not on the
		// network. The dashboard alone shows tasks and workers.
		f.Severity = check.Low
		f.Title = "Dask dashboard answers without authentication"
		f.Impact = "Anyone who reaches it sees the cluster's workers, task names and progress. The scheduler itself is not on plain TCP " +
			"(TLS, which Dask uses with client certificates, or in-process)."
		f.Evidence = evidence + "…)"
		return f, nil
	}
}
