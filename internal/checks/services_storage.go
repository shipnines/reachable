package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Probes for object storage, analytics databases and messaging: one
// unauthenticated read-only request each (NATS: none, the server speaks
// first). Bodies are reduced to counts; names never reach the evidence.

// probeS3Anonymous asks an S3-compatible endpoint (MinIO, Ceph RGW,
// SeaweedFS…) for ListBuckets without a signature.
func probeS3Anonymous(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/", "http", "https")
	if err != nil || code != http.StatusOK || !strings.Contains(body, "<ListAllMyBucketsResult") {
		return nil, err
	}
	n := strings.Count(body, "<Bucket>")
	// Ceph RGW answers every unsigned GET / with the anonymous user's own
	// (always empty) bucket list: that is not access to anyone's buckets.
	if n == 0 && s3AnonymousOwner(body) {
		return nil, nil
	}
	count := fmt.Sprintf("%d bucket(s)", n)
	if !strings.Contains(body, "</ListAllMyBucketsResult>") {
		count = "at least " + count // cut at the read limit
	}
	return &check.Finding{
		ID:          "network.unauth_services.s3_anonymous",
		Severity:    check.High,
		Title:       "S3-compatible storage lists buckets without credentials",
		Impact:      "Anonymous requests are allowed at the server level, so bucket contents are likely readable (and possibly writable) without credentials.",
		Evidence:    fmt.Sprintf("%s -> 200 ListAllMyBucketsResult without a signature (%s)", url, count),
		Remediation: "Remove anonymous/public policies (mc anonymous set none, bucket policies with Principal \"*\"), and restrict access with NetworkPolicy.",
	}, nil
}

// s3AnonymousOwner reports whether the listing's owner is the anonymous
// user (Ceph RGW: <Owner><ID>anonymous</ID>).
func s3AnonymousOwner(body string) bool {
	_, rest, ok := strings.Cut(body, "<Owner>")
	if !ok {
		return false
	}
	_, rest, ok = strings.Cut(rest, "<ID>")
	if !ok {
		return false
	}
	id, _, ok := strings.Cut(rest, "</ID>")
	return ok && strings.EqualFold(strings.TrimSpace(id), "anonymous")
}

// probeClickHouse runs SELECT 1 over the HTTP interface as the default user
// with no password.
func probeClickHouse(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/?query=SELECT%201", "http", "https")
	if err != nil || code != http.StatusOK || strings.TrimSpace(body) != "1" {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.clickhouse",
		Severity:    check.High,
		Title:       "ClickHouse accepts queries as the default user without a password",
		Impact:      "Anyone who reaches it can read every table the default user sees, and by default also write and drop them.",
		Evidence:    url + " -> 1 (SELECT 1 as the default user, no password)",
		Remediation: "Set a password for the default user (or remove it) and restrict its networks in users.xml; restrict access with NetworkPolicy.",
	}, nil
}

// probeInfluxDB lists databases through the InfluxDB 1.x query API.
func probeInfluxDB(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/query?q=SHOW%20DATABASES", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var res struct {
		Results []struct {
			Series []struct {
				Values [][]json.RawMessage `json:"values"`
			} `json:"series"`
			Error string `json:"error"`
		} `json:"results"`
	}
	if json.Unmarshal([]byte(body), &res) != nil || len(res.Results) == 0 || res.Results[0].Error != "" {
		return nil, nil
	}
	n := 0
	for _, s := range res.Results[0].Series {
		n += len(s.Values)
	}
	return &check.Finding{
		ID:          "network.unauth_services.influxdb",
		Severity:    check.High,
		Title:       "InfluxDB answers queries without authentication",
		Impact:      "Anyone who reaches it can read and delete every database's time series (metrics often reveal hosts, users and business data).",
		Evidence:    fmt.Sprintf("%s -> 200 without credentials (%d database(s))", url, n),
		Remediation: "Enable authentication (auth-enabled = true in the [http] section) and restrict access with NetworkPolicy.",
	}, nil
}

// probeQdrant lists the collections of a Qdrant vector database (names
// counted, not recorded). Qdrant has no authentication unless an API key is
// configured; with one, every request without it is refused (401). Without
// one, anyone who reaches the REST port can read every point with its
// payload (often the original document text behind a RAG system), overwrite
// or delete collections, and snapshot whole collections for download. No
// points, snapshots or cluster details are requested.
func probeQdrant(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/collections", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"result":{"collections":[{"name":"docs"}]},"status":"ok","time":1.2e-05}
	// One short element per collection, so a multi-tenant instance with a
	// few thousand collections arrives cut at the read limit, often before
	// status and time.
	status, statusSeen, timeOK := "", false, false
	cols, complete, ok := jsonNestedList(body, []string{"result", "collections"}, func(key string, raw json.RawMessage) {
		switch key {
		case "status":
			statusSeen = true
			if json.Unmarshal(raw, &status) != nil {
				status = ""
			}
		case "time":
			var t float64
			timeOK = string(raw) != "null" && json.Unmarshal(raw, &t) == nil
		}
	})
	if !ok || (complete && (status != "ok" || !timeOK)) || (!complete && statusSeen && status != "ok") {
		return nil, nil
	}
	for _, c := range cols {
		// Qdrant's collection description is {"name":"…"} and nothing else.
		var obj map[string]json.RawMessage
		var name string
		if json.Unmarshal(c, &obj) != nil || string(obj["name"]) == "null" || json.Unmarshal(obj["name"], &name) != nil ||
			(!complete && len(obj) != 1) {
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.qdrant",
		Severity: check.High,
		Title:    "Qdrant vector database answers without an API key",
		Impact: "Anyone who reaches it can read every stored point and its payload (often the original text of the documents " +
			"behind a RAG or search system), poison or delete collections, and download whole collections as snapshots.",
		Evidence:    url + " -> 200 without an API key " + countNote(len(cols), complete, "collection(s)") + "; names not recorded, no points read",
		Remediation: "Set service.api_key (and read_only_api_key for readers) or QDRANT__SERVICE__API_KEY, enable TLS so the key is not sent in clear, and restrict ports 6333/6334 with NetworkPolicy to the applications that use it.",
	}, nil
}

// probeWeaviate reads the schema of a Weaviate vector database (class names
// counted, not recorded). Weaviate serves anonymous requests unless
// AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED is false (401) or authorization
// denies the anonymous user (403), so a schema answered without
// credentials means anyone can query the objects and their properties
// (often the source documents of a RAG system) and, unless authorization
// restricts it, write and delete them. Objects, GraphQL and backups are
// never requested.
func probeWeaviate(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v1/schema", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"classes":[{"class":"Article","invertedIndexConfig":{…},"properties":[…],…}]};
	// class definitions are long, so a big schema arrives cut at the read limit.
	classes, complete, ok := jsonList(body, "classes")
	if ok && len(classes) > 0 {
		if !jsonElemsHave(classes, map[string]string{"class": "", "invertedIndexConfig": ""}) {
			return nil, nil
		}
	} else {
		// An empty schema: exactly {"classes":[]} or {"classes":null}.
		var top map[string]json.RawMessage
		if json.Unmarshal([]byte(body), &top) != nil || len(top) != 1 ||
			(string(top["classes"]) != "[]" && string(top["classes"]) != "null") {
			return nil, nil
		}
		classes, complete = nil, true
	}
	return &check.Finding{
		ID:       "network.unauth_services.weaviate",
		Severity: check.High,
		Title:    "Weaviate vector database answers without credentials",
		Impact: "Anonymous access is on: anyone who reaches it can query every object and its properties (often the original " +
			"text of the documents behind a RAG or search system) and, unless authorization restricts the anonymous user, " +
			"insert, change or delete objects and classes.",
		Evidence:    url + " -> 200 without credentials " + countNote(len(classes), complete, "class(es)") + "; names not recorded, no objects read",
		Remediation: "Set AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=false with API-key or OIDC authentication, enable authorization (RBAC) for the remaining users, and restrict port 8080 (and gRPC 50051) with NetworkPolicy to the applications that use it.",
	}, nil
}

// chromaV2Collections is the collection list of Chroma's default tenant and
// database (API v2, Chroma 0.6+/1.x); older releases serve /api/v1/collections.
const chromaV2Collections = "/api/v2/tenants/default_tenant/databases/default_database/collections"

// probeChroma lists the collections of a Chroma vector database (names
// counted, not recorded). Chroma has no authentication unless an auth
// provider is configured (then 401/403): anyone who reaches it can query
// every document and embedding, add or change documents, and delete
// collections. The v1 list is asked only when the v2 path is unknown (404).
// No documents are fetched or queried.
func probeChroma(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, chromaV2Collections, "http", "https")
	if err != nil {
		return nil, err
	}
	if code == http.StatusNotFound {
		base := strings.TrimSuffix(url, chromaV2Collections)
		url = base + "/api/v1/collections"
		if code, body, err = httpProbe(ctx, env, url); err != nil {
			return nil, err
		}
	}
	if code != http.StatusOK {
		return nil, nil
	}
	// [{"id":"…","name":"docs","metadata":null,"tenant":"default_tenant","database":"default_database",…}]
	cols, complete, ok := jsonList(body, "")
	if !ok {
		return nil, nil
	}
	for _, c := range cols {
		var obj map[string]json.RawMessage
		if json.Unmarshal(c, &obj) != nil || obj["id"] == nil || obj["name"] == nil {
			return nil, nil
		}
		if _, ok := obj["metadata"]; !ok { // present, often null
			return nil, nil
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.chroma",
		Severity: check.High,
		Title:    "Chroma vector database answers without authentication",
		Impact: "Anyone who reaches it can read every stored document and embedding (often the source text behind a RAG or " +
			"search system), add or change documents to steer answers, and delete collections.",
		Evidence:    url + " -> 200 without credentials " + countNote(len(cols), complete, "collection(s)") + "; names not recorded, no documents read",
		Remediation: "Configure an auth provider (CHROMA_SERVER_AUTHN_PROVIDER with token or basic auth) or put Chroma behind an authenticating proxy, and restrict port 8000 with NetworkPolicy to the applications that use it.",
	}, nil
}

// probeMeilisearch lists the indexes of a Meilisearch server (uids counted,
// not recorded). Without a master key (allowed in development mode) every
// route is open; with one, a request without a key is refused (401
// missing_authorization_header). Documents, keys and dumps are never
// requested.
func probeMeilisearch(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/indexes?limit=1", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"results":[{"uid":"movies","createdAt":"…","updatedAt":"…","primaryKey":"id"}],"offset":0,"limit":1,"total":3}
	var resp struct {
		Results []json.RawMessage `json:"results"`
		Offset  *int              `json:"offset"`
		Limit   *int              `json:"limit"`
		Total   *int              `json:"total"`
	}
	if json.Unmarshal([]byte(body), &resp) != nil || resp.Results == nil || resp.Offset == nil || resp.Limit == nil ||
		resp.Total == nil || *resp.Total < len(resp.Results) ||
		!jsonElemsHave(resp.Results, map[string]string{"uid": "", "createdAt": "", "updatedAt": ""}) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.meilisearch",
		Severity: check.High,
		Title:    "Meilisearch answers without a master key",
		Impact: "Every route is open: anyone who reaches it can read every document of every index, add, change or delete " +
			"documents and indexes, change settings and create dumps.",
		Evidence:    fmt.Sprintf("%s -> 200 without a key (%d index(es); uids not recorded, no documents read)", url, *resp.Total),
		Remediation: "Start Meilisearch with MEILI_ENV=production and a MEILI_MASTER_KEY of at least 16 bytes, give applications scoped API keys, and restrict port 7700 with NetworkPolicy.",
	}, nil
}

// Cassandra native protocol v4 opcodes.
const (
	cqlOpStartup      = 0x01
	cqlOpReady        = 0x02
	cqlOpAuthenticate = 0x03
)

// probeCassandra sends a single STARTUP frame (no credentials) and reads
// the reply: READY means no authenticator, AUTHENTICATE means one is
// configured. No query is ever sent.
func probeCassandra(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	dctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	c, err := env.Dial(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer armConn(ctx, env, c)()
	if _, err := c.Write(cqlStartupFrame()); err != nil {
		return nil, err
	}
	op, err := readCQLOpcode(c)
	if isTimeout(err) {
		return nil, err // silent: the port's other probes would wait as long
	}
	if err != nil || op != cqlOpReady {
		return nil, nil // AUTHENTICATE, ERROR, or not Cassandra
	}
	return &check.Finding{
		ID:          "network.unauth_services.cassandra",
		Severity:    check.High,
		Title:       "Cassandra accepts CQL connections without authentication",
		Impact:      "The AllowAllAuthenticator is in use: anyone who reaches the port can read, change and drop every keyspace.",
		Evidence:    addr + ": STARTUP answered READY (no AUTHENTICATE challenge)",
		Remediation: "Set authenticator: PasswordAuthenticator and authorizer: CassandraAuthorizer in cassandra.yaml, and restrict access with NetworkPolicy.",
	}, nil
}

// cqlStartupFrame builds a protocol v4 STARTUP request with
// {"CQL_VERSION": "3.0.0"}.
func cqlStartupFrame() []byte {
	var body bytes.Buffer
	str := func(s string) {
		_ = binary.Write(&body, binary.BigEndian, uint16(len(s)))
		body.WriteString(s)
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(1)) // one map entry
	str("CQL_VERSION")
	str("3.0.0")
	var f bytes.Buffer
	f.Write([]byte{0x04, 0x00, 0x00, 0x01, cqlOpStartup}) // v4 request, flags, stream 1, opcode
	_ = binary.Write(&f, binary.BigEndian, uint32(body.Len()))
	f.Write(body.Bytes())
	return f.Bytes()
}

// readCQLOpcode reads a response frame header and returns its opcode. The
// body is not read.
func readCQLOpcode(r io.Reader) (byte, error) {
	var h [9]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, err
	}
	// Response frames carry the direction bit; stream must match ours.
	if h[0]&0x80 == 0 || h[0]&0x7f < 3 || h[0]&0x7f > 5 || h[2] != 0x00 || h[3] != 0x01 {
		return 0, fmt.Errorf("not a CQL response")
	}
	return h[4], nil
}

// probeNATS reads the INFO line a NATS server sends on connect; nothing
// is sent.
func probeNATS(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	line, err := exchange(ctx, env, addr, "")
	if err != nil {
		return nil, err
	}
	js, ok := strings.CutPrefix(line, "INFO ")
	if !ok {
		return nil, nil
	}
	var info struct {
		ServerID     string `json:"server_id"`
		Version      string `json:"version"`
		AuthRequired bool   `json:"auth_required"`
		TLSRequired  bool   `json:"tls_required"`
		TLSVerify    bool   `json:"tls_verify"`
	}
	// tls_verify: the client must present a certificate the server trusts
	// (mutual TLS), which is client authentication even without users.
	if json.Unmarshal([]byte(js), &info) != nil || info.ServerID == "" || info.AuthRequired || info.TLSVerify {
		return nil, nil
	}
	tlsNote := ""
	if info.TLSRequired {
		tlsNote = ", TLS required but no client certificate"
	}
	return &check.Finding{
		ID:          "network.unauth_services.nats",
		Severity:    check.Medium,
		Title:       "NATS accepts clients without authentication",
		Impact:      "Anyone who reaches it can subscribe to every subject (including `>`) and publish forged messages to the services behind it.",
		Evidence:    fmt.Sprintf("%s: INFO without auth_required (version %s%s)", addr, truncate(oneLineASCII(info.Version), 32), tlsNote),
		Remediation: "Configure authorization (accounts, users, nkeys or JWT) on client connections and restrict access with NetworkPolicy.",
	}, nil
}

// oneLineASCII keeps printable ASCII only (remote text in evidence).
func oneLineASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s)
}

// probeDruid asks an Apache Druid process for its status (version, loaded
// extensions, JVM memory). Druid only authenticates requests when the
// basic-security (or Kerberos) extension is configured; then /status needs
// credentials too. /status/properties, which returns the runtime
// configuration including metadata-store and deep-storage credentials, is
// never requested.
func probeDruid(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/status", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var st struct {
		Version string            `json:"version"`
		Modules []json.RawMessage `json:"modules"`
		Memory  *struct {
			MaxMemory *int64 `json:"maxMemory"`
		} `json:"memory"`
	}
	if json.Unmarshal([]byte(body), &st) != nil || st.Version == "" || st.Modules == nil || st.Memory == nil || st.Memory.MaxMemory == nil {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.druid",
		Severity: check.High,
		Title:    "Apache Druid answers without authentication",
		Impact: "Without an authenticator Druid accepts every request: anyone who reaches it can query every datasource with SQL, " +
			"drop data, and submit ingestion tasks that read files and object storage with the cluster's credentials " +
			"(older versions also run JavaScript from requests, CVE-2021-25646).",
		Evidence:    url + " -> 200 without credentials (Druid " + truncate(st.Version, 20) + "; /status/properties not requested)",
		Remediation: "Load druid-basic-security and configure an authenticator and authorizer (druid.auth.authenticatorChain), keep druid.javascript.enabled=false, and restrict the router/broker/coordinator ports with NetworkPolicy.",
	}, nil
}

// probeLonghorn lists volumes through the Longhorn manager API (9500) or
// the Longhorn UI, which proxies the same API (8000 in the pod, 80 on its
// Service). Neither authenticates: whoever reaches them can delete or
// detach any volume, revert it to a snapshot, attach it to a node, and
// point the backup target at their own S3 bucket to receive a copy of
// every volume's data. Volumes are counted; names, sizes and nodes are not
// recorded.
func probeLonghorn(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/v1/volumes", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"type":"collection","resourceType":"volume","links":{…},…,"data":[{"id":"pvc-…","type":"volume",…}]}
	collection, resourceType := "", ""
	vols, complete, ok := jsonNestedList(body, []string{"data"}, func(key string, raw json.RawMessage) {
		switch key {
		case "type":
			_ = json.Unmarshal(raw, &collection)
		case "resourceType":
			_ = json.Unmarshal(raw, &resourceType)
		}
	})
	if !ok || collection != "collection" || resourceType != "volume" ||
		!jsonElemsHave(vols, map[string]string{"type": "volume", "name": ""}) {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.longhorn",
		Severity: check.High,
		Title:    "Longhorn API answers without authentication",
		Impact: "Anyone who reaches it can delete, detach or revert any persistent volume in the cluster, attach volumes to a node, " +
			"and set the backup target to their own bucket to receive a copy of every volume's data (databases included).",
		Evidence:    url + " -> 200 without credentials " + countNote(len(vols), complete, "volume(s)") + "; names not recorded",
		Remediation: "Put the Longhorn UI behind an authenticating ingress (basic auth or SSO), do not expose the longhorn-frontend or longhorn-backend Services beyond the longhorn-system namespace, and restrict ports 9500/8000 with NetworkPolicy.",
	}, nil
}
