package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// Probes for message brokers, coordination services and the Docker API.
// Each sends exactly one read-only request (ZooKeeper: one read in a
// session it opens and closes).

// probeKafka sends one Metadata v1 request that names zero topics, so the
// broker only returns its broker list. Listeners that require SASL close
// the connection on any request other than ApiVersions/SaslHandshake, so a
// parsed Metadata response means clients need no authentication.
func probeKafka(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	dctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	c, err := env.Dial(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer armConn(ctx, env, c)()

	const correlationID = 0x52454143 // "REAC"
	if _, err := c.Write(kafkaMetadataRequest(correlationID)); err != nil {
		return nil, err
	}
	brokers, err := readKafkaMetadata(c, correlationID)
	if isTimeout(err) {
		return nil, err // silent: the port's other probes would wait as long
	}
	if err != nil {
		return nil, nil // not Kafka, or SASL required
	}
	return &check.Finding{
		ID:          "network.unauth_services.kafka",
		Severity:    check.High,
		Title:       "Kafka accepts clients without SASL",
		Impact:      "An attacker can list topics, consume every message and produce forged ones unless ACLs restrict ANONYMOUS.",
		Evidence:    fmt.Sprintf("%s: Metadata v1 answered without SASL (%d broker(s))", addr, brokers),
		Remediation: "Require SASL (SCRAM/OAUTHBEARER) or mTLS on client listeners, set allow.everyone.if.no.acl.found=false, and restrict access with NetworkPolicy.",
	}, nil
}

// kafkaMetadataRequest builds a Metadata (api key 3) v1 request with an
// empty topic array (= no topics, brokers only).
func kafkaMetadataRequest(correlationID int32) []byte {
	const clientID = "reachable"
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, int16(3)) // api_key Metadata
	_ = binary.Write(&body, binary.BigEndian, int16(1)) // api_version
	_ = binary.Write(&body, binary.BigEndian, correlationID)
	_ = binary.Write(&body, binary.BigEndian, int16(len(clientID)))
	body.WriteString(clientID)
	_ = binary.Write(&body, binary.BigEndian, int32(0)) // topics: empty array
	out := make([]byte, 4, 4+body.Len())
	binary.BigEndian.PutUint32(out, uint32(body.Len()))
	return append(out, body.Bytes()...)
}

// readKafkaMetadata reads one Metadata v1 response and returns the number
// of brokers it lists.
func readKafkaMetadata(r io.Reader, correlationID int32) (int, error) {
	var size int32
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return 0, err
	}
	if size < 8 || size > 1<<20 {
		return 0, errors.New("kafka: implausible response size")
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, err
	}
	if int32(binary.BigEndian.Uint32(buf[0:4])) != correlationID {
		return 0, errors.New("kafka: correlation id mismatch")
	}
	n := int32(binary.BigEndian.Uint32(buf[4:8]))
	if n < 1 || n > 10000 {
		return 0, errors.New("kafka: implausible broker count")
	}
	// Validate the first broker entry: node_id int32, host string, port int32.
	rest := buf[8:]
	if len(rest) < 6 {
		return 0, errors.New("kafka: short broker entry")
	}
	hostLen := int(int16(binary.BigEndian.Uint16(rest[4:6])))
	if hostLen < 1 || len(rest) < 6+hostLen+4 {
		return 0, errors.New("kafka: bad broker host")
	}
	return int(n), nil
}

// ZooKeeper (jute) opcodes and the session timeout asked for. The server
// clamps the timeout to its own minimum (2 × tickTime).
const (
	zkOpGetChildren  = 8
	zkOpCloseSession = -11
	zkSessionTimeout = 4000 // ms
)

// probeZooKeeper opens a session without credentials and lists the root
// znode's children (count only), then closes the session. A server that
// requires SASL for sessions (enforce.auth / sessionRequireClientSASLAuth)
// or whose root ACL denies world reads answers with an error or closes the
// connection: not reported. The `srvr` four-letter word is not used: it is
// on the default whitelist even when sessions require authentication, and
// hardened servers disable it while sessions stay open.
func probeZooKeeper(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	dctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	c, err := env.Dial(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer armConn(ctx, env, c)()
	if _, err := c.Write(zkConnectRequest()); err != nil {
		return nil, err
	}
	ok, err := readZKConnectResponse(c)
	if isTimeout(err) {
		return nil, err // silent: the port's other probes would wait as long
	}
	if err != nil || !ok {
		return nil, nil // not ZooKeeper, or session refused
	}
	if _, err := c.Write(zkRequest(1, zkOpGetChildren, zkGetChildrenRoot())); err != nil {
		return nil, nil
	}
	children, err := readZKGetChildren(c, 1)
	// Best effort: end the session now instead of letting it time out.
	_, _ = c.Write(zkRequest(2, zkOpCloseSession, nil))
	if err != nil {
		return nil, nil // NOAUTH, SASL required, session closed
	}
	return &check.Finding{
		ID:          "network.unauth_services.zookeeper",
		Severity:    check.Medium,
		Title:       "ZooKeeper answers without authentication",
		Impact:      "Unauthenticated clients can browse znodes, which often hold Kafka/HBase/Solr configuration and sometimes credentials; nodes with open ACLs can be modified.",
		Evidence:    fmt.Sprintf("%s: session opened without credentials; getChildren / answered (%d znode(s); names not recorded)", addr, children),
		Remediation: "Enable SASL or mTLS client authentication, set restrictive znode ACLs, and restrict access with NetworkPolicy.",
	}, nil
}

// zkConnectRequest is a length-prefixed ConnectRequest for a new session:
// protocolVersion 0, lastZxidSeen 0, timeOut, sessionId 0, an empty
// 16-byte password, readOnly false.
func zkConnectRequest() []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, int32(0))                // protocolVersion
	_ = binary.Write(&b, binary.BigEndian, int64(0))                // lastZxidSeen
	_ = binary.Write(&b, binary.BigEndian, int32(zkSessionTimeout)) // timeOut
	_ = binary.Write(&b, binary.BigEndian, int64(0))                // sessionId
	_ = binary.Write(&b, binary.BigEndian, int32(16))               // passwd length
	b.Write(make([]byte, 16))
	b.WriteByte(0) // readOnly
	return zkFrame(b.Bytes())
}

// zkRequest frames a RequestHeader (xid, type) followed by body.
func zkRequest(xid, op int32, body []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, xid)
	_ = binary.Write(&b, binary.BigEndian, op)
	b.Write(body)
	return zkFrame(b.Bytes())
}

// zkGetChildrenRoot is a GetChildrenRequest for "/" without a watch.
func zkGetChildrenRoot() []byte {
	return []byte{0, 0, 0, 1, '/', 0}
}

func zkFrame(p []byte) []byte {
	out := make([]byte, 4, 4+len(p))
	binary.BigEndian.PutUint32(out, uint32(len(p)))
	return append(out, p...)
}

// readZKConnectResponse reads a ConnectResponse and reports whether a
// session was granted (positive timeout, non-zero session id).
func readZKConnectResponse(r io.Reader) (bool, error) {
	var h [4 + 4 + 4 + 8 + 4]byte // length, protocolVersion, timeOut, sessionId, passwd length
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return false, err
	}
	n := binary.BigEndian.Uint32(h[0:4])
	proto := int32(binary.BigEndian.Uint32(h[4:8]))
	timeout := int32(binary.BigEndian.Uint32(h[8:12]))
	session := binary.BigEndian.Uint64(h[12:20])
	plen := int32(binary.BigEndian.Uint32(h[20:24]))
	// protocolVersion 0; the frame holds the fixed fields, a 16-byte
	// password and an optional readOnly byte.
	if proto != 0 || plen != 16 || (n != 36 && n != 37) {
		return false, errors.New("zookeeper: not a ConnectResponse")
	}
	if _, err := io.CopyN(io.Discard, r, int64(n)-20); err != nil {
		return false, err
	}
	return timeout > 0 && session != 0, nil
}

// readZKGetChildren reads the reply to request xid and returns the number
// of children; names are not read. A non-zero error code is an error.
func readZKGetChildren(r io.Reader, xid int32) (int, error) {
	var h [4 + 4 + 8 + 4]byte // length, xid, zxid, err
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, err
	}
	n := binary.BigEndian.Uint32(h[0:4])
	if got := int32(binary.BigEndian.Uint32(h[4:8])); got != xid || n < 16 || n > 1<<20 {
		return 0, errors.New("zookeeper: unexpected reply")
	}
	if code := int32(binary.BigEndian.Uint32(h[16:20])); code != 0 {
		return 0, fmt.Errorf("zookeeper: error %d", code)
	}
	var cnt [4]byte
	if n < 20 {
		return 0, errors.New("zookeeper: short getChildren reply")
	}
	if _, err := io.ReadFull(r, cnt[:]); err != nil {
		return 0, err
	}
	k := int32(binary.BigEndian.Uint32(cnt[:]))
	if k < 0 {
		k = 0 // jute encodes a null vector as -1
	}
	return int(k), nil
}

func probeRabbitMQ(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	code, body, err := httpProbe(ctx, env, "http://"+addr+"/api/overview")
	if err != nil || code != http.StatusOK || !strings.Contains(body, "rabbitmq_version") {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.rabbitmq",
		Severity:    check.High,
		Title:       "RabbitMQ management API answers without authentication",
		Impact:      "An attacker can list vhosts, queues and users, read and publish messages, and change broker configuration.",
		Evidence:    "http://" + addr + "/api/overview -> 200 without credentials",
		Remediation: "Require authentication on the management plugin (remove anonymous/default guest access) and restrict access with NetworkPolicy.",
	}, nil
}

func probeConsul(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	code, body, err := httpProbe(ctx, env, "http://"+addr+"/v1/agent/self")
	if err != nil || code != http.StatusOK || !strings.Contains(body, "\"Config\"") {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.consul",
		Severity:    check.High,
		Title:       "Consul agent API answers without an ACL token",
		Impact:      "An attacker can read the KV store and service catalog and register services; with script checks enabled this becomes code execution on Consul nodes.",
		Evidence:    "http://" + addr + "/v1/agent/self -> 200 without token",
		Remediation: "Enable ACLs with default_policy=deny, disable script checks, and restrict access to port 8500 with NetworkPolicy.",
	}, nil
}

// probeDockerAPI asks the Docker Engine API (or Podman's compatible API)
// for /version. On 2375 that is plain HTTP; on 2376 dockerd speaks TLS,
// and the plain-HTTP request's 400 moves the probe to HTTPS with no client
// certificate: a daemon started with --tlsverify refuses the handshake,
// one started with --tls alone (or no CA) answers, and is just as open.
func probeDockerAPI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/version", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// {"Platform":{"Name":"Docker Engine - Community"},"Version":"26.1.0","ApiVersion":"1.45","MinAPIVersion":"1.24",…}
	var v struct {
		Version    string `json:"Version"`
		APIVersion string `json:"ApiVersion"`
	}
	if json.Unmarshal([]byte(body), &v) != nil || v.Version == "" || v.APIVersion == "" {
		return nil, nil
	}
	f := &check.Finding{
		ID:          "network.unauth_services.docker_api",
		Severity:    check.Critical,
		Title:       "Docker Engine API exposed without TLS",
		Impact:      "Anyone who can reach this port can start a privileged container that mounts the host filesystem: full root on the host.",
		Evidence:    url + " -> 200 without credentials",
		Remediation: "Never expose dockerd on TCP 2375; use the Unix socket or TLS with client certificates (2376) and firewall the port.",
	}
	if strings.HasPrefix(url, "https://") {
		f.Title = "Docker Engine API accepts TLS connections without a client certificate"
		f.Evidence = url + " -> 200 over TLS with no client certificate"
		f.Remediation = "Start dockerd with --tlsverify and --tlscacert so only clients holding a certificate from your CA connect (TLS alone only encrypts), prefer the Unix socket, and firewall the port."
	}
	return f, nil
}

// probeKafkaConnect asks a Kafka Connect worker for its version. The REST
// API has no authentication unless a REST extension or a proxy adds it:
// anyone who reaches it can read every connector's configuration (database
// and cloud credentials are usually inline) and create connectors that run
// plugin code with the worker's access, several of which turn into file
// reads or code execution (CVE-2023-25194). The cluster ID in the reply is
// not recorded; connector names and configs are never requested.
// probeKafkaUI lists the Kafka clusters configured in Kafka UI
// (provectus/kafka-ui and its kafbat fork; names not recorded). Kafka UI
// has no authentication unless AUTH_TYPE is set; with a login form or OAuth
// the API redirects (302), with basic auth it answers 401. Open, it lets
// anyone browse and produce messages on every configured cluster. No
// topics or messages are requested.
func probeKafkaUI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/clusters", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	// [{"name":"local","defaultCluster":true,"status":"online","readOnly":false,"brokerCount":3,…}]
	var clusters []struct {
		Name           *string `json:"name"`
		Status         *string `json:"status"`
		DefaultCluster *bool   `json:"defaultCluster"`
		ReadOnly       bool    `json:"readOnly"`
	}
	if json.Unmarshal([]byte(body), &clusters) != nil || len(clusters) == 0 {
		return nil, nil
	}
	writable := 0
	for _, c := range clusters {
		if c.Name == nil || c.Status == nil || c.DefaultCluster == nil {
			return nil, nil
		}
		if !c.ReadOnly {
			writable++
		}
	}
	return &check.Finding{
		ID:       "network.unauth_services.kafka_ui",
		Severity: check.High,
		Title:    "Kafka UI answers without authentication",
		Impact: "Anyone who reaches it can browse every message of every topic on the configured Kafka clusters (events, personal " +
			"data, tokens) and, on clusters not marked read-only, produce messages, reset consumer offsets and delete topics; " +
			"Kafka UI before 0.7.2 also allows code execution (CVE-2023-52251, CVE-2024-32030).",
		Evidence: fmt.Sprintf("%s -> 200 without credentials (%d cluster(s), %d not read-only; names not recorded, no topics or messages read)",
			url, len(clusters), writable),
		Remediation: "Set AUTH_TYPE (LOGIN_FORM, OAUTH2 or LDAP) with RBAC, mark clusters READONLY where browsing is all that is needed, keep DYNAMIC_CONFIG_ENABLED off, upgrade to a current release, and restrict the port with NetworkPolicy.",
	}, nil
}

func probeKafkaConnect(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var info struct {
		Version        string `json:"version"`
		Commit         string `json:"commit"`
		KafkaClusterID string `json:"kafka_cluster_id"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.Version == "" || info.Commit == "" || info.KafkaClusterID == "" {
		return nil, nil
	}
	return &check.Finding{
		ID:       "network.unauth_services.kafka_connect",
		Severity: check.High,
		Title:    "Kafka Connect REST API answers without authentication",
		Impact: "Anyone who reaches it can read every connector's configuration (database and cloud credentials are usually inline), " +
			"pause or delete pipelines, and create connectors that run plugin code with the worker's network and credentials, " +
			"which several connectors turn into file reads or code execution (CVE-2023-25194).",
		Evidence:    url + " -> 200 without credentials (Kafka Connect " + truncate(info.Version, 20) + "; connector configs not requested)",
		Remediation: "Add authentication to the Connect REST API (a REST extension such as BasicAuthSecurityRestExtension, or an authenticating proxy), keep credentials out of connector configs with a ConfigProvider, set connector.client.config.override.policy=None, and restrict port 8083 with NetworkPolicy.",
	}, nil
}
