package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rsk0-app/reachable/internal/check"
)

// Probes for message brokers, coordination services and the Docker API.
// Each sends exactly one read-only request.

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
	_ = c.SetDeadline(time.Now().Add(env.Timeout))

	const correlationID = 0x52454143 // "REAC"
	if _, err := c.Write(kafkaMetadataRequest(correlationID)); err != nil {
		return nil, err
	}
	brokers, err := readKafkaMetadata(c, correlationID)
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

func probeZooKeeper(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	resp, err := exchange(ctx, env, addr, "srvr")
	if err != nil || !strings.HasPrefix(resp, "Zookeeper version:") {
		return nil, err
	}
	version := strings.TrimSpace(strings.TrimPrefix(resp, "Zookeeper version:"))
	if v, _, ok := strings.Cut(version, ","); ok {
		version = v
	}
	if len(version) > 80 {
		version = version[:80]
	}
	return &check.Finding{
		ID:          "network.unauth_services.zookeeper",
		Severity:    check.Medium,
		Title:       "ZooKeeper answers without authentication",
		Impact:      "Unauthenticated clients can browse znodes, which often hold Kafka/HBase/Solr configuration and sometimes credentials; nodes with open ACLs can be modified.",
		Evidence:    addr + ": srvr -> ZooKeeper " + version,
		Remediation: "Enable SASL or mTLS client authentication, set restrictive znode ACLs, and restrict access with NetworkPolicy.",
	}, nil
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

func probeDockerAPI(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	code, body, err := httpProbe(ctx, env, "http://"+addr+"/version")
	if err != nil || code != http.StatusOK || !strings.Contains(body, "ApiVersion") {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.docker_api",
		Severity:    check.Critical,
		Title:       "Docker Engine API exposed without TLS",
		Impact:      "Anyone who can reach this port can start a privileged container that mounts the host filesystem: full root on the host.",
		Evidence:    "http://" + addr + "/version -> 200 without credentials",
		Remediation: "Never expose dockerd on TCP 2375; use the Unix socket or TLS with client certificates (2376) and firewall the port.",
	}, nil
}
