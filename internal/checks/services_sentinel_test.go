package checks

import (
	"bufio"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func sentinelInfo(body string) string {
	return fmt.Sprintf("$%d\r\n%s\r\n", len(body), body)
}

const sentinelSection = "# Sentinel\r\nsentinel_masters:%d\r\nsentinel_tilt:0\r\nsentinel_tilt_since_seconds:-1\r\n" +
	"sentinel_running_scripts:0\r\nsentinel_scripts_queue_length:0\r\nsentinel_simulate_failure_flags:0\r\n" +
	"master0:name=secret-master,status=ok,address=10.9.8.7:6379,slaves=2,sentinels=3\r\n"

func TestProbeRedisSentinel(t *testing.T) {
	for _, c := range []struct {
		masters int
		sev     check.Severity
	}{{1, check.High}, {3, check.High}, {0, check.Low}} {
		addr := fakeLineServer(t, sentinelInfo(fmt.Sprintf(sentinelSection, c.masters)))
		f, err := probeRedisSentinel(context.Background(), testEnv(t), addr)
		if err != nil || f == nil || f.ID != "network.unauth_services.redis_sentinel" || f.Severity != c.sev {
			t.Fatalf("%d masters: got %+v, %v", c.masters, f, err)
		}
		if !strings.Contains(f.Evidence, fmt.Sprintf("-> %d monitored", c.masters)) ||
			strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "10.9.8.7") {
			t.Errorf("evidence %q", f.Evidence)
		}
	}
}

func TestProbeRedisSentinelLookalikes(t *testing.T) {
	for name, reply := range map[string]string{
		"requirepass":     "-NOAUTH Authentication required.\r\n",
		"ACL":             "-NOPERM this user has no permissions to run the 'info' command\r\n",
		"plain redis":     "$0\r\n\r\n",
		"redis 7 empty":   sentinelInfo(""),
		"other section":   sentinelInfo("# Server\r\nredis_version:7.2.4\r\nsentinel_masters:1\r\n"),
		"no masters line": sentinelInfo("# Sentinel\r\nsentinel_tilt:0\r\n"),
		"bad count":       sentinelInfo("# Sentinel\r\nsentinel_masters:-1\r\n"),
		"text count":      sentinelInfo("# Sentinel\r\nsentinel_masters:x\r\n"),
		"truncated":       "$500\r\n# Sentinel\r\nsentinel_masters:1\r\n",
		"huge length":     "$99999999\r\n# Sentinel\r\nsentinel_masters:1\r\n",
		"http":            "HTTP/1.1 400 Bad Request\r\n\r\n",
		"pong":            "+PONG\r\n",
		"memcached":       "ERROR\r\n",
	} {
		if f, _ := probeRedisSentinel(context.Background(), testEnv(t), fakeLineServer(t, reply)); f != nil {
			t.Errorf("%s: unexpected finding %+v", name, f)
		}
	}
}

func TestReadSentinelInfoNoReply(t *testing.T) {
	if n, err := readSentinelInfo(bufio.NewReader(strings.NewReader(""))); n != -1 || err != nil {
		t.Errorf("closed connection: %d, %v", n, err)
	}
}
