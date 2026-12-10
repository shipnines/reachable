package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const zkSrvr = `{"version":"3.8.4-9316c2a7a97e1666d8f4593f34dd6fc36ecc436c, built on 2024-02-12 22:16 UTC","read_only":false,` +
	`"server_stats":{"packets_sent":10,"packets_received":10,"fsync_threshold_exceed_count":0,"client_response_stats":{},` +
	`"server_state":"standalone","provider_null":false,"data_dir_size":1,"log_dir_size":1,"last_processed_zxid":2,` +
	`"outstanding_requests":0,"avg_latency":0.0,"max_latency":1,"min_latency":0,"num_alive_client_connections":1,"uptime":5},` +
	`"client_response":{"last_buffer_size":-1,"min_buffer_size":-1,"max_buffer_size":-1},"node_count":7,"command":"srvr","error":null}`

func TestProbeZooKeeperAdmin(t *testing.T) {
	f, err := probeZooKeeperAdmin(context.Background(), testEnv(t), jsonServer(t, "/commands/srvr", 200, zkSrvr))
	if err != nil || f == nil || f.ID != "network.unauth_services.zookeeper_admin" || f.Severity != check.Low {
		t.Fatalf("got %+v, %v", f, err)
	}
	if !strings.Contains(f.Evidence, "(ZooKeeper 3.8.4, 7 znode(s)") || strings.Contains(f.Evidence, "9316c2a") {
		t.Errorf("evidence %q", f.Evidence)
	}
}

func TestProbeZooKeeperAdminLookalikes(t *testing.T) {
	for _, b := range []string{
		`{}`, `[]`, `null`, `{"command":"srvr","error":null}`,
		strings.Replace(zkSrvr, `"command":"srvr"`, `"command":"stat"`, 1),
		strings.Replace(zkSrvr, `"error":null`, `"error":"Command not found"`, 1),
		strings.Replace(zkSrvr, `"node_count":7,`, ``, 1),
		strings.Replace(zkSrvr, `"node_count":7`, `"node_count":-1`, 1),
		strings.Replace(zkSrvr, `"version":"3.8.4-`, `"version":"x3.8.4-`, 1),
		strings.Replace(zkSrvr, `"server_stats":{`, `"server_stats":[{`, 1),
		`{"command":"srvr","error":"Forbidden","version":"3.9.2"}`,
	} {
		if f, _ := probeZooKeeperAdmin(context.Background(), testEnv(t), jsonServer(t, "/commands/srvr", 200, b)); f != nil {
			t.Errorf("%.80s: unexpected finding", b)
		}
	}
	for _, code := range []int{401, 403, 404} {
		if f, _ := probeZooKeeperAdmin(context.Background(), testEnv(t), jsonServer(t, "/commands/srvr", code, zkSrvr)); f != nil {
			t.Errorf("HTTP %d: unexpected finding", code)
		}
	}
}

func TestZKVersion(t *testing.T) {
	for in, want := range map[string]string{
		"3.8.4-9316c2a7, built on x": "3.8.4", "3.5.10": "3.5.10", "3.9.2": "3.9.2",
		"": "", "x": "", "3": "", ".3.4": "", "3.4.-x": "", "1234567890123456789": "",
	} {
		if got := zkVersion(in); got != want {
			t.Errorf("zkVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
