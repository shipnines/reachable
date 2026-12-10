package checks

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// sentinelMaxInfo caps the INFO reply read from a Sentinel.
const sentinelMaxInfo = 16 << 10

// probeRedisSentinel sends INFO sentinel to a Redis Sentinel. Sentinels run
// without a password unless sentinel requirepass is set (and clients rarely
// support it), and a Sentinel that takes commands from anyone takes
// SENTINEL MONITOR/REMOVE/SET/FAILOVER from anyone: an attacker can point a
// monitored master name at their own server, and every client that asks
// Sentinel for the master (the point of Sentinel) then sends its writes,
// reads and AUTH password there. Only the number of monitored masters is
// kept; master names and addresses are not recorded.
func probeRedisSentinel(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	dctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	c, err := env.Dial(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer armConn(ctx, env, c)()
	if _, err := io.WriteString(c, "INFO sentinel\r\n"); err != nil {
		return nil, err
	}
	masters, err := readSentinelInfo(bufio.NewReader(io.LimitReader(c, sentinelMaxInfo+64)))
	if err != nil || masters < 0 {
		return nil, err
	}
	f := &check.Finding{
		ID:       "network.unauth_services.redis_sentinel",
		Severity: check.High,
		Title:    "Redis Sentinel answers without a password",
		Impact: "Anyone who reaches it can reconfigure it (SENTINEL REMOVE/MONITOR/SET, FAILOVER): pointing a master name at their own " +
			"server sends every client that discovers Redis through Sentinel there, with its writes, reads and AUTH password, " +
			"and a forced failover or removal takes the data store down.",
		Evidence:    addr + ": INFO sentinel -> " + strconv.Itoa(masters) + " monitored master(s) without credentials (names and addresses not recorded)",
		Remediation: "Set sentinel requirepass (or ACL users with sentinel-user/sentinel-pass) on every Sentinel, keep sentinel deny-scripts-reconfig yes, and restrict port 26379 with NetworkPolicy to the Redis clients.",
	}
	if masters == 0 {
		f.Severity = check.Low
		f.Impact = "It monitors no master yet, but anyone who reaches it can add one (SENTINEL MONITOR) and so decide which server " +
			"clients that discover Redis through it are sent to."
	}
	return f, nil
}

// readSentinelInfo parses the RESP bulk-string reply to INFO sentinel and
// returns sentinel_masters, or -1 when the reply is not a Sentinel's (an
// error such as -NOAUTH, a plain Redis server's empty section, another
// protocol).
func readSentinelInfo(r *bufio.Reader) (int, error) {
	head, err := r.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && head == "" {
			return -1, nil
		}
		if head == "" {
			return -1, err
		}
	}
	head = strings.TrimRight(head, "\r\n")
	if !strings.HasPrefix(head, "$") {
		return -1, nil
	}
	n, err := strconv.Atoi(head[1:])
	if err != nil || n <= 0 || n > sentinelMaxInfo {
		return -1, nil
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return -1, nil
	}
	masters := -1
	section := false
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "# Sentinel" {
			section = true
			continue
		}
		if v, ok := strings.CutPrefix(line, "sentinel_masters:"); ok && section {
			m, err := strconv.Atoi(v)
			if err != nil || m < 0 || m > 1<<20 {
				return -1, nil
			}
			masters = m
		}
	}
	return masters, nil
}
