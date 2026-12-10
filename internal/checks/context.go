// Package checks contains the built-in reachable checks.
package checks

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// ServiceAccountDir is where Kubernetes mounts the pod's ServiceAccount.
const ServiceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// DetectContext fills env.Context with what can be learned locally.
func DetectContext(env *check.Env) *check.Context {
	c := env.Context
	if c == nil {
		c = &check.Context{}
		env.Context = c
	}
	c.UID = -1
	if uid, ok := procUID(env); ok {
		c.UID = uid
	}

	if exists(env.Path("/.dockerenv")) || exists(env.Path("/run/.containerenv")) || cgroupLooksContainerized(env) || rootIsOverlay(env) {
		c.InContainer = true
	}

	if host := env.Getenv("KUBERNETES_SERVICE_HOST"); host != "" {
		c.InKubernetes = true
		c.InContainer = true
		port := env.Getenv("KUBERNETES_SERVICE_PORT")
		if port == "" {
			port = "443"
		}
		c.APIServer = net.JoinHostPort(host, port)
	}
	if exists(env.Path(ServiceAccountDir + "/token")) {
		c.InKubernetes = true
		c.ServiceAccountPath = ServiceAccountDir
		if ns, err := os.ReadFile(env.Path(ServiceAccountDir + "/namespace")); err == nil {
			c.Namespace = strings.TrimSpace(string(ns))
		}
	}
	if gw, ok := defaultGateway(env); ok {
		c.DefaultGateway = gw
	}
	_, c.HostNetwork = detectHostNetwork(env, c.InKubernetes)
	return c
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func procUID(env *check.Env) (int, bool) {
	f, err := os.Open(env.Path("/proc/self/status"))
	if err != nil {
		return 0, false
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				// effective UID is the second value
				if uid, err := strconv.Atoi(fields[2]); err == nil {
					return uid, true
				}
			}
		}
	}
	return 0, false
}

// rootIsOverlay catches containerd / cgroup v2 setups where neither
// /.dockerenv nor a telling /proc/1/cgroup exists.
func rootIsOverlay(env *check.Env) bool {
	mounts, err := ReadMountInfo(env)
	if err != nil {
		return false
	}
	for _, m := range mounts {
		if m.MountPoint == "/" && (m.FSType == "overlay" || m.FSType == "fuse-overlayfs") {
			return true
		}
	}
	return false
}

func cgroupLooksContainerized(env *check.Env) bool {
	b, err := os.ReadFile(env.Path("/proc/1/cgroup"))
	if err != nil {
		return false
	}
	s := string(b)
	for _, marker := range []string{"docker", "kubepods", "containerd", "crio", "libpod"} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// defaultGateway parses /proc/net/route for the default route. In many
// clusters the gateway is the node, which makes it a kubelet candidate.
func defaultGateway(env *check.Env) (string, bool) {
	f, err := os.Open(env.Path("/proc/net/route"))
	if err != nil {
		return "", false
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Scan() // header
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(fields[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, binary.LittleEndian.Uint32(raw))
		if ip.IsUnspecified() {
			continue
		}
		return ip.String(), true
	}
	return "", false
}
