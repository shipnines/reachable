package checks

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// UnauthServices finds internal services that answer without credentials.
// Probes are single, read-only requests: no writes, no password guessing.
type UnauthServices struct{}

func (UnauthServices) ID() string       { return "network.unauth_services" }
func (UnauthServices) Title() string    { return "Internal services without authentication" }
func (UnauthServices) Category() string { return "network" }

// probe tests one protocol on an open host:port. It returns a finding if
// the service answered without authentication.
type probe struct {
	name  string
	ports []int
	run   func(ctx context.Context, env *check.Env, addr string) (*check.Finding, error)
}

var probes = []probe{
	{"redis", []int{6379}, probeRedis},
	{"redis-sentinel", []int{26379}, probeRedisSentinel},
	{"memcached", []int{11211}, probeMemcached},
	{"elasticsearch", []int{9200}, probeElasticsearch},
	{"etcd", []int{2379}, probeEtcd},
	{"kube-api-http", []int{8001, 8080}, probeKubeAPIHTTP},
	{"kubelet", []int{10250}, probeKubelet},
	{"kubelet-readonly", []int{10255}, probeKubeletReadOnly},
	{"prometheus", []int{9090}, probePrometheus},
	{"postgres", []int{5432}, probePostgres},
	{"pgadmin", []int{5050, 80}, probePgAdmin},
	{"phpmyadmin", []int{80, 8080}, probePhpMyAdmin},
	{"mongodb", []int{27017}, probeMongo},
	{"mysql", []int{3306}, probeMySQL},
	{"mongo-express", []int{8081}, probeMongoExpress},
	{"redis-commander", []int{8081}, probeRedisCommander},
	{"pgweb", []int{8081}, probePgweb},
	{"kafka", []int{9092}, probeKafka},
	{"activemq", []int{61616}, probeActiveMQ},
	{"zookeeper", []int{2181}, probeZooKeeper},
	{"zookeeper-admin", []int{8080}, probeZooKeeperAdmin},
	{"rabbitmq", []int{15672}, probeRabbitMQ},
	{"consul", []int{8500}, probeConsul},
	{"eureka", []int{8761}, probeEureka},
	{"nacos", []int{8848}, probeNacos},
	{"docker-api", []int{2375, 2376}, probeDockerAPI},
	{"kafka-connect", []int{8083}, probeKafkaConnect},
	{"kafka-rest", []int{8082}, probeKafkaREST},
	{"schema-registry", []int{8081}, probeSchemaRegistry},
	{"kafka-ui", []int{8080}, probeKafkaUI},
	{"akhq", []int{8080}, probeAKHQ},
	{"redpanda-console", []int{8080}, probeRedpandaConsole},
	{"kafdrop", []int{9000}, probeKafdrop},
	{"pulsar-admin", []int{8080, 8443}, probePulsarAdmin},
	{"cruise-control", []int{9090}, probeCruiseControl},
	// Helm charts usually expose these UIs on 80/443, so those ports get
	// the dashboard probes too (one GET each, strict body markers).
	{"grafana", []int{3000, 80}, probeGrafana},
	{"argocd", []int{8080, 80, 443}, probeArgoCD},
	{"jenkins", []int{8080, 80}, probeJenkins},
	{"kibana", []int{5601, 80}, probeKibana},
	{"k8s-dashboard", []int{8443, 443, 9090}, probeK8sDashboard},
	{"vault", []int{8200}, probeVault},
	// AI/ML infrastructure.
	{"ollama", []int{11434}, probeOllama},
	{"open-webui", []int{8080, 3000}, probeOpenWebUI},
	{"openai-api", []int{8000, 4000}, probeOpenAICompat},
	{"jupyter", []int{8888}, probeJupyter},
	{"kubeflow-pipelines", []int{8888}, probeKubeflowPipelines},
	{"weave-scope", []int{4040}, probeWeaveScope},
	{"hubble-ui", []int{80, 8081, 12000}, probeHubbleUI},
	{"ttyd", []int{7681}, probeTTYd},
	{"vscode-server", []int{8080, 8443, 3000, 8000}, probeVSCodeServer},
	{"zeppelin", []int{8080}, probeZeppelin},
	{"comfyui", []int{8188}, probeComfyUI},
	{"langflow", []int{7860}, probeLangflow},
	{"torchserve", []int{8081}, probeTorchServe},
	{"triton", []int{8000}, probeTriton},
	{"ray", []int{8265}, probeRay},
	{"mlflow", []int{5000}, probeMLflow},
	// Storage, analytics and messaging.
	{"fastcgi", []int{9000}, probeFastCGI},
	{"s3", []int{9000}, probeS3Anonymous},
	{"clickhouse", []int{8123}, probeClickHouse},
	{"influxdb", []int{8086}, probeInfluxDB},
	{"cassandra", []int{9042}, probeCassandra},
	{"nats", []int{4222}, probeNATS},
	{"qdrant", []int{6333}, probeQdrant},
	{"weaviate", []int{8080}, probeWeaviate},
	{"chroma", []int{8000}, probeChroma},
	{"meilisearch", []int{7700}, probeMeilisearch},
	{"longhorn", []int{9500, 8000, 80}, probeLonghorn},
	// Proxy, service-mesh and application admin endpoints.
	{"envoy-admin", []int{15000, 9901}, probeEnvoyAdmin},
	{"istiod-debug", []int{15014}, probeIstiodDebug},
	{"kiali", []int{20001}, probeKiali},
	{"traefik-api", []int{8080}, probeTraefikAPI},
	{"kong-admin", []int{8001, 8444}, probeKongAdmin},
	{"redisinsight", []int{5540, 8001}, probeRedisInsight},
	{"netdata", []int{19999}, probeNetdata},
	{"haproxy-stats", []int{8404, 1936}, probeHAProxyStats},
	{"spring-actuator", []int{8080, 8081}, probeSpringActuator},
	{"linkerd-admin", []int{4191}, probeLinkerdAdmin},
	{"blackbox-exporter", []int{9115}, probeBlackboxExporter},
	{"locust", []int{8089}, probeLocust},
	{"alertmanager", []int{9093}, probeAlertmanager},
	{"pushgateway", []int{9091}, probePushgateway},
	{"loki", []int{3100}, probeLoki},
	{"tempo", []int{3200}, probeTempo},
	{"mimir", []int{8080, 9009}, probeMimir},
	{"victoriametrics", []int{8428}, probeVictoriaMetrics},
	{"vmselect", []int{8481}, probeVMSelect},
	{"vmagent", []int{8429}, probeVMAgent},
	{"thanos-query", []int{10902}, probeThanosQuery},
	{"graphite", []int{8080, 80}, probeGraphite},
	{"alloy", []int{12345}, probeAlloy},
	{"jaeger", []int{16686}, probeJaeger},
	{"zipkin", []int{9411}, probeZipkin},
	// Registries and CI/CD.
	{"gitea-install", []int{3000}, probeGiteaInstall},
	{"sonarqube", []int{9000}, probeSonarQube},
	{"docker-registry", []int{5000}, probeDockerRegistry},
	{"chartmuseum", []int{8080}, probeChartMuseum},
	{"harbor", []int{443, 80}, probeHarbor},
	{"nexus", []int{8081}, probeNexus},
	{"artifactory", []int{8081, 8082}, probeArtifactory},
	{"argo-workflows", []int{2746}, probeArgoWorkflows},
	{"airflow", []int{8080}, probeAirflow},
	{"tekton-dashboard", []int{9097}, probeTektonDashboard},
	{"argo-rollouts", []int{3100}, probeArgoRollouts},
	{"prefect", []int{4200}, probePrefect},
	{"dagster", []int{3000}, probeDagster},
	{"metabase", []int{3000}, probeMetabase},
	{"n8n", []int{5678}, probeN8n},
	{"gotenberg", []int{3000}, probeGotenberg},
	{"mailpit", []int{8025}, probeMailpit},
	{"opa", []int{8181}, probeOPA},
	{"devtools", []int{9222, 9229, 3000}, probeDevTools},
	{"temporal-ui", []int{8080}, probeTemporalUI},
	{"portainer", []int{9000, 9443}, probePortainer},
	// Compute schedulers (job submission = code execution) and document
	// stores with open-by-default histories.
	{"yarn", []int{8088}, probeYARN},
	{"spark-rest", []int{6066}, probeSparkREST},
	{"spark-ui", []int{4040, 18080}, probeSparkUI},
	{"nomad", []int{4646}, probeNomad},
	{"dkron", []int{8080}, probeDkron},
	{"couchdb", []int{5984}, probeCouchDB},
	{"solr", []int{8983}, probeSolr},
	{"selenium-grid", []int{4444}, probeSeleniumGrid},
	{"selenoid", []int{4444}, probeSelenoid},
	{"flink", []int{8081}, probeFlink},
	{"livy", []int{8998}, probeLivy},
	{"ignite", []int{8080}, probeIgnite},
	{"webhdfs", []int{9870, 9871, 50070, 14000}, probeWebHDFS},
	{"druid", []int{8888, 8082, 8081}, probeDruid},
	{"dask", []int{8787}, probeDask},
	{"flower", []int{5555}, probeFlower},
	{"nifi", []int{8080, 8443}, probeNiFi},
	// Node-local services, mostly reached via 127.0.0.1 with hostNetwork.
	{"kubelet-healthz", []int{10248}, probeKubeletHealthz},
	{"node-exporter", []int{9100}, probeNodeExporter},
	{"cadvisor", []int{8080, 4194}, probeCAdvisor},
	{"kube-state-metrics", []int{8080}, probeKubeStateMetrics},
	{"runtime-metrics", []int{1338, 9537, 9323}, probeRuntimeMetrics},
}

// Target is a host:port to probe, with where it came from.
type Target struct {
	Addr   string
	Source string
}

// DiscoverTargets collects candidates from Kubernetes service env vars,
// the default gateway (often the node) and user-supplied targets.
func DiscoverTargets(env *check.Env) []Target {
	seen := map[string]bool{}
	var out []Target
	add := func(addr, src string) {
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, Target{Addr: addr, Source: src})
	}

	for _, t := range env.Targets {
		add(strings.TrimSpace(t), "flag")
	}

	// Kubernetes injects FOO_SERVICE_HOST / FOO_SERVICE_PORT (first port
	// only) for services that existed when the pod started, plus
	// Docker-link style FOO_PORT_<port>_TCP=tcp://host:port for every port,
	// which is how the other ports of a multi-port service are found.
	hosts := map[string]string{}
	ports := map[string]string{}
	extra := map[string][]int{}
	extraHost := map[string]string{}
	for _, kv := range env.Environ() {
		name, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch {
		case strings.HasSuffix(name, "_SERVICE_HOST"):
			hosts[strings.TrimSuffix(name, "_SERVICE_HOST")] = value
		case strings.HasSuffix(name, "_SERVICE_PORT"):
			ports[strings.TrimSuffix(name, "_SERVICE_PORT")] = value
		default:
			if svc, host, port, ok := linkPortVar(name, value); ok {
				extra[svc] = append(extra[svc], port)
				extraHost[svc] = host
			}
		}
	}
	names := make([]string, 0, len(hosts))
	for n := range hosts {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if n == "KUBERNETES" {
			continue
		}
		src := "service env " + strings.ToLower(n)
		if p := ports[n]; p != "" {
			add(net.JoinHostPort(hosts[n], p), src)
		}
		if extraHost[n] != hosts[n] {
			continue
		}
		sort.Ints(extra[n])
		for _, p := range extra[n] {
			add(net.JoinHostPort(hosts[n], strconv.Itoa(p)), src)
		}
	}

	for _, t := range nodeLocalTargets(env) {
		add(t.Addr, t.Source)
	}

	if env.Context != nil && env.Context.DefaultGateway != "" {
		for _, p := range []int{10250, 10255} {
			add(net.JoinHostPort(env.Context.DefaultGateway, strconv.Itoa(p)), "default gateway (node?)")
		}
	}
	return out
}

// linkPortVar parses a Kubernetes link variable FOO_PORT_6379_TCP with
// value tcp://10.96.12.7:6379 into ("FOO", "10.96.12.7", 6379).
func linkPortVar(name, value string) (svc, host string, port int, ok bool) {
	rest, found := strings.CutSuffix(name, "_TCP")
	if !found {
		return "", "", 0, false
	}
	i := strings.LastIndex(rest, "_PORT_")
	if i <= 0 {
		return "", "", 0, false
	}
	svc, num := rest[:i], rest[i+len("_PORT_"):]
	port, err := strconv.Atoi(num)
	if err != nil || port < 1 || port > 65535 {
		return "", "", 0, false
	}
	addr, found := strings.CutPrefix(value, "tcp://")
	if !found {
		return "", "", 0, false
	}
	h, p, err := net.SplitHostPort(addr)
	if err != nil || h == "" || p != num {
		return "", "", 0, false
	}
	return svc, h, port, true
}

func (UnauthServices) Run(ctx context.Context, env *check.Env) ([]check.Finding, error) {
	if env.NoNetwork {
		return nil, check.Skip("network checks disabled")
	}
	targets := DiscoverTargets(env)
	apiTargets, apiNote := APITargets(ctx, env)
	targets = mergeTargets(targets, apiTargets)
	scan, err := ScanTargets(env)
	if err != nil {
		return nil, err
	}
	targets = mergeTargets(targets, scan)
	if len(targets) == 0 {
		return nil, check.Skip("no targets discovered; pass --targets host:port")
	}

	// Probe targets in parallel; each slot is written by one worker only,
	// and results are assembled in target order for stable output.
	type targetResult struct {
		open, slow bool
		findings   []check.Finding
		panicked   []string
	}
	results := make([]targetResult, len(targets))
	check.ForEach(ctx, len(targets), env.Concurrency, func(i int) {
		t := targets[i]
		if ctx.Err() != nil || !tcpOpen(ctx, env, t.Addr) {
			return
		}
		results[i].open = true
		results[i].findings, results[i].slow, results[i].panicked = probeTargetSafe(ctx, env, probes, t)
	})

	var out []check.Finding
	var connected []string
	slow := 0
	var panics []string
	for i, r := range results {
		if r.open {
			connected = append(connected, targets[i].Addr)
		}
		if r.slow {
			slow++
		}
		for _, name := range r.panicked {
			panics = append(panics, name+" on "+targets[i].Addr)
		}
		out = append(out, r.findings...)
	}
	// A transparent proxy or mesh sidecar accepts every connection on the
	// ports it intercepts, so those connects say nothing about
	// reachability (protocol findings above validated real replies).
	intercepted := interceptedTargets(ctx, env, connected)
	var open []string
	for _, a := range connected {
		if !intercepted[a] {
			open = append(open, a)
		}
	}
	note := apiNote
	if n := len(intercepted); n > 0 {
		if note != "" {
			note += "; "
		}
		note += fmt.Sprintf("%d on ports intercepted by a proxy or mesh sidecar not listed", n)
	}
	if slow > 0 {
		if note != "" {
			note += "; "
		}
		note += fmt.Sprintf("%d answered too slowly, some probes skipped", slow)
	}
	if len(panics) > 0 {
		if note != "" {
			note += "; "
		}
		note += "probe failed on a malformed reply (a reachable bug, please report): " + joinCapped(panics, 5)
	}
	if len(open) > 0 || len(intercepted) > 0 {
		ev := joinCapped(open, maxReachableShown)
		if ev == "" {
			ev = "none confirmed"
		}
		out = append(out, check.Finding{
			ID:       "network.unauth_services.reachable",
			Severity: check.Info,
			Title:    "Reachable internal endpoints",
			Impact:   "These endpoints accept TCP connections from this workload; each is a potential lateral-movement target.",
			Evidence: ev + noteSuffix(note),
			Targets:  capList(open, maxReachableTargets),
		})
	}
	return out, nil
}

// maxReachableShown caps the reachable-endpoint list in evidence (scans
// can open hundreds).
const maxReachableShown = 50

// maxReachableTargets caps the machine-readable endpoint list.
const maxReachableTargets = 1024

func capList(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

func joinCapped(xs []string, n int) string {
	if len(xs) <= n {
		return strings.Join(xs, ", ")
	}
	return strings.Join(xs[:n], ", ") + fmt.Sprintf(" (+%d more)", len(xs)-n)
}

func noteSuffix(note string) string {
	if note == "" {
		return ""
	}
	return " (" + note + ")"
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func tcpOpen(ctx context.Context, env *check.Env, addr string) bool {
	dctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	c, err := env.Dial(dctx, "tcp", addr)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// exchange sends one line and returns the first response line.
func exchange(ctx context.Context, env *check.Env, addr, send string) (string, error) {
	dctx, cancel := context.WithTimeout(ctx, env.Timeout)
	defer cancel()
	c, err := env.Dial(dctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	defer armConn(ctx, env, c)()
	if _, err := c.Write([]byte(send)); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func probeRedis(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	resp, err := exchange(ctx, env, addr, "PING\r\n")
	if err != nil || !strings.HasPrefix(resp, "+PONG") {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.redis",
		Severity:    check.High,
		Title:       "Redis answers without a password",
		Impact:      "An attacker can read and modify cached data, sessions and queues, and on misconfigured servers write files to disk.",
		Evidence:    addr + ": PING -> " + truncate(oneLineASCII(resp), 64),
		Remediation: "Enable requirepass / ACLs and restrict who can reach Redis with NetworkPolicy.",
	}, nil
}

func probeMemcached(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	resp, err := exchange(ctx, env, addr, "version\r\n")
	if err != nil || !strings.HasPrefix(resp, "VERSION") {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.memcached",
		Severity:    check.Medium,
		Title:       "Memcached answers without authentication",
		Impact:      "An attacker can read and poison cached data.",
		Evidence:    addr + ": " + truncate(oneLineASCII(resp), 64),
		Remediation: "Enable SASL or restrict access with NetworkPolicy.",
	}, nil
}

func httpProbe(ctx context.Context, env *check.Env, url string) (int, string, error) {
	return get(ctx, env.InsecureHTTP, http.MethodGet, url, nil)
}

func probeElasticsearch(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	for _, scheme := range []string{"http", "https"} {
		code, body, err := httpProbe(ctx, env, scheme+"://"+addr+"/")
		if isTimeout(err) {
			return nil, err // silent service: no TLS retry (see anonGET)
		}
		if err != nil || (scheme == "http" && plainHTTPToTLSPort(code, body)) {
			continue
		}
		if code == http.StatusOK && strings.Contains(body, "cluster_name") {
			return &check.Finding{
				ID:          "network.unauth_services.elasticsearch",
				Severity:    check.High,
				Title:       "Elasticsearch/OpenSearch answers without authentication",
				Impact:      "An attacker can read every index and delete data.",
				Evidence:    fmt.Sprintf("%s://%s/ -> %d", scheme, addr, code),
				Remediation: "Enable security (xpack.security / OpenSearch security plugin) and restrict network access.",
			}, nil
		}
		return nil, nil
	}
	return nil, nil
}

// etcdCountAll is a v3 Range over the whole keyspace ("\x00" to "\x00")
// that returns only the number of keys: no key names, no values.
const etcdCountAll = `{"key":"AA==","range_end":"AA==","count_only":true}`

// probeEtcd asks etcd's gRPC gateway for a count-only range over every key.
// A reply proves that keys can be read without a client certificate and
// without etcd user authentication (`etcdctl auth enable` answers
// "user name is empty"); /version alone answers either way. Only when the
// gateway is turned off (404) is /version asked instead.
func probeEtcd(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	for _, scheme := range []string{"https", "http"} {
		base := scheme + "://" + addr
		code, body, err := postJSON(ctx, env.InsecureHTTP, base+"/v3/kv/range", etcdCountAll)
		if isTimeout(err) {
			return nil, err // silent service: no plain-HTTP retry (see anonGET)
		}
		if err != nil {
			continue
		}
		if code == http.StatusNotFound {
			code, body, err = httpProbe(ctx, env, base+"/version")
			if err != nil || code != http.StatusOK || !strings.Contains(body, "etcdserver") {
				return nil, err
			}
			return etcdFinding(base + "/version -> 200 without a client certificate (gRPC gateway disabled; key access not verified)"), nil
		}
		n, ok := etcdRangeCount(body)
		if code != http.StatusOK || !ok {
			return nil, nil // auth enabled, or not etcd
		}
		return etcdFinding(fmt.Sprintf("%s/v3/kv/range -> 200 without credentials (count only: %d key(s); no keys or values read)", base, n)), nil
	}
	return nil, nil
}

func etcdFinding(evidence string) *check.Finding {
	return &check.Finding{
		ID:          "network.unauth_services.etcd",
		Severity:    check.Critical,
		Title:       "etcd answers without a client certificate",
		Impact:      "etcd holds every Kubernetes Secret (or whatever the application keeps there); unauthenticated access means reading and changing all of it.",
		Evidence:    evidence,
		Remediation: "Require client certificate auth on etcd (and etcd user auth for application clusters), and firewall it to control-plane nodes or its clients only.",
	}
}

// etcdRangeCount parses a gateway RangeResponse: a header with a cluster
// ID and an int64 count (a JSON string; omitted when zero).
func etcdRangeCount(body string) (int64, bool) {
	var r struct {
		Header *struct {
			ClusterID string `json:"cluster_id"`
		} `json:"header"`
		Count json.Number `json:"count"`
	}
	d := json.NewDecoder(strings.NewReader(body))
	d.UseNumber()
	if d.Decode(&r) != nil || r.Header == nil || r.Header.ClusterID == "" {
		return 0, false
	}
	if r.Count == "" {
		return 0, true
	}
	n, err := r.Count.Int64()
	return n, err == nil && n >= 0
}

// postJSON POSTs a small JSON body and returns the status and the start of
// the reply (probeBodyLimit).
func postJSON(ctx context.Context, c *http.Client, url, payload string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(payload))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, probeBodyLimit))
	return resp.StatusCode, string(b), nil
}

// podListPrefix tells a kubelet's /pods reply from any web server that
// answers 200 on every path. The kubelet encodes TypeMeta first, so the
// reply starts with {"kind":"PodList". At most 81 bytes are read: the
// rest (pod specs, env values) is never read.
const podListPrefix = `{"kind":"PodList"`

// isPodList fetches url and reports a 200 whose body starts with a PodList.
func isPodList(ctx context.Context, c *http.Client, url string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, int64(len(podListPrefix))+64))
	return strings.HasPrefix(strings.TrimLeft(string(b), " \t\r\n"), podListPrefix), nil
}

func probeKubelet(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	ok, err := isPodList(ctx, env.InsecureHTTP, "https://"+addr+"/pods")
	if err != nil || !ok {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.kubelet",
		Severity:    check.Critical,
		Title:       "Kubelet API answers anonymously",
		Impact:      "An attacker can list pods on the node and, via /exec and /run, execute commands in any of them.",
		Evidence:    "https://" + addr + "/pods -> 200 without credentials",
		Remediation: "Set kubelet --anonymous-auth=false and --authorization-mode=Webhook.",
	}, nil
}

func probeKubeletReadOnly(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	ok, err := isPodList(ctx, env.InsecureHTTP, "http://"+addr+"/pods")
	if err != nil || !ok {
		return nil, err
	}
	return &check.Finding{
		ID:          "network.unauth_services.kubelet_readonly",
		Severity:    check.High,
		Title:       "Kubelet read-only port is open",
		Impact:      "An attacker can list every pod on the node, including env vars and images, to plan lateral movement.",
		Evidence:    "http://" + addr + "/pods -> 200",
		Remediation: "Set kubelet --read-only-port=0.",
	}, nil
}

// probePrometheus asks for the build info: an open API answers it like any
// other endpoint, and unlike /api/v1/status/config (scrape configs, remote
// write settings) its reply carries nothing worth keeping secret.
func probePrometheus(ctx context.Context, env *check.Env, addr string) (*check.Finding, error) {
	url, code, body, err := anonGET(ctx, env, addr, "/api/v1/status/buildinfo", "http", "https")
	if err != nil || code != http.StatusOK {
		return nil, err
	}
	var info struct {
		Status string `json:"status"`
		Data   struct {
			Version   string `json:"version"`
			GoVersion string `json:"goVersion"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.Status != "success" || info.Data.Version == "" || info.Data.GoVersion == "" {
		return nil, nil
	}
	version := truncate(info.Data.Version, 40)
	sev := check.Medium
	impact := "Anyone here can query every metric and read the config and targets, which map the whole infrastructure; scrape configs sometimes contain credentials."
	var extra []string
	// Flag values only (paths, retention, switches): which write APIs are on.
	base := strings.TrimSuffix(url, "/api/v1/status/buildinfo")
	if code, body, err := httpProbe(ctx, env, base+"/api/v1/status/flags"); err == nil && code == http.StatusOK {
		var flags struct {
			Status string            `json:"status"`
			Data   map[string]string `json:"data"`
		}
		if json.Unmarshal([]byte(body), &flags) == nil && flags.Status == "success" {
			if flags.Data["web.enable-admin-api"] == "true" {
				extra = append(extra, "admin API enabled")
			}
			if flags.Data["web.enable-lifecycle"] == "true" {
				extra = append(extra, "lifecycle API enabled")
			}
		}
	}
	note := ""
	if len(extra) > 0 {
		sev = check.High
		impact += " With the admin or lifecycle API on, anyone can also delete all stored series, write TSDB snapshots, " +
			"or reload and shut down Prometheus, silencing monitoring and alerting."
		note = "; " + strings.Join(extra, ", ")
	}
	return &check.Finding{
		ID:          "network.unauth_services.prometheus",
		Severity:    sev,
		Title:       "Prometheus API answers without authentication",
		Impact:      impact,
		Evidence:    fmt.Sprintf("%s -> 200 without credentials (Prometheus %q%s)", url, version, note),
		Remediation: "Put Prometheus behind an authenticating proxy (or --web.config.file basic auth), keep --web.enable-admin-api and --web.enable-lifecycle off, and restrict network access.",
	}, nil
}

// probeTarget runs every probe in list registered for the target's port,
// in order. Several probes share the common HTTP ports (8080 has six), and
// each may try plain HTTP and then TLS with a 2 × Timeout client. When one
// times out, the service accepts connections but does not answer in time:
// the remaining probes would each wait as long (most of the run budget on a
// single target) and pile requests onto a service that may be struggling,
// so they are skipped.
//
// A service that answers every request just inside the timeout never
// times out, yet seven probes on 8080 would hold its worker for about
// 7 × Timeout, past the 3 × Timeout per round that UnauthServices.Budget
// gives (dial plus probes) and so cancelling probes of other targets.
// Probing of one target is therefore capped at targetProbeBudget; when the
// cap cuts it, the remaining probes are skipped as after a timeout.
func probeTarget(ctx context.Context, env *check.Env, list []probe, t Target) []check.Finding {
	findings, _ := probeTargetSlow(ctx, env, list, t)
	return findings
}

// targetProbeBudget is the time all probes of one target may take
// together: Budget counts a round as one dial (Timeout) plus this.
func targetProbeBudget(env *check.Env) time.Duration {
	return 2 * env.Timeout
}

// probeTargetSlow is probeTarget that also reports whether probing stopped
// early because the target timed out or used up targetProbeBudget.
func probeTargetSlow(ctx context.Context, env *check.Env, list []probe, t Target) (out []check.Finding, slow bool) {
	out, slow, _ = probeTargetSafe(ctx, env, list, t)
	return out, slow
}

// runProbe runs one probe and turns a panic (a parser bug hit by a hostile
// reply) into an error, so that one target cannot make the whole check
// fail and hide what other targets expose.
func runProbe(ctx context.Context, env *check.Env, p probe, addr string) (f *check.Finding, panicked bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			f, panicked, err = nil, true, fmt.Errorf("probe %s panicked: %v", p.name, r)
		}
	}()
	f, err = p.run(ctx, env, addr)
	return f, false, err
}

// probeTargetSafe is probeTargetSlow that also returns the names of probes
// that panicked on this target; probing continues with the next probe.
func probeTargetSafe(ctx context.Context, env *check.Env, list []probe, t Target) (out []check.Finding, slow bool, panicked []string) {
	_, portStr, _ := net.SplitHostPort(t.Addr)
	port, _ := strconv.Atoi(portStr)
	parent := ctx
	if b := targetProbeBudget(env); b > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, b)
		defer cancel()
	}
	for _, p := range list {
		if ctx.Err() != nil {
			break
		}
		if !containsInt(p.ports, port) {
			continue
		}
		f, bad, err := runProbe(ctx, env, p, t.Addr)
		if bad {
			panicked = append(panicked, p.name)
			continue
		}
		if err == nil && f != nil {
			f.Evidence = strings.TrimSpace(f.Evidence + " (target from " + t.Source + ")")
			f.Subject = t.Addr
			out = append(out, *f)
		}
		if isTimeout(err) || ctx.Err() != nil {
			// Only this target's cap, not the check's own deadline.
			slow = parent.Err() == nil
			break
		}
	}
	return out, slow, panicked
}

// isTimeout reports whether err is a network or request timeout.
func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// ProbeByName runs the named protocol probe (e.g. "ollama") against addr,
// whatever its port. Used by tests and tooling outside this package.
func ProbeByName(ctx context.Context, env *check.Env, name, addr string) ([]check.Finding, error) {
	for _, p := range probes {
		if p.name != name {
			continue
		}
		f, err := p.run(ctx, env, addr)
		if f == nil {
			return nil, err
		}
		return []check.Finding{*f}, err
	}
	return nil, fmt.Errorf("unknown probe %q", name)
}
