package checks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

// Fuzz targets for every parser of remote data. reachable runs next to
// hostile services: a malformed reply must never panic, loop or allocate
// without bound. `go test` runs the seed corpus; run a target longer with
// e.g. go test ./internal/checks -run '^$' -fuzz FuzzBSONTop -fuzztime 60s

func FuzzBSONTop(f *testing.F) {
	f.Add(bsonDoc("ok", 1.0))
	f.Add(bsonDoc("databases", bsonDoc("0", bsonDoc("name", "admin")), "ok", 1.0))
	f.Add([]byte{5, 0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0x7f, 3, 'a', 0})
	f.Fuzz(func(t *testing.T, doc []byte) {
		_ = bsonTop(doc, func(key string, typ byte, val []byte) {
			_ = bsonOK(typ, val)
			if typ == 0x03 || typ == 0x04 {
				_ = bsonTop(val, func(string, byte, []byte) {})
			}
		})
	})
}

func FuzzKafkaMetadata(f *testing.F) {
	f.Add([]byte{0, 0, 0, 4, 0x52, 0x45, 0x41, 0x43})
	f.Add([]byte{0, 0, 0, 20, 0x52, 0x45, 0x41, 0x43, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 'h', 0, 0, 0x23, 0x84})
	f.Add([]byte{0x7f, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = readKafkaMetadata(bytes.NewReader(data), 0x52454143)
	})
}

func FuzzMountInfoLine(f *testing.F) {
	f.Add("36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue")
	f.Add("112 110 0:31 / /sys/fs/cgroup/memory rw,nosuid - cgroup cgroup rw,memory")
	f.Add(" - ")
	f.Add(`1 2 3 \040\134 /a\011b rw - x y`)
	f.Add("1 2 9:6 /lib/kubelet/pods/a/etc-hosts /etc/hosts rw - xfs d rw\n2 2 9:6 / /host/var ro - xfs d rw\n3 2 9:6 /pods /etc/hosts rw - xfs d rw")
	f.Add("1 2 9:1 /pods/ /etc/hosts rw - ext4 d rw\n2 2 9:1 /var /v rw - ext4 d rw")
	// Whole mount tables also go through root translation and matching
	// (stat only, inside an empty temp root).
	env := &check.Env{Root: f.TempDir(), Getenv: func(string) string { return "" }}
	f.Fuzz(func(t *testing.T, input string) {
		var mounts []MountInfo
		for _, line := range strings.Split(input, "\n") {
			if m, ok := parseMountInfoLine(line); ok {
				_ = m.ReadOnly()
				_ = cgroupControllers(m.SuperOptions)
				mounts = append(mounts, m)
			}
		}
		_ = hostPathFindings(env, mounts)
		_ = kernelInterfaceFindings(mounts, true)
	})
}

func FuzzCQLOpcode(f *testing.F) {
	f.Add([]byte{0x84, 0, 0, 1, cqlOpReady, 0, 0, 0, 0})
	f.Add([]byte{0x84, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = readCQLOpcode(bytes.NewReader(data))
	})
}

func FuzzParseKver(f *testing.F) {
	for _, s := range []string{"6.1.0-18-amd64", "5.15.131", "4.4", "99999999999999999999.1.1", "", "6.x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if v, ok := parseKver(s); ok {
			for _, c := range kernelCVEs {
				_ = kernelAffected(v, c)
			}
			_ = v.String()
		}
	})
}

// FuzzHTTPProbeBodies feeds arbitrary bodies to every HTTP probe that
// parses a reply (JSON, XML markers, status pages) and checks that
// evidence stays one bounded line.
func FuzzHTTPProbeBodies(f *testing.F) {
	for _, s := range []string{`{"models":[]}`, `{"object":"list","data":[{}]}`, `[]`, `{"results":[{"series":[{"values":[[1]]}]}]}`,
		`<ListAllMyBucketsResult><Bucket>`, `{"_links":{"env":{}}}`, `{"http":{},"features":{}}`, "1\n", `{"repositories":null}`,
		`[{"project_id":1}]`, `[{"format":"maven2"}]`, `{"dags":[],"total_entries":0}`, `{"kind":"APIGroup","name":"tekton.dev"}`,
		`{"experiments":[]}`, `{"command_line_options":{}}`, `[{"hostname":"x"}]`, "Statistics Report HAProxy", "ready",
		`{"status":"success","data":{"version":"2.53.0\n\u001b[31m","goVersion":"go1.22"}}`,
		`{"clusterInfo":{"resourceManagerVersion":"3.3.6\n"}}`, `{"action":"ErrorResponse","serverSparkVersion":"3.5\r\n"}`,
		"ACL support disabled", `["_users"]`, `{"responseHeader":{"status":0},"status":{"a":{}}}`,
		`{"value":{"ready":true,"message":"Selenium Grid ready."}}`, `{"refresh-interval":3000,"flink-version":"1.18\n1","features":{"web-submit":true}}`, `{"from":0,"total":2,"sessions":[{"id":1}]}`, `{"successStatus":0,"response":"ACTIVE"}`, `{"successStatus":0,"response":"2.16.0"}`, `{"result":{"labels":{"id":"a","version":"1\n\u001b[31m"},"default_decision":"x"}}`, `{"total":1,"used":0,"queued":0,"pending":0,"browsers":{"c":{}}}`, `{"Browser":"node.js/v20\n\u001b[31m","Protocol-Version":"1.1"}`, `{"Version":"v1.2\n","Database":"","Messages":3,"Unread":1}`,
		`[{"name":"default"}]`, `{"FileStatus":{"type":"DIRECTORY","permission":"755","childrenNum":-1}}`,
		`{"version":"28.0.1\n","modules":[],"memory":{"maxMemory":1}}`,
		`{"commit_sha":"a","tag_name":"2.2\r\n","multi_user":false}`,
		`{"initialized":true,"sealed":false,"version":"1.15.0\n## x"}`, `{"Version":"24.0\n","ApiVersion":"1.43"}`, `{"count":"3"}`,
		`{"ray_version":"2.9"}`, `{"cluster_name":"x","version":{"number":"8\n"}}`,
		`{"id":"a","version":"1.13\n","hostname":"h"}`,
		`{"status":"OK","body":{"principal":"anonymous","ticket":"anonymous"}}`,
		`{"version":"3.7\n0","commit":"c","kafka_cluster_id":"k"}`,
		`{"status":"success","data":{"build_information":{"version":"1\n9"},"flags":{"persistence.interval":"5m","web.enable-admin-api":"true"}}}`,
		`{"rolloutsVersion":"v1.7\r\n"}`, `"3.1\n4"`, `{"status":"success","data":["a"]}`, "no org id",
		`{"system":{"os":"posix\n","python_version":"3.12","embedded_python":false,"comfyui_version":"0.3\r\n1"},"devices":[]}`,
		`{"version":"1","main_version":"1.2\n0","package":"Langflow"}`,
		`{"models":[{"modelName":"a\n","modelUrl":"b"}]}`,
		`{"data":["a"],"total":1,"limit":0,"offset":0,"errors":null}`,
		`{"result":{"collections":[{"name":"a\n"}]},"status":"ok","time":0.1}`,
		`{"data":["/routes","/services","/plugins"]}`,
		`{"classes":[{"class":"A\n","invertedIndexConfig":{}}]}`,
		`[{"id":"a","name":"b\n","metadata":null}]`,
		`[{"name":"a\n","status":"online","defaultCluster":true}]`,
		`{"results":[{"uid":"a\n","createdAt":"x","updatedAt":"y"}],"offset":0,"limit":1,"total":9}`,
		`{"appVersion":"2.0\n\u001b","osPlatform":"linux","buildType":"x","encryptionStrategies":[]}`,
		`{"version":"v1\n","mirrored_hosts":["a"],"alarms":{"normal":1}}`,
		`{"num_cores":8,"memory_capacity":1,"machine_id":"a\n"}`,
		`{"type":"Scheduler\n","id":"x","address":"tcp\n://127.0.0.1:1","n_workers":2}`,
		`{"kind":"KafkaClusterList","data":[{"kind":"KafkaCluster","cluster_id":"a\n"}]}`, `{"compatibilityLevel":"FULL\n"}`,
		`{"Auth":{"Enabled":false},"DefaultNamespace":"a","Version":"2.3\n","namespaces":[{"namespaceInfo":{}}]}`,
		"kube_secret_info{namespace=\"a\n\",secret=\"b\"} 1\nkube_secret_annotations{annotation_kubectl_kubernetes_io_last_applied_configuration=\"{\"} 1\n",
		`{"dagster_webserver_version":"1.9.3\n","dagster_version":"1.9.3","dagster_graphql_version":"1.9.3"}`,
		`["standalone\n","b"]`,
		`{"type":"collection","resourceType":"volume","data":[{"type":"volume","name":"a\n"}]}`, `{"tagNames":["a\n"]}`,
		`{"task-types":["a\n"]}`, `<title>Home - Mongo Express</title><a href="/db/a\n/">`, `{"data":{"versionCli":"1.0\n","userManagement":{"showSetupOnFirstLoad":true}}}`, `[{"id":"a\n","name":"b","attempts":[{}]}]`, `{"about":{"title":"NiFi","version":"1.0\n","uri":"x/nifi-api/"}}`, `{"ExecutorState":{"state":"A_B\n"},"version":1}`, `{"status":"success","data":["a\n"]}`, `{"command":"srvr","error":null,"version":"3.8\n","node_count":1,"server_stats":{}}`, `<h2>Single-node VictoriaMetrics</h2>vmui\n`, `{"name":"triton","version":"2.5\n","extensions":["model_repository"]}`, `{"a\n":[{"name":"a","version":"1","digest":"d","urls":["u"]}]}`, `{"status":"success","data":{"sidecar":[{"name":"a\n","lastCheck":"b"}]}}`, `{"status":"up","details":{"chromium":{"status":"up\n"}}}`, `{"has-user-setup":false,"setup-token":"00000000-0000-0000-0000-000000000000"}`, `[{"leaf":0,"text":"a\n","id":"a","expandable":1,"allowChildren":1}]`, `{"status":"alive","lastHeartbeat":1}`, `<meta id="vscode-workbench-web-configuration" data-settings="a\n">`, "PING\n", `{"kind":"APIVersions","versions":["v1\n"]}`, `phpMyAdmin <div id="pma_navigation">\n`, `{"status":true,"name":"a","version":"1\n","features":{"auth":false,"enable_signup":true}}`, `name="db_type" name="app_name" name="repo_root_path" name="run_user"\n`, `Blackbox Exporter probe?target=\n`, `{"id":"a","version":"9\n","status":"UP","paging":{"total":2},"components":[]}`, `{"ok":true,"connections":[{"conId":"a\n","foldingChar":":","options":{}}]}`, `[{"id":"a\n","type":"standalone","db":0,"foldingChar":":"}]`, `<title>Hubble UI\n</title><div id="app">`, `<title>Kafdrop: a\n</title><h2>Kafka Cluster Overview</h2>`, `{"app":{"version":"1\n","git_sha":""},"features":{"session_lock":false},"current_database":"a","version":"b"}`, `{"logged":false,"roles":[{"resources":["TOPIC_DATA\n"],"actions":["READ"]},"topic/data/read"]}`, `{"distribution":"redpanda","endpointCompatibility":{"endpoints":[{"endpoint":"/a\n","method":"GET"}]}}`, `{"stats":[],"errors":[],"total_rps":0,"fail_ratio":0,"state":"ready","user_count":1}`, `<applications><versions__delta>1</versions__delta><apps__hashcode>a\n</apps__hashcode><application><name>A</name><instance/></application></applications>`, `{"applications":{"versions__delta":"1","apps__hashcode":"","application":[{"name":"a\n","instance":[{}]}]}}`, `{"version":"2\n","standalone_mode":"standalone","auth_enabled":"false"}`, `{"agent":{"name":"a","version":"1\n"},"serf":{"members":"1","health_score":"0"}}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()
		env := testEnv(t)
		addr := strings.TrimPrefix(srv.URL, "http://")
		for _, p := range probes {
			if !fuzzedHTTPProbe(p.name) {
				continue
			}
			fd, _ := p.run(context.Background(), env, addr)
			if fd != nil && (strings.ContainsAny(fd.Evidence, "\n\r") || len(fd.Evidence) > 512) {
				t.Fatalf("%s: evidence %q", p.name, fd.Evidence)
			}
		}
	})
}

func FuzzJSONList(f *testing.F) {
	f.Add(`{"object":"list","data":[{"id":"a","object":"model"}]}`, "data")
	f.Add(`[{"id":"k","name":"python3"}]`, "")
	f.Add(`{"models":[{"name":"a"},{"na`, "models")
	f.Fuzz(func(t *testing.T, body, key string) {
		elems, complete, ok := jsonList(body, key)
		if !ok && (len(elems) != 0 || complete) {
			t.Fatalf("not ok but returned %d elements, complete=%v", len(elems), complete)
		}
		_ = jsonElemsHave(elems, map[string]string{"id": "", "object": "model"})
	})
}

func FuzzJSONNestedList(f *testing.F) {
	f.Add(`{"result":{"collections":[{"name":"a"}]},"status":"ok","time":0.1}`)
	f.Add(`{"status":"ok","result":{"collections":[{"name":"a"},{"na`)
	f.Add(`{"version":"v1","uid":"u","mirrored_hosts":["a"],"mirrored_hosts_status":[{"hostname":"a"},{"ho`)
	f.Fuzz(func(t *testing.T, body string) {
		elems, complete, ok := jsonNestedList(body, []string{"result", "collections"}, func(string, json.RawMessage) {})
		if !ok && (len(elems) != 0 || complete) {
			t.Fatalf("not ok but returned %d elements, complete=%v", len(elems), complete)
		}
		if info, ok := netdataInfo(body); ok && (info.version == "" || info.mirrored < 0) {
			t.Fatalf("accepted without a version: %+v", info)
		}
	})
}

func FuzzZooKeeperReplies(f *testing.F) {
	f.Add(zkFrame(append([]byte{0, 0, 0, 0, 0, 0, 0x0f, 0xa0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0, 0, 0, 16}, make([]byte, 17)...)))
	f.Add([]byte{0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 3})
	f.Add([]byte{0, 0, 0, 16, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 42, 0xff, 0xff, 0xff, 0x9a})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = readZKConnectResponse(bytes.NewReader(data))
		_, _ = readZKGetChildren(bytes.NewReader(data), 1)
	})
}

func FuzzEtcdRangeCount(f *testing.F) {
	f.Add(`{"header":{"cluster_id":"1","revision":"5"},"count":"3"}`)
	f.Add(`{"header":{"cluster_id":"1"}}`)
	f.Add(`{"header":{"cluster_id":"1"},"count":1e400}`)
	f.Add(`{"error":"etcdserver: user name is empty","code":3}`)
	f.Fuzz(func(t *testing.T, body string) {
		if n, ok := etcdRangeCount(body); ok && n < 0 {
			t.Fatalf("negative count %d accepted", n)
		}
	})
}

func FuzzSentinelInfo(f *testing.F) {
	f.Add("$40\r\n# Sentinel\r\nsentinel_masters:1\r\nsentinel_tilt:0\r\n\r\n")
	f.Add("-NOAUTH Authentication required.\r\n")
	f.Add("$-1\r\n")
	f.Add("$99999999999999999999\r\n")
	f.Fuzz(func(t *testing.T, data string) {
		n, _ := readSentinelInfo(bufio.NewReader(strings.NewReader(data)))
		if n < -1 {
			t.Fatalf("count %d", n)
		}
	})
}

func FuzzZKVersion(f *testing.F) {
	f.Add("3.8.4-9316c2a7, built on x")
	f.Add("1234567890123456789")
	f.Fuzz(func(t *testing.T, s string) {
		v := zkVersion(s)
		if len(v) > 16 || strings.ContainsAny(v, "-\n ") {
			t.Fatalf("zkVersion(%q) = %q", s, v)
		}
	})
}

// fuzzedHTTPProbe lists the HTTP probes FuzzHTTPProbeBodies drives with
// arbitrary bodies. TestFuzzCoversHTTPProbes fails when a probe that sends
// HTTP requests is missing here, so new probes cannot skip the fuzzer.
func fuzzedHTTPProbe(name string) bool {
	switch name {
	case "kubelet-healthz", "kubelet-readonly": // plain HTTP; the kubelet API (10250) needs TLS and stays out
		return true
	case "qdrant", "dkron", "nacos", "eureka", "locust", "redpanda-console", "akhq", "pgweb", "kiali", "kafdrop", "hubble-ui", "ignite", "redis-commander", "artifactory", "opa", "sonarqube", "selenoid", "blackbox-exporter", "devtools", "gitea-install", "mailpit", "open-webui", "phpmyadmin", "kube-api-http", "pgadmin", "alloy", "vscode-server", "graphite", "metabase", "thanos-query", "victoriametrics", "vmselect", "vmagent", "mimir", "kong-admin", "weaviate", "chroma", "kafka-ui", "meilisearch", "redisinsight", "netdata", "cadvisor", "dask", "kafka-rest", "schema-registry", "temporal-ui", "kube-state-metrics", "dagster", "pulsar-admin", "longhorn", "tempo", "flower", "mongo-express", "n8n", "spark-ui", "nifi", "cruise-control", "zookeeper-admin", "triton", "chartmuseum", "gotenberg":
		return true
	case "ollama", "openai-api", "jupyter", "mlflow", "s3", "clickhouse", "influxdb", "envoy-admin", "istiod-debug",
		"traefik-api", "haproxy-stats", "spring-actuator", "linkerd-admin", "docker-registry", "harbor", "nexus",
		"airflow", "tekton-dashboard", "grafana", "jenkins", "kibana", "argocd", "k8s-dashboard", "prometheus",
		"yarn", "spark-rest", "nomad", "couchdb", "solr", "selenium-grid", "flink", "livy", "alertmanager", "webhdfs", "druid", "kubeflow-pipelines",
		"vault", "consul", "docker-api", "elasticsearch", "etcd", "rabbitmq", "ray", "argo-workflows", "node-exporter", "runtime-metrics", "weave-scope", "zeppelin", "kafka-connect", "pushgateway", "argo-rollouts", "prefect", "loki", "comfyui", "langflow", "torchserve", "portainer", "ttyd", "jaeger", "zipkin":
		return true
	}
	return false
}

// TestFuzzCoversHTTPProbes runs every probe against a plain-HTTP server
// that answers anything with {} and requires each probe that sent a
// request to be on the fuzz list.
func TestFuzzCoversHTTPProbes(t *testing.T) {
	var (
		mu   sync.Mutex
		hits int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	env := testEnv(t)
	env.Timeout = 300 * time.Millisecond
	addr := strings.TrimPrefix(srv.URL, "http://")
	seen := 0
	for _, p := range probes {
		mu.Lock()
		hits = 0
		mu.Unlock()
		_, _ = p.run(context.Background(), env, addr)
		mu.Lock()
		n := hits
		mu.Unlock()
		if n == 0 {
			continue
		}
		seen++
		if !fuzzedHTTPProbe(p.name) {
			t.Errorf("%s sends HTTP requests but is not in fuzzedHTTPProbe (FuzzHTTPProbeBodies never feeds it hostile bodies)", p.name)
		}
	}
	if seen < 40 {
		t.Errorf("only %d probes sent HTTP requests; the test server is not reaching them", seen)
	}
}

// FuzzEurekaRegistry: the streaming XML/JSON decoders must never panic, and
// counts are only reported for a reply that carries Eureka's markers.
func FuzzEurekaRegistry(f *testing.F) {
	f.Add(`<applications><versions__delta>1</versions__delta><apps__hashcode>UP_1_</apps__hashcode><application><name>A</name><instance/></application></applications>`)
	f.Add(`{"applications":{"versions__delta":"1","apps__hashcode":"UP_1_","application":{"name":"A","instance":{}}}}`)
	f.Add(`{"applications":{"versions__delta":"1","apps__hashcode":"","application":[{"name":"a","instance":[{},{}]}]}}`)
	f.Add(`<applications><versions__delta>1</versions__delta><apps__hashcode>x</apps__hashcode><application><name>A</name><instance><a>`)
	f.Fuzz(func(t *testing.T, body string) {
		apps, inst, _, ok := eurekaRegistry(body)
		if !ok && (apps != 0 || inst != 0) {
			t.Fatalf("counts without ok: %d %d", apps, inst)
		}
		if ok && !strings.Contains(body, "apps__hashcode") {
			t.Fatalf("accepted without apps__hashcode: %q", body)
		}
	})
}

// FuzzLocustStats: the streaming decoder must never panic, and a state is
// only returned when it is one of Locust's runner states ("" only for a
// reply cut before state).
func FuzzLocustStats(f *testing.F) {
	f.Add(`{"errors":[],"fail_ratio":0,"state":"ready","stats":[],"total_rps":0,"user_count":0}`)
	f.Add(`{"errors":[{}],"fail_ratio":0.5,"state":"running","stats":[{"name":"a"},`)
	f.Add(`{"stats":[],"errors":[],"total_rps":0,"fail_ratio":0,"state":"stopped","user_count":1}`)
	f.Fuzz(func(t *testing.T, body string) {
		state, complete, ok := parseLocustStats(body)
		if ok && state == "" && complete {
			t.Fatal("complete reply accepted without a state")
		}
		if ok && state != "" && !isLocustState(state) {
			t.Fatalf("accepted state %q", state)
		}
	})
}
