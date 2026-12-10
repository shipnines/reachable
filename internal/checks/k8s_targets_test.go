package checks

import (
	"context"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

type fakeListAPI struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
	auth  []string
}

// newFakeListAPI serves a SelfSubjectRulesReview with rules and core/v1 lists.
// lists maps a request path (without query) to a status and JSON body.
func newFakeListAPI(t *testing.T, rules string, lists map[string]struct {
	code int
	body string
}) *fakeListAPI {
	t.Helper()
	f := &fakeListAPI{}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.Method+" "+r.URL.Path)
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		if r.Method == http.MethodPost && r.URL.Path == ssrrPath {
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"status":%s}`, rules)
			return
		}
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Query().Get("limit") != "500" {
			t.Errorf("list without limit: %s", r.URL)
		}
		l, ok := lists[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(l.code)
		w.Write([]byte(l.body))
	}))
	t.Cleanup(f.Close)
	return f
}

func fakeListAPIEnv(t *testing.T, srv *fakeListAPI, withCA bool) *check.Env {
	t.Helper()
	env := testEnv(t)
	writeFile(t, env, ServiceAccountDir+"/token", fakeToken+"\n")
	writeFile(t, env, ServiceAccountDir+"/namespace", "shop")
	if withCA {
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		writeFile(t, env, ServiceAccountDir+"/ca.crt", string(ca))
	}
	env.Context = &check.Context{InKubernetes: true, Namespace: "shop", APIServer: strings.TrimPrefix(srv.URL, "https://")}
	return env
}

const svcList = `{"items":[
 {"metadata":{"name":"kubernetes","namespace":"default"},"spec":{"clusterIP":"10.96.0.1","ports":[{"port":443,"protocol":"TCP"}]}},
 {"metadata":{"name":"redis","namespace":"shop"},"spec":{"clusterIP":"10.96.5.5","ports":[{"port":6379,"protocol":"TCP"}]}},
 {"metadata":{"name":"dns","namespace":"kube-system"},"spec":{"clusterIP":"10.96.0.10","ports":[{"port":53,"protocol":"UDP"},{"port":53,"protocol":"TCP"}]}},
 {"metadata":{"name":"headless","namespace":"shop"},"spec":{"clusterIP":"None","ports":[{"port":5432}]}}
]}`

const epList = `{"items":[
 {"metadata":{"name":"redis","namespace":"shop"},"subsets":[{"addresses":[{"ip":"10.244.1.7"},{"ip":"10.244.2.8"}],"ports":[{"port":6379,"protocol":"TCP"}]}]}
]}`

func TestAPITargetsClusterWide(t *testing.T) {
	rules := `{"resourceRules":[{"verbs":["get","list","watch"],"apiGroups":[""],"resources":["services","endpoints"]}]}`
	srv := newFakeListAPI(t, rules, map[string]struct {
		code int
		body string
	}{
		"/api/v1/services":  {200, svcList},
		"/api/v1/endpoints": {200, epList},
	})
	env := fakeListAPIEnv(t, srv, true)
	got, note := APITargets(context.Background(), env)
	if note != "" {
		t.Errorf("note = %q", note)
	}
	var addrs []string
	for _, tg := range got {
		addrs = append(addrs, tg.Addr)
		if !strings.HasPrefix(tg.Source, "k8s api (all namespaces, ") {
			t.Errorf("source = %q", tg.Source)
		}
	}
	want := "10.96.5.5:6379,10.96.0.10:53,10.244.1.7:6379,10.244.2.8:6379"
	if strings.Join(addrs, ",") != want {
		t.Fatalf("targets = %v, want %s", addrs, want)
	}
	for _, a := range srv.auth {
		if a != "Bearer "+fakeToken {
			t.Errorf("unexpected Authorization %q", a)
		}
	}
}

func TestAPITargetsFallsBackToNamespace(t *testing.T) {
	rules := `{"resourceRules":[{"verbs":["list"],"apiGroups":[""],"resources":["services"]}]}`
	srv := newFakeListAPI(t, rules, map[string]struct {
		code int
		body string
	}{
		"/api/v1/namespaces/shop/services": {200, `{"items":[{"metadata":{"name":"pg","namespace":"shop"},"spec":{"clusterIP":"10.96.7.7","ports":[{"port":5432}]}}]}`},
	})
	env := fakeListAPIEnv(t, srv, true)
	got, _ := APITargets(context.Background(), env)
	if len(got) != 1 || got[0].Addr != "10.96.7.7:5432" || got[0].Source != "k8s api (shop, service shop/pg)" {
		t.Fatalf("got %+v", got)
	}
	joined := strings.Join(srv.paths, "\n")
	if !strings.Contains(joined, "GET /api/v1/services") || !strings.Contains(joined, "GET /api/v1/namespaces/shop/services") {
		t.Errorf("paths = %v", srv.paths)
	}
	if strings.Contains(joined, "endpoints") {
		t.Errorf("listed endpoints without permission: %v", srv.paths)
	}
}

func TestAPITargetsNoPermissionNoLists(t *testing.T) {
	rules := `{"resourceRules":[{"verbs":["get"],"apiGroups":[""],"resources":["services"]},{"verbs":["list"],"apiGroups":[""],"resources":["services"],"resourceNames":["one"]}]}`
	srv := newFakeListAPI(t, rules, nil)
	env := fakeListAPIEnv(t, srv, true)
	got, note := APITargets(context.Background(), env)
	if len(got) != 0 || note != "" {
		t.Fatalf("got %v %q", got, note)
	}
	if len(srv.paths) != 1 {
		t.Fatalf("expected only the rules review, got %v", srv.paths)
	}
}

func TestAPITargetsRefusesWithoutCA(t *testing.T) {
	srv := newFakeListAPI(t, `{"resourceRules":[{"verbs":["*"],"apiGroups":["*"],"resources":["*"]}]}`, nil)
	env := fakeListAPIEnv(t, srv, false)
	if got, _ := APITargets(context.Background(), env); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	if len(srv.paths) != 0 {
		t.Fatalf("token sent without CA verification: %v", srv.paths)
	}
}

func TestAPITargetsCapAndListError(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"items":[`)
	for i := 0; i < maxAPITargets+20; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"metadata":{"name":"s%d","namespace":"x"},"spec":{"clusterIP":"10.96.%d.%d","ports":[{"port":80}]}}`, i, i/250, i%250+1)
	}
	b.WriteString("]}")
	rules := `{"resourceRules":[{"verbs":["list"],"apiGroups":["*"],"resources":["*"]}]}`
	srv := newFakeListAPI(t, rules, map[string]struct {
		code int
		body string
	}{
		"/api/v1/services":  {200, b.String()},
		"/api/v1/endpoints": {500, `oops`},
	})
	env := fakeListAPIEnv(t, srv, true)
	got, note := APITargets(context.Background(), env)
	if len(got) != maxAPITargets {
		t.Errorf("got %d targets, want cap %d", len(got), maxAPITargets)
	}
	if !strings.Contains(note, "capped") || !strings.Contains(note, "endpoints: list endpoints: status 500") {
		t.Errorf("note = %q", note)
	}
}

func TestUnauthServicesUsesAPITargets(t *testing.T) {
	redis := fakeLineServer(t, "+PONG\r\n")
	host, port, _ := net.SplitHostPort(redis)
	rules := `{"resourceRules":[{"verbs":["list"],"apiGroups":[""],"resources":["services"]}]}`
	srv := newFakeListAPI(t, rules, map[string]struct {
		code int
		body string
	}{
		"/api/v1/services": {200, `{"items":[{"metadata":{"name":"cache","namespace":"shop"},"spec":{"clusterIP":"10.96.9.9","ports":[{"port":6379}]}}]}`},
	})
	env := fakeListAPIEnv(t, srv, true)
	dial := env.Dial
	env.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		if a == "10.96.9.9:6379" {
			a = net.JoinHostPort(host, port)
		}
		return dial(ctx, network, a)
	}
	fs, err := UnauthServices{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var redisF *check.Finding
	for i := range fs {
		if fs[i].ID == "network.unauth_services.redis" {
			redisF = &fs[i]
		}
	}
	if redisF == nil || !strings.Contains(redisF.Evidence, "k8s api (all namespaces, service shop/cache)") {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestRulesAllow(t *testing.T) {
	r := &RulesReview{ResourceRules: []ResourceRule{
		{Verbs: []string{"*"}, APIGroups: []string{""}, Resources: []string{"endpoints"}},
		{Verbs: []string{"list"}, APIGroups: []string{"apps"}, Resources: []string{"services"}},
	}}
	if !rulesAllow(r, "list", "", "endpoints") {
		t.Error("wildcard verb not honoured")
	}
	if rulesAllow(r, "list", "", "services") {
		t.Error("wrong API group accepted")
	}
	if rulesAllow(nil, "list", "", "services") {
		t.Error("nil review allowed")
	}
}

// Many Services must not crowd out the endpoints (container ports), and a
// list with a continue token is reported as truncated.
func TestAPITargetsEndpointsShareCap(t *testing.T) {
	var svc, ep strings.Builder
	svc.WriteString(`{"metadata":{"continue":"abc"},"items":[`)
	ep.WriteString(`{"items":[`)
	for i := 0; i < maxAPITargets; i++ {
		if i > 0 {
			svc.WriteString(",")
			ep.WriteString(",")
		}
		fmt.Fprintf(&svc, `{"metadata":{"name":"s%d","namespace":"x"},"spec":{"clusterIP":"10.96.%d.%d","ports":[{"port":80}]}}`, i, i/250, i%250+1)
		fmt.Fprintf(&ep, `{"metadata":{"name":"s%d","namespace":"x"},"subsets":[{"addresses":[{"ip":"10.244.%d.%d"}],"ports":[{"port":6379}]}]}`, i, i/250, i%250+1)
	}
	svc.WriteString("]}")
	ep.WriteString("]}")
	rules := `{"resourceRules":[{"verbs":["list"],"apiGroups":[""],"resources":["services","endpoints"]}]}`
	srv := newFakeListAPI(t, rules, map[string]struct {
		code int
		body string
	}{
		"/api/v1/services":  {200, svc.String()},
		"/api/v1/endpoints": {200, ep.String()},
	})
	got, note := APITargets(context.Background(), fakeListAPIEnv(t, srv, true))
	if len(got) != maxAPITargets {
		t.Fatalf("got %d targets, want %d", len(got), maxAPITargets)
	}
	nEp := 0
	for _, tg := range got {
		if strings.HasSuffix(tg.Addr, ":6379") {
			nEp++
		}
	}
	if nEp != maxAPITargets/2 {
		t.Errorf("endpoint targets = %d, want %d", nEp, maxAPITargets/2)
	}
	if !strings.Contains(note, "capped") || !strings.Contains(note, "services: only the first 500 listed") {
		t.Errorf("note = %q", note)
	}
}

// A role that grants only EndpointSlices (Endpoints is deprecated since
// Kubernetes 1.33) still yields the pod addresses and container ports.
func TestAPITargetsEndpointSlices(t *testing.T) {
	const slices = `{"items":[
 {"metadata":{"name":"kubernetes","namespace":"default","labels":{"kubernetes.io/service-name":"kubernetes"}},"addressType":"IPv4","endpoints":[{"addresses":["172.18.0.2"]}],"ports":[{"port":6443,"protocol":"TCP"}]},
 {"metadata":{"name":"redis-abc12","namespace":"shop","labels":{"kubernetes.io/service-name":"redis"}},"addressType":"IPv4","endpoints":[{"addresses":["10.244.1.7"]},{"addresses":["10.244.2.8"]}],"ports":[{"port":6379,"protocol":"TCP"},{"port":53,"protocol":"UDP"}]},
 {"metadata":{"name":"ext-xyz","namespace":"shop"},"addressType":"FQDN","endpoints":[{"addresses":["db.example.com"]}],"ports":[{"port":5432}]},
 {"metadata":{"name":"any-port","namespace":"shop"},"addressType":"IPv4","endpoints":[{"addresses":["10.244.3.3"]}],"ports":[{"port":null}]}
]}`
	rules := `{"resourceRules":[{"verbs":["list"],"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"]}]}`
	srv := newFakeListAPI(t, rules, map[string]struct {
		code int
		body string
	}{
		"/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices": {200, slices},
	})
	got, note := APITargets(context.Background(), fakeListAPIEnv(t, srv, true))
	if note != "" {
		t.Errorf("note = %q", note)
	}
	var addrs []string
	for _, tg := range got {
		addrs = append(addrs, tg.Addr)
		if tg.Source != "k8s api (shop, endpointslice shop/redis)" {
			t.Errorf("source = %q", tg.Source)
		}
	}
	if strings.Join(addrs, ",") != "10.244.1.7:6379,10.244.2.8:6379" {
		t.Fatalf("targets = %v", addrs)
	}
	joined := strings.Join(srv.paths, "\n")
	if !strings.Contains(joined, "GET /apis/discovery.k8s.io/v1/endpointslices") {
		t.Errorf("no cluster-wide attempt first: %v", srv.paths)
	}
	if strings.Contains(joined, "/api/v1/") {
		t.Errorf("listed core resources without permission: %v", srv.paths)
	}
}

// With Endpoints allowed, EndpointSlices are not listed as well (same data).
func TestAPITargetsPrefersEndpoints(t *testing.T) {
	rules := `{"resourceRules":[{"verbs":["list"],"apiGroups":["","discovery.k8s.io"],"resources":["endpoints","endpointslices"]}]}`
	srv := newFakeListAPI(t, rules, map[string]struct {
		code int
		body string
	}{
		"/api/v1/endpoints": {200, epList},
	})
	got, _ := APITargets(context.Background(), fakeListAPIEnv(t, srv, true))
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if strings.Contains(strings.Join(srv.paths, "\n"), "endpointslices") {
		t.Errorf("listed endpointslices too: %v", srv.paths)
	}
}

// A pod failing its readiness probe sits under notReadyAddresses but
// usually still listens; it must be probed like a ready one (the
// EndpointSlice path already includes it).
func TestAPITargetsEndpointsNotReady(t *testing.T) {
	rules := `{"resourceRules":[{"verbs":["list"],"apiGroups":[""],"resources":["endpoints"]}]}`
	srv := newFakeListAPI(t, rules, map[string]struct {
		code int
		body string
	}{
		"/api/v1/endpoints": {200, `{"items":[
 {"metadata":{"name":"redis","namespace":"shop"},"subsets":[{"addresses":[{"ip":"10.244.1.7"}],"notReadyAddresses":[{"ip":"10.244.3.9"}],"ports":[{"port":6379,"protocol":"TCP"}]}]},
 {"metadata":{"name":"mongo","namespace":"shop"},"subsets":[{"notReadyAddresses":[{"ip":"10.244.4.2"}],"ports":[{"port":27017}]}]}
]}`},
	})
	env := fakeListAPIEnv(t, srv, true)
	got, note := APITargets(context.Background(), env)
	if note != "" {
		t.Errorf("note = %q", note)
	}
	var addrs []string
	for _, tg := range got {
		addrs = append(addrs, tg.Addr)
	}
	want := "10.244.1.7:6379,10.244.3.9:6379,10.244.4.2:27017"
	if strings.Join(addrs, ",") != want {
		t.Fatalf("targets = %v, want %s", addrs, want)
	}
}

// An incomplete rules review (webhook authorizer, e.g. GKE IAM grants to a
// Kubernetes ServiceAccount principal) hides what that authorizer allows:
// discovery tries the lists anyway and stays quiet when they are refused.
func TestAPITargetsIncompleteReview(t *testing.T) {
	incomplete := `{"resourceRules":[{"verbs":["create"],"apiGroups":["authorization.k8s.io"],"resources":["selfsubjectrulesreviews"]}],"incomplete":true,"evaluationError":"webhook authorizer does not support user rule resolution"}`
	t.Run("allowed by the webhook", func(t *testing.T) {
		srv := newFakeListAPI(t, incomplete, map[string]struct {
			code int
			body string
		}{
			"/api/v1/services": {200, svcList},
		})
		got, note := APITargets(context.Background(), fakeListAPIEnv(t, srv, true))
		if note != "" {
			t.Errorf("note = %q (a refused list must not be reported)", note)
		}
		var addrs []string
		for _, tg := range got {
			addrs = append(addrs, tg.Addr)
		}
		if want := "10.96.5.5:6379,10.96.0.10:53"; strings.Join(addrs, ",") != want {
			t.Fatalf("targets = %v, want %s", addrs, want)
		}
	})
	t.Run("all refused", func(t *testing.T) {
		srv := newFakeListAPI(t, incomplete, nil)
		got, note := APITargets(context.Background(), fakeListAPIEnv(t, srv, true))
		if len(got) != 0 || note != "" {
			t.Fatalf("got %v %q", got, note)
		}
		// Rules review plus services and endpoints, cluster-wide then in the namespace.
		want := []string{"POST " + ssrrPath, "GET /api/v1/services", "GET /api/v1/namespaces/shop/services", "GET /api/v1/endpoints", "GET /api/v1/namespaces/shop/endpoints"}
		if strings.Join(srv.paths, ",") != strings.Join(want, ",") {
			t.Fatalf("requests = %v, want %v", srv.paths, want)
		}
	})
	t.Run("other failures noted", func(t *testing.T) {
		srv := newFakeListAPI(t, incomplete, map[string]struct {
			code int
			body string
		}{
			"/api/v1/services": {500, `oops`},
		})
		_, note := APITargets(context.Background(), fakeListAPIEnv(t, srv, true))
		if note != "API discovery: services: list services: status 500" {
			t.Fatalf("note = %q", note)
		}
	})
	t.Run("complete review grants nothing", func(t *testing.T) {
		complete := strings.Replace(incomplete, `"incomplete":true`, `"incomplete":false`, 1)
		srv := newFakeListAPI(t, complete, nil)
		if got, note := APITargets(context.Background(), fakeListAPIEnv(t, srv, true)); len(got) != 0 || note != "" || len(srv.paths) != 1 {
			t.Fatalf("got %v %q, requests %v", got, note, srv.paths)
		}
	})
}
