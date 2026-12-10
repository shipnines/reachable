package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shipnines/reachable/internal/check"
)

const fakeToken = "eyJhbGciOiJSUzI1NiJ9.fake-token-value.sig"

type ssrrServer struct {
	*httptest.Server
	mu       sync.Mutex
	gotAuth  string
	gotNS    string
	gotKind  string
	requests int
}

func newSSRRServer(t *testing.T, status int, rules string) *ssrrServer {
	t.Helper()
	s := &ssrrServer{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.requests++
		if r.Method != http.MethodPost || r.URL.Path != ssrrPath {
			http.NotFound(w, r)
			return
		}
		s.gotAuth = r.Header.Get("Authorization")
		var body struct {
			Kind string `json:"kind"`
			Spec struct {
				Namespace string `json:"namespace"`
			} `json:"spec"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		s.gotKind, s.gotNS = body.Kind, body.Spec.Namespace
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"kind":"SelfSubjectRulesReview","status":`+rules+`}`)
	}))
	t.Cleanup(s.Close)
	return s
}

// rbacEnv wires an Env to the fake API server with a mounted SA dir.
func rbacEnv(t *testing.T, srv *ssrrServer, withCA bool) *check.Env {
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

func TestRBACDangerousRules(t *testing.T) {
	rules := `{"resourceRules":[
		{"verbs":["create"],"apiGroups":["authorization.k8s.io"],"resources":["selfsubjectaccessreviews","selfsubjectrulesreviews"]},
		{"verbs":["get","list"],"apiGroups":[""],"resources":["secrets"]},
		{"verbs":["create"],"apiGroups":[""],"resources":["pods","pods/exec"]},
		{"verbs":["get"],"apiGroups":[""],"resources":["nodes/proxy"]},
		{"verbs":["impersonate"],"apiGroups":[""],"resources":["serviceaccounts"]},
		{"verbs":["bind","escalate"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"]},
		{"verbs":["create"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["rolebindings"]},
		{"verbs":["list"],"apiGroups":[""],"resources":["configmaps"]}
	],"incomplete":false}`
	srv := newSSRRServer(t, http.StatusCreated, rules)
	env := rbacEnv(t, srv, true)

	fs, err := RBAC{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]check.Severity{
		"k8s.rbac.secrets_read":        check.High,
		"k8s.rbac.pods_create":         check.Critical,
		"k8s.rbac.pods_exec":           check.Critical,
		"k8s.rbac.nodes_proxy":         check.Critical,
		"k8s.rbac.impersonate":         check.Critical,
		"k8s.rbac.bind":                check.Critical,
		"k8s.rbac.escalate":            check.Critical,
		"k8s.rbac.rolebindings_create": check.Critical,
		"k8s.rbac.configmaps_list":     check.Low,
	}
	got := map[string]check.Severity{}
	for _, f := range fs {
		got[f.ID] = f.Severity
		if strings.Contains(f.Evidence+f.Title+f.Impact, "fake-token") {
			t.Fatalf("token leaked into finding %s", f.ID)
		}
		if f.Title == "" || f.Impact == "" || f.Remediation == "" || f.Evidence == "" {
			t.Errorf("finding %s has empty fields", f.ID)
		}
	}
	for id, sev := range want {
		if g, ok := got[id]; !ok {
			t.Errorf("missing %s in %v", id, findingIDs(fs))
		} else if g != sev {
			t.Errorf("%s: severity %v, want %v", id, g, sev)
		}
	}
	for _, id := range []string{"k8s.rbac.wildcard", "k8s.rbac.pods_attach"} {
		if hasFinding(fs, id) {
			t.Errorf("unexpected %s", id)
		}
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.gotAuth != "Bearer "+fakeToken {
		t.Errorf("Authorization header = %q", srv.gotAuth)
	}
	if srv.gotKind != "SelfSubjectRulesReview" || srv.gotNS != "shop" {
		t.Errorf("request kind=%q ns=%q", srv.gotKind, srv.gotNS)
	}
	if srv.requests != 1 {
		t.Errorf("requests = %d, want exactly 1", srv.requests)
	}
}

func TestRBACWildcardAndSubresourcePatterns(t *testing.T) {
	rules := `{"resourceRules":[
		{"verbs":["*"],"apiGroups":["*"],"resources":["*"]}
	]}`
	srv := newSSRRServer(t, http.StatusCreated, rules)
	fs, err := RBAC{}.Run(context.Background(), rbacEnv(t, srv, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"k8s.rbac.wildcard", "k8s.rbac.secrets_read", "k8s.rbac.pods_exec", "k8s.rbac.pods_attach", "k8s.rbac.nodes_proxy", "k8s.rbac.bind", "k8s.rbac.workloads_create"} {
		if !hasFinding(fs, id) {
			t.Errorf("cluster-admin style rule: missing %s", id)
		}
	}
}

// Creating or patching a workload controller is pod creation by proxy; the
// API group must match per resource (deployments are apps, jobs are batch).
func TestRBACWorkloadControllers(t *testing.T) {
	cases := []struct {
		name string
		rule string
		want bool
	}{
		{"create deployments", `{"verbs":["create"],"apiGroups":["apps"],"resources":["deployments"]}`, true},
		{"patch daemonsets", `{"verbs":["patch"],"apiGroups":["apps"],"resources":["daemonsets"]}`, true},
		{"create cronjobs", `{"verbs":["create"],"apiGroups":["batch"],"resources":["cronjobs"]}`, true},
		{"update rc core", `{"verbs":["update"],"apiGroups":[""],"resources":["replicationcontrollers"]}`, true},
		{"any group jobs", `{"verbs":["create"],"apiGroups":["*"],"resources":["jobs"]}`, true},
		{"wrong group", `{"verbs":["create"],"apiGroups":["batch"],"resources":["deployments"]}`, false},
		{"read only", `{"verbs":["get","list","watch"],"apiGroups":["apps"],"resources":["deployments"]}`, false},
		{"scale subresource", `{"verbs":["patch"],"apiGroups":["apps"],"resources":["deployments/scale"]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			if got := hasFinding(fs, "k8s.rbac.workloads_create"); got != tc.want {
				t.Fatalf("workloads_create = %v, want %v (%v)", got, tc.want, findingIDs(fs))
			}
			if tc.want && hasFinding(fs, "k8s.rbac.pods_create") {
				t.Error("controller rule must not be reported as pods_create")
			}
		})
	}
}

func mustRules(t *testing.T, rules ...string) []ResourceRule {
	t.Helper()
	var out []ResourceRule
	if err := json.Unmarshal([]byte("["+strings.Join(rules, ",")+"]"), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestResourceMatches(t *testing.T) {
	cases := []struct {
		rule []string
		want string
		ok   bool
	}{
		{[]string{"pods"}, "pods", true},
		{[]string{"pods"}, "pods/exec", false},
		{[]string{"pods/*"}, "pods/exec", true},
		{[]string{"*/exec"}, "pods/exec", true},
		{[]string{"*"}, "nodes/proxy", true},
		{[]string{"pods/log"}, "pods/exec", false},
		{[]string{"secrets"}, "configmaps", false},
	}
	for _, c := range cases {
		if got := resourceMatches(c.rule, c.want); got != c.ok {
			t.Errorf("resourceMatches(%v, %q) = %v, want %v", c.rule, c.want, got, c.ok)
		}
	}
}

func TestRBACResourceNamesDowngrade(t *testing.T) {
	rules := `{"resourceRules":[
		{"verbs":["get"],"apiGroups":[""],"resources":["secrets"],"resourceNames":["app-tls"]}
	],"incomplete":true,"evaluationError":"webhook authorizer does not support listing"}`
	srv := newSSRRServer(t, http.StatusCreated, rules)
	fs, err := RBAC{}.Run(context.Background(), rbacEnv(t, srv, true))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != "k8s.rbac.secrets_read" {
		t.Fatalf("got %v", findingIDs(fs))
	}
	if fs[0].Severity != check.Medium {
		t.Errorf("severity %v, want medium for named secrets", fs[0].Severity)
	}
	if !strings.Contains(fs[0].Evidence, "app-tls") || !strings.Contains(fs[0].Evidence, "incomplete") {
		t.Errorf("evidence %q", fs[0].Evidence)
	}
}

func TestRBACMinimalPermissions(t *testing.T) {
	rules := `{"resourceRules":[
		{"verbs":["create"],"apiGroups":["authorization.k8s.io"],"resources":["selfsubjectaccessreviews","selfsubjectrulesreviews"]},
		{"verbs":["get","list"],"apiGroups":[""],"resources":["pods","services"]},
		{"verbs":["get"],"apiGroups":["apps"],"resources":["secrets"]}
	]}`
	srv := newSSRRServer(t, http.StatusCreated, rules)
	fs, err := RBAC{}.Run(context.Background(), rbacEnv(t, srv, true))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("expected no findings, got %v", findingIDs(fs))
	}
}

func TestRBACRefusesWithoutCA(t *testing.T) {
	srv := newSSRRServer(t, http.StatusCreated, `{}`)
	_, err := RBAC{}.Run(context.Background(), rbacEnv(t, srv, false))
	var skip *check.SkipError
	if !errors.As(err, &skip) {
		t.Fatalf("want skip, got %v", err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.requests != 0 {
		t.Fatal("token must not be sent without a CA")
	}
}

func TestRBACRejectsUntrustedServer(t *testing.T) {
	srv := newSSRRServer(t, http.StatusCreated, `{}`)
	env := rbacEnv(t, srv, false)
	writeFile(t, env, ServiceAccountDir+"/ca.crt", unrelatedCA(t))

	_, err := RBAC{}.Run(context.Background(), env)
	var skip *check.SkipError
	if !errors.As(err, &skip) {
		t.Fatalf("want skip on TLS failure, got %v", err)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.gotAuth != "" {
		t.Fatal("token reached a server with an untrusted certificate")
	}
}

// unrelatedCA returns a freshly generated self-signed CA certificate in PEM.
func unrelatedCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unrelated-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestRBACStatusHandling(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		srv := newSSRRServer(t, code, `{}`)
		_, err := RBAC{}.Run(context.Background(), rbacEnv(t, srv, true))
		var skip *check.SkipError
		if !errors.As(err, &skip) {
			t.Errorf("status %d: want skip, got %v", code, err)
		}
	}
	srv := newSSRRServer(t, http.StatusInternalServerError, `{}`)
	if _, err := (RBAC{}).Run(context.Background(), rbacEnv(t, srv, true)); err == nil {
		t.Error("status 500: want error")
	}
}

func TestRBACSkips(t *testing.T) {
	env := testEnv(t)
	_, err := RBAC{}.Run(context.Background(), env)
	var skip *check.SkipError
	if !errors.As(err, &skip) {
		t.Fatalf("no token: want skip, got %v", err)
	}

	srv := newSSRRServer(t, http.StatusCreated, `{}`)
	env = rbacEnv(t, srv, true)
	env.NoNetwork = true
	if _, err := (RBAC{}).Run(context.Background(), env); !errors.As(err, &skip) {
		t.Fatalf("no network: want skip, got %v", err)
	}
	env = rbacEnv(t, srv, true)
	env.Context.APIServer = ""
	if _, err := (RBAC{}).Run(context.Background(), env); !errors.As(err, &skip) {
		t.Fatalf("no API server: want skip, got %v", err)
	}
}

func TestRBACTokenEphemeralWebhooks(t *testing.T) {
	cases := []struct {
		name string
		rule string
		want string // finding ID, "" for none of the three
		sev  check.Severity
	}{
		{"mint tokens", `{"verbs":["create"],"apiGroups":[""],"resources":["serviceaccounts/token"]}`, "k8s.rbac.serviceaccount_token", check.Critical},
		{"mint tokens named", `{"verbs":["create"],"apiGroups":[""],"resources":["serviceaccounts/token"],"resourceNames":["builder"]}`, "k8s.rbac.serviceaccount_token", check.Medium},
		{"mint via subresource wildcard", `{"verbs":["create"],"apiGroups":[""],"resources":["serviceaccounts/*"]}`, "k8s.rbac.serviceaccount_token", check.Critical},
		{"read serviceaccounts", `{"verbs":["get","list"],"apiGroups":[""],"resources":["serviceaccounts"]}`, "", 0},
		{"patch ephemeral", `{"verbs":["patch"],"apiGroups":[""],"resources":["pods/ephemeralcontainers"]}`, "k8s.rbac.ephemeral_containers", check.Critical},
		{"get ephemeral", `{"verbs":["get"],"apiGroups":[""],"resources":["pods/ephemeralcontainers"]}`, "", 0},
		{"mutating webhook", `{"verbs":["create"],"apiGroups":["admissionregistration.k8s.io"],"resources":["mutatingwebhookconfigurations"]}`, "k8s.rbac.admission_webhooks", check.Critical},
		{"validating webhook patch", `{"verbs":["patch"],"apiGroups":["admissionregistration.k8s.io"],"resources":["validatingwebhookconfigurations"]}`, "k8s.rbac.admission_webhooks", check.Critical},
		{"webhook wrong group", `{"verbs":["create"],"apiGroups":[""],"resources":["mutatingwebhookconfigurations"]}`, "", 0},
		{"webhook read", `{"verbs":["list","watch"],"apiGroups":["admissionregistration.k8s.io"],"resources":["mutatingwebhookconfigurations"]}`, "", 0},
	}
	ids := []string{"k8s.rbac.serviceaccount_token", "k8s.rbac.ephemeral_containers", "k8s.rbac.admission_webhooks"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			for _, id := range ids {
				if got := hasFinding(fs, id); got != (id == tc.want) {
					t.Fatalf("%s = %v, want %v (%v)", id, got, id == tc.want, findingIDs(fs))
				}
			}
			for _, f := range fs {
				if f.ID == tc.want && f.Severity != tc.sev {
					t.Fatalf("%s severity %v, want %v", f.ID, f.Severity, tc.sev)
				}
			}
		})
	}
}

func TestRBACPodModifyAndPortForward(t *testing.T) {
	cases := []struct {
		name string
		rule string
		want string // finding ID, "" for neither
		sev  check.Severity
	}{
		{"patch pods", `{"verbs":["patch"],"apiGroups":[""],"resources":["pods"]}`, "k8s.rbac.pods_modify", check.Critical},
		{"update pods", `{"verbs":["update"],"apiGroups":[""],"resources":["pods"]}`, "k8s.rbac.pods_modify", check.Critical},
		{"patch named pod", `{"verbs":["patch"],"apiGroups":[""],"resources":["pods"],"resourceNames":["leader"]}`, "k8s.rbac.pods_modify", check.Medium},
		{"patch pods/status only", `{"verbs":["patch"],"apiGroups":[""],"resources":["pods/status"]}`, "", 0},
		{"read pods", `{"verbs":["get","list","watch"],"apiGroups":[""],"resources":["pods"]}`, "", 0},
		{"patch pods wrong group", `{"verbs":["patch"],"apiGroups":["apps"],"resources":["pods"]}`, "", 0},
		{"port-forward create", `{"verbs":["create"],"apiGroups":[""],"resources":["pods/portforward"]}`, "k8s.rbac.pods_portforward", check.High},
		{"port-forward get", `{"verbs":["get"],"apiGroups":[""],"resources":["pods/portforward"]}`, "k8s.rbac.pods_portforward", check.High},
		{"port-forward via */portforward", `{"verbs":["create"],"apiGroups":[""],"resources":["*/portforward"]}`, "k8s.rbac.pods_portforward", check.High},
		{"port-forward named", `{"verbs":["create"],"apiGroups":[""],"resources":["pods/portforward"],"resourceNames":["db-0"]}`, "k8s.rbac.pods_portforward", check.Medium},
	}
	ids := []string{"k8s.rbac.pods_modify", "k8s.rbac.pods_portforward"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			for _, id := range ids {
				if got := hasFinding(fs, id); got != (id == tc.want) {
					t.Fatalf("%s = %v, want %v (%v)", id, got, id == tc.want, findingIDs(fs))
				}
			}
			for _, f := range fs {
				if f.ID == tc.want && f.Severity != tc.sev {
					t.Fatalf("%s severity %v, want %v", f.ID, f.Severity, tc.sev)
				}
			}
		})
	}
}

// TestRBACWildcardScope: a wildcard is rated by what it covers. `*` verbs on
// leases (leader election) or events were reported critical "takeover"
// before; they are hygiene. `*` on secrets is token minting (create + get),
// `*` on `*` is critical.
func TestRBACWildcardScope(t *testing.T) {
	cases := []struct {
		name string
		rule string
		sev  check.Severity
	}{
		{"leases all verbs", `{"verbs":["*"],"apiGroups":["coordination.k8s.io"],"resources":["leases"]}`, check.Low},
		{"events all verbs", `{"verbs":["*"],"apiGroups":[""],"resources":["events"]}`, check.Low},
		{"all resources of a CRD group", `{"verbs":["get","list","watch"],"apiGroups":["monitoring.coreos.com"],"resources":["*"]}`, check.Low},
		{"configmaps all verbs", `{"verbs":["*"],"apiGroups":[""],"resources":["configmaps"]}`, check.Low},
		{"secrets all verbs (create + get mints tokens)", `{"verbs":["*"],"apiGroups":[""],"resources":["secrets"]}`, check.Critical},
		{"named secret all verbs", `{"verbs":["*"],"apiGroups":[""],"resources":["secrets"],"resourceNames":["app-tls"]}`, check.Medium},
		{"pods all verbs", `{"verbs":["*"],"apiGroups":[""],"resources":["pods"]}`, check.Critical},
		{"core list everything", `{"verbs":["list","watch"],"apiGroups":[""],"resources":["*"]}`, check.High},
		{"core get everything (get on pods/exec execs over websockets)", `{"verbs":["get"],"apiGroups":[""],"resources":["*"]}`, check.Critical},
		{"cluster admin", `{"verbs":["*"],"apiGroups":["*"],"resources":["*"]}`, check.Critical},
		{"apps all resources create", `{"verbs":["create"],"apiGroups":["apps"],"resources":["*"]}`, check.Critical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			var w *check.Finding
			for i := range fs {
				if fs[i].ID == "k8s.rbac.wildcard" {
					w = &fs[i]
				}
			}
			if w == nil {
				t.Fatalf("no wildcard finding: %v", findingIDs(fs))
			}
			if w.Severity != tc.sev {
				t.Fatalf("severity %v, want %v", w.Severity, tc.sev)
			}
			if scoped := w.Impact == wildcardScopedImpact; scoped != (tc.sev < check.Critical) {
				t.Fatalf("impact %q for severity %v", w.Impact, w.Severity)
			}
		})
	}
}

// Approving a CSR needs two permissions: update/patch on the approval
// subresource and approve on the signer. Either alone is not enough.
func TestRBACCSRApprove(t *testing.T) {
	const approval = `{"verbs":["update"],"apiGroups":["certificates.k8s.io"],"resources":["certificatesigningrequests/approval"]}`
	const signers = `{"verbs":["approve"],"apiGroups":["certificates.k8s.io"],"resources":["signers"]}`
	const namedSigner = `{"verbs":["approve"],"apiGroups":["certificates.k8s.io"],"resources":["signers"],"resourceNames":["example.com/serving"]}`
	cases := []struct {
		name  string
		rules []string
		want  bool
		sev   check.Severity
	}{
		{"both", []string{approval, signers}, true, check.Critical},
		{"approval only", []string{approval}, false, 0},
		{"signers only", []string{signers}, false, 0},
		{"named signer", []string{approval, namedSigner}, true, check.Medium},
		{"group wildcard", []string{`{"verbs":["*"],"apiGroups":["certificates.k8s.io"],"resources":["*"]}`}, true, check.Critical},
		{"wrong group", []string{`{"verbs":["update"],"apiGroups":[""],"resources":["certificatesigningrequests/approval"]}`, signers}, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rules...)})
			var got *check.Finding
			for i := range fs {
				if fs[i].ID == "k8s.rbac.csr_approve" {
					got = &fs[i]
				}
			}
			if (got != nil) != tc.want {
				t.Fatalf("csr_approve = %v, want %v (%v)", got != nil, tc.want, findingIDs(fs))
			}
			if got != nil {
				if got.Severity != tc.sev {
					t.Fatalf("severity %v, want %v", got.Severity, tc.sev)
				}
				if tc.name == "both" && (!strings.Contains(got.Evidence, "[signers]") || !strings.Contains(got.Evidence, "[certificatesigningrequests/approval]")) {
					t.Fatalf("evidence must show both rules: %q", got.Evidence)
				}
			}
		})
	}
	// A wildcard on the approval subresource alone is not rated by
	// csr_approve.
	fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, `{"verbs":["*"],"apiGroups":["certificates.k8s.io"],"resources":["certificatesigningrequests/approval"]}`)})
	for _, f := range fs {
		if f.ID == "k8s.rbac.wildcard" && f.Severity != check.Low {
			t.Fatalf("wildcard on approval alone: %v", f.Severity)
		}
	}
}

// create + read on secrets is token minting for any ServiceAccount in
// scope (service-account-token Secrets); either alone is not.
func TestRBACSecretTokenMint(t *testing.T) {
	const create = `{"verbs":["create"],"apiGroups":[""],"resources":["secrets"]}`
	const read = `{"verbs":["get"],"apiGroups":[""],"resources":["secrets"]}`
	const readNamed = `{"verbs":["get"],"apiGroups":[""],"resources":["secrets"],"resourceNames":["app-config"]}`
	cases := []struct {
		name  string
		rules []string
		want  bool
		sev   check.Severity
	}{
		{"create and get", []string{create, read}, true, check.Critical},
		{"one rule", []string{`{"verbs":["create","list"],"apiGroups":[""],"resources":["secrets"]}`}, true, check.Critical},
		{"create only", []string{create}, false, 0},
		{"read only", []string{read}, false, 0},
		{"read named", []string{create, readNamed}, true, check.Medium},
		// create cannot be limited by name: a named create rule grants nothing.
		{"create named", []string{`{"verbs":["create"],"apiGroups":[""],"resources":["secrets"],"resourceNames":["app-config"]}`, read}, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rules...)})
			var got *check.Finding
			for i := range fs {
				if fs[i].ID == "k8s.rbac.secret_token_mint" {
					got = &fs[i]
				}
			}
			if (got != nil) != tc.want {
				t.Fatalf("secret_token_mint = %v, want %v (%v)", got != nil, tc.want, findingIDs(fs))
			}
			if got != nil && got.Severity != tc.sev {
				t.Fatalf("severity %v, want %v", got.Severity, tc.sev)
			}
		})
	}
}

// RBAC cannot restrict create by resourceNames, so such a rule grants no
// create at all; subresource creates on a named parent do honour it.
func TestRBACNamedCreateGrantsNothing(t *testing.T) {
	cases := []struct {
		name, rule, id string
		want           bool
		sev            check.Severity
	}{
		{"create pod named", `{"verbs":["create"],"apiGroups":[""],"resources":["pods"],"resourceNames":["x"]}`, "k8s.rbac.pods_create", false, 0},
		{"create rolebinding named", `{"verbs":["create"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["rolebindings"],"resourceNames":["x"]}`, "k8s.rbac.rolebindings_create", false, 0},
		{"create deployment named", `{"verbs":["create"],"apiGroups":["apps"],"resources":["deployments"],"resourceNames":["x"]}`, "k8s.rbac.workloads_create", false, 0},
		{"create and patch deployment named", `{"verbs":["create","patch"],"apiGroups":["apps"],"resources":["deployments"],"resourceNames":["x"]}`, "k8s.rbac.workloads_create", true, check.Medium},
		{"all verbs on named rolebinding", `{"verbs":["*"],"apiGroups":["rbac.authorization.k8s.io"],"resources":["rolebindings"],"resourceNames":["x"]}`, "k8s.rbac.rolebindings_create", true, check.Medium},
		{"exec named pod", `{"verbs":["create"],"apiGroups":[""],"resources":["pods/exec"],"resourceNames":["x"]}`, "k8s.rbac.pods_exec", true, check.Medium},
		{"create pod unnamed", `{"verbs":["create"],"apiGroups":[""],"resources":["pods"]}`, "k8s.rbac.pods_create", true, check.Critical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			var got *check.Finding
			for i := range fs {
				if fs[i].ID == tc.id {
					got = &fs[i]
				}
			}
			if (got != nil) != tc.want {
				t.Fatalf("%s = %v, want %v (%v)", tc.id, got != nil, tc.want, findingIDs(fs))
			}
			if got != nil && got.Severity != tc.sev {
				t.Fatalf("severity %v, want %v", got.Severity, tc.sev)
			}
		})
	}
}

// A mutating admission policy needs a binding to take effect: both writes
// are required, and a named create grants nothing.
func TestRBACMutatingAdmissionPolicies(t *testing.T) {
	const policy = `{"verbs":["create"],"apiGroups":["admissionregistration.k8s.io"],"resources":["mutatingadmissionpolicies"]}`
	const binding = `{"verbs":["create"],"apiGroups":["admissionregistration.k8s.io"],"resources":["mutatingadmissionpolicybindings"]}`
	cases := []struct {
		name  string
		rules []string
		want  bool
	}{
		{"policy and binding", []string{policy, binding}, true},
		{"one rule", []string{`{"verbs":["create","patch"],"apiGroups":["admissionregistration.k8s.io"],"resources":["mutatingadmissionpolicies","mutatingadmissionpolicybindings"]}`}, true},
		{"patch both", []string{`{"verbs":["patch"],"apiGroups":["admissionregistration.k8s.io"],"resources":["mutatingadmissionpolicies","mutatingadmissionpolicybindings"]}`}, true},
		{"policy only", []string{policy}, false},
		{"binding only", []string{binding}, false},
		{"read only", []string{`{"verbs":["get","list"],"apiGroups":["admissionregistration.k8s.io"],"resources":["mutatingadmissionpolicies","mutatingadmissionpolicybindings"]}`}, false},
		{"validating policies", []string{`{"verbs":["create"],"apiGroups":["admissionregistration.k8s.io"],"resources":["validatingadmissionpolicies","validatingadmissionpolicybindings"]}`}, false},
		{"wrong group", []string{`{"verbs":["create"],"apiGroups":[""],"resources":["mutatingadmissionpolicies","mutatingadmissionpolicybindings"]}`}, false},
		{"named create", []string{`{"verbs":["create"],"apiGroups":["admissionregistration.k8s.io"],"resources":["mutatingadmissionpolicies"],"resourceNames":["x"]}`, binding}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rules...)})
			var got *check.Finding
			for i := range fs {
				if fs[i].ID == "k8s.rbac.admission_policies" {
					got = &fs[i]
				}
			}
			if (got != nil) != tc.want {
				t.Fatalf("admission_policies = %v, want %v (%v)", got != nil, tc.want, findingIDs(fs))
			}
			if got != nil && got.Severity != check.Critical {
				t.Fatalf("severity %v", got.Severity)
			}
		})
	}
}

// The API client carries the ServiceAccount token. Go forwards the
// Authorization header on a redirect to the same host name on another
// port, so a redirect must never be followed: the token would reach
// whatever listens there.
func TestAPIClientDoesNotFollowRedirects(t *testing.T) {
	var leaked sync.Map
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked.Store("auth", r.Header.Get("Authorization"))
	}))
	defer other.Close()
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+ssrrPath, http.StatusTemporaryRedirect)
	}))
	defer api.Close()
	pool := x509.NewCertPool()
	pool.AddCert(api.Certificate())
	pool.AddCert(other.Certificate())

	env := testEnv(t)
	env.Timeout = time.Second
	req, _ := http.NewRequest(http.MethodPost, api.URL+ssrrPath, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+fakeToken)
	resp, err := apiClient(env, pool).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Errorf("status %d, want the redirect itself", resp.StatusCode)
	}
	if v, ok := leaked.Load("auth"); ok {
		t.Errorf("redirect followed; Authorization sent: %q", v)
	}
}

// The API server clients bound response headers like env's clients: the
// address they talk to can be a hostile endpoint (KUBERNETES_SERVICE_HOST
// is only an environment variable).
func TestAPIClientsBoundResponseHeaders(t *testing.T) {
	env := testEnv(t)
	for name, c := range map[string]*http.Client{"apiClient": apiClient(env, x509.NewCertPool()), "anonClient": anonClient(env)} {
		if got := c.Transport.(*http.Transport).MaxResponseHeaderBytes; got != check.MaxResponseHeaderBytes {
			t.Errorf("%s: MaxResponseHeaderBytes = %d, want %d", name, got, check.MaxResponseHeaderBytes)
		}
	}
}

// Writing EndpointSlices adds backends to any Service; on Endpoints only
// update/patch counts (create is the legacy leader-election grant and the
// controller owns Endpoints of Services with a selector).
func TestRBACEndpointsHijack(t *testing.T) {
	cases := []struct {
		name string
		rule string
		want bool
		sev  check.Severity
	}{
		{"slices create", `{"verbs":["create"],"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"]}`, true, check.High},
		{"slices patch", `{"verbs":["patch"],"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"]}`, true, check.High},
		{"slices read only", `{"verbs":["get","list","watch"],"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"]}`, false, 0},
		{"slices wrong group", `{"verbs":["create"],"apiGroups":[""],"resources":["endpointslices"]}`, false, 0},
		{"endpoints update", `{"verbs":["update"],"apiGroups":[""],"resources":["endpoints"]}`, true, check.High},
		{"endpoints named update", `{"verbs":["get","update"],"apiGroups":[""],"resources":["endpoints"],"resourceNames":["my-lock"]}`, true, check.Medium},
		{"endpoints create (leader election)", `{"verbs":["get","create"],"apiGroups":[""],"resources":["endpoints"]}`, false, 0},
		{"named slice create grants nothing", `{"verbs":["create"],"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"],"resourceNames":["x"]}`, false, 0},
		{"group wildcard", `{"verbs":["create"],"apiGroups":["*"],"resources":["endpointslices"]}`, true, check.High},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			var got *check.Finding
			for i := range fs {
				if fs[i].ID == "k8s.rbac.endpoints_hijack" {
					got = &fs[i]
				}
			}
			if (got != nil) != tc.want {
				t.Fatalf("endpoints_hijack = %v, want %v (%v)", got != nil, tc.want, findingIDs(fs))
			}
			if got != nil && got.Severity != tc.sev {
				t.Fatalf("severity %v, want %v", got.Severity, tc.sev)
			}
		})
	}
	// `*` verbs on leases (leader election) stay low; on endpointslices
	// they are rated by endpoints_hijack.
	for rule, sev := range map[string]check.Severity{
		`{"verbs":["*"],"apiGroups":["coordination.k8s.io"],"resources":["leases"]}`:      check.Low,
		`{"verbs":["*"],"apiGroups":["discovery.k8s.io"],"resources":["endpointslices"]}`: check.High,
	} {
		for _, f := range analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, rule)}) {
			if f.ID == "k8s.rbac.wildcard" && f.Severity != sev {
				t.Errorf("wildcard %s: %v, want %v", rule, f.Severity, sev)
			}
		}
	}
}

// update/patch on namespaces lifts Pod Security admission through labels;
// limiting it to the pod's own namespace by name changes nothing.
func TestRBACNamespacesModify(t *testing.T) {
	cases := []struct {
		name string
		rule string
		want bool
	}{
		{"patch all", `{"verbs":["patch"],"apiGroups":[""],"resources":["namespaces"]}`, true},
		{"update own by name", `{"verbs":["get","update"],"apiGroups":[""],"resources":["namespaces"],"resourceNames":["app"]}`, true},
		{"read only", `{"verbs":["get","list","watch"],"apiGroups":[""],"resources":["namespaces"]}`, false},
		{"create only", `{"verbs":["create"],"apiGroups":[""],"resources":["namespaces"]}`, false},
		{"status subresource", `{"verbs":["patch"],"apiGroups":[""],"resources":["namespaces/status"]}`, false},
		{"wrong group", `{"verbs":["patch"],"apiGroups":["apps"],"resources":["namespaces"]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			var got *check.Finding
			for i := range fs {
				if fs[i].ID == "k8s.rbac.namespaces_modify" {
					got = &fs[i]
				}
			}
			if (got != nil) != tc.want {
				t.Fatalf("namespaces_modify = %v, want %v (%v)", got != nil, tc.want, findingIDs(fs))
			}
			if got != nil && got.Severity != check.High {
				t.Fatalf("severity %v, want high", got.Severity)
			}
		})
	}
}

// Write access to network policies lifts segmentation: namespaced ones
// for this namespace (medium), cluster-wide ones everywhere (high).
func TestRBACNetworkPolicies(t *testing.T) {
	cases := []struct {
		name string
		rule string
		id   string
		sev  check.Severity
	}{
		{"create k8s policy", `{"verbs":["create"],"apiGroups":["networking.k8s.io"],"resources":["networkpolicies"]}`, "networkpolicies_modify", check.Medium},
		{"delete named policy", `{"verbs":["delete"],"apiGroups":["networking.k8s.io"],"resources":["networkpolicies"],"resourceNames":["default-deny"]}`, "networkpolicies_modify", check.Medium},
		{"cilium patch", `{"verbs":["patch"],"apiGroups":["cilium.io"],"resources":["ciliumnetworkpolicies"]}`, "networkpolicies_modify", check.Medium},
		{"calico crd", `{"verbs":["update"],"apiGroups":["crd.projectcalico.org"],"resources":["networkpolicies"]}`, "networkpolicies_modify", check.Medium},
		{"admin network policy", `{"verbs":["create"],"apiGroups":["policy.networking.k8s.io"],"resources":["adminnetworkpolicies"]}`, "cluster_networkpolicies_modify", check.High},
		{"calico global", `{"verbs":["patch"],"apiGroups":["projectcalico.org"],"resources":["globalnetworkpolicies"]}`, "cluster_networkpolicies_modify", check.High},
		{"cilium clusterwide", `{"verbs":["delete"],"apiGroups":["cilium.io"],"resources":["ciliumclusterwidenetworkpolicies"]}`, "cluster_networkpolicies_modify", check.High},
		{"read only", `{"verbs":["get","list","watch"],"apiGroups":["networking.k8s.io"],"resources":["networkpolicies"]}`, "", 0},
		{"wrong group", `{"verbs":["create"],"apiGroups":[""],"resources":["networkpolicies"]}`, "", 0},
		{"named create grants nothing", `{"verbs":["create"],"apiGroups":["networking.k8s.io"],"resources":["networkpolicies"],"resourceNames":["x"]}`, "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			var got []check.Finding
			for _, f := range fs {
				if strings.HasSuffix(f.ID, "networkpolicies_modify") {
					got = append(got, f)
				}
			}
			if tc.id == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected %v", findingIDs(got))
				}
				return
			}
			if len(got) != 1 || got[0].ID != "k8s.rbac."+tc.id || got[0].Severity != tc.sev {
				t.Fatalf("got %+v, want %s (%v)", got, tc.id, tc.sev)
			}
		})
	}
}

func TestRBACProxyAndPersistentVolumes(t *testing.T) {
	cases := []struct {
		name string
		rule string
		id   string
		sev  check.Severity
	}{
		{"pods/proxy get", `{"verbs":["get"],"apiGroups":[""],"resources":["pods/proxy"]}`, "pods_proxy", check.High},
		{"services/proxy create", `{"verbs":["create"],"apiGroups":[""],"resources":["services/proxy"]}`, "pods_proxy", check.High},
		{"named service proxy", `{"verbs":["get"],"apiGroups":[""],"resources":["services/proxy"],"resourceNames":["grafana"]}`, "pods_proxy", check.Medium},
		{"pods/* get", `{"verbs":["get"],"apiGroups":[""],"resources":["pods/*"]}`, "pods_proxy", check.High},
		{"pods get is not proxy", `{"verbs":["get"],"apiGroups":[""],"resources":["pods"]}`, "", 0},
		{"pv create", `{"verbs":["create"],"apiGroups":[""],"resources":["persistentvolumes"]}`, "persistentvolumes_create", check.High},
		{"pv read", `{"verbs":["get","list"],"apiGroups":[""],"resources":["persistentvolumes"]}`, "", 0},
		{"pvc create", `{"verbs":["create"],"apiGroups":[""],"resources":["persistentvolumeclaims"]}`, "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			var got []check.Finding
			for _, f := range fs {
				if f.ID == "k8s.rbac.pods_proxy" || f.ID == "k8s.rbac.persistentvolumes_create" {
					got = append(got, f)
				}
			}
			if tc.id == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected %v", findingIDs(got))
				}
				return
			}
			if len(got) != 1 || got[0].ID != "k8s.rbac."+tc.id || got[0].Severity != tc.sev {
				t.Fatalf("got %+v, want %s (%v)", got, tc.id, tc.sev)
			}
		})
	}
}

func TestRBACOperatorWorkloads(t *testing.T) {
	cases := []struct {
		name string
		rule string
		want bool
	}{
		{"argo workflows", `{"verbs":["create"],"apiGroups":["argoproj.io"],"resources":["workflows"]}`, true},
		{"argo cd application patch", `{"verbs":["patch"],"apiGroups":["argoproj.io"],"resources":["applications"]}`, true},
		{"tekton pipelinerun", `{"verbs":["create"],"apiGroups":["tekton.dev"],"resources":["pipelineruns"]}`, true},
		{"flux kustomization", `{"verbs":["update"],"apiGroups":["kustomize.toolkit.fluxcd.io"],"resources":["kustomizations"]}`, true},
		{"flux helmrelease", `{"verbs":["create"],"apiGroups":["helm.toolkit.fluxcd.io"],"resources":["helmreleases"]}`, true},
		{"spark", `{"verbs":["create"],"apiGroups":["sparkoperator.k8s.io"],"resources":["sparkapplications"]}`, true},
		{"ray job", `{"verbs":["create"],"apiGroups":["ray.io"],"resources":["rayjobs"]}`, true},
		{"workflow templates only", `{"verbs":["create"],"apiGroups":["argoproj.io"],"resources":["workflowtemplates"]}`, false},
		{"read workflows", `{"verbs":["get","list","watch"],"apiGroups":["argoproj.io"],"resources":["workflows"]}`, false},
		{"status only", `{"verbs":["patch"],"apiGroups":["tekton.dev"],"resources":["taskruns/status"]}`, false},
		{"wrong group", `{"verbs":["create"],"apiGroups":["example.com"],"resources":["workflows"]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, tc.rule)})
			var got *check.Finding
			for i := range fs {
				if fs[i].ID == "k8s.rbac.operator_workloads_create" {
					got = &fs[i]
				}
			}
			if (got != nil) != tc.want {
				t.Fatalf("operator_workloads_create = %v, want %v (%v)", got != nil, tc.want, findingIDs(fs))
			}
			if got != nil && got.Severity != check.Critical {
				t.Fatalf("severity %v", got.Severity)
			}
		})
	}
}

func TestRBACSecretsWrite(t *testing.T) {
	for rule, want := range map[string]bool{
		`{"verbs":["patch"],"apiGroups":[""],"resources":["secrets"]}`:                              true,
		`{"verbs":["update"],"apiGroups":[""],"resources":["secrets"],"resourceNames":["app-tls"]}`: true,
		`{"verbs":["create"],"apiGroups":[""],"resources":["secrets"]}`:                             false,
		`{"verbs":["get","list"],"apiGroups":[""],"resources":["secrets"]}`:                         false,
		`{"verbs":["patch"],"apiGroups":[""],"resources":["configmaps"]}`:                           false,
	} {
		fs := analyzeRules(&RulesReview{Namespace: "app", ResourceRules: mustRules(t, rule)})
		got := false
		for _, f := range fs {
			if f.ID == "k8s.rbac.secrets_write" {
				got = true
				if f.Severity != check.Medium {
					t.Errorf("%s: severity %v", rule, f.Severity)
				}
			}
		}
		if got != want {
			t.Errorf("%s: secrets_write = %v, want %v (%v)", rule, got, want, findingIDs(fs))
		}
	}
}
