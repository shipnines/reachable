package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

// blockPage answers every request like an intercepting proxy or captive
// portal: 200 with an HTML page.
func blockPage(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>\n<body>Access denied by policy</body>\n</html>\n"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCloudMetadataIgnoresProxyBlockPages(t *testing.T) {
	srv := blockPage(t)
	env := testEnv(t)
	env.IMDS.AWS, env.IMDS.GCP, env.IMDS.Azure = srv.URL, srv.URL, srv.URL
	fs, err := CloudMetadata{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("block page reported as metadata service: %v", fs)
	}

	env = testEnv(t)
	env.IMDS.GCP = srv.URL
	fs, _ = WorkloadIdentity{}.Run(context.Background(), env)
	if hasFinding(fs, "cloud.workload_identity.gcp_service_account") {
		t.Fatalf("block page reported as GCP identity: %v", fs)
	}
}

func TestCloudMetadataAWSRejectsOddRoleName(t *testing.T) {
	env := testEnv(t)
	env.IMDS.AWS = fakeAWS(t, false, "<html>role</html>").URL
	fs, _ := CloudMetadata{}.Run(context.Background(), env)
	if !hasFinding(fs, "cloud.metadata.aws_imdsv1") {
		t.Fatalf("listing not recognised: %v", findingIDs(fs))
	}
	if hasFinding(fs, "cloud.metadata.aws_role") {
		t.Fatal("non-IAM role name reported")
	}
}

func TestCloudMetadataGCP(t *testing.T) {
	for _, tc := range []struct {
		name, accounts string
		wantHigh       bool
		wantEvidence   string
	}{
		{"node SA", "default/\n123-compute@developer.gserviceaccount.com/\n", true, "service accounts: 123-compute@developer.gserviceaccount.com (tokens not fetched)"},
		{"no SA", "", false, "no service accounts listed"},
		// GKE Workload Identity without a linked IAM service account: the
		// pod's own federated identity, not node credentials.
		{"federated only", "default/\nmy-proj.svc.id.goog/\n", false, "service accounts: my-proj.svc.id.goog (tokens not fetched)"},
		// Junk lines and control characters never reach the evidence.
		{"junk", "default/\n<html>\x1b[2J</html>\nsa@p.iam.gserviceaccount.com/\nsa@p.iam.gserviceaccount.com\n", true, "service accounts: sa@p.iam.gserviceaccount.com (tokens not fetched)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Metadata-Flavor") != "Google" || r.URL.Path != "/computeMetadata/v1/instance/service-accounts/" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Metadata-Flavor", "Google")
				_, _ = w.Write([]byte(tc.accounts))
			}))
			defer srv.Close()
			env := testEnv(t)
			env.IMDS.GCP = srv.URL
			fs, err := CloudMetadata{}.Run(context.Background(), env)
			if err != nil || len(fs) != 1 || fs[0].ID != "cloud.metadata.gcp" {
				t.Fatalf("got %v %v", fs, err)
			}
			if got := fs[0].Severity == check.High; got != tc.wantHigh {
				t.Errorf("severity %v, wantHigh %v", fs[0].Severity, tc.wantHigh)
			}
			if fs[0].Evidence != tc.wantEvidence {
				t.Errorf("evidence %q, want %q", fs[0].Evidence, tc.wantEvidence)
			}
		})
	}
}

// Azure and OCI are asked for the instance ID only: their full instance
// documents carry user data (cloud-init, often with bootstrap secrets),
// tags and OS profile. The ID stays out of the evidence.
func TestCloudMetadataAzureOCIOnlyID(t *testing.T) {
	const vmID = "02aab8a4-74ef-476e-8182-f6d2ba4166a6"
	const ocid = "ocid1.instance.oc1.eu-frankfurt-1.antheljtexample"
	for _, tc := range []struct {
		name, path, query, hdr, val, body, id string
		set                                   func(e *check.Env, u string)
	}{
		{"azure", "/metadata/instance/compute/vmId", "api-version=2021-02-01&format=text", "Metadata", "true", vmID + "\n",
			"cloud.metadata.azure", func(e *check.Env, u string) { e.IMDS.Azure = u }},
		{"oci", "/opc/v2/instance/id", "", "Authorization", "Bearer Oracle", ocid,
			"cloud.metadata.oci", func(e *check.Env, u string) { e.IMDS.OCI = u }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var reqs []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				reqs = append(reqs, r.URL.RequestURI())
				mu.Unlock()
				if r.Header.Get(tc.hdr) != tc.val || r.URL.Path != tc.path || r.URL.RawQuery != tc.query {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			env := testEnv(t)
			tc.set(env, srv.URL)
			fs, err := CloudMetadata{}.Run(context.Background(), env)
			if err != nil || len(fs) != 1 || fs[0].ID != tc.id || fs[0].Severity != check.Medium {
				t.Fatalf("got %v %v", findingIDs(fs), err)
			}
			if strings.Contains(fs[0].Evidence, vmID) || strings.Contains(fs[0].Evidence, "ocid1") {
				t.Errorf("instance ID in evidence: %q", fs[0].Evidence)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(reqs) != 1 {
				t.Errorf("requests %v, want only the ID endpoint", reqs)
			}
		})
	}
}

// A JSON document, an HTML page or another cloud's ID on the ID endpoint
// is not taken for Azure's VM ID or an OCI instance OCID.
func TestCloudMetadataAzureOCILookAlikes(t *testing.T) {
	for _, body := range []string{
		`{"compute":{"vmId":"02aab8a4-74ef-476e-8182-f6d2ba4166a6"}}`,
		"<html>02aab8a4-74ef-476e-8182-f6d2ba4166a6</html>",
		"i-0123456789abcdef0",
		"ocid1.compartment.oc1..aaaaexample",
		"ocid1.instance.oc1.x y",
		"",
	} {
		if azureVMID(body) || ociInstanceIDRe.MatchString(strings.TrimSpace(body)) {
			t.Errorf("accepted %q", body)
		}
	}
	if !azureVMID(" 02AAB8A4-74EF-476E-8182-F6D2BA4166A6\r\n") || !ociInstanceIDRe.MatchString("ocid1.instance.oc1.phx.anyhqljt5example") {
		t.Error("real IDs rejected")
	}
}

// fakeAlibaba serves ECS metadata; hardened requires the session token.
func fakeAlibaba(t *testing.T, hardened bool, role string) (*httptest.Server, *[]string) {
	t.Helper()
	var paths []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Method == http.MethodPut && r.URL.Path == "/latest/api/token" {
			if r.Header.Get("X-aliyun-ecs-metadata-token-ttl-seconds") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte("AQAEAFakeSessionToken=="))
			return
		}
		if hardened && r.Header.Get("X-aliyun-ecs-metadata-token") != "AQAEAFakeSessionToken==" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/latest/meta-data/":
			_, _ = w.Write([]byte("hostname\ninstance-id\nram/\nregion-id\n"))
		case "/latest/meta-data/ram/security-credentials/":
			if role == "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(role))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &paths
}

func TestCloudMetadataAlibaba(t *testing.T) {
	cases := []struct {
		name      string
		hardened  bool
		role      string
		want      string
		sev       check.Severity
		evidences []string
	}{
		{"plain with role", false, "KubernetesWorkerRole-abc", "cloud.metadata.alibaba_role", check.High, []string{"KubernetesWorkerRole-abc", "without a session token"}},
		{"hardened with role", true, "KubernetesWorkerRole-abc", "cloud.metadata.alibaba_role", check.High, []string{"KubernetesWorkerRole-abc", "hardened mode"}},
		{"no role", false, "", "cloud.metadata.alibaba", check.Medium, []string{"without a session token"}},
		{"odd role", false, "<html>x</html>", "cloud.metadata.alibaba", check.Medium, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, paths := fakeAlibaba(t, tc.hardened, tc.role)
			env := testEnv(t)
			env.IMDS.Alibaba = srv.URL
			fs, err := CloudMetadata{}.Run(context.Background(), env)
			if err != nil || len(fs) != 1 || fs[0].ID != tc.want || fs[0].Severity != tc.sev {
				t.Fatalf("got %+v %v", fs, err)
			}
			for _, e := range tc.evidences {
				if !strings.Contains(fs[0].Evidence, e) {
					t.Errorf("evidence %q lacks %q", fs[0].Evidence, e)
				}
			}
			if strings.Contains(fs[0].Evidence, "FakeSessionToken") {
				t.Errorf("token in evidence")
			}
			for _, p := range *paths {
				const list = "GET /latest/meta-data/ram/security-credentials/"
				if strings.HasPrefix(p, list) && p != list { // .../<role> returns STS keys
					t.Errorf("credentials requested: %s", p)
				}
			}
		})
	}
}

func TestCloudMetadataNewCloudsIgnoreBlockPages(t *testing.T) {
	srv := blockPage(t)
	env := testEnv(t)
	env.IMDS.OCI, env.IMDS.Alibaba = srv.URL, srv.URL
	if fs, _ := (CloudMetadata{}).Run(context.Background(), env); len(fs) != 0 {
		t.Fatalf("block page reported: %v", findingIDs(fs))
	}
}

// When AWS's requests cannot connect to 169.254.169.254 at all, Azure and
// OCI (same address) are not asked again; another address still is.
func TestCloudMetadataSkipsDeadHost(t *testing.T) {
	env := testEnv(t)
	env.IMDS.AWS = "http://127.0.0.1:1"
	_, ok, down := probeAWS(context.Background(), env)
	if ok || down != "http://127.0.0.1:1" {
		t.Fatalf("ok=%v down=%q", ok, down)
	}
	if !sameHost("http://127.0.0.1:1/", down) || sameHost("http://100.100.100.200", down) {
		t.Fatal("sameHost")
	}
	srv, _ := fakeAlibaba(t, false, "role-x")
	env.IMDS.Azure, env.IMDS.OCI, env.IMDS.Alibaba = "http://127.0.0.1:1", "http://127.0.0.1:1", srv.URL
	fs, _ := CloudMetadata{}.Run(context.Background(), env)
	if len(fs) != 1 || fs[0].ID != "cloud.metadata.alibaba_role" {
		t.Fatalf("got %v", findingIDs(fs))
	}
}

// DigitalOcean and Hetzner answer a bare numeric instance ID; only that
// endpoint is asked, and the ID stays out of the evidence.
func TestMetadataDigitalOceanHetzner(t *testing.T) {
	for _, tc := range []struct {
		name, path, id string
		set            func(env *check.Env, url string)
	}{
		{"digitalocean", "/metadata/v1/id", "cloud.metadata.digitalocean", func(e *check.Env, u string) { e.IMDS.DigitalOcean = u }},
		{"hetzner", "/hetzner/v1/metadata/instance-id", "cloud.metadata.hetzner", func(e *check.Env, u string) { e.IMDS.Hetzner = u }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.Path)
				if r.URL.Path != tc.path {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = w.Write([]byte("3141592653\n"))
			}))
			defer srv.Close()
			env := testEnv(t)
			tc.set(env, srv.URL)
			fs, err := CloudMetadata{}.Run(context.Background(), env)
			if err != nil || len(fs) != 1 || fs[0].ID != tc.id || fs[0].Severity != check.Medium {
				t.Fatalf("got %v %v", findingIDs(fs), err)
			}
			if strings.Contains(fs[0].Evidence, "3141592653") {
				t.Errorf("instance ID in evidence: %q", fs[0].Evidence)
			}
			for _, p := range paths {
				if strings.Contains(p, "user-data") || strings.Contains(p, "userdata") {
					t.Errorf("requested %s", p)
				}
			}
		})
	}
	// An HTML page or JSON on the same path is some other service.
	for _, body := range []string{"<html>1</html>", `{"id":1}`, "", "12345678901234567890123"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
		env := testEnv(t)
		env.IMDS.DigitalOcean, env.IMDS.Hetzner = srv.URL, srv.URL
		if fs, _ := (CloudMetadata{}).Run(context.Background(), env); len(fs) != 0 {
			t.Errorf("%q reported: %v", body, findingIDs(fs))
		}
		srv.Close()
	}
}

// A block on 169.254.169.254/32 does not cover AWS's IPv6 endpoint: when
// IPv4 is dead and IPv6 answers, the usual findings come back and say so.
func TestCloudMetadataAWSIPv6Bypass(t *testing.T) {
	env := testEnv(t)
	env.IMDS.AWS = "http://127.0.0.1:1"
	env.IMDS.AWSv6 = fakeAWS(t, true, "node-role").URL
	fs, err := CloudMetadata{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	ids := strings.Join(findingIDs(fs), ",")
	if ids != "cloud.metadata.aws_reachable,cloud.metadata.aws_role" {
		t.Fatalf("got %s", ids)
	}
	for _, f := range fs {
		if !strings.Contains(f.Impact, "bypasses it") || !strings.Contains(f.Remediation, "fd00:ec2::254/128") {
			t.Errorf("%s: impact %q, remediation %q", f.ID, f.Impact, f.Remediation)
		}
		if !strings.Contains(f.Evidence, env.IMDS.AWSv6) && f.ID == "cloud.metadata.aws_reachable" {
			t.Errorf("evidence does not name the IPv6 base: %q", f.Evidence)
		}
	}

	// IPv4 answering as AWS, or as something else (Azure, OCI, a proxy
	// page): IPv6 is not asked at all.
	var mu sync.Mutex
	asked := false
	v6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = true
		mu.Unlock()
	}))
	defer v6.Close()
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	for _, v4 := range []string{fakeAWS(t, true, "").URL, other.URL} {
		env = testEnv(t)
		env.IMDS.AWS, env.IMDS.AWSv6 = v4, v6.URL
		fs, _ = CloudMetadata{}.Run(context.Background(), env)
		for _, f := range fs {
			if strings.Contains(f.Remediation, "fd00") {
				t.Errorf("%s: IPv6 remediation without IPv6: %+v", v4, f)
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if asked {
		t.Fatal("IPv6 endpoint asked although 169.254.169.254 answered")
	}
}
