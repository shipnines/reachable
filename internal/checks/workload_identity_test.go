package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

func TestWorkloadIdentityAWSIRSA(t *testing.T) {
	env := testEnv(t,
		"AWS_ROLE_ARN=arn:aws:iam::123456789012:role/shop-api",
		"AWS_WEB_IDENTITY_TOKEN_FILE=/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
	)
	writeFile(t, env, "/var/run/secrets/eks.amazonaws.com/serviceaccount/token", "eyJsecret")
	fs, err := WorkloadIdentity{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "cloud.workload_identity.aws_irsa") {
		t.Fatalf("got %v", findingIDs(fs))
	}
	if !strings.Contains(fs[0].Evidence, "role/shop-api") || strings.Contains(fs[0].Evidence, "eyJsecret") || strings.Contains(fs[0].Evidence, "not present") {
		t.Errorf("evidence = %q", fs[0].Evidence)
	}
}

func TestWorkloadIdentityAWSPodIdentityAndECS(t *testing.T) {
	env := testEnv(t,
		"AWS_CONTAINER_CREDENTIALS_FULL_URI=http://169.254.170.23/v1/credentials",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE=/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
	)
	fs, _ := WorkloadIdentity{}.Run(context.Background(), env)
	if !hasFinding(fs, "cloud.workload_identity.aws_container_credentials") || !strings.Contains(fs[0].Evidence, "169.254.170.23") {
		t.Fatalf("pod identity: %+v", fs)
	}

	// A malformed URI is never echoed: it may carry a token.
	env = testEnv(t, "AWS_CONTAINER_CREDENTIALS_FULL_URI=http://[bad/creds?token=s3cr3t")
	fs, _ = WorkloadIdentity{}.Run(context.Background(), env)
	if !hasFinding(fs, "cloud.workload_identity.aws_container_credentials") || strings.Contains(fs[0].Evidence, "s3cr3t") {
		t.Fatalf("malformed URI: %+v", fs)
	}

	env = testEnv(t, "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/credentials/abc")
	fs, _ = WorkloadIdentity{}.Run(context.Background(), env)
	if !hasFinding(fs, "cloud.workload_identity.aws_ecs_task_role") || strings.Contains(fs[0].Evidence, "/v2/credentials/abc") {
		t.Fatalf("ecs: %+v", fs)
	}
}

func TestWorkloadIdentityGCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/computeMetadata/v1/instance/service-accounts/default/email" {
			w.Header().Set("Metadata-Flavor", "Google")
			_, _ = w.Write([]byte("shop-api@proj.iam.gserviceaccount.com"))
			return
		}
		t.Errorf("unexpected metadata path %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	env := testEnv(t, "GOOGLE_APPLICATION_CREDENTIALS=/secrets/sa.json")
	env.IMDS.GCP = srv.URL
	fs, err := WorkloadIdentity{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(fs, "cloud.workload_identity.gcp_service_account") || !hasFinding(fs, "cloud.workload_identity.gcp_key_file") {
		t.Fatalf("got %v", findingIDs(fs))
	}
	for _, f := range fs {
		if f.ID == "cloud.workload_identity.gcp_key_file" && (f.Severity != check.High || !strings.Contains(f.Evidence, "not present")) {
			t.Errorf("key file finding: %+v", f)
		}
	}

	env.NoNetwork = true
	fs, _ = WorkloadIdentity{}.Run(context.Background(), env)
	if hasFinding(fs, "cloud.workload_identity.gcp_service_account") {
		t.Error("metadata queried with --no-network")
	}
}

func TestWorkloadIdentityAzureAndNone(t *testing.T) {
	env := testEnv(t, "AZURE_CLIENT_ID=00000000-1111-2222-3333-444444444444", "AZURE_FEDERATED_TOKEN_FILE=/var/run/secrets/azure/tokens/azure-identity-token")
	fs, _ := WorkloadIdentity{}.Run(context.Background(), env)
	if !hasFinding(fs, "cloud.workload_identity.azure") || !strings.Contains(fs[0].Evidence, "00000000-1111") {
		t.Fatalf("azure: %+v", fs)
	}

	env = testEnv(t, "PATH=/usr/bin")
	env.IMDS.GCP = "http://127.0.0.1:1"
	fs, err := WorkloadIdentity{}.Run(context.Background(), env)
	if err != nil || len(fs) != 0 {
		t.Fatalf("expected nothing, got %v %v", fs, err)
	}
}

// Workload Identity Federation for GKE without an IAM service account:
// the metadata server answers with a .svc.id.goog identifier or, with
// iam.gke.io/return-principal-id-as-email, an IAM principal identifier.
func TestWorkloadIdentityGCPFederated(t *testing.T) {
	cases := []struct {
		reply string
		want  bool
	}{
		{"proj-123.svc.id.goog", true},
		{"principal://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/proj-123.svc.id.goog/subject/ns/shop/sa/api", true},
		{"shop-api@proj.iam.gserviceaccount.com", true},
		{"<html>blocked</html>", false},
		{"svc.id.goog evil text", false},
		{"principal://example.com/x", false},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Metadata-Flavor", "Google")
			_, _ = w.Write([]byte(tc.reply + "\n"))
		}))
		env := testEnv(t)
		env.IMDS.GCP = srv.URL
		fs, _ := WorkloadIdentity{}.Run(context.Background(), env)
		srv.Close()
		if got := hasFinding(fs, "cloud.workload_identity.gcp_service_account"); got != tc.want {
			t.Errorf("reply %q: finding=%v, want %v", tc.reply, got, tc.want)
			continue
		}
		if tc.want && strings.HasSuffix(tc.reply, ".goog") || strings.HasPrefix(tc.reply, "principal://iam") {
			if !strings.Contains(fs[0].Evidence, "federated") {
				t.Errorf("evidence %q does not say federated", fs[0].Evidence)
			}
		}
	}
}

func TestWorkloadIdentityAlibabaAndOCI(t *testing.T) {
	env := testEnv(t,
		"ALIBABA_CLOUD_ROLE_ARN=acs:ram::1234567890:role/app-role",
		"ALIBABA_CLOUD_OIDC_PROVIDER_ARN=acs:ram::1234567890:oidc-provider/ack-rrsa-c123",
		"ALIBABA_CLOUD_OIDC_TOKEN_FILE=/var/run/secrets/ack.alibabacloud.com/rrsa-tokens/token",
		"OCI_RESOURCE_PRINCIPAL_VERSION=2.2",
		"OCI_RESOURCE_PRINCIPAL_REGION=eu-frankfurt-1",
		"OCI_RESOURCE_PRINCIPAL_RPST=eyJhbGciOiJSUzI1NiJ9.secret-session-token",
		"OCI_RESOURCE_PRINCIPAL_PRIVATE_PEM=-----BEGIN PRIVATE KEY-----secret",
	)
	env.NoNetwork = true
	writeFile(t, env, "/var/run/secrets/ack.alibabacloud.com/rrsa-tokens/token", "x")
	fs, err := WorkloadIdentity{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fs {
		got[f.ID] = f.Evidence
		if strings.Contains(f.Evidence, "secret-session-token") || strings.Contains(f.Evidence, "PRIVATE KEY") {
			t.Errorf("%s evidence leaks a value: %q", f.ID, f.Evidence)
		}
	}
	if ev := got["cloud.workload_identity.alibaba_rrsa"]; !strings.Contains(ev, "role/app-role") || strings.Contains(ev, "not present") {
		t.Errorf("alibaba_rrsa evidence %q (all: %v)", ev, findingIDs(fs))
	}
	if ev := got["cloud.workload_identity.oci_resource_principal"]; !strings.Contains(ev, "2.2") || !strings.Contains(ev, "eu-frankfurt-1") {
		t.Errorf("oci evidence %q (all: %v)", ev, findingIDs(fs))
	}
	// RRSA needs both variables.
	env = testEnv(t, "ALIBABA_CLOUD_ROLE_ARN=acs:ram::1:role/x")
	env.NoNetwork = true
	if fs, _ := (WorkloadIdentity{}).Run(context.Background(), env); len(fs) != 0 {
		t.Errorf("role ARN alone reported: %v", findingIDs(fs))
	}
}

// Evidence built from environment values stays on one line and bounded,
// like the Alibaba and OCI cases: a value with a newline must not break
// the one-line evidence (or start a Markdown line in the report).
func TestWorkloadIdentityEvidenceOneLine(t *testing.T) {
	long := strings.Repeat("x", 500)
	env := testEnv(t,
		"AWS_ROLE_ARN=arn:aws:iam::123456789012:role/a\n# injected",
		"AWS_WEB_IDENTITY_TOKEN_FILE=/tok"+long,
		"GOOGLE_APPLICATION_CREDENTIALS=/key\r\n.json",
		"AZURE_CLIENT_ID=id\nx",
		"AZURE_FEDERATED_TOKEN_FILE=/az\n"+long,
	)
	env.NoNetwork = true
	fs, err := WorkloadIdentity{}.Run(context.Background(), env)
	if err != nil || len(fs) != 3 {
		t.Fatalf("got %v %v", findingIDs(fs), err)
	}
	for _, f := range fs {
		if strings.ContainsAny(f.Evidence, "\r\n") || len(f.Evidence) > 600 {
			t.Errorf("%s evidence not one bounded line: %q", f.ID, f.Evidence)
		}
	}
}
