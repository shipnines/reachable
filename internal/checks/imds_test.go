package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rsk0-app/reachable/internal/check"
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

func TestCloudMetadataAzure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" || r.URL.Path != "/metadata/instance" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"compute":{"location":"westeurope","vmId":"x"},"network":{}}`))
	}))
	defer srv.Close()
	env := testEnv(t)
	env.IMDS.Azure = srv.URL
	fs, err := CloudMetadata{}.Run(context.Background(), env)
	if err != nil || !hasFinding(fs, "cloud.metadata.azure") {
		t.Fatalf("got %v %v", findingIDs(fs), err)
	}
}
