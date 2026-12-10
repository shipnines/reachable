package checks

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// WorkloadIdentity finds the cloud identities this workload can assume.
// It never exchanges tokens or fetches credentials: it only reads the
// environment variables and file paths that SDKs use, plus the GCP
// service-account email from the metadata server.
type WorkloadIdentity struct{}

func (WorkloadIdentity) ID() string       { return "cloud.workload_identity" }
func (WorkloadIdentity) Title() string    { return "Cloud identity available to this workload" }
func (WorkloadIdentity) Category() string { return "cloud" }

const identityImpact = "Any code running here can act as this cloud identity with whatever IAM permissions it has; review them, because they are exactly what an attacker gets."

func (WorkloadIdentity) Run(ctx context.Context, env *check.Env) ([]check.Finding, error) {
	var out []check.Finding
	getenv := env.Getenv

	// AWS IRSA (EKS IAM Roles for Service Accounts)
	if role, tok := getenv("AWS_ROLE_ARN"), getenv("AWS_WEB_IDENTITY_TOKEN_FILE"); role != "" && tok != "" {
		ev := "role " + truncate(role, 200) + ", web identity token file " + truncate(tok, 200)
		if !exists(env.Path(tok)) {
			ev += " (token file not present)"
		}
		out = append(out, check.Finding{
			ID:          "cloud.workload_identity.aws_irsa",
			Severity:    check.Medium,
			Title:       "Pod can assume an AWS IAM role (IRSA)",
			Impact:      identityImpact,
			Evidence:    ev,
			Remediation: "Scope the role's policies to the exact actions and resources the workload needs; use a dedicated ServiceAccount per workload.",
		})
	}

	// EKS Pod Identity / ECS task role
	if full := getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"); full != "" {
		// Only the host is shown: the URI is not ours to print verbatim (a
		// malformed or custom one may carry a token in its path or query).
		host := "(URI not parseable, not shown)"
		if u, err := url.Parse(full); err == nil && u.Host != "" {
			host = u.Host
		}
		out = append(out, check.Finding{
			ID:          "cloud.workload_identity.aws_container_credentials",
			Severity:    check.Medium,
			Title:       "Pod can obtain AWS credentials from a container credentials endpoint (EKS Pod Identity)",
			Impact:      identityImpact,
			Evidence:    "credentials endpoint " + host + " (credentials not fetched)",
			Remediation: "Review the IAM role associated with this ServiceAccount and scope it down.",
		})
	} else if getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") != "" {
		out = append(out, check.Finding{
			ID:          "cloud.workload_identity.aws_ecs_task_role",
			Severity:    check.Medium,
			Title:       "Task can obtain AWS credentials for its ECS task role",
			Impact:      identityImpact,
			Evidence:    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is set (credentials not fetched)",
			Remediation: "Review the task role's IAM policies and scope them down.",
		})
	}

	// GCP: long-lived key file
	if p := getenv("GOOGLE_APPLICATION_CREDENTIALS"); p != "" {
		ev := "key file " + truncate(p, 200)
		if !exists(env.Path(p)) {
			ev += " (file not present)"
		}
		out = append(out, check.Finding{
			ID:          "cloud.workload_identity.gcp_key_file",
			Severity:    check.High,
			Title:       "A Google service-account key file is configured",
			Impact:      "Service-account keys are long-lived: once copied they work from anywhere until someone rotates them.",
			Evidence:    ev + " (contents not read)",
			Remediation: "Replace the key file with GKE Workload Identity and delete the key in IAM.",
		})
	}

	// GCP: identity behind the metadata server (Workload Identity or node SA)
	if !env.NoNetwork {
		if email, ok := gcpDefaultEmail(ctx, env); ok {
			out = append(out, check.Finding{
				ID:          "cloud.workload_identity.gcp_service_account",
				Severity:    check.Medium,
				Title:       "Workload runs as a Google service account",
				Impact:      identityImpact,
				Evidence:    "metadata default service account: " + email + " (token not fetched)",
				Remediation: "Use a dedicated Google service account per workload with minimal roles; avoid the Compute Engine default service account.",
			})
		}
	}

	// Azure Workload Identity
	if tok := getenv("AZURE_FEDERATED_TOKEN_FILE"); tok != "" {
		ev := "federated token file " + truncate(tok, 200)
		if id := getenv("AZURE_CLIENT_ID"); id != "" {
			ev = "client ID " + truncate(id, 64) + ", " + ev
		}
		out = append(out, check.Finding{
			ID:          "cloud.workload_identity.azure",
			Severity:    check.Medium,
			Title:       "Pod can authenticate as an Azure managed identity (Workload Identity)",
			Impact:      identityImpact,
			Evidence:    ev,
			Remediation: "Scope the identity's Azure role assignments to what the workload needs.",
		})
	}

	// Alibaba Cloud RRSA (RAM Roles for Service Accounts, ACK)
	if role, tok := getenv("ALIBABA_CLOUD_ROLE_ARN"), getenv("ALIBABA_CLOUD_OIDC_TOKEN_FILE"); role != "" && tok != "" {
		ev := "role " + truncate(role, 200) + ", OIDC token file " + truncate(tok, 200)
		if !exists(env.Path(tok)) {
			ev += " (token file not present)"
		}
		out = append(out, check.Finding{
			ID:          "cloud.workload_identity.alibaba_rrsa",
			Severity:    check.Medium,
			Title:       "Pod can assume an Alibaba Cloud RAM role (RRSA)",
			Impact:      identityImpact,
			Evidence:    ev,
			Remediation: "Scope the RAM role's policies to what the workload needs; use a dedicated ServiceAccount per workload.",
		})
	}

	// Oracle Cloud resource principal (OCI Functions, Data Flow, OKE
	// workloads configured for it). Only the version and region are shown:
	// OCI_RESOURCE_PRINCIPAL_RPST and _PRIVATE_PEM may hold the token and
	// key themselves rather than paths.
	if v := getenv("OCI_RESOURCE_PRINCIPAL_VERSION"); v != "" {
		ev := "OCI_RESOURCE_PRINCIPAL_VERSION=" + truncate(v, 10)
		if r := getenv("OCI_RESOURCE_PRINCIPAL_REGION"); r != "" {
			ev += ", region " + truncate(r, 40)
		}
		out = append(out, check.Finding{
			ID:          "cloud.workload_identity.oci_resource_principal",
			Severity:    check.Medium,
			Title:       "Workload can authenticate as an Oracle Cloud resource principal",
			Impact:      identityImpact,
			Evidence:    ev + " (token and key not read)",
			Remediation: "Review the IAM policies granted to this resource's dynamic group or workload identity and scope them down.",
		})
	}
	return out, nil
}

// gcpEmailRe matches a service-account email without spaces or markup.
var gcpEmailRe = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,128}@[A-Za-z0-9.-]{1,125}$`)

// Workload Identity Federation for GKE without an IAM service account
// (direct resource access): the metadata server answers the email request
// with an identifier ending in .svc.id.goog, or, with the ServiceAccount
// annotation iam.gke.io/return-principal-id-as-email, an IAM principal
// identifier. Either way the pod has a federated Google identity that IAM
// policies can grant roles to.
var (
	gcpWIFPoolRe      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}\.svc\.id\.goog$`)
	gcpWIFPrincipalRe = regexp.MustCompile(`^principal://iam\.googleapis\.com/[A-Za-z0-9._/:-]{1,400}$`)
)

func gcpDefaultEmail(ctx context.Context, env *check.Env) (string, bool) {
	base := strings.TrimRight(env.IMDS.GCP, "/")
	if base == "" {
		return "", false
	}
	code, h, body, err := getWithHeader(ctx, env.InsecureHTTP, http.MethodGet,
		base+"/computeMetadata/v1/instance/service-accounts/default/email", map[string]string{"Metadata-Flavor": "Google"})
	email := strings.TrimSpace(body)
	if err != nil || code != http.StatusOK || !gcpFlavor(h) {
		return "", false
	}
	switch {
	case gcpEmailRe.MatchString(email):
		return email, true
	case gcpWIFPoolRe.MatchString(email), gcpWIFPrincipalRe.MatchString(email):
		return email + " (federated Workload Identity, no IAM service account)", true
	}
	return "", false
}
