package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/shipnines/reachable/internal/check"
)

// maxAPITargets caps how many host:port pairs API discovery adds, so a
// large cluster cannot turn a scan into a sweep.
const maxAPITargets = 256

// apiListLimit is the page size for list calls; only the first page is read.
const apiListLimit = 500

// rulesAllow reports whether the review grants verb on group/resource for
// all objects (rules limited by resourceNames do not allow list).
func rulesAllow(r *RulesReview, verb, group, resource string) bool {
	if r == nil {
		return false
	}
	for _, rule := range r.ResourceRules {
		if len(rule.ResourceNames) > 0 {
			continue
		}
		if !anyVerb(rule.Verbs, []string{verb}) {
			continue
		}
		if !contains(rule.APIGroups, "*") && !contains(rule.APIGroups, group) {
			continue
		}
		if resourceMatches(rule.Resources, resource) {
			return true
		}
	}
	return false
}

// APITargets lists Services (and Endpoints) through the API server when the
// pod's ServiceAccount may list them, and returns their TCP ports as probe
// targets. It tries a cluster-wide list first and falls back to the pod's
// namespace on 403. The note reports list errors or truncation; it is
// empty when discovery does not apply.
func APITargets(ctx context.Context, env *check.Env) ([]Target, string) {
	review, err := FetchRules(ctx, env)
	if err != nil {
		return nil, "" // not in Kubernetes, no token, or API server refused: nothing to add
	}
	canServices := rulesAllow(review, "list", "", "services")
	canEndpoints := rulesAllow(review, "list", "", "endpoints")
	// Endpoints is deprecated since Kubernetes 1.33; roles written for
	// newer clusters may grant only EndpointSlices, which carry the same
	// pod addresses and container ports.
	canSlices := !canEndpoints && rulesAllow(review, "list", discoveryGroup, "endpointslices")
	// An incomplete review (a webhook authorizer is configured, as on GKE,
	// where IAM can grant a Kubernetes ServiceAccount principal
	// container.services.list) does not show what that authorizer allows.
	// Lists are read-only, so try them anyway; a refusal is not reported.
	var notes []string
	speculative := false
	if !canServices && !canEndpoints && !canSlices {
		if !review.Incomplete {
			return nil, ""
		}
		speculative, canServices, canEndpoints = true, true, true
	}
	listNote := func(what string, err error) {
		var se *apiStatusError
		if speculative && errors.As(err, &se) && se.code == http.StatusForbidden {
			return
		}
		notes = append(notes, what+": "+err.Error())
	}
	token, pool, err := saCredentials(env)
	if err != nil {
		return nil, ""
	}
	client := apiClient(env, pool)

	// Services and endpoints are collected separately and merged under the
	// cap at the end, so a cluster with many Services cannot crowd out the
	// endpoints: those carry the container ports (a Service on :80 in
	// front of Redis on :6379), which is what the probes match on.
	seen := map[string]bool{}
	var svcTargets, epTargets []Target
	capped := false
	add := func(into *[]Target, addr, src string) {
		if seen[addr] {
			return
		}
		if len(*into) >= maxAPITargets {
			capped = true
			return
		}
		seen[addr] = true
		*into = append(*into, Target{Addr: addr, Source: src})
	}
	if canServices {
		var list serviceList
		scope, err := apiList(ctx, env, client, token, review.Namespace, coreAPI, "services", &list)
		if err != nil {
			listNote("services", err)
		} else if list.Metadata.Continue != "" {
			notes = append(notes, fmt.Sprintf("services: only the first %d listed", apiListLimit))
		}
		for _, svc := range list.Items {
			ip := svc.Spec.ClusterIP
			if ip == "" || ip == "None" || (svc.Metadata.Namespace == "default" && svc.Metadata.Name == "kubernetes") {
				continue
			}
			for _, p := range svc.Spec.Ports {
				if p.Protocol == "" || p.Protocol == "TCP" {
					add(&svcTargets, net.JoinHostPort(ip, strconv.Itoa(p.Port)), fmt.Sprintf("k8s api (%s, service %s/%s)", scope, svc.Metadata.Namespace, svc.Metadata.Name))
				}
			}
		}
	}
	if canEndpoints {
		var list endpointsList
		scope, err := apiList(ctx, env, client, token, review.Namespace, coreAPI, "endpoints", &list)
		if err != nil {
			listNote("endpoints", err)
		} else if list.Metadata.Continue != "" {
			notes = append(notes, fmt.Sprintf("endpoints: only the first %d listed", apiListLimit))
		}
		for _, ep := range list.Items {
			if ep.Metadata.Namespace == "default" && ep.Metadata.Name == "kubernetes" {
				continue
			}
			for _, sub := range ep.Subsets {
				// Pods failing their readiness probe are listed under
				// notReadyAddresses but usually still listen (readiness
				// often tracks a dependency, not the port). EndpointSlices
				// list them too, so both paths probe the same pods.
				addrs := append(sub.Addresses[:len(sub.Addresses):len(sub.Addresses)], sub.NotReadyAddresses...)
				for _, a := range addrs {
					for _, p := range sub.Ports {
						if p.Protocol == "" || p.Protocol == "TCP" {
							add(&epTargets, net.JoinHostPort(a.IP, strconv.Itoa(p.Port)), fmt.Sprintf("k8s api (%s, endpoints %s/%s)", scope, ep.Metadata.Namespace, ep.Metadata.Name))
						}
					}
				}
			}
		}
	}
	if canSlices {
		var list endpointSliceList
		scope, err := apiList(ctx, env, client, token, review.Namespace, discoveryAPI, "endpointslices", &list)
		if err != nil {
			listNote("endpointslices", err)
		} else if list.Metadata.Continue != "" {
			notes = append(notes, fmt.Sprintf("endpointslices: only the first %d listed", apiListLimit))
		}
		for _, sl := range list.Items {
			svc := sl.Metadata.Labels["kubernetes.io/service-name"]
			if sl.Metadata.Namespace == "default" && svc == "kubernetes" {
				continue
			}
			if sl.AddressType != "IPv4" && sl.AddressType != "IPv6" {
				continue // FQDN slices name hosts outside the cluster network
			}
			name := svc
			if name == "" {
				name = sl.Metadata.Name
			}
			for _, e := range sl.Endpoints {
				for _, ip := range e.Addresses {
					for _, p := range sl.Ports {
						if p.Port == nil || (p.Protocol != "" && p.Protocol != "TCP") {
							continue // a nil port means "all ports": nothing specific to probe
						}
						add(&epTargets, net.JoinHostPort(ip, strconv.Itoa(*p.Port)), fmt.Sprintf("k8s api (%s, endpointslice %s/%s)", scope, sl.Metadata.Namespace, name))
					}
				}
			}
		}
	}
	// Services keep at least half the cap when endpoints compete for it,
	// and any part endpoints do not need.
	nSvc := min(len(svcTargets), max(maxAPITargets/2, maxAPITargets-len(epTargets)))
	nEp := min(len(epTargets), maxAPITargets-nSvc)
	out := append(svcTargets[:nSvc:nSvc], epTargets[:nEp]...)
	if capped || nSvc < len(svcTargets) || nEp < len(epTargets) {
		notes = append(notes, fmt.Sprintf("capped at %d targets", maxAPITargets))
	}
	note := ""
	if len(notes) > 0 {
		note = "API discovery: " + strings.Join(notes, "; ")
	}
	return out, note
}

type objectMeta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
}

const (
	coreAPI        = "/api/v1/"
	discoveryGroup = "discovery.k8s.io"
	discoveryAPI   = "/apis/" + discoveryGroup + "/v1/"
)

// listMeta is the list metadata; Continue is set when more pages exist.
type listMeta struct {
	Continue string `json:"continue"`
}

type serviceList struct {
	Metadata listMeta `json:"metadata"`
	Items    []struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			ClusterIP string `json:"clusterIP"`
			Ports     []struct {
				Port     int    `json:"port"`
				Protocol string `json:"protocol"`
			} `json:"ports"`
		} `json:"spec"`
	} `json:"items"`
}

type endpointsList struct {
	Metadata listMeta `json:"metadata"`
	Items    []struct {
		Metadata objectMeta `json:"metadata"`
		Subsets  []struct {
			Addresses         []endpointAddress `json:"addresses"`
			NotReadyAddresses []endpointAddress `json:"notReadyAddresses"`
			Ports             []struct {
				Port     int    `json:"port"`
				Protocol string `json:"protocol"`
			} `json:"ports"`
		} `json:"subsets"`
	} `json:"items"`
}

type endpointAddress struct {
	IP string `json:"ip"`
}

type endpointSliceList struct {
	Metadata listMeta `json:"metadata"`
	Items    []struct {
		Metadata    objectMeta `json:"metadata"`
		AddressType string     `json:"addressType"`
		Endpoints   []struct {
			Addresses []string `json:"addresses"`
		} `json:"endpoints"`
		Ports []struct {
			Port     *int   `json:"port"`
			Protocol string `json:"protocol"`
		} `json:"ports"`
	} `json:"items"`
}

// apiList GETs a list under prefix (coreAPI or discoveryAPI) cluster-wide,
// falling back to namespace ns on 403. It returns the scope that succeeded
// ("all namespaces" or the namespace name).
func apiList(ctx context.Context, env *check.Env, client *http.Client, token, ns, prefix, resource string, into any) (string, error) {
	q := "?limit=" + strconv.Itoa(apiListLimit)
	code, err := apiGetJSON(ctx, env, client, token, prefix+resource+q, into)
	if err != nil {
		return "", err
	}
	if code == http.StatusOK {
		return "all namespaces", nil
	}
	if code != http.StatusForbidden {
		return "", &apiStatusError{resource: resource, code: code}
	}
	code, err = apiGetJSON(ctx, env, client, token, prefix+"namespaces/"+url.PathEscape(ns)+"/"+resource+q, into)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", &apiStatusError{resource: resource, ns: ns, code: code}
	}
	return ns, nil
}

// apiStatusError is a list refused or failed with an HTTP status.
type apiStatusError struct {
	resource, ns string
	code         int
}

func (e *apiStatusError) Error() string {
	if e.ns != "" {
		return fmt.Sprintf("list %s in %s: status %d", e.resource, e.ns, e.code)
	}
	return fmt.Sprintf("list %s: status %d", e.resource, e.code)
}

func apiGetJSON(ctx context.Context, env *check.Env, client *http.Client, token, path string, into any) (int, error) {
	rctx, cancel := context.WithTimeout(ctx, timeoutOr(env, 2))
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, "https://"+env.Context.APIServer+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("API server not reachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(into); err != nil {
		return resp.StatusCode, fmt.Errorf("decode %s: %w", strings.SplitN(path, "?", 2)[0], err)
	}
	return resp.StatusCode, nil
}

// mergeTargets appends extra to base, skipping addresses already present.
func mergeTargets(base, extra []Target) []Target {
	seen := make(map[string]bool, len(base))
	for _, t := range base {
		seen[t.Addr] = true
	}
	for _, t := range extra {
		if !seen[t.Addr] {
			seen[t.Addr] = true
			base = append(base, t)
		}
	}
	return base
}
