package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/rsk0-app/reachable/internal/check"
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
	if !canServices && !canEndpoints {
		return nil, ""
	}
	token, pool, err := saCredentials(env)
	if err != nil {
		return nil, ""
	}
	client := apiClient(env, pool)

	var out []Target
	seen := map[string]bool{}
	add := func(addr, src string) {
		if len(out) >= maxAPITargets || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, Target{Addr: addr, Source: src})
	}
	var notes []string
	if canServices {
		var list serviceList
		scope, err := apiList(ctx, env, client, token, review.Namespace, "services", &list)
		if err != nil {
			notes = append(notes, "services: "+err.Error())
		}
		for _, svc := range list.Items {
			ip := svc.Spec.ClusterIP
			if ip == "" || ip == "None" || (svc.Metadata.Namespace == "default" && svc.Metadata.Name == "kubernetes") {
				continue
			}
			for _, p := range svc.Spec.Ports {
				if p.Protocol == "" || p.Protocol == "TCP" {
					add(net.JoinHostPort(ip, strconv.Itoa(p.Port)), fmt.Sprintf("k8s api (%s, service %s/%s)", scope, svc.Metadata.Namespace, svc.Metadata.Name))
				}
			}
		}
	}
	if canEndpoints {
		var list endpointsList
		scope, err := apiList(ctx, env, client, token, review.Namespace, "endpoints", &list)
		if err != nil {
			notes = append(notes, "endpoints: "+err.Error())
		}
		for _, ep := range list.Items {
			if ep.Metadata.Namespace == "default" && ep.Metadata.Name == "kubernetes" {
				continue
			}
			for _, sub := range ep.Subsets {
				for _, a := range sub.Addresses {
					for _, p := range sub.Ports {
						if p.Protocol == "" || p.Protocol == "TCP" {
							add(net.JoinHostPort(a.IP, strconv.Itoa(p.Port)), fmt.Sprintf("k8s api (%s, endpoints %s/%s)", scope, ep.Metadata.Namespace, ep.Metadata.Name))
						}
					}
				}
			}
		}
	}
	if len(out) >= maxAPITargets {
		notes = append(notes, fmt.Sprintf("capped at %d targets", maxAPITargets))
	}
	note := ""
	if len(notes) > 0 {
		note = "API discovery: " + strings.Join(notes, "; ")
	}
	return out, note
}

type objectMeta struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

type serviceList struct {
	Items []struct {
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
	Items []struct {
		Metadata objectMeta `json:"metadata"`
		Subsets  []struct {
			Addresses []struct {
				IP string `json:"ip"`
			} `json:"addresses"`
			Ports []struct {
				Port     int    `json:"port"`
				Protocol string `json:"protocol"`
			} `json:"ports"`
		} `json:"subsets"`
	} `json:"items"`
}

// apiList GETs a core/v1 list cluster-wide, falling back to namespace ns on
// 403. It returns the scope that succeeded ("all namespaces" or the
// namespace name).
func apiList(ctx context.Context, env *check.Env, client *http.Client, token, ns, resource string, into any) (string, error) {
	q := "?limit=" + strconv.Itoa(apiListLimit)
	code, err := apiGetJSON(ctx, env, client, token, "/api/v1/"+resource+q, into)
	if err != nil {
		return "", err
	}
	if code == http.StatusOK {
		return "all namespaces", nil
	}
	if code != http.StatusForbidden {
		return "", fmt.Errorf("list %s: status %d", resource, code)
	}
	code, err = apiGetJSON(ctx, env, client, token, "/api/v1/namespaces/"+url.PathEscape(ns)+"/"+resource+q, into)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("list %s in %s: status %d", resource, ns, code)
	}
	return ns, nil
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
