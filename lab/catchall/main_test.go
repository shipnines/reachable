package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/checks"
)

func TestCatchallAnswersEveryPath(t *testing.T) {
	for _, mode := range []string{"html", "json"} {
		srv := httptest.NewServer(handler(mode))
		for _, p := range []string{"/", "/api/datasources", "/v2/_catalog?n=1", "/actuator", "/api/kernels"} {
			resp, err := http.Get(srv.URL + p)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || (mode == "json") != strings.HasPrefix(string(b), "{") {
				t.Errorf("%s %s: %d %q", mode, p, resp.StatusCode, b)
			}
		}
		srv.Close()
	}
}

func TestProbePortsCoverCommonPorts(t *testing.T) {
	ports := map[int]bool{}
	for _, p := range checks.ProbePorts() {
		ports[p] = true
	}
	for _, p := range []int{80, 3000, 6379, 8080, 9200} {
		if !ports[p] {
			t.Errorf("port %d missing from ProbePorts", p)
		}
	}
	if ports[10248] {
		t.Error("loopback-only port listed")
	}
}
