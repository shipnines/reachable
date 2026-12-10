package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/shipnines/reachable/internal/check"
)

const mongoExpressHome = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Home - Mongo Express</title>
<link href="/public/css/bootstrap.min.css" rel="stylesheet"></head><body><div class="container">
<h4>Databases</h4><table class="table"><tr><td><a href="/db/admin/" class="btn">View</a></td><td><h3><a href="/db/admin/">admin</a></h3></td></tr>
<tr><td><a href="/db/secret-customers/" class="btn">View</a></td><td><h3><a href="/db/secret-customers/">secret-customers</a></h3></td></tr>
</table></div></body></html>`

func TestProbeMongoExpress(t *testing.T) {
	f, err := probeMongoExpress(context.Background(), testEnv(t), jsonServer(t, "/", 200, mongoExpressHome))
	if err != nil || f == nil || f.ID != "network.unauth_services.mongo_express" || f.Severity != check.Critical {
		t.Fatalf("got %+v, %v", f, err)
	}
	if strings.Contains(f.Evidence, "secret") || strings.Contains(f.Evidence, "admin") {
		t.Errorf("evidence %q", f.Evidence)
	}
}

func TestProbeMongoExpressLookalikes(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"basic auth on":          {http.StatusUnauthorized, "Unauthorized"},
		"title without db links": {200, `<html><head><title>Home - Mongo Express</title></head><body>Error: could not connect</body></html>`},
		"db links, other title":  {200, `<html><head><title>CouchDB</title></head><body><a href="/db/x/">x</a></body></html>`},
		"name outside the title": {200, `<html><head><title>Docs</title></head><body>Mongo Express setup <a href="/db/x/">x</a></body></html>`},
		"json":                   {200, `{"title":"Mongo Express","href":"/db/"}`},
		"no title end":           {200, `<title>Mongo Express <a href="/db/x/">`},
	} {
		if f, _ := probeMongoExpress(context.Background(), testEnv(t), jsonServer(t, "/", c.status, c.body)); f != nil {
			t.Errorf("%s: unexpected finding %+v", name, f)
		}
	}
}
