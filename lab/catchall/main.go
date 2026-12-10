// Command catchall is a negative control for the demo lab: it listens on
// every port a reachable probe understands and answers every request with
// 200 and the same body, like a single-page app's catch-all route or a
// health endpoint served on every path. reachable must report none of
// these ports as an exposed service. It stores and runs nothing.
//
//	catchall -mode html|json
package main

import (
	"flag"
	"log"
	"net/http"
	"strconv"

	"github.com/shipnines/reachable/internal/checks"
)

func handler(mode string) http.Handler {
	ctype, body := "text/html; charset=utf-8", "<!doctype html><html><head><title>app</title></head><body><div id=\"root\"></div></body></html>\n"
	if mode == "json" {
		ctype, body = "application/json", `{"status":"ok","items":[],"data":{},"version":"1.0.0"}`+"\n"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", ctype)
		_, _ = w.Write([]byte(body))
	})
}

func main() {
	mode := flag.String("mode", "html", "response body: html or json")
	flag.Parse()
	if *mode != "html" && *mode != "json" {
		log.Fatalf("unknown -mode %q", *mode)
	}
	h := handler(*mode)
	ports := checks.ProbePorts()
	for _, p := range ports {
		addr := ":" + strconv.Itoa(p)
		go func() { log.Println(http.ListenAndServe(addr, h)) }()
	}
	log.Printf("catchall (%s) listening on %d ports", *mode, len(ports))
	select {}
}
