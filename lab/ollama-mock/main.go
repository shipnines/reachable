// Command ollama-mock answers like an Ollama server with no authentication
// (GET /api/tags lists one model). It exists for the demo lab only: it
// runs nothing and stores nothing.
package main

import (
	"log"
	"net/http"
	"os"
)

func handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/tags", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":[{"name":"llama3.2:1b","model":"llama3.2:1b","size":1321098329}]}`))
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("Ollama is running"))
	})
	return mux
}

func main() {
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = ":11434"
	}
	log.Printf("ollama-mock listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, handler()))
}
