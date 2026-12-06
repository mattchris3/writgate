// Command console is a small web page that shows what writgate does, one
// component at a time. Everything it shows is real: it starts the writgate
// binary the way an agent's host would, calls tools through it against the
// mock payments API, and reads the audit log writgate wrote.
//
//	docker compose -f examples/console/compose.yaml up --build
//
// Then open http://localhost:8090. Without Docker, with the payments API on
// localhost:8000 and writgate on the PATH:
//
//	go run ./examples/console
package main

import (
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"time"
)

//go:embed static
var static embed.FS

func main() {
	if err := run(); err != nil {
		log.Fatalf("console: %v", err)
	}
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8090", "address to serve the console on")
	bin := flag.String("writgate", "writgate", "the writgate binary")
	spec := flag.String("spec", "examples/payments-api/openapi.json", "the payments API's OpenAPI spec")
	flag.Parse()

	c := &console{
		bin:    *bin,
		spec:   *spec,
		api:    envOr("PAYMENTS_API_URL", "http://localhost:8000"),
		apiKey: envOr("PAYMENTS_API_KEY", "sk_test_local"),
	}
	if err := c.init(); err != nil {
		return err
	}
	defer c.close()

	pages, err := fs.Sub(static, "static")
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(pages))
	mux.HandleFunc("GET /api/state", c.handle(func(*request) (any, error) { return nil, nil }))
	mux.HandleFunc("POST /api/reset", c.handle(func(*request) (any, error) { return nil, c.reset() }))
	mux.HandleFunc("POST /api/policy", c.handle(func(r *request) (any, error) { return nil, c.setAllowed(r.Tool, r.Allow) }))
	mux.HandleFunc("POST /api/call", c.handle(func(r *request) (any, error) { return c.call(r.Tool, r.Args, r.Transport) }))
	mux.HandleFunc("POST /api/crash", c.handle(func(r *request) (any, error) { return nil, c.crash(r.Args) }))
	mux.HandleFunc("POST /api/restart", c.handle(func(r *request) (any, error) { return nil, c.restart(r.Reachable) }))
	mux.HandleFunc("POST /api/tamper", c.handle(func(r *request) (any, error) { return nil, c.tamper(r.Seq) }))
	mux.HandleFunc("POST /api/restore", c.handle(func(*request) (any, error) { return nil, c.restore() }))

	// The console acts on whatever asks, so a page on another site must
	// not be able to ask.
	srv := &http.Server{
		Addr:              *listen,
		Handler:           http.NewCrossOriginProtection().Handler(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("console: http://%s", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// request is the body of every POST.
type request struct {
	Tool      string         `json:"tool"`
	Args      map[string]any `json:"args"`
	Transport string         `json:"transport"`
	Allow     bool           `json:"allow"`
	Reachable bool           `json:"reachable"`
	Seq       int            `json:"seq"`
}

// handle runs one action at a time and answers with its result and the
// state afterwards, so the page always redraws from what is true.
func (c *console) handle(action func(*request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req request
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
				respond(w, http.StatusBadRequest, map[string]any{"error": "bad request: " + err.Error()})
				return
			}
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		result, err := action(&req)
		out := map[string]any{"result": result}
		if err != nil {
			out["error"] = err.Error()
		}
		state, serr := c.state()
		if serr != nil {
			respond(w, http.StatusInternalServerError, map[string]any{"error": fmt.Sprintf("read state: %v", serr)})
			return
		}
		out["state"] = state
		respond(w, http.StatusOK, out)
	}
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
