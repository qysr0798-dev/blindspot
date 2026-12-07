package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type evalRule struct {
	ID   string `json:"id"`
	Rule Rule   `json:"rule"`
}

type evalRequest struct {
	Rules  []evalRule       `json:"rules"`
	Events []map[string]any `json:"events"`
}

type evalResult struct {
	ID      string `json:"id"`
	Matches []int  `json:"matches"`
	EvalNs  int64  `json:"eval_ns"`
	Error   string `json:"error,omitempty"`
}

type evalResponse struct {
	Results []evalResult `json:"results"`
	Events  int          `json:"events"`
}

const maxBody = 256 << 20 // 256 MiB

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Evaluate runs every rule over every event. A broken rule reports its error
// without failing the others.
func Evaluate(req evalRequest) evalResponse {
	resp := evalResponse{Events: len(req.Events), Results: make([]evalResult, 0, len(req.Rules))}
	for _, r := range req.Rules {
		res := evalResult{ID: r.ID, Matches: []int{}}
		cr, err := Compile(r.Rule)
		if err != nil {
			res.Error = err.Error()
			resp.Results = append(resp.Results, res)
			continue
		}
		start := time.Now()
		for i, ev := range req.Events {
			if cr.Match(ev) {
				res.Matches = append(res.Matches, i)
			}
		}
		res.EvalNs = time.Since(start).Nanoseconds()
		resp.Results = append(resp.Results, res)
	}
	return resp
}

func handleEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST only"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	var req evalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	writeJSON(w, 200, Evaluate(req))
}

func handleValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST only"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var rule Rule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "invalid JSON: " + err.Error()})
		return
	}
	if _, err := Compile(rule); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// healthcheck probes the running engine; used by Docker (the distroless image has no shell or curl).
func healthcheck(addr string) int {
	host := addr
	if strings.HasPrefix(host, "0.0.0.0:") {
		host = "127.0.0.1:" + strings.TrimPrefix(host, "0.0.0.0:")
	}
	c := &http.Client{Timeout: 3 * time.Second}
	r, err := c.Get("http://" + host + "/health")
	if err != nil {
		return 1
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return 1
	}
	return 0
}

func main() {
	addr := os.Getenv("ENGINE_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8088"
	}
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(healthcheck(addr))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok", "service": "blindspot-engine"})
	})
	mux.HandleFunc("/v1/evaluate", handleEvaluate)
	mux.HandleFunc("/v1/validate", handleValidate)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      120 * time.Second,
	}
	log.Printf("blindspot-engine listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}
