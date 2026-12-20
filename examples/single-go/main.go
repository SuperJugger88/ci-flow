package main

import (
	"fmt"
	"net/http"
	"time"
)

var (
	version = "dev"
	commit  = "local"
)

func statusPayload() string {
	return fmt.Sprintf(`{"status":"ok","version":%q,"commit":%q}`, version, commit)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(statusPayload()))
	})
	srv := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	_ = srv.ListenAndServe()
}
