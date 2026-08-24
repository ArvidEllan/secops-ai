// SecOps AI core API server (Go). Zero third-party dependencies.
//
// Environment:
//
//	SECOPS_BIND            default 0.0.0.0
//	SECOPS_HTTP_PORT       default 8080
//	SECOPS_SEED_DIR        default ../data/seed  (relative to binary cwd)
//	SECOPS_RUNTIME_DIR     default ../data/runtime
//	SECOPS_AUDIT_DIR       default ../logs/mcp-audit
//	SECOPS_APPS_DIR        default ../apps
//	SECOPS_ALLOW_PRIVATE_TARGETS  "true" permits http-check against private IPs (lab only)
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"secops/core-api/internal/api"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func atoiOr(s string, def int) int {
	n := 0
	if _, err := fmt.Sscanf(s, "%d", &n); err == nil && n > 0 {
		return n
	}
	return def
}

func abs(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return a
}

func root() string {
	// repo root = two levels above the binary's working dir when run from
	// services/core-api; fall back to cwd (container layout mounts at /app).
	wd, _ := os.Getwd()
	for _, candidate := range []string{wd, filepath.Dir(wd), "/app"} {
		if _, err := os.Stat(filepath.Join(candidate, "data", "seed", "services.json")); err == nil {
			return candidate
		}
	}
	return wd
}

func main() {
	base := root()
	cfg := api.Config{
		Bind:                env("SECOPS_BIND", "0.0.0.0"),
		Port:                atoiOr(env("SECOPS_HTTP_PORT", "8080"), 8080),
		SeedDir:             abs(env("SECOPS_SEED_DIR", filepath.Join(base, "data", "seed"))),
		RuntimeDir:          abs(env("SECOPS_RUNTIME_DIR", filepath.Join(base, "data", "runtime"))),
		AuditDir:            abs(env("SECOPS_AUDIT_DIR", filepath.Join(base, "logs", "mcp-audit"))),
		AppsDir:             abs(env("SECOPS_APPS_DIR", filepath.Join(base, "apps"))),
		AllowPrivateTargets: env("SECOPS_ALLOW_PRIVATE_TARGETS", "false") == "true",
	}

	srv, err := api.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "startup failed: %v\n", err)
		os.Exit(1)
	}

	addr := fmt.Sprintf("%s:%d", cfg.Bind, cfg.Port)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		fmt.Printf("SecOps AI core-api v%s listening on %s (bind %s)\n", api.Version, addr, cfg.Bind)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "listen error: %v\n", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	fmt.Println("shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	fmt.Println("stopped.")
}
