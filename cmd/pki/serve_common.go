// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/varwof/core/internal"
	"github.com/varwof/core/internal/serve"
	"github.com/varwof/engine/db"
	"github.com/varwof/engine/engine"
)

// Shared server state used by both the full (serve.go) and modular
// (serve_modular.go) entrypoints, independent of the host OS. Declared here
// (rather than in serve_unix.go) so the Windows build also compiles.
var (
	reloadFn        func()
	shutdownTimeout = 10 * time.Second
	localCfg        *internal.Config
)

func setReloadHandler(fn func()) {
	reloadFn = fn
}

func setShutdownTimeout(cfg *internal.Config) {
	if cfg != nil && cfg.Serve.ShutdownTimeout != "" {
		if d, err := time.ParseDuration(cfg.Serve.ShutdownTimeout); err == nil {
			shutdownTimeout = d
		}
	}
}

// startMetricsListener starts a dedicated /metrics listener on serve.metrics_addr
// (network-isolated scraping, e.g. 127.0.0.1:9102). Returns its http.Server or
// nil when not configured / not enabled. The address is read at startup:
// changing metrics_addr requires a restart (token/public/enabled are hot-reloadable).
func startMetricsListener(cfg *internal.Config, getEngine func() *engine.Engine, getConfig func() *internal.Config, getDB func() *db.DB) *http.Server {
	if cfg == nil || cfg.Serve.MetricsAddr == "" {
		return nil
	}
	if !internal.BoolOr(cfg.Serve.MetricsEnabled, false) {
		slog.Info("serve: metrics_addr set but metrics_enabled=false; dedicated listener not started", "addr", cfg.Serve.MetricsAddr)
		return nil
	}
	if cfg.Serve.MetricsToken == "" && !isLoopbackAddr(cfg.Serve.MetricsAddr) {
		slog.Warn("serve: metrics listener bound to a non-loopback address without serve.metrics_token; unauthenticated exposure", "addr", cfg.Serve.MetricsAddr)
	}
	h := serve.NewMetricsHandler(getEngine, getDB)
	h = serve.RequireMetricsToken(h, func() string {
		if c := getConfig(); c != nil {
			return c.Serve.MetricsToken
		}
		return ""
	})
	srv := &http.Server{Addr: cfg.Serve.MetricsAddr, Handler: h}
	go func() {
		slog.Info("serve: metrics (dedicated listener)", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("serve: metrics error", "error", err)
		}
	}()
	return srv
}

// isLoopbackAddr reports whether an address (host[:port]) targets the local
// machine only. Empty host resolves to the local interface, like :9102.
func isLoopbackAddr(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if host == "" || host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return strings.HasPrefix(host, "127.")
}
