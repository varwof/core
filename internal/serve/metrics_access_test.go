// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/varwof/core/auth"
	"github.com/varwof/core/internal"
	"github.com/varwof/core/internal/routing"
)

// metricsGateServer builds a full mux whose ServeConfig is customized per test,
// so the /metrics access policy (gate in ServeHTTP + route auth) can be verified
// independent of the routes.json file defaults.
func metricsGateServer(t *testing.T, mutate func(*internal.ServeConfig)) *httptest.Server {
	t.Helper()
	d := newTestDB(t)
	seedAdmin(t, d)
	cfg := internal.DefaultConfig()
	cfg.Serve.Addr = ":0"
	cfg.Serve.Static = ""
	if mutate != nil {
		mutate(&cfg.Serve)
	}
	srv := NewFull(&cfg, d, nil, nil, nil)
	ts := httptest.NewServer(WrapHandler(srv))
	t.Cleanup(ts.Close)
	return ts
}

func TestMetricsGate_DisabledByDefault(t *testing.T) {
	ts := metricsGateServer(t, nil)
	resp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("default metrics_enabled=false: GET /metrics = %d, want 404", resp.StatusCode)
	}

	// Even an authenticated admin must not reach a disabled endpoint.
	resp2 := authedGet(t, ts, "/metrics")
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("admin GET /metrics with endpoint disabled = %d, want 404", resp2.StatusCode)
	}
}

func TestMetricsGate_Enabled_RequiresAuth(t *testing.T) {
	ts := metricsGateServer(t, func(c *internal.ServeConfig) {
		c.MetricsEnabled = internal.BoolPtr(true)
	})
	if resp := mustGet(t, ts, "/metrics", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("enabled + no auth: GET /metrics = %d, want 401", resp.StatusCode)
	}

	// Admin carries metrics:read → 200.
	resp := authedGet(t, ts, "/metrics")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin GET /metrics = %d, want 200", resp.StatusCode)
	}
}

func TestMetricsGate_Enabled_PublicExplicit(t *testing.T) {
	ts := metricsGateServer(t, func(c *internal.ServeConfig) {
		c.MetricsEnabled = internal.BoolPtr(true)
		c.MetricsPublic = internal.BoolPtr(true)
	})
	if resp := mustGet(t, ts, "/metrics", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics_public=true: GET /metrics = %d, want 200", resp.StatusCode)
	}
}

func TestMetricsGate_PublicButDisabled(t *testing.T) {
	// metrics_public=true must NOT resurrect a disabled endpoint.
	ts := metricsGateServer(t, func(c *internal.ServeConfig) {
		c.MetricsPublic = internal.BoolPtr(true)
	})
	if resp := mustGet(t, ts, "/metrics", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("metrics_public=true + disabled: GET /metrics = %d, want 404", resp.StatusCode)
	}
}

func TestMetricsGate_TokenRequired(t *testing.T) {
	ts := metricsGateServer(t, func(c *internal.ServeConfig) {
		c.MetricsEnabled = internal.BoolPtr(true)
		c.MetricsPublic = internal.BoolPtr(true)
		c.MetricsToken = "scrape-secret"
	})
	if resp := mustGet(t, ts, "/metrics", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token configured, no token: GET /metrics = %d, want 401", resp.StatusCode)
	}
	if resp := mustGet(t, ts, "/metrics", "Bearer wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token configured, wrong token: GET /metrics = %d, want 401", resp.StatusCode)
	}
	if resp := mustGet(t, ts, "/metrics", "Bearer scrape-secret"); resp.StatusCode != http.StatusOK {
		t.Fatalf("token configured, correct token: GET /metrics = %d, want 200", resp.StatusCode)
	}

	// Token gate is independent of user auth: admin without token still 401.
	resp := authedGet(t, ts, "/metrics")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin WITHOUT token despite token configured: GET /metrics = %d, want 401", resp.StatusCode)
	}
}

func TestMetricsGate_TokenOnAuthedPath(t *testing.T) {
	// With public=false, both layers apply: token AND route auth.
	ts := metricsGateServer(t, func(c *internal.ServeConfig) {
		c.MetricsEnabled = internal.BoolPtr(true)
		c.MetricsToken = "scrape-secret"
	})
	if resp := mustGet(t, ts, "/metrics", "Bearer scrape-secret"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token correct but no user auth: GET /metrics = %d, want 401", resp.StatusCode)
	}
}

func TestMetricsGate_RoleWithoutMetricsReadDenied(t *testing.T) {
	// Basic-auth users are assigned the operator role (cert-first auth). An
	// operator policy without metrics:read must be denied (403) by the route
	// rules auth path, proving the gate falls through to real authorization.
	prev := auth.GetPolicy()
	defer auth.SetPolicy(prev)
	p, err := auth.LoadPolicyData([]byte(`{
		"version":"v2",
		"roles":{
			"operator":{"grants":["ca:list","cert:list","log:read","web:view"]}
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	auth.SetPolicy(p)

	d := newTestDB(t)
	seedAdmin(t, d)
	cfg := internal.DefaultConfig()
	cfg.Serve.Addr = ":0"
	cfg.Serve.Static = ""
	cfg.Serve.MetricsEnabled = internal.BoolPtr(true)
	srv := NewFull(&cfg, d, nil, nil, nil)
	ts := httptest.NewServer(WrapHandler(srv))
	defer ts.Close()

	resp := authedGet(t, ts, "/metrics")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("operator without metrics:read: GET /metrics = %d, want 403", resp.StatusCode)
	}
}

func mustGet(t *testing.T, ts *httptest.Server, path, bearer string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// TestEnforceMetricsExposure_PrunesPublic verifies the file-level backstop:
// /metrics is never public unless metrics_public=true, even when a routes file
// reintroduces it into public_paths.
func TestEnforceMetricsExposure_PrunesPublic(t *testing.T) {
	var rr *routing.RouteRules
	var err error
	rr, err = routing.LoadData([]byte(`{
		"version":"v1",
		"public_paths":["/metrics","/healthz"],
		"rules":[{"method":"GET","path":"/metrics","permission":"metrics:read"}]}`))
	if err != nil {
		t.Fatal(err)
	}

	cfg := internal.DefaultConfig() // MetricsPublic nil → not public
	enforceMetricsExposure(rr, &cfg)
	if rr.IsPublic("/metrics") {
		t.Fatal("/metrics should be pruned from public set when metrics_public is not true")
	}

	rr2, err := routing.LoadData([]byte(`{
		"version":"v1",
		"public_paths":["/metrics"],
		"rules":[{"method":"GET","path":"/metrics","permission":"metrics:read"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Serve.MetricsPublic = internal.BoolPtr(true)
	enforceMetricsExposure(rr2, &cfg)
	if !rr2.IsPublic("/metrics") {
		t.Fatal("/metrics should stay public when metrics_public=true")
	}
}
