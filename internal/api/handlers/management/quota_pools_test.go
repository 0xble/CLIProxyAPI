package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestGetQuotaPoolsReturnsRegistryAndReadings(t *testing.T) {
	gin.SetMode(gin.TestMode)
	manager := coreauth.NewManager(nil, nil, nil)
	cfg := &config.Config{AuthDir: t.TempDir()}
	cfg.Routing.QuotaRouting.Enabled = true
	cfg.Routing.QuotaRouting.Pools = []config.QuotaPoolConfig{{Name: "kimi-plan", Provider: "kimi", Windows: []config.QuotaPoolWindowConfig{
		{Kind: "5h", Limit: 100, Unit: "requests", ResetRule: "2026-01-01T00:00:00Z"},
	}}}
	manager.SetConfig(cfg)
	if _, err := manager.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{ID: "kimi-a", Provider: "kimi", Status: coreauth.StatusActive}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	h := NewHandlerWithoutConfigFilePath(cfg, manager)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/quota/pools", nil)
	h.GetQuotaPools(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Enabled bool `json:"enabled"`
		Pools   []struct {
			Name      string `json:"name"`
			Source    string `json:"source"`
			PaceBoost bool   `json:"pace_boost"`
			Windows   []struct {
				Kind           string   `json:"kind"`
				Limit          int64    `json:"limit"`
				UsedPercent    *float64 `json:"used_percent"`
				ElapsedPercent *float64 `json:"elapsed_percent"`
				Source         string   `json:"source"`
				Stale          bool     `json:"stale"`
			} `json:"windows"`
		} `json:"pools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	names := map[string]string{}
	for _, pool := range body.Pools {
		names[pool.Name] = pool.Source
	}
	if !body.Enabled || names["claude"] != "header" || names["codex"] != "header" || names["kimi-plan"] != "counted" {
		t.Fatalf("registry = %v, enabled %t", names, body.Enabled)
	}
	for _, pool := range body.Pools {
		if pool.Name != "kimi-plan" {
			continue
		}
		window := pool.Windows[0]
		// Nothing was counted, so the reading is stale rather than a fresh zero.
		if !pool.PaceBoost || window.Kind != "5h" || window.Limit != 100 || window.Source != "counted" || !window.Stale {
			t.Fatalf("counted window = %+v", window)
		}
	}
}

func TestGetQuotaPoolsWithoutManager(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, nil)
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/quota/pools", nil)
	h.GetQuotaPools(ctx)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", rec.Code)
	}
}
