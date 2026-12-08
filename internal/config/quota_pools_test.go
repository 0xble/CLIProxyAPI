package config

import (
	"strings"
	"testing"
	"time"
)

func quotaPoolTestConfig(mutate func(*QuotaPoolConfig)) *Config {
	pool := QuotaPoolConfig{Name: " Kimi ", Provider: " Kimi ", Windows: []QuotaPoolWindowConfig{
		{Kind: " 5H ", Limit: 100, Unit: "Requests", ResetRule: "2026-01-01T00:00:00Z"},
		{Kind: "monthly", Limit: 5000, Unit: "tokens", ResetRule: "2026-01-15T00:00:00Z"},
	}}
	if mutate != nil {
		mutate(&pool)
	}
	cfg := &Config{}
	cfg.Routing.QuotaRouting.Enabled = true
	cfg.Routing.QuotaRouting.Pools = []QuotaPoolConfig{pool}
	cfg.NormalizeQuotaPools()
	return cfg
}

func TestValidateQuotaPools(t *testing.T) {
	if err := quotaPoolTestConfig(nil).ValidateQuotaPools(); err != nil {
		t.Fatalf("valid pool: %v", err)
	}
	for name, tc := range map[string]struct {
		mutate func(*QuotaPoolConfig)
		want   string
	}{
		"header provider": {func(p *QuotaPoolConfig) { p.Provider = "codex" }, "reports quota headers"},
		"no windows":      {func(p *QuotaPoolConfig) { p.Windows = nil }, "windows is required"},
		"bad kind":        {func(p *QuotaPoolConfig) { p.Windows[0].Kind = "daily" }, "kind must be"},
		"bad unit":        {func(p *QuotaPoolConfig) { p.Windows[0].Unit = "credits" }, "unit must be"},
		"zero limit":      {func(p *QuotaPoolConfig) { p.Windows[0].Limit = 0 }, "limit must be positive"},
		"bad reset rule":  {func(p *QuotaPoolConfig) { p.Windows[0].ResetRule = "monday" }, "RFC3339"},
		"monthly day 31":  {func(p *QuotaPoolConfig) { p.Windows[1].ResetRule = "2026-01-31T00:00:00Z" }, "days 1 to 28"},
		"repeated kind":   {func(p *QuotaPoolConfig) { p.Windows[1].Kind = "5h" }, "repeats kind"},
	} {
		t.Run(name, func(t *testing.T) {
			err := quotaPoolTestConfig(tc.mutate).ValidateQuotaPools()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
	disabled := quotaPoolTestConfig(func(p *QuotaPoolConfig) { p.Windows = nil })
	disabled.Routing.QuotaRouting.Enabled = false
	if err := disabled.ValidateQuotaPools(); err != nil {
		t.Fatalf("disabled routing validated pools: %v", err)
	}
}

func TestQuotaPoolPaceBoostDefaultsTrue(t *testing.T) {
	if !(QuotaPoolConfig{}).PaceBoostEnabled() {
		t.Fatal("pace_boost must default to true")
	}
	off := false
	if (QuotaPoolConfig{PaceBoost: &off}).PaceBoostEnabled() {
		t.Fatal("pace_boost false ignored")
	}
}

func TestQuotaPoolWindowBounds(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)
	short := QuotaPoolWindowConfig{Kind: "5h", Limit: 1, Unit: "requests", ResetRule: "2026-01-01T00:00:00Z"}
	start, end, ok := short.Bounds(now)
	if !ok || end.Sub(start) != 5*time.Hour || now.Before(start) || !now.Before(end) {
		t.Fatalf("5h bounds = %v, %v, %t", start, end, ok)
	}
	monthly := QuotaPoolWindowConfig{Kind: "monthly", Limit: 1, Unit: "tokens", ResetRule: "2026-01-15T06:00:00Z"}
	start, end, ok = monthly.Bounds(now)
	if !ok || !start.Equal(time.Date(2026, 11, 15, 6, 0, 0, 0, time.UTC)) || !end.Equal(time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC)) {
		t.Fatalf("monthly bounds = %v, %v, %t", start, end, ok)
	}
}

func TestQuotaPoolMonthlyAnchorUsesUTCDay(t *testing.T) {
	// 2026-01-28T23:00-05:00 is 2026-01-29T04:00Z, so the monthly anchor day is 29.
	window := QuotaPoolWindowConfig{Kind: QuotaPoolWindowMonthly, Limit: 10, Unit: QuotaPoolUnitRequests, ResetRule: "2026-01-28T23:00:00-05:00"}
	if _, _, ok := window.Bounds(time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC)); ok {
		t.Fatal("anchor on UTC day 29 must not produce bounds")
	}
	window.ResetRule = "2026-01-29T00:00:00+05:00"
	start, _, ok := window.Bounds(time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC))
	if !ok || start.Day() != 28 {
		t.Fatalf("anchor on UTC day 28 start = %v ok = %v", start, ok)
	}
}
