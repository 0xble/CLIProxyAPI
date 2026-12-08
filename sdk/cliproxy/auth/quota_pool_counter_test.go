package auth

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

const quotaPoolTestProvider = "kimi"

func quotaPoolTestKV(t *testing.T) {
	t.Helper()
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "kv.db")); err != nil {
		t.Fatalf("ConfigureLocal: %v", err)
	}
	t.Cleanup(func() { _ = kvstore.ShutdownLocal() })
}

func quotaPoolTestConfig() *internalconfig.Config {
	cfg := quotaBindTestConfig()
	cfg.Routing.QuotaRouting.Allowance = 100
	cfg.Routing.QuotaRouting.Pools = []internalconfig.QuotaPoolConfig{{
		Name:     "kimi-plan",
		Provider: quotaPoolTestProvider,
		Windows: []internalconfig.QuotaPoolWindowConfig{
			{Kind: "5h", Limit: 100, Unit: "requests", ResetRule: "2026-01-01T00:00:00Z"},
			{Kind: "weekly", Limit: 1000, Unit: "requests", ResetRule: "2026-01-01T00:00:00Z"},
		},
	}}
	return cfg
}

func quotaPoolTestWindow(t *testing.T, snapshot QuotaPoolsSnapshot, pool, kind string) QuotaPoolWindowSnapshot {
	t.Helper()
	for _, p := range snapshot.Pools {
		if p.Name != pool {
			continue
		}
		for _, w := range p.Windows {
			if w.Kind == kind {
				return w
			}
		}
	}
	t.Fatalf("pool %q window %q not in snapshot %+v", pool, kind, snapshot)
	return QuotaPoolWindowSnapshot{}
}

func quotaPoolTestCount(t *testing.T, m *Manager, authID, requestID string, now time.Time) {
	t.Helper()
	record := coreusage.Record{RequestID: requestID, Provider: quotaPoolTestProvider, AuthID: authID}
	if err := m.countQuotaPoolUsage(context.Background(), record, now); err != nil {
		t.Fatalf("countQuotaPoolUsage(%s): %v", requestID, err)
	}
}

func quotaPoolTestUsed(t *testing.T, w QuotaPoolWindowSnapshot) float64 {
	t.Helper()
	if w.UsedPercent == nil {
		t.Fatalf("%s used_percent is null: %+v", w.Kind, w)
	}
	return *w.UsedPercent
}

func TestQuotaPoolsHeaderPool(t *testing.T) {
	now := time.Now()
	account := &Auth{ID: "claude-a", Quota: quotaReading("claude", now, time.Minute, 40, 20)}
	manager, affinity := quotaBindFixture(t, "claude", "quota-pool-header", account)
	defer affinity.Stop()

	snapshot := manager.QuotaPools(context.Background(), now)
	if !snapshot.Enabled {
		t.Fatal("snapshot not enabled")
	}
	weekly := quotaPoolTestWindow(t, snapshot, "claude", "weekly")
	short := quotaPoolTestWindow(t, snapshot, "claude", "5h")
	if weekly.Source != "header" || short.Source != "header" {
		t.Fatalf("sources = %q, %q; want header", weekly.Source, short.Source)
	}
	if got := quotaPoolTestUsed(t, weekly); math.Abs(got-40) > 1e-6 {
		t.Fatalf("weekly used = %v, want 40", got)
	}
	if got := quotaPoolTestUsed(t, short); math.Abs(got-20) > 1e-6 {
		t.Fatalf("5h used = %v, want 20", got)
	}
	// Resets in 48h of 168h and 3h of 5h.
	if got := *weekly.ElapsedPercent; math.Abs(got-(1-48.0/168)*100) > 0.1 {
		t.Fatalf("weekly elapsed = %v", got)
	}
	if got := *short.ElapsedPercent; math.Abs(got-40) > 0.1 {
		t.Fatalf("5h elapsed = %v, want 40", got)
	}
	if weekly.Stale || weekly.ResetAt == nil || weekly.ObservedAt == nil {
		t.Fatalf("fresh header reading = %+v", weekly)
	}

	// A reading older than the max age is reported stale, not dropped.
	account.Quota = quotaReading("claude", now, time.Hour, 40, 20)
	old, _ := manager.GetByID(account.ID)
	old.Quota = account.Quota
	if _, err := manager.Update(WithSkipPersist(context.Background()), old); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if w := quotaPoolTestWindow(t, manager.QuotaPools(context.Background(), now), "claude", "weekly"); !w.Stale || w.UsedPercent == nil {
		t.Fatalf("old reading = %+v, want stale with a value", w)
	}
}

func TestQuotaPoolsCountedPool(t *testing.T) {
	quotaPoolTestKV(t)
	now := time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)
	manager, affinity := quotaBindFixture(t, quotaPoolTestProvider, "quota-pool-counted", &Auth{ID: "kimi-a"})
	defer affinity.Stop()
	manager.SetConfig(quotaPoolTestConfig())

	for i := 0; i < 25; i++ {
		quotaPoolTestCount(t, manager, "kimi-a", fmt.Sprintf("req-%d", i), now)
	}
	snapshot := manager.QuotaPools(context.Background(), now)
	short := quotaPoolTestWindow(t, snapshot, "kimi-plan", "5h")
	weekly := quotaPoolTestWindow(t, snapshot, "kimi-plan", "weekly")
	if short.Source != "counted" || weekly.Source != "counted" {
		t.Fatalf("sources = %q, %q; want counted", short.Source, weekly.Source)
	}
	if got := quotaPoolTestUsed(t, short); math.Abs(got-25) > 1e-9 {
		t.Fatalf("5h used = %v, want 25", got)
	}
	if got := quotaPoolTestUsed(t, weekly); math.Abs(got-2.5) > 1e-9 {
		t.Fatalf("weekly used = %v, want 2.5", got)
	}
	if short.Stale || weekly.Stale {
		t.Fatalf("a window counted by this process is stale: %+v %+v", short, weekly)
	}
	// 2026-12-08T10:30Z sits 30 minutes into its 5-hour window.
	if got := *short.ElapsedPercent; math.Abs(got-(float64(now.Sub(*short.ResetAt))/float64(5*time.Hour)+1)*100) > 1e-9 {
		t.Fatalf("5h elapsed = %v", got)
	}
	if short.ObservedAt == nil || !short.ObservedAt.Equal(now) {
		t.Fatalf("observed_at = %v, want %v", short.ObservedAt, now)
	}
}

func TestQuotaPoolsCountedRetryCountsOnce(t *testing.T) {
	quotaPoolTestKV(t)
	now := time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)
	manager, affinity := quotaBindFixture(t, quotaPoolTestProvider, "quota-pool-retry", &Auth{ID: "kimi-a"})
	defer affinity.Stop()
	manager.SetConfig(quotaPoolTestConfig())

	for i := 0; i < 3; i++ {
		quotaPoolTestCount(t, manager, "kimi-a", "same-request", now.Add(time.Duration(i)*time.Second))
	}
	if got := quotaPoolTestUsed(t, quotaPoolTestWindow(t, manager.QuotaPools(context.Background(), now), "kimi-plan", "5h")); math.Abs(got-1) > 1e-9 {
		t.Fatalf("a retried request counted %v%%, want 1%%", got)
	}
	// A failed or non-generating response is never counted.
	for _, record := range []coreusage.Record{
		{RequestID: "failed", Provider: quotaPoolTestProvider, AuthID: "kimi-a", Failed: true},
		{RequestID: "tokens", Provider: quotaPoolTestProvider, AuthID: "kimi-a", Generate: coreusage.GenerateFlag(false)},
		{RequestID: "other-provider", Provider: "codex", AuthID: "kimi-a"},
	} {
		if err := manager.countQuotaPoolUsage(context.Background(), record, now); err != nil {
			t.Fatalf("countQuotaPoolUsage(%s): %v", record.RequestID, err)
		}
	}
	if got := quotaPoolTestUsed(t, quotaPoolTestWindow(t, manager.QuotaPools(context.Background(), now), "kimi-plan", "5h")); math.Abs(got-1) > 1e-9 {
		t.Fatalf("uncounted responses changed used%% to %v", got)
	}
}

func TestQuotaPoolsCountedWindowResetStartsAtZero(t *testing.T) {
	quotaPoolTestKV(t)
	now := time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)
	manager, affinity := quotaBindFixture(t, quotaPoolTestProvider, "quota-pool-reset", &Auth{ID: "kimi-a"})
	defer affinity.Stop()
	manager.SetConfig(quotaPoolTestConfig())

	for i := 0; i < 40; i++ {
		quotaPoolTestCount(t, manager, "kimi-a", fmt.Sprintf("req-%d", i), now)
	}
	// Past the 5-hour reset the short window starts again from zero while the
	// weekly one keeps its count.
	after := now.Add(5 * time.Hour)
	snapshot := manager.QuotaPools(context.Background(), after)
	if got := quotaPoolTestUsed(t, quotaPoolTestWindow(t, snapshot, "kimi-plan", "5h")); got != 0 {
		t.Fatalf("5h used after reset = %v, want 0", got)
	}
	if got := quotaPoolTestUsed(t, quotaPoolTestWindow(t, snapshot, "kimi-plan", "weekly")); math.Abs(got-4) > 1e-9 {
		t.Fatalf("weekly used after the 5h reset = %v, want 4", got)
	}
	quotaPoolTestCount(t, manager, "kimi-a", "after-reset", after)
	if got := quotaPoolTestUsed(t, quotaPoolTestWindow(t, manager.QuotaPools(context.Background(), after), "kimi-plan", "5h")); math.Abs(got-1) > 1e-9 {
		t.Fatalf("5h used after the first post-reset response = %v, want 1", got)
	}
}

func TestQuotaPoolsCountedCrashResumesStale(t *testing.T) {
	quotaPoolTestKV(t)
	now := time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)
	first, affinity := quotaBindFixture(t, quotaPoolTestProvider, "quota-pool-crash", &Auth{ID: "kimi-a"})
	defer affinity.Stop()
	first.SetConfig(quotaPoolTestConfig())
	for i := 0; i < 30; i++ {
		quotaPoolTestCount(t, first, "kimi-a", fmt.Sprintf("req-%d", i), now)
	}

	// A restarted process has the stored total but has counted nothing yet.
	restarted := NewManager(nil, nil, nil)
	restarted.SetConfig(quotaPoolTestConfig())
	if _, err := restarted.Register(WithSkipPersist(context.Background()), &Auth{ID: "kimi-a", Provider: quotaPoolTestProvider, Status: StatusActive}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	short := quotaPoolTestWindow(t, restarted.QuotaPools(context.Background(), now), "kimi-plan", "5h")
	if got := quotaPoolTestUsed(t, short); math.Abs(got-30) > 1e-9 {
		t.Fatalf("resumed used = %v, want the stored 30", got)
	}
	if !short.Stale {
		t.Fatalf("a resumed reading must stay stale until the next counted response: %+v", short)
	}

	quotaPoolTestCount(t, restarted, "kimi-a", "post-restart", now.Add(time.Minute))
	short = quotaPoolTestWindow(t, restarted.QuotaPools(context.Background(), now.Add(time.Minute)), "kimi-plan", "5h")
	if got := quotaPoolTestUsed(t, short); math.Abs(got-31) > 1e-9 || short.Stale {
		t.Fatalf("after the next counted response = %+v, want 31 and fresh", short)
	}
}

func TestQuotaPoolsReservationRaisesUsedPercent(t *testing.T) {
	now := time.Now()
	account := &Auth{ID: "claude-a", Quota: quotaReading("claude", now, time.Minute, 40, 20)}
	manager, affinity := quotaBindFixture(t, "claude", "quota-pool-reservation", account)
	defer affinity.Stop()

	before := manager.QuotaPools(context.Background(), now)
	binder := manager.quotaBinder()
	binder.mu.Lock()
	binder.reserve(account.ID, now, 2, 5)
	binder.mu.Unlock()
	after := manager.QuotaPools(context.Background(), now)

	for kind, want := range map[string]float64{"weekly": 2, "5h": 5} {
		delta := quotaPoolTestUsed(t, quotaPoolTestWindow(t, after, "claude", kind)) - quotaPoolTestUsed(t, quotaPoolTestWindow(t, before, "claude", kind))
		if math.Abs(delta-want) > 1e-9 {
			t.Fatalf("%s used rose by %v, want the %v reserved points", kind, delta, want)
		}
	}
}

func TestQuotaBindScoresCountedProvider(t *testing.T) {
	quotaPoolTestKV(t)
	model := "quota-bind-kimi"
	busy := &Auth{ID: "kimi-busy", Attributes: map[string]string{"priority": "5"}}
	idle := &Auth{ID: "kimi-idle", Attributes: map[string]string{"priority": "1"}}
	manager, affinity := quotaBindFixture(t, quotaPoolTestProvider, model, busy, idle)
	defer affinity.Stop()
	manager.SetConfig(quotaPoolTestConfig())

	now := time.Now()
	for i := 0; i < 60; i++ {
		quotaPoolTestCount(t, manager, busy.ID, fmt.Sprintf("busy-%d", i), now)
	}
	for i := 0; i < 5; i++ {
		quotaPoolTestCount(t, manager, idle.ID, fmt.Sprintf("idle-%d", i), now)
	}
	got, err := quotaBindPick(t, manager, quotaPoolTestProvider, model, quotaBindTestIncluded, "exec-kimi", "background")
	if err != nil || got == nil || got.ID != idle.ID {
		t.Fatalf("counted bind = %v, %v; want the account with the most spare", got, err)
	}
}

func TestQuotaBindProviderWidensToCountedPools(t *testing.T) {
	pools := quotaPoolsByProvider(quotaPoolTestConfig())
	for _, tc := range []struct {
		provider   string
		candidates []*Auth
		want       string
		ok         bool
	}{
		{"claude", nil, "claude", true},
		{"codex", nil, "codex", true},
		{quotaPoolTestProvider, nil, quotaPoolTestProvider, true},
		{"unconfigured", nil, "", false},
		{"mixed", []*Auth{{Provider: quotaPoolTestProvider}, {Provider: quotaPoolTestProvider}}, quotaPoolTestProvider, true},
		{"mixed", []*Auth{{Provider: quotaPoolTestProvider}, {Provider: "claude"}}, "", false},
		{"mixed", []*Auth{{Provider: "unconfigured"}}, "", false},
	} {
		got, ok := quotaBindProvider(tc.provider, tc.candidates, pools)
		if got != tc.want || ok != tc.ok {
			t.Errorf("quotaBindProvider(%q) = %q, %t; want %q, %t", tc.provider, got, ok, tc.want, tc.ok)
		}
	}
}

func TestQuotaPoolsDisabledRoutingReportsNothing(t *testing.T) {
	manager := NewManager(nil, nil, nil)
	cfg := quotaPoolTestConfig()
	cfg.Routing.QuotaRouting.Enabled = false
	manager.SetConfig(cfg)
	if snapshot := manager.QuotaPools(context.Background(), time.Now()); snapshot.Enabled || len(snapshot.Pools) != 0 {
		t.Fatalf("disabled snapshot = %+v", snapshot)
	}
}
