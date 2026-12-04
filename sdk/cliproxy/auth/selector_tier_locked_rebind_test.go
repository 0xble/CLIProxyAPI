package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	executor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// A tier-locked selector always rebinds on failover, so a per-model "never"
// list must not switch on its exact-model preference.
func TestTierLockedSelectorIgnoresRebindOnModels(t *testing.T) {
	models := []string{"claude-opus-4-1"}
	locked := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{TTL: time.Hour, TierLocked: true, RebindOnModels: models})
	defer locked.Stop()
	if locked.hasPerModelRebindNever() {
		t.Fatal("tier-locked selector honored session-affinity-rebind-on-models")
	}
	unlocked := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{TTL: time.Hour, RebindOnModels: models})
	defer unlocked.Stop()
	if !unlocked.hasPerModelRebindNever() {
		t.Fatal("control: selector without tier lock ignored session-affinity-rebind-on-models")
	}
}

// Call sites pick through pickNextMixedWithLazyDiscovery, which must keep
// Claude traffic shaping: a background request past the hourly cap waits.
func TestPickNextMixedWithLazyDiscoveryAppliesTrafficShaping(t *testing.T) {
	m := NewManager(nil, &FillFirstSelector{}, nil)
	m.RegisterExecutor(schedulerProviderTestExecutor{provider: "claude"})
	clock := &trafficTestClock{now: time.Now()}
	m.SetContinuityClockForTest(clock)
	a := shapedAuth("lazy-discovery-traffic", false)
	if _, err := m.Register(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	const model = "lazy-discovery-traffic-model"
	registerSchedulerModels(t, "claude", model, a.ID)
	pick := func(header http.Header) {
		t.Helper()
		ctx, opts := m.consumeTrafficClass(context.Background(), executor.Options{Headers: header}, false)
		got, _, _, err := m.pickNextMixedWithLazyDiscovery(ctx, []string{"claude"}, model, opts, nil)
		if err != nil || got == nil || got.ID != a.ID {
			t.Fatalf("pick = %v, %v; want %s", got, err, a.ID)
		}
	}
	pick(http.Header{"X-Session-Id": {"first"}})
	if starts := len(m.trafficAccountFor(a.ID).starts); starts != 1 {
		t.Fatalf("recorded traffic starts = %d, want 1", starts)
	}
	pick(http.Header{requestClassHeader: {"background"}})
	if clock.waited != time.Minute {
		t.Fatalf("background pick past the hourly cap waited %s, want the 1m soft wait", clock.waited)
	}
}
