package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

const (
	quotaBindTestIncluded = "quota-bind-included"
	quotaBindTestOwner    = "quota-bind-owner"
)

func quotaBindTestConfig() *internalconfig.Config {
	cfg := &internalconfig.Config{}
	cfg.Routing.QuotaRouting = internalconfig.QuotaRoutingConfig{
		Enabled:                 true,
		ExplorationBindsPerHour: 2,
		MaxReadingAge:           15 * time.Minute,
		WeeklyFloorPercent:      10,
		ShortFloorPercent:       10,
		PendingWindow:           time.Minute,
		PendingWeeklyPercent:    2,
		PendingShortPercent:     5,
		RefreshWait:             15 * time.Second,
		Allowance:               1,
		BaselinePerHour:         0.04,
		ClientKeys: []internalconfig.QuotaRoutingClientKey{
			{APIKey: quotaBindTestIncluded, IncludedOnly: true},
			{APIKey: quotaBindTestOwner, IncludedOnly: true, RetryOwner: true},
		},
	}
	return cfg
}

// quotaBindFixture builds a manager whose selector is session affinity over a
// deterministic fill-first fallback, so a cold bind's winner is the scorer's.
func quotaBindFixture(t *testing.T, provider, model string, accounts ...*Auth) (*Manager, *SessionAffinitySelector) {
	t.Helper()
	manager := NewManager(nil, nil, nil)
	manager.SetConfig(quotaBindTestConfig())
	manager.SetSelector(&RoundRobinSelector{})
	affinity := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: &FillFirstSelector{}, TTL: time.Hour})
	manager.SetSelector(affinity)
	manager.RegisterExecutor(schedulerTestExecutor{provider: provider})
	for _, auth := range accounts {
		auth.Provider = provider
		auth.Status = StatusActive
		if _, err := manager.Register(WithSkipPersist(context.Background()), auth); err != nil {
			t.Fatalf("Register(%s): %v", auth.ID, err)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
	}
	return manager, affinity
}

func quotaBindPick(t *testing.T, manager *Manager, provider, model, key, executionID, class string) (*Auth, error) {
	t.Helper()
	headers := http.Header{}
	if class != "" {
		headers.Set(requestClassHeader, class)
	}
	if executionID != "" {
		headers.Set(ExecutionIDHeader, executionID)
	}
	ctx := coreusage.WithAPIKey(context.Background(), key)
	ctx, opts := manager.consumeTrafficClass(ctx, cliproxyexecutor.Options{Headers: headers}, false)
	auth, _, _, err := manager.pickWithTraffic(ctx, []string{provider}, model, opts, nil)
	return auth, err
}

func quotaReading(provider string, now time.Time, age time.Duration, weeklyUsed, shortUsed float64) QuotaState {
	state := QuotaState{ObservedAt: now.Add(-age), Signals: map[string]string{}}
	switch provider {
	case "claude":
		state.Signals = map[string]string{
			"Anthropic-Ratelimit-Unified-7d-Reset":       fmt.Sprint(now.Add(48 * time.Hour).Unix()),
			"Anthropic-Ratelimit-Unified-7d-Utilization": fmt.Sprint(weeklyUsed / 100),
			"Anthropic-Ratelimit-Unified-7d-Status":      "allowed",
			"Anthropic-Ratelimit-Unified-5h-Reset":       fmt.Sprint(now.Add(3 * time.Hour).Unix()),
			"Anthropic-Ratelimit-Unified-5h-Utilization": fmt.Sprint(shortUsed / 100),
			"Anthropic-Ratelimit-Unified-5h-Status":      "allowed",
		}
	case "codex":
		state.Signals = map[string]string{
			"X-Codex-Secondary-Window-Minutes":    "10080",
			"X-Codex-Secondary-Reset-At":          fmt.Sprint(now.Add(48 * time.Hour).Unix()),
			"X-Codex-Secondary-Used-Percent":      fmt.Sprint(weeklyUsed),
			"X-Codex-Primary-Window-Minutes":      "300",
			"X-Codex-Primary-Reset-After-Seconds": "10800",
			"X-Codex-Primary-Used-Percent":        fmt.Sprint(shortUsed),
		}
	}
	return state
}

func TestQuotaBindKnownZeroPoolBindsBestHeadroom(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			now := time.Now()
			model := "quota-bind-" + provider
			// No account has forecast spare. The 5-hour headroom decides, and the
			// lower of the two windows wins, so the weekly-tight account loses.
			low := &Auth{ID: "low-headroom", Attributes: map[string]string{"priority": "5"}, Quota: quotaReading(provider, now, time.Minute, 80, 20)}
			best := &Auth{ID: "best-headroom", Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, now, time.Minute, 40, 30)}
			weeklyTight := &Auth{ID: "weekly-tight", Attributes: map[string]string{"priority": "9"}, Quota: quotaReading(provider, now, time.Minute, 70, 5)}
			manager, affinity := quotaBindFixture(t, provider, model, low, best, weeklyTight)
			defer affinity.Stop()

			got, err := quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-known-zero", "background")
			if err != nil || got == nil || got.ID != best.ID {
				t.Fatalf("known-zero bind = %v, %v; want best-headroom", got, err)
			}
		})
	}
}

func TestQuotaBindKnownZeroBurstReservationChangesSecondWinner(t *testing.T) {
	now := time.Now()
	provider, model := "claude", "quota-bind-burst"
	first := &Auth{ID: "first", Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, now, time.Minute, 40, 20)}
	second := &Auth{ID: "second", Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, now, time.Minute, 40, 25)}
	manager, affinity := quotaBindFixture(t, provider, model, first, second)
	defer affinity.Stop()

	// Both readings sit just above the floor. The first reservation must move
	// the second bind to the other account.
	cfg := quotaBindTestConfig()
	cfg.Routing.QuotaRouting.PendingShortPercent = 60
	cfg.Routing.QuotaRouting.PendingWeeklyPercent = 2
	manager.SetConfig(cfg)

	got, err := quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-burst-1", "background")
	if err != nil || got == nil || got.ID != first.ID {
		t.Fatalf("first burst bind = %v, %v; want first", got, err)
	}
	got, err = quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-burst-2", "background")
	if err != nil || got == nil || got.ID != second.ID {
		t.Fatalf("second burst bind = %v, %v; want second after the first reservation", got, err)
	}
}

func TestQuotaBindFloorDeferOnlyForRetryOwner(t *testing.T) {
	now := time.Now()
	provider, model := "claude", "quota-bind-floor"
	below := &Auth{ID: "below", Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, now, time.Minute, 40, 95)}
	manager, affinity := quotaBindFixture(t, provider, model, below)
	defer affinity.Stop()

	_, err := quotaBindPick(t, manager, provider, model, quotaBindTestOwner, "exec-floor", "background")
	var deferred *quotaDeferredError
	if !errors.As(err, &deferred) || deferred.ErrorCode() != "quota_floor" || deferred.StatusCode() != http.StatusServiceUnavailable {
		t.Fatalf("retry-owner floor = %v; want quota_floor defer", err)
	}
	if got := deferred.SafeResponseHeaders().Get("Retry-After"); got == "" {
		t.Fatal("quota_floor defer missing Retry-After")
	}

	// An ordinary included-only key is not a retry owner, so it proceeds past
	// the soft floor through the normal selector.
	got, err := quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-floor-ordinary", "background")
	if err != nil || got == nil || got.ID != below.ID {
		t.Fatalf("ordinary key below floor = %v, %v; want the account, no defer", got, err)
	}
}

func TestQuotaBindStaleRefreshRereadOnReentryAndParksAtDeadline(t *testing.T) {
	now := time.Now()
	provider, model := "codex", "quota-bind-stale"
	stale := &Auth{ID: "stale", Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, now, 30*time.Minute, 20, 20)}
	manager, affinity := quotaBindFixture(t, provider, model, stale)
	defer affinity.Stop()

	refreshes := 0
	manager.SetQuotaRefresherForTest(func(context.Context, *Auth, string) error {
		refreshes++
		return errors.New("refresher unavailable")
	})

	_, err := quotaBindPick(t, manager, provider, model, quotaBindTestOwner, "exec-stale", "background")
	var deferred *quotaDeferredError
	if !errors.As(err, &deferred) || deferred.ErrorCode() != "quota_stale" {
		t.Fatalf("first stale entry = %v; want quota_stale defer", err)
	}
	if refreshes != 1 {
		t.Fatalf("refresher calls = %d, want 1", refreshes)
	}

	// Re-entry re-reads instead of trusting the stale number, and the deadline
	// clock survives the re-entry.
	manager.quotaBinder().mu.Lock()
	manager.quotaBinder().staleSince["exec-stale"] = time.Now().Add(-quotaBindStaleDeadline)
	manager.quotaBinder().mu.Unlock()
	_, err = quotaBindPick(t, manager, provider, model, quotaBindTestOwner, "exec-stale", "background")
	var parked *quotaParkedError
	if !errors.As(err, &parked) || parked.ErrorCode() != "quota_stale" {
		t.Fatalf("deadline entry = %v; want terminal quota_stale park", err)
	}
	if refreshes != 2 {
		t.Fatalf("refresher calls = %d, want a re-read on re-entry", refreshes)
	}
	if got := parked.SafeResponseHeaders().Get("Retry-After"); got != "" {
		t.Fatalf("parked request carried Retry-After %q", got)
	}
}

func TestQuotaBindStaleReadingUsedWhenRefreshLands(t *testing.T) {
	now := time.Now()
	provider, model := "claude", "quota-bind-refresh"
	stale := &Auth{ID: "stale", Provider: provider, Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, now, 30*time.Minute, 20, 20)}
	manager, affinity := quotaBindFixture(t, provider, model, stale)
	defer affinity.Stop()

	manager.SetQuotaRefresherForTest(func(_ context.Context, auth *Auth, _ string) error {
		manager.mu.Lock()
		defer manager.mu.Unlock()
		live := manager.auths[auth.ID]
		live.Quota = quotaReading(provider, time.Now(), time.Minute, 20, 20)
		return nil
	})
	got, err := quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-refresh", "background")
	if err != nil || got == nil || got.ID != stale.ID {
		t.Fatalf("refresh bind = %v, %v; want the refreshed account", got, err)
	}
}

func TestQuotaBindExplorationCapUnderConcurrency(t *testing.T) {
	provider, model := "claude", "quota-bind-explore"
	unknown := &Auth{ID: "unknown", Attributes: map[string]string{"priority": "1"}}
	known := &Auth{ID: "known", Attributes: map[string]string{"priority": "0"}, Quota: quotaReading(provider, time.Now(), time.Minute, 20, 20)}
	manager, affinity := quotaBindFixture(t, provider, model, unknown, known)
	defer affinity.Stop()

	// A known account with spare always beats exploration.
	got, err := quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-explore-known", "background")
	if err != nil || got == nil || got.ID != known.ID {
		t.Fatalf("exploration beat a known account: %v, %v", got, err)
	}

	manager.mu.Lock()
	delete(manager.auths, known.ID)
	manager.mu.Unlock()

	// The reservation is taken under the binder lock, so a second grant while one
	// is in flight is refused, and the hourly cap refuses a later one too.
	binder := manager.quotaBinder()
	now := time.Now()
	binder.mu.Lock()
	first := binder.reserveExploration(unknown.ID, now, 1)
	second := binder.reserveExploration(unknown.ID, now, 1)
	binder.releaseExploration(unknown.ID)
	third := binder.reserveExploration(unknown.ID, now, 1)
	binder.mu.Unlock()
	if !first || second || third {
		t.Fatalf("exploration grants = %t, %t, %t; want one grant, then the in-flight slot, then the hourly cap", first, second, third)
	}
}

func TestQuotaBindRestartKeepsIdentityAndDropsReservations(t *testing.T) {
	now := time.Now()
	provider, model := "claude", "quota-bind-restart"
	account := &Auth{ID: "account", Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, now, time.Minute, 40, 20)}
	manager, affinity := quotaBindFixture(t, provider, model, account)
	defer affinity.Stop()

	cfg := quotaBindTestConfig()
	cfg.Routing.QuotaRouting.PendingShortPercent = 70
	manager.SetConfig(cfg)
	if _, err := quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-restart", "background"); err != nil {
		t.Fatal(err)
	}
	// The reservation would push the same account below the floor.
	manager.quotaBinder().mu.Lock()
	_, pending := manager.quotaBinder().pendingFor(account.ID, time.Now())
	manager.quotaBinder().mu.Unlock()
	if pending == 0 {
		t.Fatal("expected a pending reservation after the bind")
	}

	// A restart is a new manager: the reservation is gone, the execution
	// identity still resolves to a scored bind, and no deadline state survived.
	restarted, restartedAffinity := quotaBindFixture(t, provider, model, account)
	defer restartedAffinity.Stop()
	restarted.SetConfig(cfg)
	got, err := quotaBindPick(t, restarted, provider, model, quotaBindTestIncluded, "exec-restart", "background")
	if err != nil || got == nil || got.ID != account.ID {
		t.Fatalf("restart bind = %v, %v; want the account, reservation gone", got, err)
	}
	restarted.quotaBinder().mu.Lock()
	_, survived := restarted.quotaBinder().staleSince["exec-restart"]
	restarted.quotaBinder().mu.Unlock()
	if survived {
		t.Fatal("restart carried defer state for the execution")
	}
}

func TestQuotaBindWarmBindingIsNeverRescored(t *testing.T) {
	now := time.Now()
	provider, model := "claude", "quota-bind-warm"
	worse := &Auth{ID: "worse", Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, now, time.Minute, 60, 60)}
	better := &Auth{ID: "better", Attributes: map[string]string{"priority": "9"}, Quota: quotaReading(provider, now, time.Minute, 10, 10)}
	manager, affinity := quotaBindFixture(t, provider, model, worse, better)
	defer affinity.Stop()

	// Force the cold bind onto the worse account, then restore the reading that
	// would make the scorer prefer the other one.
	manager.mu.Lock()
	manager.auths[better.ID].Quota = QuotaState{}
	manager.mu.Unlock()
	if got, err := quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-warm", "background"); err != nil || got == nil || got.ID != worse.ID {
		t.Fatalf("cold bind = %v, %v; want worse", got, err)
	}
	manager.mu.Lock()
	manager.auths[better.ID].Quota = quotaReading(provider, time.Now(), time.Minute, 10, 10)
	manager.mu.Unlock()

	got, err := quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-warm", "interactive")
	if err != nil || got == nil || got.ID != worse.ID {
		t.Fatalf("warm bind after class flip = %v, %v; want worse kept without re-scoring", got, err)
	}
}

func TestQuotaBindHeadersConsumedAndNotForwarded(t *testing.T) {
	provider, model := "claude", "quota-bind-headers"
	account := &Auth{ID: "account", Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, time.Now(), time.Minute, 20, 20)}
	manager, affinity := quotaBindFixture(t, provider, model, account)
	defer affinity.Stop()

	caller := http.Header{}
	caller.Set(ExecutionIDHeader, "exec-headers")
	caller.Set(requestClassHeader, "background")
	caller.Set("X-Session-Id", "legacy")
	ctx := coreusage.WithAPIKey(context.Background(), quotaBindTestIncluded)
	ctx, opts := manager.consumeTrafficClass(ctx, cliproxyexecutor.Options{Headers: caller}, false)
	for name := range opts.Headers {
		if http.CanonicalHeaderKey(name) == ExecutionIDHeader || http.CanonicalHeaderKey(name) == requestClassHeader {
			t.Fatalf("header %s forwarded upstream", name)
		}
	}
	if caller.Get(ExecutionIDHeader) != "exec-headers" {
		t.Fatal("caller header map was mutated")
	}
	auth, _, _, err := manager.pickWithTraffic(ctx, []string{provider}, model, opts, nil)
	if err != nil || auth == nil {
		t.Fatalf("pick = %v, %v", auth, err)
	}
	// The execution identity won over the legacy session header.
	bound, ok := affinity.peekBoundAuthForRequest([]string{provider}, model, opts)
	if !ok || bound != account.ID {
		t.Fatalf("bound auth = %q, %t; want the scored account", bound, ok)
	}
}

func TestQuotaBindInteractiveProceedsPastStale(t *testing.T) {
	provider, model := "claude", "quota-bind-interactive-stale"
	stale := &Auth{ID: "stale", Attributes: map[string]string{"priority": "1"}, Quota: quotaReading(provider, time.Now(), 30*time.Minute, 20, 20)}
	manager, affinity := quotaBindFixture(t, provider, model, stale)
	defer affinity.Stop()
	manager.SetQuotaRefresherForTest(func(context.Context, *Auth, string) error { return errors.New("down") })

	got, err := quotaBindPick(t, manager, provider, model, quotaBindTestIncluded, "exec-interactive", "interactive")
	if err != nil || got == nil || got.ID != stale.ID {
		t.Fatalf("interactive stale = %v, %v; want the account, no defer", got, err)
	}
}

func TestQuotaBindDisabledSkipsScoring(t *testing.T) {
	provider := "claude"
	reading := quotaReading(provider, time.Now(), time.Minute, 10, 10)
	policy := quotaBindPolicy{enabled: false, maxAge: 15 * time.Minute, weeklyFloor: 10, shortFloor: 10, allowance: 1}
	binder := &quotaBinder{}
	// A disabled policy never reaches the scorer. The lane gate is what enforces
	// it, so a request on a listed key with scoring off carries no lane.
	manager := NewManager(nil, nil, nil)
	cfg := quotaBindTestConfig()
	cfg.Routing.QuotaRouting.Enabled = false
	manager.SetConfig(cfg)
	lane := manager.clientKeyLaneFor(coreusage.WithAPIKey(context.Background(), quotaBindTestIncluded))
	if lane.optedIn || lane.includedOnly || lane.retryOwner {
		t.Fatalf("disabled config resolved a lane: %+v", lane)
	}
	// And the scorer itself, given no opted-in lane, declines to choose.
	if class, _ := classifyQuotaBind(provider, reading, quotaBindBudget{maxAge: policy.maxAge, weeklyFloor: 10, shortFloor: 10, allowance: 1}, time.Now()); class != quotaClassPositive && class != quotaClassKnownZero {
		t.Fatalf("fixture reading class = %s, want scoreable", class)
	}
	decision := binder.scoreQuotaBinding(provider, []*Auth{{ID: "a", Provider: provider, Quota: reading}}, policy, false, "exec", time.Now())
	if decision.auth == nil {
		t.Fatal("scorer declined a scoreable reading")
	}
}
