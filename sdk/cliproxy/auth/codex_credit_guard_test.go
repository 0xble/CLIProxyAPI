package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func codexGuardAuth(id, email string, observedAgo time.Duration, signals map[string]string) *Auth {
	auth := &Auth{ID: id, Provider: "codex", Metadata: map[string]any{"email": email}}
	if signals != nil {
		auth.Quota.Signals = signals
		auth.Quota.ObservedAt = time.Now().Add(-observedAgo)
	}
	return auth
}

func codexGuardSignals(hasCredits bool, usedPercent int) map[string]string {
	return map[string]string{
		"X-Codex-Credits-Has-Credits":  fmt.Sprint(hasCredits),
		"X-Codex-Credits-Unlimited":    "False",
		"X-Codex-Primary-Used-Percent": fmt.Sprint(usedPercent),
	}
}

func enableCodexCreditGuard(t *testing.T, allow ...string) {
	t.Helper()
	cfg := &internalconfig.Config{}
	cfg.Codex.CreditGuard = internalconfig.CodexCreditGuardConfig{Enabled: true, AllowCreditDraw: allow}
	applyCodexCreditGuardConfig(cfg)
	t.Cleanup(func() { applyCodexCreditGuardConfig(nil) })
}

func TestCodexCreditGuardBlocks(t *testing.T) {
	enableCodexCreditGuard(t, "Allowed@Example.com")
	const fresh = time.Minute
	cases := []struct {
		name      string
		auth      *Auth
		speedTier bool
		want      bool
	}{
		{"speed on plan-only account", codexGuardAuth("a", "x@example.com", fresh, codexGuardSignals(false, 99)), true, false},
		{"speed with credits and plan headroom", codexGuardAuth("a", "x@example.com", fresh, codexGuardSignals(true, 61)), true, false},
		{"speed with credits near plan limit", codexGuardAuth("a", "x@example.com", fresh, codexGuardSignals(true, 95)), true, true},
		{"speed with credits past plan limit", codexGuardAuth("a", "allowed@example.com", fresh, codexGuardSignals(true, 100)), true, true},
		{"speed with credits and stale reading", codexGuardAuth("a", "x@example.com", 2*time.Hour, codexGuardSignals(true, 10)), true, true},
		{"speed with stale no-credit reading", codexGuardAuth("a", "x@example.com", 2*time.Hour, codexGuardSignals(false, 10)), true, true},
		{"normal with stale credit reading, not allowlisted", codexGuardAuth("a", "x@example.com", 2*time.Hour, codexGuardSignals(true, 10)), false, true},
		{"normal with stale credit reading, allowlisted", codexGuardAuth("a", "allowed@example.com", 2*time.Hour, codexGuardSignals(true, 10)), false, false},
		{"normal with stale no-credit reading", codexGuardAuth("a", "x@example.com", 2*time.Hour, codexGuardSignals(false, 100)), false, false},
		{"speed with no reading", codexGuardAuth("a", "x@example.com", 0, nil), true, true},
		{"speed limit reached flag", codexGuardAuth("a", "x@example.com", fresh, map[string]string{"X-Codex-Credits-Has-Credits": "true", "X-Codex-Limit-Reached": "true"}), true, true},
		{"normal on account past limit, not allowlisted", codexGuardAuth("a", "x@example.com", fresh, codexGuardSignals(true, 100)), false, true},
		{"normal on account past limit, allowlisted", codexGuardAuth("a", "allowed@example.com", fresh, codexGuardSignals(true, 100)), false, false},
		{"normal with plan headroom", codexGuardAuth("a", "x@example.com", fresh, codexGuardSignals(true, 99)), false, false},
		{"normal with no reading", codexGuardAuth("a", "x@example.com", 0, nil), false, false},
		{"normal past limit without credits", codexGuardAuth("a", "x@example.com", fresh, codexGuardSignals(false, 100)), false, false},
		{"speed with usage-only reading", codexGuardAuth("a", "x@example.com", fresh, map[string]string{"X-Codex-Primary-Used-Percent": "10", "X-Codex-Plan-Type": "pro"}), true, true},
		{"speed with empty credit signal", codexGuardAuth("a", "x@example.com", fresh, map[string]string{"X-Codex-Credits-Has-Credits": " ", "X-Codex-Primary-Used-Percent": "10"}), true, true},
		{"normal under limit with usage-only reading", codexGuardAuth("a", "x@example.com", fresh, map[string]string{"X-Codex-Primary-Used-Percent": "10"}), false, false},
		{"normal past limit with usage-only reading, not allowlisted", codexGuardAuth("a", "x@example.com", fresh, map[string]string{"X-Codex-Primary-Used-Percent": "100"}), false, true},
		{"normal past limit with usage-only reading, allowlisted", codexGuardAuth("a", "allowed@example.com", fresh, map[string]string{"X-Codex-Primary-Used-Percent": "100"}), false, false},
		{"api key account untouched", &Auth{ID: "k", Provider: "codex", Attributes: map[string]string{AttributeAPIKey: "sk"}}, true, false},
		{"other provider untouched", &Auth{ID: "c", Provider: "claude"}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := codexCreditGuardBlocks(tc.auth, tc.speedTier, time.Now()); got != tc.want {
				t.Fatalf("codexCreditGuardBlocks() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCodexCreditGuardDisabledBlocksNothing(t *testing.T) {
	applyCodexCreditGuardConfig(nil)
	auth := codexGuardAuth("a", "x@example.com", time.Minute, codexGuardSignals(true, 100))
	if codexCreditGuardBlocks(auth, true, time.Now()) {
		t.Fatal("disabled guard blocked a request")
	}
}

func TestIsCodexSpeedTier(t *testing.T) {
	for tier, want := range map[string]bool{"": false, "auto": false, "default": false, "flex": false, "priority": true, "ultrafast": true, "new-tier": true} {
		if got := isCodexSpeedTier(tier); got != want {
			t.Errorf("isCodexSpeedTier(%q) = %v, want %v", tier, got, want)
		}
	}
}

func TestCodexCreditGuardRoutesSpeedTierAwayFromCreditAccount(t *testing.T) {
	enableCodexCreditGuard(t, "credits@example.com")
	model := "gpt-guard-route"
	registerSchedulerModels(t, "codex", model, "credits", "plan-only")
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.executors["codex"] = schedulerTestExecutor{}
	for _, auth := range []*Auth{
		codexGuardAuth("credits", "credits@example.com", time.Minute, codexGuardSignals(true, 100)),
		codexGuardAuth("plan-only", "plan@example.com", time.Minute, codexGuardSignals(false, 40)),
	} {
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatalf("Register(%s) error = %v", auth.ID, err)
		}
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "priority"}}
	for range 4 {
		got, _, _, err := manager.pickNextMixedWithLazyDiscovery(context.Background(), []string{"codex"}, model, opts, map[string]struct{}{})
		if err != nil {
			t.Fatalf("pick error = %v", err)
		}
		if got.ID != "plan-only" {
			t.Fatalf("speed-tier pick = %s, want plan-only", got.ID)
		}
	}
}

func TestCodexCreditGuardRefusesSpeedTierWhenOnlyCreditsRemain(t *testing.T) {
	enableCodexCreditGuard(t)
	model := "gpt-guard-refuse"
	registerSchedulerModels(t, "codex", model, "credits-only")
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.executors["codex"] = schedulerTestExecutor{}
	if _, err := manager.Register(context.Background(), codexGuardAuth("credits-only", "c@example.com", time.Minute, codexGuardSignals(true, 100))); err != nil {
		t.Fatalf("Register error = %v", err)
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "priority"}}
	_, _, _, err := manager.pickNextMixedWithLazyDiscovery(context.Background(), []string{"codex"}, model, opts, map[string]struct{}{})
	var guardErr *codexCreditGuardError
	if !errors.As(err, &guardErr) {
		t.Fatalf("pick error = %v, want codexCreditGuardError", err)
	}
	if guardErr.StatusCode() != http.StatusTooManyRequests || guardErr.ErrorCode() != ErrorCodeCodexSpeedTierUnavailable || !isRequestStopError(err) {
		t.Fatalf("guard error = %d %q stop=%v", guardErr.StatusCode(), guardErr.ErrorCode(), isRequestStopError(err))
	}

	// The same account past its plan limit is not allowlisted, so a normal request fails too,
	// but not with the speed-tier refusal.
	normal := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "auto"}}
	_, _, _, err = manager.pickNextMixedWithLazyDiscovery(context.Background(), []string{"codex"}, model, normal, map[string]struct{}{})
	if err == nil || errors.As(err, &guardErr) {
		t.Fatalf("normal pick error = %v, want a plain no-auth error", err)
	}
}

func codexGuardHomePayload(id string) []byte {
	return []byte(fmt.Sprintf(`{"auth_index":%q,"auth":{"id":%q,"provider":"codex"}}`, id, id))
}

func TestCodexCreditGuardRedispatchesHomeAwayFromCreditAccount(t *testing.T) {
	enableCodexCreditGuard(t)
	dispatcher := &fixtureHomeDispatcher{payloads: [][]byte{codexGuardHomePayload("credits"), codexGuardHomePayload("plan-only")}}
	manager := newHomeSelectionTestManager(t, dispatcher)
	manager.executors["codex"] = schedulerTestExecutor{provider: "codex"}
	for _, auth := range []*Auth{
		codexGuardAuth("credits", "credits@example.com", time.Minute, codexGuardSignals(true, 100)),
		codexGuardAuth("plan-only", "plan@example.com", time.Minute, codexGuardSignals(false, 40)),
	} {
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatalf("Register(%s) error = %v", auth.ID, err)
		}
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "priority"}}
	selection, err := manager.pickHomeDispatchSelection(context.Background(), "gpt", opts)
	if err != nil {
		t.Fatalf("pick error = %v", err)
	}
	defer selection.End("test")
	if got := selection.CloneAuth().ID; got != "plan-only" {
		t.Fatalf("Home speed-tier pick = %s, want plan-only", got)
	}
	if dispatcher.calls != 2 {
		t.Fatalf("Home dispatches = %d, want 2", dispatcher.calls)
	}
}

func TestCodexCreditGuardRefusesHomeSpeedTierWhenOnlyCreditsRemain(t *testing.T) {
	enableCodexCreditGuard(t)
	dispatcher := &fixtureHomeDispatcher{payloads: [][]byte{codexGuardHomePayload("credits"), codexGuardHomePayload("credits")}}
	manager := newHomeSelectionTestManager(t, dispatcher)
	manager.executors["codex"] = schedulerTestExecutor{provider: "codex"}
	if _, err := manager.Register(context.Background(), codexGuardAuth("credits", "c@example.com", time.Minute, codexGuardSignals(true, 100))); err != nil {
		t.Fatalf("Register error = %v", err)
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "priority"}}
	_, err := manager.pickHomeDispatchSelection(context.Background(), "gpt", opts)
	var guardErr *codexCreditGuardError
	if !errors.As(err, &guardErr) {
		t.Fatalf("pick error = %v, want codexCreditGuardError", err)
	}
}

func TestCodexCreditGuardRefusalSurvivesEarlierAttempts(t *testing.T) {
	enableCodexCreditGuard(t)
	model := "gpt-guard-retry"
	registerSchedulerModels(t, "codex", model, "tried-plan", "credits-only")
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.executors["codex"] = schedulerTestExecutor{}
	for _, auth := range []*Auth{
		codexGuardAuth("tried-plan", "plan@example.com", time.Minute, codexGuardSignals(false, 40)),
		codexGuardAuth("credits-only", "c@example.com", time.Minute, codexGuardSignals(true, 100)),
	} {
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatalf("Register(%s) error = %v", auth.ID, err)
		}
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "priority"}}
	tried := map[string]struct{}{"tried-plan": {}}
	_, _, _, err := manager.pickNextMixedWithLazyDiscovery(context.Background(), []string{"codex"}, model, opts, tried)
	var guardErr *codexCreditGuardError
	if !errors.As(err, &guardErr) {
		t.Fatalf("pick after a failed attempt = %v, want codexCreditGuardError", err)
	}
	if shouldReturnLastErrorOnPickFailure(false, errors.New("upstream 500"), err) {
		t.Fatal("an earlier upstream error would replace the guard refusal")
	}
}

func TestCodexCreditGuardKeepsFailoverErrorWhileAPIKeyCandidateRemains(t *testing.T) {
	enableCodexCreditGuard(t)
	model := "gpt-guard-apikey"
	registerSchedulerModels(t, "codex", model, "api-key", "credits-only")
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.executors["codex"] = schedulerTestExecutor{}
	for _, auth := range []*Auth{
		{ID: "api-key", Provider: "codex", Attributes: map[string]string{AttributeAPIKey: "sk"}},
		codexGuardAuth("credits-only", "c@example.com", time.Minute, codexGuardSignals(true, 100)),
	} {
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatalf("Register(%s) error = %v", auth.ID, err)
		}
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "priority"}}
	upstream := errors.New("upstream 500")
	err := manager.codexCreditGuardPickError(context.Background(), []string{"codex"}, model, opts, map[string]struct{}{"api-key": {}}, upstream)
	if err != upstream {
		t.Fatalf("pick error with an API-key candidate = %v, want the original error", err)
	}
}

func TestCodexCreditGuardIgnoresGuardedAccountsOutsideTheRequest(t *testing.T) {
	enableCodexCreditGuard(t)
	registerSchedulerModels(t, "codex", "gpt-guard-other", "credits-other-model")
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.executors["codex"] = schedulerTestExecutor{}
	if _, err := manager.Register(context.Background(), codexGuardAuth("credits-other-model", "c@example.com", time.Minute, codexGuardSignals(true, 100))); err != nil {
		t.Fatalf("Register error = %v", err)
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "priority"}}
	noAuth := &Error{Code: "auth_not_found", Message: "no auth available"}
	err := manager.codexCreditGuardPickError(context.Background(), []string{"codex"}, "gpt-guard-requested", opts, map[string]struct{}{}, noAuth)
	if err != error(noAuth) {
		t.Fatalf("pick error for an unrelated model = %v, want the original error", err)
	}
}

func TestCodexSpeedTierRequestedReadsTranslatedTierFields(t *testing.T) {
	cases := map[string]bool{
		`{"speed":"fast"}`:     true,
		`{"speed":"standard"}`: false,
		`{"generation_config":{"service_tier":"priority"}}`: true,
		`{"generationConfig":{"serviceTier":"ultrafast"}}`:  true,
		`{"generation_config":{"service_tier":"auto"}}`:     false,
		`{"serviceTier":"priority"}`:                        true,
		`{"model":"gpt"}`:                                   false,
	}
	for body, want := range cases {
		opts := cliproxyexecutor.Options{OriginalRequest: []byte(body), Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "auto"}}
		if got := codexSpeedTierRequested(opts); got != want {
			t.Errorf("codexSpeedTierRequested(%s) = %v, want %v", body, got, want)
		}
	}
}

func TestCodexCreditGuardRoutesClaudeFastAwayFromCreditAccount(t *testing.T) {
	enableCodexCreditGuard(t)
	model := "gpt-guard-claude-fast"
	registerSchedulerModels(t, "codex", model, "credits")
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.executors["codex"] = schedulerTestExecutor{}
	if _, err := manager.Register(context.Background(), codexGuardAuth("credits", "c@example.com", time.Minute, codexGuardSignals(true, 100))); err != nil {
		t.Fatalf("Register error = %v", err)
	}
	opts := cliproxyexecutor.Options{
		OriginalRequest: []byte(`{"model":"gpt","speed":"fast","messages":[]}`),
		Metadata:        map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "auto"},
	}
	_, _, _, err := manager.pickNextMixedWithLazyDiscovery(context.Background(), []string{"codex"}, model, opts, map[string]struct{}{})
	var guardErr *codexCreditGuardError
	if !errors.As(err, &guardErr) {
		t.Fatalf("Claude speed=fast pick = %v, want codexCreditGuardError", err)
	}
}

func TestCodexCreditGuardKeepsFailoverErrorWhileOtherProviderCandidateRemains(t *testing.T) {
	enableCodexCreditGuard(t)
	model := "gpt-guard-mixed"
	registerSchedulerModels(t, "codex", model, "credits-only")
	registerSchedulerModels(t, "openai-compatibility", model, "other-provider")
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.executors["codex"] = schedulerTestExecutor{}
	for _, auth := range []*Auth{
		{ID: "other-provider", Provider: "openai-compatibility"},
		codexGuardAuth("credits-only", "c@example.com", time.Minute, codexGuardSignals(true, 100)),
	} {
		if _, err := manager.Register(context.Background(), auth); err != nil {
			t.Fatalf("Register(%s) error = %v", auth.ID, err)
		}
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "priority"}}
	upstream := errors.New("upstream 500")
	err := manager.codexCreditGuardPickError(context.Background(), []string{"codex", "openai-compatibility"}, model, opts, map[string]struct{}{"other-provider": {}}, upstream)
	if err != upstream {
		t.Fatalf("pick error with another provider's candidate = %v, want the original error", err)
	}
}

func TestCodexCreditGuardHomeAllowsAllowlistedNormalCreditDraw(t *testing.T) {
	enableCodexCreditGuard(t, "credits@example.com")
	dispatcher := &fixtureHomeDispatcher{payloads: [][]byte{codexGuardHomePayload("credits")}}
	manager := newHomeSelectionTestManager(t, dispatcher)
	manager.executors["codex"] = schedulerTestExecutor{provider: "codex"}
	if _, err := manager.Register(context.Background(), codexGuardAuth("credits", "credits@example.com", time.Minute, codexGuardSignals(true, 100))); err != nil {
		t.Fatalf("Register error = %v", err)
	}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "auto"}}
	selection, err := manager.pickHomeDispatchSelection(context.Background(), "gpt", opts)
	if err != nil {
		t.Fatalf("allowlisted normal pick error = %v", err)
	}
	defer selection.End("test")
	if got := selection.CloneAuth().ID; got != "credits" || dispatcher.calls != 1 {
		t.Fatalf("Home pick = %s after %d dispatches, want credits after 1", got, dispatcher.calls)
	}
}

func TestCodexCreditGuardHomeRefusesSpeedTierWithoutLocalReading(t *testing.T) {
	enableCodexCreditGuard(t)
	dispatcher := &fixtureHomeDispatcher{payloads: [][]byte{codexGuardHomePayload("remote-only"), codexGuardHomePayload("remote-only")}}
	manager := newHomeSelectionTestManager(t, dispatcher)
	manager.executors["codex"] = schedulerTestExecutor{provider: "codex"}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "priority"}}
	_, err := manager.pickHomeDispatchSelection(context.Background(), "gpt", opts)
	var guardErr *codexCreditGuardError
	if !errors.As(err, &guardErr) {
		t.Fatalf("Home speed pick without a local reading = %v, want codexCreditGuardError", err)
	}
}

func TestCodexCreditGuardCheckSend(t *testing.T) {
	enableCodexCreditGuard(t)
	credits := codexGuardAuth("credits", "c@example.com", time.Minute, codexGuardSignals(true, 100))
	planOnly := codexGuardAuth("plan", "p@example.com", time.Minute, codexGuardSignals(false, 40))
	normal := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "auto"}}
	fastBody := []byte(`{"service_tier":"priority"}`)
	err := CodexCreditGuardCheckSend(credits, normal, fastBody)
	var guardErr *codexCreditGuardError
	if !errors.As(err, &guardErr) || !isRequestStopError(err) || !isRequestScopedError(err) {
		t.Fatalf("late speed tier on a credit account = %v, want a request-scoped guard stop", err)
	}
	if err := CodexCreditGuardCheckSend(planOnly, normal, fastBody); err != nil {
		t.Fatalf("late speed tier on a plan-only account = %v, want nil", err)
	}
	if err := CodexCreditGuardCheckSend(credits, normal, []byte(`{"service_tier":"auto"}`)); err != nil {
		t.Fatalf("normal body = %v, want nil", err)
	}
}
