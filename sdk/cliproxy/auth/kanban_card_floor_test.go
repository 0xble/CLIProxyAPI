package auth

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const floorModel = "traffic-tier-test-model"

func writeKanbanPolicy(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const hermesPolicy = `
kanban:
  launch_check:
    enabled: true
    reserve_percent: 35
    final_reserve_percent: 10
`

func floorAuth(id string, observed time.Time, weeklyUsed, shortUsed string, weeklyReset time.Duration) *Auth {
	now := time.Now()
	return &Auth{ID: id, Provider: "claude", Status: StatusActive, Quota: QuotaState{ObservedAt: observed, Signals: map[string]string{
		"Anthropic-Ratelimit-Unified-7d-Utilization": weeklyUsed,
		"Anthropic-Ratelimit-Unified-7d-Reset":       fmt.Sprint(now.Add(weeklyReset).Unix()),
		"Anthropic-Ratelimit-Unified-5h-Utilization": shortUsed,
		"Anthropic-Ratelimit-Unified-5h-Reset":       fmt.Sprint(now.Add(3 * time.Hour).Unix()),
	}}}
}

func newFloorManager(t *testing.T, policyPath string, auths ...*Auth) *Manager {
	t.Helper()
	m := NewManager(nil, &FillFirstSelector{}, nil)
	m.RegisterExecutor(schedulerProviderTestExecutor{provider: "claude"})
	m.RegisterExecutor(schedulerProviderTestExecutor{provider: "codex"})
	cfg := &internalconfig.Config{}
	cfg.Routing.KanbanCardFloor = internalconfig.KanbanCardFloorConfig{Enabled: policyPath != "", PolicyFile: policyPath}
	m.SetConfig(cfg)
	for _, a := range auths {
		if _, err := m.Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
		registerSchedulerModels(t, a.Provider, floorModel, a.ID)
	}
	return m
}

func floorPick(m *Manager, provider string, headers http.Header, metadata map[string]any) (*Auth, error) {
	opts := executor.Options{Headers: headers, Metadata: metadata}
	ctx, opts := m.consumeTrafficClass(context.Background(), opts, false)
	a, _, _, err := m.pickNextMixedWithLazyDiscoveryOnce(ctx, []string{provider}, floorModel, opts, nil)
	return a, err
}

func cardHeaders(card string) http.Header {
	h := http.Header{}
	h.Set(requestClassHeader, "background")
	if card != "" {
		h.Set(KanbanCardHeader, card)
	}
	return h
}

func TestKanbanCardFloorExcludesOnlyCardWork(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	low := floorAuth("low", now, "0.70", "0.10", 72*time.Hour) // 30% weekly left < 35%
	m := newFloorManager(t, policy, low)

	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err == nil {
		t.Fatal("card request spent the Kanban reserve")
	} else if code := err.(interface{ ErrorCode() string }).ErrorCode(); code != "quota_floor" {
		t.Fatalf("card defer code = %q, want quota_floor", code)
	}
	// Chat, its delegates and cron send no card header: the floor never applies.
	for _, headers := range []http.Header{cardHeaders(""), {}} {
		if a, err := floorPick(m, "claude", headers, nil); err != nil || a.ID != "low" {
			t.Fatalf("non-card request blocked: auth=%v err=%v", a, err)
		}
	}
}

func TestKanbanCardFloorExactBoundariesAndFinalWindow(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	cases := []struct {
		name          string
		weekly, short string
		reset         time.Duration
		ok            bool
	}{
		{"exact weekly floor", "0.65", "0.10", 72 * time.Hour, true},
		{"just below weekly floor", "0.65004", "0.10", 72 * time.Hour, false},
		{"exact 5h floor", "0.10", "0.70", 72 * time.Hour, true},
		{"just below 5h floor", "0.10", "0.7000001", 72 * time.Hour, false},
		{"final 24h uses 10%", "0.85", "0.10", 20 * time.Hour, true},
		{"final 24h below 10%", "0.95", "0.10", 20 * time.Hour, false},
		{"over-full reading", "1.2", "0.10", 72 * time.Hour, false},
		{"negative reading", "-0.1", "0.10", 72 * time.Hour, false},
		{"NaN reading", "NaN", "0.10", 72 * time.Hour, false},
		{"reset already passed", "0.10", "0.10", -time.Hour, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newFloorManager(t, policy, floorAuth("a", now, tc.weekly, tc.short, tc.reset))
			a, err := floorPick(m, "claude", cardHeaders("t_card"), nil)
			if tc.ok != (err == nil && a != nil) {
				t.Fatalf("ok=%v, got auth=%v err=%v", tc.ok, a, err)
			}
		})
	}
}

func TestKanbanCardFloorStaleOrMissingExcludesOnlyThatAccount(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	stale := floorAuth("a-stale", now.Add(-7*time.Hour), "0.10", "0.10", 72*time.Hour)
	future := floorAuth("b-future", now.Add(time.Hour), "0.10", "0.10", 72*time.Hour)
	missing := &Auth{ID: "c-missing", Provider: "claude", Status: StatusActive}
	fresh := floorAuth("d-fresh", now, "0.10", "0.10", 72*time.Hour)
	m := newFloorManager(t, policy, stale, future, missing, fresh)
	for i := 0; i < 4; i++ {
		if a, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err != nil || a.ID != "d-fresh" {
			t.Fatalf("card pick = %v, %v; want the fresh sibling", a, err)
		}
	}
	if a, err := floorPick(m, "claude", cardHeaders(""), nil); err != nil || a.ID != "a-stale" {
		t.Fatalf("chat pick = %v, %v; stale data must not exclude chats", a, err)
	}
}

func TestKanbanCardFloorAppliesToPinnedRoutes(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	low := floorAuth("low", now, "0.70", "0.10", 72*time.Hour)
	ok := floorAuth("ok", now, "0.10", "0.10", 72*time.Hour)
	m := newFloorManager(t, policy, low, ok)
	pinned := map[string]any{executor.PinnedAuthMetadataKey: "low"}
	if a, err := floorPick(m, "claude", cardHeaders("t_card"), pinned); err == nil {
		t.Fatalf("pinned card request reached the floored account %v", a.ID)
	}
	if a, err := floorPick(m, "claude", cardHeaders(""), map[string]any{executor.PinnedAuthMetadataKey: "low"}); err != nil || a.ID != "low" {
		t.Fatalf("pinned chat = %v, %v", a, err)
	}
}

func TestKanbanCardFloorLeavesOtherPoolsAlone(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	codex := &Auth{ID: "gpt", Provider: "codex", Status: StatusActive}
	m := newFloorManager(t, policy, codex)
	if a, err := floorPick(m, "codex", cardHeaders("t_card"), nil); err != nil || a.ID != "gpt" {
		t.Fatalf("GPT has no Kanban reserve: %v, %v", a, err)
	}
}

func TestKanbanCardFloorFollowsHermesPolicyEdits(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	m := newFloorManager(t, policy, floorAuth("a", now, "0.70", "0.10", 72*time.Hour))
	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err == nil {
		t.Fatal("30% left must be below the 35% floor")
	}
	later := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(policy, []byte("kanban:\n  launch_check:\n    reserve_percent: 25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(policy, later, later)
	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err != nil {
		t.Fatalf("Hermes edit to 25%% not honored: %v", err)
	}
}

func TestKanbanCardFloorFailsClosedOnUnreadablePolicy(t *testing.T) {
	now := time.Now()
	for name, path := range map[string]string{
		"missing":   filepath.Join(t.TempDir(), "absent.yaml"),
		"malformed": writeKanbanPolicy(t, "kanban:\n  launch_check:\n    reserve_percent: lots\n"),
	} {
		t.Run(name, func(t *testing.T) {
			m := newFloorManager(t, path, floorAuth("a", now, "0.10", "0.10", 72*time.Hour),
				&Auth{ID: "gpt", Provider: "codex", Status: StatusActive})
			if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err == nil {
				t.Fatal("unreadable policy let a card spend Claude")
			}
			if _, err := floorPick(m, "codex", cardHeaders("t_card"), nil); err != nil {
				t.Fatalf("GPT must stay usable: %v", err)
			}
			if _, err := floorPick(m, "claude", cardHeaders(""), nil); err != nil {
				t.Fatalf("chat must stay usable: %v", err)
			}
		})
	}
}

func TestKanbanCardHeaderIsConsumedAndNeverForwarded(t *testing.T) {
	headers := http.Header{}
	headers.Add("x-hermes-kanban-card", "t_1")
	headers.Add(KanbanCardHeader, "t_2")
	ctx := ConsumeKanbanCardHeader(context.Background(), headers)
	if hasKanbanCardHeader(headers) {
		t.Fatal("card header left on the request")
	}
	if got := kanbanCardFromContext(ctx); got != "ambiguous" {
		t.Fatalf("duplicate card headers = %q, want card work marked ambiguous", got)
	}
	m := newFloorManager(t, "")
	opts := executor.Options{Headers: http.Header{KanbanCardHeader: {"t_3"}}}
	caller := opts.Headers
	_, opts = m.consumeTrafficClass(context.Background(), opts, false)
	if hasKanbanCardHeader(opts.Headers) || !hasKanbanCardHeader(caller) {
		t.Fatal("SDK options must be stripped without mutating the caller's headers")
	}
}

func TestKanbanCardFloorDisabledChangesNothing(t *testing.T) {
	now := time.Now()
	m := newFloorManager(t, "", floorAuth("low", now, "0.99", "0.99", 72*time.Hour))
	if a, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err != nil || a.ID != "low" {
		t.Fatalf("disabled floor changed selection: %v, %v", a, err)
	}
}

func TestKanbanCardFloorNewestReadingDecidesAcrossModels(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	// The credential-wide reading is newest (another model reported 80% weekly used).
	a := floorAuth("a", now, "0.80", "0.10", 72*time.Hour)
	old := floorAuth("x", now.Add(-time.Hour), "0.50", "0.10", 72*time.Hour).Quota
	a.ModelStates = map[string]*ModelState{floorModel: {Quota: old}}
	m := newFloorManager(t, policy, a)
	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err == nil {
		t.Fatal("an older per-model reading hid the newer below-floor credential reading")
	}
	// A newer per-model reading still decides when it is the latest.
	b := floorAuth("b", now.Add(-time.Hour), "0.80", "0.10", 72*time.Hour)
	b.ModelStates = map[string]*ModelState{floorModel: {Quota: floorAuth("y", now, "0.10", "0.10", 72*time.Hour).Quota}}
	m = newFloorManager(t, policy, b)
	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err != nil {
		t.Fatalf("newest per-model reading above the floor must launch: %v", err)
	}
}

func TestKanbanCardFloorRejectsAnyFutureReading(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	m := newFloorManager(t, policy, floorAuth("a", time.Now().Add(time.Minute), "0.10", "0.10", 72*time.Hour))
	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err == nil {
		t.Fatal("a reading 1 minute in the future was accepted")
	}
}

func TestKanbanCardFloorMalformedPoolsFailClosed(t *testing.T) {
	now := time.Now()
	for name, pools := range map[string]string{
		"null entry":    "[null]",
		"mapping entry": "[{claude: true}]",
		"empty entry":   "[\"\"]",
		"number entry":  "[7]",
	} {
		t.Run(name, func(t *testing.T) {
			path := writeKanbanPolicy(t, "kanban:\n  launch_check:\n    reserve_pools: "+pools+"\n")
			m := newFloorManager(t, path, floorAuth("a", now, "0.10", "0.10", 72*time.Hour))
			if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err == nil {
				t.Fatal("malformed reserve_pools disabled the Claude floor")
			}
		})
	}
}

func TestKanbanCardFloorDeferOnlyWhenTheFloorRemovedACandidate(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	low := floorAuth("low", now, "0.70", "0.10", 72*time.Hour)
	m := newFloorManager(t, policy, low)
	code := func(err error) string {
		if c, ok := err.(interface{ ErrorCode() string }); ok {
			return c.ErrorCode()
		}
		return ""
	}
	// Pinned to a missing credential: the floored sibling is not this request's candidate.
	_, err := floorPick(m, "claude", cardHeaders("t_card"), map[string]any{executor.PinnedAuthMetadataKey: "gone"})
	if err == nil || code(err) == "quota_floor" {
		t.Fatalf("missing pin became %v, want its own no-auth error", err)
	}
	// Already tried: the floored credential is out of this retry anyway.
	opts := executor.Options{Headers: cardHeaders("t_card")}
	ctx, opts := m.consumeTrafficClass(context.Background(), opts, false)
	_, _, _, err = m.pickNextMixedWithLazyDiscoveryOnce(ctx, []string{"claude"}, floorModel, opts, map[string]struct{}{"low": {}})
	if err == nil || code(err) == "quota_floor" {
		t.Fatalf("tried credential became %v, want its own error", err)
	}
	// Cancelled request keeps its cancellation.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if got := m.kanbanFloorDefer(cctx, []string{"claude"}, floorModel, opts, nil, fmt.Errorf("boom")); code(got) == "quota_floor" {
		t.Fatal("cancelled request converted to quota_floor")
	}
	// A cooling-down credential is unavailable for its own reason, not the floor.
	cool := floorAuth("cool", now, "0.70", "0.10", 72*time.Hour)
	cool.Unavailable, cool.NextRetryAfter = true, now.Add(time.Hour)
	cool.ModelStates = map[string]*ModelState{floorModel: {Unavailable: true, NextRetryAfter: now.Add(time.Hour), Quota: cool.Quota}}
	m = newFloorManager(t, policy, cool)
	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); code(err) == "quota_floor" {
		t.Fatalf("cooldown reported as quota_floor: %v", err)
	}
}

func claudeHomePayload(id string) []byte {
	return []byte(fmt.Sprintf(`{"auth_index":%q,"auth":{"id":%q,"provider":"claude"}}`, id, id))
}

func TestKanbanCardFloorAppliesToHomeDispatch(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	homeManager := func(payloads ...[]byte) (*Manager, *fixtureHomeDispatcher) {
		dispatcher := &fixtureHomeDispatcher{payloads: payloads}
		m := newHomeSelectionTestManager(t, dispatcher)
		m.executors["claude"] = schedulerTestExecutor{provider: "claude"}
		cfg := &internalconfig.Config{}
		cfg.Routing.KanbanCardFloor = internalconfig.KanbanCardFloorConfig{Enabled: true, PolicyFile: policy}
		m.SetConfig(cfg)
		for _, a := range []*Auth{floorAuth("low", now, "0.70", "0.10", 72*time.Hour), floorAuth("ok", now, "0.10", "0.10", 72*time.Hour)} {
			if _, err := m.Register(context.Background(), a); err != nil {
				t.Fatal(err)
			}
		}
		return m, dispatcher
	}
	cardCtx := func(m *Manager) context.Context {
		ctx, _ := m.consumeTrafficClass(context.Background(), executor.Options{Headers: cardHeaders("t_card")}, false)
		return ctx
	}
	// Fallback: Home first offers the floored credential, then the eligible one.
	m, dispatcher := homeManager(claudeHomePayload("low"), claudeHomePayload("ok"))
	selection, err := m.pickHomeDispatchSelection(cardCtx(m), floorModel, executor.Options{})
	if err != nil || selection.CloneAuth().ID != "ok" || dispatcher.calls != 2 {
		t.Fatalf("Home card pick = %v, %v after %d dispatches; want ok after 2", selection, err, dispatcher.calls)
	}
	selection.End("test")
	// Exhaustion: Home has only the floored credential left, so the card defers.
	m, _ = homeManager(claudeHomePayload("low"), claudeHomePayload("low"))
	_, err = m.pickHomeDispatchSelection(cardCtx(m), floorModel, executor.Options{})
	if c, ok := err.(interface{ ErrorCode() string }); !ok || c.ErrorCode() != "quota_floor" {
		t.Fatalf("Home exhaustion = %v, want quota_floor", err)
	}
	// A chat on Home keeps the floored credential.
	m, _ = homeManager(claudeHomePayload("low"))
	selection, err = m.pickHomeDispatchSelection(context.Background(), floorModel, executor.Options{})
	if err != nil || selection.CloneAuth().ID != "low" {
		t.Fatalf("Home chat pick = %v, %v", selection, err)
	}
	selection.End("test")
}

func TestKanbanCardFloorReadsLiveCredentialNotAWarmSchedulerShard(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	m := newFloorManager(t, policy, floorAuth("a", now, "0.10", "0.10", 72*time.Hour))
	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err != nil {
		t.Fatalf("warm pick: %v", err)
	}
	// Another model's response moves the account below the floor without touching this model's shard.
	m.mu.Lock()
	m.auths["a"].Quota = floorAuth("a", now.Add(time.Second), "0.80", "0.10", 72*time.Hour).Quota
	m.mu.Unlock()
	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err == nil {
		t.Fatal("card work used a warm shard's older above-floor reading")
	}
	if a, err := floorPick(m, "claude", http.Header{}, nil); err != nil || a.ID != "a" {
		t.Fatalf("chat pick = %v, %v", a, err)
	}
}

func TestKanbanCardFloorDefersOnAShapedCredentialBelowItsOwnReserve(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	// Traffic-shaped without hard_reserve: its own 10% reserve does not gate selection,
	// so only the Kanban floor removes it and the card must get the typed defer.
	a := hardReserveAuth("shaped", nil)
	a.Quota = floorAuth("shaped", now, "0.95", "0.10", 72*time.Hour).Quota
	m := newFloorManager(t, policy, a)
	_, err := floorPick(m, "claude", cardHeaders("t_card"), nil)
	if c, ok := err.(interface{ ErrorCode() string }); !ok || c.ErrorCode() != "quota_floor" {
		t.Fatalf("shaped credential below both reserves = %v, want quota_floor", err)
	}
}

func TestKanbanCardFloorUnreadablePolicyKeepsConfiguredPools(t *testing.T) {
	// An explicitly empty pool list: no credential is reserved for chats.
	path := writeKanbanPolicy(t, "kanban:\n  launch_check:\n    reserve_pools: []\n")
	now := time.Now()
	claude := floorAuth("cl", now, "0.95", "0.95", 72*time.Hour)
	m := newFloorManager(t, path, claude)
	if a, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err != nil || a.ID != "cl" {
		t.Fatalf("claude is outside the configured pools: %v, %v", a, err)
	}
	for name, body := range map[string]string{"invalid": "kanban:\n  launch_check:\n    reserve_percent: 500\n", "removed": ""} {
		if body == "" {
			_ = os.Remove(path)
		} else if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(time.Minute)
		_ = os.Chtimes(path, future, future)
		if a, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err != nil || a.ID != "cl" {
			t.Fatalf("%s policy newly blocked claude outside the configured pools: %v, %v", name, a, err)
		}
	}
}

func TestKanbanCardFloorJudgesOnlyPoolsItCanRead(t *testing.T) {
	// CPA reads only Claude's unified windows. A codex pool stays with Hermes's launch
	// check instead of excluding every fresh Codex account as "missing".
	path := writeKanbanPolicy(t, "kanban:\n  launch_check:\n    reserve_pools: [claude, codex]\n")
	now := time.Now()
	m := newFloorManager(t, path, &Auth{ID: "cx", Provider: "codex", Status: StatusActive},
		floorAuth("cl", now, "0.95", "0.10", 72*time.Hour))
	if a, err := floorPick(m, "codex", cardHeaders("t_card"), nil); err != nil || a.ID != "cx" {
		t.Fatalf("codex card pick = %v, %v", a, err)
	}
	if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err == nil {
		t.Fatal("claude below its floor admitted")
	}
}

func TestKanbanCardFloorAcceptsOnlyDecimalReadings(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	for _, used := range []string{"1/2", "0x0", "0/1", "1e-1", ".5", "+0.1"} {
		m := newFloorManager(t, policy, floorAuth("a", now, used, "0.10", 72*time.Hour))
		if _, err := floorPick(m, "claude", cardHeaders("t_card"), nil); err == nil {
			t.Fatalf("utilization %q admitted card work", used)
		}
	}
	for _, percent := range []string{"\"1/2\"", "\"0x10\""} {
		path := writeKanbanPolicy(t, "kanban:\n  launch_check:\n    reserve_percent: "+percent+"\n")
		if _, err := parseKanbanFloorPolicy(path); err == nil {
			t.Fatalf("reserve_percent %s accepted", percent)
		}
	}
}

func TestKanbanCardFloorDirectSDKSelection(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	m := newFloorManager(t, policy, floorAuth("low", now, "0.70", "0.10", 72*time.Hour))
	headers := cardHeaders("t_card")
	opts := executor.Options{Headers: headers}
	code := func(err error) string {
		if c, ok := err.(interface{ ErrorCode() string }); ok {
			return c.ErrorCode()
		}
		return ""
	}
	if _, err := m.SelectAuth(context.Background(), "claude", floorModel, opts); code(err) != "quota_floor" {
		t.Fatalf("SelectAuth = %v, want quota_floor", err)
	}
	if _, err := m.SelectAuthByKind(context.Background(), "claude", floorModel, "oauth", opts); err == nil {
		t.Fatal("SelectAuthByKind reached the floored credential")
	}
	if headers.Get(KanbanCardHeader) == "" {
		t.Fatal("selection mutated the caller's headers")
	}
	if a, err := m.SelectAuth(context.Background(), "claude", floorModel, executor.Options{}); err != nil || a.ID != "low" {
		t.Fatalf("SDK chat selection = %v, %v", a, err)
	}
}

func TestKanbanCardFloorKeepsABoundSessionsOwnError(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	m := newFloorManager(t, policy, floorAuth("low", now, "0.70", "0.10", 72*time.Hour))
	opts := executor.Options{Headers: cardHeaders("t_card")}
	ctx, opts := m.consumeTrafficClass(context.Background(), opts, false)
	retry := &Error{Code: "session_auth_retry", Message: "bound session credential is transiently unavailable", Retryable: true}
	if got := m.kanbanFloorDefer(ctx, []string{"claude"}, floorModel, opts, nil, retry); got != error(retry) {
		t.Fatalf("bound-session retry became %v", got)
	}
	exhausted := &Error{Code: "auth_not_found", Message: "no auth available"}
	if got := m.kanbanFloorDefer(ctx, []string{"claude"}, floorModel, opts, nil, exhausted); got == error(exhausted) {
		t.Fatal("genuine exhaustion with a floored candidate kept its generic error")
	}
}

func TestKanbanCardFloorRejectsNonFiniteHours(t *testing.T) {
	for _, value := range []string{".nan", ".inf", "-.inf"} {
		path := writeKanbanPolicy(t, "kanban:\n  launch_check:\n    max_reading_age_hours: "+value+"\n")
		if _, err := parseKanbanFloorPolicy(path); err == nil {
			t.Fatalf("max_reading_age_hours %s accepted", value)
		}
	}
}

func TestKanbanCardFloorHomeDispatchFailureKeepsItsError(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	dispatcher := &fixtureHomeDispatcher{payloads: [][]byte{claudeHomePayload("low"), []byte(`{"error":{"type":"home_unavailable","message":"down"}}`)}}
	m := newHomeSelectionTestManager(t, dispatcher)
	m.executors["claude"] = schedulerTestExecutor{provider: "claude"}
	cfg := &internalconfig.Config{}
	cfg.Routing.KanbanCardFloor = internalconfig.KanbanCardFloorConfig{Enabled: true, PolicyFile: policy}
	m.SetConfig(cfg)
	if _, err := m.Register(context.Background(), floorAuth("low", now, "0.70", "0.10", 72*time.Hour)); err != nil {
		t.Fatal(err)
	}
	ctx, _ := m.consumeTrafficClass(context.Background(), executor.Options{Headers: cardHeaders("t_card")}, false)
	_, err := m.pickHomeDispatchSelection(ctx, floorModel, executor.Options{})
	if c, ok := err.(interface{ ErrorCode() string }); err == nil || (ok && c.ErrorCode() == "quota_floor") {
		t.Fatalf("Home failure after a floored pick = %v, want its own error", err)
	}
}

type floorUpstreamErr struct{}

func (floorUpstreamErr) Error() string   { return "upstream overloaded" }
func (floorUpstreamErr) StatusCode() int { return http.StatusServiceUnavailable }

type floorFailingExecutor struct {
	schedulerProviderTestExecutor
	calls *[]string
}

func (e floorFailingExecutor) Execute(_ context.Context, a *Auth, _ executor.Request, _ executor.Options) (executor.Response, error) {
	*e.calls = append(*e.calls, a.ID)
	return executor.Response{}, floorUpstreamErr{}
}

func TestKanbanCardFloorKeepsTheUpstreamErrorAfterASentAttempt(t *testing.T) {
	policy := writeKanbanPolicy(t, hermesPolicy)
	now := time.Now()
	m := newFloorManager(t, policy, floorAuth("ok", now, "0.10", "0.10", 72*time.Hour),
		floorAuth("low", now, "0.70", "0.10", 72*time.Hour))
	var calls []string
	m.RegisterExecutor(floorFailingExecutor{schedulerProviderTestExecutor{provider: "claude"}, &calls})
	_, err := m.Execute(context.Background(), []string{"claude"}, executor.Request{Model: floorModel},
		executor.Options{Headers: cardHeaders("t_card")})
	if len(calls) != 1 || calls[0] != "ok" {
		t.Fatalf("attempted %v, want only the eligible credential", calls)
	}
	if c, ok := err.(interface{ ErrorCode() string }); ok && c.ErrorCode() == "quota_floor" {
		t.Fatalf("a sent request was reported as deferred before send: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "upstream overloaded") {
		t.Fatalf("err = %v, want the upstream failure", err)
	}
}

func TestKanbanCardFloorPolicyCacheNeverHoldsAFailure(t *testing.T) {
	path := writeKanbanPolicy(t, "kanban:\n  launch_check:\n    reserve_percent: lots\n")
	if _, err := loadKanbanFloorPolicy(path); err == nil {
		t.Fatal("malformed policy accepted")
	}
	info, _ := os.Stat(path)
	// Repair the file while keeping its size and modification time.
	if err := os.WriteFile(path, []byte("kanban:\n  launch_check:\n    reserve_percent: 35.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.Stat(path); got.Size() != info.Size() {
		t.Fatalf("fixture sizes differ: %d vs %d", got.Size(), info.Size())
	}
	if _, err := loadKanbanFloorPolicy(path); err != nil {
		t.Fatalf("repaired policy still failing from the cache: %v", err)
	}
	// A permission-only change invalidates a cached good read.
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(path, 0o600) }()
	if os.Getuid() != 0 {
		if _, err := loadKanbanFloorPolicy(path); err == nil {
			t.Fatal("revoked policy still served from the cache")
		}
	}
}
