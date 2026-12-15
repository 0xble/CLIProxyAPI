package auth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

const (
	spendGuardTestModel   = "gpt-6.2-astra" // $40 per 1M output tokens
	spendGuardTestPerMega = 40.0
)

func spendGuardTestAuth(id, budget string) *Auth {
	return &Auth{
		ID:       id,
		Provider: "codex",
		Status:   StatusActive,
		Attributes: map[string]string{
			AttributeAPIKey:           "sk-test-" + id,
			AttributeCodexBudgetUSD:   budget,
			AttributeCodexBudgetSince: "2026-12-11T00:00:00Z",
		},
	}
}

func spendGuardTestManager(t *testing.T, auths ...*Auth) *Manager {
	t.Helper()
	quotaPoolTestKV(t)
	spendGuardLedger.reset()
	t.Cleanup(spendGuardLedger.reset)
	m := NewManager(nil, nil, nil)
	for _, a := range auths {
		if _, err := m.Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func spendGuardTestMeter(m *Manager, authID, requestID, model string, outputTokens int64) {
	m.meterSpendGuard(context.Background(), coreusage.Record{
		AuthID:        authID,
		RequestID:     requestID,
		Model:         model,
		ResponseModel: model,
		Detail:        coreusage.Detail{OutputTokens: outputTokens},
	}, time.Now())
}

func spendGuardTestEligible(auth *Auth, model string) bool {
	return authSelectionEligibility{}.allows(auth, model)
}

func spendGuardTestSpent(t *testing.T, m *Manager, authID string) float64 {
	t.Helper()
	for _, row := range m.SpendGuardSnapshot(context.Background()) {
		if row.AuthID == authID {
			return row.SpentUSD
		}
	}
	t.Fatalf("auth %s not in spend guard snapshot", authID)
	return 0
}

func TestSpendGuardLimitMargin(t *testing.T) {
	cases := []struct {
		budgetUSD float64
		wantUSD   float64
	}{
		{100, 75},   // $25 floor beats 10%
		{250, 225},  // 10% is $25
		{1000, 900}, // 10% beats the floor
		{20, -5},    // budget smaller than the floor never serves
	}
	for _, tc := range cases {
		got := float64(spendGuardLimitMicros(int64(tc.budgetUSD*microsPerUSD))) / microsPerUSD
		if got != tc.wantUSD {
			t.Fatalf("budget %v: park at %v, want %v", tc.budgetUSD, got, tc.wantUSD)
		}
	}
}

func TestSpendGuardParksBeforeBudget(t *testing.T) {
	key := spendGuardTestAuth(t.Name(), "100")
	m := spendGuardTestManager(t, key)
	oneMega := int64(1_000_000)

	if !spendGuardTestEligible(key, spendGuardTestModel) {
		t.Fatal("fresh key under budget must be eligible")
	}
	spendGuardTestMeter(m, key.ID, "r1", spendGuardTestModel, oneMega) // $40, under the $75 park line
	if !spendGuardTestEligible(key, spendGuardTestModel) {
		t.Fatal("key at $40 of $100 must still be eligible")
	}
	spendGuardTestMeter(m, key.ID, "r2", spendGuardTestModel, oneMega) // $80, past the park line
	spent := spendGuardTestSpent(t, m, key.ID)
	if spent != 2*spendGuardTestPerMega {
		t.Fatalf("metered $%v, want $80", spent)
	}
	if spendGuardTestEligible(key, spendGuardTestModel) {
		t.Fatal("key at $80 of $100 must be parked")
	}
	if spent >= 100 {
		t.Fatalf("parked at $%v, which is not before the $100 budget", spent)
	}
}

func TestSpendGuardFailsClosedOnUnpricedModel(t *testing.T) {
	key := spendGuardTestAuth(t.Name(), "100")
	m := spendGuardTestManager(t, key)

	if spendGuardTestEligible(key, "gpt-9-unlisted") {
		t.Fatal("a model with no list price must not be served by a guarded key")
	}
	if !spendGuardTestEligible(key, spendGuardTestModel) {
		t.Fatal("a priced model must stay eligible")
	}
	// A response whose model slips through unpriced is metered at the highest rate.
	spendGuardTestMeter(m, key.ID, "r1", "gpt-9-unlisted", 1_000_000)
	if got := spendGuardTestSpent(t, m, key.ID); got < spendGuardTestPerMega {
		t.Fatalf("unpriced response metered at $%v, want at least the highest list rate", got)
	}
}

func TestSpendGuardNonPositiveBudgetNeverEligible(t *testing.T) {
	for _, budget := range []string{"0", "-12.5", "", "not-a-number", "NaN", "+Inf"} {
		t.Run(fmt.Sprintf("budget=%q", budget), func(t *testing.T) {
			key := spendGuardTestAuth(t.Name(), budget)
			spendGuardTestManager(t, key)
			if spendGuardTestEligible(key, spendGuardTestModel) {
				t.Fatalf("budget %q must never be eligible", budget)
			}
		})
	}
	t.Run("missing api key", func(t *testing.T) {
		key := spendGuardTestAuth(t.Name(), "500")
		key.Attributes[AttributeAPIKey] = ""
		spendGuardTestManager(t, key)
		if spendGuardTestEligible(key, spendGuardTestModel) {
			t.Fatal("a key with no key material must not be eligible")
		}
	})
}

func TestSpendGuardFailsClosedWhenLedgerUnreadable(t *testing.T) {
	key := spendGuardTestAuth(t.Name(), "100")
	spendGuardTestManager(t, key)
	if err := kvstore.ShutdownLocal(); err != nil {
		t.Fatal(err)
	}
	spendGuardLedger.reset()
	if spendGuardTestEligible(key, spendGuardTestModel) {
		t.Fatal("a key whose ledger cannot be read must be held out")
	}
}

func TestSpendGuardPersistsAcrossRestartAndDedupesRequests(t *testing.T) {
	key := spendGuardTestAuth(t.Name(), "100")
	m := spendGuardTestManager(t, key)

	spendGuardTestMeter(m, key.ID, "same-request", spendGuardTestModel, 1_000_000)
	spendGuardTestMeter(m, key.ID, "same-request", spendGuardTestModel, 1_000_000)
	if got := spendGuardTestSpent(t, m, key.ID); got != spendGuardTestPerMega {
		t.Fatalf("a repeated request ID metered $%v, want $40 once", got)
	}

	spendGuardLedger.reset() // a process restart drops memory, KV keeps the total
	if got := spendGuardTestSpent(t, m, key.ID); got != spendGuardTestPerMega {
		t.Fatalf("after restart the key shows $%v, want $40", got)
	}
	spendGuardTestMeter(m, key.ID, "r2", spendGuardTestModel, 1_000_000)
	spendGuardLedger.reset()
	if spendGuardTestEligible(key, spendGuardTestModel) {
		t.Fatal("a key past its park line must stay parked after a restart")
	}
}

func TestSpendGuardNewBudgetSinceStartsFreshLedger(t *testing.T) {
	key := spendGuardTestAuth(t.Name(), "100")
	m := spendGuardTestManager(t, key)
	spendGuardTestMeter(m, key.ID, "r1", spendGuardTestModel, 2_000_000) // $80
	if spendGuardTestEligible(key, spendGuardTestModel) {
		t.Fatal("setup: key should be parked")
	}
	reseeded := key.Clone()
	reseeded.Attributes[AttributeCodexBudgetSince] = "2026-12-12T00:00:00Z"
	if !spendGuardTestEligible(reseeded, spendGuardTestModel) {
		t.Fatal("a new budget reading must start a fresh ledger")
	}
}

func TestSpendGuardIgnoresUnguardedAuths(t *testing.T) {
	plan := &Auth{ID: t.Name() + "-plan", Provider: "codex", Status: StatusActive,
		Metadata: map[string]any{"access_token": "x"}, Attributes: map[string]string{}}
	other := &Auth{ID: t.Name() + "-other", Provider: "claude", Status: StatusActive,
		Attributes: map[string]string{AttributeAPIKey: "k", AttributeCodexBudgetUSD: "0"}}
	spendGuardTestManager(t, plan, other)
	if !spendGuardTestEligible(plan, "gpt-9-unlisted") || !spendGuardTestEligible(other, "claude-x") {
		t.Fatal("plan accounts and other providers are outside the spend guard")
	}
}

func TestSpendGuardCostMicros(t *testing.T) {
	price := modelPrice{input: 2, cachedInput: 0.2, cacheWrite30m: 2.5, output: 10}
	now := time.Now()
	// 200k input, 100k of it cached, plus 100k output.
	got := spendGuardCostMicros(price, coreusage.Detail{InputTokens: 200_000, CachedTokens: 100_000, OutputTokens: 100_000}, now)
	want := int64((100_000*2.0 + 100_000*0.2 + 100_000*10.0) / 1e6 * microsPerUSD)
	if got != want {
		t.Fatalf("cost = %d micros, want %d", got, want)
	}
	// Past the long-context threshold the whole request bills at the higher rates.
	long := spendGuardCostMicros(price, coreusage.Detail{InputTokens: 300_000, OutputTokens: 1_000_000}, now)
	wantLong := int64((300_000*2.0*2 + 1_000_000*10.0*1.5) / 1e6 * microsPerUSD)
	if long != wantLong {
		t.Fatalf("long-context cost = %d micros, want %d", long, wantLong)
	}
	// Priority tier doubles, an unknown tier takes the highest multiplier.
	prio := spendGuardCostMicros(price, coreusage.Detail{OutputTokens: 1_000_000, ResponseServiceTier: "priority"}, now)
	unknown := spendGuardCostMicros(price, coreusage.Detail{OutputTokens: 1_000_000, ResponseServiceTier: "mystery"}, now)
	if prio != 20*microsPerUSD || unknown != 60*microsPerUSD {
		t.Fatalf("tier costs = %d, %d micros, want 20 and 60 dollars", prio, unknown)
	}
}

// The guard sits on the shared eligibility funnel, so a parked key is also
// skipped by a real pick.
func TestSpendGuardParkedKeyIsNotPicked(t *testing.T) {
	ctx := context.Background()
	key := spendGuardTestAuth(t.Name()+"-key", "100")
	fresh := spendGuardTestAuth(t.Name()+"-fresh", "1000")
	m := spendGuardTestManager(t, key, fresh)
	m.RegisterExecutor(&customStreamMockExecutor{identifier: "codex"})
	for _, a := range []*Auth{key, fresh} {
		registry.GetGlobalRegistry().RegisterClient(a.ID, "codex", []*registry.ModelInfo{{ID: spendGuardTestModel}})
		id := a.ID
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	}
	spendGuardTestMeter(m, key.ID, "r1", spendGuardTestModel, 2_000_000)

	for i := 0; i < 6; i++ {
		picked, _, err := m.pickNext(ctx, "codex", spendGuardTestModel, cliproxyexecutor.Options{}, map[string]struct{}{})
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		if picked.ID == key.ID {
			t.Fatalf("pick %d chose the parked key", i)
		}
	}
}

func TestSpendGuardMetersFailedResponsesThatCarryUsage(t *testing.T) {
	key := spendGuardTestAuth(t.Name(), "100")
	m := spendGuardTestManager(t, key)
	m.meterSpendGuard(context.Background(), coreusage.Record{
		AuthID:        key.ID,
		RequestID:     "failed-1",
		Model:         spendGuardTestModel,
		ResponseModel: spendGuardTestModel,
		Failed:        true,
		Detail:        coreusage.Detail{OutputTokens: 1_000_000},
	}, time.Now())
	if spent := spendGuardTestSpent(t, m, key.ID); spent != spendGuardTestPerMega {
		t.Fatalf("a failed response that carried usage metered $%v, want $%v", spent, spendGuardTestPerMega)
	}
	m.meterSpendGuard(context.Background(), coreusage.Record{
		AuthID: key.ID, RequestID: "failed-2", Model: spendGuardTestModel, Failed: true,
	}, time.Now())
	if spent := spendGuardTestSpent(t, m, key.ID); spent != spendGuardTestPerMega {
		t.Fatalf("a failed response with no usage changed spend to $%v", spent)
	}
}

func TestSpendGuardMetersWebSearchCalls(t *testing.T) {
	price, ok := spendGuardPrice(spendGuardTestModel)
	if !ok {
		t.Fatal("test model must be priced")
	}
	calls := int64(100)
	got := spendGuardCostMicros(price, coreusage.Detail{WebSearchRequests: &calls}, time.Now())
	if want := int64(1_000_000); got != want {
		t.Fatalf("100 web searches cost %d micros, want %d", got, want)
	}
}

func TestSpendGuardBlocksBoundConnectionsAndHomeSelections(t *testing.T) {
	key := spendGuardTestAuth(t.Name(), "100")
	m := spendGuardTestManager(t, key)
	if SpendGuardBlocked(key) || m.spendGuardBlocksSelected(key, spendGuardTestModel) {
		t.Fatal("a fresh key must not be blocked")
	}
	spendGuardTestMeter(m, key.ID, "r1", spendGuardTestModel, 2_000_000) // $80, past the $75 line
	if !SpendGuardBlocked(key) {
		t.Fatal("a parked key must be refused further turns on a bound websocket")
	}
	// Home payloads can omit attributes: the local credential decides.
	stripped := &Auth{ID: key.ID, Provider: "codex"}
	if !m.spendGuardBlocksSelected(stripped, spendGuardTestModel) {
		t.Fatal("a Home selection without attributes must be judged by the local credential")
	}
	// A bound websocket follow-up sees the attribute-stripped Home auth too.
	if !m.SpendGuardBlockedAuth(stripped) {
		t.Fatal("a bound Home follow-up without attributes must be judged by the local credential")
	}
}

func TestSpendGuardBlocksHomeSelectionForUnpricedModel(t *testing.T) {
	key := spendGuardTestAuth(t.Name(), "100")
	m := spendGuardTestManager(t, key)
	if m.spendGuardBlocksSelected(key, spendGuardTestModel) {
		t.Fatal("a fresh key must serve a priced model")
	}
	if !m.spendGuardBlocksSelected(key, "gpt-unpriced-test-model") {
		t.Fatal("a Home selection for an unpriced model must fail closed")
	}
}

// A file-backed Codex API key (auth_kind apikey, secret stored as
// access_token) carries no budget attribute. It must stay out of selection
// rather than run unmetered; a plan account and a SIWC account stay unguarded.
func TestSpendGuardExplicitAPIKeyWithoutBudgetIsNotPicked(t *testing.T) {
	ctx := context.Background()
	fileKey := &Auth{ID: t.Name() + "-file-key", Provider: "codex", Status: StatusActive,
		Attributes: map[string]string{AttributeAuthKind: AuthKindAPIKey, AttributeSourceBackend: AuthSourceFile},
		Metadata:   map[string]any{"type": "codex", "auth_kind": "apikey", "access_token": "static-codex-key"}}
	plan := &Auth{ID: t.Name() + "-plan", Provider: "codex", Status: StatusActive,
		Attributes: map[string]string{}, Metadata: map[string]any{"access_token": "x"}}
	siwc := &Auth{ID: t.Name() + "-siwc", Provider: "codex", Status: StatusActive,
		Attributes: map[string]string{AttributeAuthKind: AuthKindAPIKey, "use_siwc": "true"}}
	m := spendGuardTestManager(t, fileKey, plan)
	m.RegisterExecutor(&customStreamMockExecutor{identifier: "codex"})
	for _, a := range []*Auth{fileKey, plan} {
		registry.GetGlobalRegistry().RegisterClient(a.ID, "codex", []*registry.ModelInfo{{ID: spendGuardTestModel}})
		id := a.ID
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
	}
	if spendGuardTestEligible(fileKey, spendGuardTestModel) {
		t.Fatal("an explicit Codex API key without a budget must not be eligible")
	}
	if !spendGuardTestEligible(plan, spendGuardTestModel) || !spendGuardTestEligible(siwc, spendGuardTestModel) {
		t.Fatal("plan and SIWC accounts are outside the spend guard")
	}
	for i := 0; i < 6; i++ {
		picked, _, err := m.pickNext(ctx, "codex", spendGuardTestModel, cliproxyexecutor.Options{}, map[string]struct{}{})
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		if picked.ID == fileKey.ID {
			t.Fatalf("pick %d chose the unbudgeted file-backed API key", i)
		}
	}
}
