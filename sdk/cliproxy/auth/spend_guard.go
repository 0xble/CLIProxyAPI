package auth

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// The spend guard keeps a metered Codex API key from spending past its prepaid
// balance. It meters each completed response at OpenAI list price, persists the
// running total per key in the KV store, and stops selecting the key once the
// total reaches the budget minus a safety margin. It fails closed: a key with a
// budget of zero or less, an unreadable ledger, and a model with no list price
// are all ineligible.
const (
	// AttributeCodexBudgetUSD carries the key's live billing balance in dollars.
	AttributeCodexBudgetUSD = "codex_budget_usd"
	// AttributeCodexBudgetSince labels the balance reading the ledger started from.
	AttributeCodexBudgetSince = "codex_budget_since"

	spendGuardPluginName = "spend-guard"
	spendGuardKeyPrefix  = "spend-guard:v1:"
	spendGuardLedgerTTL  = 10 * 365 * 24 * time.Hour
	microsPerUSD         = 1_000_000

	// SpendGuardMarginFraction and SpendGuardMarginMinUSD set how far below the
	// budget a key parks: the larger of the two. In-flight requests that finish
	// after the park, and list price drifting from the invoice, spend this margin.
	SpendGuardMarginFraction = 0.10
	SpendGuardMarginMinUSD   = 25.0

	// openAILongContextTokens is the input size above which OpenAI bills the whole
	// request at the long-context rates.
	openAILongContextTokens = 272_000
)

// modelPrice lists USD per 1M tokens at the Standard tier.
type modelPrice struct {
	input, cachedInput, cacheWrite30m, output float64
}

// spendGuardPrices is the list-price table. A model missing here is unpriced and
// its key is ineligible for it. Add a row when a new model is first routed to a
// metered key. Source: developers.openai.com/api/docs/pricing.
var spendGuardPrices = map[string]modelPrice{
	"gpt-6.2-astra": {8.00, 0.40, 10.00, 40.00},
	"gpt-6.2-sol":   {2.00, 0.10, 2.50, 10.00},
	"gpt-6.1-sol":   {2.00, 0.10, 2.50, 10.00},
	"gpt-6-astra":   {10.00, 1.00, 12.50, 50.00},
	"gpt-6-sol":     {2.00, 0.20, 2.50, 10.00},
	"gpt-6-luna":    {0.10, 0.01, 0.125, 0.50},
	"gpt-5.6-sol":   {5.00, 0.50, 6.25, 30.00},
	"gpt-5.6-terra": {2.50, 0.25, 3.125, 15.00},
	"gpt-5.6-luna":  {1.00, 0.10, 1.25, 6.00},
}

func spendGuardPrice(model string) (modelPrice, bool) {
	price, ok := spendGuardPrices[canonicalModelLookupKey(model)]
	return price, ok
}

// spendGuardMostExpensive prices a response whose model is unknown at the
// highest rate in the table, so the key still parks early.
func spendGuardMostExpensive() modelPrice {
	var worst modelPrice
	for _, price := range spendGuardPrices {
		worst.input = math.Max(worst.input, price.input)
		worst.cachedInput = math.Max(worst.cachedInput, price.cachedInput)
		worst.cacheWrite30m = math.Max(worst.cacheWrite30m, price.cacheWrite30m)
		worst.output = math.Max(worst.output, price.output)
	}
	return worst
}

// spendGuardTierMultiplier prices the service tier the response was served at.
// Unknown tiers take the highest multiplier. Flex and batch bill below Standard,
// and are metered at Standard, which only overcounts.
func spendGuardTierMultiplier(tier string, now time.Time) float64 {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "", "auto", "default", "standard", "flex", "batch", "scale":
		return 1
	case "priority", "fast":
		return 2
	case "ultrafast":
		// Ultrafast is 3x Standard through 2027-02-28 Pacific time, then 6x.
		if now.Before(time.Date(2027, 3, 1, 8, 0, 0, 0, time.UTC)) {
			return 3
		}
		return 6
	default:
		return 6
	}
}

// spendGuardWebSearchUSD is the list price of one web search tool call
// ($10 per 1,000 calls), billed on top of the tokens.
const spendGuardWebSearchUSD = 0.01

// spendGuardCostMicros prices one response in micro-dollars, rounding up. Input
// tokens include the cached and cache-write tokens, as OpenAI reports them.
func spendGuardCostMicros(price modelPrice, detail coreusage.Detail, now time.Time) int64 {
	input := max(detail.InputTokens, 0)
	cached := max(detail.CacheReadTokens, detail.CachedTokens)
	creation := max(detail.CacheCreationTokens, 0)
	long12h := int64(0)
	if detail.CacheCreation12hTokens != nil {
		long12h = min(max(*detail.CacheCreation12hTokens, 0), creation)
	}
	fresh := max(input-cached-creation, 0)

	inputRate, outputRate := 1.0, 1.0
	if input > openAILongContextTokens {
		inputRate, outputRate = 2.0, 1.5
	}
	perMillion := func(tokens int64, rate float64) float64 { return float64(tokens) * rate / 1e6 }
	cost := perMillion(fresh, price.input*inputRate) +
		perMillion(cached, price.cachedInput*inputRate) +
		perMillion(creation-long12h, price.cacheWrite30m*inputRate) +
		perMillion(long12h, price.cacheWrite30m*2*inputRate) +
		perMillion(max(detail.OutputTokens, 0), price.output*outputRate)
	cost *= spendGuardTierMultiplier(detail.ResponseServiceTier, now)
	if detail.WebSearchRequests != nil {
		cost += float64(max(*detail.WebSearchRequests, 0)) * spendGuardWebSearchUSD
	}
	return int64(math.Ceil(cost * microsPerUSD))
}

// spendGuardBudget is the guard configuration read from a credential.
type spendGuardBudget struct {
	budgetMicros int64
	since        string
	key          string
}

// spendGuardLimitMicros is where the key parks: the budget less its margin.
func spendGuardLimitMicros(budgetMicros int64) int64 {
	margin := math.Max(float64(budgetMicros)*SpendGuardMarginFraction, SpendGuardMarginMinUSD*microsPerUSD)
	return budgetMicros - int64(math.Ceil(margin))
}

// spendGuardConfig reports whether auth is a metered Codex API key under the
// guard. A budget attribute that does not parse as a finite number is guarded
// with a zero budget, so it parks rather than running unmetered. A stored
// non-config credential with an explicit auth_kind apikey (e.g. a file-backed
// key whose secret is stored as access_token) cannot carry a budget, so it is
// guarded with a zero budget and never selected unmetered. Plan accounts and
// SIWC stay outside the guard.
func spendGuardConfig(auth *Auth) (spendGuardBudget, bool) {
	if auth == nil || !strings.EqualFold(auth.Provider, "codex") || IsCodexUseSIWC(auth) {
		return spendGuardBudget{}, false
	}
	raw, present := auth.Attributes[AttributeCodexBudgetUSD]
	if !present && storedNonConfigAPIKey(auth) {
		return spendGuardBudget{key: spendGuardKeyPrefix + kvstore.HashKeyPart(auth.ID) + ":"}, true
	}
	if authHasOAuthMetadata(auth) || !present {
		return spendGuardBudget{}, false
	}
	apiKey := authAttribute(auth, AttributeAPIKey)
	cfg := spendGuardBudget{since: authAttribute(auth, AttributeCodexBudgetSince)}
	cfg.key = spendGuardKeyPrefix + kvstore.HashKeyPart(apiKey+"|"+auth.ID) + ":" + cfg.since
	if usd, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil && usd > 0 && !math.IsInf(usd, 0) && !math.IsNaN(usd) {
		cfg.budgetMicros = int64(math.Floor(usd * microsPerUSD))
	}
	if apiKey == "" {
		cfg.budgetMicros = 0
	}
	return cfg, true
}

// storedNonConfigAPIKey reports a Codex API key loaded from a persistent
// credential store rather than config. Only config synthesis stamps a budget.
func storedNonConfigAPIKey(auth *Auth) bool {
	if explicitAuthKind(auth) != AuthKindAPIKey {
		return false
	}
	switch auth.AuthSourceKind() {
	case AuthSourceFile, AuthSourceGit, AuthSourceObjectStore, AuthSourcePostgres:
		return true
	default:
		return false
	}
}

// spendLedger holds each guarded key's running total in memory. KV is the
// source of truth and is read once per key per process.
type spendLedger struct {
	mu     sync.Mutex
	spent  map[string]int64
	loaded map[string]bool
}

var spendGuardLedger = &spendLedger{spent: map[string]int64{}, loaded: map[string]bool{}}

func (l *spendLedger) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.spent = map[string]int64{}
	l.loaded = map[string]bool{}
}

// read returns the key's spent micro-dollars, loading it from KV on first use.
func (l *spendLedger) read(ctx context.Context, key string) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.loaded[key] {
		return l.spent[key], nil
	}
	client, active, errClient := kvstore.CurrentKVClient()
	if errClient != nil {
		return 0, errClient
	}
	if !active || client == nil {
		return 0, fmt.Errorf("spend guard needs a KV store, but server.kv-store is disabled")
	}
	row, found, errRead := kvstore.ReadQuotaCounter(ctx, client, key)
	if errRead != nil {
		return 0, errRead
	}
	if found {
		l.spent[key] = row.Total
	}
	l.loaded[key] = true
	return l.spent[key], nil
}

// add meters one response. A request ID already counted adds nothing. When KV
// refuses the write the in-memory total still grows, which only parks sooner.
func (l *spendLedger) add(ctx context.Context, key, requestID string, micros int64, now time.Time) (int64, error) {
	if _, errRead := l.read(ctx, key); errRead != nil {
		return 0, errRead
	}
	client, _, _ := kvstore.CurrentKVClient()
	row, counted, errAdd := kvstore.AddQuotaCounter(ctx, client, key, requestID, micros, now, spendGuardLedgerTTL)
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case errAdd != nil:
		l.spent[key] += micros
		return l.spent[key], errAdd
	case !counted:
		return l.spent[key], nil
	default:
		if row.Total > l.spent[key] {
			l.spent[key] = row.Total
		}
		return l.spent[key], nil
	}
}

// spendGuardBlocked reports whether the guard keeps auth from serving model.
// An empty model checks the budget only.
func spendGuardBlocked(auth *Auth, model string) bool {
	cfg, guarded := spendGuardConfig(auth)
	if !guarded {
		return false
	}
	limit := spendGuardLimitMicros(cfg.budgetMicros)
	if cfg.budgetMicros <= 0 || limit <= 0 {
		return true
	}
	if model != "" {
		if _, priced := spendGuardPrice(model); !priced {
			return true
		}
	}
	spent, err := spendGuardLedger.read(context.Background(), cfg.key)
	if err != nil {
		log.WithFields(log.Fields{"auth_id": auth.ID, "error": err.Error()}).Warn("spend guard: ledger unreadable, key held out")
		return true
	}
	return spent >= limit
}

// SpendGuardBlocked reports whether the guard keeps auth from taking another
// turn on an already bound connection. It checks the budget only.
func SpendGuardBlocked(auth *Auth) bool { return spendGuardBlocked(auth, "") }

// spendGuardBlocksSelected applies the guard to a Home selection. Home payloads
// can omit local attributes, so the local credential is the one checked. An
// unpriced model fails closed here exactly as it does for local selection.
func (m *Manager) spendGuardBlocksSelected(auth *Auth, model string) bool {
	if m == nil || auth == nil {
		return false
	}
	m.mu.RLock()
	local := m.auths[strings.TrimSpace(auth.ID)]
	m.mu.RUnlock()
	if local != nil {
		auth = local
	}
	return spendGuardBlocked(auth, model)
}

// SpendGuardBlockedAuth reports whether the guard keeps auth from taking another
// turn on an already bound connection. Home execution-session auths can omit
// local attributes, so the local credential is the one checked.
func (m *Manager) SpendGuardBlockedAuth(auth *Auth) bool {
	return m.spendGuardBlocksSelected(auth, "")
}

// SpendGuardUsagePluginName is the name to register the metering plugin under.
func SpendGuardUsagePluginName() string { return spendGuardPluginName }

// SpendGuardUsagePlugin returns the usage plugin that meters completed
// responses against guarded Codex API keys. Register it once on the usage manager.
func (m *Manager) SpendGuardUsagePlugin() coreusage.Plugin {
	return &spendGuardUsagePlugin{manager: m}
}

type spendGuardUsagePlugin struct{ manager *Manager }

func (p *spendGuardUsagePlugin) HandleUsage(ctx context.Context, record coreusage.Record) {
	if p == nil || p.manager == nil {
		return
	}
	p.manager.meterSpendGuard(context.WithoutCancel(ctx), record, time.Now())
}

func (m *Manager) meterSpendGuard(ctx context.Context, record coreusage.Record, now time.Time) {
	// A failed response can still carry usage OpenAI bills, so it is metered
	// like any other. One with no usage prices to zero and adds nothing.
	if strings.TrimSpace(record.AuthID) == "" {
		return
	}
	auth, ok := m.GetByID(record.AuthID)
	if !ok {
		return
	}
	cfg, guarded := spendGuardConfig(auth)
	if !guarded {
		return
	}
	price, priced := spendGuardPrice(record.ResponseModel)
	if !priced {
		price, priced = spendGuardPrice(record.Model)
	}
	if !priced {
		price = spendGuardMostExpensive()
		log.WithFields(log.Fields{"auth_id": auth.ID, "model": record.Model}).Warn("spend guard: response model is unpriced, metered at the highest list price")
	}
	detail := record.Detail
	if detail.ResponseServiceTier == "" {
		detail.ResponseServiceTier = record.ResponseServiceTier
	}
	micros := spendGuardCostMicros(price, detail, now)
	if micros <= 0 {
		return
	}
	limit := spendGuardLimitMicros(cfg.budgetMicros)
	before, _ := spendGuardLedger.read(ctx, cfg.key)
	spent, errAdd := spendGuardLedger.add(ctx, cfg.key, strings.TrimSpace(record.RequestID), micros, now)
	if errAdd != nil {
		log.WithFields(log.Fields{"auth_id": auth.ID, "error": errAdd.Error()}).Warn("spend guard: spend not persisted")
	}
	if limit > 0 && spent >= limit && before < limit {
		log.WithFields(log.Fields{
			"auth_id":    auth.ID,
			"budget_usd": float64(cfg.budgetMicros) / microsPerUSD,
			"limit_usd":  float64(limit) / microsPerUSD,
			"spent_usd":  float64(spent) / microsPerUSD,
		}).Info("Codex API key parked by spend guard before budget")
		m.rescheduleAuth(auth)
	}
}

// rescheduleAuth makes the scheduler re-evaluate one credential now.
func (m *Manager) rescheduleAuth(auth *Auth) {
	if m == nil || auth == nil || m.scheduler == nil {
		return
	}
	m.scheduler.upsertAuth(auth)
	m.projectAuthModels(auth, time.Now())
}

// SpendGuardKey is one guarded credential's budget and spend, in dollars.
type SpendGuardKey struct {
	AuthID     string  `json:"auth_id"`
	AuthIndex  string  `json:"auth_index"`
	BudgetUSD  float64 `json:"budget_usd"`
	Since      string  `json:"budget_since,omitempty"`
	ParkAtUSD  float64 `json:"park_at_usd"`
	SpentUSD   float64 `json:"spent_usd"`
	RemainUSD  float64 `json:"remaining_to_park_usd"`
	Parked     bool    `json:"parked"`
	LedgerOK   bool    `json:"ledger_ok"`
	NearBudget bool    `json:"within_20_percent_of_budget"`
}

// SpendGuardSnapshot lists every guarded credential for reports. It never
// includes key material.
func (m *Manager) SpendGuardSnapshot(ctx context.Context) []SpendGuardKey {
	var out []SpendGuardKey
	for _, auth := range m.List() {
		cfg, guarded := spendGuardConfig(auth)
		if !guarded {
			continue
		}
		limit := spendGuardLimitMicros(cfg.budgetMicros)
		spent, err := spendGuardLedger.read(ctx, cfg.key)
		row := SpendGuardKey{
			AuthID:    auth.ID,
			AuthIndex: auth.EnsureIndex(),
			BudgetUSD: float64(cfg.budgetMicros) / microsPerUSD,
			Since:     cfg.since,
			ParkAtUSD: float64(max(limit, 0)) / microsPerUSD,
			SpentUSD:  float64(spent) / microsPerUSD,
			LedgerOK:  err == nil,
		}
		row.RemainUSD = row.ParkAtUSD - row.SpentUSD
		row.Parked = spendGuardBlocked(auth, "")
		row.NearBudget = cfg.budgetMicros <= 0 || err != nil || float64(spent) >= 0.8*float64(cfg.budgetMicros)
		out = append(out, row)
	}
	return out
}
