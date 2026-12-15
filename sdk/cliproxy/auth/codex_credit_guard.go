package auth

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/ojson"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
)

// ErrorCodeCodexSpeedTierUnavailable is returned before send when a speed-tier
// Codex request has no account that can serve it from plan allowance alone.
const ErrorCodeCodexSpeedTierUnavailable = "fast_tier_plan_exhausted"

const (
	// A speed-tier request stops short of the plan limit on an account holding
	// credits, so the request that crosses the limit is not billed to credits.
	codexSpeedTierHeadroomPercent = 95.0
	// A speed-tier request on an account holding credits needs a recent reading;
	// an older one may hide a plan that has since run out.
	codexSpeedTierReadingMaxAge = 30 * time.Minute
)

// codexCreditGuardPolicy is the request-time view of codex.credit-guard.
type codexCreditGuardPolicy struct {
	allowCreditDraw map[string]struct{}
}

var codexCreditGuard atomic.Pointer[codexCreditGuardPolicy]

func applyCodexCreditGuardConfig(cfg *internalconfig.Config) {
	if cfg == nil || !cfg.Codex.CreditGuard.Enabled {
		codexCreditGuard.Store(nil)
		return
	}
	policy := &codexCreditGuardPolicy{allowCreditDraw: make(map[string]struct{}, len(cfg.Codex.CreditGuard.AllowCreditDraw))}
	for _, email := range cfg.Codex.CreditGuard.AllowCreditDraw {
		if email = strings.ToLower(strings.TrimSpace(email)); email != "" {
			policy.allowCreditDraw[email] = struct{}{}
		}
	}
	codexCreditGuard.Store(policy)
}

// isCodexSpeedTier reports whether a requested service_tier asks for faster
// processing. Unknown values count as speed tiers so a new tier name fails closed.
func isCodexSpeedTier(tier string) bool {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "", "auto", "default", "standard", "flex":
		return false
	default:
		return true
	}
}

// codexSpeedTierRequested reports whether the inbound request asks for a speed
// tier in any form a translator turns into an upstream Codex service_tier: the
// top-level service_tier, Claude Messages speed=fast, and the Interactions
// generation config. Payload overrides and request-normalizer plugins can still
// add a tier after selection; CodexCreditGuardCheckSend covers those.
func codexSpeedTierRequested(opts cliproxyexecutor.Options) bool {
	if isCodexSpeedTier(serviceTierFromOptions(opts)) {
		return true
	}
	if len(opts.OriginalRequest) == 0 {
		return false
	}
	root := ojson.GetBytesNoCopy(opts.OriginalRequest, "@this")
	if speed := root.Get("speed"); speed.Type == ojson.String && strings.EqualFold(strings.TrimSpace(speed.String()), "fast") {
		return true
	}
	for _, path := range []string{"serviceTier", "generation_config.service_tier", "generation_config.serviceTier", "generationConfig.service_tier", "generationConfig.serviceTier"} {
		if tier := root.Get(path); tier.Type == ojson.String && isCodexSpeedTier(tier.String()) {
			return true
		}
	}
	return false
}

// codexCreditState summarizes the last passive quota reading of a Codex account.
type codexCreditState struct {
	observed bool
	age      time.Duration
	// creditKnown is set only when the reading carries a credit-status signal.
	// A reading with usage signals alone says nothing about credits.
	creditKnown bool
	hasCredits  bool
	exhausted   bool
	usedMax     float64
}

func readCodexCreditState(auth *Auth, now time.Time) codexCreditState {
	signals := auth.Quota.Signals
	if len(signals) == 0 || auth.Quota.ObservedAt.IsZero() {
		return codexCreditState{}
	}
	state := codexCreditState{observed: true, age: now.Sub(auth.Quota.ObservedAt)}
	hasCredits, hasCreditsKnown := signals["X-Codex-Credits-Has-Credits"]
	unlimited, unlimitedKnown := signals["X-Codex-Credits-Unlimited"]
	state.creditKnown = (hasCreditsKnown && strings.TrimSpace(hasCredits) != "") || (unlimitedKnown && strings.TrimSpace(unlimited) != "")
	state.hasCredits = quotaSignalTrue(hasCredits) || quotaSignalTrue(unlimited)
	for _, key := range []string{"X-Codex-Primary-Used-Percent", "X-Codex-Secondary-Used-Percent"} {
		if used, ok := parseQuotaFloat(signals[key]); ok && used > state.usedMax {
			state.usedMax = used
		}
	}
	state.exhausted = state.usedMax >= 100 || quotaSignalTrue(signals["X-Codex-Limit-Reached"]) ||
		strings.EqualFold(strings.TrimSpace(signals["X-Codex-Allowed"]), "false")
	return state
}

func quotaSignalTrue(raw string) bool {
	value := strings.TrimSpace(raw)
	return strings.EqualFold(value, "true") || value == "1"
}

func isCodexPlanAuth(auth *Auth) bool {
	return auth != nil && strings.EqualFold(strings.TrimSpace(auth.Provider), "codex") && !isAPIKeyAuth(auth)
}

// codexCreditGuardBlocks reports whether codex.credit-guard keeps this request
// off the account. Speed-tier requests never draw credits. Normal requests draw
// them only on allowlisted accounts.
func codexCreditGuardBlocks(auth *Auth, speedTier bool, now time.Time) bool {
	policy := codexCreditGuard.Load()
	if policy == nil || !isCodexPlanAuth(auth) {
		return false
	}
	state := readCodexCreditState(auth, now)
	if speedTier {
		// A stale reading may hide credits granted or a plan run out since, so a
		// speed tier needs a recent reading with a credit status on every account.
		if !state.observed || !state.creditKnown || state.age > codexSpeedTierReadingMaxAge {
			return true
		}
		if !state.hasCredits {
			return false
		}
		return state.exhausted || state.usedMax >= codexSpeedTierHeadroomPercent
	}
	// An account with no reading yet stays eligible: its first response records one.
	if !state.observed || (state.creditKnown && !state.hasCredits) {
		return false
	}
	_, email := auth.AccountInfo()
	if _, allowed := policy.allowCreditDraw[strings.ToLower(email)]; allowed {
		return false
	}
	// Past the plan limit, an unknown credit status counts as holding credits. A
	// stale reading on an account that may hold credits cannot show the plan has
	// headroom left, so it counts as past the limit.
	return state.exhausted || state.age > codexSpeedTierReadingMaxAge
}

// codexCreditGuardError is the typed pre-send stop for a speed-tier request
// with no account able to serve it from plan allowance. It is terminal for the
// request: the client retries at normal speed. atSend marks the executor-time
// refusal, which is request-scoped so the chosen account is not cooled.
type codexCreditGuardError struct{ atSend bool }

func (e *codexCreditGuardError) Error() string {
	return "speed tier refused before send: every eligible Codex account would bill usage credits"
}
func (e *codexCreditGuardError) ErrorCode() string                { return ErrorCodeCodexSpeedTierUnavailable }
func (e *codexCreditGuardError) IsRequestStop() bool              { return true }
func (e *codexCreditGuardError) PreSendDefer() bool               { return false }
func (e *codexCreditGuardError) StatusCode() int                  { return http.StatusTooManyRequests }
func (e *codexCreditGuardError) SafeResponseHeaders() http.Header { return nil }
func (e *codexCreditGuardError) IsRequestScoped() bool            { return e.atSend }

// CodexCreditGuardCheckSend is the executor's last check on the final upstream
// body. Payload overrides and request-normalizer plugins can set a speed tier
// after selection judged the request normal-speed, so the selected account is
// judged again as a speed-tier request and the send refused if the guard
// blocks it. Requests selection already treated as speed-tier pass: selection
// judged them with the locally recorded reading, which a Home-selected copy
// may lack.
func CodexCreditGuardCheckSend(auth *Auth, opts cliproxyexecutor.Options, body []byte) error {
	if codexCreditGuard.Load() == nil || !isCodexPlanAuth(auth) || codexSpeedTierRequested(opts) {
		return nil
	}
	tier := ojson.GetBytesNoCopy(body, "service_tier")
	if tier.Type != ojson.String || !isCodexSpeedTier(tier.String()) || !codexCreditGuardBlocks(auth, true, time.Now()) {
		return nil
	}
	_, email := auth.AccountInfo()
	log.WithFields(log.Fields{"auth": auth.ID, "account": email, "service_tier": tier.String()}).Warn("codex credit guard: speed tier added after selection refused before send")
	return &codexCreditGuardError{atSend: true}
}

// codexCreditGuardPickError replaces a failed pick for a speed-tier request
// with the typed refusal when the guard is what left the request without an
// account, so the client drops to normal speed instead of seeing a generic
// no-auth error. That holds when an untried candidate for this request is
// guard-blocked and every other candidate is an OAuth Codex account, including
// after failed attempts on plan accounts. While an API-key or other-provider
// candidate remains, the original error stands so ordinary failover and retry
// are unchanged.
func (m *Manager) codexCreditGuardPickError(ctx context.Context, providers []string, model string, opts cliproxyexecutor.Options, tried map[string]struct{}, errPick error) error {
	if errPick == nil || isRequestStopError(errPick) || codexCreditGuard.Load() == nil || !codexSpeedTierRequested(opts) {
		return errPick
	}
	providerSet := make(map[string]struct{}, len(providers))
	for _, provider := range normalizeProviderKeys(providers) {
		providerSet[provider] = struct{}{}
	}
	if _, ok := providerSet["codex"]; !ok {
		return errPick
	}
	eligibility := authSelectionEligibilityForRequest(ctx, opts)
	pinnedAuthID := pinnedAuthIDFromMetadata(opts.Metadata)
	registryRef := registry.GetGlobalRegistry()
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	var refused *Auth
	for _, auth := range m.auths {
		if isAuthDisabled(auth) || (pinnedAuthID != "" && auth.ID != pinnedAuthID) {
			continue
		}
		if _, ok := providerSet[canonicalSchedulingProvider(executorKeyFromAuth(auth))]; !ok {
			continue
		}
		if !eligibility.allowsBeforeCreditGuard(auth, model) || (model != "" && !m.authSupportsRouteModel(registryRef, auth, model)) {
			continue
		}
		if !isCodexPlanAuth(auth) {
			return errPick
		}
		if _, attempted := tried[auth.ID]; !attempted && refused == nil && codexCreditGuardBlocks(auth, true, now) {
			refused = auth
		}
	}
	if refused == nil {
		return errPick
	}
	_, email := refused.AccountInfo()
	log.WithFields(log.Fields{"auth": refused.ID, "account": email}).Warn("codex credit guard: speed tier refused before send")
	return &codexCreditGuardError{}
}

// codexCreditGuardBlocksSelected judges an account Home selected. Home payloads
// may omit the passive quota reading, so the locally registered copy of the
// account, which records it, decides when there is one.
func (m *Manager) codexCreditGuardBlocksSelected(auth *Auth, speedTier bool) bool {
	if auth == nil || codexCreditGuard.Load() == nil {
		return false
	}
	m.mu.RLock()
	local := m.auths[strings.TrimSpace(auth.ID)]
	m.mu.RUnlock()
	if local != nil {
		auth = local
	}
	return codexCreditGuardBlocks(auth, speedTier, time.Now())
}

// pickHomeDispatchSelection applies codex.credit-guard to Home dispatch: a
// selection the guard rejects is released and Home is asked again without it.
func (m *Manager) pickHomeDispatchSelection(ctx context.Context, model string, opts cliproxyexecutor.Options) (*HomeDispatchSelection, error) {
	if m == nil {
		return m.pickHomeDispatchSelectionUnguarded(ctx, model, opts)
	}
	spendBlocked := make(map[string]struct{})
	floor := m.kanbanFloorGateForRequest(ctx)
	floored := false
	for {
		selection, err := m.pickHomeDispatchSelectionCreditGuarded(ctx, model, opts)
		if err != nil {
			// The floor removed a Home candidate and nothing else is left for this card.
			if floored && isHomeNoCandidateError(err) && !isRequestStopError(err) && !isSchedulerRejectError(err) && (ctx == nil || ctx.Err() == nil) {
				return nil, kanbanFloorDeferError(floor, model)
			}
			return nil, err
		}
		auth := selection.CloneAuth()
		guard, reason := "", ""
		if m.spendGuardBlocksSelected(auth, model) {
			guard, reason = "codex spend guard", "codex_spend_guard"
		} else if m.kanbanFloorBlocksSelected(floor, auth, model) {
			guard, reason = "kanban card floor", "kanban_card_floor"
			floored = true
		} else {
			return selection, nil
		}
		authID := ""
		if auth != nil {
			authID = strings.TrimSpace(auth.ID)
		}
		log.WithFields(log.Fields{"auth": authID}).Info(guard + ": Home selection skipped")
		if errEnd := m.endHomeSelectionBeforeRedispatch(ctx, selection, reason); errEnd != nil {
			return nil, errEnd
		}
		if _, repeated := spendBlocked[authID]; repeated || authID == "" {
			if floored {
				return nil, kanbanFloorDeferError(floor, model)
			}
			return nil, &Error{Code: "auth_not_found", Message: "no auth available within codex spend guard"}
		}
		spendBlocked[authID] = struct{}{}
		opts = withHomeExcludedAuthIDs(opts, spendBlocked)
	}
}

func (m *Manager) pickHomeDispatchSelectionCreditGuarded(ctx context.Context, model string, opts cliproxyexecutor.Options) (*HomeDispatchSelection, error) {
	if m == nil || codexCreditGuard.Load() == nil {
		return m.pickHomeDispatchSelectionUnguarded(ctx, model, opts)
	}
	speedTier := codexSpeedTierRequested(opts)
	guarded := make(map[string]struct{})
	homeAuthCount := homeAuthCountFromMetadata(opts.Metadata)
	for {
		selection, errSelection := m.pickHomeDispatchSelectionUnguarded(ctx, model, opts)
		if errSelection != nil {
			if speedTier && len(guarded) > 0 && !isRequestStopError(errSelection) {
				return nil, &codexCreditGuardError{}
			}
			return nil, errSelection
		}
		auth := selection.CloneAuth()
		if !m.codexCreditGuardBlocksSelected(auth, speedTier) {
			return selection, nil
		}
		authID := strings.TrimSpace(auth.ID)
		_, email := auth.AccountInfo()
		log.WithFields(log.Fields{"auth": authID, "account": email, "speed_tier": speedTier}).Info("codex credit guard: Home selection skipped")
		if errEnd := m.endHomeSelectionBeforeRedispatch(ctx, selection, "codex_credit_guard"); errEnd != nil {
			return nil, errEnd
		}
		if _, repeated := guarded[authID]; repeated || authID == "" {
			if speedTier {
				return nil, &codexCreditGuardError{}
			}
			return nil, &Error{Code: "auth_not_found", Message: "no auth available within codex credit guard"}
		}
		guarded[authID] = struct{}{}
		homeAuthCount++
		opts = withHomeExcludedAuthIDs(withHomeAuthCount(opts, homeAuthCount), guarded)
	}
}
