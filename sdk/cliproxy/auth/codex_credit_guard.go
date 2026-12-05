package auth

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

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

func codexSpeedTierRequested(opts cliproxyexecutor.Options) bool {
	return isCodexSpeedTier(serviceTierFromOptions(opts))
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
		if !state.observed || !state.creditKnown {
			return true
		}
		if !state.hasCredits {
			return false
		}
		return state.exhausted || state.usedMax >= codexSpeedTierHeadroomPercent || state.age > codexSpeedTierReadingMaxAge
	}
	// An account with no reading yet stays eligible: its first response records one.
	// Past the plan limit, an unknown credit status counts as holding credits.
	if !state.observed || !state.exhausted || (state.creditKnown && !state.hasCredits) {
		return false
	}
	_, email := auth.AccountInfo()
	_, allowed := policy.allowCreditDraw[strings.ToLower(email)]
	return !allowed
}

// codexCreditGuardError is the typed pre-send stop for a speed-tier request
// with no account able to serve it from plan allowance. It is terminal for the
// request: the client retries at normal speed.
type codexCreditGuardError struct{}

func (e *codexCreditGuardError) Error() string {
	return "speed tier refused before send: every eligible Codex account would bill usage credits"
}
func (e *codexCreditGuardError) ErrorCode() string                { return ErrorCodeCodexSpeedTierUnavailable }
func (e *codexCreditGuardError) IsRequestStop() bool              { return true }
func (e *codexCreditGuardError) PreSendDefer() bool               { return false }
func (e *codexCreditGuardError) StatusCode() int                  { return http.StatusTooManyRequests }
func (e *codexCreditGuardError) SafeResponseHeaders() http.Header { return nil }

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
