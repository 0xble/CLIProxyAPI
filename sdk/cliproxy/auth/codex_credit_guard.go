package auth

import (
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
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
	observed   bool
	age        time.Duration
	hasCredits bool
	exhausted  bool
	usedMax    float64
}

func readCodexCreditState(auth *Auth, now time.Time) codexCreditState {
	signals := auth.Quota.Signals
	if len(signals) == 0 || auth.Quota.ObservedAt.IsZero() {
		return codexCreditState{}
	}
	state := codexCreditState{observed: true, age: now.Sub(auth.Quota.ObservedAt)}
	state.hasCredits = quotaSignalTrue(signals["X-Codex-Credits-Has-Credits"]) || quotaSignalTrue(signals["X-Codex-Credits-Unlimited"])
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
		if !state.observed {
			return true
		}
		if !state.hasCredits {
			return false
		}
		return state.exhausted || state.usedMax >= codexSpeedTierHeadroomPercent || state.age > codexSpeedTierReadingMaxAge
	}
	// An account with no reading yet stays eligible: its first response records one.
	if !state.observed || !state.hasCredits || !state.exhausted {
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
// with the typed refusal when the guard excluded at least 1 Codex account.
func (m *Manager) codexCreditGuardPickError(providers []string, opts cliproxyexecutor.Options, errPick error) error {
	if errPick == nil || codexCreditGuard.Load() == nil || !codexSpeedTierRequested(opts) || !containsProvider(normalizeProviderKeys(providers), "codex") {
		return errPick
	}
	now := time.Now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, auth := range m.auths {
		if !isAuthDisabled(auth) && codexCreditGuardBlocks(auth, true, now) {
			_, email := auth.AccountInfo()
			log.WithFields(log.Fields{"auth": auth.ID, "account": email}).Warn("codex credit guard: speed tier refused before send")
			return &codexCreditGuardError{}
		}
	}
	return errPick
}
