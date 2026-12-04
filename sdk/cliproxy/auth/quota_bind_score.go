package auth

import (
	"math"
	"strings"
	"time"
)

// quotaBindBudget is supplied by the bind admission owner, not inferred from
// request headers. Forecast demand and allowance use the same (same-model)
// reference units. Pending usage and floors are account-local percent points.
type quotaBindBudget struct {
	maxAge                            time.Duration
	weeklyFloor, shortFloor           float64
	pendingWeeklyPct, pendingShortPct float64
	allowance, baselinePerHour        float64
}

type quotaBindScore struct {
	sparePerHour   float64
	shortRemaining float64
}

// The selection owner supplies only hard-eligible, included-only credentials
// for one concrete route. Do not call this for an established warm binding.
type quotaBindCandidate struct {
	auth   *Auth
	budget quotaBindBudget
}

type quotaBindChoice struct {
	auth  *Auth
	score quotaBindScore
}

func chooseQuotaBind(provider string, candidates []quotaBindCandidate, now time.Time) (best quotaBindChoice, ok bool) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	for _, candidate := range candidates {
		a := candidate.auth
		if a == nil || a.ID == "" || !strings.EqualFold(a.Provider, provider) {
			continue
		}
		score, known := scoreQuotaBind(provider, a.Quota, candidate.budget, now)
		if !known || score.sparePerHour <= 0 {
			continue
		}
		if !ok || betterQuotaBind(a, score, best) {
			best = quotaBindChoice{auth: a, score: score}
			ok = true
		}
	}
	return best, ok
}

func betterQuotaBind(a *Auth, s quotaBindScore, b quotaBindChoice) bool {
	if left, right := authPriority(a), authPriority(b.auth); left != right {
		return left > right
	}
	if s.sparePerHour != b.score.sparePerHour {
		return s.sparePerHour > b.score.sparePerHour
	}
	if s.shortRemaining != b.score.shortRemaining {
		return s.shortRemaining > b.score.shortRemaining
	}
	return a.ID < b.auth.ID
}

// scoreQuotaBind is a quota comparison, not a spend fence or a reservation.
// The caller still has to prove the credential's eligibility and hold the
// admission lock across reservation. A score of zero is known, not unknown.
func scoreQuotaBind(provider string, q QuotaState, p quotaBindBudget, now time.Time) (quotaBindScore, bool) {
	if p.maxAge <= 0 || q.ObservedAt.IsZero() || q.ObservedAt.After(now) ||
		(q.Exceeded && q.NextRecoverAt.IsZero()) ||
		now.Sub(q.ObservedAt) > min(p.maxAge, 15*time.Minute) || q.NextRecoverAt.After(now) ||
		!validQuotaPercentage(p.weeklyFloor) || !validQuotaPercentage(p.shortFloor) ||
		!validQuotaPercentage(p.pendingWeeklyPct) || !validQuotaPercentage(p.pendingShortPct) ||
		!finiteNonnegative(p.baselinePerHour) || !finiteNonnegative(p.allowance) || p.allowance == 0 {
		return quotaBindScore{}, false
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "claude" {
		if status := q.Signals["Anthropic-Ratelimit-Unified-7d-Status"]; status != "" && !isAllowedClaudeWindowStatus(status) {
			return quotaBindScore{}, false
		}
	}
	weekly, hasWeekly := weeklyQuotaReading(provider, q, now)
	short, hasShort := bindShortQuotaReading(provider, q)
	if !hasWeekly || !hasShort || !weekly.ResetAt.After(now) || !short.ResetAt.After(now) ||
		weekly.ResetAt.Sub(q.ObservedAt) > 7*24*time.Hour || short.ResetAt.Sub(q.ObservedAt) > 5*time.Hour {
		return quotaBindScore{}, false
	}
	weeklySurplusPct := 100 - weekly.UsedPercent - p.pendingWeeklyPct - p.weeklyFloor
	shortRemaining := 100 - short.UsedPercent - p.pendingShortPct
	if weeklySurplusPct <= 0 || shortRemaining <= p.shortFloor {
		return quotaBindScore{}, false
	}
	sparePerHour := max(0, (weeklySurplusPct/100)*p.allowance/weekly.ResetAt.Sub(now).Hours()-p.baselinePerHour)
	if !finiteNonnegative(sparePerHour) {
		return quotaBindScore{}, false
	}
	return quotaBindScore{sparePerHour: sparePerHour, shortRemaining: shortRemaining}, true
}

func bindShortQuotaReading(provider string, q QuotaState) (WeeklyQuotaReading, bool) {
	const short = 5 * time.Hour
	switch provider {
	case "claude":
		const prefix = "Anthropic-Ratelimit-Unified-5h-"
		used, usedOK := parseQuotaFloat(q.Signals[prefix+"Utilization"])
		reset, resetOK := parseQuotaUnix(q.Signals[prefix+"Reset"])
		return WeeklyQuotaReading{UsedPercent: used * 100, ResetAt: reset},
			usedOK && used >= 0 && used <= 1 && resetOK && isAllowedClaudeWindowStatus(q.Signals[prefix+"Status"])
	case "codex":
		var result WeeklyQuotaReading
		found := false
		for _, window := range []string{"Primary", "Secondary"} {
			prefix := "X-Codex-" + window + "-"
			minutes, ok := parseQuotaFloat(q.Signals[prefix+"Window-Minutes"])
			if !ok || minutes != short.Minutes() {
				continue
			}
			used, usedOK := parseQuotaFloat(q.Signals[prefix+"Used-Percent"])
			if found || !usedOK || !validQuotaPercentage(used) {
				return WeeklyQuotaReading{}, false
			}
			var reset time.Time
			if raw := q.Signals[prefix+"Reset-At"]; raw != "" {
				var resetOK bool
				if reset, resetOK = parseQuotaUnix(raw); !resetOK {
					return WeeklyQuotaReading{}, false
				}
			} else {
				seconds, ok := parseQuotaFloat(q.Signals[prefix+"Reset-After-Seconds"])
				if !ok || seconds <= 0 || seconds > short.Seconds() {
					return WeeklyQuotaReading{}, false
				}
				reset = q.ObservedAt.Add(time.Duration(seconds * float64(time.Second)))
			}
			result = WeeklyQuotaReading{UsedPercent: used, ResetAt: reset}
			found = true
		}
		return result, found
	default:
		return WeeklyQuotaReading{}, false
	}
}

func validQuotaPercentage(v float64) bool { return finiteNonnegative(v) && v <= 100 }
func finiteNonnegative(v float64) bool    { return v >= 0 && !math.IsInf(v, 0) }
