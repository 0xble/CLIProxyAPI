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

// quotaBindClass is the bind-time quota class of one hard-available account.
type quotaBindClass int

const (
	// quotaClassIneligible marks a reading that rules the account out of a scored
	// bind: a quota cooldown, a rejected weekly window, or an unusable budget.
	quotaClassIneligible quotaBindClass = iota
	// quotaClassNeverObserved has no reading at all. Only this class may explore.
	quotaClassNeverObserved
	// quotaClassStale has a reading that is too old, from the future, past a reset,
	// or incomplete. It is never capacity proof and asks for a refresh.
	quotaClassStale
	// quotaClassBelowFloor is a known reading at or below a soft floor once pending
	// binds are subtracted.
	quotaClassBelowFloor
	// quotaClassKnownZero is above both floors but has no forecast spare after
	// baseline demand.
	quotaClassKnownZero
	// quotaClassPositive has positive spare per hour.
	quotaClassPositive
)

func (c quotaBindClass) String() string {
	switch c {
	case quotaClassNeverObserved:
		return "never_observed"
	case quotaClassStale:
		return "stale"
	case quotaClassBelowFloor:
		return "below_floor"
	case quotaClassKnownZero:
		return "known_zero"
	case quotaClassPositive:
		return "positive"
	default:
		return "ineligible"
	}
}

type quotaBindScore struct {
	sparePerHour   float64
	shortRemaining float64
	// headroom is the lower of the weekly and 5-hour points above their floors,
	// net of pending binds. It ranks binds when no account has positive spare.
	headroom     float64
	shortResetAt time.Time
}

// scoreQuotaBind reports the score of a known reading above both floors. It is
// a quota comparison, not a spend fence or a reservation: the caller still has
// to prove eligibility and hold the binder lock across reservation. A score of
// zero is known, not unknown.
func scoreQuotaBind(provider string, q QuotaState, p quotaBindBudget, now time.Time) (quotaBindScore, bool) {
	class, score := classifyQuotaBind(provider, q, p, now)
	return score, class == quotaClassPositive || class == quotaClassKnownZero
}

// quotaBindIneligible reports an unusable budget or a quota cooldown. Header
// and counted readings share it.
func quotaBindIneligible(q QuotaState, p quotaBindBudget, now time.Time) bool {
	if p.maxAge <= 0 ||
		!validQuotaPercentage(p.weeklyFloor) || !validQuotaPercentage(p.shortFloor) ||
		!validQuotaPercentage(p.pendingWeeklyPct) || !validQuotaPercentage(p.pendingShortPct) ||
		!finiteNonnegative(p.baselinePerHour) || !finiteNonnegative(p.allowance) || p.allowance == 0 {
		return true
	}
	return (q.Exceeded && q.NextRecoverAt.IsZero()) || q.NextRecoverAt.After(now)
}

func classifyQuotaBind(provider string, q QuotaState, p quotaBindBudget, now time.Time) (quotaBindClass, quotaBindScore) {
	if quotaBindIneligible(q, p, now) {
		return quotaClassIneligible, quotaBindScore{}
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "claude" {
		if status := q.Signals["Anthropic-Ratelimit-Unified-7d-Status"]; status != "" && !isAllowedClaudeWindowStatus(status) {
			return quotaClassIneligible, quotaBindScore{}
		}
	}
	if q.ObservedAt.IsZero() || len(q.Signals) == 0 {
		return quotaClassNeverObserved, quotaBindScore{}
	}
	if q.ObservedAt.After(now) || now.Sub(q.ObservedAt) > min(p.maxAge, 15*time.Minute) {
		return quotaClassStale, quotaBindScore{}
	}
	weekly, hasWeekly := weeklyQuotaReading(provider, q, now)
	short, hasShort := bindShortQuotaReading(provider, q)
	if !hasWeekly || !hasShort || !weekly.ResetAt.After(now) || !short.ResetAt.After(now) ||
		weekly.ResetAt.Sub(q.ObservedAt) > 7*24*time.Hour || short.ResetAt.Sub(q.ObservedAt) > 5*time.Hour {
		return quotaClassStale, quotaBindScore{}
	}
	return classifyQuotaBindWindows(weekly, short, p, now)
}

// classifyQuotaBindWindows scores a pair of known windows. Header and counted
// readings share it, so every provider ranks by the same spare-per-hour rule.
func classifyQuotaBindWindows(weekly, short WeeklyQuotaReading, p quotaBindBudget, now time.Time) (quotaBindClass, quotaBindScore) {
	weeklySurplusPct := 100 - weekly.UsedPercent - p.pendingWeeklyPct - p.weeklyFloor
	shortRemaining := 100 - short.UsedPercent - p.pendingShortPct
	score := quotaBindScore{
		shortRemaining: shortRemaining,
		headroom:       min(weeklySurplusPct, shortRemaining-p.shortFloor),
		shortResetAt:   short.ResetAt,
	}
	if weeklySurplusPct <= 0 || shortRemaining <= p.shortFloor {
		return quotaClassBelowFloor, score
	}
	score.sparePerHour = max(0, (weeklySurplusPct/100)*p.allowance/weekly.ResetAt.Sub(now).Hours()-p.baselinePerHour)
	if !finiteNonnegative(score.sparePerHour) {
		return quotaClassStale, quotaBindScore{}
	}
	if score.sparePerHour == 0 {
		return quotaClassKnownZero, score
	}
	return quotaClassPositive, score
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
