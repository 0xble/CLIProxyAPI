package auth

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func TestQuotaBindScoreInAllowanceUnits(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			reading := quotaBindReading(t, provider, now, 40, 55)
			policy := quotaBindBudget{maxAge: 15 * time.Minute, weeklyFloor: 10, shortFloor: 20,
				allowance: 2, baselinePerHour: .04, pendingWeeklyPct: 2, pendingShortPct: 5}
			score, ok := scoreQuotaBind(provider, reading, policy, now)
			// This allowance is twice the reference plan. In 10 hours baseline uses
			// .40 units; reserve and pending work leave .96 units before baseline.
			if !ok || math.Abs(score.sparePerHour-.056) > 1e-12 || math.Abs(score.shortRemaining-40) > 1e-12 {
				t.Fatalf("score = %+v, known = %t", score, ok)
			}
		})
	}
}

func TestQuotaBindIneligibleReadingsAreNotCapacity(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		name string
		edit func(*QuotaState, *quotaBindBudget)
	}{
		{"stale", func(q *QuotaState, _ *quotaBindBudget) { q.ObservedAt = now.Add(-16 * time.Minute) }},
		{"future", func(q *QuotaState, _ *quotaBindBudget) { q.ObservedAt = now.Add(time.Second) }},
		{"reset boundary", func(q *QuotaState, _ *quotaBindBudget) {
			q.Signals["X-Codex-Secondary-Reset-At"] = fmt.Sprint(now.Unix())
		}},
		{"missing five-hour reading", func(q *QuotaState, _ *quotaBindBudget) { delete(q.Signals, "X-Codex-Primary-Used-Percent") }},
		{"expired five-hour reading", func(q *QuotaState, _ *quotaBindBudget) { q.Signals["X-Codex-Primary-Reset-After-Seconds"] = "0" }},
		{"invalid utilization", func(q *QuotaState, _ *quotaBindBudget) { q.Signals["X-Codex-Primary-Used-Percent"] = "NaN" }},
		{"unknown denominator", func(_ *QuotaState, p *quotaBindBudget) { p.allowance = 0 }},
		{"unknown forecast", func(_ *QuotaState, p *quotaBindBudget) { p.baselinePerHour = math.NaN() }},
		{"short floor after pending work", func(_ *QuotaState, p *quotaBindBudget) { p.pendingShortPct = 25 }},
		{"weekly floor after pending work", func(_ *QuotaState, p *quotaBindBudget) { p.pendingWeeklyPct = 50 }},
		{"overload cooldown", func(q *QuotaState, _ *quotaBindBudget) { q.NextRecoverAt = now.Add(time.Minute) }},
		{"quota exceeded without recovery", func(q *QuotaState, _ *quotaBindBudget) { q.Exceeded = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := quotaBindReading(t, "codex", now, 40, 55)
			p := quotaBindBudget{maxAge: 15 * time.Minute, weeklyFloor: 10, shortFloor: 20, allowance: 2}
			tc.edit(&q, &p)
			if score, ok := scoreQuotaBind("codex", q, p, now); ok {
				t.Fatalf("ineligible reading became capacity: %+v", score)
			}
		})
	}
}

func TestQuotaBindBelowProjectedDemandHasNoSpare(t *testing.T) {
	now := time.Unix(1800000000, 0)
	q := quotaBindReading(t, "claude", now, 40, 55)
	p := quotaBindBudget{maxAge: 15 * time.Minute, weeklyFloor: 10, shortFloor: 10, allowance: 1, baselinePerHour: .10}
	if score, ok := scoreQuotaBind("claude", q, p, now); !ok || score.sparePerHour != 0 {
		t.Fatalf("expected an eligible reading with no surplus, got %+v, known = %t", score, ok)
	}
}

func TestQuotaBindChooseRespectsTierSpareHeadroomAndStableTie(t *testing.T) {
	now := time.Unix(1800000000, 0)
	p := quotaBindBudget{maxAge: 15 * time.Minute, weeklyFloor: 10, shortFloor: 20, allowance: 1}
	candidate := func(id, priority, provider string, weeklyUsed, shortUsed float64) quotaBindCandidate {
		return quotaBindCandidate{auth: &Auth{ID: id, Provider: provider,
			Attributes: map[string]string{"priority": priority},
			Quota:      quotaBindReading(t, provider, now, weeklyUsed, shortUsed)}, budget: p}
	}
	rows := []quotaBindCandidate{
		candidate("other-family", "100", "claude", 0, 0),
		candidate("below-floor", "90", "codex", 0, 85),
		candidate("lower-priority", "0", "codex", 10, 10),
		candidate("lower-spare", "1", "codex", 50, 5),
		candidate("lower-headroom", "1", "codex", 40, 60),
		candidate("b-stable", "1", "codex", 40, 50),
		candidate("a-stable", "1", "codex", 40, 50),
	}
	if got, ok := chooseQuotaBind("codex", rows, now); !ok || got.auth.ID != "a-stable" {
		t.Fatalf("chosen = %+v, found = %t", got, ok)
	}
	if got, ok := chooseQuotaBind("codex", rows[:2], now); ok || got.auth != nil {
		t.Fatalf("expected no eligible credential, got %+v", got)
	}
}

func quotaBindReading(t *testing.T, provider string, now time.Time, weeklyUsed, shortUsed float64) QuotaState {
	t.Helper()
	q := QuotaState{ObservedAt: now.Add(-time.Minute)}
	reset := fmt.Sprint(now.Add(10 * time.Hour).Unix())
	switch provider {
	case "claude":
		q.Signals = map[string]string{
			"Anthropic-Ratelimit-Unified-7d-Reset": reset, "Anthropic-Ratelimit-Unified-7d-Utilization": fmt.Sprint(weeklyUsed / 100),
			"Anthropic-Ratelimit-Unified-5h-Reset":       fmt.Sprint(now.Add(3 * time.Hour).Unix()),
			"Anthropic-Ratelimit-Unified-5h-Utilization": fmt.Sprint(shortUsed / 100),
			"Anthropic-Ratelimit-Unified-5h-Status":      "allowed",
		}
	case "codex":
		q.Signals = map[string]string{
			"X-Codex-Secondary-Window-Minutes": "10080", "X-Codex-Secondary-Reset-At": reset,
			"X-Codex-Secondary-Used-Percent": fmt.Sprint(weeklyUsed),
			"X-Codex-Primary-Window-Minutes": "300", "X-Codex-Primary-Reset-After-Seconds": "10860",
			"X-Codex-Primary-Used-Percent": fmt.Sprint(shortUsed),
		}
	default:
		t.Fatalf("unsupported fixture provider %q", provider)
	}
	return q
}
