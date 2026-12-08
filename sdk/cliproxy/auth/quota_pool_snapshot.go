package auth

import (
	"context"
	"strings"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
)

// Sources of a pool reading.
const (
	QuotaPoolSourceHeader  = "header"
	QuotaPoolSourceCounted = "counted"
)

// QuotaPoolsSnapshot is the pool registry with the current reading of every
// window. Readings that are unknown are null, never zero.
type QuotaPoolsSnapshot struct {
	Enabled     bool                `json:"enabled"`
	GeneratedAt time.Time           `json:"generated_at"`
	Pools       []QuotaPoolSnapshot `json:"pools"`
}

// QuotaPoolSnapshot is one pool: its registry entry and its windows.
type QuotaPoolSnapshot struct {
	Name      string                    `json:"name"`
	Provider  string                    `json:"provider"`
	Source    string                    `json:"source"`
	PaceBoost bool                      `json:"pace_boost"`
	Windows   []QuotaPoolWindowSnapshot `json:"windows"`
}

// QuotaPoolWindowSnapshot is the pool-level reading of one window. It averages
// the accounts whose reading is fresh and falls back to the stale ones, with
// Stale set, when none is fresh. UsedPercent includes pending bind reservations.
type QuotaPoolWindowSnapshot struct {
	Kind           string                     `json:"kind"`
	Unit           string                     `json:"unit,omitempty"`
	Limit          int64                      `json:"limit,omitempty"`
	UsedPercent    *float64                   `json:"used_percent"`
	ElapsedPercent *float64                   `json:"elapsed_percent"`
	ResetAt        *time.Time                 `json:"reset_at"`
	Source         string                     `json:"source"`
	ObservedAt     *time.Time                 `json:"observed_at"`
	Stale          bool                       `json:"stale"`
	Accounts       []QuotaPoolAccountSnapshot `json:"accounts"`
}

// QuotaPoolAccountSnapshot is one account's reading of a window.
type QuotaPoolAccountSnapshot struct {
	AuthIndex      string     `json:"auth_index"`
	UsedPercent    *float64   `json:"used_percent"`
	ElapsedPercent *float64   `json:"elapsed_percent"`
	ResetAt        *time.Time `json:"reset_at"`
	ObservedAt     *time.Time `json:"observed_at"`
	Stale          bool       `json:"stale"`
}

type quotaPoolSpec struct {
	name, provider, source string
	paceBoost              bool
	windows                []internalconfig.QuotaPoolWindowConfig
}

// quotaPoolSpecs lists the header pools, which need no configuration, and the
// configured counted pools.
func quotaPoolSpecs(cfg *internalconfig.Config) []quotaPoolSpec {
	specs := []quotaPoolSpec{
		{name: "claude", provider: "claude", source: QuotaPoolSourceHeader, paceBoost: true, windows: []internalconfig.QuotaPoolWindowConfig{{Kind: internalconfig.QuotaPoolWindow5h}, {Kind: internalconfig.QuotaPoolWindowWeekly}}},
		{name: "codex", provider: "codex", source: QuotaPoolSourceHeader, paceBoost: true, windows: []internalconfig.QuotaPoolWindowConfig{{Kind: internalconfig.QuotaPoolWindow5h}, {Kind: internalconfig.QuotaPoolWindowWeekly}}},
	}
	for _, pool := range cfg.Routing.QuotaRouting.Pools {
		if pool.Provider == "" || internalconfig.IsQuotaHeaderProvider(pool.Provider) {
			continue
		}
		specs = append(specs, quotaPoolSpec{name: pool.Name, provider: pool.Provider, source: QuotaPoolSourceCounted, paceBoost: pool.PaceBoostEnabled(), windows: pool.Windows})
	}
	return specs
}

// QuotaPools reports every pool and window with its current reading. Pending
// bind reservations count toward used%, the same way a bind sees them. It
// reports an empty registry while quota routing is disabled.
func (m *Manager) QuotaPools(ctx context.Context, now time.Time) QuotaPoolsSnapshot {
	snapshot := QuotaPoolsSnapshot{GeneratedAt: now.UTC(), Pools: []QuotaPoolSnapshot{}}
	cfg := m.runtimeConfigSnapshot()
	if m == nil || cfg == nil || !cfg.Routing.QuotaRouting.Enabled {
		return snapshot
	}
	snapshot.Enabled = true
	policy := m.quotaBindPolicy()
	var client kvstore.KVClient
	if active, _, errClient := currentQuotaKV(); errClient == nil {
		client = active
	}
	auths := m.List()
	binder := m.quotaBinder()
	for _, spec := range quotaPoolSpecs(cfg) {
		pool := QuotaPoolSnapshot{Name: spec.name, Provider: spec.provider, Source: spec.source, PaceBoost: spec.paceBoost, Windows: make([]QuotaPoolWindowSnapshot, 0, len(spec.windows))}
		window := make(map[string]*QuotaPoolWindowSnapshot, len(spec.windows))
		for _, configured := range spec.windows {
			pool.Windows = append(pool.Windows, QuotaPoolWindowSnapshot{Kind: configured.Kind, Unit: configured.Unit, Limit: configured.Limit, Source: spec.source, Accounts: []QuotaPoolAccountSnapshot{}})
		}
		for i := range pool.Windows {
			window[pool.Windows[i].Kind] = &pool.Windows[i]
		}
		var counted internalconfig.QuotaPoolConfig
		if spec.source == QuotaPoolSourceCounted {
			counted = internalconfig.QuotaPoolConfig{Name: spec.name, Provider: spec.provider, Windows: spec.windows}
		}
		for _, auth := range auths {
			if auth == nil || auth.Disabled || auth.Status == StatusDisabled || !strings.EqualFold(auth.Provider, spec.provider) {
				continue
			}
			binder.mu.Lock()
			pendingWeekly, pendingShort := binder.pendingFor(auth.ID, now)
			binder.mu.Unlock()
			index := auth.EnsureIndex()
			var rows map[string]QuotaPoolAccountSnapshot
			if spec.source == QuotaPoolSourceCounted {
				rows = countedAccountRows(m.countedAccountReading(ctx, client, counted, auth.ID, now), now)
			} else {
				rows = headerAccountRows(spec.provider, auth.Quota, policy.maxAge, now)
			}
			for kind, row := range rows {
				target := window[kind]
				if target == nil {
					continue
				}
				row.AuthIndex = index
				if row.UsedPercent != nil {
					pending := pendingWeekly
					if kind == internalconfig.QuotaPoolWindow5h {
						pending = pendingShort
					}
					used := min(100, *row.UsedPercent+pending)
					row.UsedPercent = &used
				}
				target.Accounts = append(target.Accounts, row)
			}
		}
		for i := range pool.Windows {
			aggregateQuotaPoolWindow(&pool.Windows[i])
		}
		snapshot.Pools = append(snapshot.Pools, pool)
	}
	return snapshot
}

func currentQuotaKV() (kvstore.KVClient, bool, error) {
	client, active, err := kvstore.CurrentKVClient()
	if err != nil || !active {
		return nil, false, err
	}
	return client, true, nil
}

func countedAccountRows(reading countedReading, now time.Time) map[string]QuotaPoolAccountSnapshot {
	rows := make(map[string]QuotaPoolAccountSnapshot, len(reading.windows))
	for kind, row := range reading.windows {
		used, elapsed, reset := row.usedPercent(), row.elapsedPercent(now), row.end.UTC()
		out := QuotaPoolAccountSnapshot{UsedPercent: &used, ElapsedPercent: &elapsed, ResetAt: &reset, Stale: row.stale}
		if !row.observedAt.IsZero() {
			observed := row.observedAt.UTC()
			out.ObservedAt = &observed
		}
		rows[kind] = out
	}
	return rows
}

// headerAccountRows reads the 5-hour and weekly windows from the account's last
// response headers. A window whose reset has passed is unknown, not zero.
func headerAccountRows(provider string, q QuotaState, maxAge time.Duration, now time.Time) map[string]QuotaPoolAccountSnapshot {
	rows := map[string]QuotaPoolAccountSnapshot{}
	if q.ObservedAt.IsZero() || len(q.Signals) == 0 {
		return rows
	}
	observed := q.ObservedAt.UTC()
	stale := q.ObservedAt.After(now) || now.Sub(q.ObservedAt) > maxAge
	add := func(kind string, reading WeeklyQuotaReading, ok bool, span time.Duration) {
		if !ok || !reading.ResetAt.After(now) {
			return
		}
		used := min(100, reading.UsedPercent)
		elapsed := max(0, min(100, (1-float64(reading.ResetAt.Sub(now))/float64(span))*100))
		reset := reading.ResetAt.UTC()
		rows[kind] = QuotaPoolAccountSnapshot{UsedPercent: &used, ElapsedPercent: &elapsed, ResetAt: &reset, ObservedAt: &observed, Stale: stale}
	}
	short, okShort := bindShortQuotaReading(provider, q)
	add(internalconfig.QuotaPoolWindow5h, short, okShort, 5*time.Hour)
	weekly, okWeekly := weeklyQuotaReading(provider, q, now)
	add(internalconfig.QuotaPoolWindowWeekly, weekly, okWeekly, 7*24*time.Hour)
	return rows
}

// aggregateQuotaPoolWindow averages the fresh accounts. With none fresh it
// averages the stale ones and marks the window stale. With no reading at all
// every value stays null and the window is stale.
func aggregateQuotaPoolWindow(w *QuotaPoolWindowSnapshot) {
	use := make([]QuotaPoolAccountSnapshot, 0, len(w.Accounts))
	for _, row := range w.Accounts {
		if row.UsedPercent != nil && !row.Stale {
			use = append(use, row)
		}
	}
	w.Stale = len(use) == 0
	if w.Stale {
		for _, row := range w.Accounts {
			if row.UsedPercent != nil {
				use = append(use, row)
			}
		}
	}
	if len(use) == 0 {
		return
	}
	var used, elapsed float64
	var reset, observed time.Time
	for _, row := range use {
		used += *row.UsedPercent
		elapsed += *row.ElapsedPercent
		if at := *row.ResetAt; reset.IsZero() || at.Before(reset) {
			reset = at
		}
		if row.ObservedAt != nil && row.ObservedAt.After(observed) {
			observed = *row.ObservedAt
		}
	}
	used, elapsed = used/float64(len(use)), elapsed/float64(len(use))
	w.UsedPercent, w.ElapsedPercent, w.ResetAt = &used, &elapsed, &reset
	if !observed.IsZero() {
		w.ObservedAt = &observed
	}
}
