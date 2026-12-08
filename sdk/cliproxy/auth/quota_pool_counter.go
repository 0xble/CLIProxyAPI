package auth

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

// quotaCounterPluginName names the usage plugin so a rebuilt service replaces
// it instead of counting every response twice.
const quotaCounterPluginName = "quota-pool-counter"

// quotaCounterKeyGrace keeps a window's counter past its reset, so a late
// response or a report read just after the reset still finds the final total.
const quotaCounterKeyGrace = time.Hour

// quotaPoolCounter remembers which account windows this process has counted.
// A total read from the store before the first counted response of the
// process is a resumed number, not a fresh observation, so it reads as stale.
type quotaPoolCounter struct {
	mu   sync.Mutex
	live map[string]struct{}
}

func (m *Manager) quotaPoolCounter() *quotaPoolCounter {
	m.quotaCounterOnce.Do(func() { m.quotaCounterState = &quotaPoolCounter{live: make(map[string]struct{})} })
	return m.quotaCounterState
}

func (c *quotaPoolCounter) markLive(provider, authID, kind string) {
	c.mu.Lock()
	c.live[quotaCounterLiveKey(provider, authID, kind)] = struct{}{}
	c.mu.Unlock()
}

func (c *quotaPoolCounter) isLive(provider, authID, kind string) bool {
	c.mu.Lock()
	_, ok := c.live[quotaCounterLiveKey(provider, authID, kind)]
	c.mu.Unlock()
	return ok
}

func quotaCounterLiveKey(provider, authID, kind string) string {
	return provider + "\x00" + authID + "\x00" + kind
}

// quotaCounterKey names one account window. The window start is part of the
// key, so a reset opens a new counter that starts at zero.
func quotaCounterKey(provider, authID, kind string, start time.Time) string {
	return fmt.Sprintf("%s:%s:%s:%d", provider, kvstore.HashKeyPart(authID), kind, start.UTC().Unix())
}

// quotaPoolsByProvider indexes the counted pools of an enabled config by
// provider. Header providers never have one.
func quotaPoolsByProvider(cfg *internalconfig.Config) map[string]internalconfig.QuotaPoolConfig {
	if cfg == nil || !cfg.Routing.QuotaRouting.Enabled || len(cfg.Routing.QuotaRouting.Pools) == 0 {
		return nil
	}
	pools := make(map[string]internalconfig.QuotaPoolConfig, len(cfg.Routing.QuotaRouting.Pools))
	for _, pool := range cfg.Routing.QuotaRouting.Pools {
		if pool.Provider == "" || internalconfig.IsQuotaHeaderProvider(pool.Provider) {
			continue
		}
		pools[pool.Provider] = pool
	}
	return pools
}

// QuotaPoolUsagePlugin returns the usage plugin that counts completed
// generation responses against the counted pools. Register it once on the
// usage manager.
func (m *Manager) QuotaPoolUsagePlugin() coreusage.Plugin {
	return &quotaPoolUsagePlugin{manager: m}
}

// QuotaPoolUsagePluginName is the name to register the counting plugin under.
func QuotaPoolUsagePluginName() string { return quotaCounterPluginName }

type quotaPoolUsagePlugin struct{ manager *Manager }

func (p *quotaPoolUsagePlugin) HandleUsage(ctx context.Context, record coreusage.Record) {
	if p == nil || p.manager == nil {
		return
	}
	// The dispatch context belongs to a request that has usually returned by
	// now, and the store refuses a cancelled context, so detach from it.
	if err := p.manager.countQuotaPoolUsage(context.WithoutCancel(ctx), record, time.Now()); err != nil {
		log.WithFields(log.Fields{"auth": record.AuthID, "provider": record.Provider, "error": err.Error()}).Warn("quota-routing: counted response not stored")
	}
}

// countQuotaPoolUsage adds one completed response to every window of the
// pool its provider belongs to. A response without an execution ID is counted
// without dedupe, because it has nothing to key a retry on.
func (m *Manager) countQuotaPoolUsage(ctx context.Context, record coreusage.Record, now time.Time) error {
	if record.Failed || !coreusage.GenerateEnabled(record.Generate) || strings.TrimSpace(record.AuthID) == "" {
		return nil
	}
	if record.HomeSelection != nil && record.HomeSelection.Additional {
		return nil
	}
	provider := strings.ToLower(strings.TrimSpace(record.Provider))
	pool, ok := quotaPoolsByProvider(m.runtimeConfigSnapshot())[provider]
	if !ok {
		return nil
	}
	client, active, errClient := kvstore.CurrentKVClient()
	if errClient != nil {
		return errClient
	}
	if !active || client == nil {
		return fmt.Errorf("pool %q needs a KV store, but server.kv-store is disabled", pool.Name)
	}
	counter := m.quotaPoolCounter()
	requestID := strings.TrimSpace(record.RequestID)
	for _, window := range pool.Windows {
		amount := int64(1)
		if window.Unit == internalconfig.QuotaPoolUnitTokens {
			amount = record.Detail.TotalTokens
		}
		start, end, okBounds := window.Bounds(now)
		if !okBounds || amount <= 0 {
			continue
		}
		ttl := end.Sub(now) + quotaCounterKeyGrace
		key := quotaCounterKey(provider, record.AuthID, window.Kind, start)
		if _, _, errAdd := kvstore.AddQuotaCounter(ctx, client, key, requestID, amount, now, ttl); errAdd != nil {
			return fmt.Errorf("count %s window of pool %q: %w", window.Kind, pool.Name, errAdd)
		}
		counter.markLive(provider, record.AuthID, window.Kind)
	}
	// A counted response replaces the bind-time estimate for this account.
	binder := m.quotaBinder()
	binder.mu.Lock()
	binder.releasePending(record.AuthID)
	binder.mu.Unlock()
	return nil
}

// countedWindowReading is the count of one account in the window that
// contains the reading time.
type countedWindowReading struct {
	window     internalconfig.QuotaPoolWindowConfig
	start, end time.Time
	total      int64
	observedAt time.Time
	// stale is true until this process counts a response for the account. A
	// total resumed from the store is still the best count, but it may miss
	// responses served while CPA was down.
	stale bool
}

func (r countedWindowReading) usedPercent() float64 {
	return min(100, float64(r.total)/float64(r.window.Limit)*100)
}

func (r countedWindowReading) elapsedPercent(now time.Time) float64 {
	span := r.end.Sub(r.start)
	if span <= 0 {
		return 0
	}
	return max(0, min(100, float64(now.Sub(r.start))/float64(span)*100))
}

// countedReading holds one account's windows by kind.
type countedReading struct {
	windows map[string]countedWindowReading
}

func (m *Manager) countedAccountReading(ctx context.Context, client kvstore.KVClient, pool internalconfig.QuotaPoolConfig, authID string, now time.Time) countedReading {
	reading := countedReading{windows: make(map[string]countedWindowReading, len(pool.Windows))}
	counter := m.quotaPoolCounter()
	for _, window := range pool.Windows {
		start, end, ok := window.Bounds(now)
		if !ok {
			continue
		}
		row := countedWindowReading{window: window, start: start, end: end, stale: !counter.isLive(pool.Provider, authID, window.Kind)}
		if client == nil {
			row.stale = true
		} else if stored, found, errRead := kvstore.ReadQuotaCounter(ctx, client, quotaCounterKey(pool.Provider, authID, window.Kind, start)); errRead != nil {
			log.WithFields(log.Fields{"auth": authID, "pool": pool.Name, "error": errRead.Error()}).Debug("quota-routing: counter read failed")
			row.stale = true
		} else if found {
			row.total, row.observedAt = stored.Total, stored.ObservedAt
		}
		reading.windows[window.Kind] = row
	}
	return reading
}

// countedReadings reads the candidates' counts for one scoring pass. It
// returns nil when the provider has no counted pool.
func (m *Manager) countedReadings(ctx context.Context, provider string, candidates []*Auth, pools map[string]internalconfig.QuotaPoolConfig, now time.Time) map[string]countedReading {
	pool, ok := pools[provider]
	if !ok {
		return nil
	}
	client, active, errClient := kvstore.CurrentKVClient()
	if errClient != nil || !active {
		client = nil
	}
	readings := make(map[string]countedReading, len(candidates))
	for _, candidate := range candidates {
		if candidate == nil || candidate.ID == "" || !strings.EqualFold(candidate.Provider, provider) {
			continue
		}
		readings[candidate.ID] = m.countedAccountReading(ctx, client, pool, candidate.ID, now)
	}
	return readings
}

// classifyCountedQuotaBind classifies an account from its counted windows. The
// pool's weekly window (else its monthly, else its 5-hour one) stands in for
// the weekly reading and its 5-hour window for the short one. A window the
// pool does not define places no limit on the bind. The count is the account's
// own total, so it never ages out like a header reading: a bind scores a
// resumed count, and only the reported reading is marked stale.
func classifyCountedQuotaBind(q QuotaState, r countedReading, p quotaBindBudget, now time.Time) (quotaBindClass, quotaBindScore) {
	if quotaBindIneligible(q, p, now) {
		return quotaClassIneligible, quotaBindScore{}
	}
	reading := func(kind string) (WeeklyQuotaReading, bool) {
		row, ok := r.windows[kind]
		if !ok {
			return WeeklyQuotaReading{}, false
		}
		return WeeklyQuotaReading{UsedPercent: row.usedPercent(), ResetAt: row.end}, true
	}
	short, hasShort := reading(internalconfig.QuotaPoolWindow5h)
	weekly, hasWeekly := reading(internalconfig.QuotaPoolWindowWeekly)
	if !hasWeekly {
		weekly, hasWeekly = reading(internalconfig.QuotaPoolWindowMonthly)
	}
	switch {
	case !hasShort && !hasWeekly:
		return quotaClassNeverObserved, quotaBindScore{}
	case !hasShort:
		short = WeeklyQuotaReading{ResetAt: now.Add(5 * time.Hour)}
	case !hasWeekly:
		weekly = short
	}
	return classifyQuotaBindWindows(weekly, short, p, now)
}
