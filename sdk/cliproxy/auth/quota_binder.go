package auth

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

// A bind-time reservation is an estimate, not a spend. It subtracts from
// headroom for the pending window and is released when a real reading lands.
const (
	quotaBindPendingWindow = time.Minute
	quotaBindRefreshWait   = 15 * time.Second
	// A background request whose readings stay stale through this wait parks
	// instead of sending on stale data. Kanban owns the longer defer deadline.
	quotaBindStaleDeadline = 30 * time.Minute
	quotaBindMaxReadingAge = 15 * time.Minute
	quotaBindWeeklyFloor   = 10
	quotaBindShortFloor    = 10
	quotaBindPendingWeekly = 2
	quotaBindPendingShort  = 5
	quotaBindExplorations  = 2
	quotaBindAllowance     = 1
	quotaBindBaseline      = 0.04
)

type quotaBindManagerKey struct{}

type quotaBindPending struct {
	at        time.Time
	weeklyPct float64
	shortPct  float64
}

type quotaBindExploration struct {
	inFlight int
	starts   []time.Time
}

// quotaBinder holds the in-process reservations for bind-time scoring. A CPA
// restart drops them, which is the intended behavior: reservations are
// estimates, and the defer deadline lives with the caller, never here.
type quotaBinder struct {
	mu           sync.Mutex
	pending      map[string][]quotaBindPending
	explorations map[string]*quotaBindExploration
	staleSince   map[string]time.Time
	refresher    func(context.Context, *Auth, string) error
}

func (m *Manager) quotaBinder() *quotaBinder {
	m.quotaBinderOnce.Do(func() { m.quotaBinderState = &quotaBinder{} })
	return m.quotaBinderState
}

// SetQuotaRefresherForTest replaces the reading refresh used by bind scoring.
// Passing nil restores the built-in inference verification.
func (m *Manager) SetQuotaRefresherForTest(refresh func(context.Context, *Auth, string) error) {
	if m == nil {
		return
	}
	binder := m.quotaBinder()
	binder.mu.Lock()
	binder.refresher = refresh
	binder.mu.Unlock()
}

func (b *quotaBinder) pendingFor(authID string, now time.Time) (weeklyPct, shortPct float64) {
	rows := b.pending[authID]
	kept := rows[:0]
	for _, row := range rows {
		if now.Sub(row.at) >= quotaBindPendingWindow {
			continue
		}
		kept = append(kept, row)
		weeklyPct += row.weeklyPct
		shortPct += row.shortPct
	}
	if len(kept) == 0 {
		delete(b.pending, authID)
	} else {
		b.pending[authID] = kept
	}
	return weeklyPct, shortPct
}

func (b *quotaBinder) reserve(authID string, now time.Time, weeklyPct, shortPct float64) {
	if b.pending == nil {
		b.pending = make(map[string][]quotaBindPending)
	}
	b.pending[authID] = append(b.pending[authID], quotaBindPending{at: now, weeklyPct: weeklyPct, shortPct: shortPct})
}

func (b *quotaBinder) releasePending(authID string) {
	delete(b.pending, authID)
}

// reserveExploration grants one exploring bind when the account is under both
// caps. The caller holds b.mu and releases the in-flight slot on completion.
func (b *quotaBinder) reserveExploration(authID string, now time.Time, perHour int) bool {
	if perHour <= 0 {
		return false
	}
	state := b.explorations[authID]
	if state == nil {
		state = &quotaBindExploration{}
	}
	first := 0
	for first < len(state.starts) && now.Sub(state.starts[first]) >= time.Hour {
		first++
	}
	state.starts = state.starts[first:]
	if state.inFlight > 0 || len(state.starts) >= perHour {
		if len(state.starts) == 0 && state.inFlight == 0 {
			delete(b.explorations, authID)
		}
		return false
	}
	state.inFlight++
	state.starts = append(state.starts, now)
	if b.explorations == nil {
		b.explorations = make(map[string]*quotaBindExploration)
	}
	b.explorations[authID] = state
	return true
}

func (b *quotaBinder) releaseExploration(authID string) {
	state := b.explorations[authID]
	if state == nil || state.inFlight == 0 {
		return
	}
	state.inFlight--
	if state.inFlight == 0 && len(state.starts) == 0 {
		delete(b.explorations, authID)
	}
}

// noteStale records the first time an execution saw only stale readings.
// Re-entry keeps that clock, so a restart is the only thing that resets it.
func (b *quotaBinder) noteStale(executionID string, now time.Time) time.Time {
	if b.staleSince == nil {
		b.staleSince = make(map[string]time.Time)
	}
	since, ok := b.staleSince[executionID]
	if !ok {
		b.staleSince[executionID] = now
		return now
	}
	return since
}

func (b *quotaBinder) clearStale(executionID string) {
	delete(b.staleSince, executionID)
}

type quotaBindPolicy struct {
	enabled             bool
	maxAge              time.Duration
	weeklyFloor         float64
	shortFloor          float64
	pendingWeeklyPct    float64
	pendingShortPct     float64
	explorationsPerHour int
	allowance           float64
	baselinePerHour     float64
	refreshWait         time.Duration
	staleDeadline       time.Duration
	// pools holds the counted pools by provider. readings holds each counted
	// account's reading for one scoring pass and replaces its header quota.
	pools    map[string]internalconfig.QuotaPoolConfig
	readings map[string]countedReading
}

func (m *Manager) quotaBindPolicy() quotaBindPolicy {
	policy := quotaBindPolicy{
		maxAge:              quotaBindMaxReadingAge,
		weeklyFloor:         quotaBindWeeklyFloor,
		shortFloor:          quotaBindShortFloor,
		pendingWeeklyPct:    quotaBindPendingWeekly,
		pendingShortPct:     quotaBindPendingShort,
		explorationsPerHour: quotaBindExplorations,
		allowance:           quotaBindAllowance,
		baselinePerHour:     quotaBindBaseline,
		refreshWait:         quotaBindRefreshWait,
		staleDeadline:       quotaBindStaleDeadline,
	}
	cfg := m.runtimeConfigSnapshot()
	if cfg == nil || !cfg.Routing.QuotaRouting.Enabled {
		return policy
	}
	policy.enabled = true
	policy.pools = quotaPoolsByProvider(cfg)
	settings := cfg.Routing.QuotaRouting
	if settings.MaxReadingAge > 0 && settings.MaxReadingAge < policy.maxAge {
		policy.maxAge = settings.MaxReadingAge
	}
	if settings.WeeklyFloorPercent > 0 {
		policy.weeklyFloor = settings.WeeklyFloorPercent
	}
	if settings.ShortFloorPercent > 0 {
		policy.shortFloor = settings.ShortFloorPercent
	}
	if settings.PendingWindow > 0 {
		policy.pendingWeeklyPct = settings.PendingWeeklyPercent
		policy.pendingShortPct = settings.PendingShortPercent
	}
	if settings.ExplorationBindsPerHour > 0 {
		policy.explorationsPerHour = settings.ExplorationBindsPerHour
	}
	if settings.Allowance > 0 {
		policy.allowance = settings.Allowance
	}
	if settings.BaselinePerHour > 0 {
		policy.baselinePerHour = settings.BaselinePerHour
	}
	if settings.RefreshWait > 0 && settings.RefreshWait < policy.refreshWait {
		policy.refreshWait = settings.RefreshWait
	}
	return policy
}

// quotaBindProvider reports the concrete provider a scored bind applies to. A
// provider is scored when it reads quota headers (claude, codex) or has a
// counted pool. Mixed pools are scored only when every hard-available candidate
// shares one scored provider, so a bind never crosses families.
func quotaBindProvider(provider string, candidates []*Auth, pools map[string]internalconfig.QuotaPoolConfig) (string, bool) {
	scored := func(name string) bool {
		if internalconfig.IsQuotaHeaderProvider(name) {
			return true
		}
		_, counted := pools[name]
		return counted
	}
	name := strings.ToLower(strings.TrimSpace(provider))
	if name != "mixed" {
		if name == "" || !scored(name) {
			return "", false
		}
		return name, true
	}
	found := ""
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		candidateName := strings.ToLower(strings.TrimSpace(candidate.Provider))
		if !scored(candidateName) {
			return "", false
		}
		if found == "" {
			found = candidateName
			continue
		}
		if found != candidateName {
			return "", false
		}
	}
	return found, found != ""
}

type quotaBindAccount struct {
	auth  *Auth
	class quotaBindClass
	score quotaBindScore
}

// quotaBindDecision is the outcome of one locked scoring pass.
type quotaBindDecision struct {
	auth        *Auth
	class       quotaBindClass
	exploration bool
	refresh     []*Auth
	deferFor    time.Duration
	park        bool
}

// scoreQuotaBinding classifies the hard-available accounts and reserves the
// chosen bind. The caller holds the binder lock. Warm bindings never reach it.
func (b *quotaBinder) scoreQuotaBinding(provider string, candidates []*Auth, policy quotaBindPolicy, background bool, executionID string, now time.Time) quotaBindDecision {
	rows := make([]quotaBindAccount, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate == nil || candidate.ID == "" || !strings.EqualFold(candidate.Provider, provider) {
			continue
		}
		weeklyPct, shortPct := b.pendingFor(candidate.ID, now)
		budget := quotaBindBudget{
			maxAge:           policy.maxAge,
			weeklyFloor:      policy.weeklyFloor,
			shortFloor:       policy.shortFloor,
			pendingWeeklyPct: weeklyPct,
			pendingShortPct:  shortPct,
			allowance:        policy.allowance,
			baselinePerHour:  policy.baselinePerHour,
		}
		var class quotaBindClass
		var score quotaBindScore
		if reading, ok := policy.readings[candidate.ID]; ok {
			class, score = classifyCountedQuotaBind(candidate.Quota, reading, budget, now)
		} else {
			class, score = classifyQuotaBind(provider, candidate.Quota, budget, now)
		}
		rows = append(rows, quotaBindAccount{auth: candidate, class: class, score: score})
	}
	if len(rows) == 0 {
		return quotaBindDecision{}
	}

	best := func(want quotaBindClass, preferSpare bool) *quotaBindAccount {
		var chosen *quotaBindAccount
		for i := range rows {
			row := &rows[i]
			if row.class != want {
				continue
			}
			if chosen == nil || betterQuotaBindAccount(row, chosen, preferSpare) {
				chosen = row
			}
		}
		return chosen
	}
	// Interactive keeps the priority tier. Background prefers spare, then the
	// 5-hour headroom, and uses priority only to break a tie.
	reserve := func(row *quotaBindAccount, class quotaBindClass) quotaBindDecision {
		b.reserve(row.auth.ID, now, policy.pendingWeeklyPct, policy.pendingShortPct)
		b.clearStale(executionID)
		return quotaBindDecision{auth: row.auth, class: class}
	}
	if row := best(quotaClassPositive, background); row != nil {
		return reserve(row, quotaClassPositive)
	}
	// No account has spare. Rank every above-floor reading by headroom net of
	// pending reservations, the lower of the weekly and 5-hour figures, with no
	// priority preference: spare-per-hour is a preference, never an admission gate.
	var headroom *quotaBindAccount
	for i := range rows {
		row := &rows[i]
		if row.class != quotaClassKnownZero {
			continue
		}
		if headroom == nil || row.score.headroom > headroom.score.headroom ||
			(row.score.headroom == headroom.score.headroom && row.auth.ID < headroom.auth.ID) {
			headroom = row
		}
	}
	if headroom != nil {
		return reserve(headroom, quotaClassKnownZero)
	}
	// Exploration never beats a known account, so it is only reached once every
	// known reading is below the floor, stale, or absent.
	var exploring *quotaBindAccount
	for i := range rows {
		row := &rows[i]
		if row.class != quotaClassNeverObserved {
			continue
		}
		if exploring == nil || authPriority(row.auth) > authPriority(exploring.auth) ||
			(authPriority(row.auth) == authPriority(exploring.auth) && row.auth.ID < exploring.auth.ID) {
			exploring = row
		}
	}
	if exploring != nil && b.reserveExploration(exploring.auth.ID, now, policy.explorationsPerHour) {
		b.reserve(exploring.auth.ID, now, policy.pendingWeeklyPct, policy.pendingShortPct)
		b.clearStale(executionID)
		return quotaBindDecision{auth: exploring.auth, class: quotaClassNeverObserved, exploration: true}
	}
	var refresh []*Auth
	for _, row := range rows {
		if row.class == quotaClassStale {
			refresh = append(refresh, row.auth)
		}
	}
	if len(refresh) > 0 {
		return quotaBindDecision{class: quotaClassStale, refresh: refresh}
	}
	below := false
	for _, row := range rows {
		if row.class == quotaClassBelowFloor {
			below = true
			break
		}
	}
	if !below {
		return quotaBindDecision{}
	}
	// Only a retry-owner caller can be deferred, and the caller decides that.
	// A floor defer never relaxes on a stale number: the reading is known.
	return quotaBindDecision{class: quotaClassBelowFloor, deferFor: quotaBindRefreshWait}
}

// betterQuotaBindAccount ranks a positive-spare bind. Interactive keeps the
// priority tier and then prefers spare. Background prefers spare first and uses
// priority only as a tiebreak. Headroom breaks the remaining ties.
func betterQuotaBindAccount(row, best *quotaBindAccount, preferSpare bool) bool {
	if !preferSpare {
		if left, right := authPriority(row.auth), authPriority(best.auth); left != right {
			return left > right
		}
	}
	if row.score.sparePerHour != best.score.sparePerHour {
		return row.score.sparePerHour > best.score.sparePerHour
	}
	if preferSpare {
		if left, right := authPriority(row.auth), authPriority(best.auth); left != right {
			return left > right
		}
	}
	if row.score.shortRemaining != best.score.shortRemaining {
		return row.score.shortRemaining > best.score.shortRemaining
	}
	if row.score.headroom != best.score.headroom {
		return row.score.headroom > best.score.headroom
	}
	return row.auth.ID < best.auth.ID
}

// pickQuotaBind scores a cold bind for an opted-in Hermes execution. A warm
// binding never reaches this function. The reservation is taken under the
// binder lock and the refresh, if one is needed, runs outside every lock.
func (m *Manager) pickQuotaBind(ctx context.Context, provider, model string, candidates []*Auth, executionID string, lane clientKeyLane) (*Auth, bool, error) {
	policy := m.quotaBindPolicy()
	if !policy.enabled || executionID == "" || !lane.optedIn {
		return nil, false, nil
	}
	scoredProvider, ok := quotaBindProvider(provider, candidates, policy.pools)
	if !ok {
		return nil, false, nil
	}
	policy.readings = m.countedReadings(ctx, scoredProvider, candidates, policy.pools, time.Now())
	background := false
	if request, _ := ctx.Value(trafficRequestKey{}).(*trafficRequest); request != nil {
		background = request.background
	}
	binder := m.quotaBinder()
	binder.mu.Lock()
	decision := binder.scoreQuotaBinding(scoredProvider, candidates, policy, background, executionID, time.Now())
	binder.mu.Unlock()
	if decision.auth != nil {
		if decision.exploration {
			binder.mu.Lock()
			binder.releaseExploration(decision.auth.ID)
			binder.mu.Unlock()
		}
		log.WithFields(log.Fields{
			"session":  executionID,
			"auth":     decision.auth.ID,
			"class":    decision.class.String(),
			"provider": scoredProvider,
		}).Info("quota-routing: cold bind scored")
		return decision.auth, true, nil
	}
	if len(decision.refresh) > 0 {
		m.refreshQuotaReadings(ctx, decision.refresh, model, policy.refreshWait)
		refreshed := m.currentQuotaAuths(decision.refresh)
		policy.readings = m.countedReadings(ctx, scoredProvider, refreshed, policy.pools, time.Now())
		binder.mu.Lock()
		decision = binder.scoreQuotaBinding(scoredProvider, refreshed, policy, background, executionID, time.Now())
		binder.mu.Unlock()
		if decision.auth != nil {
			if decision.exploration {
				binder.mu.Lock()
				binder.releaseExploration(decision.auth.ID)
				binder.mu.Unlock()
			}
			return decision.auth, true, nil
		}
		if len(decision.refresh) > 0 {
			if !background {
				// Interactive has no durable retry, so it proceeds past a stale
				// reading. The reading is still refreshed on the next entry.
				return nil, false, nil
			}
			binder.mu.Lock()
			since := binder.noteStale(executionID, time.Now())
			binder.mu.Unlock()
			if time.Since(since) >= policy.staleDeadline {
				return nil, true, &quotaParkedError{reason: "quota_stale", executionID: executionID}
			}
			return nil, true, &quotaDeferredError{code: "quota_stale", retryAfter: policy.refreshWait, executionID: executionID}
		}
	}
	if decision.class == quotaClassBelowFloor {
		if lane.retryOwner {
			return nil, true, &quotaDeferredError{code: "quota_floor", retryAfter: decision.deferFor, executionID: executionID}
		}
		// Every other key keeps today's bounded in-request wait and then
		// proceeds past the soft floor through the normal selector.
		return nil, false, nil
	}
	return nil, false, nil
}

// currentQuotaAuths returns the live credentials for accounts just refreshed,
// so the re-pick sees the reading the refresh recorded.
func (m *Manager) currentQuotaAuths(refreshed []*Auth) []*Auth {
	if m == nil {
		return refreshed
	}
	current := make([]*Auth, 0, len(refreshed))
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, auth := range refreshed {
		if auth == nil {
			continue
		}
		if live := m.auths[auth.ID]; live != nil {
			current = append(current, live.Clone())
			continue
		}
		current = append(current, auth)
	}
	return current
}

// refreshQuotaReadings asks the quota refresher for each account and waits,
// bounded, for the readings. It never runs while a selection lock is held.
func (m *Manager) refreshQuotaReadings(ctx context.Context, auths []*Auth, model string, wait time.Duration) {
	if len(auths) == 0 || wait <= 0 {
		return
	}
	refreshCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var group sync.WaitGroup
	for _, auth := range auths {
		group.Add(1)
		go func(auth *Auth) {
			defer group.Done()
			if err := m.refreshQuotaReading(refreshCtx, auth, model); err != nil {
				log.WithFields(log.Fields{"auth": auth.ID, "error": err.Error()}).Debug("quota-routing: reading refresh failed")
			}
		}(auth)
	}
	done := make(chan struct{})
	go func() {
		group.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-refreshCtx.Done():
	}
}

func (m *Manager) refreshQuotaReading(ctx context.Context, auth *Auth, model string) error {
	binder := m.quotaBinder()
	binder.mu.Lock()
	refresh := binder.refresher
	binder.mu.Unlock()
	if refresh != nil {
		return refresh(ctx, auth, model)
	}
	_, err := m.VerifyInference(ctx, auth.ID, model)
	return err
}

// recordQuotaBindReading drops the pending reservation once a real reading is
// observed, so a reservation never outlives the response that replaces it.
func (m *Manager) recordQuotaBindReading(provider, authID string, headers http.Header) {
	if m == nil || authID == "" || len(headers) == 0 {
		return
	}
	if !ProviderSupportsQuotaObservation(provider) {
		return
	}
	if len(collectQuotaSignals(provider, headers)) == 0 {
		return
	}
	binder := m.quotaBinder()
	binder.mu.Lock()
	binder.releasePending(authID)
	binder.mu.Unlock()
}

// quotaDeferredError is a typed pre-send defer. Only a retry-owner client key
// receives one. CPA holds no defer age: the caller owns the deadline.
type quotaDeferredError struct {
	code        string
	retryAfter  time.Duration
	executionID string
	// kanbanFloor marks the Kanban card floor's defer, which applies only before
	// any business attempt of the request has been sent.
	kanbanFloor bool
}

func (e *quotaDeferredError) Error() string {
	return "request deferred before send: " + e.code
}

func (e *quotaDeferredError) ErrorCode() string   { return e.code }
func (e *quotaDeferredError) IsRequestStop() bool { return true }

// PreSendDefer marks a typed pre-send stop; a deferral is retryable.
func (e *quotaDeferredError) PreSendDefer() bool { return true }

func (e *quotaDeferredError) StatusCode() int { return http.StatusServiceUnavailable }
func (e *quotaDeferredError) SafeResponseHeaders() http.Header {
	seconds := int((e.retryAfter + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return http.Header{"Retry-After": {strconv.Itoa(seconds)}}
}

// quotaParkedError is the terminal outcome when refreshes still fail at the
// deadline. It carries no Retry-After: the request must not be sent or deferred.
type quotaParkedError struct {
	reason      string
	executionID string
}

func (e *quotaParkedError) Error() string {
	return "request parked before send: " + e.reason
}

func (e *quotaParkedError) ErrorCode() string   { return e.reason }
func (e *quotaParkedError) IsRequestStop() bool { return true }

// PreSendDefer marks a typed pre-send stop; a park is terminal.
func (e *quotaParkedError) PreSendDefer() bool { return false }

func (e *quotaParkedError) StatusCode() int                  { return http.StatusServiceUnavailable }
func (e *quotaParkedError) SafeResponseHeaders() http.Header { return nil }

// applyQuotaRoutingConfig fills the zero-value defaults so a partial config
// still has a usable scoring budget. Nothing takes effect unless Enabled.
func applyQuotaRoutingConfig(cfg *internalconfig.QuotaRoutingConfig) {
	if cfg == nil || !cfg.Enabled {
		return
	}
	if cfg.ExplorationBindsPerHour <= 0 {
		cfg.ExplorationBindsPerHour = quotaBindExplorations
	}
	if cfg.MaxReadingAge <= 0 || cfg.MaxReadingAge > quotaBindMaxReadingAge {
		cfg.MaxReadingAge = quotaBindMaxReadingAge
	}
	if cfg.WeeklyFloorPercent <= 0 {
		cfg.WeeklyFloorPercent = quotaBindWeeklyFloor
	}
	if cfg.ShortFloorPercent <= 0 {
		cfg.ShortFloorPercent = quotaBindShortFloor
	}
	if cfg.PendingWindow <= 0 {
		cfg.PendingWindow = quotaBindPendingWindow
	}
	if cfg.PendingWeeklyPercent <= 0 {
		cfg.PendingWeeklyPercent = quotaBindPendingWeekly
	}
	if cfg.PendingShortPercent <= 0 {
		cfg.PendingShortPercent = quotaBindPendingShort
	}
	if cfg.RefreshWait <= 0 || cfg.RefreshWait > quotaBindRefreshWait {
		cfg.RefreshWait = quotaBindRefreshWait
	}
	if cfg.Allowance <= 0 {
		cfg.Allowance = quotaBindAllowance
	}
	if cfg.BaselinePerHour <= 0 {
		cfg.BaselinePerHour = quotaBindBaseline
	}
}
