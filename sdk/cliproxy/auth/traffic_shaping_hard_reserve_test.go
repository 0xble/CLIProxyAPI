package auth

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	executor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// hardReserveAuth carries the Mac's 10% weekly / 5% final-24h reserve with the
// 500/hour, 3-session, night shaping. hard_reserve keeps the original selector
// gate in force for every request class.
func hardReserveAuth(id string, hard any) *Auth {
	shaping := map[string]any{"requests_per_hour": 500, "active_sessions": 3, "night": false}
	if hard != nil {
		shaping["hard_reserve"] = hard
	}
	return &Auth{ID: id, Provider: "claude", Status: StatusActive, Metadata: map[string]any{MetadataQuotaGuard: map[string]any{
		"reserve_percent": float64(10), "reset_window": "24h", "final_reserve_percent": float64(5),
		"traffic_shaping": shaping,
	}}}
}

type hardReserveHarness struct {
	t     *testing.T
	m     *Manager
	clock *trafficTestClock
	model string
}

func newHardReserveHarness(t *testing.T, selector Selector, auths ...*Auth) *hardReserveHarness {
	t.Helper()
	m := NewManager(nil, selector, nil)
	m.RegisterExecutor(schedulerProviderTestExecutor{provider: "claude"})
	clock := &trafficTestClock{now: time.Now()}
	m.SetContinuityClockForTest(clock)
	h := &hardReserveHarness{t: t, m: m, clock: clock, model: "traffic-hard-reserve-model"}
	h.add(auths...)
	return h
}

func (h *hardReserveHarness) add(auths ...*Auth) {
	h.t.Helper()
	for _, a := range auths {
		if _, err := h.m.Register(context.Background(), a); err != nil {
			h.t.Fatal(err)
		}
		registerSchedulerModels(h.t, "claude", h.model, a.ID)
	}
}

// observe sets the weekly reading from passive headers, as a response would.
func (h *hardReserveHarness) observe(id, used string, reset time.Time) {
	h.m.mu.Lock()
	h.m.auths[id].Quota.ObserveResponseHeadersForProvider("claude", claudeWeeklyHeaders(used, reset), h.clock.now)
	h.m.mu.Unlock()
}

// pick routes one request. class is "background", "interactive", or "" for an
// unclassified request.
func (h *hardReserveHarness) pick(class, session string, metadata map[string]any, tried map[string]struct{}) (*Auth, error) {
	h.t.Helper()
	headers := http.Header{}
	if class != "" {
		headers.Set(requestClassHeader, class)
	}
	if session != "" {
		headers.Set("X-Session-Id", session)
	}
	ctx, opts := h.m.consumeTrafficClass(context.Background(), executor.Options{Headers: headers, Metadata: metadata}, false)
	a, _, _, err := h.m.pickWithTraffic(ctx, []string{"claude"}, h.model, opts, tried)
	return a, err
}

var hardReserveClasses = []string{"interactive", "", "background"}

func TestTrafficShapingHardReservePolicyParse(t *testing.T) {
	p, ok := trafficPolicyFor(hardReserveAuth("on", true))
	if !ok || !p.hardReserve || p.requests != 500 || p.sessions != 3 {
		t.Fatalf("hard_reserve=true policy = %+v, %v", p, ok)
	}
	if p, ok := trafficPolicyFor(hardReserveAuth("absent", nil)); !ok || p.hardReserve {
		t.Fatalf("absent hard_reserve must default to the soft reserve: %+v, %v", p, ok)
	}
	if p, ok := trafficPolicyFor(hardReserveAuth("off", false)); !ok || p.hardReserve {
		t.Fatalf("hard_reserve=false policy = %+v, %v", p, ok)
	}
	bad := hardReserveAuth("bad", "yes")
	if ValidateQuotaReservePolicy(bad.Metadata) == nil {
		t.Fatal("non-boolean hard_reserve was accepted")
	}
	// A malformed shaping block drops shaping only. The original hard guard
	// still applies on the traffic-shaped path.
	if _, ok := trafficPolicyFor(bad); ok {
		t.Fatal("malformed hard_reserve did not fall back to the original policy")
	}
	ctx, _ := NewManager(nil, &FillFirstSelector{}, nil).consumeTrafficClass(context.Background(), executor.Options{Headers: http.Header{}}, false)
	now := time.Now()
	bad.Quota.ObserveResponseHeadersForProvider("claude", claudeWeeklyHeaders("0.95", now.Add(48*time.Hour)), now)
	if excluded, _ := isLegacyReserveExcludedForRequest(ctx, bad, now); !excluded {
		t.Fatal("malformed shaping removed the hard reserve")
	}
}

// Both sides of the 10% reserve, the 5% final-24h reserve, the weekly reset and
// unknown quota, for every request class, on a sole guarded account.
func TestTrafficShapingHardReserveThresholdsAllClasses(t *testing.T) {
	cases := []struct {
		name     string
		used     string
		resetIn  time.Duration
		eligible bool
	}{
		{"unknown quota", "", 0, true},
		{"10.5% left, 48h to reset", "0.895", 48 * time.Hour, true},
		{"exactly 10% left", "0.90", 48 * time.Hour, true},
		{"9.5% left, 48h to reset", "0.905", 48 * time.Hour, false},
		{"9.5% left, 24h01m to reset", "0.905", 24*time.Hour + time.Minute, false},
		{"5.5% left, inside final 24h", "0.945", 23 * time.Hour, true},
		{"exactly 5% left, inside final 24h", "0.95", 23 * time.Hour, true},
		{"4.5% left, inside final 24h", "0.955", 23 * time.Hour, false},
		{"1% left, 1h to reset", "0.99", time.Hour, false},
		{"stale reading after reset", "0.99", -time.Minute, true},
	}
	for _, tc := range cases {
		for _, class := range hardReserveClasses {
			name := class
			if name == "" {
				name = "unclassified"
			}
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				h := newHardReserveHarness(t, &FillFirstSelector{}, hardReserveAuth("guarded", true))
				if tc.used != "" {
					h.observe("guarded", tc.used, h.clock.now.Add(tc.resetIn))
				}
				got, err := h.pick(class, "s-"+name, nil, nil)
				if tc.eligible && (err != nil || got == nil || got.ID != "guarded") {
					t.Fatalf("pick = %v, %v; want guarded eligible", got, err)
				}
				if !tc.eligible && (err == nil || got != nil) {
					t.Fatalf("pick = %v, %v; want the reserve to exclude the account", got, err)
				}
			})
		}
	}
}

// Below the reserve, every class fails over to a spare instead of using the
// guarded account, and an existing session binding rebinds.
func TestTrafficShapingHardReserveRoutesAroundForEveryClass(t *testing.T) {
	for _, rebind := range []string{"always", "quota", "never"} {
		t.Run(rebind, func(t *testing.T) {
			selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: &FillFirstSelector{}, TTL: time.Hour, RebindOn: rebind})
			defer selector.Stop()
			h := newHardReserveHarness(t, selector, hardReserveAuth("guarded", true))
			// Bind sessions while the guarded account is the only one, with quota.
			h.observe("guarded", "0.50", h.clock.now.Add(48*time.Hour))
			for _, class := range hardReserveClasses {
				if got, err := h.pick(class, "bound-"+class, nil, nil); err != nil || got == nil || got.ID != "guarded" {
					t.Fatalf("initial %q pick = %v, %v", class, got, err)
				}
			}
			h.add(hardReserveAuth("spare", true))
			h.observe("spare", "0.10", h.clock.now.Add(48*time.Hour))
			h.observe("guarded", "0.95", h.clock.now.Add(48*time.Hour))
			for _, class := range hardReserveClasses {
				for _, session := range []string{"bound-" + class, "fresh-" + class, ""} {
					got, err := h.pick(class, session, nil, nil)
					if rebind == "never" && session == "bound-"+class {
						// rebind-on never keeps strict affinity: the request fails rather
						// than spending the reserve.
						if got != nil && got.ID == "guarded" {
							t.Fatalf("%q bound pick spent the reserve: %v", class, got.ID)
						}
						continue
					}
					if err != nil || got == nil || got.ID != "spare" {
						t.Fatalf("%q pick (session %q) = %v, %v; want spare", class, session, got, err)
					}
				}
			}
		})
	}
}

// A pinned auth, or a retry whose other candidates were already tried, must not
// reach the guarded account below its reserve. This test exercises the weekly
// reset as the recovery case; the soft re-entry margin does not lift the pin
// refusal.
func TestTrafficShapingHardReservePinnedAndRetry(t *testing.T) {
	h := newHardReserveHarness(t, &FillFirstSelector{}, hardReserveAuth("guarded", true), hardReserveAuth("spare", true))
	h.observe("guarded", "0.95", h.clock.now.Add(48*time.Hour))
	pinned := map[string]any{executor.PinnedAuthMetadataKey: "guarded"}
	for _, class := range hardReserveClasses {
		if got, err := h.pick(class, "pinned", pinned, nil); err == nil || (got != nil && got.ID == "guarded") {
			t.Fatalf("%q pinned pick = %v, %v; want the reserve to refuse it", class, got, err)
		}
		tried := map[string]struct{}{"spare": {}}
		if got, err := h.pick(class, "retry", nil, tried); err == nil || (got != nil && got.ID == "guarded") {
			t.Fatalf("%q retry pick = %v, %v; want no fallback onto the guarded account", class, got, err)
		}
	}
	// After the weekly reset the account is eligible again on every path.
	h.observe("guarded", "0.95", h.clock.now.Add(-time.Minute))
	for _, class := range hardReserveClasses {
		if got, err := h.pick(class, "pinned", pinned, nil); err != nil || got == nil || got.ID != "guarded" {
			t.Fatalf("%q pinned pick after reset = %v, %v; want guarded", class, got, err)
		}
	}
}

// Shaping still applies with hard_reserve: background traffic past the hourly
// cap defers to a spare.
func TestTrafficShapingHardReserveKeepsShaping(t *testing.T) {
	a := hardReserveAuth("guarded", true)
	a.Metadata[MetadataQuotaGuard].(map[string]any)["traffic_shaping"].(map[string]any)["requests_per_hour"] = 1
	h := newHardReserveHarness(t, &FillFirstSelector{}, a)
	h.observe("guarded", "0.50", h.clock.now.Add(48*time.Hour))
	if got, err := h.pick("background", "", nil, nil); err != nil || got == nil || got.ID != "guarded" {
		t.Fatalf("first background pick = %v, %v", got, err)
	}
	h.add(hardReserveAuth("spare", true))
	if got, err := h.pick("background", "", nil, nil); err != nil || got == nil || got.ID != "spare" || h.clock.waited != 0 {
		t.Fatalf("background past hourly cap = %v, %v, waited %s; want spare", got, err, h.clock.waited)
	}
}

// Without hard_reserve the existing background-only reserve is unchanged, so
// other shaped accounts keep their current routing.
func TestTrafficShapingWithoutHardReserveUnchanged(t *testing.T) {
	h := newHardReserveHarness(t, &FillFirstSelector{}, hardReserveAuth("soft", nil))
	h.observe("soft", "0.95", h.clock.now.Add(48*time.Hour))
	for _, class := range []string{"interactive", ""} {
		if got, err := h.pick(class, "s", nil, nil); err != nil || got == nil || got.ID != "soft" {
			t.Fatalf("%q pick without hard_reserve = %v, %v; want the existing interactive exemption", class, got, err)
		}
	}
}

// With night shaping on, an account below its hard reserve is never assigned
// night duty.
func TestTrafficShapingHardReserveNightDuty(t *testing.T) {
	m := NewManager(nil, &FillFirstSelector{}, nil)
	now := time.Date(2026, 11, 18, 1, 0, 0, 0, trafficZone)
	guarded, spare := hardReserveAuth("guarded", true), hardReserveAuth("spare", true)
	for _, a := range []*Auth{guarded, spare} {
		a.Metadata[MetadataQuotaGuard].(map[string]any)["traffic_shaping"].(map[string]any)["night"] = true
		m.auths[a.ID] = a
	}
	// The guarded account resets sooner, so it would win duty if it were eligible.
	guarded.Quota.ObserveResponseHeadersForProvider("claude", claudeWeeklyHeaders("0.95", now.Add(30*time.Hour)), now)
	spare.Quota.ObserveResponseHeadersForProvider("claude", claudeWeeklyHeaders("0.20", now.Add(100*time.Hour)), now)
	ctx, _ := m.consumeTrafficClass(context.Background(), executor.Options{}, false)
	day, dawn, _ := trafficDate(now)
	if duty, _ := m.trafficNight(ctx, day, now, dawn); duty != spare.ID {
		t.Fatalf("night duty = %q, want %q", duty, spare.ID)
	}
	// Above the reserve, the sooner reset wins duty again on a new night.
	guarded.Quota.ObserveResponseHeadersForProvider("claude", claudeWeeklyHeaders("0.50", now.Add(30*time.Hour)), now)
	m.traffic.day = 0
	if duty, _ := m.trafficNight(ctx, day, now, dawn); duty != guarded.ID {
		t.Fatalf("night duty above reserve = %q, want %q", duty, guarded.ID)
	}
}

type hardReserveRetryExecutor struct {
	schedulerProviderTestExecutor
	mu    sync.Mutex
	calls []string
}

func (e *hardReserveRetryExecutor) Execute(_ context.Context, auth *Auth, _ executor.Request, _ executor.Options) (executor.Response, error) {
	e.mu.Lock()
	e.calls = append(e.calls, auth.ID)
	e.mu.Unlock()
	if auth.ID == "spare" {
		return executor.Response{}, &Error{HTTPStatus: http.StatusTooManyRequests, Message: "rate limited"}
	}
	return executor.Response{Payload: []byte("{}")}, nil
}

// A real Manager.Execute retry: the spare fails with a 429, and the retry ladder
// must not fall back onto the guarded account below its reserve, for any class.
func TestTrafficShapingHardReserveExecuteRetry(t *testing.T) {
	for _, class := range hardReserveClasses {
		t.Run("class="+class, func(t *testing.T) {
			m := NewManager(nil, &FillFirstSelector{}, nil)
			exec := &hardReserveRetryExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "claude"}}
			m.RegisterExecutor(exec)
			const model = "traffic-hard-reserve-retry-model"
			for _, a := range []*Auth{hardReserveAuth("guarded", true), hardReserveAuth("spare", true)} {
				if _, err := m.Register(context.Background(), a); err != nil {
					t.Fatal(err)
				}
				registerSchedulerModels(t, "claude", model, a.ID)
			}
			m.mu.Lock()
			m.auths["guarded"].Quota.ObserveResponseHeadersForProvider("claude", claudeWeeklyHeaders("0.95", time.Now().Add(48*time.Hour)), time.Now())
			m.mu.Unlock()
			headers := http.Header{}
			if class != "" {
				headers.Set(requestClassHeader, class)
			}
			_, err := m.Execute(context.Background(), []string{"claude"}, executor.Request{Model: model}, executor.Options{Headers: headers})
			if err == nil {
				t.Fatal("execute succeeded; want the spare's 429 with no fallback onto the guarded account")
			}
			exec.mu.Lock()
			defer exec.mu.Unlock()
			if len(exec.calls) == 0 || slices.Contains(exec.calls, "guarded") {
				t.Fatalf("executor calls = %v; want only the spare", exec.calls)
			}
		})
	}
}
