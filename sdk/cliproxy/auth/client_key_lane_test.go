package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

const (
	laneIncludedKey = "client-included"
	laneOwnerKey    = "client-owner"
	laneOrdinaryKey = "client-ordinary"
)

func setQuotaRoutingLanes(m *Manager, enabled bool) {
	cfg := &internalconfig.Config{}
	cfg.Routing.QuotaRouting = internalconfig.QuotaRoutingConfig{
		Enabled: enabled,
		ClientKeys: []internalconfig.QuotaRoutingClientKey{
			{APIKey: laneIncludedKey, IncludedOnly: true},
			{APIKey: laneOwnerKey, IncludedOnly: true, RetryOwner: true},
		},
	}
	m.SetConfig(cfg)
}

func lanePick(t *testing.T, m *Manager, key, class string, headers http.Header) (*Auth, error) {
	t.Helper()
	opts := cliproxyexecutor.Options{Headers: http.Header{}}
	for name, values := range headers {
		opts.Headers[name] = append([]string(nil), values...)
	}
	if class != "" {
		opts.Headers.Set(requestClassHeader, class)
		opts.Headers.Set("X-Session-Id", "sticky")
	}
	ctx := coreusage.WithAPIKey(context.Background(), key)
	ctx, opts = m.consumeTrafficClass(ctx, opts, false)
	a, _, _, err := m.pickWithTraffic(ctx, []string{"claude"}, "traffic-tier-test-model", opts, nil)
	return a, err
}

// Verification 4: an included-only key never reaches a paid key, including the
// hard-exhaustion step of the ladder (traffic_shaping.go fallback order).
func TestQuotaLaneIncludedOnlyNeverReachesPaidKeyOnHardExhaustion(t *testing.T) {
	for _, class := range []string{"", "background"} {
		t.Run("class="+class, func(t *testing.T) {
			m, clock, pick := newTrafficSelectionTest(t, &FillFirstSelector{})
			setQuotaRoutingLanes(m, true)
			subscription := shapedAuth("subscription", false)
			subscription.Attributes = map[string]string{"priority": "10"}
			paid := &Auth{ID: "paid", Provider: "claude", Status: StatusActive, Attributes: map[string]string{"api_key": "test-key", "priority": "10"}}
			if _, err := pick("", subscription, paid); err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			m.auths[subscription.ID].credentialRetryAfter = clock.now.Add(time.Hour)
			m.mu.Unlock()

			got, err := lanePick(t, m, laneIncludedKey, class, nil)
			if err == nil || (got != nil && got.ID == paid.ID) {
				t.Fatalf("included-only pick on hard exhaustion = %v, %v; want an error and never the paid key", got, err)
			}
			// The same exhaustion on an ordinary key still reaches the paid key.
			if got, err := lanePick(t, m, laneOrdinaryKey, class, nil); err != nil || got == nil || got.ID != paid.ID {
				t.Fatalf("ordinary key pick = %v, %v; want paid fallback unchanged", got, err)
			}
		})
	}
}

// Lanes are inert while quota routing is disabled, so the default config keeps
// today's behavior.
func TestQuotaLaneDisabledKeepsPaidFallback(t *testing.T) {
	m, clock, pick := newTrafficSelectionTest(t, &FillFirstSelector{})
	setQuotaRoutingLanes(m, false)
	subscription := shapedAuth("subscription", false)
	paid := &Auth{ID: "paid", Provider: "claude", Status: StatusActive, Attributes: map[string]string{"api_key": "test-key"}}
	if _, err := pick("", subscription, paid); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.auths[subscription.ID].credentialRetryAfter = clock.now.Add(time.Hour)
	m.mu.Unlock()
	if got, err := lanePick(t, m, laneIncludedKey, "", nil); err != nil || got == nil || got.ID != paid.ID {
		t.Fatalf("disabled lanes pick = %v, %v; want paid fallback", got, err)
	}
}

// Verification 4: retry-owner authority comes only from the client key. An
// ordinary key carrying retry-looking headers keeps the bounded in-request wait.
func TestQuotaLaneTypedDeferOnlyForRetryOwnerKey(t *testing.T) {
	m, clock, pick := newTrafficSelectionTest(t, &FillFirstSelector{})
	setQuotaRoutingLanes(m, true)
	subscription := shapedAuth("subscription", false)
	if got, err := pick("", subscription); err != nil || got == nil {
		t.Fatalf("seed pick = %v, %v", got, err)
	}

	hook := setupTestLoggerHook(t)
	log.SetLevel(log.InfoLevel)
	got, err := lanePick(t, m, laneOwnerKey, "background", nil)
	var deferLines []*log.Entry
	for _, entry := range hook.AllEntries() {
		if entry.Message == "background request deferred by account traffic preference" {
			deferLines = append(deferLines, entry)
		}
	}
	if len(deferLines) != 1 || deferLines[0].Data["reasons"] == "" {
		t.Fatalf("retry-owner deferral Info lines = %d (%v); want exactly 1 with reasons", len(deferLines), deferLines)
	}
	var deferred *trafficDeferred
	if !errors.As(err, &deferred) || got != nil {
		t.Fatalf("retry-owner background pick over the soft cap = %v, %v; want typed traffic defer", got, err)
	}
	if deferred.ErrorCode() != "traffic_defer" || deferred.StatusCode() != http.StatusServiceUnavailable {
		t.Fatalf("defer code/status = %q/%d", deferred.ErrorCode(), deferred.StatusCode())
	}
	if clock.waited != 0 {
		t.Fatalf("retry-owner waited %v in-request; want an immediate typed defer", clock.waited)
	}

	spoof := http.Header{}
	spoof.Set("X-Hermes-Retry-Owner", "1")
	spoof.Set("X-Hermes-Request-Class", "background")
	if got, err := lanePick(t, m, laneIncludedKey, "background", spoof); err != nil || got == nil || got.ID != subscription.ID || clock.waited != time.Minute {
		t.Fatalf("non-owner pick = %v, %v, waited %v; want bounded in-request wait then the subscription", got, err, clock.waited)
	}
}

// Verification 4: Hermes routing headers are consumed and never forwarded upstream.
func TestQuotaLaneHermesHeadersNeverForwarded(t *testing.T) {
	for _, key := range []string{laneIncludedKey, laneOrdinaryKey} {
		m := NewManager(nil, &FillFirstSelector{}, nil)
		setQuotaRoutingLanes(m, true)
		caller := http.Header{}
		caller.Set(ExecutionIDHeader, "exec-1")
		caller.Set(requestClassHeader, "background")
		ctx := coreusage.WithAPIKey(context.Background(), key)
		ctx, opts := m.consumeTrafficClass(ctx, cliproxyexecutor.Options{Headers: caller}, false)
		for name := range opts.Headers {
			if http.CanonicalHeaderKey(name) == ExecutionIDHeader || http.CanonicalHeaderKey(name) == requestClassHeader {
				t.Fatalf("key %s: header %s still forwarded", key, name)
			}
		}
		if caller.Get(ExecutionIDHeader) == "" {
			t.Fatalf("key %s: caller header map was mutated", key)
		}
		request, _ := ctx.Value(trafficRequestKey{}).(*trafficRequest)
		want := ""
		if key == laneIncludedKey {
			want = "exec-1"
		}
		if request == nil || request.executionID != want {
			t.Fatalf("key %s: execution id = %+v; want %q (honored only for opted-in keys)", key, request, want)
		}
	}

	handlerHeaders := http.Header{}
	handlerHeaders.Set(ExecutionIDHeader, "exec-2")
	ctx := ConsumeExecutionIDHeader(context.Background(), handlerHeaders)
	if handlerHeaders.Get(ExecutionIDHeader) != "" || executionIDFromContext(ctx) != "exec-2" {
		t.Fatalf("handler consume left %q, ctx %q", handlerHeaders.Get(ExecutionIDHeader), executionIDFromContext(ctx))
	}
}
