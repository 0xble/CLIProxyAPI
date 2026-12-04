package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// Verification 4: a Hermes session keeps its warm lower-tier binding when a higher
// tier recovers under tier lock, for interactive and background requests and across
// a class flip. A session without an execution ID keeps today's reclaim.
func TestHermesWarmBindingNotReclaimedAcrossTiers(t *testing.T) {
	ctx := context.Background()
	provider := "hermes-warm"
	model := "hermes-warm-model"
	high, sub := provider+"-high", provider+"-sub"

	manager := NewManager(nil, nil, nil)
	affinity := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback:   &WeightedRoundRobinSelector{},
		TTL:        time.Hour,
		TierLocked: true,
	})
	defer affinity.Stop()
	manager.SetSelector(affinity)
	manager.RegisterExecutor(schedulerTestExecutor{provider: provider})
	for _, auth := range []*Auth{
		{ID: high, Provider: provider, Status: StatusActive, Attributes: map[string]string{"priority": "10"}},
		{ID: sub, Provider: provider, Status: StatusActive, Attributes: map[string]string{"priority": "0"}},
	} {
		if _, errRegister := manager.Register(WithSkipPersist(ctx), auth); errRegister != nil {
			t.Fatalf("Register(%s): %v", auth.ID, errRegister)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(auth.ID) })
	}

	request := func(executionID, legacySession, class string) cliproxyexecutor.Options {
		headers := http.Header{}
		headers.Set("X-Session-ID", legacySession)
		metadata := map[string]any{}
		if executionID != "" {
			metadata[hermesExecutionMetadataKey] = executionID
		}
		if class != "" {
			metadata["request_class"] = class
		}
		return cliproxyexecutor.Options{Headers: headers, Metadata: metadata}
	}
	pick := func(label string, opts cliproxyexecutor.Options) string {
		t.Helper()
		auth, _, errPick := manager.pickNext(ctx, provider, model, opts, nil)
		if errPick != nil || auth == nil {
			t.Fatalf("%s: pick = %v, %v", label, auth, errPick)
		}
		return auth.ID
	}

	// The high tier is down, so both sessions bind the subscription.
	manager.MarkResult(ctx, Result{AuthID: high, Provider: provider, Model: model, Success: false,
		Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "quota"}})
	if got := pick("hermes cold", request("exec-1", "legacy-a", "interactive")); got != sub {
		t.Fatalf("hermes cold bind = %q, want %q", got, sub)
	}
	if got := pick("legacy cold", request("", "legacy-b", "")); got != sub {
		t.Fatalf("legacy cold bind = %q, want %q", got, sub)
	}

	expireSessionAffinityPriorityModelCooldown(t, manager, high, model)

	for _, step := range []struct{ label, class, legacy string }{
		{"interactive after recovery", "interactive", "legacy-a"},
		{"background after recovery", "background", "legacy-a"},
		{"class flip back", "interactive", "legacy-a"},
		// The execution ID outranks a different harness session header.
		{"different harness session", "interactive", "legacy-other"},
	} {
		if got := pick(step.label, request("exec-1", step.legacy, step.class)); got != sub {
			t.Fatalf("%s = %q, want warm %q kept", step.label, got, sub)
		}
	}
	if got := pick("legacy reclaim", request("", "legacy-b", "")); got != high {
		t.Fatalf("legacy session after recovery = %q, want tier-locked reclaim to %q", got, high)
	}
}
