package auth

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const codexOverloadBody = `{"error":{"message":"Our servers are currently overloaded. Please try again later.","type":"service_unavailable_error","code":"server_is_overloaded"}}`

// newCodexOverloadHoldManager registers one Codex credential whose executor counts upstream calls.
func newCodexOverloadHoldManager(t *testing.T) (*Manager, *Auth, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	exec := &mockCustomErrorExecutor{
		identifier: "codex",
		executeFn: func(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			calls.Add(1)
			return cliproxyexecutor.Response{Payload: []byte(`{"ok":true}`)}, nil
		},
	}
	auth := &Auth{ID: "codex-overload-hold", Provider: "codex", Status: StatusActive, Attributes: map[string]string{"api_key": "key-overload-hold"}}
	manager := newIssue7521Manager(t, &FillFirstSelector{}, exec, auth)
	manager.SetRetryConfig(0, 0, 0)
	return manager, auth, &calls
}

func markCodexUpstreamFailure(manager *Manager, auth *Auth, body string, cooldown time.Duration) {
	manager.MarkResult(context.Background(), Result{
		AuthID:     auth.ID,
		Provider:   "codex",
		Model:      issue7521PoolModel,
		Success:    false,
		RetryAfter: &cooldown,
		Error:      &Error{HTTPStatus: http.StatusServiceUnavailable, Message: body},
	})
}

func executeCodexOverloadHold(ctx context.Context, manager *Manager) (time.Duration, error) {
	started := time.Now()
	_, err := manager.Execute(ctx, []string{"codex"}, cliproxyexecutor.Request{Model: issue7521PoolModel}, cliproxyexecutor.Options{})
	return time.Since(started), err
}

// One upstream overload cools the only credential locally. A request that arrives during that
// cooldown must wait it out and be served instead of getting an immediate local 503.
func TestExecuteHoldsRequestThroughShortCodexOverloadCooldown(t *testing.T) {
	manager, auth, calls := newCodexOverloadHoldManager(t)
	markCodexUpstreamFailure(manager, auth, codexOverloadBody, 400*time.Millisecond)

	elapsed, err := executeCodexOverloadHold(context.Background(), manager)
	if err != nil {
		t.Fatalf("request during overload cooldown failed instead of waiting: %v", err)
	}
	if elapsed < 300*time.Millisecond {
		t.Fatalf("request returned after %s, want it held for the remaining ~400ms cooldown", elapsed)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1 after the hold", got)
	}
}

// The hold is bounded: a cooldown longer than codexOverloadHoldCap still fails fast.
func TestExecuteDoesNotHoldLongCodexOverloadCooldown(t *testing.T) {
	manager, auth, calls := newCodexOverloadHoldManager(t)
	markCodexUpstreamFailure(manager, auth, codexOverloadBody, codexOverloadHoldCap+10*time.Second)

	elapsed, err := executeCodexOverloadHold(context.Background(), manager)
	if err == nil {
		t.Fatal("expected a fast local 503 for a cooldown beyond the hold cap")
	}
	if got := statusCodeFromError(err); got != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", got)
	}
	if elapsed > time.Second {
		t.Fatalf("long cooldown held the request for %s, want an immediate refusal", elapsed)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("upstream calls = %d, want 0", got)
	}
}

// Only the explicit overload signal is held. Other cooled 5xx keep the immediate refusal.
func TestExecuteDoesNotHoldNonOverloadCooldown(t *testing.T) {
	manager, auth, calls := newCodexOverloadHoldManager(t)
	markCodexUpstreamFailure(manager, auth, `{"error":{"message":"upstream exploded"}}`, 400*time.Millisecond)

	elapsed, err := executeCodexOverloadHold(context.Background(), manager)
	if err == nil {
		t.Fatal("expected an immediate local 503 for a non-overload cooldown")
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("non-overload cooldown held the request for %s, want an immediate refusal", elapsed)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("upstream calls = %d, want 0", got)
	}
}

// A client that gives up while held must release the request without reaching upstream.
func TestExecuteHoldReleasesOnClientCancel(t *testing.T) {
	manager, auth, calls := newCodexOverloadHoldManager(t)
	markCodexUpstreamFailure(manager, auth, codexOverloadBody, 10*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	elapsed, err := executeCodexOverloadHold(ctx, manager)
	if err == nil {
		t.Fatal("expected the canceled request to fail")
	}
	if elapsed > time.Second {
		t.Fatalf("canceled request held for %s", elapsed)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("upstream calls = %d, want 0", got)
	}
}
