package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func testEncryptionGuardCiphertext() string {
	payload := make([]byte, 1+8+16+16+32)
	payload[0] = 0x80
	for i := 9; i < len(payload); i++ {
		payload[i] = byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(payload)
}

type encryptionGuardFixture struct {
	t        *testing.T
	ctx      context.Context
	manager  *Manager
	model    string
	keyHigh  string
	oauthA   string
	oauthB   string
	cipherIn []byte
}

// newEncryptionGuardFixture mirrors the live mix: a prepaid Codex API key in the top tier
// and Codex OAuth accounts below it, under tier-locked affinity.
func newEncryptionGuardFixture(t *testing.T, cfg SessionAffinityConfig, withOAuthB bool) *encryptionGuardFixture {
	t.Helper()
	ctx := context.Background()
	fixture := &encryptionGuardFixture{
		t:        t,
		ctx:      ctx,
		manager:  NewManager(nil, nil, nil),
		model:    "encryption-guard-" + strings.ReplaceAll(strings.ToLower(t.Name()), "/", "-"),
		keyHigh:  "encryption-guard-key-" + t.Name(),
		oauthA:   "encryption-guard-oauth-a-" + t.Name(),
		oauthB:   "encryption-guard-oauth-b-" + t.Name(),
		cipherIn: []byte(`{"input":[{"type":"reasoning","summary":[],"encrypted_content":"` + testEncryptionGuardCiphertext() + `"},{"type":"message","role":"user","content":[{"type":"input_text","text":"next"}]}]}`),
	}
	cfg.Fallback = &RoundRobinSelector{}
	cfg.TTL = time.Hour
	affinity := NewSessionAffinitySelectorWithConfig(cfg)
	t.Cleanup(affinity.Stop)
	fixture.manager.SetSelector(affinity)
	fixture.manager.RegisterExecutor(schedulerTestExecutor{provider: "codex"})
	auths := []*Auth{
		{ID: fixture.keyHigh, Provider: "codex", Status: StatusActive, Attributes: map[string]string{"priority": "10", "api_key": "sk-test"}},
		{ID: fixture.oauthA, Provider: "codex", Status: StatusActive, Attributes: map[string]string{"priority": "0"}},
	}
	if withOAuthB {
		auths = append(auths, &Auth{ID: fixture.oauthB, Provider: "codex", Status: StatusActive, Attributes: map[string]string{"priority": "0"}})
	}
	for _, auth := range auths {
		if _, errRegister := fixture.manager.Register(WithSkipPersist(ctx), auth); errRegister != nil {
			t.Fatalf("Register(%s): %v", auth.ID, errRegister)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, "codex", []*registry.ModelInfo{{ID: fixture.model}})
		authID := auth.ID
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })
	}
	return fixture
}

func (f *encryptionGuardFixture) opts(session string, ciphertext bool) cliproxyexecutor.Options {
	headers := http.Header{}
	headers.Set("X-Session-ID", session)
	opts := cliproxyexecutor.Options{Headers: headers, Metadata: map[string]any{}}
	if ciphertext {
		opts.OriginalRequest = f.cipherIn
	} else {
		opts.OriginalRequest = []byte(`{"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}]}`)
	}
	return opts
}

func (f *encryptionGuardFixture) pick(label string, opts cliproxyexecutor.Options) (*Auth, error) {
	f.t.Helper()
	auth, _, errPick := f.manager.pickNext(f.ctx, "codex", f.model, opts, nil)
	return auth, errPick
}

func (f *encryptionGuardFixture) mustPick(label string, opts cliproxyexecutor.Options, want string) {
	f.t.Helper()
	auth, errPick := f.pick(label, opts)
	if errPick != nil {
		f.t.Fatalf("%s: pick: %v", label, errPick)
	}
	if auth == nil || auth.ID != want {
		got := "<nil>"
		if auth != nil {
			got = auth.ID
		}
		f.t.Fatalf("%s: picked %s, want %s", label, got, want)
	}
}

func (f *encryptionGuardFixture) overload(authID string, retryAfter time.Duration) {
	f.manager.MarkResult(f.ctx, Result{
		AuthID: authID, Provider: "codex", Model: f.model, Success: false, RetryAfter: &retryAfter,
		Error: &Error{HTTPStatus: http.StatusServiceUnavailable, Message: "server_is_overloaded"},
	})
}

func (f *encryptionGuardFixture) quota(authID string) {
	f.manager.MarkResult(f.ctx, Result{
		AuthID: authID, Provider: "codex", Model: f.model, Success: false,
		Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "usage_limit_reached"},
	})
}

func (f *encryptionGuardFixture) recover(authID string) {
	f.manager.MarkResult(f.ctx, Result{AuthID: authID, Provider: "codex", Model: f.model, Success: true})
}

// A session replaying OpenAI ciphertext that the bound API key minted must not move to
// a Codex OAuth account on a transient overload: OpenAI rejects the replay there on every
// later turn. It waits for its key, while a session without ciphertext still fails over.
func TestSessionAffinityEncryptionGuardHoldsTransientOverload(t *testing.T) {
	f := newEncryptionGuardFixture(t, SessionAffinityConfig{TierLocked: true}, false)

	f.mustPick("cold bind", f.opts("guarded", true), f.keyHigh)
	f.mustPick("cold bind plain", f.opts("plain", false), f.keyHigh)
	f.overload(f.keyHigh, 5*time.Minute)

	auth, errPick := f.pick("overloaded key", f.opts("guarded", true))
	if errPick == nil {
		t.Fatalf("overloaded key: picked %s, want a retryable hold", auth.ID)
	}
	var authErr *Error
	if !errors.As(errPick, &authErr) || authErr.Code != "session_auth_retry" || authErr.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("overloaded key: err = %v, want 503 session_auth_retry", errPick)
	}
	retryAfter := SafeResponseHeaders(errPick).Get("Retry-After")
	if retryAfter == "" || retryAfter == "0" {
		t.Fatalf("overloaded key: Retry-After = %q, want the key's remaining cooldown", retryAfter)
	}

	f.mustPick("plain session fails over", f.opts("plain", false), f.oauthA)

	f.recover(f.keyHigh)
	f.mustPick("binding kept after recovery", f.opts("guarded", true), f.keyHigh)
}

// Quota exhaustion is not transient, so even a ciphertext session fails over. Within the
// OAuth domain an overloaded account moves the session to another OAuth account, never to
// a higher-tier API key, and a recovered API key does not reclaim it.
func TestSessionAffinityEncryptionGuardStaysInDomain(t *testing.T) {
	f := newEncryptionGuardFixture(t, SessionAffinityConfig{TierLocked: true}, true)

	f.quota(f.keyHigh)
	f.mustPick("bind while key exhausted", f.opts("guarded", true), f.oauthA)
	f.recover(f.keyHigh)

	f.mustPick("tier reclaim skipped for ciphertext", f.opts("guarded", true), f.oauthA)

	f.overload(f.oauthA, 5*time.Minute)
	f.mustPick("same-domain failover", f.opts("guarded", true), f.oauthB)
	f.recover(f.oauthA)
	f.mustPick("rebound in domain", f.opts("guarded", true), f.oauthB)

	f.mustPick("plain session reclaimed by top tier", f.opts("guarded", false), f.keyHigh)

	f.quota(f.keyHigh)
	f.mustPick("quota-exhausted key fails over", f.opts("exhausted", true), f.oauthA)
}

func TestSessionAffinityEncryptionGuardDisabled(t *testing.T) {
	f := newEncryptionGuardFixture(t, SessionAffinityConfig{TierLocked: true, DisableEncryptionGuard: true}, false)

	f.mustPick("cold bind", f.opts("guarded", true), f.keyHigh)
	f.overload(f.keyHigh, 5*time.Minute)
	f.mustPick("guard off fails over", f.opts("guarded", true), f.oauthA)
}

func TestRequestReplaysOpenAICiphertext(t *testing.T) {
	cipher := testEncryptionGuardCiphertext()
	for _, tt := range []struct {
		name    string
		payload string
		want    bool
	}{
		{name: "reasoning item", payload: `{"input":[{"type":"reasoning","encrypted_content":"` + cipher + `"}]}`, want: true},
		{name: "agent message part", payload: `{"input":[{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":"` + cipher + `"}]}]}`, want: true},
		{name: "plain text part", payload: `{"input":[{"type":"agent_message","content":[{"type":"encrypted_content","encrypted_content":"do the task"}]}]}`, want: false},
		{name: "include list only", payload: `{"include":["reasoning.encrypted_content"],"input":[{"type":"message","role":"user","content":"hi"}]}`, want: false},
		{name: "claude signature", payload: `{"input":[{"type":"reasoning","encrypted_content":"CAQSqwUKEAgUGAI4AUIIdGhpbmtpbmc"}]}`, want: false},
		{name: "no input", payload: `{"messages":[]}`, want: false},
	} {
		if got := requestReplaysOpenAICiphertext([]byte(tt.payload)); got != tt.want {
			t.Errorf("%s: requestReplaysOpenAICiphertext = %v, want %v", tt.name, got, tt.want)
		}
	}
}

type encryptionGuardOverloadError struct{ retryAfter time.Duration }

func (e encryptionGuardOverloadError) Error() string {
	return `{"error":{"code":"server_is_overloaded"}}`
}
func (e encryptionGuardOverloadError) StatusCode() int { return http.StatusServiceUnavailable }
func (e encryptionGuardOverloadError) RetryAfter() *time.Duration {
	value := e.retryAfter
	return &value
}

// End to end: an overloaded bound API key returns a retryable 503 with the key's
// Retry-After to the client instead of replaying its ciphertext on an OAuth account.
func TestManagerExecuteEncryptionGuardReturnsRetryableOverload(t *testing.T) {
	f := newEncryptionGuardFixture(t, SessionAffinityConfig{TierLocked: true}, false)
	f.manager.SetRetryConfig(1, 0, 0)
	calls := map[string]int{}
	overloaded := false
	f.manager.RegisterExecutor(scriptedFailoverExecutor{
		provider: "codex",
		execute: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			calls[auth.ID]++
			if overloaded && auth.ID == f.keyHigh {
				return cliproxyexecutor.Response{}, encryptionGuardOverloadError{retryAfter: 5 * time.Minute}
			}
			return cliproxyexecutor.Response{Payload: []byte(auth.ID)}, nil
		},
	})
	req := cliproxyexecutor.Request{Model: f.model, Payload: f.cipherIn}

	resp, errExec := f.manager.Execute(f.ctx, []string{"codex"}, req, f.opts("e2e", true))
	if errExec != nil || string(resp.Payload) != f.keyHigh {
		t.Fatalf("cold Execute = %q (err=%v), want %s", resp.Payload, errExec, f.keyHigh)
	}

	overloaded = true
	_, errExec = f.manager.Execute(f.ctx, []string{"codex"}, req, f.opts("e2e", true))
	if errExec == nil || statusCodeFromError(errExec) != http.StatusServiceUnavailable {
		t.Fatalf("overloaded Execute err = %v, want 503", errExec)
	}
	if retryAfter := SafeResponseHeaders(errExec).Get("Retry-After"); retryAfter == "" || retryAfter == "0" {
		t.Fatalf("overloaded Execute Retry-After = %q, want the key's cooldown", retryAfter)
	}
	if calls[f.oauthA] != 0 {
		t.Fatalf("OAuth account called %d times, want 0: ciphertext must not cross domains", calls[f.oauthA])
	}

	overloaded = false
	f.recover(f.keyHigh)
	resp, errExec = f.manager.Execute(f.ctx, []string{"codex"}, req, f.opts("e2e", true))
	if errExec != nil || string(resp.Payload) != f.keyHigh {
		t.Fatalf("recovered Execute = %q (err=%v), want %s", resp.Payload, errExec, f.keyHigh)
	}
}
