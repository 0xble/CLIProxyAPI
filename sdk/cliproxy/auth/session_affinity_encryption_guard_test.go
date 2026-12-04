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
	provider string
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
	return newEncryptionGuardFixtureForProvider(t, "codex", cfg, withOAuthB)
}

func newEncryptionGuardFixtureForProvider(t *testing.T, provider string, cfg SessionAffinityConfig, withOAuthB bool) *encryptionGuardFixture {
	t.Helper()
	ctx := context.Background()
	fixture := &encryptionGuardFixture{
		t:        t,
		provider: provider,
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
	fixture.manager.RegisterExecutor(schedulerTestExecutor{provider: provider})
	auths := []*Auth{
		{ID: fixture.keyHigh, Provider: provider, Status: StatusActive, Attributes: map[string]string{"priority": "10", "api_key": "sk-test"}},
		{ID: fixture.oauthA, Provider: provider, Status: StatusActive, Attributes: map[string]string{"priority": "0"}},
	}
	if withOAuthB {
		auths = append(auths, &Auth{ID: fixture.oauthB, Provider: provider, Status: StatusActive, Attributes: map[string]string{"priority": "0"}})
	}
	for _, auth := range auths {
		if _, errRegister := fixture.manager.Register(WithSkipPersist(ctx), auth); errRegister != nil {
			t.Fatalf("Register(%s): %v", auth.ID, errRegister)
		}
		registry.GetGlobalRegistry().RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: fixture.model}})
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
	auth, _, errPick := f.manager.pickNext(f.ctx, f.provider, f.model, opts, nil)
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
		AuthID: authID, Provider: f.provider, Model: f.model, Success: false, RetryAfter: &retryAfter,
		Error: &Error{HTTPStatus: http.StatusServiceUnavailable, Message: "server_is_overloaded"},
	})
}

func (f *encryptionGuardFixture) quota(authID string) {
	f.manager.MarkResult(f.ctx, Result{
		AuthID: authID, Provider: f.provider, Model: f.model, Success: false,
		Error: &Error{HTTPStatus: http.StatusTooManyRequests, Message: "usage_limit_reached"},
	})
}

func (f *encryptionGuardFixture) recover(authID string) {
	f.manager.MarkResult(f.ctx, Result{AuthID: authID, Provider: f.provider, Model: f.model, Success: true})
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

func (f *encryptionGuardFixture) childOpts(session, parent string) cliproxyexecutor.Options {
	opts := f.opts(session, true)
	opts.Headers.Set("X-Parent-Session-ID", parent)
	return opts
}

func (f *encryptionGuardFixture) otherOAuth(authID string) string {
	if authID == f.oauthA {
		return f.oauthB
	}
	return f.oauthA
}

func assertSessionAffinityErrorCode(t *testing.T, label string, errPick error, code string, status int) {
	t.Helper()
	var authErr *Error
	if !errors.As(errPick, &authErr) || authErr.Code != code || authErr.HTTPStatus != status {
		t.Fatalf("%s: err = %v, want %d %s", label, errPick, status, code)
	}
}

// A subagent inherits its parent's binding through the fallback-ID branch. Under tier
// lock it keeps an OAuth parent's credential below a recovered API key, moves only to
// another OAuth account when the parent's is overloaded, and waits once all are.
func TestSessionAffinityEncryptionGuardFallbackBinding(t *testing.T) {
	f := newEncryptionGuardFixture(t, SessionAffinityConfig{TierLocked: true}, true)

	f.quota(f.keyHigh)
	parentAuth, errPick := f.pick("parent cold bind", f.opts("parent", true))
	if errPick != nil || parentAuth == nil || parentAuth.ID == f.keyHigh {
		t.Fatalf("parent cold bind = %v (err=%v), want an OAuth account", parentAuth, errPick)
	}
	f.recover(f.keyHigh)

	f.mustPick("child inherits lower-tier parent", f.childOpts("child-1", "parent"), parentAuth.ID)

	f.overload(parentAuth.ID, 5*time.Minute)
	other := f.otherOAuth(parentAuth.ID)
	f.mustPick("child moves within OAuth", f.childOpts("child-2", "parent"), other)

	f.overload(other, 5*time.Minute)
	_, errPick = f.pick("child waits for the OAuth domain", f.childOpts("child-3", "parent"))
	assertSessionAffinityErrorCode(t, "child waits for the OAuth domain", errPick, "session_auth_retry", http.StatusServiceUnavailable)
}

// The guard is Codex-only: another provider with a ciphertext-shaped payload fails over.
func TestSessionAffinityEncryptionGuardIgnoresOtherProviders(t *testing.T) {
	f := newEncryptionGuardFixtureForProvider(t, "encryption-guard-other", SessionAffinityConfig{TierLocked: true}, false)

	f.mustPick("cold bind", f.opts("guarded", true), f.keyHigh)
	f.overload(f.keyHigh, 5*time.Minute)
	f.mustPick("non-Codex provider fails over", f.opts("guarded", true), f.oauthA)
}

// An explicit never policy refuses before the guard runs, for quota and transient
// failures alike, so the guard never turns a never refusal into a failover.
func TestSessionAffinityEncryptionGuardPerModelNeverRefusesFirst(t *testing.T) {
	model := "encryption-guard-testsessionaffinityencryptionguardpermodelneverrefusesfirst"
	f := newEncryptionGuardFixture(t, SessionAffinityConfig{RebindOnModels: []string{model}}, true)
	if f.model != model {
		t.Fatalf("fixture model = %q, want %q", f.model, model)
	}

	f.mustPick("cold bind", f.opts("guarded", true), f.keyHigh)
	f.overload(f.keyHigh, 5*time.Minute)
	_, errPick := f.pick("transient under never", f.opts("guarded", true))
	assertSessionAffinityErrorCode(t, "transient under never", errPick, "session_auth_retry", http.StatusServiceUnavailable)

	f.quota(f.keyHigh)
	_, errPick = f.pick("quota under never", f.opts("guarded", true))
	assertSessionAffinityErrorCode(t, "quota under never", errPick, "session_auth_unavailable", http.StatusTooManyRequests)
}

// Under rebind-on quota a transient failure moves the request within the domain but
// leaves the session bound, so it returns to its credential once that recovers.
func TestSessionAffinityEncryptionGuardRebindOnQuotaKeepsBinding(t *testing.T) {
	f := newEncryptionGuardFixture(t, SessionAffinityConfig{RebindOn: SessionAffinityRebindOnQuota}, true)

	f.quota(f.keyHigh)
	bound, errPick := f.pick("cold bind", f.opts("guarded", true))
	if errPick != nil || bound == nil || bound.ID == f.keyHigh {
		t.Fatalf("cold bind = %v (err=%v), want an OAuth account", bound, errPick)
	}
	f.recover(f.keyHigh)

	f.overload(bound.ID, 5*time.Minute)
	f.mustPick("transient moves within OAuth", f.opts("guarded", true), f.otherOAuth(bound.ID))
	f.recover(bound.ID)
	f.mustPick("binding kept on original", f.opts("guarded", true), bound.ID)
}

// A credential that refuses to decrypt the replay is in the wrong encryption domain, so
// the guard releases the binding instead of keeping the session there.
func TestSessionAffinityEncryptionGuardReleasesOnDecryptionRejection(t *testing.T) {
	f := newEncryptionGuardFixture(t, SessionAffinityConfig{TierLocked: true}, false)

	f.quota(f.keyHigh)
	f.mustPick("bind while key exhausted", f.opts("guarded", true), f.oauthA)
	f.recover(f.keyHigh)
	f.mustPick("guard keeps lower-tier binding", f.opts("guarded", true), f.oauthA)

	f.manager.MarkResult(f.ctx, Result{
		AuthID: f.oauthA, Provider: "codex", Model: f.model, Success: false,
		Error:   &Error{HTTPStatus: http.StatusBadRequest, Message: `{"error":{"code":"thinking_signature_invalid","message":"The encrypted content for item amsg_1 could not be verified."}}`},
		Options: f.opts("guarded", true),
	})
	f.mustPick("released binding cold-binds the top tier", f.opts("guarded", true), f.keyHigh)
}

// The stream path holds the same way as Execute.
func TestManagerExecuteStreamEncryptionGuardReturnsRetryableOverload(t *testing.T) {
	f := newEncryptionGuardFixture(t, SessionAffinityConfig{TierLocked: true}, false)
	f.manager.SetRetryConfig(1, 0, 0)
	calls := map[string]int{}
	overloaded := false
	f.manager.RegisterExecutor(scriptedFailoverExecutor{
		provider: "codex",
		stream: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			calls[auth.ID]++
			if overloaded && auth.ID == f.keyHigh {
				return nil, encryptionGuardOverloadError{retryAfter: 5 * time.Minute}
			}
			ch := make(chan cliproxyexecutor.StreamChunk, 1)
			ch <- cliproxyexecutor.StreamChunk{Payload: []byte(auth.ID)}
			close(ch)
			return &cliproxyexecutor.StreamResult{Chunks: ch}, nil
		},
	})
	req := cliproxyexecutor.Request{Model: f.model, Payload: f.cipherIn}
	drain := func(result *cliproxyexecutor.StreamResult) string {
		var payload []byte
		for chunk := range result.Chunks {
			payload = append(payload, chunk.Payload...)
		}
		return string(payload)
	}

	result, errStream := f.manager.ExecuteStream(f.ctx, []string{"codex"}, req, f.opts("stream", true))
	if errStream != nil {
		t.Fatalf("cold ExecuteStream err = %v", errStream)
	}
	if got := drain(result); got != f.keyHigh {
		t.Fatalf("cold ExecuteStream = %q, want %s", got, f.keyHigh)
	}

	overloaded = true
	_, errStream = f.manager.ExecuteStream(f.ctx, []string{"codex"}, req, f.opts("stream", true))
	if errStream == nil || statusCodeFromError(errStream) != http.StatusServiceUnavailable {
		t.Fatalf("overloaded ExecuteStream err = %v, want 503", errStream)
	}
	if retryAfter := SafeResponseHeaders(errStream).Get("Retry-After"); retryAfter == "" || retryAfter == "0" {
		t.Fatalf("overloaded ExecuteStream Retry-After = %q, want the key's cooldown", retryAfter)
	}
	if calls[f.oauthA] != 0 {
		t.Fatalf("OAuth account called %d times, want 0", calls[f.oauthA])
	}
}
