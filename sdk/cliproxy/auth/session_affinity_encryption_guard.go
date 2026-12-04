package auth

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/signature"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// OpenAI encrypts replayed Responses items (reasoning, multi-agent messages) with a key
// shared by all Codex OAuth accounts but not by API keys, and API keys of different
// organizations do not share one either. A session whose request replays such ciphertext
// can therefore only move between credentials of the same encryption domain; any other
// move fails upstream with "encrypted content could not be verified" on every later turn.

const codexOAuthEncryptionDomain = "codex-oauth"

type sessionAffinityCandidateSnapshotsKey struct{}

// withSessionAffinityCandidateSnapshots exposes every eligible candidate, including
// unavailable ones, so a prevalidated Pick can still inspect its bound credential.
func withSessionAffinityCandidateSnapshots(ctx context.Context, auths []*Auth) context.Context {
	if len(auths) == 0 {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, sessionAffinityCandidateSnapshotsKey{}, auths)
}

func sessionAffinityCandidateSnapshot(ctx context.Context, auths []*Auth, authID string) *Auth {
	if authID == "" {
		return nil
	}
	for _, candidate := range auths {
		if candidate != nil && candidate.ID == authID {
			return candidate
		}
	}
	if ctx == nil {
		return nil
	}
	snapshots, _ := ctx.Value(sessionAffinityCandidateSnapshotsKey{}).([]*Auth)
	for _, candidate := range snapshots {
		if candidate != nil && candidate.ID == authID {
			return candidate
		}
	}
	return nil
}

// codexEncryptionDomain groups Codex credentials that can read each other's encrypted
// replay items: all OAuth accounts share one domain and each API key is its own.
func codexEncryptionDomain(auth *Auth) (string, bool) {
	if auth == nil || !strings.EqualFold(strings.TrimSpace(executorKeyFromAuth(auth)), "codex") {
		return "", false
	}
	if auth.AuthKind() == AuthKindAPIKey {
		return "codex-api-key:" + auth.ID, true
	}
	return codexOAuthEncryptionDomain, true
}

// requestReplaysOpenAICiphertext reports whether a Responses request replays an
// OpenAI-encrypted item, either as an item-level encrypted_content (reasoning,
// compaction) or as an encrypted_content content part (multi-agent messages).
func requestReplaysOpenAICiphertext(payload []byte) bool {
	if !mayReplayEncryptedContent(payload) {
		return false
	}
	input := ojson.GetBytesNoCopy(payload, "input")
	if !input.IsArray() {
		return false
	}
	found := false
	input.ForEach(func(_, item ojson.Result) bool {
		if isOpenAICiphertext(item.Get("encrypted_content")) {
			found = true
			return false
		}
		item.Get("content").ForEach(func(_, part ojson.Result) bool {
			if isOpenAICiphertext(part.Get("encrypted_content")) {
				found = true
				return false
			}
			return true
		})
		return !found
	})
	return found
}

// mayReplayEncryptedContent is the cheap prefilter for requestReplaysOpenAICiphertext. The
// quoted key never matches an include list entry such as "reasoning.encrypted_content".
func mayReplayEncryptedContent(payload []byte) bool {
	return bytes.Contains(payload, []byte(`"encrypted_content"`))
}

// encryptionGuardMayApply reports whether a pick can need the guard, so the conductor
// only tracks unavailable candidates for Codex requests that replay encrypted content.
func (s *SessionAffinitySelector) encryptionGuardMayApply(includesCodex bool, originalRequest []byte) bool {
	return s != nil && s.encryptionGuard && includesCodex && mayReplayEncryptedContent(originalRequest)
}

// isEncryptedContentRejection reports an upstream refusal to decrypt replayed content.
// Such a binding is already in the wrong encryption domain, so keeping it cannot help.
func isEncryptedContentRejection(err *Error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Code + " " + err.Message)
	return strings.Contains(text, "thinking_signature_invalid") ||
		strings.Contains(text, "invalid_encrypted_content") ||
		strings.Contains(text, "could not be decrypted") ||
		strings.Contains(text, "encrypted content for item")
}

// keepsBindingOnGuardedMove reports whether an in-domain move should leave the session
// bound to its original credential, as rebind-on quota and never do for transient failures.
func (s *SessionAffinitySelector) keepsBindingOnGuardedMove(ctx context.Context, auths []*Auth, model string, opts cliproxyexecutor.Options, boundAuthID, selectedAuthID string, now time.Time) bool {
	return selectedAuthID != boundAuthID && s.shouldPreserveBindingWhenUnavailable(ctx, auths, model, opts, boundAuthID, now)
}

func isOpenAICiphertext(value ojson.Result) bool {
	return value.Type == ojson.String && signature.IsValidGPTReasoningSignature(value.String())
}

// encryptionGuardedBinding returns the bound credential and its encryption domain when
// moving this request off that credential must stay inside the domain.
func (s *SessionAffinitySelector) encryptionGuardedBinding(ctx context.Context, opts cliproxyexecutor.Options, auths []*Auth, boundAuthID string) (*Auth, string, bool) {
	if s == nil || !s.encryptionGuard || boundAuthID == "" {
		return nil, "", false
	}
	bound := sessionAffinityCandidateSnapshot(ctx, auths, boundAuthID)
	domain, ok := codexEncryptionDomain(bound)
	if !ok || !requestReplaysOpenAICiphertext(opts.OriginalRequest) {
		return nil, "", false
	}
	return bound, domain, true
}

// pickWithinEncryptionDomain keeps an encrypted-replay request inside its bound
// credential's encryption domain. It reuses the bound credential when it is available in
// any tier, otherwise picks another credential of the same domain. When the domain has no
// available credential and the bound one is only transiently unavailable, it returns a
// retryable error instead of letting the session cross domains. guarded is false when the
// guard does not apply, so the caller keeps its normal failover.
func (s *SessionAffinitySelector) pickWithinEncryptionDomain(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths, available []*Auth, boundAuthID string, now time.Time, reservation **weightedReservation) (selected *Auth, guarded bool, errGuard error) {
	bound, domain, ok := s.encryptionGuardedBinding(ctx, opts, auths, boundAuthID)
	if !ok {
		return nil, false, nil
	}
	sameDomain := make([]*Auth, 0, len(available))
	for _, candidate := range available {
		if candidate == nil {
			continue
		}
		if candidate.ID == boundAuthID {
			selected, errPick := s.pickWithAffinityReservation(ctx, provider, model, opts, available, candidate, reservation)
			return selected, true, errPick
		}
		if candidateDomain, okDomain := codexEncryptionDomain(candidate); okDomain && candidateDomain == domain {
			sameDomain = append(sameDomain, candidate)
		}
	}
	if len(sameDomain) > 0 {
		selected, errPick := s.pickWithAffinityReservation(ctx, provider, model, opts, highestPriorityAuths(sameDomain), nil, reservation)
		return selected, true, errPick
	}
	if !s.boundAuthTransientlyUnavailable(ctx, auths, model, opts, boundAuthID, now) {
		return nil, false, nil
	}
	return nil, true, encryptionDomainRetryError(bound, model, now)
}

func encryptionDomainRetryError(bound *Auth, model string, now time.Time) error {
	base := &Error{
		Code:       "session_auth_retry",
		Message:    "bound session credential is transiently unavailable and the request replays encrypted content no other available credential can read",
		Retryable:  true,
		HTTPStatus: http.StatusServiceUnavailable,
	}
	if blocked, _, next := isAuthBlockedForModel(bound, model, now); blocked && next.After(now) {
		return &trustedRetryAfterError{cause: base, deadline: next}
	}
	return base
}
