package cliproxy

import (
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestRoutingRuntimeStateEncryptionGuardDefaultsOn(t *testing.T) {
	on := normalizedRoutingRuntimeState(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{SessionAffinity: true, SessionAffinityTierLocked: true},
	})
	if !on.sessionAffinityEncryption {
		t.Fatal("session-affinity-encryption-guard must default to on")
	}

	disabled := false
	off := normalizedRoutingRuntimeState(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{SessionAffinity: true, SessionAffinityTierLocked: true, SessionAffinityEncryptionGuard: &disabled},
	})
	if off.sessionAffinityEncryption {
		t.Fatal("session-affinity-encryption-guard: false was not carried into routing state")
	}
	if off.equal(on) {
		t.Fatal("toggling the encryption guard must recreate the selector")
	}
}
