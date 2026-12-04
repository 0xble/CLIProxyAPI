package cliproxy

import (
	"strings"
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

func TestTierLockedRoutingWarnsWhenRebindOnModelsIsIgnored(t *testing.T) {
	hook := logtest.NewGlobal()
	defer hook.Reset()
	warnings := func(routing internalconfig.RoutingConfig) int {
		hook.Reset()
		normalizedRoutingRuntimeState(&internalconfig.Config{Routing: routing})
		count := 0
		for _, entry := range hook.AllEntries() {
			if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "session-affinity-rebind-on-models is ignored") {
				count++
			}
		}
		return count
	}
	models := []string{"claude-opus-4-1", "gemini-3-pro"}
	if got := warnings(internalconfig.RoutingConfig{SessionAffinity: true, SessionAffinityTierLocked: true, SessionAffinityRebindOnModels: models}); got != 1 {
		t.Fatalf("tier-locked with rebind-on-models: warnings = %d, want 1", got)
	}
	if got := warnings(internalconfig.RoutingConfig{SessionAffinity: true, SessionAffinityTierLocked: true}); got != 0 {
		t.Fatalf("tier-locked without rebind-on-models: warnings = %d, want 0", got)
	}
	if got := warnings(internalconfig.RoutingConfig{SessionAffinity: true, SessionAffinityRebindOnModels: models}); got != 0 {
		t.Fatalf("rebind-on-models without tier lock: warnings = %d, want 0", got)
	}
}
