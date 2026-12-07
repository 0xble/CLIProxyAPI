package executor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func enableCodexCreditGuardForSend(t *testing.T) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Codex.CreditGuard = config.CodexCreditGuardConfig{Enabled: true}
	manager := cliproxyauth.NewManager(nil, nil, nil)
	manager.SetConfig(cfg)
	t.Cleanup(func() { manager.SetConfig(nil) })
}

func creditHoldingCodexAuth(baseURL string) *cliproxyauth.Auth {
	auth := codexOAuthTestAuth(baseURL)
	auth.ID = "credits"
	auth.Metadata["email"] = "credits@example.com"
	auth.Quota.ObservedAt = time.Now()
	auth.Quota.Signals = map[string]string{"X-Codex-Credits-Has-Credits": "True", "X-Codex-Primary-Used-Percent": "100"}
	return auth
}

type forcePriorityHooks struct{ *interactionsTranslateHooks }

func (forcePriorityHooks) NormalizeRequest(_ context.Context, _, to sdktranslator.Format, _ string, body []byte, _ bool) []byte {
	if to != sdktranslator.FormatCodex {
		return body
	}
	updated, errSet := ojson.SetBytes(body, "service_tier", "priority")
	if errSet != nil {
		return body
	}
	return updated
}

// A speed tier added after selection, by a payload override or a request
// normalizer plugin, must not reach an account that would bill credits.
func TestCodexCreditGuardRefusesSpeedTierAddedAfterSelection(t *testing.T) {
	enableCodexCreditGuardForSend(t)
	override := &config.Config{Payload: config.PayloadConfig{Override: []config.PayloadRule{{
		Models: []config.PayloadModelRule{{Name: "gpt-*", Protocol: "codex"}},
		Params: map[string]any{"service_tier": "priority"},
	}}}}
	cases := []struct {
		name  string
		cfg   *config.Config
		hooks sdktranslator.PluginHooks
	}{
		{name: "payload override", cfg: override},
		{name: "request normalizer plugin", cfg: &config.Config{}, hooks: forcePriorityHooks{&interactionsTranslateHooks{}}},
	}
	for _, tc := range cases {
		for _, stream := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: " execute", true: " stream"}[stream], func(t *testing.T) {
				if tc.hooks != nil {
					sdktranslator.SetPluginHooks(tc.hooks)
					t.Cleanup(func() { sdktranslator.SetPluginHooks(nil) })
				}
				var captured capturedCodexRequest
				server := newCodexRoutingHintServer(t, &captured)
				defer server.Close()
				executor := NewCodexExecutor(tc.cfg)
				req := cliproxyexecutor.Request{Model: "gpt-5.5", Payload: []byte(`{"model":"gpt-5.5","messages":[{"role":"user","content":"hi"}]}`)}
				opts := cliproxyexecutor.Options{
					SourceFormat: sdktranslator.FormatOpenAI,
					Stream:       stream,
					Metadata:     map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "auto"},
				}
				var err error
				if stream {
					_, err = executor.ExecuteStream(context.Background(), creditHoldingCodexAuth(server.URL), req, opts)
				} else {
					_, err = executor.Execute(context.Background(), creditHoldingCodexAuth(server.URL), req, opts)
				}
				var coded interface{ ErrorCode() string }
				if !errors.As(err, &coded) || coded.ErrorCode() != cliproxyauth.ErrorCodeCodexSpeedTierUnavailable {
					t.Fatalf("error = %v, want %s", err, cliproxyauth.ErrorCodeCodexSpeedTierUnavailable)
				}
				if captured.path != "" {
					t.Fatalf("upstream received %s, want no send", captured.path)
				}
			})
		}
	}
}

// Interactions generation_config.service_tier is translated into the upstream
// tier; the send check refuses it on a credit-holding account even when the
// selection metadata reads auto.
func TestCodexCreditGuardRefusesInteractionsTierOnCreditAccount(t *testing.T) {
	enableCodexCreditGuardForSend(t)
	var captured capturedCodexRequest
	server := newCodexRoutingHintServer(t, &captured)
	defer server.Close()
	executor := NewCodexExecutor(&config.Config{})
	payload := []byte(`{"model":"gpt-5.5","input":"hi","generation_config":{"service_tier":"priority"}}`)
	req := cliproxyexecutor.Request{Model: "gpt-5.5", Payload: payload}
	opts := cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FormatInteractions,
		Stream:       true,
		Metadata:     map[string]any{cliproxyexecutor.ServiceTierMetadataKey: "auto"},
	}
	_, err := executor.ExecuteStream(context.Background(), creditHoldingCodexAuth(server.URL), req, opts)
	var coded interface{ ErrorCode() string }
	if !errors.As(err, &coded) || coded.ErrorCode() != cliproxyauth.ErrorCodeCodexSpeedTierUnavailable {
		t.Fatalf("error = %v, want %s", err, cliproxyauth.ErrorCodeCodexSpeedTierUnavailable)
	}
	if captured.path != "" {
		t.Fatalf("upstream received %s, want no send", captured.path)
	}
}
