package auth

import (
	"context"
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestLookupAPIKeyUpstreamModel(t *testing.T) {
	cfg := &internalconfig.Config{
		GeminiKey: []internalconfig.GeminiKey{
			{
				APIKey:  "k",
				BaseURL: "https://example.com",
				Models: []internalconfig.GeminiModel{
					{Name: "gemini-2.5-pro-exp-03-25", Alias: "g25p"},
					{Name: "gemini-2.5-flash(low)", Alias: "g25f"},
				},
			},
		},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)

	ctx := context.Background()
	_, _ = mgr.Register(ctx, &Auth{ID: "a1", Provider: "gemini", Attributes: map[string]string{"api_key": "k", "base_url": "https://example.com"}})

	tests := []struct {
		name   string
		authID string
		input  string
		want   string
	}{
		// Fast path + suffix preservation
		{"alias with suffix", "a1", "g25p(8192)", "gemini-2.5-pro-exp-03-25(8192)"},
		{"alias without suffix", "a1", "g25p", "gemini-2.5-pro-exp-03-25"},

		// Config suffix takes priority
		{"config suffix priority", "a1", "g25f(high)", "gemini-2.5-flash(low)"},
		{"config suffix no user suffix", "a1", "g25f", "gemini-2.5-flash(low)"},

		// Case insensitive
		{"uppercase alias", "a1", "G25P", "gemini-2.5-pro-exp-03-25"},
		{"mixed case with suffix", "a1", "G25p(4096)", "gemini-2.5-pro-exp-03-25(4096)"},

		// Direct name lookup
		{"upstream name direct", "a1", "gemini-2.5-pro-exp-03-25", "gemini-2.5-pro-exp-03-25"},
		{"upstream name with suffix", "a1", "gemini-2.5-pro-exp-03-25(8192)", "gemini-2.5-pro-exp-03-25(8192)"},

		// Cache miss scenarios
		{"non-existent auth", "non-existent", "g25p", ""},
		{"unknown alias", "a1", "unknown-alias", ""},
		{"empty auth ID", "", "g25p", ""},
		{"empty model", "a1", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolved := mgr.lookupAPIKeyUpstreamModel(tt.authID, tt.input)
			if resolved != tt.want {
				t.Errorf("lookupAPIKeyUpstreamModel(%q, %q) = %q, want %q", tt.authID, tt.input, resolved, tt.want)
			}
		})
	}
}

func TestLookupAPIKeyUpstreamModel_InteractionsKey(t *testing.T) {
	cfg := &internalconfig.Config{
		InteractionsKey: []internalconfig.GeminiKey{{
			APIKey:  "interactions-key",
			BaseURL: "https://interactions.example.com",
			Models:  []internalconfig.GeminiModel{{Name: "gemini-2.5-flash", Alias: "native-flash"}},
		}},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)

	ctx := context.Background()
	_, _ = mgr.Register(ctx, &Auth{ID: "interactions-auth", Provider: "gemini-interactions", Attributes: map[string]string{"api_key": "interactions-key", "base_url": "https://interactions.example.com"}})

	resolved := mgr.lookupAPIKeyUpstreamModel("interactions-auth", "native-flash")
	if resolved != "gemini-2.5-flash" {
		t.Fatalf("lookupAPIKeyUpstreamModel() = %q, want gemini-2.5-flash", resolved)
	}
}

func TestAPIKeyModelAlias_ConfigHotReload(t *testing.T) {
	cfg := &internalconfig.Config{
		GeminiKey: []internalconfig.GeminiKey{
			{
				APIKey: "k",
				Models: []internalconfig.GeminiModel{{Name: "gemini-2.5-pro-exp-03-25", Alias: "g25p"}},
			},
		},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)

	ctx := context.Background()
	_, _ = mgr.Register(ctx, &Auth{ID: "a1", Provider: "gemini", Attributes: map[string]string{"api_key": "k"}})

	// Initial alias
	if resolved := mgr.lookupAPIKeyUpstreamModel("a1", "g25p"); resolved != "gemini-2.5-pro-exp-03-25" {
		t.Fatalf("before reload: got %q, want %q", resolved, "gemini-2.5-pro-exp-03-25")
	}

	// Hot reload with new alias
	mgr.SetConfig(&internalconfig.Config{
		GeminiKey: []internalconfig.GeminiKey{
			{
				APIKey: "k",
				Models: []internalconfig.GeminiModel{{Name: "gemini-2.5-flash", Alias: "g25p"}},
			},
		},
	})

	// New alias should take effect
	if resolved := mgr.lookupAPIKeyUpstreamModel("a1", "g25p"); resolved != "gemini-2.5-flash" {
		t.Fatalf("after reload: got %q, want %q", resolved, "gemini-2.5-flash")
	}
}

func TestAPIKeyModelAlias_MultipleProviders(t *testing.T) {
	cfg := &internalconfig.Config{
		GeminiKey: []internalconfig.GeminiKey{{APIKey: "gemini-key", Models: []internalconfig.GeminiModel{{Name: "gemini-2.5-pro", Alias: "gp"}}}},
		ClaudeKey: []internalconfig.ClaudeKey{{APIKey: "claude-key", Models: []internalconfig.ClaudeModel{{Name: "claude-sonnet-4", Alias: "cs4"}}}},
		CodexKey:  []internalconfig.CodexKey{{APIKey: "codex-key", Models: []internalconfig.CodexModel{{Name: "o3", Alias: "o"}}}},
		XAIKey:    []internalconfig.XAIKey{{APIKey: "xai-key", Models: []internalconfig.XAIModel{{Name: "grok-4.5", Alias: "grok-latest"}}}},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)

	ctx := context.Background()
	_, _ = mgr.Register(ctx, &Auth{ID: "gemini-auth", Provider: "gemini", Attributes: map[string]string{"api_key": "gemini-key"}})
	_, _ = mgr.Register(ctx, &Auth{ID: "claude-auth", Provider: "claude", Attributes: map[string]string{"api_key": "claude-key"}})
	_, _ = mgr.Register(ctx, &Auth{ID: "codex-auth", Provider: "codex", Attributes: map[string]string{"api_key": "codex-key"}})
	_, _ = mgr.Register(ctx, &Auth{ID: "xai-auth", Provider: "xai", Attributes: map[string]string{"api_key": "xai-key"}})

	tests := []struct {
		authID, input, want string
	}{
		{"gemini-auth", "gp", "gemini-2.5-pro"},
		{"claude-auth", "cs4", "claude-sonnet-4"},
		{"codex-auth", "o", "o3"},
		{"xai-auth", "grok-latest", "grok-4.5"},
	}

	for _, tt := range tests {
		if resolved := mgr.lookupAPIKeyUpstreamModel(tt.authID, tt.input); resolved != tt.want {
			t.Errorf("lookupAPIKeyUpstreamModel(%q, %q) = %q, want %q", tt.authID, tt.input, resolved, tt.want)
		}
	}
}

func TestApplyAPIKeyModelAlias(t *testing.T) {
	cfg := &internalconfig.Config{
		GeminiKey: []internalconfig.GeminiKey{
			{APIKey: "k", Models: []internalconfig.GeminiModel{{Name: "gemini-2.5-pro-exp-03-25", Alias: "g25p"}}},
		},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)

	ctx := context.Background()
	apiKeyAuth := &Auth{ID: "a1", Provider: "gemini", Attributes: map[string]string{"api_key": "k"}}
	oauthAuth := &Auth{ID: "oauth-auth", Provider: "claude", Attributes: map[string]string{"auth_kind": "oauth"}}
	_, _ = mgr.Register(ctx, apiKeyAuth)

	tests := []struct {
		name       string
		auth       *Auth
		inputModel string
		wantModel  string
	}{
		{
			name:       "api_key auth with alias",
			auth:       apiKeyAuth,
			inputModel: "g25p(8192)",
			wantModel:  "gemini-2.5-pro-exp-03-25(8192)",
		},
		{
			name:       "oauth auth passthrough",
			auth:       oauthAuth,
			inputModel: "some-model",
			wantModel:  "some-model",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolvedModel := mgr.applyAPIKeyModelAlias(tt.auth, tt.inputModel)

			if resolvedModel != tt.wantModel {
				t.Errorf("model = %q, want %q", resolvedModel, tt.wantModel)
			}
		})
	}
}

func TestResolveAPIKeyModelAliasWithResult_ForceMapping(t *testing.T) {
	cfg := &internalconfig.Config{
		ClaudeKey: []internalconfig.ClaudeKey{{
			APIKey: "claude-key",
			Models: []internalconfig.ClaudeModel{{
				Name:         "glm-5.2",
				Alias:        "claude-sonnet-latest",
				ForceMapping: true,
			}},
		}},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)

	ctx := context.Background()
	auth := &Auth{ID: "claude-auth", Provider: "claude", Attributes: map[string]string{"api_key": "claude-key"}}
	if _, err := mgr.Register(ctx, auth); err != nil {
		t.Fatalf("register auth: %v", err)
	}

	result := mgr.resolveAPIKeyModelAliasWithResult(auth, "claude-sonnet-latest")
	if result.UpstreamModel != "glm-5.2" || !result.ForceMapping || result.OriginalAlias != "claude-sonnet-latest" {
		t.Fatalf("resolveAPIKeyModelAliasWithResult() = %+v, want upstream glm-5.2 with force mapping", result)
	}

	noRewrite := mgr.resolveAPIKeyModelAliasWithResult(auth, "glm-5.2")
	if noRewrite.UpstreamModel != "glm-5.2" || noRewrite.ForceMapping || noRewrite.OriginalAlias != "" {
		t.Fatalf("resolveAPIKeyModelAliasWithResult() direct upstream = %+v, want passthrough without rewrite", noRewrite)
	}
}

func TestResolveAPIKeyModelAliasWithResult_SameBasePreservesSuffix(t *testing.T) {
	cfg := &internalconfig.Config{
		GeminiKey: []internalconfig.GeminiKey{{
			APIKey: "k",
			Models: []internalconfig.GeminiModel{{
				Name:         "gemini-2.5-pro",
				Alias:        "gemini-2.5-pro(8192)",
				ForceMapping: true,
			}},
		}},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)

	ctx := context.Background()
	auth := &Auth{ID: "gemini-auth", Provider: "gemini", Attributes: map[string]string{"api_key": "k"}}
	if _, err := mgr.Register(ctx, auth); err != nil {
		t.Fatalf("register auth: %v", err)
	}

	result := mgr.resolveAPIKeyModelAliasWithResult(auth, "gemini-2.5-pro(8192)")
	if result.UpstreamModel != "gemini-2.5-pro(8192)" || !result.ForceMapping || result.OriginalAlias != "gemini-2.5-pro(8192)" {
		t.Fatalf("resolveAPIKeyModelAliasWithResult() = %+v, want same-base suffix preserved", result)
	}
}

func TestResolveAPIKeyModelAliasWithResult_ForceMappingUsesConfigAliasNotRequestSuffix(t *testing.T) {
	cfg := &internalconfig.Config{
		CodexKey: []internalconfig.CodexKey{{
			APIKey: "codex-key",
			Models: []internalconfig.CodexModel{{
				Name:         "gpt-5.5",
				Alias:        "claude-sonnet-4-5",
				ForceMapping: true,
			}},
		}},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)

	ctx := context.Background()
	auth := &Auth{ID: "codex-auth", Provider: "codex", Attributes: map[string]string{"api_key": "codex-key"}}
	if _, err := mgr.Register(ctx, auth); err != nil {
		t.Fatalf("register auth: %v", err)
	}

	result := mgr.resolveAPIKeyModelAliasWithResult(auth, "claude-sonnet-4-5(high)")
	if result.UpstreamModel != "gpt-5.5(high)" {
		t.Fatalf("upstream = %q want gpt-5.5(high)", result.UpstreamModel)
	}
	if result.OriginalAlias != "claude-sonnet-4-5" {
		t.Fatalf("OriginalAlias = %q want claude-sonnet-4-5", result.OriginalAlias)
	}
}

func TestLookupAPIKeyUpstreamModel_MetaKey(t *testing.T) {
	cfg := &internalconfig.Config{
		MetaKey: []internalconfig.MetaKey{
			{
				APIKey:  "meta-key",
				BaseURL: "https://api.meta.ai/v1",
				Models: []internalconfig.CodexModel{
					{Name: "muse-spark-1.3", Alias: "muse-latest"},
				},
			},
		},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)

	ctx := context.Background()
	auth := &Auth{
		ID:       "meta-auth-1",
		Provider: "meta",
		Attributes: map[string]string{
			"api_key":   "meta-key",
			"base_url":  "https://api.meta.ai/v1",
			"auth_kind": "apikey",
		},
	}
	if _, err := mgr.Register(ctx, auth); err != nil {
		t.Fatalf("register auth: %v", err)
	}

	// 1. Fast path: lookup per-auth mapping table compiled during register.
	resolved := mgr.lookupAPIKeyUpstreamModel("meta-auth-1", "muse-latest")
	if resolved != "muse-spark-1.3" {
		t.Fatalf("lookupAPIKeyUpstreamModel() = %q, want muse-spark-1.3", resolved)
	}

	// 2. Slow path: directly call mgr.applyAPIKeyModelAliasWithRouting with an empty alias table to exercise config resolution fallback.
	slowRouting := &apiKeyModelRoutingSnapshot{
		config:  cfg,
		aliases: make(apiKeyModelAliasTable),
	}
	slowResolved := mgr.applyAPIKeyModelAliasWithRouting(slowRouting, auth, "muse-latest")
	if slowResolved != "muse-spark-1.3" {
		t.Fatalf("applyAPIKeyModelAliasWithRouting(slow) = %q, want muse-spark-1.3", slowResolved)
	}

	// 3. Model alias result with force mapping / alias metadata
	aliasResult := mgr.resolveAPIKeyModelAliasWithResult(auth, "muse-latest")
	if aliasResult.UpstreamModel != "muse-spark-1.3" {
		t.Fatalf("resolveAPIKeyModelAliasWithResult() upstream = %q, want muse-spark-1.3", aliasResult.UpstreamModel)
	}

	// 4. Configured alias entries helper
	entries := configuredModelAliasEntries(cfg, auth)
	found := false
	for _, e := range entries {
		if e.GetAlias() == "muse-latest" && e.GetName() == "muse-spark-1.3" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("configuredModelAliasEntries did not contain muse-latest -> muse-spark-1.3: %+v", entries)
	}
}

// A file-backed API-key credential that shares a configured key's base_url must
// not inherit that key's aliases on the execution fallback or the force-mapping
// path, matching the compiled alias table. A config-sourced credential with the
// same base_url keeps them.
func TestConfiguredModelAliasEntries_FileAPIKeyDoesNotInheritBySharedBaseURL(t *testing.T) {
	cfg := &internalconfig.Config{
		CodexKey: []internalconfig.CodexKey{{
			APIKey:  "config-codex-key",
			BaseURL: "https://codex.shared.example/v1",
			Models:  []internalconfig.CodexModel{{Name: "gpt-5-upstream", Alias: "shared-alias", ForceMapping: true}},
		}},
		OpenAICompatibility: []internalconfig.OpenAICompatibility{{
			Name:    "acme",
			BaseURL: "https://compat.shared.example/v1",
			Models:  []internalconfig.OpenAICompatibilityModel{{Name: "acme-upstream", Alias: "acme-alias"}},
		}},
	}
	fileAuth := &Auth{
		ID:       "codex-file.json",
		Provider: "codex",
		Attributes: map[string]string{
			AttributeAuthKind:      AuthKindAPIKey,
			AttributeSource:        "/auths/codex-file.json",
			AttributeSourceBackend: AuthSourceFile,
			"base_url":             "https://codex.shared.example/v1",
		},
		Metadata: map[string]any{"type": "codex", "auth_kind": "apikey", "access_token": "file-codex-token"},
	}
	fileCompat := &Auth{
		ID:       "compat-file.json",
		Provider: "acme",
		Attributes: map[string]string{
			AttributeAuthKind:      AuthKindAPIKey,
			AttributeSourceBackend: AuthSourceFile,
			"compat_name":          "acme",
			"base_url":             "https://compat.shared.example/v1",
		},
	}

	mgr := NewManager(nil, nil, nil)
	mgr.SetConfig(cfg)
	for _, a := range []*Auth{fileAuth, fileCompat} {
		if _, err := mgr.Register(context.Background(), a); err != nil {
			t.Fatalf("register %s: %v", a.ID, err)
		}
	}

	if got := configuredModelAliasEntries(cfg, fileAuth); len(got) != 0 {
		t.Fatalf("configuredModelAliasEntries(file codex) = %d entries, want 0", len(got))
	}
	if got := configuredModelAliasEntries(cfg, fileCompat); len(got) != 0 {
		t.Fatalf("configuredModelAliasEntries(file compat) = %d entries, want 0", len(got))
	}
	if got := mgr.applyAPIKeyModelAlias(fileAuth, "shared-alias"); got != "shared-alias" {
		t.Fatalf("applyAPIKeyModelAlias(file codex) = %q, want passthrough", got)
	}
	if got := mgr.applyAPIKeyModelAlias(fileCompat, "acme-alias"); got != "acme-alias" {
		t.Fatalf("applyAPIKeyModelAlias(file compat) = %q, want passthrough", got)
	}
	if res := mgr.resolveAPIKeyModelAliasWithResult(fileAuth, "shared-alias"); res.UpstreamModel != "shared-alias" || res.ForceMapping {
		t.Fatalf("resolveAPIKeyModelAliasWithResult(file codex) = %+v, want passthrough without force mapping", res)
	}
	if res := resolveModelAliasResultForUpstream(cfg, fileAuth, "shared-alias", "gpt-5-upstream"); res.UpstreamModel != "" {
		t.Fatalf("resolveModelAliasResultForUpstream(file codex) = %+v, want empty", res)
	}

	configAuth := &Auth{
		ID:       "codex-config",
		Provider: "codex",
		Attributes: map[string]string{
			AttributeAPIKey:        "config-codex-key",
			AttributeSourceBackend: AuthSourceConfig,
			"base_url":             "https://codex.shared.example/v1",
		},
	}
	if res := resolveAPIKeyModelAliasWithResult(cfg, configAuth, "shared-alias"); res.UpstreamModel != "gpt-5-upstream" || !res.ForceMapping {
		t.Fatalf("resolveAPIKeyModelAliasWithResult(config codex) = %+v, want gpt-5-upstream with force mapping", res)
	}
	legacyAuth := &Auth{ID: "codex-legacy", Provider: "codex", Attributes: map[string]string{AttributeAPIKey: "config-codex-key", "base_url": "https://codex.shared.example/v1"}}
	if got := configuredModelAliasEntries(cfg, legacyAuth); len(got) != 1 {
		t.Fatalf("configuredModelAliasEntries(legacy unknown source) = %d entries, want 1", len(got))
	}
}
