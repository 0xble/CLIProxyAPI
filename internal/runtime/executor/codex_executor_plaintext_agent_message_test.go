package executor

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// A Claude parent delegating to a GPT child relays its plain-text task in an
// encrypted_content part, which OpenAI rejects with "encrypted content ... could not be
// decrypted or parsed". The native Codex request must carry that text as input_text,
// while real OpenAI ciphertext from a GPT parent is sent unchanged.
func TestCodexExecutorNativeAgentMessagePlaintextBecomesText(t *testing.T) {
	cipherBytes := make([]byte, 1+8+16+16+32)
	cipherBytes[0] = 0x80
	ciphertext := base64.RawURLEncoding.EncodeToString(cipherBytes)

	var upstreamBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		upstreamBody, _ = io.ReadAll(request.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(`data: {"type":"response.completed","response":{"id":"resp_1","object":"response","status":"completed","output":[]}}` + "\n\n"))
	}))
	defer server.Close()

	cfg := config.Config{}
	executor := NewCodexExecutor(&cfg)
	auth := &cliproxyauth.Auth{
		Provider:   "codex",
		Attributes: map[string]string{"base_url": server.URL, "api_key": "test"},
	}
	for _, tt := range []struct {
		name      string
		value     string
		wantType  string
		wantField string
	}{
		{name: "plain text from a non-OpenAI parent", value: "Independent READ-ONLY audit.", wantType: "input_text", wantField: "text"},
		{name: "OpenAI ciphertext from a GPT parent", value: ciphertext, wantType: "encrypted_content", wantField: "encrypted_content"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			upstreamBody = nil
			payload := strings.Replace(string(codexSpawnAgentTestPayload()), `"encrypted_content":"delegated task"`, `"encrypted_content":"`+tt.value+`"`, 1)
			req := cliproxyexecutor.Request{Model: "gpt-5.4", Payload: []byte(payload)}
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai-response")}
			if _, errExecute := executor.Execute(codexSpawnAgentTestContext(), auth, req, opts); errExecute != nil {
				t.Fatalf("Execute() error = %v", errExecute)
			}
			part := ojson.GetBytes(upstreamBody, "input.1.content.1")
			if part.Get("type").String() != tt.wantType || part.Get(tt.wantField).String() != tt.value {
				t.Fatalf("agent message part = %s, want type %q with %s %q; body=%s", part.Raw, tt.wantType, tt.wantField, tt.value, upstreamBody)
			}
			if ojson.GetBytes(upstreamBody, "input.1.type").String() != "agent_message" {
				t.Fatalf("agent message envelope changed: %s", upstreamBody)
			}
		})
	}
}
