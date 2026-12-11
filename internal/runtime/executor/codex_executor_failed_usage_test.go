package executor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const failedUsageProbeAuthID = "failed-usage-probe-auth"

type failedUsageCapture struct {
	mu      sync.Mutex
	records []usage.Record
}

func (p *failedUsageCapture) HandleUsage(_ context.Context, record usage.Record) {
	if record.AuthID != failedUsageProbeAuthID {
		return
	}
	p.mu.Lock()
	p.records = append(p.records, record)
	p.mu.Unlock()
}

func (p *failedUsageCapture) snapshot() []usage.Record {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]usage.Record(nil), p.records...)
}

// runFailedUsageStream serves terminalFrame after response.created and returns the failed
// usage record the streaming executor publishes for it.
func runFailedUsageStream(t *testing.T, terminalFrame string) usage.Record {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5.5\"}}\n\n"))
		_, _ = w.Write([]byte("data: " + terminalFrame + "\n\n"))
	}))
	defer server.Close()

	capture := &failedUsageCapture{}
	usage.RegisterPlugin(capture)

	exec := NewCodexExecutor(&config.Config{})
	auth := &cliproxyauth.Auth{
		ID:         failedUsageProbeAuthID,
		Attributes: map[string]string{"base_url": server.URL, "api_key": "test"},
	}
	result, err := exec.ExecuteStream(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "gpt-5.5",
		Payload: []byte(`{"model":"gpt-5.5","input":"hello"}`),
	}, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("openai-response"),
		Stream:       true,
	})
	if err == nil {
		for range result.Chunks {
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, rec := range capture.snapshot() {
			if rec.Failed {
				return rec
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no failed usage record published; records=%+v", capture.snapshot())
	return usage.Record{}
}

// A response.failed frame that carries usage is billed upstream, so the streaming
// executor must publish that usage with the failure for the spend guard to meter it.
func TestCodexExecutorExecuteStreamFailedResponseCarriesUsage(t *testing.T) {
	rec := runFailedUsageStream(t, `{"type":"response.failed","response":{"id":"resp_1","status":"failed","error":{"code":"server_error","message":"boom"},"output":[],"usage":{"input_tokens":1000,"output_tokens":50,"total_tokens":1050}}}`)
	if rec.Detail.InputTokens != 1000 || rec.Detail.OutputTokens != 50 {
		t.Fatalf("failed record usage = %+v, want input 1000 output 50", rec.Detail)
	}
}

// An empty-incomplete terminal (zero output tokens) still bills its input tokens.
func TestCodexExecutorExecuteStreamEmptyIncompleteCarriesInputUsage(t *testing.T) {
	rec := runFailedUsageStream(t, `{"type":"response.incomplete","response":{"id":"resp_1","status":"incomplete","output":[],"usage":{"input_tokens":1000,"output_tokens":0,"total_tokens":1000}}}`)
	if rec.Detail.InputTokens != 1000 {
		t.Fatalf("empty-incomplete record usage = %+v, want input 1000", rec.Detail)
	}
}
