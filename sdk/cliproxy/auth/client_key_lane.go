package auth

import (
	"context"
	"net/http"
	"strings"

	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// ExecutionIDHeader carries a Hermes execution identity. It is a hop-local routing
// hint: CPA always consumes it and never forwards it upstream.
const ExecutionIDHeader = "X-Hermes-Execution-Id"

// clientKeyLane holds the routing attributes CPA grants to a client API key.
// Authority always comes from the authenticated key, never from request headers.
type clientKeyLane struct {
	// optedIn is true when the key is listed under routing.quota-routing.client-keys.
	optedIn      bool
	includedOnly bool
	retryOwner   bool
}

// clientKeyLaneFor resolves the lane for the request's authenticated client key.
// It returns the zero lane when quota routing is disabled or the key is not listed.
func (m *Manager) clientKeyLaneFor(ctx context.Context) clientKeyLane {
	if m == nil {
		return clientKeyLane{}
	}
	cfg := m.runtimeConfigSnapshot()
	if cfg == nil || !cfg.Routing.QuotaRouting.Enabled {
		return clientKeyLane{}
	}
	key := strings.TrimSpace(coreusage.APIKeyFromContext(ctx))
	if key == "" {
		return clientKeyLane{}
	}
	for _, entry := range cfg.Routing.QuotaRouting.ClientKeys {
		if strings.TrimSpace(entry.APIKey) == key {
			return clientKeyLane{optedIn: true, includedOnly: entry.IncludedOnly, retryOwner: entry.RetryOwner}
		}
	}
	return clientKeyLane{}
}

// consumeExecutionIDHeader removes every copy of the execution header and returns
// the single trimmed value. Duplicate or empty values are ambiguous and ignored.
func consumeExecutionIDHeader(headers http.Header) string {
	var values []string
	for key, entries := range headers {
		if strings.EqualFold(key, ExecutionIDHeader) {
			values = append(values, entries...)
			delete(headers, key)
		}
	}
	if len(values) != 1 {
		return ""
	}
	return strings.TrimSpace(values[0])
}

func hasExecutionIDHeader(headers http.Header) bool {
	for key := range headers {
		if strings.EqualFold(key, ExecutionIDHeader) {
			return true
		}
	}
	return false
}

type executionIDKey struct{}

// hermesExecutionMetadataKey carries an honored Hermes execution ID to the selector.
// It is set only for opted-in client keys while quota routing is enabled.
const hermesExecutionMetadataKey = "hermes_execution_id"

// hermesSessionID turns an execution ID into the session-affinity identity. The
// prefix keeps it apart from harness, body and LCP identities.
func hermesSessionID(metadata map[string]any) string {
	id, _ := metadata[hermesExecutionMetadataKey].(string)
	if id = strings.TrimSpace(id); id == "" {
		return ""
	}
	return "hermes-exec:" + id
}

// ConsumeExecutionIDHeader strips the Hermes execution header from handler-owned
// headers and carries its value to the manager. The manager honors it only for
// opted-in client keys.
func ConsumeExecutionIDHeader(ctx context.Context, headers http.Header) context.Context {
	if !hasExecutionIDHeader(headers) {
		return ctx
	}
	return context.WithValue(ctx, executionIDKey{}, consumeExecutionIDHeader(headers))
}

func executionIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(executionIDKey{}).(string)
	return id
}
