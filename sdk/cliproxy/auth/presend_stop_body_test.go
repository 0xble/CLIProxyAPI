package auth_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// The real pre-send stop types must keep their code and retryable flag in the
// client error body, including when an outer layer wraps them.
func TestPreSendStopErrorsRenderTypedHandlerBody(t *testing.T) {
	trafficDefer, quotaFloor, quotaStale, quotaPark := cliproxyauth.PreSendStopErrorsForTest(time.Now())
	for _, tc := range []struct {
		name      string
		err       error
		code      string
		retryable bool
	}{
		{"traffic defer", trafficDefer, "traffic_defer", true},
		{"quota floor defer", quotaFloor, "quota_floor", true},
		{"quota stale defer", quotaStale, "quota_stale", true},
		{"quota stale park", quotaPark, "quota_stale", false},
	} {
		for _, err := range []error{tc.err, fmt.Errorf("execute: %w", tc.err)} {
			body := string(handlers.BuildErrorResponseBodyWithError(http.StatusServiceUnavailable, err.Error(), err))
			if got := ojson.Get(body, "error.code").String(); got != tc.code {
				t.Fatalf("%s: code = %q, want %q (body %s)", tc.name, got, tc.code, body)
			}
			if got := ojson.Get(body, "error.retryable"); !got.Exists() || got.Bool() != tc.retryable {
				t.Fatalf("%s: retryable = %s, want %t (body %s)", tc.name, got.Raw, tc.retryable, body)
			}
		}
	}
}
