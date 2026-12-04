package handlers

import (
	"net/http"
	"testing"

	"github.com/MoeForge/moego/ojson"
)

type preSendStopStub struct {
	code      string
	retryable bool
}

func (e preSendStopStub) Error() string      { return "stopped before send" }
func (e preSendStopStub) ErrorCode() string  { return e.code }
func (e preSendStopStub) PreSendDefer() bool { return e.retryable }

type codedOnlyStub struct{}

func (codedOnlyStub) Error() string     { return "coded upstream failure" }
func (codedOnlyStub) ErrorCode() string { return "unauthorized" }

func TestBuildErrorResponseBodyTypesPreSendStops(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		code      string
		retryable bool
	}{
		{"traffic defer", preSendStopStub{code: "traffic_defer", retryable: true}, "traffic_defer", true},
		{"quota floor defer", preSendStopStub{code: "quota_floor", retryable: true}, "quota_floor", true},
		{"quota stale park", preSendStopStub{code: "quota_stale", retryable: false}, "quota_stale", false},
	} {
		body := string(BuildErrorResponseBodyWithError(http.StatusServiceUnavailable, tc.err.Error(), tc.err))
		if got := ojson.Get(body, "error.code").String(); got != tc.code {
			t.Fatalf("%s: code = %q, want %q (body %s)", tc.name, got, tc.code, body)
		}
		if got := ojson.Get(body, "error.retryable"); !got.Exists() || got.Bool() != tc.retryable {
			t.Fatalf("%s: retryable = %s, want %t (body %s)", tc.name, got.Raw, tc.retryable, body)
		}
	}
}

func TestBuildErrorResponseBodyLeavesOtherCodedErrorsAlone(t *testing.T) {
	err := codedOnlyStub{}
	body := string(BuildErrorResponseBodyWithError(http.StatusServiceUnavailable, err.Error(), err))
	if got := ojson.Get(body, "error.code").String(); got == "unauthorized" {
		t.Fatalf("coded error without a pre-send marker took the typed defer body: %s", body)
	}
}
