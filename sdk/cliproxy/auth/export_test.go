package auth

import "time"

// PreSendStopErrorsForTest returns the real typed pre-send stops so external
// tests can render them through the handler error body path.
func PreSendStopErrorsForTest(now time.Time) (trafficDefer, quotaFloor, quotaStale, quotaPark error) {
	return &trafficDeferred{until: now.Add(90 * time.Second), now: now},
		&quotaDeferredError{code: "quota_floor", retryAfter: time.Minute, executionID: "exec-floor"},
		&quotaDeferredError{code: "quota_stale", retryAfter: time.Minute, executionID: "exec-stale"},
		&quotaParkedError{reason: "quota_stale", executionID: "exec-park"}
}
