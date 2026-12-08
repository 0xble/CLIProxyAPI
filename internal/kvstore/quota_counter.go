package kvstore

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// QuotaCounter is the durable count of one account window. ObservedAt is when
// the last counted response landed and is zero while nothing was counted.
type QuotaCounter struct {
	Total      int64
	ObservedAt time.Time
}

// quotaCounterKeyPrefix groups the counter keys so they are easy to tell apart
// from the cache keys sharing the store.
const quotaCounterKeyPrefix = "quota-counter:v1:"

// ReadQuotaCounter reads the counter stored under key.
func ReadQuotaCounter(ctx context.Context, client KVClient, key string) (QuotaCounter, bool, error) {
	if client == nil {
		return QuotaCounter{}, false, errors.New("kvstore: quota counters need a KV store")
	}
	prefix := quotaCounterKeyPrefix + key
	values, found, errGet := client.KVMGet(ctx, prefix+":total", prefix+":observed")
	if errGet != nil {
		return QuotaCounter{}, false, errGet
	}
	if len(values) < 2 || len(found) < 2 || !found[0] {
		return QuotaCounter{}, false, nil
	}
	total, errParse := strconv.ParseInt(string(values[0]), 10, 64)
	if errParse != nil {
		return QuotaCounter{}, false, fmt.Errorf("kvstore: quota counter %q is not an integer: %w", key, errParse)
	}
	row := QuotaCounter{Total: total}
	if found[1] {
		if at, errAt := time.Parse(time.RFC3339Nano, string(values[1])); errAt == nil {
			row.ObservedAt = at
		}
	}
	return row, true, nil
}

// AddQuotaCounter claims requestID for the window and adds amount to the
// counter under key. A request ID that is already claimed leaves the counter
// untouched, so a retried request counts once. Every key expires at ttl.
func AddQuotaCounter(ctx context.Context, client KVClient, key, requestID string, amount int64, observedAt time.Time, ttl time.Duration) (QuotaCounter, bool, error) {
	if client == nil {
		return QuotaCounter{}, false, errors.New("kvstore: quota counters need a KV store")
	}
	if amount <= 0 || observedAt.IsZero() || ttl <= 0 {
		return QuotaCounter{}, false, fmt.Errorf("kvstore: quota counter %q needs a positive amount, an observation time and a TTL", key)
	}
	prefix := quotaCounterKeyPrefix + key
	if requestID != "" {
		claimed, errClaim := client.KVSetNX(ctx, prefix+":req:"+requestID, []byte{1}, ttl)
		if errClaim != nil || !claimed {
			return QuotaCounter{}, false, errClaim
		}
	}
	total, errIncr := client.KVIncrBy(ctx, prefix+":total", amount)
	if errIncr != nil {
		releaseQuotaClaim(ctx, client, prefix, requestID)
		return QuotaCounter{}, false, errIncr
	}
	// Every count refreshes the expiry, so a key created without one never lingers.
	if _, errExpire := client.KVExpire(ctx, prefix+":total", ttl); errExpire != nil {
		return QuotaCounter{}, false, errExpire
	}
	if _, errSet := client.KVSet(ctx, prefix+":observed", []byte(observedAt.UTC().Format(time.RFC3339Nano)), KVSetOptions{EX: ttl}); errSet != nil {
		return QuotaCounter{}, false, errSet
	}
	return QuotaCounter{Total: total, ObservedAt: observedAt}, true, nil
}

// releaseQuotaClaim frees a request claim whose count failed, so a retry can count it.
func releaseQuotaClaim(ctx context.Context, client KVClient, prefix, requestID string) {
	if requestID != "" {
		_, _ = client.KVDel(ctx, prefix+":req:"+requestID)
	}
}
