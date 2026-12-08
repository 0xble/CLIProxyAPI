package kvstore

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestQuotaCounterClaimsRequestOnceAndSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kv.db")
	store, err := OpenBoltStore(path)
	if err != nil {
		t.Fatalf("OpenBoltStore: %v", err)
	}
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	if _, found, err := ReadQuotaCounter(ctx, store, "k"); err != nil || found {
		t.Fatalf("empty read = %v, %v", found, err)
	}
	if row, counted, err := AddQuotaCounter(ctx, store, "k", "r1", 2, at, time.Hour); err != nil || !counted || row.Total != 2 {
		t.Fatalf("first add = %+v, %t, %v", row, counted, err)
	}
	if _, counted, err := AddQuotaCounter(ctx, store, "k", "r1", 2, at, time.Hour); err != nil || counted {
		t.Fatalf("retry counted = %t, %v; want no", counted, err)
	}
	if ttl, ok, err := store.KVTTL(ctx, quotaCounterKeyPrefix+"k:total"); err != nil || !ok || ttl <= 0 {
		t.Fatalf("total TTL = %v, %t, %v; want an expiry", ttl, ok, err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened, err := OpenBoltStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	row, found, err := ReadQuotaCounter(ctx, reopened, "k")
	if err != nil || !found || row.Total != 2 || !row.ObservedAt.Equal(at) {
		t.Fatalf("reopened read = %+v, %t, %v", row, found, err)
	}
	if _, _, err := AddQuotaCounter(ctx, reopened, "k", "r2", 0, at, time.Hour); err == nil {
		t.Fatal("zero amount accepted")
	}
}
