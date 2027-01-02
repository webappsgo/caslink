package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestSQLiteRotationTimestampUsesFixedPrecision(t *testing.T) {
	wholeSecond := time.Date(2026, time.December, 15, 12, 30, 45, 0, time.FixedZone("offset", -5*60*60))
	withFraction := wholeSecond.Add(500 * time.Millisecond)
	first := sqliteRotationTimestamp(wholeSecond)
	second := sqliteRotationTimestamp(withFraction)
	if !strings.HasSuffix(first, ".000000000Z") || !strings.HasSuffix(second, ".500000000Z") {
		t.Fatalf("timestamps are not fixed-width UTC values: %q, %q", first, second)
	}
	if first >= second {
		t.Fatalf("timestamp order is not lexical: %q >= %q", first, second)
	}
}

func TestSQLiteSecretRotationLockSerializesAndReleases(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	if err := st.WithSecretRotationLock(ctx, "installation_secret", func(lockCtx context.Context) error {
		if err := lockCtx.Err(); err != nil {
			return err
		}
		err := st.WithSecretRotationLock(ctx, "installation_secret", func(context.Context) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "already in progress") {
			t.Fatalf("nested rotation lock error = %v, want already-in-progress rejection", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("outer rotation lock: %v", err)
	}
	if err := st.WithSecretRotationLock(ctx, "installation_secret", func(context.Context) error { return nil }); err != nil {
		t.Fatalf("rotation lock was not released: %v", err)
	}
}

func TestSecretRotationRecoveryLockSkipsOnlyHealthGate(t *testing.T) {
	st := newSchemaTestStore(t)
	st.driver = "postgres"
	st.cacheType = "redis"
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	st.Cache = cache
	t.Cleanup(func() {
		if err := cache.Close(); err != nil {
			t.Errorf("close cache client: %v", err)
		}
	})
	st.SetSecretRotationHealthCheck(func(context.Context) error {
		return errors.New("cluster quorum unavailable")
	})
	ctx := context.Background()
	if err := st.runSecretRotation(ctx, func(context.Context) error { return nil }, true); err == nil {
		t.Fatal("fresh rotation passed while the health check failed")
	}
	if err := st.runSecretRotation(ctx, func(context.Context) error { return nil }, false); err != nil {
		t.Fatalf("recovery operation was blocked by the health check: %v", err)
	}
	st.driver = "sqlite"
	st.Cache = nil
	st.cacheType = "memory"
	if err := st.WithSecretRotationRecoveryLock(ctx, "installation_secret", func(context.Context) error {
		if err := st.WithSecretRotationRecoveryLock(ctx, "installation_secret", func(context.Context) error { return nil }); err == nil || !strings.Contains(err.Error(), "already in progress") {
			t.Fatalf("nested recovery lock error = %v, want already-in-progress rejection", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("recovery lock should serialize without applying fresh-rotation health gate: %v", err)
	}
}

func TestFreshSecretRotationIsRefusedWhileDatabaseIsDegraded(t *testing.T) {
	st := newSchemaTestStore(t)
	st.degraded.Store(true)
	err := st.runSecretRotation(context.Background(), func(context.Context) error { return nil }, true)
	if err == nil || !strings.Contains(err.Error(), "database is degraded") {
		t.Fatalf("secret rotation error = %v, want degraded database refusal", err)
	}
	if err := st.runSecretRotation(context.Background(), func(context.Context) error { return nil }, false); err != nil {
		t.Fatalf("durable recovery operation was blocked while degraded: %v", err)
	}
}
