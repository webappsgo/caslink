package store

import (
	"context"
	"testing"
	"time"
)

func TestRateLimitSnapshotContextUsesBulkDeadline(t *testing.T) {
	ctx, cancel := rateLimitSnapshotContext(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining < 59*time.Second || remaining > 60*time.Second {
		t.Fatalf("rate-limit snapshot deadline present=%t remaining=%s, want within one second of 60s", ok, remaining)
	}
}

func TestRateLimitCountersPersistCurrentAndPreviousWindows(t *testing.T) {
	st := newSchemaTestStore(t)
	windowStart := time.Now().UTC().Truncate(time.Minute)
	lastRequest := windowStart.Add(15 * time.Second)
	if err := st.SaveRateLimitCounters(context.Background(), []RateLimitCounter{{
		Key: "read:test", Count: 4, Previous: 2, WindowStart: windowStart, UpdatedAt: lastRequest,
	}}); err != nil {
		t.Fatalf("save counters: %v", err)
	}
	counters, err := st.LoadRateLimitCounters(context.Background())
	if err != nil {
		t.Fatalf("load counters: %v", err)
	}
	if len(counters) != 1 || counters[0].Count != 4 || counters[0].Previous != 2 || !counters[0].WindowStart.Equal(windowStart) || !counters[0].UpdatedAt.Equal(lastRequest) {
		t.Fatalf("restored counters = %#v", counters)
	}
}

func TestRateLimitCounterCleanupUsesWindowStartNotLastRequest(t *testing.T) {
	st := newSchemaTestStore(t)
	now := time.Now().UTC()
	counters := []RateLimitCounter{
		{Key: "active-window", Count: 2, WindowStart: now.Add(-47 * time.Hour), UpdatedAt: now.Add(-72 * time.Hour)},
		{Key: "expired-window", Count: 2, WindowStart: now.Add(-49 * time.Hour), UpdatedAt: now.Add(-time.Minute)},
	}
	if err := st.SaveRateLimitCounters(context.Background(), counters); err != nil {
		t.Fatalf("save counters: %v", err)
	}
	got, err := st.LoadRateLimitCounters(context.Background())
	if err != nil {
		t.Fatalf("load counters: %v", err)
	}
	if len(got) != 1 || got[0].Key != "active-window" {
		t.Fatalf("counters after retention cleanup = %#v, want only active-window", got)
	}
}
