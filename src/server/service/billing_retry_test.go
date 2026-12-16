package service

import (
	"database/sql"
	"testing"
	"time"
)

func TestBillingRetryAttemptSchedule(t *testing.T) {
	first := time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		failed  int
		at      time.Time
		wantTry int
		wantDue bool
	}{
		{name: "first attempt is immediate", failed: 0, at: first.Add(-time.Hour), wantTry: 1, wantDue: true},
		{name: "second attempt waits one day", failed: 1, at: first.Add(23 * time.Hour), wantTry: 2, wantDue: false},
		{name: "second attempt due after one day", failed: 1, at: first.AddDate(0, 0, 1), wantTry: 2, wantDue: true},
		{name: "third attempt waits three days", failed: 2, at: first.AddDate(0, 0, 2), wantTry: 3, wantDue: false},
		{name: "third attempt due after three days", failed: 2, at: first.AddDate(0, 0, 3), wantTry: 3, wantDue: true},
		{name: "fourth attempt due after five days", failed: 3, at: first.AddDate(0, 0, 5), wantTry: 4, wantDue: true},
		{name: "fifth attempt due after seven days", failed: 4, at: first.AddDate(0, 0, 7), wantTry: 5, wantDue: true},
		{name: "stops after fifth attempt", failed: 5, at: first.AddDate(0, 0, 20), wantTry: 0, wantDue: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			firstFailure := sql.NullInt64{Int64: first.Unix(), Valid: tc.failed > 0}
			gotTry, gotDue := billingRetryAttempt(tc.failed, firstFailure, tc.at)
			if gotTry != tc.wantTry || gotDue != tc.wantDue {
				t.Fatalf("billingRetryAttempt(%d, %s) = (%d, %v), want (%d, %v)", tc.failed, tc.at, gotTry, gotDue, tc.wantTry, tc.wantDue)
			}
		})
	}
}
