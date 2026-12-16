package store

import (
	"context"
	"testing"
	"time"
)

func TestUpdateCheckPersistsAndReadsSuccessfulResult(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	checkedAt := time.Date(2026, time.December, 3, 12, 30, 0, 0, time.FixedZone("offset", -5*60*60))
	if err := st.PersistUpdateCheck(context.Background(), "beta", "1.2.3", "1.2.4-beta", true, checkedAt); err != nil {
		t.Fatalf("PersistUpdateCheck: %v", err)
	}
	got, err := st.ReadUpdateCheck(context.Background())
	if err != nil {
		t.Fatalf("ReadUpdateCheck: %v", err)
	}
	if got.Channel != "beta" || got.Current != "1.2.3" || got.Latest != "1.2.4-beta" || !got.Available || !got.CheckedAt.Equal(checkedAt.UTC()) {
		t.Fatalf("persisted update check = %+v", got)
	}

	if err := st.PersistUpdateCheck(context.Background(), "stable", "1.2.3", "1.2.3", false, checkedAt.Add(time.Hour)); err != nil {
		t.Fatalf("PersistUpdateCheck current: %v", err)
	}
	got, err = st.ReadUpdateCheck(context.Background())
	if err != nil {
		t.Fatalf("ReadUpdateCheck after upsert: %v", err)
	}
	if got.Channel != "stable" || got.Latest != got.Current || got.Available {
		t.Fatalf("upserted current result = %+v", got)
	}
}

func TestLatestUpdateCheckAttemptReturnsFailureState(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.ServerDB.ExecContext(context.Background(), `INSERT INTO scheduler_history(task_id,started_at,finished_at,status,error,duration_ms) VALUES('update_check',1,2,'success',NULL,10),('update_check',3,4,'failed','network unavailable',20)`); err != nil {
		t.Fatal(err)
	}
	status, err := st.LatestUpdateCheckAttempt(context.Background())
	if err != nil {
		t.Fatalf("LatestUpdateCheckAttempt: %v", err)
	}
	if status != "failed" {
		t.Fatalf("latest update check status = %q, want failed", status)
	}
}
