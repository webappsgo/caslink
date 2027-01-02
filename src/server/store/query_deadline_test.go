package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

type deadlineRecordingStoreDB struct {
	DatabaseAccess
	deadlines []time.Duration
}

func TestSchemaOperationContextUsesFiveMinuteDeadline(t *testing.T) {
	ctx, cancel := schemaOperationContext(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining < queryTimeout-time.Second || remaining > queryTimeout {
		t.Fatalf("schema-operation deadline present=%t remaining=%s, want within one second of %s", ok, remaining, queryTimeout)
	}
}

func (db *deadlineRecordingStoreDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	db.recordDeadline(ctx)
	return db.DatabaseAccess.QueryContext(ctx, query, args...)
}

func (db *deadlineRecordingStoreDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	db.recordDeadline(ctx)
	return db.DatabaseAccess.QueryRowContext(ctx, query, args...)
}

func (db *deadlineRecordingStoreDB) recordDeadline(ctx context.Context) {
	deadline, ok := ctx.Deadline()
	if !ok {
		db.deadlines = append(db.deadlines, 0)
		return
	}
	db.deadlines = append(db.deadlines, time.Until(deadline))
}

func TestSharedSecretReadsUseOperationDeadlines(t *testing.T) {
	st := newSchemaTestStore(t)
	if err := st.EnsureGeneratedAppSecrets(context.Background()); err != nil {
		t.Fatalf("EnsureGeneratedAppSecrets: %v", err)
	}
	db := &deadlineRecordingStoreDB{DatabaseAccess: st.ServerDB}
	st.ServerDB = db

	if _, err := st.ListClusterSecrets(context.Background()); err != nil {
		t.Fatalf("ListClusterSecrets: %v", err)
	}
	if _, err := st.GetClusterSecretVersion(context.Background()); err != nil && err != sql.ErrNoRows {
		t.Fatalf("GetClusterSecretVersion: %v", err)
	}
	if _, err := st.ExportAppSecrets(context.Background()); err != nil {
		t.Fatalf("ExportAppSecrets: %v", err)
	}
	if _, _, err := st.CSRFTokenSecrets(context.Background()); err != nil {
		t.Fatalf("CSRFTokenSecrets: %v", err)
	}
	if _, _, err := st.CookieSigningSecrets(context.Background()); err != nil {
		t.Fatalf("CookieSigningSecrets: %v", err)
	}

	want := []time.Duration{5 * time.Second, 5 * time.Second, 5 * time.Second, 5 * time.Second, 15 * time.Second, 5 * time.Second, 15 * time.Second}
	if len(db.deadlines) != len(want) {
		t.Fatalf("recorded %d query deadlines, want %d: %v", len(db.deadlines), len(want), db.deadlines)
	}
	for i, expected := range want {
		remaining := db.deadlines[i]
		if remaining < expected-time.Second || remaining > expected {
			t.Errorf("query %d remaining deadline = %s, want within 1s of %s", i+1, remaining, expected)
		}
	}
}
