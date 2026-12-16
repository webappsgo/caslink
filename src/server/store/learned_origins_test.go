package store

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestLearnedOriginSchemePersistsLatestTrustedProxyObservation(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	first := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	if err := st.SaveLearnedOriginScheme(ctx, "links.example.test", "https", first); err != nil {
		t.Fatal(err)
	}
	second := first.Add(time.Minute)
	if err := st.SaveLearnedOriginScheme(ctx, "links.example.test", "http", second); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveLearnedOriginScheme(ctx, "other.example.test", "https", second.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	host, scheme, err := st.LatestLearnedOriginScheme(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host != "other.example.test" || scheme != "https" {
		t.Fatalf("latest learned origin = (%q, %q), want (other.example.test, https)", host, scheme)
	}
	var firstSeen, observedAt int64
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT first_seen, observed_at FROM learned_origins WHERE host = ?`, "links.example.test").Scan(&firstSeen, &observedAt); err != nil {
		t.Fatal(err)
	}
	if firstSeen != first.Unix() || observedAt != second.Unix() {
		t.Fatalf("first_seen=%d observed_at=%d, want %d and %d", firstSeen, observedAt, first.Unix(), second.Unix())
	}
}

func TestSaveLearnedOriginSchemeRejectsInvalidValues(t *testing.T) {
	st := newSchemaTestStore(t)
	now := time.Now().UTC()
	for _, test := range []struct{ host, scheme string }{
		{host: "", scheme: "https"},
		{host: "links.example.test/path", scheme: "https"},
		{host: "links.example.test", scheme: "ftp"},
	} {
		if err := st.SaveLearnedOriginScheme(context.Background(), test.host, test.scheme, now); err == nil {
			t.Errorf("SaveLearnedOriginScheme(%q, %q) unexpectedly succeeded", test.host, test.scheme)
		}
	}
}

func TestInitSchemaAddsSchemeToLegacyLearnedOrigins(t *testing.T) {
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_fk=1", t.Name())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close legacy schema test database: %v", err)
		}
	})
	if _, err := db.Exec(`CREATE TABLE learned_origins (host TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, observed_at INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'trusted_proxy')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO learned_origins (host, first_seen, observed_at) VALUES (?, ?, ?)`, "links.example.test", 100, 200); err != nil {
		t.Fatal(err)
	}
	st := NewTestStore(db)
	if err := st.InitSchema(); err != nil {
		t.Fatal(err)
	}
	var scheme string
	if err := db.QueryRow(`SELECT scheme FROM learned_origins WHERE host = ?`, "links.example.test").Scan(&scheme); err != nil {
		t.Fatal(err)
	}
	if scheme != "https" {
		t.Fatalf("migrated scheme = %q, want https", scheme)
	}
}
