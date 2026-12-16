package graphql

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	_ "modernc.org/sqlite"
)

// newTestStore creates an in-memory SQLite store carrying the URL schema,
// mirroring the pattern established in src/server/service/url_test.go.
func newTestStore(t *testing.T) *store.Store {
	t.Helper()

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_fk=1", t.Name())

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("failed to open in-memory DB: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	schema := []string{
		`CREATE TABLE IF NOT EXISTS urls (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			short_code TEXT NOT NULL UNIQUE,
			long_url TEXT NOT NULL,
			title TEXT,
			description TEXT,
			user_id INTEGER,
			org_id INTEGER,
			custom_code BOOLEAN DEFAULT 0,
			password_hash TEXT,
			expires_at DATETIME,
			visibility TEXT NOT NULL DEFAULT 'public',
			tags TEXT,
			utm_source TEXT,
			utm_medium TEXT,
			utm_campaign TEXT,
			utm_term TEXT,
			utm_content TEXT,
			geo_mode TEXT NOT NULL DEFAULT 'none',
			geo_countries TEXT,
			mobile_url TEXT,
			desktop_url TEXT,
			tablet_url TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS tokens (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_type   TEXT NOT NULL,
			owner_id     INTEGER NOT NULL,
			name         TEXT NOT NULL DEFAULT 'default',
			token_hash   TEXT NOT NULL UNIQUE,
			token_prefix TEXT NOT NULL DEFAULT '',
			scope        TEXT NOT NULL DEFAULT 'global',
			expires_at   TIMESTAMP,
			last_used_at TIMESTAMP,
			created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(owner_type, owner_id, name)
		)`,
	}

	for _, q := range schema {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("schema exec failed: %v", err)
		}
	}

	return store.NewTestStore(db)
}

// newTestResolver wires a Resolver against a fresh in-memory store.
func newTestResolver(t *testing.T) (*Resolver, *service.URLService) {
	t.Helper()
	st := newTestStore(t)
	urlSvc := service.NewURLService(st)
	res := NewResolver(urlSvc, Info{
		Version:   "test",
		CommitID:  "abc123",
		BuildDate: "2026-07-30",
		Mode:      "development",
	})
	return res, urlSvc
}

func newRequest(t *testing.T, bearer string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	return r
}

func TestExecuteHealthAndVersion(t *testing.T) {
	res, _ := newTestResolver(t)
	r := newRequest(t, "")

	result := res.Execute(r, `query { health { status version } version { version commit } }`, nil)
	if _, hasErr := result["errors"]; hasErr {
		t.Fatalf("unexpected errors: %v", result["errors"])
	}

	data, ok := result["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected data map, got %T", result["data"])
	}

	health, ok := data["health"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected health map, got %T", data["health"])
	}
	if health["status"] != "healthy" {
		t.Errorf("health.status = %v, want healthy", health["status"])
	}
	if health["version"] != "test" {
		t.Errorf("health.version = %v, want test", health["version"])
	}
	if _, present := health["uptime"]; present {
		t.Errorf("uptime should not be present since it was not selected, got %v", health["uptime"])
	}

	version, ok := data["version"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected version map, got %T", data["version"])
	}
	if version["commit"] != "abc123" {
		t.Errorf("version.commit = %v, want abc123", version["commit"])
	}
}

func TestExecuteInvalidQuery(t *testing.T) {
	res, _ := newTestResolver(t)
	r := newRequest(t, "")

	result := res.Execute(r, `not a valid query {{{`, nil)
	if _, hasErr := result["errors"]; !hasErr {
		t.Fatal("expected errors for invalid query")
	}
	if result["data"] != nil {
		t.Errorf("expected nil data for invalid query, got %v", result["data"])
	}
}

func TestResolveURLNotFound(t *testing.T) {
	res, _ := newTestResolver(t)
	r := newRequest(t, "")

	result := res.Execute(r, `query { url(code: "missing") { short_code long_url } }`, nil)
	if _, hasErr := result["errors"]; hasErr {
		t.Fatalf("not-found should resolve to nil, not an error: %v", result["errors"])
	}
	data := result["data"].(map[string]interface{})
	if data["url"] != nil {
		t.Errorf("expected nil url, got %v", data["url"])
	}
}

func TestResolveURLFound(t *testing.T) {
	res, urlSvc := newTestResolver(t)
	ctx := context.Background()

	created, err := urlSvc.CreateURL(ctx, &model.CreateURLRequest{LongURL: "https://caslink.test/target"})
	if err != nil {
		t.Fatalf("CreateURL failed: %v", err)
	}

	r := newRequest(t, "")
	q := fmt.Sprintf(`query { url(code: "%s") { short_code long_url } }`, created.ShortCode)
	result := res.Execute(r, q, nil)
	if _, hasErr := result["errors"]; hasErr {
		t.Fatalf("unexpected errors: %v", result["errors"])
	}

	data := result["data"].(map[string]interface{})
	got, ok := data["url"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected url map, got %T", data["url"])
	}
	if got["long_url"] != "https://caslink.test/target" {
		t.Errorf("long_url = %v, want https://caslink.test/target", got["long_url"])
	}
	if got["short_code"] != created.ShortCode {
		t.Errorf("short_code = %v, want %v", got["short_code"], created.ShortCode)
	}
}

func TestResolveURLPrivateIsHiddenWithoutAuthentication(t *testing.T) {
	res, urlSvc := newTestResolver(t)
	privateURL, err := urlSvc.CreateURLForUser(context.Background(), 42, &model.CreateURLRequest{
		LongURL:    "https://caslink.test/private",
		Visibility: "private",
	})
	if err != nil {
		t.Fatalf("CreateURLForUser failed: %v", err)
	}

	query := fmt.Sprintf(`query { url(code: "%s") { long_url } }`, privateURL.ShortCode)
	result := res.Execute(newRequest(t, ""), query, nil)
	if _, hasErr := result["errors"]; hasErr {
		t.Fatalf("private URL query returned an error: %v", result["errors"])
	}
	data := result["data"].(map[string]interface{})
	if data["url"] != nil {
		t.Fatalf("private URL was exposed by public GraphQL: %v", data["url"])
	}
}
