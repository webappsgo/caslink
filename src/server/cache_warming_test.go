package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestBlocklistCacheValueContainsOnlyMetadata(t *testing.T) {
	updated := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	value := blocklistCacheValue([]service.BlocklistSourceStats{
		{ID: "feed-one", RuleCount: 3, LastUpdated: &updated, URL: "https://example.com/list?token=secret"},
		{ID: "feed-two", RuleCount: 2},
	})
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal blocklist metadata: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatalf("decode blocklist metadata: %v", err)
	}
	if got["total_rules"] != float64(5) {
		t.Fatalf("total_rules = %v, want 5", got["total_rules"])
	}
	sources, ok := got["sources"].([]any)
	if !ok || len(sources) != 2 {
		t.Fatalf("sources = %#v, want two metadata entries", got["sources"])
	}
	first, ok := sources[0].(map[string]any)
	if !ok || len(first) != 3 || first["id"] != "feed-one" || first["rule_count"] != float64(3) {
		t.Fatalf("first source = %#v, want only id, rule_count and updated_at", sources[0])
	}
	if _, ok := first["updated_at"]; !ok {
		t.Fatalf("blocklist cache includes an incomplete or sensitive shape: %s", encoded)
	}
	second, ok := sources[1].(map[string]any)
	if !ok || len(second) != 3 || second["updated_at"] != nil {
		t.Fatalf("source without update timestamp = %#v, want updated_at:null", sources[1])
	}
}

func TestGeoIPCacheValueContainsOnlyDatabaseMetadata(t *testing.T) {
	value := geoIPCacheValue([]map[string]any{{
		"file": "geo.mmdb", "database_type": "country", "build_epoch": int64(42), "size": int64(100), "internal_path": "/private/geo.mmdb",
	}})
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal GeoIP metadata: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatalf("decode GeoIP metadata: %v", err)
	}
	databases, ok := got["databases"].([]any)
	if !ok || len(databases) != 1 {
		t.Fatalf("databases = %#v, want one metadata entry", got["databases"])
	}
	database, ok := databases[0].(map[string]any)
	if !ok || len(database) != 4 || database["file"] != "geo.mmdb" || database["database_type"] != "country" || database["build_epoch"] != float64(42) || database["size"] != float64(100) {
		t.Fatalf("GeoIP cache = %s, want file, database_type, build_epoch and size only", encoded)
	}
}
