package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestAppendAndReplayRowEventBatch(t *testing.T) {
	st := newSchemaTestStore(t)
	st.driver = "postgres"
	st.cacheType = "valkey"
	st.Cache = redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	t.Cleanup(func() { _ = st.Cache.Close() })
	ctx := context.Background()
	if _, err := st.ServerDB.ExecContext(ctx, `CREATE TABLE row_event_probe (id INTEGER PRIMARY KEY, exact_value TEXT, enabled BOOLEAN, occurred_at TEXT, binary_value BLOB, note TEXT)`); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE TABLE srv_replication_sequence (id INTEGER PRIMARY KEY, seq BIGINT NOT NULL)`,
		`INSERT INTO srv_replication_sequence(id,seq) VALUES(1,0)`,
		`CREATE TABLE srv_replication_outbox (seq BIGINT NOT NULL, idx INTEGER NOT NULL, event_json TEXT NOT NULL, PRIMARY KEY(seq,idx))`,
	} {
		if _, err := st.ServerDB.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	changes := []RowEvent{{
		Table: "row_event_probe",
		Op:    "upsert",
		PK:    map[string]any{"id": int64(1)},
		Row: map[string]any{
			"id": int64(1), "exact_value": int64(math.MaxInt64), "enabled": true,
			"occurred_at":  time.Date(2026, 12, 15, 20, 30, 40, 123456789, time.FixedZone("offset", -5*60*60)),
			"binary_value": []byte{0, 1, 255}, "note": "héllo",
		},
	}}
	var recorded []RowEvent
	if err := st.Write(ctx, ServerRole, func(tx *sql.Tx) error {
		var err error
		recorded, err = st.AppendRowEventBatch(ctx, tx, "schema-v1", changes)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(recorded) != 1 || recorded[0].Seq != 1 || recorded[0].Idx != 0 {
		t.Fatalf("recorded batch = %#v, want sequence 1 index 0", recorded)
	}
	got, err := st.RowEventBatch(ctx, recorded[0].Seq)
	if err != nil || len(got) != 1 {
		t.Fatalf("read outbox batch = %#v, error = %v", got, err)
	}
	st.driver = "sqlite"
	var eventDocument map[string]any
	if err := json.Unmarshal(mustJSON(t, got[0]), &eventDocument); err != nil {
		t.Fatal(err)
	}
	if eventDocument["schema_version"] != "schema-v1" || eventDocument["seq"] != float64(1) {
		t.Fatalf("event document = %#v", eventDocument)
	}
	if gotBinary, ok := got[0].Row["binary_value"].(string); !ok || gotBinary != base64.RawURLEncoding.EncodeToString([]byte{0, 1, 255}) {
		t.Fatalf("binary event encoding = %#v", got[0].Row["binary_value"])
	}
	if err := st.ApplyRowEventBatch(ctx, ServerRole, got); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyRowEventBatch(ctx, ServerRole, got); err != nil {
		t.Fatalf("replay should be idempotent: %v", err)
	}
	var note string
	var enabled bool
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT note,enabled FROM row_event_probe WHERE id=1`).Scan(&note, &enabled); err != nil {
		t.Fatal(err)
	}
	if note != "héllo" || !enabled {
		t.Fatalf("replica row note=%q enabled=%v", note, enabled)
	}
	var binaryValue []byte
	var exactValue string
	var occurredAt string
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT exact_value,occurred_at,binary_value FROM row_event_probe WHERE id=1`).Scan(&exactValue, &occurredAt, &binaryValue); err != nil {
		t.Fatal(err)
	}
	if exactValue != "9223372036854775807" || occurredAt != "2026-12-16T01:30:40.123456789Z" || string(binaryValue) != string([]byte{0, 1, 255}) {
		t.Fatalf("replicated portable values = %q, %q, %v", exactValue, occurredAt, binaryValue)
	}
}

func TestApplyRowEventBatchRejectsGapsAndMalformedBatches(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	gap := []RowEvent{{Seq: 2, Idx: 0, Table: "urls", Op: "delete", PK: map[string]any{"id": 1}, SchemaVersion: "v1"}}
	if err := st.ApplyRowEventBatch(ctx, ServerRole, gap); err == nil {
		t.Fatal("replica accepted a gap before sequence 1")
	}
	malformed := []RowEvent{
		{Seq: 1, Idx: 0, Table: "urls", Op: "delete", PK: map[string]any{"id": 1}, SchemaVersion: "v1"},
		{Seq: 1, Idx: 2, Table: "urls", Op: "delete", PK: map[string]any{"id": 2}, SchemaVersion: "v1"},
	}
	if err := st.ApplyRowEventBatch(ctx, ServerRole, malformed); err == nil {
		t.Fatal("replica accepted non-contiguous event indexes")
	}
}

func TestRowEventIntegerEncodingUsesStringBeyondJSONExactRange(t *testing.T) {
	got, err := encodeRowEventValue(int64(1<<53 + 1))
	if err != nil || got != "9007199254740993" {
		t.Fatalf("large integer encoding = %#v, error = %v", got, err)
	}
	got, err = encodeRowEventValue(int64(1 << 53))
	if err != nil || got != int64(1<<53) {
		t.Fatalf("boundary integer encoding = %#v, error = %v", got, err)
	}
}

func TestRowEventFloat64UsesDecimalText(t *testing.T) {
	for value, want := range map[float64]string{
		0.1:   "0.1",
		1e20:  "100000000000000000000",
		-1.25: "-1.25",
	} {
		got, err := encodeRowEventValue(value)
		if err != nil {
			t.Fatalf("encode %v: %v", value, err)
		}
		if got != want {
			t.Errorf("encode %v = %#v, want decimal text %q", value, got, want)
		}
	}
	for _, value := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := encodeRowEventValue(value); err == nil {
			t.Errorf("encode non-finite value %v succeeded", value)
		}
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
