package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestReplicationPublisherLeaseUsesPersistentEpochAndStaleTakeover(t *testing.T) {
	address := os.Getenv("CASLINK_REPLICATION_TEST_VALKEY")
	if address == "" {
		t.Skip("set CASLINK_REPLICATION_TEST_VALKEY to run the Valkey lease integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cache := redis.NewClient(&redis.Options{Addr: address})
	defer func() { _ = cache.Close() }()
	if err := cache.Ping(ctx).Err(); err != nil {
		t.Fatalf("connect to Valkey: %v", err)
	}

	key := "caslink:test:publisher-lease"
	if err := cache.Del(ctx, key).Err(); err != nil {
		t.Fatal(err)
	}
	first := &ReplicationService{primary: &Store{Cache: cache}, nodeID: "node-a", leaseKey: key}
	second := &ReplicationService{primary: &Store{Cache: cache}, nodeID: "node-b", leaseKey: key}
	firstEpoch, err := first.acquireLease(ctx)
	if err != nil || firstEpoch != 1 {
		t.Fatalf("first lease epoch = %d, error=%v; want epoch 1", firstEpoch, err)
	}
	if ttl, err := cache.PTTL(ctx, key).Result(); err != nil || ttl != -1 {
		t.Fatalf("publisher lease TTL = %s, error=%v; want no expiry", ttl, err)
	}
	if epoch, err := second.acquireLease(ctx); err != nil || epoch != 0 {
		t.Fatalf("fresh lease takeover epoch = %d, error=%v; want no takeover", epoch, err)
	}

	var lease struct {
		Owner     string `json:"owner"`
		Epoch     int64  `json:"epoch"`
		RenewedAt int64  `json:"renewed_at"`
	}
	stored, err := cache.Get(ctx, key).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(stored, &lease); err != nil {
		t.Fatalf("decode persisted lease: %v", err)
	}
	if lease.Owner != "node-a" || lease.Epoch != firstEpoch || lease.RenewedAt == 0 {
		t.Fatalf("persisted lease = %+v", lease)
	}
	lease.RenewedAt -= replicationLeaseStaleAfter.Milliseconds() + 1
	stale, err := json.Marshal(lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Set(ctx, key, stale, 0).Err(); err != nil {
		t.Fatal(err)
	}
	secondEpoch, err := second.acquireLease(ctx)
	if err != nil || secondEpoch != firstEpoch+1 {
		t.Fatalf("stale lease takeover epoch = %d, error=%v; want epoch %d", secondEpoch, err, firstEpoch+1)
	}
	if err := first.renewLease(ctx, firstEpoch); err == nil {
		t.Fatal("stale owner renewed a lease after takeover")
	}
	first.releaseLease(ctx, firstEpoch)
	if owner, err := cache.Get(ctx, key).Bytes(); err != nil || string(owner) == "" {
		t.Fatalf("stale release removed the current lease: value=%q error=%v", owner, err)
	}
	if err := second.renewLease(ctx, secondEpoch); err != nil {
		t.Fatalf("current owner could not renew lease: %v", err)
	}
	second.releaseLease(ctx, secondEpoch)
	if exists, err := cache.Exists(ctx, key).Result(); err != nil || exists != 0 {
		t.Fatalf("current owner release exists=%d error=%v", exists, err)
	}
}

func TestNextStreamBatchRequiresCompleteOrderedTransaction(t *testing.T) {
	messages := []redis.XMessage{
		{ID: "4-0", Values: map[string]any{"event": `{"seq":4,"idx":0,"table":"usr_users","op":"delete","pk":{"id":1},"schema_version":"v1"}`, "batch_size": 2}},
		{ID: "4-1", Values: map[string]any{"event": `{"seq":4,"idx":1,"table":"usr_users","op":"delete","pk":{"id":2},"schema_version":"v1"}`, "batch_size": 2}},
	}
	if _, _, err := nextStreamBatch(messages[:1]); !errors.Is(err, errIncompleteReplicationBatch) {
		t.Fatalf("incomplete batch error = %v", err)
	}
	batch, count, err := nextStreamBatch(messages)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 || len(batch) != 2 || batch[0].Seq != 4 || batch[1].Idx != 1 {
		t.Fatalf("decoded batch = %#v, count=%d", batch, count)
	}
	malformed := append([]redis.XMessage(nil), messages...)
	malformed[1] = redis.XMessage{ID: "5-1", Values: map[string]any{"event": `{"seq":5,"idx":1,"table":"usr_users","op":"delete","pk":{"id":2},"schema_version":"v1"}`, "batch_size": 2}}
	if _, _, err := nextStreamBatch(malformed); err == nil {
		t.Fatal("batch accepted events with different transaction sequences")
	}
}

func TestReplicationBackoffCapsAtFiveMinutes(t *testing.T) {
	delay := 4 * time.Minute
	if got := nextReplicationBackoff(delay); got != 5*time.Minute {
		t.Fatalf("backoff = %s, want five minutes", got)
	}
}

func TestReplicationOutboxCleanupUsesSlowestAcknowledgement(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	for _, statement := range []string{
		`CREATE TABLE replication_sequence (id INTEGER PRIMARY KEY, seq BIGINT NOT NULL)`,
		`INSERT INTO replication_sequence(id,seq) VALUES(1,0)`,
		`CREATE TABLE replica_acks (node_id TEXT NOT NULL, replica TEXT NOT NULL, acked_seq BIGINT, updated_at TEXT NOT NULL, PRIMARY KEY(node_id,replica))`,
		`CREATE TABLE outbox (seq BIGINT NOT NULL, idx INTEGER NOT NULL, event TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(seq,idx))`,
	} {
		if _, err := st.ServerDB.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for seq := int64(1); seq <= 5; seq++ {
		if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO outbox(seq,idx,event,created_at) VALUES(?,0,'{}','now')`, seq); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO replica_acks(node_id,replica,acked_seq,updated_at) VALUES('node','fast',5,'now'),('node','slow',3,'now')`); err != nil {
		t.Fatal(err)
	}
	service := &ReplicationService{primary: st}
	retentionSeq, hasInventory, err := service.cleanupOutboxRows(ctx)
	if err != nil || !hasInventory || retentionSeq != 3 {
		t.Fatalf("cleanup boundary = %d, inventory=%t, error=%v; want 3, true, nil", retentionSeq, hasInventory, err)
	}
	var remaining int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE seq<3`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("events before retention boundary remaining=%d error=%v", remaining, err)
	}
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox`).Scan(&remaining); err != nil || remaining != 3 {
		t.Fatalf("retained events=%d error=%v; want sequences 3 through 5", remaining, err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO outbox(seq,idx,event,created_at) VALUES(1,0,'{}','now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO replica_acks(node_id,replica,acked_seq,updated_at) VALUES('node','new',NULL,'now')`); err != nil {
		t.Fatal(err)
	}
	retentionSeq, hasInventory, err = service.cleanupOutboxRows(ctx)
	if err != nil || hasInventory || retentionSeq != 0 {
		t.Fatalf("unacknowledged replica cleanup boundary = %d, inventory=%t, error=%v; want no pruning", retentionSeq, hasInventory, err)
	}
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE seq=1`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("unacknowledged event count=%d error=%v; want retained event", remaining, err)
	}
}

func TestReplicationReadsHaveOperationDeadlines(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	for _, statement := range []string{
		`CREATE TABLE outbox (seq BIGINT NOT NULL, idx INTEGER NOT NULL, event TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(seq,idx))`,
		`INSERT INTO replication_applied(id,seq) VALUES(1,7)`,
		`INSERT INTO outbox(seq,idx,event,created_at) VALUES(7,0,'{}','now')`,
	} {
		if _, err := st.ServerDB.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	db := &deadlineRecordingStoreDB{DatabaseAccess: st.ServerDB}
	st.ServerDB = db

	seq, err := st.LastAppliedSequence(ctx, ServerRole)
	if err != nil || seq != 7 {
		t.Fatalf("LastAppliedSequence = (%d, %v), want (7, nil)", seq, err)
	}
	service := &ReplicationService{primary: st}
	events, err := service.readPrimaryOutbox(ctx, 7)
	if err != nil || len(events) != 1 || events[0].seq != 7 || events[0].idx != 0 {
		t.Fatalf("readPrimaryOutbox = (%+v, %v), want one event at 7-0", events, err)
	}

	want := []time.Duration{5 * time.Second, 60 * time.Second}
	if len(db.deadlines) != len(want) {
		t.Fatalf("recorded %d query deadlines, want %d: %v", len(db.deadlines), len(want), db.deadlines)
	}
	for i, expected := range want {
		remaining := db.deadlines[i]
		if remaining < expected-time.Second || remaining > expected {
			t.Errorf("query %d remaining deadline = %s, want within one second of %s", i+1, remaining, expected)
		}
	}
}

func TestReplicationOutboxCleanupTrimsValkeyStreamAtAcknowledgedBoundary(t *testing.T) {
	address := os.Getenv("CASLINK_REPLICATION_TEST_VALKEY")
	if address == "" {
		t.Skip("set CASLINK_REPLICATION_TEST_VALKEY to run the Valkey retention integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cache := redis.NewClient(&redis.Options{Addr: address})
	defer func() { _ = cache.Close() }()
	if err := cache.Ping(ctx).Err(); err != nil {
		t.Fatalf("connect to Valkey: %v", err)
	}

	st := newSchemaTestStore(t)
	service := &ReplicationService{primary: st, streamKey: "caslink:test:retention"}
	st.Cache = cache
	if err := cache.Del(ctx, service.streamKey).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cache.Del(context.Background(), service.streamKey).Err() })
	for _, statement := range []string{
		`CREATE TABLE replication_sequence (id INTEGER PRIMARY KEY, seq BIGINT NOT NULL)`,
		`INSERT INTO replication_sequence(id,seq) VALUES(1,0)`,
		`CREATE TABLE replica_acks (node_id TEXT NOT NULL, replica TEXT NOT NULL, acked_seq BIGINT, updated_at TEXT NOT NULL, PRIMARY KEY(node_id,replica))`,
		`CREATE TABLE outbox (seq BIGINT NOT NULL, idx INTEGER NOT NULL, event TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(seq,idx))`,
	} {
		if _, err := st.ServerDB.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	for seq := int64(1); seq <= 5; seq++ {
		if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO outbox(seq,idx,event,created_at) VALUES(?,0,'{}','now')`, seq); err != nil {
			t.Fatal(err)
		}
		if err := cache.XAdd(ctx, &redis.XAddArgs{Stream: service.streamKey, ID: fmt.Sprintf("%d-0", seq), Values: map[string]any{"event": "{}"}}).Err(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO replica_acks(node_id,replica,acked_seq,updated_at) VALUES('node','fast',5,'now'),('node','slow',3,'now')`); err != nil {
		t.Fatal(err)
	}
	if err := service.CleanupOutbox(ctx); err != nil {
		t.Fatalf("clean acknowledged replication history: %v", err)
	}
	if length, err := cache.XLen(ctx, service.streamKey).Result(); err != nil || length != 3 {
		t.Fatalf("retained Valkey stream length=%d error=%v; want seq 3 through 5", length, err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO outbox(seq,idx,event,created_at) VALUES(1,0,'{}','now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO replica_acks(node_id,replica,acked_seq,updated_at) VALUES('node','new',NULL,'now')`); err != nil {
		t.Fatal(err)
	}
	if err := service.CleanupOutbox(ctx); err != nil {
		t.Fatalf("cleanup with unacknowledged replica: %v", err)
	}
	var retained int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE seq=1`).Scan(&retained); err != nil || retained != 1 {
		t.Fatalf("unacknowledged outbox event count=%d error=%v; want 1", retained, err)
	}
	if length, err := cache.XLen(ctx, service.streamKey).Result(); err != nil || length != 3 {
		t.Fatalf("stream length with unacknowledged replica=%d error=%v; want unchanged length 3", length, err)
	}
}

func TestParseReplicationStreamID(t *testing.T) {
	seq, idx, err := parseStreamID("9007199254740993-7")
	if err != nil || seq != 9007199254740993 || idx != 7 {
		t.Fatalf("parsed stream ID = %d-%d, error=%v", seq, idx, err)
	}
	if _, _, err := parseStreamID("invalid"); err == nil {
		t.Fatal("invalid stream ID was accepted")
	}
}

func TestSchemaVersionIncompatibleUsesNumericOrdering(t *testing.T) {
	for _, test := range []struct {
		candidate string
		current   string
		want      bool
	}{
		{candidate: "2.10", current: "2.9", want: true},
		{candidate: "2.8", current: "2.9", want: false},
		{candidate: "2.0.0-rc.10", current: "2.0.0-rc.2", want: true},
		{candidate: "2.0.0", current: "2.0.0-rc.10", want: true},
		{candidate: "2.0.0-alpha", current: "2.0.0-beta", want: false},
		{candidate: "schema-v1", current: "schema-v2", want: true},
	} {
		t.Run(test.candidate+"_vs_"+test.current, func(t *testing.T) {
			if got := schemaVersionIncompatible(test.candidate, test.current); got != test.want {
				t.Errorf("schemaVersionIncompatible(%q, %q) = %v, want %v", test.candidate, test.current, got, test.want)
			}
		})
	}
}

func TestReplicaHealthCheckIDValidatesAndNormalizesNames(t *testing.T) {
	for _, test := range []struct {
		name string
		want string
		ok   bool
	}{
		{name: "primary", want: "primary", ok: true},
		{name: "replica-eu_2", want: "replica_eu_2", ok: true},
		{name: "publisher", ok: false},
		{name: "Replica", ok: false},
		{name: "2replica", ok: false},
		{name: "replica..eu", ok: false},
		{name: "replica--eu", ok: false},
		{name: "", ok: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := replicaHealthCheckID(test.name)
			if got != test.want || ok != test.ok {
				t.Errorf("replicaHealthCheckID(%q) = (%q, %v), want (%q, %v)", test.name, got, ok, test.want, test.ok)
			}
		})
	}
}

func TestReplicationPublisherHealthCheckIsDistinctFromReplicaIDs(t *testing.T) {
	st := &Store{replication: &ReplicationService{status: map[string]string{
		"publisher": "healthy", "eu": "degraded",
	}}}
	checks := st.ReplicationHealthChecks()
	if checks["replication_publisher"] != "ok" || checks["replica_eu"] != "degraded" {
		t.Fatalf("replication health checks = %#v", checks)
	}
	if _, exists := checks["replica_publisher"]; exists {
		t.Fatalf("reserved publisher replica key was emitted: %#v", checks)
	}
}
