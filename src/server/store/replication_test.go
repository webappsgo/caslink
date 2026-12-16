package store

import (
	"errors"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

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
