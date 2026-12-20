package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestClusterSetupRecoveryMarkerRotationAndClaim(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	if _, err := st.ServerDB.ExecContext(ctx, `CREATE TABLE srv_cluster_state(key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatal(err)
	}
	cluster := NewClusterService(st)
	if err := cluster.SetSetupRecoveryMarker(ctx, config.SetupRecoveryMarker{Scope: "credentials", Hash: strings.Repeat("a", 64), ReplacesRestore: true}); err != nil {
		t.Fatal(err)
	}
	marker, pending, err := cluster.SetupRecoveryMarker(ctx)
	if err != nil || !pending || marker.Scope != "credentials" || !marker.ReplacesRestore {
		t.Fatalf("marker=%+v pending=%v err=%v", marker, pending, err)
	}
	token, err := cluster.RotateSetupRecoveryToken(ctx)
	if err != nil || token == "" {
		t.Fatalf("RotateSetupRecoveryToken = %q, %v", token, err)
	}
	digest := sha256.Sum256([]byte(token))
	marker, pending, err = cluster.SetupRecoveryMarker(ctx)
	if err != nil || !pending || marker.Hash != hex.EncodeToString(digest[:]) || !marker.ReplacesRestore {
		t.Fatalf("rotated marker=%+v pending=%v err=%v", marker, pending, err)
	}
	first, won, err := cluster.ClaimSetupRecovery(ctx)
	if err != nil || !won {
		t.Fatalf("first recovery claim=%q won=%v err=%v", first, won, err)
	}
	if _, won, err := cluster.ClaimSetupRecovery(ctx); err != nil || won {
		t.Fatalf("concurrent recovery claim won=%v err=%v", won, err)
	}
	if err := cluster.ReleaseSetupRecoveryClaim(ctx, first); err != nil {
		t.Fatal(err)
	}
	if _, won, err := cluster.ClaimSetupRecovery(ctx); err != nil || !won {
		t.Fatalf("recovery claim after release won=%v err=%v", won, err)
	}
	if err := cluster.DeleteSetupRecoveryMarker(ctx); err != nil {
		t.Fatal(err)
	}
	if _, pending, err := cluster.SetupRecoveryMarker(ctx); err != nil || pending {
		t.Fatalf("marker pending=%v err=%v after deletion", pending, err)
	}
}

func TestClusterSetupRecoveryClaimAllowsStaleTakeover(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	if _, err := st.ServerDB.ExecContext(ctx, `CREATE TABLE srv_cluster_state(key TEXT NOT NULL,node_id TEXT NOT NULL DEFAULT '',value TEXT NOT NULL,updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(key,node_id))`); err != nil {
		t.Fatal(err)
	}
	cluster := NewClusterService(st)
	old, _ := json.Marshal(clusterSetupRecoveryClaim{RequestID: "crashed-request", ClaimedAt: time.Now().Add(-time.Minute - time.Second).Unix()})
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO srv_cluster_state(key,node_id,value,updated_at) VALUES('recovery.claim','',?,?)`, string(old), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	requestID, won, err := cluster.ClaimSetupRecovery(ctx)
	if err != nil || !won || requestID == "" || requestID == "crashed-request" {
		t.Fatalf("stale claim takeover request=%q won=%v err=%v", requestID, won, err)
	}
}
