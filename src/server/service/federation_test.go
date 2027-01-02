package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

func federationTestService(t *testing.T, enabled bool) (*FederationService, *store.Store) {
	t.Helper()
	st := newFullSchemaStore(t)
	svc, err := NewFederationService(st, t.TempDir(), enabled)
	if err != nil {
		t.Fatalf("NewFederationService: %v", err)
	}
	return svc, st
}

func federationTestIdentity(t *testing.T) (FederationIdentity, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	digest := sha256.Sum256(public)
	id := hex.EncodeToString(digest[:])
	return FederationIdentity{ProtocolVersion: FederationProtocolVersion, NodeID: id, KeyID: id,
		PublicKey: base64.RawStdEncoding.EncodeToString(public), FeedURL: "https://1.1.1.1/api/v1/federation/announcements"}, private
}

func federationTestPeer(identity FederationIdentity) FederationPeer {
	return FederationPeer{Origin: "https://1.1.1.1", NodeID: identity.NodeID, KeyID: identity.KeyID, PublicKey: identity.PublicKey, Enabled: true}
}

func federationTestRequestSignature(private ed25519.PrivateKey, method, uri, nonce string, body []byte, now time.Time) (string, string) {
	timestamp := now.UTC().Format(time.RFC3339)
	message := CanonicalFederationRequest(method, uri, timestamp, nonce, body)
	return timestamp, base64.RawStdEncoding.EncodeToString(ed25519.Sign(private, message))
}

func federationTestFeed(t *testing.T, private ed25519.PrivateKey, keyID string, items []FederationAnnouncement) SignedFederationFeed {
	t.Helper()
	payload, err := json.Marshal(items)
	if err != nil {
		t.Fatalf("marshal feed: %v", err)
	}
	return SignedFederationFeed{KeyID: keyID, Signature: base64.RawStdEncoding.EncodeToString(ed25519.Sign(private, payload)), Data: items}
}

func federationTestURL(t *testing.T, st *store.Store, ownerID int64, code, target, visibility string) int64 {
	t.Helper()
	result, err := st.UsersDB.Exec(`INSERT INTO urls(short_code,long_url,title,description,user_id,visibility,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`,
		code, target, "Title "+code, "Description "+code, ownerID, visibility, time.Now().UTC(), time.Now().UTC())
	if err != nil {
		t.Fatalf("insert URL: %v", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("URL ID: %v", err)
	}
	return id
}

func TestURLDeletionWithSeparateDatabasesQueuesFederationTombstone(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	svc, err := NewFederationService(st, t.TempDir(), true)
	if err != nil {
		t.Fatalf("NewFederationService() error = %v", err)
	}

	ctx := context.Background()
	urlID := federationTestURL(t, st, 42, "separate-db-delete", "https://example.invalid/", "public")
	if err := svc.PublishURL(ctx, urlID, 42); err != nil {
		t.Fatalf("PublishURL() error = %v", err)
	}
	if err := NewURLService(st).DeleteURL(ctx, "separate-db-delete"); err != nil {
		t.Fatalf("DeleteURL() error = %v", err)
	}
	var queued int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM federation_tombstone_outbox`).Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("queued tombstones = %d, error = %v; want 1", queued, err)
	}
	if err := svc.drainTombstoneOutbox(ctx); err != nil {
		t.Fatalf("drainTombstoneOutbox() error = %v", err)
	}
	var tombstone, remaining int
	if err := st.UsersDB.QueryRow(`SELECT tombstone FROM federation_publications WHERE url_id=?`, urlID).Scan(&tombstone); err != nil || tombstone != 1 {
		t.Fatalf("publication tombstone = %d, error = %v; want 1", tombstone, err)
	}
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM federation_tombstone_outbox`).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("remaining tombstones = %d, error = %v; want 0", remaining, err)
	}
}

func TestFederationIdentityPersistsKeyAndEnforcesFilePermissions(t *testing.T) {
	st := newFullSchemaStore(t)
	dataDir := t.TempDir()
	first, err := NewFederationService(st, dataDir, false)
	if err != nil {
		t.Fatal(err)
	}
	identity := first.Identity("https://caslink.example/api/v1/federation/announcements")
	public, err := base64.RawStdEncoding.DecodeString(identity.PublicKey)
	if err != nil || len(public) != ed25519.PublicKeySize {
		t.Fatalf("invalid public key: length=%d error=%v", len(public), err)
	}
	digest := sha256.Sum256(public)
	wantID := hex.EncodeToString(digest[:])
	if identity.NodeID != wantID || identity.KeyID != wantID || identity.ProtocolVersion != FederationProtocolVersion {
		t.Fatalf("unexpected identity: %+v", identity)
	}
	if first.Enabled() {
		t.Fatal("federation should default to disabled")
	}
	keyPath := filepath.Join(dataDir, "federation", "ed25519.key")
	keyInfo, err := os.Stat(keyPath)
	if err != nil || keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("key mode = %v, error=%v; want 0600", keyInfo, err)
	}
	dirInfo, err := os.Stat(filepath.Dir(keyPath))
	if err != nil || dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("key directory mode = %v, error=%v; want 0700", dirInfo, err)
	}
	second, err := NewFederationService(st, dataDir, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := second.Identity(identity.FeedURL); got.NodeID != identity.NodeID || got.PublicKey != identity.PublicKey {
		t.Fatalf("identity changed on restart: first=%+v second=%+v", identity, got)
	}
	second.SetEnabled(false)
	second.SetEnabled(true)
	if !second.Enabled() {
		t.Fatal("enable toggle did not take effect")
	}
}

func TestFederationConstructorRejectsInvalidInputsAndSigningKey(t *testing.T) {
	if _, err := NewFederationService(nil, t.TempDir(), true); err == nil {
		t.Fatal("nil store was accepted")
	}
	st := newFullSchemaStore(t)
	dir := filepath.Join(t.TempDir(), "federation")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ed25519.key"), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFederationService(st, filepath.Dir(dir), true); err == nil || !strings.Contains(err.Error(), "invalid federation signing key") {
		t.Fatalf("malformed key error = %v", err)
	}
}

func TestFederationAuthenticateRequestRejectsReplayUntrustedAndInvalidSignatures(t *testing.T) {
	svc, _ := federationTestService(t, true)
	peer, private := federationTestIdentity(t)
	if err := svc.AddPeer(context.Background(), "https://1.1.1.1", peer); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	body := []byte(`{"cursor":"next"}`)
	nonce := "nonce-authentication-0001"
	timestamp, signature := federationTestRequestSignature(private, "GET", "/api/v1/feed", nonce, body, now)
	if err := svc.AuthenticateRequest(context.Background(), "GET", "/api/v1/feed", peer.NodeID, peer.KeyID, timestamp, nonce, signature, body, now); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	if err := svc.AuthenticateRequest(context.Background(), "GET", "/api/v1/feed", peer.NodeID, peer.KeyID, timestamp, nonce, signature, body, now); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replay error = %v", err)
	}
	stale := now.Add(-6 * time.Minute)
	staleNonce := "nonce-authentication-0002"
	staleTS, staleSig := federationTestRequestSignature(private, "GET", "/api/v1/feed", staleNonce, body, stale)
	if err := svc.AuthenticateRequest(context.Background(), "GET", "/api/v1/feed", peer.NodeID, peer.KeyID, staleTS, staleNonce, staleSig, body, now); err == nil || !strings.Contains(err.Error(), "timestamp") {
		t.Fatalf("stale timestamp error = %v", err)
	}
	for _, tc := range []struct {
		name, node, key, nonce, sig string
	}{
		{name: "short nonce", node: peer.NodeID, key: peer.KeyID, nonce: "short", sig: signature},
		{name: "untrusted peer", node: "unknown", key: peer.KeyID, nonce: "nonce-unknown-peer-00001", sig: signature},
		{name: "bad signature", node: peer.NodeID, key: peer.KeyID, nonce: "nonce-bad-signature-0001", sig: "bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := now.Format(time.RFC3339)
			if tc.name == "bad signature" {
				ts, _ = federationTestRequestSignature(private, "GET", "/api/v1/feed", tc.nonce, body, now)
			}
			if tc.name == "untrusted peer" {
				ts, tc.sig = federationTestRequestSignature(private, "GET", "/api/v1/feed", tc.nonce, body, now)
			}
			if err := svc.AuthenticateRequest(context.Background(), "GET", "/api/v1/feed", tc.node, tc.key, ts, tc.nonce, tc.sig, body, now); err == nil {
				t.Fatal("invalid request was accepted")
			}
		})
	}
	svc.SetEnabled(false)
	if err := svc.AuthenticateRequest(context.Background(), "GET", "/api/v1/feed", peer.NodeID, peer.KeyID, timestamp, "nonce-disabled-000001", signature, body, now); !errors.Is(err, ErrFederationDisabled) {
		t.Fatalf("disabled federation error = %v", err)
	}
}

func TestFederationRateLimitAllows100AndRejects101(t *testing.T) {
	svc, _ := federationTestService(t, true)
	peer, private := federationTestIdentity(t)
	if err := svc.AddPeer(context.Background(), "https://1.1.1.1", peer); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 100; i++ {
		nonce := "nonce-rate-limit-" + strings.Repeat("0", 4) + string(rune('A'+i%26)) + string(rune('A'+i/26))
		ts, sig := federationTestRequestSignature(private, "GET", "/feed", nonce, nil, now)
		if err := svc.AuthenticateRequest(context.Background(), "GET", "/feed", peer.NodeID, peer.KeyID, ts, nonce, sig, nil, now); err != nil {
			t.Fatalf("request %d rejected: %v", i+1, err)
		}
	}
	nonce := "nonce-rate-limit-over-100"
	ts, sig := federationTestRequestSignature(private, "GET", "/feed", nonce, nil, now)
	if err := svc.AuthenticateRequest(context.Background(), "GET", "/feed", peer.NodeID, peer.KeyID, ts, nonce, sig, nil, now); err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("request 101 error = %v", err)
	}
}

func TestFederationPublishFeedPaginationAndUnpublishTombstone(t *testing.T) {
	svc, st := federationTestService(t, true)
	owner := int64(5)
	first := federationTestURL(t, st, owner, "first", "https://user:pass@example.org/path?utm_source=x&keep=1#section", "public")
	second := federationTestURL(t, st, owner, "second", "https://example.net/second", "public")
	private := federationTestURL(t, st, owner, "private", "https://example.net/private", "private")
	if err := svc.PublishURL(context.Background(), first, owner); err != nil {
		t.Fatal(err)
	}
	if err := svc.PublishURL(context.Background(), first, owner); err != nil {
		t.Fatalf("repeat publication was not idempotent: %v", err)
	}
	if err := svc.PublishURL(context.Background(), private, owner); err == nil {
		t.Fatal("private URL was published")
	}
	if err := svc.PublishURL(context.Background(), first, owner+1); err == nil {
		t.Fatal("non-owner published URL")
	}
	if err := svc.PublishURL(context.Background(), second, owner); err != nil {
		t.Fatal(err)
	}
	since, until := time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(30*time.Second)
	page1, err := svc.Feed(context.Background(), "peer-1", since, until, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page1.Data) != 1 || !page1.Pagination.HasMore || page1.Pagination.Cursor == "" {
		t.Fatalf("first page = %+v", page1.Pagination)
	}
	if !VerifyFederationFeedSignature(svc.Identity("").PublicKey, page1.Signature, page1.Data) {
		t.Fatal("feed signature failed verification")
	}
	if strings.Contains(page1.Data[0].URL, "user:pass") || strings.Contains(page1.Data[0].URL, "utm_source") || strings.Contains(page1.Data[0].URL, "#section") {
		t.Fatalf("URL leaked credentials/tracking/fragment: %q", page1.Data[0].URL)
	}
	page2, err := svc.Feed(context.Background(), "peer-1", since, until, 1, page1.Pagination.Cursor)
	if err != nil || len(page2.Data) != 1 || page2.Data[0].ID == page1.Data[0].ID {
		t.Fatalf("second page = %+v, err=%v", page2, err)
	}
	if _, err := svc.Feed(context.Background(), "other-peer", since, until, 1, page1.Pagination.Cursor); err == nil {
		t.Fatal("cursor was accepted for another peer")
	}
	if _, err := svc.Feed(context.Background(), "peer-1", since, until, 0, ""); err == nil {
		t.Fatal("zero page size accepted")
	}
	if err := svc.UnpublishURL(context.Background(), first, owner+1); err == nil {
		t.Fatal("non-owner unpublished URL")
	}
	if err := svc.UnpublishURL(context.Background(), first, owner); err != nil {
		t.Fatal(err)
	}
	items, err := svc.Feed(context.Background(), "peer-1", since, time.Now().UTC().Add(time.Minute), 100, "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range items.Data {
		if item.Tombstone && item.URL == "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("unpublish did not yield a tombstone: %+v", items.Data)
	}
}

func TestFederationReadsHaveOperationDeadlines(t *testing.T) {
	svc, st := federationTestService(t, true)
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	if _, err := svc.ListPeers(context.Background()); err != nil {
		t.Fatalf("ListPeers: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 1)
	db.deadlines = nil
	if _, err := svc.ListReceived(context.Background(), 10); err != nil {
		t.Fatalf("ListReceived: %v", err)
	}
	requireQueryDeadline(t, db, 5*time.Second, 1)
	db.deadlines = nil
	now := time.Now().UTC()
	if _, err := svc.Feed(context.Background(), "deadline-peer", now.Add(-time.Minute), now, 10, ""); err != nil {
		t.Fatalf("Feed: %v", err)
	}
	if len(db.deadlines) != 3 {
		t.Fatalf("Feed recorded %d query deadlines, want 3", len(db.deadlines))
	}
	for index, want := range []time.Duration{60 * time.Second, 60 * time.Second, 15 * time.Second} {
		remaining := db.deadlines[index].remaining
		if remaining < want-time.Second || remaining > want {
			t.Errorf("federation query %d deadline has %s remaining, want within 1s of %s", index, remaining, want)
		}
	}
}

func TestFederationBulkWritesUseSixtySecondDeadline(t *testing.T) {
	svc, st := federationTestService(t, true)
	db := &deadlineRecordingDB{DatabaseAccess: st.UsersDB}
	st.UsersDB = db
	if _, err := svc.PurgeReceived(context.Background()); err != nil {
		t.Fatalf("PurgeReceived: %v", err)
	}
	requireWriteDeadline(t, db, 60*time.Second, 1)
}

func TestFederationReceiveRejectsInvalidFeedAndAppliesUpdatesIdempotently(t *testing.T) {
	svc, st := federationTestService(t, true)
	identity, private := federationTestIdentity(t)
	peer := federationTestPeer(identity)
	now := time.Now().UTC().Truncate(time.Second)
	since, until := now.Add(-time.Minute), now.Add(time.Minute)
	item := FederationAnnouncement{OriginNodeID: peer.NodeID, ID: "item-1", URL: "https://user:pw@example.org/path?utm_campaign=x&keep=y#frag", Title: "first", CreatedAt: now.Add(-30 * time.Second), UpdatedAt: now.Add(-10 * time.Second)}
	feed := federationTestFeed(t, private, peer.KeyID, []FederationAnnouncement{item})
	if err := svc.Receive(context.Background(), peer, feed, since, until); err != nil {
		t.Fatal(err)
	}
	if err := svc.Receive(context.Background(), peer, feed, since, until); err != nil {
		t.Fatalf("duplicate delivery failed: %v", err)
	}
	got, err := svc.ListReceived(context.Background(), 100)
	if err != nil || len(got) != 1 {
		t.Fatalf("received items=%d err=%v", len(got), err)
	}
	parsed, err := url.Parse(got[0].URL)
	if err != nil || parsed.User != nil || parsed.Fragment != "" || parsed.Query().Get("utm_campaign") != "" || parsed.Query().Get("keep") != "y" {
		t.Fatalf("received URL was not sanitized: %q (%v)", got[0].URL, err)
	}
	newer := item
	newer.Title, newer.UpdatedAt = "newer", now.Add(-5*time.Second)
	if err := svc.Receive(context.Background(), peer, federationTestFeed(t, private, peer.KeyID, []FederationAnnouncement{newer}), since, until); err != nil {
		t.Fatal(err)
	}
	if err := svc.Receive(context.Background(), peer, feed, since, until); err != nil {
		t.Fatal(err)
	}
	got, err = svc.ListReceived(context.Background(), 100)
	if err != nil || len(got) != 1 || got[0].Title != "newer" {
		t.Fatalf("older event overwrote newer event: %+v err=%v", got, err)
	}
	badKey := feed
	badKey.KeyID = "wrong-key"
	badSig := feed
	badSig.Signature = "invalid"
	badURL := item
	badURL.ID, badURL.URL = "bad-url", "javascript:alert(1)"
	badOrigin := item
	badOrigin.ID, badOrigin.OriginNodeID = "bad-origin", "other-node"
	outOfRange := item
	outOfRange.ID, outOfRange.UpdatedAt = "out-of-range", until
	for _, tc := range []struct {
		name string
		feed SignedFederationFeed
	}{
		{name: "key", feed: badKey},
		{name: "signature", feed: badSig},
		{name: "URL", feed: federationTestFeed(t, private, peer.KeyID, []FederationAnnouncement{badURL})},
		{name: "origin", feed: federationTestFeed(t, private, peer.KeyID, []FederationAnnouncement{badOrigin})},
		{name: "timestamp", feed: federationTestFeed(t, private, peer.KeyID, []FederationAnnouncement{outOfRange})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := svc.Receive(context.Background(), peer, tc.feed, since, until); err == nil {
				t.Fatal("invalid feed was accepted")
			}
		})
	}
	conflict := item
	conflict.ID = "conflict"
	if _, err := st.UsersDB.Exec(`INSERT INTO federation_received(origin_node_id,announcement_id,url,created_at,updated_at) VALUES(?,?,?,?,?)`, "other-origin", conflict.ID, conflict.URL, conflict.CreatedAt, conflict.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	if err := svc.Receive(context.Background(), peer, federationTestFeed(t, private, peer.KeyID, []FederationAnnouncement{conflict}), since, until); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("conflicting ID error = %v", err)
	}
	tombstone := item
	tombstone.Tombstone, tombstone.URL, tombstone.UpdatedAt = true, "", now
	if err := svc.Receive(context.Background(), peer, federationTestFeed(t, private, peer.KeyID, []FederationAnnouncement{tombstone}), since, until); err != nil {
		t.Fatal(err)
	}
	got, err = svc.ListReceived(context.Background(), 100)
	if err != nil || len(got) != 1 || got[0].ID != "conflict" {
		t.Fatalf("tombstone did not delete remote item: %+v err=%v", got, err)
	}
	if _, err := svc.PurgeReceived(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestFederationPeerTrustAndDestinationValidation(t *testing.T) {
	svc, _ := federationTestService(t, true)
	peer, _ := federationTestIdentity(t)
	for _, origin := range []string{"http://1.1.1.1", "https://user@1.1.1.1", "https://1.1.1.1/path", "https://127.0.0.1", "https://1.1.1.1?x=1"} {
		if err := svc.AddPeer(context.Background(), origin, peer); err == nil {
			t.Errorf("unsafe peer origin %q was accepted", origin)
		}
	}
	if err := svc.AddPeer(context.Background(), "https://1.1.1.1", peer); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddPeer(context.Background(), "https://1.1.1.1/", peer); err != nil {
		t.Fatalf("normalized AddPeer should be idempotent: %v", err)
	}
	peers, err := svc.ListPeers(context.Background())
	if err != nil || len(peers) != 1 || !peers[0].Enabled || peers[0].Origin != "https://1.1.1.1" {
		t.Fatalf("ListPeers = %+v err=%v", peers, err)
	}
	if err := svc.SetPeerEnabled(context.Background(), "https://1.1.1.1", false); err != nil {
		t.Fatal(err)
	}
	changed, _ := federationTestIdentity(t)
	if err := svc.AddPeer(context.Background(), "https://1.1.1.1", changed); err == nil || !strings.Contains(err.Error(), "rotation") {
		t.Fatalf("changed key was accepted without rotation: %v", err)
	}
	if err := svc.RotatePeerKey(context.Background(), "https://1.1.1.1", changed); err != nil {
		t.Fatal(err)
	}
	peers, err = svc.ListPeers(context.Background())
	if err != nil || len(peers) != 1 || peers[0].KeyID != changed.KeyID || !peers[0].Enabled {
		t.Fatalf("rotated peer = %+v err=%v", peers, err)
	}
	if err := svc.RotatePeerKey(context.Background(), "https://2.2.2.2", changed); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("rotate missing peer error = %v", err)
	}
	if err := svc.RemovePeer(context.Background(), "https://1.1.1.1"); err != nil {
		t.Fatal(err)
	}
}

func TestFederationSyncSkipsDisabledPeersAndRejectsPrivateIPs(t *testing.T) {
	svc, st := federationTestService(t, false)
	if err := svc.SyncAll(context.Background(), "/api/v1"); err != nil {
		t.Fatalf("disabled SyncAll: %v", err)
	}
	peer, _ := federationTestIdentity(t)
	if _, err := st.UsersDB.Exec(`INSERT INTO federation_peers(origin,node_id,key_id,public_key,enabled,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`, "https://127.0.0.1", peer.NodeID, peer.KeyID, peer.PublicKey, time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	svc.SetEnabled(true)
	if err := svc.syncPeer(context.Background(), FederationPeer{Origin: "https://127.0.0.1"}, "/api/v1"); err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("private destination error = %v", err)
	}
	if err := svc.SetPeerEnabled(context.Background(), "https://127.0.0.1", false); err != nil {
		t.Fatal(err)
	}
	if err := svc.SyncAll(context.Background(), "/api/v1"); err != nil {
		t.Fatalf("SyncAll should skip disabled peer: %v", err)
	}
}

func TestFederationURLAndPublicIPHelpers(t *testing.T) {
	got := sanitizeFederatedURL("https://user:secret@example.org/path?utm_source=x&gclid=y&keep=z#fragment")
	if got != "https://example.org/path?keep=z" {
		t.Fatalf("sanitized URL = %q", got)
	}
	if got := sanitizeFederatedURL(":bad url"); got != "" {
		t.Fatalf("malformed URL = %q", got)
	}
	for _, tc := range []struct {
		ip   string
		want bool
	}{{"1.1.1.1", true}, {"2606:4700:4700::1111", true}, {"127.0.0.1", false}, {"10.0.0.1", false}, {"192.0.2.1", false}, {"100.64.0.1", false}, {"::1", false}, {"", false}} {
		t.Run(tc.ip, func(t *testing.T) {
			if got := publicFederationIP(net.ParseIP(tc.ip)); got != tc.want {
				t.Fatalf("publicFederationIP(%q)=%v, want %v", tc.ip, got, tc.want)
			}
		})
	}
	if VerifyFederationFeedSignature("invalid", "invalid", nil) {
		t.Fatal("invalid feed credentials unexpectedly verified")
	}
}
