package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/server/store"
)

const FederationProtocolVersion = "1"

var ErrFederationDisabled = errors.New("federation is disabled")

// FederationIdentity is the stable public identity advertised by discovery.
type FederationIdentity struct {
	ProtocolVersion string `json:"protocol_version"`
	NodeID          string `json:"node_id"`
	KeyID           string `json:"key_id"`
	PublicKey       string `json:"public_key"`
	FeedURL         string `json:"feed_url"`
}

// FederationAnnouncement contains only the public fields approved by SPEC.md.
type FederationAnnouncement struct {
	OriginNodeID string    `json:"origin_node_id"`
	ID           string    `json:"id"`
	URL          string    `json:"url"`
	Title        string    `json:"title,omitempty"`
	Description  string    `json:"description,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	Tombstone    bool      `json:"tombstone,omitempty"`
}

type SignedFederationFeed struct {
	KeyID      string                   `json:"key_id"`
	Signature  string                   `json:"signature"`
	Data       []FederationAnnouncement `json:"data"`
	Pagination FederationPagination     `json:"pagination"`
}

type FederationPagination struct {
	Limit   int    `json:"limit"`
	Cursor  string `json:"cursor,omitempty"`
	HasMore bool   `json:"has_more"`
}

type FederationPeer struct {
	Origin      string     `json:"origin"`
	NodeID      string     `json:"node_id"`
	KeyID       string     `json:"key_id"`
	PublicKey   string     `json:"public_key"`
	Enabled     bool       `json:"enabled"`
	SyncCursor  string     `json:"sync_cursor,omitempty"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	RetryAt     *time.Time `json:"retry_at,omitempty"`
}

type FederationService struct {
	store   *store.Store
	private ed25519.PrivateKey
	public  ed25519.PublicKey
	keyID   string
	nodeID  string
	enabled atomic.Bool
}

func writeFederationSchema(ctx context.Context, st *store.Store, statement string) error {
	return st.WriteSchema(ctx, store.UsersRole, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, statement)
		return err
	})
}

func execFederationWrite(ctx context.Context, db store.DatabaseAccess, statement string, args ...any) (sql.Result, error) {
	writeCtx, cancelWrite := context.WithTimeout(ctx, 10*time.Second)
	defer cancelWrite()
	return db.ExecContext(writeCtx, statement, args...)
}

func execFederationBulkWrite(ctx context.Context, db store.DatabaseAccess, statement string, args ...any) (sql.Result, error) {
	if writer, ok := db.(interface {
		ExecContextWithTimeout(context.Context, time.Duration, string, ...any) (sql.Result, error)
	}); ok {
		return writer.ExecContextWithTimeout(ctx, 60*time.Second, statement, args...)
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, 60*time.Second)
	defer cancelWrite()
	return db.ExecContext(writeCtx, statement, args...)
}

func NewFederationService(st *store.Store, dataDir string, enabled bool) (*FederationService, error) {
	if st == nil || st.UsersDB == nil {
		return nil, errors.New("federation requires a users database")
	}
	if err := initFederationTombstoneOutbox(st); err != nil {
		return nil, err
	}
	schemaCtx, schemaCancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer schemaCancel()
	if err := writeFederationSchema(schemaCtx, st, `CREATE TABLE IF NOT EXISTS federation_publications (
		announcement_id TEXT PRIMARY KEY, url_id INTEGER NOT NULL UNIQUE, origin_node_id TEXT NOT NULL,
		created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL, tombstone BOOLEAN NOT NULL DEFAULT 0)`); err != nil {
		return nil, err
	}
	if err := writeFederationSchema(schemaCtx, st, `CREATE TABLE IF NOT EXISTS federation_received (
		origin_node_id TEXT NOT NULL, announcement_id TEXT NOT NULL, url TEXT NOT NULL, title TEXT NOT NULL DEFAULT '',
		description TEXT NOT NULL DEFAULT '', created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL,
		tombstone BOOLEAN NOT NULL DEFAULT 0, PRIMARY KEY(origin_node_id, announcement_id))`); err != nil {
		return nil, err
	}
	if err := writeFederationSchema(schemaCtx, st, `CREATE TABLE IF NOT EXISTS federation_peers (
		origin TEXT PRIMARY KEY, node_id TEXT NOT NULL UNIQUE, key_id TEXT NOT NULL, public_key TEXT NOT NULL,
		enabled BOOLEAN NOT NULL DEFAULT 1, sync_cursor TEXT NOT NULL DEFAULT '', last_success DATETIME,
		last_error TEXT NOT NULL DEFAULT '', retry_at DATETIME, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)`); err != nil {
		return nil, err
	}
	if err := writeFederationSchema(schemaCtx, st, `CREATE TABLE IF NOT EXISTS federation_nonces (
		peer_node_id TEXT NOT NULL, nonce_hash TEXT NOT NULL, expires_at DATETIME NOT NULL,
		PRIMARY KEY(peer_node_id, nonce_hash))`); err != nil {
		return nil, err
	}
	if err := writeFederationSchema(schemaCtx, st, `CREATE TABLE IF NOT EXISTS federation_rate_limits (
		peer_node_id TEXT PRIMARY KEY, window_started_at DATETIME NOT NULL, request_count INTEGER NOT NULL)`); err != nil {
		return nil, err
	}
	if err := writeFederationSchema(schemaCtx, st, `CREATE TABLE IF NOT EXISTS federation_cursors (
		cursor_hash TEXT PRIMARY KEY, peer_node_id TEXT NOT NULL, since_at DATETIME NOT NULL,
		until_at DATETIME NOT NULL, offset_value INTEGER NOT NULL, expires_at DATETIME NOT NULL)`); err != nil {
		return nil, err
	}
	schemaCancel()
	keyDir := filepath.Join(dataDir, "federation")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		return nil, fmt.Errorf("create federation key directory: %w", err)
	}
	if err := os.Chmod(keyDir, 0700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(keyDir, "ed25519.key")
	private, err := os.ReadFile(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		_, private, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		tmp, e := os.CreateTemp(keyDir, ".ed25519-*")
		if e != nil {
			return nil, e
		}
		if e = tmp.Chmod(0600); e == nil {
			_, e = tmp.Write(private)
		}
		if closeErr := tmp.Close(); e == nil {
			e = closeErr
		}
		if e == nil {
			e = os.Rename(tmp.Name(), keyPath)
		}
		if e != nil {
			_ = os.Remove(tmp.Name())
			return nil, fmt.Errorf("persist federation identity: %w", e)
		}
	} else if err != nil {
		return nil, err
	}
	if len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid federation signing key")
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		return nil, err
	}
	priv := ed25519.PrivateKey(append([]byte(nil), private...))
	pub := priv.Public().(ed25519.PublicKey)
	digest := sha256.Sum256(pub)
	id := hex.EncodeToString(digest[:])
	svc := &FederationService{store: st, private: priv, public: pub, keyID: id, nodeID: id}
	svc.enabled.Store(enabled)
	return svc, nil
}

func initFederationTombstoneOutbox(st *store.Store) error {
	if st == nil || st.UsersDB == nil {
		return errors.New("federation tombstone storage is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	return writeFederationSchema(ctx, st, `CREATE TABLE IF NOT EXISTS federation_tombstone_outbox (announcement_id TEXT PRIMARY KEY, updated_at DATETIME NOT NULL)`)
}

func (s *FederationService) Enabled() bool { return s != nil && s.enabled.Load() }
func (s *FederationService) SetEnabled(enabled bool) {
	if s != nil {
		s.enabled.Store(enabled)
	}
}
func (s *FederationService) Identity(feedURL string) FederationIdentity {
	return FederationIdentity{ProtocolVersion: FederationProtocolVersion, NodeID: s.nodeID, KeyID: s.keyID, PublicKey: base64.RawStdEncoding.EncodeToString(s.public), FeedURL: feedURL}
}
func (s *FederationService) Sign(body []byte) string {
	return base64.RawStdEncoding.EncodeToString(ed25519.Sign(s.private, body))
}

func CanonicalFederationRequest(method, requestURI, timestamp, nonce string, body []byte) []byte {
	digest := sha256.Sum256(body)
	return []byte(strings.ToUpper(method) + "\n" + requestURI + "\n" + timestamp + "\n" + nonce + "\n" + hex.EncodeToString(digest[:]))
}

func (s *FederationService) AuthenticateRequest(ctx context.Context, method, uri, nodeID, keyID, timestamp, nonce, signature string, body []byte, now time.Time) error {
	if !s.Enabled() {
		return ErrFederationDisabled
	}
	when, err := time.Parse(time.RFC3339, timestamp)
	if err != nil || when.Before(now.Add(-5*time.Minute)) || when.After(now.Add(5*time.Minute)) {
		return errors.New("invalid federation timestamp")
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		return errors.New("invalid federation nonce")
	}
	var raw string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT public_key FROM federation_peers WHERE node_id=? AND key_id=? AND enabled=1`, nodeID, keyID).Scan(&raw)
	cancelQuery()
	if err != nil {
		return errors.New("untrusted federation peer")
	}
	pub, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid pinned peer key")
	}
	sig, err := base64.RawStdEncoding.DecodeString(signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), CanonicalFederationRequest(method, uri, timestamp, nonce, body), sig) {
		return errors.New("invalid federation signature")
	}
	hash := sha256.Sum256([]byte(nonce))
	nonceHash := hex.EncodeToString(hash[:])
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM federation_nonces WHERE expires_at < ?`, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO federation_nonces(peer_node_id,nonce_hash,expires_at) VALUES(?,?,?)`, nodeID, nonceHash, now.Add(10*time.Minute)); err != nil {
			return errors.New("replayed federation nonce")
		}
		var started time.Time
		var count int
		err := tx.QueryRowContext(ctx, `SELECT window_started_at,request_count FROM federation_rate_limits WHERE peer_node_id=?`, nodeID).Scan(&started, &count)
		switch err {
		case sql.ErrNoRows:
			_, err = tx.ExecContext(ctx, `INSERT INTO federation_rate_limits(peer_node_id,window_started_at,request_count) VALUES(?,?,1)`, nodeID, now)
		case nil:
			if now.Sub(started) >= time.Minute {
				_, err = tx.ExecContext(ctx, `UPDATE federation_rate_limits SET window_started_at=?,request_count=1 WHERE peer_node_id=?`, now, nodeID)
			} else if count >= 100 {
				return errors.New("federation peer rate limit exceeded")
			} else {
				_, err = tx.ExecContext(ctx, `UPDATE federation_rate_limits SET request_count=request_count+1 WHERE peer_node_id=?`, nodeID)
			}
		}
		return err
	})
}

func (s *FederationService) PublishURL(ctx context.Context, urlID int64, ownerID int64) error {
	if !s.Enabled() {
		return ErrFederationDisabled
	}
	var visibility string
	var password sql.NullString
	var expiry sql.NullTime
	var uid sql.NullInt64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT visibility,password_hash,expires_at,user_id FROM urls WHERE id=?`, urlID).Scan(&visibility, &password, &expiry, &uid)
	cancelQuery()
	if err != nil {
		return err
	}
	if visibility != "public" || password.Valid || (expiry.Valid && expiry.Time.Before(time.Now())) || !uid.Valid || uid.Int64 != ownerID {
		return errors.New("link is not eligible for federation")
	}
	var id string
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT announcement_id FROM federation_publications WHERE url_id=?`, urlID).Scan(&id)
	cancelQuery()
	switch err {
	case sql.ErrNoRows:
		id, err = randomFederationID()
		if err != nil {
			return err
		}
		_, err = execFederationWrite(ctx, s.store.UsersDB, `INSERT INTO federation_publications(announcement_id,url_id,origin_node_id,created_at,updated_at,tombstone) VALUES(?,?,?,?,?,0)`, id, urlID, s.nodeID, time.Now().UTC(), time.Now().UTC())
	case nil:
		_, err = execFederationWrite(ctx, s.store.UsersDB, `UPDATE federation_publications SET tombstone=0,updated_at=? WHERE url_id=?`, time.Now().UTC(), urlID)
	}
	return err
}

func (s *FederationService) UnpublishURL(ctx context.Context, urlID int64, ownerID int64) error {
	if !s.Enabled() {
		return ErrFederationDisabled
	}
	var ok int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT 1 FROM urls WHERE id=? AND user_id=?`, urlID, ownerID).Scan(&ok)
	cancelQuery()
	if err != nil {
		return err
	}
	res, err := execFederationWrite(ctx, s.store.UsersDB, `UPDATE federation_publications SET tombstone=1,updated_at=? WHERE url_id=?`, time.Now().UTC(), urlID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *FederationService) IsPublished(ctx context.Context, urlID int64) bool {
	var published bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	return s.store.UsersDB.QueryRowContext(queryCtx, `SELECT (tombstone=0) FROM federation_publications WHERE url_id=?`, urlID).Scan(&published) == nil && published
}

func (s *FederationService) Feed(ctx context.Context, peerID string, since, until time.Time, limit int, cursor string) (*SignedFederationFeed, error) {
	if !s.Enabled() {
		return nil, ErrFederationDisabled
	}
	if err := s.drainTombstoneOutbox(ctx); err != nil {
		return nil, err
	}
	if err := s.pruneFederationCursors(ctx, time.Now().UTC()); err != nil {
		return nil, err
	}
	if limit < 1 || limit > 100 || until.Before(since) || until.After(time.Now().Add(time.Minute)) {
		return nil, errors.New("invalid feed range or limit")
	}
	offset := 0
	if cursor != "" {
		h := sha256.Sum256([]byte(cursor))
		key := hex.EncodeToString(h[:])
		var storedSince, storedUntil, expiresAt time.Time
		queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
		err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT offset_value,since_at,until_at,expires_at FROM federation_cursors WHERE cursor_hash=? AND peer_node_id=?`, key, peerID).Scan(&offset, &storedSince, &storedUntil, &expiresAt)
		cancelQuery()
		if err != nil || !expiresAt.After(time.Now().UTC()) || !storedSince.Equal(since) || !storedUntil.Equal(until) {
			return nil, errors.New("invalid or expired cursor")
		}
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT p.announcement_id,p.origin_node_id,COALESCE(u.long_url,''),COALESCE(u.title,''),COALESCE(u.description,''),p.created_at,p.updated_at,u.updated_at,(p.tombstone OR u.id IS NULL) FROM federation_publications p LEFT JOIN urls u ON u.id=p.url_id WHERE (CASE WHEN u.updated_at>p.updated_at THEN u.updated_at ELSE p.updated_at END)>=? AND (CASE WHEN u.updated_at>p.updated_at THEN u.updated_at ELSE p.updated_at END)<? ORDER BY CASE WHEN u.updated_at>p.updated_at THEN u.updated_at ELSE p.updated_at END,p.announcement_id LIMIT ? OFFSET ?`, since, until, limit+1, offset)
	if err != nil {
		return nil, err
	}
	items := make([]FederationAnnouncement, 0, limit)
	for rows.Next() {
		var a FederationAnnouncement
		var publishedAt time.Time
		var urlUpdatedAt sql.NullTime
		if err := rows.Scan(&a.ID, &a.OriginNodeID, &a.URL, &a.Title, &a.Description, &a.CreatedAt, &publishedAt, &urlUpdatedAt, &a.Tombstone); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		a.UpdatedAt = publishedAt
		if urlUpdatedAt.Valid && urlUpdatedAt.Time.After(a.UpdatedAt) {
			a.UpdatedAt = urlUpdatedAt.Time
		}
		if a.Tombstone {
			a.URL = ""
		} else {
			a.URL = sanitizeFederatedURL(a.URL)
		}
		items = append(items, a)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close federation feed rows: %w", err)
	}
	more := len(items) > limit
	if more {
		items = items[:limit]
	}
	payload, err := json.Marshal(items)
	if err != nil {
		return nil, err
	}
	feed := &SignedFederationFeed{KeyID: s.keyID, Signature: s.Sign(payload), Data: items, Pagination: FederationPagination{Limit: limit, HasMore: more}}
	if more {
		token, err := randomFederationToken()
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256([]byte(token))
		_, err = execFederationWrite(ctx, s.store.UsersDB, `INSERT INTO federation_cursors(cursor_hash,peer_node_id,since_at,until_at,offset_value,expires_at) VALUES(?,?,?,?,?,?)`, hex.EncodeToString(h[:]), peerID, since, until, offset+limit, time.Now().Add(15*time.Minute))
		if err != nil {
			return nil, err
		}
		feed.Pagination.Cursor = token
	}
	return feed, nil
}

func (s *FederationService) pruneFederationCursors(ctx context.Context, now time.Time) error {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 60*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT cursor_hash,expires_at FROM federation_cursors`)
	if err != nil {
		return err
	}
	var expired []string
	for rows.Next() {
		var hash string
		var expires time.Time
		if err := rows.Scan(&hash, &expires); err != nil {
			return errors.Join(err, rows.Close())
		}
		if !expires.After(now) {
			expired = append(expired, hash)
		}
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, hash := range expired {
		if _, err := execFederationWrite(ctx, s.store.UsersDB, `DELETE FROM federation_cursors WHERE cursor_hash=?`, hash); err != nil {
			return err
		}
	}
	return nil
}

func (s *FederationService) drainTombstoneOutbox(ctx context.Context) error {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 60*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT announcement_id,updated_at FROM federation_tombstone_outbox`)
	if err != nil {
		return err
	}
	type pending struct {
		id string
		at time.Time
	}
	items := []pending{}
	for rows.Next() {
		var item pending
		if err := rows.Scan(&item.id, &item.at); err != nil {
			return errors.Join(err, rows.Close())
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range items {
		if err := s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE federation_publications SET tombstone=1,updated_at=? WHERE announcement_id=?`, item.at, item.id); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM federation_tombstone_outbox WHERE announcement_id=?`, item.id)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *FederationService) Receive(ctx context.Context, peer FederationPeer, feed SignedFederationFeed, since, until time.Time) error {
	if !s.Enabled() {
		return ErrFederationDisabled
	}
	if feed.KeyID != peer.KeyID {
		return errors.New("feed key does not match pinned key")
	}
	pub, err := base64.RawStdEncoding.DecodeString(peer.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid pinned key")
	}
	payload, err := json.Marshal(feed.Data)
	if err != nil {
		return err
	}
	sig, err := base64.RawStdEncoding.DecodeString(feed.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), payload, sig) {
		return errors.New("invalid feed signature")
	}
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, a := range feed.Data {
			if a.OriginNodeID != peer.NodeID || a.ID == "" || a.CreatedAt.After(a.UpdatedAt) || a.UpdatedAt.Before(since) || !a.UpdatedAt.Before(until) || a.UpdatedAt.After(time.Now().Add(5*time.Minute)) {
				return errors.New("invalid announcement origin or timestamp")
			}
			if !a.Tombstone {
				u, e := url.ParseRequestURI(a.URL)
				if e != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return errors.New("invalid announcement URL")
				}
			}
			var existingOrigin string
			e := tx.QueryRowContext(ctx, `SELECT origin_node_id FROM federation_received WHERE announcement_id=?`, a.ID).Scan(&existingOrigin)
			if e == nil && existingOrigin != a.OriginNodeID {
				return errors.New("announcement ID conflicts with another origin")
			}
			if e != nil && e != sql.ErrNoRows {
				return e
			}
			if a.Tombstone {
				if _, e = tx.ExecContext(ctx, `DELETE FROM federation_received WHERE origin_node_id=? AND announcement_id=?`, a.OriginNodeID, a.ID); e != nil {
					return e
				}
			} else if _, e = tx.ExecContext(ctx, `INSERT INTO federation_received(origin_node_id,announcement_id,url,title,description,created_at,updated_at,tombstone) VALUES(?,?,?,?,?,?,?,0) ON CONFLICT(origin_node_id,announcement_id) DO UPDATE SET url=excluded.url,title=excluded.title,description=excluded.description,updated_at=excluded.updated_at WHERE excluded.updated_at>federation_received.updated_at`, a.OriginNodeID, a.ID, sanitizeFederatedURL(a.URL), a.Title, a.Description, a.CreatedAt, a.UpdatedAt); e != nil {
				return e
			}
		}
		return nil
	})
}

func (s *FederationService) ListPeers(ctx context.Context) ([]FederationPeer, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT origin,node_id,key_id,public_key,enabled,sync_cursor,last_success,last_error,retry_at FROM federation_peers ORDER BY origin`)
	if err != nil {
		return nil, err
	}
	out := []FederationPeer{}
	for rows.Next() {
		var p FederationPeer
		var success, retry sql.NullTime
		if err := rows.Scan(&p.Origin, &p.NodeID, &p.KeyID, &p.PublicKey, &p.Enabled, &p.SyncCursor, &success, &p.LastError, &retry); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		if success.Valid {
			p.LastSuccess = &success.Time
		}
		if retry.Valid {
			p.RetryAt = &retry.Time
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close federation peer rows: %w", err)
	}
	return out, nil
}

func (s *FederationService) ListReceived(ctx context.Context, limit int) ([]FederationAnnouncement, error) {
	if limit < 1 || limit > 100 {
		limit = 50
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT origin_node_id,announcement_id,url,title,description,created_at,updated_at FROM federation_received WHERE tombstone=0 ORDER BY updated_at DESC,announcement_id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	items := []FederationAnnouncement{}
	for rows.Next() {
		var item FederationAnnouncement
		if err := rows.Scan(&item.OriginNodeID, &item.ID, &item.URL, &item.Title, &item.Description, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close received federation rows: %w", err)
	}
	return items, nil
}

func (s *FederationService) PurgeReceived(ctx context.Context) (int64, error) {
	result, err := execFederationBulkWrite(ctx, s.store.UsersDB, `DELETE FROM federation_received`)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// SyncAll pulls each enabled peer independently. A peer failure is persisted
// and does not prevent sync attempts for other peers.
func (s *FederationService) SyncAll(ctx context.Context, apiPath string) error {
	if !s.Enabled() {
		return nil
	}
	peers, err := s.ListPeers(ctx)
	if err != nil {
		return err
	}
	var first error
	for _, peer := range peers {
		if !peer.Enabled {
			continue
		}
		if err := s.syncPeerWithRetry(ctx, peer, apiPath); err != nil {
			if first == nil {
				first = err
			}
		}
	}
	return first
}

func (s *FederationService) syncPeerWithRetry(ctx context.Context, peer FederationPeer, apiPath string) error {
	delays := []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 30 * time.Second}
	var last error
	for attempt, delay := range delays {
		if delay > 0 {
			_, _ = execFederationWrite(ctx, s.store.UsersDB, `UPDATE federation_peers SET retry_at=?,updated_at=? WHERE origin=?`, time.Now().Add(delay), time.Now().UTC(), peer.Origin)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		last = s.syncPeer(ctx, peer, apiPath)
		if last == nil {
			return nil
		}
		next := attempt + 1
		if next >= len(delays) {
			next = len(delays) - 1
		}
		_, _ = execFederationWrite(ctx, s.store.UsersDB, `UPDATE federation_peers SET last_error=?,retry_at=?,updated_at=? WHERE origin=?`, federationErrorCode(last), time.Now().Add(delays[next]), time.Now().UTC(), peer.Origin)
	}
	return last
}

func (s *FederationService) syncPeer(ctx context.Context, peer FederationPeer, apiPath string) error {
	base, err := url.Parse(peer.Origin)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := resolvePublicFederationHost(ctx, host)
		if err != nil {
			return nil, err
		}
		var last error
		for _, ip := range ips {
			conn, e := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return conn, nil
			}
			last = e
		}
		return nil, last
	}}}
	defer client.CloseIdleConnections()
	since := time.Unix(0, 0).UTC()
	if peer.LastSuccess != nil {
		since = peer.LastSuccess.UTC()
	}
	until := time.Now().UTC()
	cursor := ""
	for pages := 0; pages < 1000; pages++ {
		q := url.Values{"since": {since.Format(time.RFC3339)}, "until": {until.Format(time.RFC3339)}, "limit": {"100"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		path := strings.TrimRight(apiPath, "/") + "/federation/announcements"
		target := base.ResolveReference(&url.URL{Path: path, RawQuery: q.Encode()}).String()
		var raw []byte
		err := httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
			req, requestErr := http.NewRequestWithContext(requestCtx, http.MethodGet, target, nil)
			if requestErr != nil {
				return nil, requestErr
			}
			timestamp := time.Now().UTC().Format(time.RFC3339)
			nonce, nonceErr := randomFederationToken()
			if nonceErr != nil {
				return nil, nonceErr
			}
			req.Header.Set("X-Caslink-Node-ID", s.nodeID)
			req.Header.Set("X-Caslink-Key-ID", s.keyID)
			req.Header.Set("X-Caslink-Timestamp", timestamp)
			req.Header.Set("X-Caslink-Nonce", nonce)
			req.Header.Set("X-Caslink-Signature", s.Sign(CanonicalFederationRequest(req.Method, req.URL.RequestURI(), timestamp, nonce, nil)))
			return req, nil
		}, func(resp *http.Response) error {
			if resp.StatusCode != http.StatusOK {
				return httpretry.StatusError(resp)
			}
			var readErr error
			raw, readErr = io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
			if readErr == nil && len(raw) > 2<<20 {
				return errors.New("federation response exceeds size limit")
			}
			return readErr
		})
		if err != nil {
			return err
		}
		var envelope struct {
			OK   bool `json:"ok"`
			Data struct {
				KeyID         string                   `json:"key_id"`
				Signature     string                   `json:"signature"`
				Announcements []FederationAnnouncement `json:"announcements"`
			} `json:"data"`
			Pagination struct {
				Limit   int    `json:"limit"`
				Cursor  string `json:"cursor"`
				HasMore bool   `json:"has_more"`
			} `json:"pagination"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil || !envelope.OK {
			return errors.New("invalid federation response envelope")
		}
		feed := SignedFederationFeed{KeyID: envelope.Data.KeyID, Signature: envelope.Data.Signature, Data: envelope.Data.Announcements}
		if err := s.Receive(ctx, peer, feed, since, until); err != nil {
			return err
		}
		if !envelope.Pagination.HasMore {
			break
		}
		if envelope.Pagination.Cursor == "" {
			return errors.New("peer response omitted pagination cursor")
		}
		cursor = envelope.Pagination.Cursor
		if pages == 999 {
			return errors.New("peer feed exceeded page limit")
		}
	}
	_, err = execFederationWrite(ctx, s.store.UsersDB, `UPDATE federation_peers SET last_success=?,last_error='',retry_at=NULL,updated_at=? WHERE origin=?`, until, until, peer.Origin)
	return err
}

func federationErrorCode(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "signature"):
		return "invalid_signature"
	case strings.Contains(message, "status"):
		return "peer_http_error"
	case strings.Contains(message, "resolve") || strings.Contains(message, "address"):
		return "peer_address_rejected"
	case strings.Contains(message, "timeout"):
		return "peer_timeout"
	default:
		return "sync_failed"
	}
}

func (s *FederationService) AddPeer(ctx context.Context, origin string, id FederationIdentity) error {
	if !s.Enabled() {
		return ErrFederationDisabled
	}
	origin, id, err := validateFederationPeer(ctx, origin, id)
	if err != nil {
		return err
	}
	var oldKey string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT key_id FROM federation_peers WHERE origin=?`, origin).Scan(&oldKey)
	cancelQuery()
	if err == nil && oldKey != id.KeyID {
		return errors.New("peer key change requires explicit rotation")
	}
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == sql.ErrNoRows {
		_, err = execFederationWrite(ctx, s.store.UsersDB, `INSERT INTO federation_peers(origin,node_id,key_id,public_key,enabled,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`, origin, id.NodeID, id.KeyID, id.PublicKey, time.Now().UTC(), time.Now().UTC())
		return err
	}
	_, err = execFederationWrite(ctx, s.store.UsersDB, `UPDATE federation_peers SET enabled=1,updated_at=? WHERE origin=?`, time.Now().UTC(), origin)
	return err
}

func (s *FederationService) RotatePeerKey(ctx context.Context, origin string, id FederationIdentity) error {
	if !s.Enabled() {
		return ErrFederationDisabled
	}
	origin, id, err := validateFederationPeer(ctx, origin, id)
	if err != nil {
		return err
	}
	res, err := execFederationWrite(ctx, s.store.UsersDB, `UPDATE federation_peers SET node_id=?,key_id=?,public_key=?,enabled=1,last_error='',retry_at=NULL,updated_at=? WHERE origin=?`, id.NodeID, id.KeyID, id.PublicKey, time.Now().UTC(), origin)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func validateFederationPeer(ctx context.Context, origin string, id FederationIdentity) (string, FederationIdentity, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", id, errors.New("peer origin must be a clean HTTPS origin")
	}
	if err := validateFederationHost(ctx, u.Hostname()); err != nil {
		return "", id, err
	}
	pub, err := base64.RawStdEncoding.DecodeString(id.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", id, errors.New("invalid peer public key")
	}
	d := sha256.Sum256(pub)
	key := hex.EncodeToString(d[:])
	if id.KeyID != key || id.NodeID != key || id.ProtocolVersion != FederationProtocolVersion {
		return "", id, errors.New("discovered peer identity is inconsistent")
	}
	return strings.TrimSuffix(u.String(), "/"), id, nil
}

func validateFederationHost(ctx context.Context, hostname string) error {
	_, err := resolvePublicFederationHost(ctx, hostname)
	return err
}

func resolvePublicFederationHost(ctx context.Context, hostname string) ([]net.IP, error) {
	if ip := net.ParseIP(hostname); ip != nil {
		if !publicFederationIP(ip) {
			return nil, errors.New("peer origin resolves to a non-public address")
		}
		return []net.IP{ip}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, hostname)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("peer origin could not be resolved")
	}
	public := make([]net.IP, 0, len(ips))
	for _, addr := range ips {
		if !publicFederationIP(addr.IP) {
			return nil, errors.New("peer origin resolves to a non-public address")
		}
		public = append(public, addr.IP)
	}
	return public, nil
}

func publicFederationIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	for _, cidr := range []string{"100.64.0.0/10", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

func (s *FederationService) SetPeerEnabled(ctx context.Context, origin string, enabled bool) error {
	res, err := execFederationWrite(ctx, s.store.UsersDB, `UPDATE federation_peers SET enabled=?,updated_at=? WHERE origin=?`, enabled, time.Now().UTC(), origin)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
func (s *FederationService) RemovePeer(ctx context.Context, origin string) error {
	_, err := execFederationWrite(ctx, s.store.UsersDB, `DELETE FROM federation_peers WHERE origin=?`, origin)
	return err
}
func sanitizeFederatedURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User = nil
	u.Fragment = ""
	q := u.Query()
	for _, k := range []string{"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "gclid", "fbclid", "ref"} {
		q.Del(k)
	}
	u.RawQuery = q.Encode()
	return u.String()
}
func randomFederationID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func randomFederationToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// VerifyFederationFeedSignature canonicalizes the feed data exactly as the publisher does.
func VerifyFederationFeedSignature(publicKey, signature string, data []FederationAnnouncement) bool {
	pub, e := base64.RawStdEncoding.DecodeString(publicKey)
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, e := base64.RawStdEncoding.DecodeString(signature)
	if e != nil {
		return false
	}
	b, e := json.Marshal(data)
	return e == nil && ed25519.Verify(ed25519.PublicKey(pub), bytes.TrimSpace(b), sig)
}
