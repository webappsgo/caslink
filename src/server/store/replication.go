package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/caslink/src/config"
)

const (
	replicationLeaseTTL = 30 * time.Second
	replicationReadSize = 128
)

var replicaNamePattern = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$`)

// ReplicaTarget is one replica enabled for synchronization on this node.
// The target Store is owned by the replication service and closed with it.
type ReplicaTarget struct {
	Name  string
	Store *Store
}

// ReplicationService publishes committed outbox rows once per primary and
// consumes the durable stream independently for each local replica.
type ReplicationService struct {
	primary       *Store
	clusterID     string
	nodeID        string
	schemaVersion string
	interval      time.Duration
	targets       []ReplicaTarget
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	mu            sync.RWMutex
	status        map[string]string
	checkOrder    []string
	streamKey     string
	leaseKey      string
}

// StartReplication starts the leased publisher and one durable stream reader
// for each replica whose sync setting is enabled by the caller.
func (s *Store) StartReplication(ctx context.Context, clusterID, nodeID, schemaVersion string, interval time.Duration, targets []ReplicaTarget) error {
	if s == nil || !s.ClusterEnabled() || strings.TrimSpace(clusterID) == "" || strings.TrimSpace(nodeID) == "" || strings.TrimSpace(schemaVersion) == "" {
		return errors.New("mixed-mode replication requires a remote cluster primary, Valkey/Redis, cluster/node IDs and schema version")
	}
	if interval <= 0 {
		return errors.New("mixed-mode sync interval must be positive")
	}
	if s.replication != nil {
		return errors.New("mixed-mode replication is already running")
	}
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		checkID, validName := replicaHealthCheckID(target.Name)
		if !validName || target.Store == nil {
			return errors.New("mixed-mode replica requires a name and store")
		}
		if _, exists := seen[checkID]; exists {
			return fmt.Errorf("duplicate Mixed Mode replica name %q", target.Name)
		}
		seen[checkID] = struct{}{}
		if target.Store == s {
			return fmt.Errorf("replica %q has an unsupported local topology", target.Name)
		}
	}
	serviceCtx, cancel := context.WithCancel(ctx)
	service := &ReplicationService{
		primary: s, clusterID: clusterID, nodeID: nodeID, schemaVersion: schemaVersion,
		interval: interval, targets: append([]ReplicaTarget(nil), targets...), ctx: serviceCtx,
		cancel: cancel, status: make(map[string]string), checkOrder: []string{"replication_publisher"},
		streamKey: fmt.Sprintf("caslink:replication:%s:events", clusterID),
		leaseKey:  fmt.Sprintf("caslink:replication:%s:publisher", clusterID),
	}
	s.replication = service
	service.wg.Add(1)
	go service.publisherLoop()
	for _, target := range service.targets {
		checkID, _ := replicaHealthCheckID(target.Name)
		service.checkOrder = append(service.checkOrder, "replica_"+checkID)
		service.wg.Add(1)
		go service.replicaLoop(target)
	}
	return nil
}

// OpenReplicationTargets opens and migrates the local node's enabled replica
// databases. A per-replica false sync value excludes that target entirely.
func OpenReplicationTargets(primaryDriver string, syncEnabled bool, replicas []config.DatabaseReplicaConfig, dataDir, backupDir string) ([]ReplicaTarget, error) {
	if len(replicas) == 0 || !syncEnabled {
		return nil, nil
	}
	if primaryDriver == "sqlite" || primaryDriver == "libsql" || primaryDriver == "turso" {
		return nil, errors.New("mixed-mode replicas require a remote shared primary database")
	}
	targets := make([]ReplicaTarget, 0, len(replicas))
	seen := make(map[string]struct{}, len(replicas))
	closeTargets := func() {
		for _, target := range targets {
			_ = target.Store.Close()
		}
	}
	for _, replica := range replicas {
		if replica.Sync != nil && !*replica.Sync {
			continue
		}
		name := strings.TrimSpace(replica.Name)
		checkID, validName := replicaHealthCheckID(name)
		if !validName || strings.TrimSpace(replica.URL) == "" || strings.TrimSpace(replica.Driver) == "" {
			closeTargets()
			return nil, errors.New("each Mixed Mode replica requires a stable kebab-case or snake_case name, driver and url")
		}
		if _, exists := seen[checkID]; exists {
			closeTargets()
			return nil, fmt.Errorf("duplicate Mixed Mode replica name %q", name)
		}
		seen[checkID] = struct{}{}
		driver, host, port, dbName, username, password, sslMode, _, err := resolveRuntimeDatabase(config.DatabaseConfig{Driver: replica.Driver, URL: replica.URL})
		if err != nil {
			closeTargets()
			return nil, fmt.Errorf("parse Mixed Mode replica %q connection: %w", name, err)
		}
		if normalizeReplicaDriver(driver) != normalizeReplicaDriver(replica.Driver) {
			closeTargets()
			return nil, fmt.Errorf("mixed-mode replica %q URL driver does not match its configured driver", name)
		}
		replicaStore, err := openStoreWithDBDir(driver, host, port, dbName, username, password, sslMode, dataDir, filepath.Join(dataDir, "db"), backupDir)
		if err != nil {
			closeTargets()
			return nil, fmt.Errorf("open and migrate Mixed Mode replica %q: %w", name, err)
		}
		targets = append(targets, ReplicaTarget{Name: name, Store: replicaStore})
	}
	return targets, nil
}

func replicaHealthCheckID(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if !replicaNamePattern.MatchString(name) {
		return "", false
	}
	checkID := strings.ReplaceAll(name, "-", "_")
	if checkID == "publisher" {
		return "", false
	}
	return checkID, true
}

func normalizeReplicaDriver(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "postgres", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "sqlserver"
	case "sqlite":
		return "sqlite"
	default:
		return strings.ToLower(strings.TrimSpace(driver))
	}
}

// Close stops the publisher and replica consumers, releases any held lease,
// then closes replica stores owned by the service.
func (r *ReplicationService) Close() error {
	if r == nil {
		return nil
	}
	r.cancel()
	r.wg.Wait()
	var result error
	for _, target := range r.targets {
		if err := target.Store.Close(); err != nil {
			result = errors.Join(result, fmt.Errorf("close replica %s: %w", target.Name, err))
		}
	}
	return result
}

// ReplicationStatus returns the local health state for enabled replicas.
func (s *Store) ReplicationStatus() map[string]string {
	if s == nil || s.replication == nil {
		return map[string]string{}
	}
	s.replication.mu.RLock()
	defer s.replication.mu.RUnlock()
	status := make(map[string]string, len(s.replication.status))
	for name, state := range s.replication.status {
		status[name] = state
	}
	return status
}

// ReplicationHealthChecks exposes only stable public-safe component keys and
// the finite health values required by PART 13.
func (s *Store) ReplicationHealthChecks() map[string]string {
	statuses := s.ReplicationStatus()
	checks := make(map[string]string, len(statuses))
	for name, status := range statuses {
		if name == "publisher" {
			checks["replication_publisher"] = "ok"
			if status != "healthy" {
				checks["replication_publisher"] = "degraded"
			}
			continue
		}
		checkID, validName := replicaHealthCheckID(name)
		if !validName {
			continue
		}
		key := "replica_" + checkID
		checks[key] = "ok"
		if status != "healthy" {
			checks[key] = "degraded"
		}
	}
	return checks
}

func (s *Store) ReplicationHealthCheckOrder() []string {
	if s == nil || s.replication == nil {
		return nil
	}
	s.replication.mu.RLock()
	defer s.replication.mu.RUnlock()
	return append([]string(nil), s.replication.checkOrder...)
}

func (r *ReplicationService) setStatus(name, status string) {
	r.mu.Lock()
	r.status[name] = status
	r.mu.Unlock()
}

func (r *ReplicationService) publisherLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		if err := r.publishOnce(r.ctx); err != nil && !errors.Is(err, context.Canceled) {
			r.setStatus("publisher", "degraded")
			slog.Warn("mixed mode publisher failed", "error", err)
		} else {
			r.setStatus("publisher", "healthy")
		}
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *ReplicationService) publishOnce(ctx context.Context) error {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return fmt.Errorf("create publisher lease token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)
	acquired, err := r.primary.Cache.SetNX(ctx, r.leaseKey, token, replicationLeaseTTL).Result()
	if err != nil || !acquired {
		return err
	}
	defer r.primary.Cache.Eval(context.Background(), `if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end`, []string{r.leaseKey}, token)
	if err := r.publishOutbox(ctx, token); err != nil {
		return err
	}
	return nil
}

func (r *ReplicationService) publishOutbox(ctx context.Context, token string) error {
	lastID := "0-0"
	entries, err := r.primary.Cache.XRevRangeN(ctx, r.streamKey, "+", "-", 1).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("read replication stream tail: %w", err)
	}
	if len(entries) > 0 {
		lastID = entries[0].ID
	}
	lastSeq, _, err := parseStreamID(lastID)
	if err != nil {
		return err
	}
	rows, err := r.primary.ServerDB.QueryContext(ctx, `SELECT seq,idx,event_json FROM replication_outbox WHERE seq>=? ORDER BY seq,idx`, lastSeq)
	if err != nil {
		return fmt.Errorf("read primary replication outbox: %w", err)
	}
	type outboxEvent struct {
		seq, idx int64
		payload  string
	}
	var pending []outboxEvent
	for rows.Next() {
		var item outboxEvent
		if err := rows.Scan(&item.seq, &item.idx, &item.payload); err != nil {
			_ = rows.Close()
			return err
		}
		pending = append(pending, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for offset := 0; offset < len(pending); {
		if err := r.renewLease(ctx, token); err != nil {
			return err
		}
		seq := pending[offset].seq
		batch, err := r.primary.RowEventBatch(ctx, seq)
		if err != nil {
			return err
		}
		for idx := range batch {
			if err := r.renewLease(ctx, token); err != nil {
				return err
			}
			item := pending[offset+idx]
			if item.seq != seq || item.idx != int64(idx) {
				return fmt.Errorf("primary outbox has a gap in sequence %d at index %d", seq, idx)
			}
			var event RowEvent
			if err := json.Unmarshal([]byte(item.payload), &event); err != nil {
				return fmt.Errorf("decode primary outbox event %d-%d: %w", seq, idx, err)
			}
			id := fmt.Sprintf("%d-%d", seq, idx)
			if err := r.primary.Cache.XAdd(ctx, &redis.XAddArgs{Stream: r.streamKey, ID: id, Values: map[string]any{"event": item.payload, "batch_size": len(batch)}}).Err(); err != nil {
				present, lookupErr := r.primary.Cache.XRangeN(ctx, r.streamKey, id, id, 1).Result()
				if lookupErr != nil || len(present) != 1 || fmt.Sprint(present[0].Values["event"]) != item.payload {
					return fmt.Errorf("publish row event %s table=%s: %w", id, event.Table, err)
				}
			}
		}
		offset += len(batch)
	}
	return nil
}

func (r *ReplicationService) renewLease(ctx context.Context, token string) error {
	renewed, err := r.primary.Cache.Eval(ctx, `if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end`, []string{r.leaseKey}, token, replicationLeaseTTL.Milliseconds()).Int()
	if err != nil || renewed != 1 {
		return errors.Join(errors.New("publisher lease was lost"), err)
	}
	return nil
}

func (r *ReplicationService) replicaLoop(target ReplicaTarget) {
	defer r.wg.Done()
	consumerID := r.nodeID + ":" + target.Name
	r.setStatus(target.Name, "healthy")
	lastSeq, err := target.Store.LastAppliedSequence(context.Background(), ServerRole)
	if err != nil {
		r.setStatus(target.Name, "degraded")
		slog.Warn("mixed mode replica cursor read failed", "replica", target.Name, "error", err)
		lastSeq = 0
	}
	readID := fmt.Sprintf("%d-0", lastSeq)
	var pending []redis.XMessage
	backoff := time.Second
	for r.ctx.Err() == nil {
		if len(pending) == 0 {
			streams, readErr := r.primary.Cache.XRead(r.ctx, &redis.XReadArgs{Streams: []string{r.streamKey, readID}, Count: replicationReadSize, Block: r.interval}).Result()
			if readErr != nil && !errors.Is(readErr, redis.Nil) {
				if !r.waitRetry(backoff) {
					return
				}
				backoff = nextReplicationBackoff(backoff)
				continue
			}
			backoff = time.Second
			for _, stream := range streams {
				pending = append(pending, stream.Messages...)
			}
			if len(pending) > 0 {
				readID = pending[len(pending)-1].ID
			}
		}
		batch, count, err := nextStreamBatch(pending)
		if errors.Is(err, errIncompleteReplicationBatch) {
			streams, readErr := r.primary.Cache.XRead(r.ctx, &redis.XReadArgs{Streams: []string{r.streamKey, readID}, Count: replicationReadSize, Block: r.interval}).Result()
			if readErr != nil && !errors.Is(readErr, redis.Nil) {
				if !r.waitRetry(backoff) {
					return
				}
				backoff = nextReplicationBackoff(backoff)
				continue
			}
			for _, stream := range streams {
				pending = append(pending, stream.Messages...)
			}
			if len(pending) > 0 {
				readID = pending[len(pending)-1].ID
			}
			continue
		}
		if err != nil {
			r.setStatus(target.Name, "degraded")
			if !r.waitRetry(backoff) {
				return
			}
			backoff = nextReplicationBackoff(backoff)
			continue
		}
		if schemaVersionIncompatible(batch[0].SchemaVersion, r.schemaVersion) {
			r.setStatus(target.Name, "schema_mismatch")
			return
		}
		if err := target.Store.ApplyRowEventBatch(r.ctx, ServerRole, batch); err != nil {
			failedEvent := batch[0]
			var applyErr *RowEventApplyError
			if errors.As(err, &applyErr) {
				failedEvent = applyErr.Event
			}
			slog.Warn("mixed mode replica event failed", "table", failedEvent.Table, "seq", failedEvent.Seq, "error", err)
			r.setStatus(target.Name, "degraded")
			if !r.waitRetry(backoff) {
				return
			}
			backoff = nextReplicationBackoff(backoff)
			continue
		}
		if err := r.acknowledge(ctxOrBackground(r.ctx), consumerID, batch); err != nil {
			r.setStatus(target.Name, "degraded")
			if !r.waitRetry(backoff) {
				return
			}
			backoff = nextReplicationBackoff(backoff)
			continue
		}
		lastSeq = batch[0].Seq
		pending = pending[count:]
		if len(pending) == 0 {
			readID = fmt.Sprintf("%d-0", lastSeq)
		}
		r.setStatus(target.Name, "healthy")
		backoff = time.Second
	}
}

func schemaVersionIncompatible(candidate, current string) bool {
	candidateCore, candidatePre, candidateValid := splitSchemaVersion(candidate)
	currentCore, currentPre, currentValid := splitSchemaVersion(current)
	if !candidateValid || !currentValid {
		return candidate != current
	}
	for idx := 0; idx < len(candidateCore) || idx < len(currentCore); idx++ {
		left, right := "0", "0"
		if idx < len(candidateCore) {
			left = candidateCore[idx]
		}
		if idx < len(currentCore) {
			right = currentCore[idx]
		}
		if order := compareNumericIdentifiers(left, right); order != 0 {
			return order > 0
		}
	}
	if len(candidatePre) == 0 || len(currentPre) == 0 {
		return len(candidatePre) == 0 && len(currentPre) != 0
	}
	for idx := 0; idx < len(candidatePre) && idx < len(currentPre); idx++ {
		left, right := candidatePre[idx], currentPre[idx]
		leftNumeric := isNumericVersionIdentifier(left)
		rightNumeric := isNumericVersionIdentifier(right)
		switch {
		case leftNumeric && rightNumeric:
			if order := compareNumericIdentifiers(left, right); order != 0 {
				return order > 0
			}
		case leftNumeric != rightNumeric:
			return !leftNumeric
		case left != right:
			return left > right
		}
	}
	return len(candidatePre) > len(currentPre)
}

func splitSchemaVersion(version string) ([]string, []string, bool) {
	version = strings.TrimSpace(strings.TrimPrefix(version, "v"))
	version, _, _ = strings.Cut(version, "+")
	core, prerelease, hasPrerelease := strings.Cut(version, "-")
	coreParts := strings.Split(core, ".")
	if core == "" || len(coreParts) == 0 {
		return nil, nil, false
	}
	numbers := make([]string, len(coreParts))
	for idx, part := range coreParts {
		if part == "" {
			return nil, nil, false
		}
		if !isNumericVersionIdentifier(part) {
			return nil, nil, false
		}
		numbers[idx] = part
	}
	var prereleaseParts []string
	if hasPrerelease {
		if prerelease == "" {
			return nil, nil, false
		}
		prereleaseParts = strings.Split(prerelease, ".")
		for _, part := range prereleaseParts {
			if part == "" {
				return nil, nil, false
			}
		}
	}
	return numbers, prereleaseParts, true
}

func isNumericVersionIdentifier(identifier string) bool {
	if identifier == "" {
		return false
	}
	for _, char := range identifier {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func compareNumericIdentifiers(left, right string) int {
	left = strings.TrimLeft(left, "0")
	right = strings.TrimLeft(right, "0")
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return strings.Compare(left, right)
}

var errIncompleteReplicationBatch = errors.New("incomplete replication batch")

func nextStreamBatch(messages []redis.XMessage) ([]RowEvent, int, error) {
	if len(messages) == 0 {
		return nil, 0, errIncompleteReplicationBatch
	}
	count, err := strconv.Atoi(fmt.Sprint(messages[0].Values["batch_size"]))
	if err != nil || count < 1 || count > 100000 {
		return nil, 0, errors.New("replication stream contains an invalid batch size")
	}
	if len(messages) < count {
		return nil, 0, errIncompleteReplicationBatch
	}
	batch := make([]RowEvent, count)
	for idx := 0; idx < count; idx++ {
		var event RowEvent
		if err := json.Unmarshal([]byte(fmt.Sprint(messages[idx].Values["event"])), &event); err != nil {
			return nil, 0, fmt.Errorf("decode stream event %s: %w", messages[idx].ID, err)
		}
		if event.Idx != idx || event.Seq != batch[0].Seq && idx > 0 {
			return nil, 0, fmt.Errorf("replication stream batch order is invalid at %s", messages[idx].ID)
		}
		batch[idx] = event
	}
	return batch, count, nil
}

func (r *ReplicationService) acknowledge(ctx context.Context, consumerID string, events []RowEvent) error {
	return r.primary.Write(ctx, ServerRole, func(tx *sql.Tx) error {
		for _, event := range events {
			if _, err := tx.ExecContext(ctx, `INSERT INTO replication_ack(replica_name,seq,idx,acked_at) VALUES(?,?,?,?) ON CONFLICT(replica_name,seq,idx) DO NOTHING`, consumerID, event.Seq, event.Idx, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) LastAppliedSequence(ctx context.Context, role DBRole) (int64, error) {
	var seq int64
	err := s.reader(role).QueryRowContext(ctx, `SELECT seq FROM replication_applied WHERE id=1`).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

func (r *ReplicationService) waitRetry(delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-r.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextReplicationBackoff(delay time.Duration) time.Duration {
	delay *= 2
	if delay > 5*time.Minute {
		return 5 * time.Minute
	}
	return delay
}

func parseStreamID(id string) (int64, int64, error) {
	seq, index, ok := strings.Cut(id, "-")
	if !ok {
		return 0, 0, fmt.Errorf("invalid Valkey stream ID %q", id)
	}
	primarySeq, err := strconv.ParseInt(seq, 10, 64)
	if err != nil {
		return 0, 0, err
	}
	eventIndex, err := strconv.ParseInt(index, 10, 64)
	if err != nil {
		return 0, 0, err
	}
	return primarySeq, eventIndex, nil
}

func ctxOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
