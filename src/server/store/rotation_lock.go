package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const sqliteRotationLockLease = 90 * time.Second

func sqliteRotationTimestamp(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// WithSecretRotationLock serializes a secret rotation across server processes.
// Remote engines use their native connection-scoped advisory lock; SQLite uses
// an expiring sentinel row because it is a single-instance database.
func (s *Store) WithSecretRotationLock(ctx context.Context, name string, run func(context.Context) error) error {
	return s.withSecretRotationLock(ctx, name, run, true)
}

// WithSecretRotationRecoveryLock serializes durable recovery with rotations
// while skipping the quorum check that applies only to starting a new rotation.
func (s *Store) WithSecretRotationRecoveryLock(ctx context.Context, name string, run func(context.Context) error) error {
	return s.withSecretRotationLock(ctx, name, run, false)
}

func (s *Store) withSecretRotationLock(ctx context.Context, name string, run func(context.Context) error, checkHealth bool) error {
	if s == nil || s.serverWriteDB == nil || run == nil || name == "" {
		return errors.New("secret rotation lock requires a database, name, and operation")
	}
	switch s.DBType() {
	case "postgres", "postgresql":
		return s.withPostgresSecretRotationLock(ctx, name, run, checkHealth)
	case "mysql", "mariadb":
		return s.withMySQLSecretRotationLock(ctx, name, run, checkHealth)
	case "sqlserver", "mssql":
		return s.withSQLServerSecretRotationLock(ctx, name, run, checkHealth)
	default:
		return s.withSQLiteSecretRotationLock(ctx, name, run, checkHealth)
	}
}

func (s *Store) rotationLockDB() *sql.DB {
	if s.serverLockDB != nil {
		return s.serverLockDB
	}
	return s.serverWriteDB
}

func (s *Store) runSecretRotation(ctx context.Context, run func(context.Context) error, checkHealth bool) error {
	if checkHealth {
		if err := s.checkSecretRotationHealth(ctx); err != nil {
			return fmt.Errorf("secret rotation refused by cluster quorum check: %w", err)
		}
	}
	return run(ctx)
}

func (s *Store) withPostgresSecretRotationLock(ctx context.Context, name string, run func(context.Context) error, checkHealth bool) (returnErr error) {
	conn, err := s.rotationLockDB().Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close PostgreSQL secret rotation connection: %w", closeErr))
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	var acquired bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtext(?))`, "caslink:rotate:"+name).Scan(&acquired); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("acquire PostgreSQL secret rotation lock: %w", err)
	}
	if !acquired {
		_ = tx.Rollback()
		return errors.New("secret rotation is already in progress")
	}
	if err := s.runSecretRotation(ctx, run, checkHealth); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("release PostgreSQL secret rotation lock: %w", err)
	}
	return nil
}

func (s *Store) withMySQLSecretRotationLock(ctx context.Context, name string, run func(context.Context) error, checkHealth bool) (returnErr error) {
	conn, err := s.rotationLockDB().Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close MySQL secret rotation connection: %w", closeErr))
		}
	}()
	resource := "caslink:rotate:" + name
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?,0)`, resource).Scan(&acquired); err != nil {
		return fmt.Errorf("acquire MySQL secret rotation lock: %w", err)
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return errors.New("secret rotation is already in progress")
	}
	runErr := s.runSecretRotation(ctx, run, checkHealth)
	var released sql.NullInt64
	releaseErr := conn.QueryRowContext(ctx, `SELECT RELEASE_LOCK(?)`, resource).Scan(&released)
	if releaseErr == nil && (!released.Valid || released.Int64 != 1) {
		releaseErr = errors.New("MySQL secret rotation lock was not released")
	}
	return errors.Join(runErr, releaseErr)
}

func (s *Store) withSQLServerSecretRotationLock(ctx context.Context, name string, run func(context.Context) error, checkHealth bool) (returnErr error) {
	conn, err := s.rotationLockDB().Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close SQL Server secret rotation connection: %w", closeErr))
		}
	}()
	resource := "caslink:rotate:" + name
	var result int
	if err := conn.QueryRowContext(ctx, `DECLARE @result int; EXEC @result = sys.sp_getapplock @Resource=?, @LockMode='Exclusive', @LockOwner='Session', @LockTimeout=0; SELECT @result`, resource).Scan(&result); err != nil {
		return fmt.Errorf("acquire SQL Server secret rotation lock: %w", err)
	}
	if result < 0 {
		return errors.New("secret rotation is already in progress")
	}
	runErr := s.runSecretRotation(ctx, run, checkHealth)
	_, releaseErr := conn.ExecContext(ctx, `EXEC sys.sp_releaseapplock @Resource=?, @LockOwner='Session'`, resource)
	return errors.Join(runErr, releaseErr)
}

func (s *Store) withSQLiteSecretRotationLock(ctx context.Context, name string, run func(context.Context) error, checkHealth bool) error {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return err
	}
	owner := hex.EncodeToString(bytes[:])
	if err := s.acquireSQLiteRotationLease(ctx, name, owner); err != nil {
		return err
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	renewCtx, stopRenew := context.WithCancel(context.Background())
	renewDone := make(chan struct{})
	go func() {
		defer close(renewDone)
		ticker := time.NewTicker(sqliteRotationLockLease / 3)
		defer ticker.Stop()
		for {
			select {
			case <-renewCtx.Done():
				return
			case <-ticker.C:
				if err := s.renewSQLiteRotationLease(renewCtx, name, owner); err != nil {
					cancelRun()
					return
				}
			}
		}
	}()
	runErr := s.runSecretRotation(runCtx, run, checkHealth)
	stopRenew()
	<-renewDone
	releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer releaseCancel()
	releaseErr := s.releaseSQLiteRotationLease(releaseCtx, name, owner)
	return errors.Join(runErr, releaseErr)
}

func (s *Store) acquireSQLiteRotationLease(ctx context.Context, name, owner string) (err error) {
	conn, err := s.serverWriteDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return fmt.Errorf("begin SQLite secret rotation lock: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			rollbackCtx, cancelRollback := context.WithTimeout(context.Background(), 10*time.Second)
			_, _ = conn.ExecContext(rollbackCtx, `ROLLBACK`)
			cancelRollback()
		}
	}()
	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cluster_locks (name TEXT PRIMARY KEY, owner TEXT NOT NULL, expires_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("create SQLite rotation lock table: %w", err)
	}
	now := time.Now().UTC()
	if _, err := conn.ExecContext(ctx, `DELETE FROM cluster_locks WHERE name=? AND expires_at<=?`, "rotate:"+name, sqliteRotationTimestamp(now)); err != nil {
		return err
	}
	result, err := conn.ExecContext(ctx, `INSERT INTO cluster_locks(name,owner,expires_at) VALUES(?,?,?) ON CONFLICT(name) DO NOTHING`, "rotate:"+name, owner, sqliteRotationTimestamp(now.Add(sqliteRotationLockLease)))
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("secret rotation is already in progress")
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *Store) renewSQLiteRotationLease(ctx context.Context, name, owner string) error {
	result, err := s.serverWriteDB.ExecContext(ctx, `UPDATE cluster_locks SET expires_at=? WHERE name=? AND owner=?`, sqliteRotationTimestamp(time.Now().Add(sqliteRotationLockLease)), "rotate:"+name, owner)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return errors.Join(err, errors.New("secret rotation lock lease was lost"))
	}
	return nil
}

func (s *Store) releaseSQLiteRotationLease(ctx context.Context, name, owner string) error {
	_, err := s.serverWriteDB.ExecContext(ctx, `DELETE FROM cluster_locks WHERE name=? AND owner=?`, "rotate:"+name, owner)
	return err
}
