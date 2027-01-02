package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// WithClusterInitializationLock serializes first-node setup across the remote
// database's server processes. SQLite remains single-instance and does not
// participate in shared cluster initialization.
func (s *Store) WithClusterInitializationLock(ctx context.Context, run func(context.Context) error) (returnErr error) {
	if s == nil || !s.ClusterEnabled() || run == nil {
		return errors.New("cluster initialization lock requires a cluster database and operation")
	}
	conn, err := s.rotationLockDB().Conn(ctx)
	if err != nil {
		return fmt.Errorf("open cluster initialization lock connection: %w", err)
	}
	defer func() { returnErr = errors.Join(returnErr, conn.Close()) }()
	resource := "caslink:cluster:initialize"
	switch s.DBType() {
	case "postgres", "postgresql":
		var acquired any
		if err := conn.QueryRowContext(ctx, `SELECT pg_advisory_lock(hashtext(?))`, resource).Scan(&acquired); err != nil {
			return fmt.Errorf("acquire PostgreSQL cluster initialization lock: %w", err)
		}
		runErr := run(ctx)
		var released bool
		releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		releaseErr := conn.QueryRowContext(releaseCtx, `SELECT pg_advisory_unlock(hashtext(?))`, resource).Scan(&released)
		if releaseErr == nil && !released {
			releaseErr = errors.New("PostgreSQL cluster initialization lock was not released")
		}
		return errors.Join(runErr, releaseErr)
	case "mysql", "mariadb":
		var acquired sql.NullInt64
		if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?,15)`, resource).Scan(&acquired); err != nil {
			return fmt.Errorf("acquire MySQL cluster initialization lock: %w", err)
		}
		if !acquired.Valid || acquired.Int64 != 1 {
			return errors.New("cluster initialization is already in progress")
		}
		runErr := run(ctx)
		var released sql.NullInt64
		releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		releaseErr := conn.QueryRowContext(releaseCtx, `SELECT RELEASE_LOCK(?)`, resource).Scan(&released)
		if releaseErr == nil && (!released.Valid || released.Int64 != 1) {
			releaseErr = errors.New("MySQL cluster initialization lock was not released")
		}
		return errors.Join(runErr, releaseErr)
	case "sqlserver", "mssql":
		var result int
		if err := conn.QueryRowContext(ctx, `DECLARE @result int; EXEC @result = sys.sp_getapplock @Resource=?, @LockMode='Exclusive', @LockOwner='Session', @LockTimeout=15000; SELECT @result`, resource).Scan(&result); err != nil {
			return fmt.Errorf("acquire SQL Server cluster initialization lock: %w", err)
		}
		if result < 0 {
			return errors.New("cluster initialization is already in progress")
		}
		runErr := run(ctx)
		releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, releaseErr := conn.ExecContext(releaseCtx, `EXEC sys.sp_releaseapplock @Resource=?, @LockOwner='Session'`, resource)
		return errors.Join(runErr, releaseErr)
	default:
		return fmt.Errorf("unsupported cluster initialization driver %q", s.DBType())
	}
}
