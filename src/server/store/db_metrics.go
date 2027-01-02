package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	pgxstdlib "github.com/jackc/pgx/v5/stdlib"
	mssqldriver "github.com/microsoft/go-mssqldb"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
	sqlitedriver "modernc.org/sqlite"
)

type dbMetricsObserver struct {
	metrics  atomic.Pointer[appmetrics.Metrics]
	role     string
	writeMu  sync.Mutex
	writeSeq uint64
	written  map[string]uint64
}

func (o *dbMetricsObserver) record(query string, started time.Time, err error) {
	operation, table := classifySQL(query)
	if err == nil && table != "unknown" && (operation == "insert" || operation == "update" || operation == "delete") {
		o.writeMu.Lock()
		if o.written == nil {
			o.written = make(map[string]uint64)
		}
		o.writeSeq++
		o.written[table] = o.writeSeq
		o.writeMu.Unlock()
	}
	m := o.metrics.Load()
	if m == nil {
		return
	}
	m.DBQueriesTotal.WithLabelValues(operation, table).Inc()
	m.DBQueryDuration.WithLabelValues(operation, table).Observe(time.Since(started).Seconds())
	if err != nil && !errors.Is(err, driver.ErrSkip) && !errors.Is(err, io.EOF) {
		m.DBErrorsTotal.WithLabelValues(operation, classifyDBError(err)).Inc()
	}
}

func (o *dbMetricsObserver) writeSnapshot() uint64 {
	if o == nil {
		return 0
	}
	o.writeMu.Lock()
	defer o.writeMu.Unlock()
	return o.writeSeq
}

func (o *dbMetricsObserver) writtenSince(snapshot uint64) []string {
	if o == nil {
		return nil
	}
	o.writeMu.Lock()
	defer o.writeMu.Unlock()
	var tables []string
	for table, sequence := range o.written {
		if sequence > snapshot {
			tables = append(tables, table)
		}
	}
	return tables
}

var sqlTablePattern = regexp.MustCompile(`(?i)\b(?:from|join|into|update|table|references)\s+[\x60"\[]?([a-z_][a-z0-9_]*)`)

func classifySQL(query string) (string, string) {
	trimmed := strings.TrimSpace(query)
	operation := "other"
	fields := strings.Fields(strings.ToLower(trimmed))
	if len(fields) > 0 {
		switch strings.Trim(fields[0], "(") {
		case "select", "insert", "update", "delete":
			operation = strings.Trim(fields[0], "(")
		case "with":
			if strings.Contains(strings.ToLower(trimmed), "insert into") {
				operation = "insert"
			} else if strings.Contains(strings.ToLower(trimmed), "update ") {
				operation = "update"
			} else if strings.Contains(strings.ToLower(trimmed), "delete from") {
				operation = "delete"
			} else {
				operation = "select"
			}
		}
	}
	table := "unknown"
	if match := sqlTablePattern.FindStringSubmatch(trimmed); len(match) == 2 {
		table = strings.ToLower(match[1])
		for _, prefix := range []string{"srv_", "usr_"} {
			table = strings.TrimPrefix(table, prefix)
		}
	}
	return operation, table
}

func classifyDBError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	message := strings.ToLower(err.Error())
	if isDuplicateKeyError(err) {
		return "duplicate"
	}
	for _, marker := range []string{"constraint", "foreign key", "not null", "check constraint"} {
		if strings.Contains(message, marker) {
			return "constraint"
		}
	}
	for _, marker := range []string{"connection refused", "connection reset", "bad connection", "database is closed", "broken pipe", "no connection"} {
		if strings.Contains(message, marker) {
			return "connection"
		}
	}
	return "other"
}

type observedConnector struct {
	dsn      string
	driver   driver.Driver
	observer *dbMetricsObserver
}

func openSQLDB(name, dsn string, observer *dbMetricsObserver) (*sql.DB, error) {
	if observer == nil {
		return sql.Open(name, dsn)
	}
	driver := observedSQLDriver(name)
	if driver == nil {
		return nil, errors.New("database metrics are not supported for the configured SQL driver")
	}
	return sql.OpenDB(observedConnector{dsn: dsn, driver: driver, observer: observer}), nil
}

func (c observedConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.driver.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &observedConn{Conn: conn, observer: c.observer}, nil
}

func (c observedConnector) Driver() driver.Driver { return c.driver }

func observedSQLDriver(name string) driver.Driver {
	switch name {
	case "sqlite":
		return &sqlitedriver.Driver{}
	case "sqlite-srv-rebind":
		return rebindingDriver{base: &sqlitedriver.Driver{}, style: bindQuestion, prefix: "srv_", dialect: "sqlite"}
	case "sqlite-usr-rebind":
		return rebindingDriver{base: &sqlitedriver.Driver{}, style: bindQuestion, prefix: "usr_", dialect: "sqlite"}
	case "pgx-rebind":
		return rebindingDriver{base: pgxstdlib.GetDefaultDriver(), style: bindDollarNumbered, dialect: "postgres"}
	case "pgx-srv-rebind":
		return rebindingDriver{base: pgxstdlib.GetDefaultDriver(), style: bindDollarNumbered, prefix: "srv_", dialect: "postgres"}
	case "pgx-usr-rebind":
		return rebindingDriver{base: pgxstdlib.GetDefaultDriver(), style: bindDollarNumbered, prefix: "usr_", dialect: "postgres"}
	case "mysql":
		return mysqlDriver()
	case "mysql-srv-rebind":
		return rebindingDriver{base: &mysqldriver.MySQLDriver{}, style: bindQuestion, prefix: "srv_", dialect: "mysql"}
	case "mysql-usr-rebind":
		return rebindingDriver{base: &mysqldriver.MySQLDriver{}, style: bindQuestion, prefix: "usr_", dialect: "mysql"}
	case "sqlserver-rebind":
		return rebindingDriver{base: &mssqldriver.Driver{}, style: bindAtPNumbered, dialect: "sqlserver"}
	case "sqlserver-srv-rebind":
		return rebindingDriver{base: &mssqldriver.Driver{}, style: bindAtPNumbered, prefix: "srv_", dialect: "sqlserver"}
	case "sqlserver-usr-rebind":
		return rebindingDriver{base: &mssqldriver.Driver{}, style: bindAtPNumbered, prefix: "usr_", dialect: "sqlserver"}
	default:
		return nil
	}
}

type observedConn struct {
	driver.Conn
	observer *dbMetricsObserver
}

func (c *observedConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &observedStmt{Stmt: stmt, query: query, observer: c.observer}, nil
}

func (c *observedConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	var stmt driver.Stmt
	var err error
	if preparer, ok := c.Conn.(driver.ConnPrepareContext); ok {
		stmt, err = preparer.PrepareContext(ctx, query)
	} else {
		stmt, err = c.Conn.Prepare(query)
	}
	if err != nil {
		return nil, err
	}
	return &observedStmt{Stmt: stmt, query: query, observer: c.observer}, nil
}

func (c *observedConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if beginner, ok := c.Conn.(driver.ConnBeginTx); ok {
		return beginner.BeginTx(ctx, opts)
	}
	if opts.Isolation != driver.IsolationLevel(0) || opts.ReadOnly {
		return nil, driver.ErrSkip
	}
	//lint:ignore SA1019 Conn.Begin is the required fallback for legacy drivers that do not implement ConnBeginTx.
	return c.Conn.Begin() //nolint:staticcheck // compatibility fallback required for drivers without ConnBeginTx.
}

func (c *observedConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	result, err := execer.ExecContext(ctx, query, args)
	if !errors.Is(err, driver.ErrSkip) {
		c.observer.record(query, started, err)
	}
	return result, err
}

func (c *observedConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := queryer.QueryContext(ctx, query, args)
	if err != nil {
		if !errors.Is(err, driver.ErrSkip) {
			c.observer.record(query, started, err)
		}
		return nil, err
	}
	return &observedRows{Rows: rows, query: query, started: started, observer: c.observer}, nil
}

func (c *observedConn) Exec(query string, args []driver.Value) (driver.Result, error) {
	//lint:ignore SA1019 Execer is the required fallback for legacy drivers without ExecerContext.
	execer, ok := c.Conn.(driver.Execer) //nolint:staticcheck // legacy fallback for drivers without ExecerContext.
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	result, err := execer.Exec(query, args)
	if !errors.Is(err, driver.ErrSkip) {
		c.observer.record(query, started, err)
	}
	return result, err
}

func (c *observedConn) Query(query string, args []driver.Value) (driver.Rows, error) {
	//lint:ignore SA1019 Queryer is the required fallback for legacy drivers without QueryerContext.
	queryer, ok := c.Conn.(driver.Queryer) //nolint:staticcheck // legacy fallback for drivers without QueryerContext.
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := queryer.Query(query, args)
	if err != nil {
		if !errors.Is(err, driver.ErrSkip) {
			c.observer.record(query, started, err)
		}
		return nil, err
	}
	return &observedRows{Rows: rows, query: query, started: started, observer: c.observer}, nil
}

func (c *observedConn) Ping(ctx context.Context) error {
	if pinger, ok := c.Conn.(driver.Pinger); ok {
		return pinger.Ping(ctx)
	}
	return driver.ErrSkip
}

func (c *observedConn) ResetSession(ctx context.Context) error {
	if resetter, ok := c.Conn.(driver.SessionResetter); ok {
		return resetter.ResetSession(ctx)
	}
	return nil
}

func (c *observedConn) IsValid() bool {
	if validator, ok := c.Conn.(driver.Validator); ok {
		return validator.IsValid()
	}
	return true
}

func (c *observedConn) CheckNamedValue(value *driver.NamedValue) error {
	if checker, ok := c.Conn.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

type observedStmt struct {
	driver.Stmt
	query    string
	observer *dbMetricsObserver
}

func (s *observedStmt) Exec(args []driver.Value) (driver.Result, error) {
	started := time.Now()
	//lint:ignore SA1019 Stmt.Exec is required by driver.Stmt and is the fallback for statements without StmtExecContext.
	result, err := s.Stmt.Exec(args) //nolint:staticcheck // driver.Stmt requires the context-free compatibility method.
	s.observer.record(s.query, started, err)
	return result, err
}

func (s *observedStmt) Query(args []driver.Value) (driver.Rows, error) {
	started := time.Now()
	//lint:ignore SA1019 Stmt.Query is required by driver.Stmt and is the fallback for statements without StmtQueryContext.
	rows, err := s.Stmt.Query(args) //nolint:staticcheck // driver.Stmt requires the context-free compatibility method.
	if err != nil {
		s.observer.record(s.query, started, err)
		return nil, err
	}
	return &observedRows{Rows: rows, query: s.query, started: started, observer: s.observer}, nil
}

func (s *observedStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := s.Stmt.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	result, err := execer.ExecContext(ctx, args)
	if !errors.Is(err, driver.ErrSkip) {
		s.observer.record(s.query, started, err)
	}
	return result, err
}

func (s *observedStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := s.Stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := queryer.QueryContext(ctx, args)
	if err != nil {
		if !errors.Is(err, driver.ErrSkip) {
			s.observer.record(s.query, started, err)
		}
		return nil, err
	}
	return &observedRows{Rows: rows, query: s.query, started: started, observer: s.observer}, nil
}

type observedRows struct {
	driver.Rows
	query    string
	started  time.Time
	observer *dbMetricsObserver
	once     sync.Once
}

func (r *observedRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err != nil {
		r.finish(err)
	}
	return err
}

func (r *observedRows) Close() error {
	err := r.Rows.Close()
	r.finish(err)
	return err
}

func (r *observedRows) finish(err error) {
	r.once.Do(func() { r.observer.record(r.query, r.started, err) })
}

func (r *observedRows) HasNextResultSet() bool {
	rows, ok := r.Rows.(driver.RowsNextResultSet)
	return ok && rows.HasNextResultSet()
}

func (r *observedRows) NextResultSet() error {
	rows, ok := r.Rows.(driver.RowsNextResultSet)
	if !ok {
		return io.EOF
	}
	return rows.NextResultSet()
}
