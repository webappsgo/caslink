package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/redis/go-redis/v9"
	"github.com/tursodatabase/libsql-client-go/libsql"
	_ "modernc.org/sqlite"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
)

// configurePool applies the spec-canonical connection pool settings to db.
// Per AI.md PART 10: all drivers must set all four pool parameters.
//
//   - maxOpen: 25 — allows concurrent query throughput without starving the server.
//   - maxIdle: 10 — keep a hot pool without holding unnecessary connections.
//   - connMaxLifetime: 30 min — recycle connections before they hit server-side
//     idle timeouts (typically 60 min for MySQL, 1 h for PostgreSQL default).
//   - connMaxIdleTime: 5 min — release connections that are idle but not expired.
func configurePool(db *sql.DB) {
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
}

// OpenStoreWithRuntimeConfig opens the configured primary databases and cache.
// It is used on startup and after a successful cluster join.
func OpenStoreWithRuntimeConfig(dbCfg config.DatabaseConfig, cacheCfg config.CacheConfig, configDir, dataDir string, backupDirs ...string) (*Store, error) {
	backupDir := paths.GetDefaultBackupDir(dataDir)
	if len(backupDirs) > 0 && strings.TrimSpace(backupDirs[0]) != "" {
		backupDir = backupDirs[0]
	}
	driver, host, port, name, username, password, sslMode, connectionURL, err := resolveRuntimeDatabase(dbCfg)
	if err != nil {
		return nil, err
	}
	var st *Store
	if strings.EqualFold(driver, "libsql") || strings.EqualFold(driver, "turso") {
		st, err = openLibSQLStoreMode(connectionURL, dbCfg.Token, false, backupDir)
	} else {
		databaseDir := paths.GetDatabaseDir(dataDir)
		remote := strings.EqualFold(driver, "postgres") || strings.EqualFold(driver, "postgresql") || strings.EqualFold(driver, "mysql") || strings.EqualFold(driver, "mariadb") || strings.EqualFold(driver, "sqlserver") || strings.EqualFold(driver, "mssql")
		if remote {
			st, err = openStoreWithDBDirMode(driver, host, port, name, username, password, sslMode, dataDir, databaseDir, false, backupDir)
		} else {
			st, err = openStoreWithDBDir(driver, host, port, name, username, password, sslMode, dataDir, databaseDir, backupDir)
		}
	}
	if err != nil {
		return nil, err
	}
	if st.DBLocality() == "remote" {
		mirror, openErr := openSQLiteMirror(config.DatabaseMirrorPath(dataDir), st.usesRemoteClusterDatabase(), st.metricsFor(ServerRole), st.metricsFor(UsersRole))
		if openErr != nil {
			return nil, errors.Join(fmt.Errorf("open required local SQLite mirror: %w", openErr), st.Close())
		}
		st.mirror, st.mirrorMaxAge = mirror, config.DatabaseMirrorMaxAge
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		initErr := st.InitSchema()
		if initErr != nil && (!isRemoteConnectionError(initErr) || !mirror.HasUsableSnapshot(ctx)) {
			cancel()
			return nil, errors.Join(fmt.Errorf("initialize remote database schema: %w", initErr), mirror.Close(), st.Close())
		}
		if initErr != nil {
			st.mirrorActive.Store(true)
			st.enterDegraded(initErr)
		}
		var syncErr error
		if initErr == nil {
			syncErr = mirror.SyncFrom(ctx, st)
			if syncErr != nil && isRemoteConnectionError(syncErr) && mirror.HasUsableSnapshot(ctx) {
				st.mirrorActive.Store(true)
				st.enterDegraded(syncErr)
				syncErr = nil
			}
			if syncErr == nil && !st.Degraded() {
				st.mirrorActive.Store(true)
			}
		}
		cancel()
		if syncErr != nil {
			return nil, errors.Join(fmt.Errorf("initial local SQLite mirror sync failed: %w", syncErr), mirror.Close(), st.Close())
		}
	}
	if cacheCfg.Type == "valkey" || cacheCfg.Type == "redis" {
		client, err := openCache(cacheCfg, configDir)
		if err != nil {
			_ = st.Close()
			return nil, err
		}
		st.Cache, st.cacheType = client, cacheCfg.Type
	} else {
		st.cacheType = cacheCfg.Type
	}
	return st, nil
}

func resolveRuntimeDatabase(dbCfg config.DatabaseConfig) (driver, host string, port int, name, username, password, sslMode, connectionURL string, err error) {
	driver, host, port, name, username, password, sslMode = dbCfg.Driver, dbCfg.Host, dbCfg.Port, dbCfg.Name, dbCfg.Username, dbCfg.Password, dbCfg.SSLMode
	connectionURL = dbCfg.URL
	if dbCfg.URL != "" {
		parsed, parseErr := parseDatabaseURL(dbCfg.URL)
		if parseErr != nil {
			return "", "", 0, "", "", "", "", "", parseErr
		}
		driver, host, port, name, username, password, sslMode = parsed.driver, parsed.host, parsed.port, parsed.name, parsed.username, parsed.password, parsed.sslMode
		if parsed.driver == "sqlite" {
			name = parsed.host
		}
	}
	if !strings.HasPrefix(strings.ToLower(host), "unix://") && strings.Contains(host, "://") && dbCfg.URL == "" {
		parsed, parseErr := parseDatabaseURL(host)
		if parseErr != nil {
			return "", "", 0, "", "", "", "", "", parseErr
		}
		driver, host, port, name, username, password, sslMode = parsed.driver, parsed.host, parsed.port, parsed.name, parsed.username, parsed.password, parsed.sslMode
		if parsed.driver == "sqlite" {
			name = parsed.host
		}
	}
	if (strings.EqualFold(driver, "libsql") || strings.EqualFold(driver, "turso")) && connectionURL == "" && host != "" {
		connectionURL = host
		if !strings.Contains(connectionURL, "://") {
			connectionURL = "libsql://" + connectionURL
		}
	}
	return driver, host, port, name, username, password, sslMode, connectionURL, nil
}

// PrimaryAdminExistsReadOnly checks setup state without initializing schemas
// or creating a missing SQLite database.
func PrimaryAdminExistsReadOnly(ctx context.Context, dbCfg config.DatabaseConfig, dataDir string) (bool, error) {
	driver, host, port, name, username, password, sslMode, connectionURL, err := resolveRuntimeDatabase(dbCfg)
	if err != nil {
		return false, err
	}
	var usersDB *sql.DB
	if strings.EqualFold(driver, "libsql") || strings.EqualFold(driver, "turso") {
		usersDB, err = openLibSQLRole(connectionURL, dbCfg.Token, "users", &dbMetricsObserver{role: "users"})
	} else if strings.EqualFold(driver, "postgres") || strings.EqualFold(driver, "postgresql") || strings.EqualFold(driver, "mysql") || strings.EqualFold(driver, "mariadb") || strings.EqualFold(driver, "sqlserver") || strings.EqualFold(driver, "mssql") {
		usersDB, err = openDBRole(driver, host, port, name, username, password, sslMode, "", "users")
	} else {
		databaseDir := paths.GetDatabaseDir(dataDir)
		usersPath := filepath.Join(databaseDir, "users.db")
		if filepath.IsAbs(name) {
			usersPath = filepath.Join(filepath.Dir(filepath.Clean(name)), "users.db")
		}
		if _, statErr := os.Stat(usersPath); errors.Is(statErr, os.ErrNotExist) {
			return false, nil
		} else if statErr != nil {
			return false, statErr
		}
		readOnlyURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(usersPath)}).String()
		usersDB, err = openSQLDB("sqlite", readOnlyURL+"?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(10000)", &dbMetricsObserver{role: "users"})
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = usersDB.Close() }()
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	var id int64
	err = usersDB.QueryRowContext(queryCtx, `SELECT id FROM admins WHERE is_primary = 1`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("query primary administrator setup state: %w", err)
	}
	return true, nil
}

func openLibSQLStoreMode(connectionURL, token string, initialize bool, backupDirs ...string) (*Store, error) {
	serverObserver := &dbMetricsObserver{role: "server"}
	usersObserver := &dbMetricsObserver{role: "users"}
	serverDB, err := openLibSQLRole(connectionURL, token, "server", serverObserver)
	if err != nil {
		return nil, fmt.Errorf("failed to open server db: %w", err)
	}
	usersDB, err := openLibSQLRole(connectionURL, token, "users", usersObserver)
	if err != nil {
		_ = serverDB.Close()
		return nil, fmt.Errorf("failed to open users db: %w", err)
	}
	store := &Store{serverWriteDB: serverDB, usersWriteDB: usersDB, driver: "libsql", cacheFallback: new(int32), metrics: []*dbMetricsObserver{serverObserver, usersObserver}}
	store.ServerDB = &DBAccess{store: store, role: ServerRole}
	store.UsersDB = &DBAccess{store: store, role: UsersRole}
	if initialize {
		if err := store.InitSchema(); err != nil {
			return nil, errors.Join(fmt.Errorf("failed to initialize schema: %w", err), store.Close())
		}
	}
	return store, nil
}

func openLibSQLRole(connectionURL, token, role string, observer *dbMetricsObserver) (*sql.DB, error) {
	if connectionURL == "" {
		return nil, fmt.Errorf("libSQL requires a database URL")
	}
	var options []libsql.Option
	if token != "" {
		options = append(options, libsql.WithAuthToken(token))
	}
	connector, err := libsql.NewConnector(connectionURL, options...)
	if err != nil {
		return nil, fmt.Errorf("libSQL connector configuration failed")
	}
	prefix := ""
	switch role {
	case "server":
		prefix = "srv_"
	case "users":
		prefix = "usr_"
	}
	wrapped := roleConnector{connector: connector, role: prefix, observer: observer}
	db := sql.OpenDB(wrapped)
	configurePool(db)
	return db, nil
}

type roleConnector struct {
	connector driver.Connector
	role      string
	observer  *dbMetricsObserver
}

func (c roleConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	conn = rebindConn{Conn: conn, style: bindQuestion, prefix: c.role, dialect: "sqlite"}
	if c.observer != nil {
		conn = &observedConn{Conn: conn, observer: c.observer}
	}
	return conn, nil
}

func (c roleConnector) Driver() driver.Driver { return c.connector.Driver() }

type databaseURL struct {
	driver, host, name, username, password, sslMode string
	port                                            int
}

func parseDatabaseURL(raw string) (databaseURL, error) {
	raw = strings.TrimSpace(raw)
	if filepath.IsAbs(raw) {
		return databaseURL{driver: "sqlite", host: filepath.Clean(raw)}, nil
	}
	if native, recognized, err := parseNativeDatabaseConnection(raw); recognized {
		return native, err
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return databaseURL{}, fmt.Errorf("db.url is invalid; use an accepted URL form")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "file" || scheme == "sqlite" || scheme == "sqlite2" || scheme == "sqlite3" {
		path := u.Path
		if u.Host != "" && u.Host != "localhost" {
			path = "//" + u.Host + path
		}
		if path == "" || !filepath.IsAbs(path) {
			return databaseURL{}, fmt.Errorf("db.url is invalid; use an accepted SQLite file path")
		}
		return databaseURL{driver: "sqlite", host: filepath.Clean(path)}, nil
	}
	if u.Hostname() == "" {
		return databaseURL{}, fmt.Errorf("db.url is invalid; use an accepted URL form")
	}
	result := databaseURL{host: u.Hostname(), name: strings.TrimPrefix(u.EscapedPath(), "/"), port: 0}
	switch scheme {
	case "postgres", "postgresql":
		result.driver = "postgres"
		result.port = 5432
	case "mysql", "mariadb":
		result.driver = "mysql"
		result.port = 3306
	case "sqlserver", "mssql":
		result.driver = "mssql"
		result.port = 1433
		if database := u.Query().Get("database"); database != "" {
			result.name = database
		}
	case "libsql", "turso", "https", "http":
		if err := validateLibSQLURL(raw); err != nil {
			return databaseURL{}, err
		}
		result.driver = "libsql"
		result.host = raw
		return result, nil
	default:
		return databaseURL{}, fmt.Errorf("db.url uses an unsupported SQL driver scheme")
	}
	if port := u.Port(); port != "" {
		value, convErr := strconv.Atoi(port)
		if convErr != nil || value < 1 || value > 65535 {
			return databaseURL{}, fmt.Errorf("db.url has an invalid port")
		}
		result.port = value
	}
	if u.User != nil {
		result.username = u.User.Username()
		result.password, _ = u.User.Password()
	}
	result.sslMode = queryValueFold(u.Query(), "sslmode")
	if result.driver == "mssql" {
		encrypt := queryValueFold(u.Query(), "encrypt")
		if encrypt != "" {
			switch strings.ToLower(encrypt) {
			case "disable":
				result.sslMode = "disable"
			case "true":
				result.sslMode = "require"
			default:
				return databaseURL{}, fmt.Errorf("db.url has an unsupported SQL Server encrypt option")
			}
			if strings.EqualFold(queryValueFold(u.Query(), "trustservercertificate"), "false") && strings.EqualFold(encrypt, "true") {
				result.sslMode = "verify-full"
			}
		}
	}
	if result.sslMode == "" && strings.EqualFold(queryValueFold(u.Query(), "tls"), "true") {
		result.sslMode = "require"
	}
	return result, nil
}

func queryValueFold(values url.Values, key string) string {
	for candidate, entries := range values {
		if strings.EqualFold(candidate, key) && len(entries) > 0 {
			return entries[len(entries)-1]
		}
	}
	return ""
}

func validateLibSQLURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("db.url is invalid; provide a libSQL URL without user information or a fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "libsql" && scheme != "https" && scheme != "http" {
		return fmt.Errorf("libSQL database URL must use libsql://, https://, or a private-network http:// URL")
	}
	if u.RawQuery != "" {
		return fmt.Errorf("libSQL database URL query options must be removed during configuration loading")
	}
	if scheme != "http" {
		return nil
	}
	addresses, err := net.LookupIP(u.Hostname())
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("libSQL http:// database host must resolve to loopback or private addresses")
	}
	for _, address := range addresses {
		if !address.IsLoopback() && !address.IsPrivate() {
			return fmt.Errorf("libSQL http:// database host must resolve only to loopback or private addresses")
		}
	}
	return nil
}

func parseNativeDatabaseConnection(raw string) (databaseURL, bool, error) {
	if strings.HasPrefix(strings.ToLower(raw), "server=") {
		fields, ok := parseADOConnectionString(raw)
		if !ok {
			return databaseURL{}, true, fmt.Errorf("db.url is invalid; use the SQL Server URL or native form")
		}
		result := databaseURL{driver: "mssql", host: fields["server"], name: fields["database"], username: firstConnectionValue(fields, "user id", "uid", "user"), password: firstConnectionValue(fields, "password", "pwd"), port: 1433}
		if host, port, ok := strings.Cut(result.host, ","); ok {
			result.host = host
			parsedPort, err := strconv.Atoi(strings.TrimSpace(port))
			if err != nil || parsedPort < 1 || parsedPort > 65535 {
				return databaseURL{}, true, fmt.Errorf("db.url has an invalid port")
			}
			result.port = parsedPort
		}
		if strings.EqualFold(fields["encrypt"], "true") {
			result.sslMode = "require"
			if strings.EqualFold(fields["trustservercertificate"], "false") {
				result.sslMode = "verify-full"
			}
		} else if strings.EqualFold(fields["encrypt"], "false") {
			result.sslMode = "disable"
		}
		if result.host == "" {
			return databaseURL{}, true, fmt.Errorf("db.url is missing the SQL Server host")
		}
		return result, true, nil
	}
	first, _, _ := strings.Cut(raw, " ")
	if !strings.EqualFold(first, "host") && !strings.HasPrefix(strings.ToLower(raw), "host=") {
		return databaseURL{}, false, nil
	}
	fields, ok := parseLibPQConnectionString(raw)
	if !ok || fields["host"] == "" {
		return databaseURL{}, true, fmt.Errorf("db.url is invalid; use the PostgreSQL URL or native form")
	}
	port := 5432
	if rawPort := fields["port"]; rawPort != "" {
		parsedPort, err := strconv.Atoi(rawPort)
		if err != nil || parsedPort < 1 || parsedPort > 65535 {
			return databaseURL{}, true, fmt.Errorf("db.url has an invalid port")
		}
		port = parsedPort
	}
	sslMode := strings.ToLower(fields["sslmode"])
	if sslMode == "allow" {
		sslMode = "prefer"
	}
	return databaseURL{driver: "postgres", host: fields["host"], name: fields["dbname"], username: fields["user"], password: fields["password"], port: port, sslMode: sslMode}, true, nil
}

func parseADOConnectionString(raw string) (map[string]string, bool) {
	fields := make(map[string]string)
	for len(raw) > 0 {
		separator := strings.IndexByte(raw, ';')
		part := raw
		if separator >= 0 {
			part, raw = raw[:separator], raw[separator+1:]
		} else {
			raw = ""
		}
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, value, found := strings.Cut(part, "=")
		if !found || strings.TrimSpace(key) == "" {
			return nil, false
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "{") {
			for !strings.HasSuffix(value, "}") && len(raw) > 0 {
				separator := strings.IndexByte(raw, ';')
				if separator < 0 {
					value += ";" + raw
					raw = ""
					break
				}
				value += ";" + raw[:separator]
				raw = raw[separator+1:]
			}
			if len(value) < 2 || value[0] != '{' || value[len(value)-1] != '}' {
				return nil, false
			}
			value = value[1 : len(value)-1]
		}
		fields[strings.ToLower(strings.TrimSpace(key))] = value
	}
	return fields, true
}

func parseLibPQConnectionString(raw string) (map[string]string, bool) {
	fields := make(map[string]string)
	for index := 0; index < len(raw); {
		for index < len(raw) && raw[index] == ' ' {
			index++
		}
		if index == len(raw) {
			break
		}
		keyStart := index
		for index < len(raw) && raw[index] != '=' && raw[index] != ' ' {
			index++
		}
		if index == len(raw) || raw[index] != '=' || index == keyStart {
			return nil, false
		}
		key := strings.ToLower(raw[keyStart:index])
		index++
		var value strings.Builder
		if index < len(raw) && raw[index] == '\'' {
			index++
			closed := false
			for index < len(raw) {
				if raw[index] == '\\' && index+1 < len(raw) {
					index++
					value.WriteByte(raw[index])
					index++
					continue
				}
				if raw[index] == '\'' {
					index++
					closed = true
					break
				}
				value.WriteByte(raw[index])
				index++
			}
			if !closed || index < len(raw) && raw[index] != ' ' {
				return nil, false
			}
		} else {
			for index < len(raw) && raw[index] != ' ' {
				value.WriteByte(raw[index])
				index++
			}
		}
		fields[key] = value.String()
	}
	return fields, true
}

func firstConnectionValue(fields map[string]string, names ...string) string {
	for _, name := range names {
		if value := fields[name]; value != "" {
			return value
		}
	}
	return ""
}

func openCache(cfg config.CacheConfig, configDir string) (redis.UniversalClient, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var client redis.UniversalClient
	if cfg.Cluster {
		addresses := append([]string(nil), cfg.ClusterNodes...)
		if len(addresses) == 0 {
			return nil, fmt.Errorf("db.cache.cluster_nodes is required when cluster mode is enabled")
		}
		options := &redis.ClusterOptions{Addrs: addresses, Username: cfg.Username, Password: cfg.Password, PoolSize: cfg.PoolSize, MinIdleConns: cfg.MinIdle}
		if cfg.URL != "" {
			return nil, fmt.Errorf("db.cache.url cannot be combined with db.cache.cluster_nodes")
		}
		if cfg.TLS || cfg.TLSCA != "" || cfg.TLSCert != "" {
			tlsConfig, err := cacheTLS(cfg, configDir)
			if err != nil {
				return nil, err
			}
			options.TLSConfig = tlsConfig
		}
		client = redis.NewClusterClient(options)
	} else if cfg.URL != "" {
		urlValue := strings.Replace(cfg.URL, "valkey://", "redis://", 1)
		urlValue = strings.Replace(urlValue, "valkeys://", "rediss://", 1)
		var options *redis.Options
		var err error
		if strings.HasPrefix(strings.ToLower(urlValue), "unix://") {
			options, err = parseUnixCacheURL(urlValue)
		} else {
			options, err = redis.ParseURL(urlValue)
		}
		if err != nil {
			return nil, fmt.Errorf("db.cache.url is invalid; use an accepted URL form")
		}
		options.PoolSize, options.MinIdleConns = cfg.PoolSize, cfg.MinIdle
		if cfg.TLS || cfg.TLSCA != "" || cfg.TLSCert != "" {
			options.TLSConfig, err = cacheTLS(cfg, configDir)
			if err != nil {
				return nil, err
			}
		}
		client = redis.NewClient(options)
	} else {
		options, err := cacheHostOptions(cfg, configDir)
		if err != nil {
			return nil, err
		}
		client = redis.NewClient(options)
	}
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("cache connection failed: %w", err)
	}
	return client, nil
}

func cacheHostOptions(cfg config.CacheConfig, configDir string) (*redis.Options, error) {
	if cfg.Host == "" {
		return nil, fmt.Errorf("db.cache.host is required")
	}
	network := "tcp"
	address := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if strings.HasPrefix(strings.ToLower(cfg.Host), "unix://") {
		address = cfg.Host[len("unix://"):]
		if !filepath.IsAbs(address) || address == "/" {
			return nil, fmt.Errorf("db.cache.host must contain an absolute Unix socket path")
		}
		network = "unix"
	}
	options := &redis.Options{Network: network, Addr: address, Username: cfg.Username, Password: cfg.Password, DB: cfg.DB, PoolSize: cfg.PoolSize, MinIdleConns: cfg.MinIdle}
	if network != "unix" && (cfg.TLS || cfg.TLSCA != "" || cfg.TLSCert != "") {
		tlsConfig, err := cacheTLS(cfg, configDir)
		if err != nil {
			return nil, err
		}
		options.TLSConfig = tlsConfig
	}
	return options, nil
}

func parseUnixCacheURL(raw string) (*redis.Options, error) {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "unix") || u.Path == "" || !filepath.IsAbs(u.Path) {
		return nil, fmt.Errorf("db.cache.url is invalid; use an accepted Unix socket URL")
	}
	options := &redis.Options{Network: "unix", Addr: filepath.Clean(u.Path)}
	if u.User != nil {
		options.Username = u.User.Username()
		options.Password, _ = u.User.Password()
	}
	if rawDB := u.Query().Get("db"); rawDB != "" {
		value, convErr := strconv.Atoi(rawDB)
		if convErr != nil || value < 0 {
			return nil, fmt.Errorf("db.cache.url has an invalid database index")
		}
		options.DB = value
	}
	return options, nil
}

func cacheTLS(cfg config.CacheConfig, configDir string) (*tls.Config, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if mode == "" {
		if cfg.TLSCA != "" {
			mode = "verify-full"
		} else if cfg.TLSCert != "" || cfg.TLSKey != "" || cfg.TLS {
			mode = "require"
		}
	}
	if mode == "off" {
		if cfg.TLSCA != "" || cfg.TLSCert != "" || cfg.TLSKey != "" {
			return nil, fmt.Errorf("db.cache.tls.mode=off cannot be combined with db.cache.tls.ca, db.cache.tls.cert, or db.cache.tls.key")
		}
		return nil, nil
	}
	if mode != "require" && mode != "verify-ca" && mode != "verify-full" {
		return nil, fmt.Errorf("db.cache.tls.mode must be off, require, verify-ca, or verify-full")
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return nil, fmt.Errorf("db.cache.tls.cert and db.cache.tls.key must be set together")
	}
	if cfg.TLSCert != "" && mode == "off" {
		return nil, fmt.Errorf("db.cache.tls.mode=off cannot be combined with db.cache.tls.cert or db.cache.tls.key")
	}
	settings := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: mode == "require" || mode == "verify-ca"}
	var roots *x509.CertPool
	if cfg.TLSCA != "" {
		path, err := safeTLSPath(configDir, cfg.TLSCA)
		if err != nil {
			return nil, err
		}
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read cache TLS CA: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("cache TLS CA contains no certificates")
		}
		settings.RootCAs = roots
	}
	if mode == "verify-ca" {
		settings.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return fmt.Errorf("cache TLS peer sent no certificate")
			}
			intermediates := x509.NewCertPool()
			for _, certificate := range state.PeerCertificates[1:] {
				intermediates.AddCert(certificate)
			}
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			if err != nil {
				return fmt.Errorf("verify cache TLS certificate chain: %w", err)
			}
			return nil
		}
	}
	if cfg.TLSCert != "" || cfg.TLSKey != "" {
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			return nil, fmt.Errorf("both cache TLS client certificate and key are required")
		}
		certPath, err := safeTLSPath(configDir, cfg.TLSCert)
		if err != nil {
			return nil, err
		}
		keyPath, err := safeTLSPath(configDir, cfg.TLSKey)
		if err != nil {
			return nil, err
		}
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load cache TLS client certificate: %w", err)
		}
		settings.Certificates = []tls.Certificate{cert}
	}
	return settings, nil
}

func safeTLSPath(configDir, filename string) (string, error) {
	base := filepath.Join(configDir, "ssl")
	path := filename
	if !filepath.IsAbs(path) {
		path = filepath.Join(base, path)
	}
	root, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", fmt.Errorf("resolve connection TLS directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve connection TLS file: %w", err)
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("connection TLS file must stay inside config ssl directory")
	}
	return resolved, nil
}

// OpenDB opens a *sql.DB using driver and DSN derived from config values.
// Supported drivers: sqlite (default), postgres, mysql, sqlserver.
func OpenDB(driver, host string, port int, name, username, password, sslMode, filePath string) (*sql.DB, error) {
	return openDBRole(driver, host, port, name, username, password, sslMode, filePath, "")
}

func openDBRole(driver, host string, port int, name, username, password, sslMode, filePath, role string, observers ...*dbMetricsObserver) (*sql.DB, error) {
	var observer *dbMetricsObserver
	if len(observers) > 0 {
		observer = observers[0]
	}
	switch strings.ToLower(driver) {
	case "postgres", "postgresql":
		dsn := buildPostgresDSN(host, port, name, username, password, sslMode)
		driverName := "pgx-rebind"
		if role == "server" {
			driverName = "pgx-srv-rebind"
		}
		if role == "users" {
			driverName = "pgx-usr-rebind"
		}
		db, err := openSQLDB(driverName, dsn, observer)
		if err != nil {
			return nil, fmt.Errorf("postgres: open failed: %w", err)
		}
		configurePool(db)
		return db, nil

	case "libsql", "turso":
		return nil, fmt.Errorf("libSQL connections require a URL and token; use OpenStoreWithRuntimeConfig")

	case "mysql", "mariadb":
		dsn := buildMySQLDSN(host, port, name, username, password)
		driverName := "mysql"
		if role == "server" {
			driverName = "mysql-srv-rebind"
		}
		if role == "users" {
			driverName = "mysql-usr-rebind"
		}
		db, err := openSQLDB(driverName, dsn, observer)
		if err != nil {
			return nil, fmt.Errorf("mysql: open failed: %w", err)
		}
		configurePool(db)
		return db, nil

	case "sqlserver", "mssql":
		dsn := buildSQLServerDSN(host, port, name, username, password, sslMode)
		driverName := "sqlserver-srv-rebind"
		if role == "users" {
			driverName = "sqlserver-usr-rebind"
		}
		db, err := openSQLDB(driverName, dsn, observer)
		if err != nil {
			return nil, fmt.Errorf("sqlserver: open failed: %w", err)
		}
		configurePool(db)
		return db, nil

	default:
		// sqlite — filePath must be a directory; we append the filename.
		if filePath == "" {
			return nil, fmt.Errorf("sqlite requires a file path")
		}
		return openSQLite(filePath, observer)
	}
}

// OpenStoreWithConfig opens both ServerDB and UsersDB using the given driver
// configuration. SQLite uses separate files. PostgreSQL, MySQL, and MariaDB
// use one shared database with role-prefixed table names.
func OpenStoreWithConfig(
	driver, host string, port int,
	baseName, username, password, sslMode string,
	dataDir string,
) (*Store, error) {
	return openStoreWithDBDir(driver, host, port, baseName, username, password, sslMode, dataDir, filepath.Join(dataDir, "db"))
}

func openStoreWithDBDir(
	driver, host string, port int,
	baseName, username, password, sslMode string,
	dataDir, databaseDir string, backupDirs ...string,
) (*Store, error) {
	return openStoreWithDBDirMode(driver, host, port, baseName, username, password, sslMode, dataDir, databaseDir, true, backupDirs...)
}

func openStoreWithDBDirMode(
	driver, host string, port int,
	baseName, username, password, sslMode string,
	dataDir, databaseDir string, initialize bool, backupDirs ...string,
) (*Store, error) {
	var serverDB, usersDB, serverReadDB, usersReadDB, serverLockDB *sql.DB
	serverObserver := &dbMetricsObserver{role: "server"}
	usersObserver := &dbMetricsObserver{role: "users"}
	var err error

	drv := strings.ToLower(driver)
	switch drv {
	case "postgres", "postgresql", "mysql", "mariadb":
		serverDB, err = openDBRole(drv, host, port, baseName, username, password, sslMode, "", "server", serverObserver)
		if err != nil {
			return nil, fmt.Errorf("failed to open server db: %w", err)
		}
		usersDB, err = openDBRole(drv, host, port, baseName, username, password, sslMode, "", "users", usersObserver)
		if err != nil {
			closeErr := serverDB.Close()
			return nil, errors.Join(fmt.Errorf("failed to open users db: %w", err), closeErr)
		}

	case "sqlserver", "mssql":
		serverDB, err = openDBRole(drv, host, port, baseName, username, password, sslMode, "", "server", serverObserver)
		if err != nil {
			return nil, fmt.Errorf("failed to open server db: %w", err)
		}
		usersDB, err = openDBRole(drv, host, port, baseName, username, password, sslMode, "", "users", usersObserver)
		if err != nil {
			closeErr := serverDB.Close()
			return nil, errors.Join(fmt.Errorf("failed to open users db: %w", err), closeErr)
		}

	case "libsql", "turso":
		serverDB, err = openLibSQLRole(baseName, username, "server", serverObserver)
		if err != nil {
			return nil, fmt.Errorf("failed to open server db: %w", err)
		}
		usersDB, err = openLibSQLRole(baseName, username, "users", usersObserver)
		if err != nil {
			_ = serverDB.Close()
			return nil, fmt.Errorf("failed to open users db: %w", err)
		}

	default:
		serverPath := filepath.Join(databaseDir, "server.db")
		usersPath := filepath.Join(databaseDir, "users.db")
		if filepath.IsAbs(baseName) {
			serverPath = filepath.Clean(baseName)
			usersPath = filepath.Join(filepath.Dir(serverPath), "users.db")
		}
		serverDB, serverReadDB, err = openSQLiteHandles(serverPath, serverObserver)
		if err != nil {
			return nil, fmt.Errorf("failed to open server.db: %w", err)
		}
		usersDB, usersReadDB, err = openSQLiteHandles(usersPath, usersObserver)
		if err != nil {
			var closeErr error
			if serverDB != nil {
				closeErr = errors.Join(closeErr, serverDB.Close())
			}
			if serverReadDB != nil {
				closeErr = errors.Join(closeErr, serverReadDB.Close())
			}
			return nil, errors.Join(fmt.Errorf("failed to open users.db: %w", err), closeErr)
		}
	}
	if drv == "postgres" || drv == "postgresql" || drv == "mysql" || drv == "mariadb" || drv == "sqlserver" || drv == "mssql" {
		serverLockDB, err = openDBRole(drv, host, port, baseName, username, password, sslMode, "", "server")
		if err != nil {
			return nil, errors.Join(fmt.Errorf("failed to open server rotation-lock db: %w", err), serverDB.Close(), usersDB.Close())
		}
	}

	st := &Store{serverWriteDB: serverDB, usersWriteDB: usersDB, serverReadDB: serverReadDB, usersReadDB: usersReadDB, serverLockDB: serverLockDB, driver: drv, cacheFallback: new(int32), metrics: []*dbMetricsObserver{serverObserver, usersObserver}}
	if drv == "sqlite" || drv == "sqlite2" || drv == "sqlite3" || drv == "" {
		serverPath := filepath.Join(databaseDir, "server.db")
		usersPath := filepath.Join(databaseDir, "users.db")
		if filepath.IsAbs(baseName) {
			serverPath = filepath.Clean(baseName)
			usersPath = filepath.Join(filepath.Dir(serverPath), "users.db")
		}
		st.serverDatabasePath, st.usersDatabasePath = serverPath, usersPath
	}
	st.ServerDB = &DBAccess{store: st, role: ServerRole}
	st.UsersDB = &DBAccess{store: st, role: UsersRole}
	if initialize {
		if err := st.InitSchema(); err != nil {
			closeErr := st.Close()
			return nil, errors.Join(fmt.Errorf("failed to initialize schema: %w", err), closeErr)
		}
	}
	return st, nil
}

// quotePostgresValue quotes a libpq key=value DSN value so that spaces,
// quotes, backslashes, or any other special character in the value are
// never interpreted as a field delimiter. Per libpq's connection-string
// format, values are always safe to single-quote, escaping any embedded
// backslash or single quote with a leading backslash.
func quotePostgresValue(v string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v)
	return "'" + escaped + "'"
}

// buildPostgresDSN builds a postgres connection string, quoting every value
// so credentials containing spaces, quotes, or backslashes never break the
// key=value parsing or leak into an unintended field.
func buildPostgresDSN(host string, port int, dbName, user, password, sslMode string) string {
	if strings.HasPrefix(strings.ToLower(host), "unix://") {
		host = strings.TrimPrefix(host, "unix://")
	}
	if sslMode == "" {
		sslMode = "require"
	}
	if port == 0 {
		port = 5432
	}
	return fmt.Sprintf(
		"host=%s port=%d dbname=%s user=%s password=%s sslmode=%s",
		quotePostgresValue(host), port, quotePostgresValue(dbName),
		quotePostgresValue(user), quotePostgresValue(password), quotePostgresValue(sslMode),
	)
}

// buildMySQLDSN builds a MySQL/MariaDB DSN using the driver's own
// mysql.Config/FormatDSN, which correctly escapes credentials containing
// special characters (e.g. "@" or ":" in the password) instead of the naive
// "user:password@tcp(host:port)/db" string formatting, which breaks on
// those characters since they're also DSN field delimiters.
func buildMySQLDSN(host string, port int, dbName, user, password string) string {
	if port == 0 {
		port = 3306
	}
	cfg := mysqldriver.NewConfig()
	cfg.User = user
	cfg.Passwd = password
	if strings.HasPrefix(strings.ToLower(host), "unix://") {
		cfg.Net = "unix"
		cfg.Addr = strings.TrimPrefix(host, "unix://")
	} else {
		cfg.Net = "tcp"
		cfg.Addr = fmt.Sprintf("%s:%d", host, port)
	}
	cfg.DBName = dbName
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.Collation = "utf8mb4_unicode_ci"
	return cfg.FormatDSN()
}

// buildSQLServerDSN builds a SQL Server connection string using net/url so
// credentials containing special characters (spaces, "@", ":", "/") are
// percent-encoded instead of interpolated raw into the URL, which would
// otherwise produce a malformed DSN or connect to the wrong target.
func buildSQLServerDSN(host string, port int, dbName, user, password, sslMode string) string {
	if port == 0 {
		port = 1433
	}
	u := url.URL{
		Scheme: "sqlserver",
		User:   url.UserPassword(user, password),
		Host:   fmt.Sprintf("%s:%d", host, port),
	}
	q := url.Values{}
	q.Set("database", dbName)
	switch strings.ToLower(sslMode) {
	case "disable":
		q.Set("encrypt", "disable")
	case "require":
		q.Set("encrypt", "true")
		q.Set("TrustServerCertificate", "true")
	case "verify-full":
		q.Set("encrypt", "true")
		q.Set("TrustServerCertificate", "false")
	}
	u.RawQuery = q.Encode()
	return u.String()
}
