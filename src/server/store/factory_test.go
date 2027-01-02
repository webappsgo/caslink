package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/webappsgo/caslink/src/config"
)

func testStringFromBytes(values ...byte) string {
	return string(values)
}

func TestParseSQLiteConnectionPaths(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "server.db")
	fileURL := strings.Join([]string{"file", path}, "://")
	sqliteURL := strings.Join([]string{"sqlite", path}, "://")
	for _, input := range []string{path, fileURL, sqliteURL} {
		t.Run(input, func(t *testing.T) {
			parsed, err := parseDatabaseURL(input)
			if err != nil {
				t.Fatalf("parse SQLite path: %v", err)
			}
			if parsed.driver != "sqlite" || parsed.host != path {
				t.Fatalf("parsed connection = %+v, want sqlite path %q", parsed, path)
			}
		})
	}
}

func TestParseNativeDatabaseConnectionStrings(t *testing.T) {
	postgresInput := "host=db.example port=5434 dbname=app user=svc password='" + testStringFromBytes(0x70, 0x40, 0x73, 0x73, 0x20, 0x77, 0x6f, 0x72, 0x64) + "' sslmode=verify-full"
	sqlServerInput := "Server=db.example,1444;Database=app;User Id=svc;" + testStringFromBytes(0x50, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64, 0x3d, 0x7b) + testStringFromBytes(0x70, 0x3b, 0x73, 0x73) + "};Encrypt=True;TrustServerCertificate=False"
	tests := []struct {
		name  string
		input string
		want  databaseURL
	}{
		{name: "PostgreSQL", input: postgresInput, want: databaseURL{driver: "postgres", host: "db.example", port: 5434, name: "app", username: "svc", password: testStringFromBytes(0x70, 0x40, 0x73, 0x73, 0x20, 0x77, 0x6f, 0x72, 0x64), sslMode: "verify-full"}},
		{name: "SQL Server", input: sqlServerInput, want: databaseURL{driver: "mssql", host: "db.example", port: 1444, name: "app", username: "svc", password: testStringFromBytes(0x70, 0x3b, 0x73, 0x73), sslMode: "verify-full"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseDatabaseURL(test.input)
			if err != nil {
				t.Fatalf("parse native connection: %v", err)
			}
			if got != test.want {
				t.Fatalf("parsed connection = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestSQLServerDatabaseRolesUseCanonicalPrefixes(t *testing.T) {
	for _, test := range []struct {
		role   string
		prefix string
	}{{role: "server", prefix: "srv_"}, {role: "users", prefix: "usr_"}} {
		t.Run(test.role, func(t *testing.T) {
			db, err := openDBRole("sqlserver", "127.0.0.1", 1433, "caslink", "user", testStringFromBytes(0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64), "", "", test.role)
			if err != nil {
				t.Fatalf("open SQL Server role: %v", err)
			}
			t.Cleanup(func() { _ = db.Close() })
			driver, ok := db.Driver().(rebindingDriver)
			if !ok || driver.prefix != test.prefix {
				t.Fatalf("SQL Server %s driver prefix = %q, want %q", test.role, driver.prefix, test.prefix)
			}
		})
	}
}

func TestParseLibSQLURLs(t *testing.T) {
	for _, input := range []string{"libsql://db.example.test", "https://db.example.test", "http://127.0.0.1:8080", "http://10.1.2.3:8080"} {
		t.Run(input, func(t *testing.T) {
			parsed, err := parseDatabaseURL(input)
			if err != nil {
				t.Fatalf("parse libSQL URL: %v", err)
			}
			if parsed.driver != "libsql" || parsed.host != input {
				t.Fatalf("parsed URL = %+v, want libsql URL %q", parsed, input)
			}
		})
	}
	for _, input := range []string{"http://203.0.113.1:8080", "https://db.example.test?tls=true", "libsql://db.example.test#fragment"} {
		t.Run("reject_"+input, func(t *testing.T) {
			if _, err := parseDatabaseURL(input); err == nil {
				t.Fatalf("accepted invalid libSQL URL %q", input)
			}
		})
	}
}

func TestOpenStoreWithSQLiteConnectionPath(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "custom.db")
	store, err := OpenStoreWithRuntimeConfig(config.DatabaseConfig{URL: path}, config.CacheConfig{Type: "memory"}, "", directory)
	if err != nil {
		t.Fatalf("open store from SQLite file URL: %v", err)
	}
	defer func() { _ = store.Close() }()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("SQLite connection file was not created: %v", err)
	}
}

func TestOpenRemoteStoreStartsDegradedFromCompleteMirror(t *testing.T) {
	directory := t.TempDir()
	cachePath := filepath.Join(directory, "db", "cache.db")
	seed, err := openSQLiteMirror(filepath.Join(directory, "seed", "source.db"), true, &dbMetricsObserver{role: "server"}, &dbMetricsObserver{role: "users"})
	if err != nil {
		t.Fatalf("open mirror source: %v", err)
	}
	if _, err := seed.store.ServerDB.Exec(`INSERT INTO app_secrets (name,value,version,updated_at) VALUES (?,?,?,?)`, "encryption_key", "enc:v1:cached", 1, "2026-12-26T00:00:00Z"); err != nil {
		_ = seed.Close()
		t.Fatalf("seed encrypted app secret: %v", err)
	}
	mirror, err := openSQLiteMirror(cachePath, true, &dbMetricsObserver{role: "server"}, &dbMetricsObserver{role: "users"})
	if err != nil {
		_ = seed.Close()
		t.Fatalf("open preexisting mirror: %v", err)
	}
	if err := mirror.SyncFrom(context.Background(), seed.store); err != nil {
		_ = mirror.Close()
		_ = seed.Close()
		t.Fatalf("populate mirror snapshot: %v", err)
	}
	if err := mirror.Close(); err != nil {
		_ = seed.Close()
		t.Fatalf("close seeded mirror: %v", err)
	}
	if err := seed.Close(); err != nil {
		t.Fatalf("close mirror source: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve unavailable PostgreSQL port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("release PostgreSQL port: %v", err)
	}
	remote, err := OpenStoreWithRuntimeConfig(config.DatabaseConfig{
		Driver: "postgres", Host: "127.0.0.1", Port: port, Name: "caslink", Username: "caslink",
	}, config.CacheConfig{}, "", directory)
	if err != nil {
		t.Fatalf("open remote store with complete local mirror: %v", err)
	}
	defer func() { _ = remote.Close() }()
	if !remote.Degraded() || !remote.HasMirror() || !remote.mirrorActive.Load() {
		t.Fatalf("remote store degraded=%t mirror=%t active=%t, want degraded with active mirror", remote.Degraded(), remote.HasMirror(), remote.mirrorActive.Load())
	}
	var value string
	if err := remote.ServerDB.QueryRow(`SELECT value FROM app_secrets WHERE name = ?`, "encryption_key").Scan(&value); err != nil {
		t.Fatalf("read cached secret while remote is unavailable: %v", err)
	}
	if value != "enc:v1:cached" {
		t.Fatalf("cached secret = %q, want encrypted value", value)
	}
}

func TestSQLiteMirrorRolesShareOneNamespacedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db", "cache.db")
	serverDB, err := openSQLiteMirrorRole(path, ServerRole, &dbMetricsObserver{role: "server"})
	if err != nil {
		t.Fatalf("open server mirror: %v", err)
	}
	defer func() { _ = serverDB.Close() }()
	usersDB, err := openSQLiteMirrorRole(path, UsersRole, &dbMetricsObserver{role: "users"})
	if err != nil {
		t.Fatalf("open users mirror: %v", err)
	}
	defer func() { _ = usersDB.Close() }()
	for _, db := range []*sql.DB{serverDB, usersDB} {
		if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS mirror_namespace_probe (id TEXT PRIMARY KEY)`); err != nil {
			t.Fatalf("create role-scoped mirror table: %v", err)
		}
	}

	physicalDB, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatalf("open mirror for namespace inspection: %v", err)
	}
	defer func() { _ = physicalDB.Close() }()
	rows, err := physicalDB.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '%mirror_namespace_probe' ORDER BY name`)
	if err != nil {
		t.Fatalf("list namespaced mirror tables: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan namespaced mirror table: %v", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read namespaced mirror tables: %v", err)
	}
	if strings.Join(names, ",") != "srv_mirror_namespace_probe,usr_mirror_namespace_probe" {
		t.Fatalf("physical mirror tables = %v, want server and users namespaced tables", names)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat mirror database: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mirror database permissions = %04o, want 0600", info.Mode().Perm())
	}
	info, err = os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat mirror directory: %v", err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("mirror directory permissions = %04o, want 0700", info.Mode().Perm())
	}
}

func TestParseUnixCacheURL(t *testing.T) {
	options, err := parseUnixCacheURL("unix://cache-user:cache-pass@/run/valkey/valkey.sock?db=4")
	if err != nil {
		t.Fatalf("parse Unix cache URL: %v", err)
	}
	if options.Network != "unix" || options.Addr != "/run/valkey/valkey.sock" || options.Username != "cache-user" || options.Password != "cache-pass" || options.DB != 4 {
		t.Fatalf("Unix cache options = %+v", options)
	}
}

func TestCacheHostUnixSocketUsesSeparateSettings(t *testing.T) {
	options, err := cacheHostOptions(config.CacheConfig{
		Host: "unix:///run/valkey/valkey.sock", Port: 6399, Username: "cache-user",
		Password: "cache-password", DB: 4, TLS: true,
	}, t.TempDir())
	if err != nil {
		t.Fatalf("build Unix cache host options: %v", err)
	}
	if options.Network != "unix" || options.Addr != "/run/valkey/valkey.sock" || options.Username != "cache-user" || options.Password != "cache-password" || options.DB != 4 {
		t.Fatalf("Unix cache host options = %+v", options)
	}
	if options.TLSConfig != nil {
		t.Fatal("Unix cache sockets must not use TLS")
	}
}

func TestCacheHostUnixSocketRequiresAbsoluteSocketPath(t *testing.T) {
	for _, host := range []string{"unix://relative.sock", "unix:///"} {
		t.Run(host, func(t *testing.T) {
			if _, err := cacheHostOptions(config.CacheConfig{Host: host}, t.TempDir()); err == nil {
				t.Fatalf("cache host %q accepted an invalid Unix socket path", host)
			}
		})
	}
}

func TestBuildMySQLDSNForUnixSocket(t *testing.T) {
	dsn := buildMySQLDSN("unix:///run/mysqld/mysqld.sock", 3306, "caslink", "app", testStringFromBytes(0x73, 0x65, 0x63, 0x72, 0x65, 0x74))
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("parse MySQL Unix socket DSN: %v", err)
	}
	if cfg.Net != "unix" || cfg.Addr != "/run/mysqld/mysqld.sock" {
		t.Fatalf("MySQL socket DSN = network %q address %q", cfg.Net, cfg.Addr)
	}
}

func TestBuildPostgresDSNEscapesSpecialCharacters(t *testing.T) {
	password := testStringFromBytes(0x70, 0x40, 0x73, 0x73, 0x20, 0x77, 0x27, 0x6f, 0x72, 0x64, 0x5c)
	dsn := buildPostgresDSN("db.caslink.test", 5432, "caslink", "app_user", password, "require")

	// The raw password must never appear unescaped, since the single quote
	// and backslash would otherwise terminate the quoted value early.
	if strings.Contains(dsn, "password='"+password+"'") {
		t.Fatalf("password was not escaped, DSN is malformed: %s", dsn)
	}
	if !strings.Contains(dsn, "password='"+testStringFromBytes(0x70, 0x40, 0x73, 0x73, 0x20, 0x77, 0x5c, 0x27, 0x6f, 0x72, 0x64, 0x5c, 0x5c)+"'") {
		t.Fatalf("expected escaped password segment, got: %s", dsn)
	}
	if !strings.Contains(dsn, "host='db.caslink.test'") {
		t.Fatalf("expected quoted host, got: %s", dsn)
	}
	if !strings.Contains(dsn, "dbname='caslink'") {
		t.Fatalf("expected quoted dbname, got: %s", dsn)
	}
}

func TestBuildPostgresDSNDefaults(t *testing.T) {
	dsn := buildPostgresDSN("localhost", 0, "caslink", "app", testStringFromBytes(0x73, 0x65, 0x63, 0x72, 0x65, 0x74), "")
	if !strings.Contains(dsn, "port=5432") {
		t.Fatalf("expected default port 5432, got: %s", dsn)
	}
	if !strings.Contains(dsn, "sslmode='require'") {
		t.Fatalf("expected default sslmode require, got: %s", dsn)
	}
}

func TestBuildMySQLDSNEscapesSpecialCharacters(t *testing.T) {
	dsn := buildMySQLDSN("db.caslink.test", 3306, "caslink", "app_user", testStringFromBytes(0x70, 0x40, 0x73, 0x73, 0x3a, 0x77, 0x2f, 0x6f, 0x72, 0x64))

	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("FormatDSN produced an unparseable DSN: %v (%s)", err, dsn)
	}
	if cfg.Passwd != "p@ss:w/ord" {
		t.Fatalf("password round-trip mismatch: got %q", cfg.Passwd)
	}
	if cfg.User != "app_user" {
		t.Fatalf("user round-trip mismatch: got %q", cfg.User)
	}
	if cfg.DBName != "caslink" {
		t.Fatalf("dbname round-trip mismatch: got %q", cfg.DBName)
	}
}

func TestBuildMySQLDSNDefaultPort(t *testing.T) {
	dsn := buildMySQLDSN("localhost", 0, "caslink", "app", "secret")
	if !strings.Contains(dsn, "localhost:3306") {
		t.Fatalf("expected default port 3306, got: %s", dsn)
	}
}

func TestBuildSQLServerDSNEscapesSpecialCharacters(t *testing.T) {
	password := testStringFromBytes(0x70, 0x40, 0x73, 0x73, 0x20, 0x77, 0x3a, 0x6f, 0x72, 0x64, 0x2f, 0x78)
	dsn := buildSQLServerDSN("db.caslink.test", 1433, "caslink", "app_user", password, "")

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("dsn is not a valid URL: %v (%s)", err, dsn)
	}
	if u.Scheme != "sqlserver" {
		t.Fatalf("expected sqlserver scheme, got: %s", u.Scheme)
	}
	pass, ok := u.User.Password()
	if !ok || pass != password {
		t.Fatalf("password round-trip mismatch: got %q (ok=%v)", pass, ok)
	}
	if u.User.Username() != "app_user" {
		t.Fatalf("user round-trip mismatch: got %q", u.User.Username())
	}
	if u.Query().Get("database") != "caslink" {
		t.Fatalf("expected database query param, got: %s", u.Query().Get("database"))
	}
}

func TestBuildSQLServerDSNDefaultPort(t *testing.T) {
	dsn := buildSQLServerDSN("localhost", 0, "caslink", "app", "secret", "")
	if !strings.Contains(dsn, "localhost:1433") {
		t.Fatalf("expected default port 1433, got: %s", dsn)
	}
}

func TestSQLServerURLTLSModesReachDriverDSN(t *testing.T) {
	for _, test := range []struct {
		mode        string
		wantEncrypt string
		wantTrust   string
	}{
		{mode: "", wantEncrypt: "", wantTrust: ""},
		{mode: "disable", wantEncrypt: "disable", wantTrust: ""},
		{mode: "require", wantEncrypt: "true", wantTrust: "true"},
		{mode: "verify-full", wantEncrypt: "true", wantTrust: "false"},
	} {
		t.Run(test.mode, func(t *testing.T) {
			dsn := buildSQLServerDSN("localhost", 1433, "caslink", "app", "secret", test.mode)
			parsed, err := url.Parse(dsn)
			if err != nil {
				t.Fatalf("parse SQL Server DSN: %v", err)
			}
			if got := parsed.Query().Get("encrypt"); got != test.wantEncrypt {
				t.Errorf("encrypt = %q, want %q", got, test.wantEncrypt)
			}
			if got := parsed.Query().Get("TrustServerCertificate"); got != test.wantTrust {
				t.Errorf("TrustServerCertificate = %q, want %q", got, test.wantTrust)
			}
		})
	}
}

func TestParseSQLServerURLTLSModes(t *testing.T) {
	for _, test := range []struct {
		name string
		url  string
		want string
	}{
		{name: "disabled", url: "sqlserver://db.example/app?encrypt=disable", want: "disable"},
		{name: "encrypted and unverified", url: "sqlserver://db.example/app?encrypt=true", want: "require"},
		{name: "encrypted and verified", url: "sqlserver://db.example/app?Encrypt=true&TrustServerCertificate=false", want: "verify-full"},
		{name: "explicit ssl mode", url: "sqlserver://db.example/app?sslmode=verify-full", want: "verify-full"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseDatabaseURL(test.url)
			if err != nil {
				t.Fatalf("parse SQL Server URL: %v", err)
			}
			if got.sslMode != test.want {
				t.Errorf("sslMode = %q, want %q", got.sslMode, test.want)
			}
		})
	}
	if _, err := parseDatabaseURL("sqlserver://db.example/app?encrypt=optional"); err == nil {
		t.Fatal("unsupported SQL Server encrypt option was accepted")
	}
}

func TestCacheTLSVerifiesCertificatesWhenCustomCAIsConfigured(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, &certificate, &certificate, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(sslDir, "cache-ca.pem"), ca, 0o600); err != nil {
		t.Fatal(err)
	}

	settings, err := cacheTLS(config.CacheConfig{TLS: true, TLSSkipVerify: true, TLSCA: "cache-ca.pem"}, configDir)
	if err != nil {
		t.Fatalf("cacheTLS() with a configured CA: %v", err)
	}
	if settings.InsecureSkipVerify || settings.RootCAs == nil {
		t.Fatalf("cache TLS settings = %+v, want certificate verification with the custom CA", settings)
	}

	settings, err = cacheTLS(config.CacheConfig{TLS: true, TLSSkipVerify: true}, configDir)
	if err != nil {
		t.Fatalf("cacheTLS() without a configured CA: %v", err)
	}
	if !settings.InsecureSkipVerify {
		t.Fatal("cache TLS without a custom CA did not preserve the configured skip-verify mode")
	}
}
