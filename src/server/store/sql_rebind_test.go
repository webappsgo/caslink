package store

import (
	"strings"
	"testing"
)

func TestQualifyRoleObjectDoesNotDoublePrefix(t *testing.T) {
	for _, test := range []struct {
		name   string
		prefix string
		want   string
	}{
		{name: "nodes", prefix: "srv_", want: "srv_nodes"},
		{name: "srv_nodes", prefix: "srv_", want: "srv_nodes"},
		{name: "usr_users", prefix: "usr_", want: "usr_users"},
		{name: "SRV_nodes", prefix: "srv_", want: "SRV_nodes"},
	} {
		if got := qualifyRoleObject(test.name, test.prefix); got != test.want {
			t.Errorf("qualifyRoleObject(%q, %q) = %q, want %q", test.name, test.prefix, got, test.want)
		}
	}
}

func TestPrefixSQLTablesSeparatesSharedRemoteDatabaseRoles(t *testing.T) {
	query := `CREATE TABLE IF NOT EXISTS admins (id INTEGER); CREATE INDEX IF NOT EXISTS idx_admins ON admins(id); SELECT * FROM users JOIN sessions ON users.id=sessions.user_id WHERE users.id=?`
	want := `CREATE TABLE IF NOT EXISTS usr_admins (id INTEGER); CREATE INDEX IF NOT EXISTS usr_idx_admins ON usr_admins(id); SELECT * FROM usr_users JOIN usr_sessions ON usr_users.id=usr_sessions.user_id WHERE usr_users.id=?`
	if got := prefixSQLTables(query, "usr_"); got != want {
		t.Fatalf("prefixSQLTables = %q, want %q", got, want)
	}
}

func TestPrefixSQLTablesUsesCanonicalClusterNames(t *testing.T) {
	query := `CREATE TABLE IF NOT EXISTS nodes (id TEXT PRIMARY KEY); SELECT id FROM nodes WHERE id=?`
	want := `CREATE TABLE IF NOT EXISTS srv_nodes (id TEXT PRIMARY KEY); SELECT id FROM srv_nodes WHERE id=?`
	if got := prefixSQLTables(query, "srv_"); got != want {
		t.Fatalf("prefixSQLTables cluster name = %q, want %q", got, want)
	}
}

func TestPrefixSQLTablesLeavesLiteralsCommentsAndAlreadyPrefixedNames(t *testing.T) {
	query := `SELECT * FROM admins WHERE note='FROM users' AND id=? -- JOIN tokens
/* UPDATE config */; SELECT * FROM srv_urls`
	got := prefixSQLTables(query, "srv_")
	if !strings.Contains(got, `FROM srv_admins`) || !strings.Contains(got, `note='FROM users'`) || !strings.Contains(got, `-- JOIN tokens`) || !strings.Contains(got, `srv_urls`) {
		t.Fatalf("prefixSQLTables changed wrong SQL regions: %q", got)
	}
}

func TestPrefixSQLTablesRewritesQualifiedReferencesAcrossStringSegments(t *testing.T) {
	query := `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key_previous',?,1,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,version=app_secrets.version+1,updated_at=excluded.updated_at`
	want := `INSERT INTO srv_app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key_previous',?,1,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,version=srv_app_secrets.version+1,updated_at=excluded.updated_at`
	if got := prefixSQLTables(query, "srv_"); got != want {
		t.Fatalf("prefixSQLTables qualified reference = %q, want %q", got, want)
	}
}

func TestPrefixSQLTablesAllowsCrossRoleClusterWrites(t *testing.T) {
	query := `UPDATE srv_replication_sequence SET seq=seq+1 WHERE id=1; INSERT INTO srv_outbox(seq,idx,event,created_at) VALUES(?,?,?,?)`
	if got := prefixSQLTables(query, "usr_"); got != query {
		t.Fatalf("cross-role cluster table names = %q, want %q", got, query)
	}
}

func TestAdaptSQLDialectDDLAndConflictSyntax(t *testing.T) {
	base := `CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT PRIMARY KEY, enabled BOOLEAN DEFAULT 0, created_at INTEGER DEFAULT (strftime('%s', 'now')))`
	postgres := `CREATE TABLE IF NOT EXISTS admins (id BIGSERIAL PRIMARY KEY, key VARCHAR(255) PRIMARY KEY, enabled BOOLEAN DEFAULT FALSE, created_at INTEGER DEFAULT (EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT))`
	if got := adaptSQLDialect(base, "postgres"); got != postgres {
		t.Fatalf("PostgreSQL DDL adaptation = %q, want %q", got, postgres)
	}
	portableTypes := `CREATE TABLE IF NOT EXISTS uploads (id INTEGER PRIMARY KEY AUTOINCREMENT, data BLOB NOT NULL, enabled BOOLEAN NOT NULL DEFAULT 1, visible BOOLEAN DEFAULT 0)`
	postgresTypes := `CREATE TABLE IF NOT EXISTS uploads (id BIGSERIAL PRIMARY KEY, data BYTEA NOT NULL, enabled BOOLEAN NOT NULL DEFAULT TRUE, visible BOOLEAN DEFAULT FALSE)`
	if got := adaptSQLDialect(portableTypes, "postgres"); got != postgresTypes {
		t.Fatalf("PostgreSQL portable type adaptation = %q, want %q", got, postgresTypes)
	}
	timestampTypes := `CREATE TABLE expires (expires_at TIMESTAMP, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`
	for _, test := range []struct {
		dialect string
		want    string
	}{
		{dialect: "postgres", want: `CREATE TABLE expires (expires_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP)`},
		{dialect: "mysql", want: `CREATE TABLE expires (expires_at DATETIME, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`},
		{dialect: "sqlserver", want: `CREATE TABLE expires (expires_at DATETIME2(7), created_at DATETIME2(7) NOT NULL DEFAULT CURRENT_TIMESTAMP)`},
	} {
		if got := adaptSQLDialect(timestampTypes, test.dialect); got != test.want {
			t.Errorf("%s timestamp mapping = %q, want %q", test.dialect, got, test.want)
		}
	}
	mysql := `INSERT INTO config (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`
	if got, want := adaptSQLDialect(mysql, "mysql"), "INSERT INTO config (`key`,value) VALUES (?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)"; got != want {
		t.Fatalf("MySQL upsert adaptation = %q, want %q", got, want)
	}
	if got, want := adaptSQLDialect(`CREATE INDEX IF NOT EXISTS idx_token ON tokens(token_hash)`, "mysql"), `CREATE INDEX idx_token ON tokens(token_hash(191))`; got != want {
		t.Fatalf("MySQL text index adaptation = %q, want %q", got, want)
	}
	if got, want := adaptSQLDialect(`CREATE UNIQUE INDEX IF NOT EXISTS idx_identity ON admins(source, external_id)`, "mysql"), `CREATE UNIQUE INDEX idx_identity ON admins(source(95), external_id(95))`; got != want {
		t.Fatalf("MySQL composite text index adaptation = %q, want %q", got, want)
	}
	if got, want := adaptSQLDialect(`CREATE TABLE users (email TEXT NOT NULL UNIQUE)`, "mysql"), `CREATE TABLE users (email VARCHAR(191) NOT NULL UNIQUE)`; got != want {
		t.Fatalf("MySQL unique text column adaptation = %q, want %q", got, want)
	}
	mysqlTextDefault := `CREATE TABLE logs (level TEXT NOT NULL DEFAULT 'info', details TEXT DEFAULT 'it''s, ready')`
	if got, want := adaptSQLDialect(mysqlTextDefault, "mysql"), `CREATE TABLE logs (level TEXT NOT NULL DEFAULT ('info'), details TEXT DEFAULT ('it''s, ready'))`; got != want {
		t.Fatalf("MySQL text literal default adaptation = %q, want %q", got, want)
	}
	mysqlTimestampDefault := `CREATE TABLE secrets (updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`
	if got, want := adaptSQLDialect(mysqlTimestampDefault, "mysql"), `CREATE TABLE secrets (updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`; got != want {
		t.Fatalf("MySQL text timestamp default adaptation = %q, want %q", got, want)
	}
	if got, want := adaptSQLDialect(`ALTER TABLE tokens ADD COLUMN auth_source TEXT NOT NULL DEFAULT ''`, "mysql"), `ALTER TABLE tokens ADD COLUMN auth_source TEXT NOT NULL DEFAULT ('')`; got != want {
		t.Fatalf("MySQL text column-add adaptation = %q, want %q", got, want)
	}
	if got, want := adaptSQLDialect(`ALTER TABLE admins ADD COLUMN groups TEXT NOT NULL DEFAULT '[]'`, "mysql"), "ALTER TABLE admins ADD COLUMN `groups` TEXT NOT NULL DEFAULT ('[]')"; got != want {
		t.Fatalf("MySQL reserved groups column adaptation = %q, want %q", got, want)
	}
	mysqlEpochDefault := `CREATE TABLE config_meta (updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`
	if got, want := adaptSQLDialect(mysqlEpochDefault, "mysql"), `CREATE TABLE config_meta (updated_at INTEGER NOT NULL DEFAULT 0)`; got != want {
		t.Fatalf("MySQL epoch default adaptation = %q, want %q", got, want)
	}
	mysqlReservedKey := `CREATE TABLE cluster_state (key VARCHAR(255) NOT NULL, value TEXT NOT NULL, PRIMARY KEY (key))`
	if got, want := adaptSQLDialect(mysqlReservedKey, "mysql"), "CREATE TABLE cluster_state (`key` VARCHAR(255) NOT NULL, value TEXT NOT NULL, PRIMARY KEY (`key`))"; got != want {
		t.Fatalf("MySQL reserved key adaptation = %q, want %q", got, want)
	}
	mysqlCompositeTextKey := `CREATE TABLE app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY (name,version,node_id))`
	if got, want := adaptSQLDialect(mysqlCompositeTextKey, "mysql"), `CREATE TABLE app_secret_revocations (name VARCHAR(191) NOT NULL, version INTEGER NOT NULL, node_id VARCHAR(191) NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY (name,version,node_id))`; got != want {
		t.Fatalf("MySQL composite text key adaptation = %q, want %q", got, want)
	}
	mysqlForeignCompositeTextKey := `CREATE TABLE IF NOT EXISTS breach_notifications (breach_id TEXT NOT NULL REFERENCES compliance_breaches(id), user_id INTEGER NOT NULL, status TEXT NOT NULL, queued_at TEXT NOT NULL, PRIMARY KEY(breach_id,user_id))`
	if got, want := adaptSQLDialect(mysqlForeignCompositeTextKey, "mysql"), `CREATE TABLE IF NOT EXISTS breach_notifications (breach_id VARCHAR(191) NOT NULL REFERENCES compliance_breaches(id), user_id INTEGER NOT NULL, status TEXT NOT NULL, queued_at TEXT NOT NULL, PRIMARY KEY(breach_id,user_id))`; got != want {
		t.Fatalf("MySQL foreign text key adaptation = %q, want %q", got, want)
	}
	mysqlForeignTextColumn := `CREATE TABLE IF NOT EXISTS compliance_breach_events (id TEXT PRIMARY KEY, breach_id TEXT NOT NULL REFERENCES compliance_breaches(id), event TEXT NOT NULL)`
	if got, want := adaptSQLDialect(mysqlForeignTextColumn, "mysql"), "CREATE TABLE IF NOT EXISTS compliance_breach_events (id VARCHAR(191) PRIMARY KEY, breach_id VARCHAR(191) NOT NULL REFERENCES compliance_breaches(id), `event` TEXT NOT NULL)"; got != want {
		t.Fatalf("MySQL foreign text column adaptation = %q, want %q", got, want)
	}
	if got, want := adaptSQLDialect(`INSERT INTO config (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, "mysql"), "INSERT INTO config (`key`,value) VALUES (?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)"; got != want {
		t.Fatalf("MySQL upsert reserved key adaptation = %q, want %q", got, want)
	}
}

func TestAdaptMySQLEscapesEventColumnIdentifier(t *testing.T) {
	ddl := `CREATE TABLE IF NOT EXISTS outbox (seq BIGINT NOT NULL, event TEXT NOT NULL)`
	if got, want := adaptSQLDialect(ddl, "mysql"), "CREATE TABLE IF NOT EXISTS outbox (seq BIGINT NOT NULL, `event` TEXT NOT NULL)"; got != want {
		t.Fatalf("MySQL outbox DDL = %q, want %q", got, want)
	}
	query := `INSERT INTO outbox(seq,event) VALUES(?,?)`
	if got, want := adaptSQLDialect(query, "mysql"), "INSERT INTO outbox(seq,`event`) VALUES(?,?)"; got != want {
		t.Fatalf("MySQL outbox insert = %q, want %q", got, want)
	}
}

func TestAdaptSQLServerDDLAndUpserts(t *testing.T) {
	ddl := `CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, note TEXT, active BOOLEAN DEFAULT 0, created_at INTEGER DEFAULT (strftime('%s', 'now')))`
	got := adaptSQLDialect(ddl, "sqlserver")
	for _, want := range []string{"IF OBJECT_ID(N'admins', N'U') IS NULL CREATE TABLE admins", "IDENTITY(1,1)", "[key] NVARCHAR(450) PRIMARY KEY", "NVARCHAR(450)", "NVARCHAR(MAX)", "BIT DEFAULT 0", "DATEDIFF(SECOND"} {
		if !strings.Contains(got, want) {
			t.Errorf("SQL Server DDL %q does not contain %q", got, want)
		}
	}
	column := adaptSQLDialect(`ALTER TABLE admins ADD COLUMN bio TEXT`, "sqlserver")
	if column != `ALTER TABLE admins ADD bio NVARCHAR(MAX)` {
		t.Fatalf("SQL Server ADD COLUMN adaptation = %q", column)
	}
	index := adaptSQLDialect(`CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_identity ON admins(source, external_id)`, "sqlserver")
	if !strings.Contains(index, "sys.indexes") || !strings.Contains(index, "CREATE UNIQUE INDEX idx_admin_identity ON admins(source, external_id)") {
		t.Fatalf("SQL Server conditional index adaptation = %q", index)
	}
	insert := adaptSQLDialect(`INSERT INTO app_secrets(name,value) VALUES(?,?) ON CONFLICT(name) DO NOTHING`, "sqlserver")
	if !strings.HasPrefix(insert, "MERGE app_secrets WITH (HOLDLOCK)") || strings.Count(insert, "?") != 2 {
		t.Fatalf("SQL Server conflict-ignore adaptation = %q", insert)
	}
	upsert := adaptSQLDialect(`INSERT INTO config (key,value,updated_at,updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, updated_by=excluded.updated_by`, "sqlserver")
	if !strings.HasPrefix(upsert, "MERGE config WITH (HOLDLOCK)") || !strings.Contains(upsert, "WHEN MATCHED THEN UPDATE SET target.[value] = source.[value]") {
		t.Fatalf("SQL Server upsert adaptation = %q", upsert)
	}
	clusterState := adaptSQLDialect(`CREATE TABLE IF NOT EXISTS srv_cluster_state (key VARCHAR(255) NOT NULL, node_id VARCHAR(255) NOT NULL, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (key,node_id))`, "sqlserver")
	if !strings.Contains(clusterState, "updated_at DATETIME2(7) NOT NULL DEFAULT CURRENT_TIMESTAMP") {
		t.Fatalf("SQL Server timestamp adaptation = %q", clusterState)
	}
	auditLog := adaptSQLDialect(`CREATE TABLE IF NOT EXISTS audit_log (timestamp INTEGER NOT NULL, level TEXT NOT NULL)`, "sqlserver")
	if !strings.Contains(auditLog, "timestamp INTEGER NOT NULL") {
		t.Fatalf("SQL Server timestamp column name adaptation = %q", auditLog)
	}
	booleanDefaults := adaptSQLDialect(`CREATE TABLE IF NOT EXISTS reports (enabled BOOLEAN NOT NULL DEFAULT TRUE, requested BOOLEAN NOT NULL DEFAULT FALSE)`, "sqlserver")
	if !strings.Contains(booleanDefaults, "enabled BIT NOT NULL DEFAULT 1") || !strings.Contains(booleanDefaults, "requested BIT NOT NULL DEFAULT 0") {
		t.Fatalf("SQL Server boolean default adaptation = %q", booleanDefaults)
	}
	existsQuery := adaptSQLDialect(`SELECT EXISTS(SELECT 1 FROM users WHERE id=?)`, "sqlserver")
	if existsQuery != `SELECT CASE WHEN EXISTS (SELECT 1 FROM users WHERE id=?) THEN 1 ELSE 0 END` {
		t.Fatalf("SQL Server EXISTS adaptation = %q", existsQuery)
	}
	revocations := adaptSQLDialect(`CREATE TABLE IF NOT EXISTS app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY(name,version,node_id))`, "sqlserver")
	for _, expected := range []string{"name NVARCHAR(191) NOT NULL", "node_id NVARCHAR(191) NOT NULL", "PRIMARY KEY(name,version,node_id)"} {
		if !strings.Contains(revocations, expected) {
			t.Fatalf("SQL Server composite-key adaptation %q missing %q", revocations, expected)
		}
	}
	foreignKey := adaptSQLDialect(`CREATE TABLE IF NOT EXISTS compliance_breach_events (id TEXT PRIMARY KEY, breach_id TEXT NOT NULL REFERENCES compliance_breaches(id), event TEXT NOT NULL)`, "sqlserver")
	if !strings.Contains(foreignKey, "breach_id NVARCHAR(450) NOT NULL REFERENCES compliance_breaches(id)") {
		t.Fatalf("SQL Server foreign-key adaptation = %q", foreignKey)
	}
	indexedTimestamp := adaptSQLDialect(`CREATE TABLE IF NOT EXISTS compliance_breach_events (created_at TEXT NOT NULL)`, "sqlserver")
	if !strings.Contains(indexedTimestamp, "created_at NVARCHAR(191) NOT NULL") {
		t.Fatalf("SQL Server indexed timestamp adaptation = %q", indexedTimestamp)
	}
	indexedAccount := adaptSQLDialect(`CREATE TABLE IF NOT EXISTS password_history (account_kind TEXT NOT NULL, account_id TEXT NOT NULL)`, "sqlserver")
	if !strings.Contains(indexedAccount, "account_kind NVARCHAR(191) NOT NULL") || !strings.Contains(indexedAccount, "account_id NVARCHAR(191) NOT NULL") {
		t.Fatalf("SQL Server indexed account adaptation = %q", indexedAccount)
	}
}

func TestSecurityAllowlistSchemaAdaptsForSupportedDatabases(t *testing.T) {
	ddl := securityAllowlistSchema("srv_security_allowlist")
	for _, dialect := range []string{"postgres", "mysql"} {
		adapted := adaptSQLDialect(ddl, dialect)
		if !strings.Contains(adapted, "cidr VARCHAR(64) PRIMARY KEY") || !strings.Contains(adapted, "description TEXT NOT NULL") {
			t.Errorf("%s allowlist schema lost portable key/text types: %s", dialect, adapted)
		}
	}
	sqlServerDDL := adaptSQLDialect(ddl, "sqlserver")
	for _, expected := range []string{"IF OBJECT_ID(N'srv_security_allowlist', N'U') IS NULL CREATE TABLE srv_security_allowlist", "cidr VARCHAR(64) PRIMARY KEY", "description NVARCHAR(MAX) NOT NULL"} {
		if !strings.Contains(sqlServerDDL, expected) {
			t.Errorf("SQL Server allowlist schema %q missing %q", sqlServerDDL, expected)
		}
	}
}

func TestSchemaTableNameAppliesPrefixOnce(t *testing.T) {
	for _, test := range []struct {
		prefix string
		table  string
		want   string
	}{
		{prefix: "srv_", table: "cluster_join_tokens", want: "srv_cluster_join_tokens"},
		{prefix: "srv_", table: "srv_cluster_join_tokens", want: "srv_cluster_join_tokens"},
		{prefix: "", table: "cluster_join_tokens", want: "cluster_join_tokens"},
	} {
		if got := schemaTableName(test.prefix, test.table); got != test.want {
			t.Errorf("schemaTableName(%q, %q) = %q, want %q", test.prefix, test.table, got, test.want)
		}
	}
}

func TestAdaptSQLDialectSQLitePassesThrough(t *testing.T) {
	query := `CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER DEFAULT (strftime('%s', 'now')))`
	if got := adaptSQLDialect(query, ""); got != query {
		t.Fatalf("default dialect changed SQLite SQL: got %q, want %q", got, query)
	}
}

func TestAdaptSQLDMLDialectSyntax(t *testing.T) {
	ignored := `INSERT OR IGNORE INTO billing_events(id,created_at) VALUES(?,strftime('%s','now'))`
	if got := adaptSQLDialect(ignored, "postgres"); got != `INSERT INTO billing_events(id,created_at) VALUES(?,EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT) ON CONFLICT DO NOTHING` {
		t.Fatalf("PostgreSQL INSERT OR IGNORE adaptation = %q", got)
	}
	if got := adaptSQLDialect(ignored, "mysql"); got != `INSERT IGNORE INTO billing_events(id,created_at) VALUES(?,UNIX_TIMESTAMP())` {
		t.Fatalf("MySQL INSERT OR IGNORE adaptation = %q", got)
	}
	if got := adaptSQLDialect(`SELECT strftime('%Y-%m-%d', c.clicked_at) FROM clicks c`, "postgres"); got != `SELECT TO_CHAR(c.clicked_at, 'YYYY-MM-DD') FROM clicks c` {
		t.Fatalf("PostgreSQL date adaptation = %q", got)
	}
	if got := adaptSQLDialect(ignored, "sqlserver"); got != `INSERT INTO billing_events(id,created_at) VALUES(?,DATEDIFF(SECOND, '1970-01-01', SYSUTCDATETIME()))` {
		t.Fatalf("SQL Server INSERT OR IGNORE syntax adaptation = %q", got)
	}
	conditional := `INSERT INTO federation_received(origin_node_id,announcement_id,url,updated_at) VALUES(?,?,?,?) ON CONFLICT(origin_node_id,announcement_id) DO UPDATE SET url=excluded.url,updated_at=excluded.updated_at WHERE excluded.updated_at>federation_received.updated_at`
	if got := adaptSQLDialect(conditional, "mysql"); !strings.Contains(got, `url=IF(VALUES(updated_at)>updated_at,VALUES(url),url)`) {
		t.Fatalf("MySQL conditional upsert adaptation = %q", got)
	}
	if got := adaptSQLDialect(conditional, "sqlserver"); !strings.Contains(got, `WHEN MATCHED AND source.updated_at>target.updated_at THEN UPDATE SET`) {
		t.Fatalf("SQL Server conditional upsert adaptation = %q", got)
	}
	complexUpsert := `INSERT INTO account_auth_lockouts(user_type,user_id,locked_until,permanent,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(user_type,user_id) DO UPDATE SET locked_until=CASE WHEN account_auth_lockouts.permanent=1 OR excluded.permanent=1 THEN 0 WHEN account_auth_lockouts.locked_until>excluded.locked_until THEN account_auth_lockouts.locked_until ELSE excluded.locked_until END, permanent=CASE WHEN account_auth_lockouts.permanent=1 OR excluded.permanent=1 THEN 1 ELSE 0 END, updated_at=excluded.updated_at`
	if got := adaptSQLDialect(complexUpsert, "sqlserver"); !strings.Contains(got, `target.[locked_until] = CASE WHEN target.[permanent]=1 OR source.[permanent]=1`) || !strings.Contains(got, `target.[updated_at] = source.[updated_at]`) {
		t.Fatalf("SQL Server expression upsert adaptation = %q", got)
	}
}

func TestAdaptSQLServerPaginationKeepsParameterOrder(t *testing.T) {
	query, swap := adaptSQLServerLimit(`SELECT id FROM urls WHERE user_id=? ORDER BY created_at DESC LIMIT ? OFFSET ?`, "sqlserver")
	if query != `SELECT id FROM urls WHERE user_id=? ORDER BY created_at DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY` || !swap {
		t.Fatalf("SQL Server pagination adaptation = %q, swap=%v", query, swap)
	}
	query, swap = adaptSQLServerLimit(`SELECT id FROM urls LIMIT 1`, "sqlserver")
	if query != `SELECT id FROM urls ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH NEXT 1 ROWS ONLY` || swap {
		t.Fatalf("SQL Server unordered pagination adaptation = %q, swap=%v", query, swap)
	}
}

func TestRebindSQLPostgresLexingAndNumbering(t *testing.T) {
	query := `SELECT ?, '?' AS single_quoted, "?" AS double_quoted, ` + "`?`" + ` AS backtick_quoted, [a?]]b] AS bracketed
-- ? in a line comment
, ? /* ? /* nested ? */ still ? */ AS second, $$ ? $$ AS body, $proc$ ? $proc$ AS tagged,
value ?| ARRAY['x'], value ?& ARRAY['y'], value @? '$.x', ?? AS literal_question`
	want := `SELECT $1, '?' AS single_quoted, "?" AS double_quoted, ` + "`?`" + ` AS backtick_quoted, [a?]]b] AS bracketed
-- ? in a line comment
, $2 /* ? /* nested ? */ still ? */ AS second, $$ ? $$ AS body, $proc$ ? $proc$ AS tagged,
value ?| ARRAY['x'], value ?& ARRAY['y'], value @? '$.x', ? AS literal_question`
	if got := rebindSQL(query, bindDollarNumbered); got != want {
		t.Fatalf("rebindSQL(PostgreSQL) =\n%s\nwant\n%s", got, want)
	}
}

func TestRebindSQLPostgresEscapeStrings(t *testing.T) {
	query := `SELECT E'escaped \' ? still string', ?, U&'doubled '' ?'`
	want := `SELECT E'escaped \' ? still string', $1, U&'doubled '' ?'`
	if got := rebindSQL(query, bindDollarNumbered); got != want {
		t.Fatalf("rebindSQL(PostgreSQL escape strings) = %q, want %q", got, want)
	}
}

func TestRebindSQLSQLServerNumberingAndLexing(t *testing.T) {
	query := `SELECT ?, N'?', "?", [column?]],name], -- ?
? /* ? /* ? */ ? */ FROM #temporary WHERE value = ??`
	want := `SELECT @p1, N'?', "?", [column?]],name], -- ?
@p2 /* ? /* ? */ ? */ FROM #temporary WHERE value = ?`
	if got := rebindSQL(query, bindAtPNumbered); got != want {
		t.Fatalf("rebindSQL(SQL Server) =\n%s\nwant\n%s", got, want)
	}
}

func TestRebindSQLQuestionStylePassesThrough(t *testing.T) {
	query := `SELECT ?, ??, '?' -- ?`
	if got := rebindSQL(query, bindQuestion); got != query {
		t.Fatalf("question-mark style changed query: got %q, want %q", got, query)
	}
}

func TestRebindSQLKeepsExistingDollarNumbersAndNamedParameters(t *testing.T) {
	query := `SELECT $7, @named, ?, ?`
	want := `SELECT $7, @named, $1, $2`
	if got := rebindSQL(query, bindDollarNumbered); got != want {
		t.Fatalf("rebindSQL = %q, want %q", got, want)
	}
}
