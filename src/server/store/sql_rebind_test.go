package store

import (
	"strings"
	"testing"
)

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
	mysql := `INSERT INTO config (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`
	if got, want := adaptSQLDialect(mysql, "mysql"), `INSERT INTO config (key,value) VALUES (?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)`; got != want {
		t.Fatalf("MySQL upsert adaptation = %q, want %q", got, want)
	}
	if got, want := adaptSQLDialect(`CREATE INDEX IF NOT EXISTS idx_token ON tokens(token_hash)`, "mysql"), `CREATE INDEX idx_token ON tokens(token_hash(191))`; got != want {
		t.Fatalf("MySQL text index adaptation = %q, want %q", got, want)
	}
	if got, want := adaptSQLDialect(`CREATE UNIQUE INDEX IF NOT EXISTS idx_identity ON admins(auth_source, external_id)`, "mysql"), `CREATE UNIQUE INDEX idx_identity ON admins(auth_source(95), external_id(95))`; got != want {
		t.Fatalf("MySQL composite text index adaptation = %q, want %q", got, want)
	}
	if got, want := adaptSQLDialect(`CREATE TABLE users (email TEXT NOT NULL UNIQUE)`, "mysql"), `CREATE TABLE users (email VARCHAR(191) NOT NULL UNIQUE)`; got != want {
		t.Fatalf("MySQL unique text column adaptation = %q, want %q", got, want)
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
	index := adaptSQLDialect(`CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_identity ON admins(auth_source, external_id)`, "sqlserver")
	if !strings.Contains(index, "sys.indexes") || !strings.Contains(index, "CREATE UNIQUE INDEX idx_admin_identity ON admins(auth_source, external_id)") {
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
