package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"regexp"
	"strings"

	mysqldriver "github.com/go-sql-driver/mysql"
	pgxstdlib "github.com/jackc/pgx/v5/stdlib"
	mssqldriver "github.com/microsoft/go-mssqldb"
	sqlitedriver "modernc.org/sqlite"
)

type bindStyle uint8

const (
	bindQuestion bindStyle = iota
	bindDollarNumbered
	bindAtPNumbered
)

type rebindingDriver struct {
	base    driver.Driver
	style   bindStyle
	prefix  string
	dialect string
}

func init() {
	sql.Register("pgx-rebind", rebindingDriver{base: pgxstdlib.GetDefaultDriver(), style: bindDollarNumbered, dialect: "postgres"})
	sql.Register("pgx-srv-rebind", rebindingDriver{base: pgxstdlib.GetDefaultDriver(), style: bindDollarNumbered, prefix: "srv_", dialect: "postgres"})
	sql.Register("pgx-usr-rebind", rebindingDriver{base: pgxstdlib.GetDefaultDriver(), style: bindDollarNumbered, prefix: "usr_", dialect: "postgres"})
	sql.Register("sqlserver-rebind", rebindingDriver{base: &mssqldriver.Driver{}, style: bindAtPNumbered, dialect: "sqlserver"})
	sql.Register("mysql-srv-rebind", rebindingDriver{base: mysqlDriver(), style: bindQuestion, prefix: "srv_", dialect: "mysql"})
	sql.Register("mysql-usr-rebind", rebindingDriver{base: mysqlDriver(), style: bindQuestion, prefix: "usr_", dialect: "mysql"})
	sql.Register("sqlserver-srv-rebind", rebindingDriver{base: &mssqldriver.Driver{}, style: bindAtPNumbered, prefix: "srv_", dialect: "sqlserver"})
	sql.Register("sqlserver-usr-rebind", rebindingDriver{base: &mssqldriver.Driver{}, style: bindAtPNumbered, prefix: "usr_", dialect: "sqlserver"})
	sql.Register("sqlite-srv-rebind", rebindingDriver{base: &sqlitedriver.Driver{}, style: bindQuestion, prefix: "srv_", dialect: "sqlite"})
	sql.Register("sqlite-usr-rebind", rebindingDriver{base: &sqlitedriver.Driver{}, style: bindQuestion, prefix: "usr_", dialect: "sqlite"})
}

// mysqlDriver returns the standard MySQL driver through its exported type.
func mysqlDriver() driver.Driver { return &mysqldriver.MySQLDriver{} }

func (d rebindingDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return rebindConn{Conn: conn, style: d.style, prefix: d.prefix, dialect: d.dialect}, nil
}

type rebindConn struct {
	driver.Conn
	style   bindStyle
	prefix  string
	dialect string
}

type rebindingStmt struct {
	driver.Stmt
	swapLimitOffset  bool
	ignoreDuplicates bool
}

func (s rebindingStmt) Exec(args []driver.Value) (driver.Result, error) {
	if s.swapLimitOffset {
		swapDriverValues(args)
	}
	//lint:ignore SA1019 fall back to the legacy Stmt method when context support is absent.
	result, err := s.Stmt.Exec(args) //nolint:staticcheck // driver.Stmt requires the context-free compatibility method.
	if s.ignoreDuplicates && isDuplicateKeyError(err) {
		return driver.RowsAffected(0), nil
	}
	return result, err
}

func (s rebindingStmt) Query(args []driver.Value) (driver.Rows, error) {
	if s.swapLimitOffset {
		swapDriverValues(args)
	}
	//lint:ignore SA1019 fall back to the legacy Stmt method when context support is absent.
	return s.Stmt.Query(args) //nolint:staticcheck // driver.Stmt requires the context-free compatibility method.
}

func (s rebindingStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if execer, ok := s.Stmt.(driver.StmtExecContext); ok {
		if s.swapLimitOffset {
			swapNamedValues(args)
		}
		result, err := execer.ExecContext(ctx, args)
		if s.ignoreDuplicates && isDuplicateKeyError(err) {
			return driver.RowsAffected(0), nil
		}
		return result, err
	}
	return nil, driver.ErrSkip
}

func (s rebindingStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if queryer, ok := s.Stmt.(driver.StmtQueryContext); ok {
		if s.swapLimitOffset {
			swapNamedValues(args)
		}
		return queryer.QueryContext(ctx, args)
	}
	return nil, driver.ErrSkip
}

func swapDriverValues(args []driver.Value) {
	if len(args) < 2 {
		return
	}
	args[len(args)-1], args[len(args)-2] = args[len(args)-2], args[len(args)-1]
}

func swapNamedValues(args []driver.NamedValue) {
	if len(args) < 2 {
		return
	}
	args[len(args)-1], args[len(args)-2] = args[len(args)-2], args[len(args)-1]
	for i := range args {
		args[i].Ordinal = i + 1
	}
}

var tableTargetPattern = regexp.MustCompile(`(?i)(\b(?:TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?|FROM\s+|JOIN\s+|INTO\s+|UPDATE\s+|REFERENCES\s+|ALTER\s+TABLE\s+|DELETE\s+FROM\s+))([\x60"\[]?)([a-z_][a-z0-9_]*)([\x60"\]]?)`)
var indexNamePattern = regexp.MustCompile(`(?i)(\bINDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?)([\x60"\[]?)([a-z_][a-z0-9_]*)([\x60"\]]?)`)
var indexTablePattern = regexp.MustCompile(`(?i)(\bCREATE\s+(?:UNIQUE\s+)?INDEX\b[^;]*?\bON\s+)([a-z_][a-z0-9_]*)`)
var systemSchemaNames = map[string]bool{"information_schema": true, "pg_catalog": true, "sys": true, "dbo": true, "sqlite_master": true, "cache_meta": true, "mirror_journal": true}

var sqlServerLimitPattern = regexp.MustCompile(`(?is)^(.*)\s+LIMIT\s+(\?|[0-9]+)(?:\s+OFFSET\s+(\?|[0-9]+))?\s*;?\s*$`)
var sqlServerExistsPattern = regexp.MustCompile(`(?is)^\s*SELECT\s+EXISTS\s*(\(.*\))\s*;?\s*$`)
var insertOrIgnorePattern = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+IGNORE\s+INTO\b`)
var sqliteEpochFunctionPattern = regexp.MustCompile(`(?i)strftime\('%s',\s*'now'\)`)
var sqliteDateFunctionPattern = regexp.MustCompile(`(?i)strftime\('%Y-%m-%d',\s*([a-z_][a-z0-9_.]*)\)`)
var orderByPattern = regexp.MustCompile(`(?is)\bORDER\s+BY\b`)

func (c rebindConn) rewriteArgs(query string) (string, bool) {
	if c.prefix != "" {
		query = prefixSQLTables(query, c.prefix)
	}
	query = adaptSQLDialect(query, c.dialect)
	query, swap := adaptSQLServerLimit(query, c.dialect)
	return rebindSQL(query, c.style), swap
}

func adaptSQLServerLimit(query, dialect string) (string, bool) {
	if dialect != "sqlserver" {
		return query, false
	}
	match := sqlServerLimitPattern.FindStringSubmatch(query)
	if len(match) == 0 {
		return query, false
	}
	base, limit, offset := match[1], match[2], match[3]
	if offset == "" {
		offset = "0"
	}
	if !orderByPattern.MatchString(base) {
		base += " ORDER BY (SELECT NULL)"
	}
	return base + " OFFSET " + offset + " ROWS FETCH NEXT " + limit + " ROWS ONLY", match[2] == "?" && match[3] == "?"
}

func isInsertOrIgnore(query string) bool { return insertOrIgnorePattern.MatchString(query) }

func isDuplicateKeyError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{"duplicate key", "unique constraint", "unique violation", "error 2601", "error 2627", "error 1062", "sqlstate 23505"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

var autoIncrementPattern = regexp.MustCompile(`(?i)INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT`)
var textKeyPattern = regexp.MustCompile(`(?i)\bTEXT\s+((?:NOT\s+NULL\s+)?(?:PRIMARY\s+KEY|UNIQUE))\b`)
var sqliteEpochPattern = regexp.MustCompile(`(?i)\(strftime\('%s',\s*'now'\)\)`)
var datetimePattern = regexp.MustCompile(`(?i)\bDATETIME\b`)
var sqlTimestampColumnPattern = regexp.MustCompile(`(?i)(\b[a-z_][a-z0-9_]*\s+)TIMESTAMP\b`)
var conflictNothingPattern = regexp.MustCompile(`(?is)\s+ON\s+CONFLICT\s*\(([^)]*)\)\s+DO\s+NOTHING\s*;?\s*$`)
var conflictUpdateWherePattern = regexp.MustCompile(`(?is)\s+ON\s+CONFLICT\s*\([^)]*\)\s+DO\s+UPDATE\s+SET\s+(.+?)\s+WHERE\s+(.+?)\s*;?\s*$`)
var conflictUpdatePattern = regexp.MustCompile(`(?is)\s+ON\s+CONFLICT\s*\([^)]*\)\s+DO\s+UPDATE\s+SET\s+(.+?)\s*;?\s*$`)
var excludedValuePattern = regexp.MustCompile(`(?i)excluded\.([a-z_][a-z0-9_]*)`)
var booleanDefaultPattern = regexp.MustCompile(`(?i)\bBOOLEAN(\s+NOT NULL)?\s+DEFAULT\s+([01])\b`)
var blobPattern = regexp.MustCompile(`(?i)\bBLOB\b`)
var partialIndexPredicatePattern = regexp.MustCompile(`(?is)(CREATE\s+(?:UNIQUE\s+)?INDEX\s+[^;]+?)\s+WHERE\s+[^;]+$`)
var createTableIfMissingPattern = regexp.MustCompile(`(?is)^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s*(\()`)
var createIndexIfMissingPattern = regexp.MustCompile(`(?is)^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([a-z_][a-z0-9_]*)\s+ON\s+([a-z_][a-z0-9_]*)\s*(\([^;]+)`)
var sqlServerAddColumnPattern = regexp.MustCompile(`(?i)\bALTER\s+TABLE\s+([a-z_][a-z0-9_]*)\s+ADD\s+COLUMN\s+`)
var sqlServerConstraintColumnsPattern = regexp.MustCompile(`(?i)\b(?:PRIMARY\s+KEY|UNIQUE)\s*\(([^)]*)\)`)
var sqlServerForeignKeyColumnPattern = regexp.MustCompile(`(?i)(\b[a-z_][a-z0-9_]*\s+)TEXT(\s+(?:NOT\s+NULL\s+)?REFERENCES\b)`)
var sqlServerIndexedTextPattern = regexp.MustCompile(`(?i)\b(short_code|token_hash|credential_id|key_hash|domain|auth_source|external_id|owner_type|user_type|ip|created_at|source|idp_sid|idp_sub|category|actor_type|actor_id|task_id|status|kind|set_id|request_id|subject_ref|visibility|role_id|account_kind|account_id)\s+TEXT\b`)
var mysqlIndexedTextColumnPattern = regexp.MustCompile(`(?i)\b(short_code|token_hash|credential_id|key_hash|domain|auth_source|source|external_id|owner_type|user_type|ip)\b\s*(,|\))`)
var mysqlTextColumnTypePattern = regexp.MustCompile(`(?i)\b(?:TINYTEXT|TEXT|MEDIUMTEXT|LONGTEXT|TINYBLOB|BLOB|MEDIUMBLOB|LONGBLOB)\b`)
var mysqlTextTypePattern = regexp.MustCompile(`(?i)\b(?:TINYTEXT|TEXT|MEDIUMTEXT|LONGTEXT)\b`)
var mysqlTableKeyPattern = regexp.MustCompile(`(?i)^\s*(?:PRIMARY\s+KEY|UNIQUE(?:\s+KEY)?(?:\s+[a-z_][a-z0-9_]*)?)\s*\(([^)]*)\)`)
var mysqlTextTimestampDefaultPattern = regexp.MustCompile(`(?i)\bTEXT(\s+(?:NOT\s+NULL\s+)?DEFAULT\s+)CURRENT_TIMESTAMP\b`)
var mysqlTextLiteralDefaultPattern = regexp.MustCompile(`(?is)\b((?:TINYTEXT|TEXT|MEDIUMTEXT|LONGTEXT|TINYBLOB|BLOB|MEDIUMBLOB|LONGBLOB)\b.*?\bDEFAULT\s+)('(?:''|[^'])*'|"(?:""|[^"])*")`)
var portableInsertPattern = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)\s*VALUES\s*\(([^)]*)\)\s+ON\s+CONFLICT\s*\(([^)]*)\)\s+DO\s+NOTHING\s*;?\s*$`)
var portableUpsertPattern = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)\s*VALUES\s*\(([^)]*)\)\s+ON\s+CONFLICT\s*\(([^)]*)\)\s+DO\s+UPDATE\s+SET\s+(.+?)\s*;?\s*$`)
var portableUpsertWherePattern = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)\s*VALUES\s*\(([^)]*)\)\s+ON\s+CONFLICT\s*\(([^)]*)\)\s+DO\s+UPDATE\s+SET\s+(.+?)\s+WHERE\s+(.+?)\s*;?\s*$`)
var upsertAssignmentPattern = regexp.MustCompile(`(?i)\s*([a-z_][a-z0-9_]*)\s*=\s*excluded\.([a-z_][a-z0-9_]*)\s*`)
var keyIdentifierPattern = regexp.MustCompile(`(?i)\bkey\b`)
var mysqlGroupsIdentifierPattern = regexp.MustCompile(`(?i)\bgroups\b`)
var mysqlEventIdentifierPattern = regexp.MustCompile(`(?i)\bevent\b`)
var keyKeywordPrefixes = map[string]struct{}{"primary": {}, "foreign": {}, "duplicate": {}, "unique": {}, "fulltext": {}, "spatial": {}}
var schemaDDLPattern = regexp.MustCompile(`(?i)^\s*(CREATE\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|ALTER\s+TABLE)\b`)

func sqlServerTableDDL(query string) string {
	if match := createTableIfMissingPattern.FindStringSubmatch(query); len(match) == 3 {
		return createTableIfMissingPattern.ReplaceAllString(query, "IF OBJECT_ID(N'$1', N'U') IS NULL CREATE TABLE $1 $2")
	}
	if match := createIndexIfMissingPattern.FindStringSubmatch(query); len(match) == 5 {
		return "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + match[2] + "' AND object_id = OBJECT_ID(N'" + match[3] + "')) CREATE " + match[1] + "INDEX " + match[2] + " ON " + match[3] + match[4]
	}
	return query
}

func sqlServerConstrainedTextColumns(query string) string {
	query = sqlServerForeignKeyColumnPattern.ReplaceAllString(query, "${1}NVARCHAR(450)${2}")
	for _, constraint := range sqlServerConstraintColumnsPattern.FindAllStringSubmatch(query, -1) {
		for _, column := range splitSQLCSV(constraint[1]) {
			column = strings.Trim(column, " `\"[]")
			if !schemaIdentifierPattern.MatchString(column) {
				continue
			}
			pattern := regexp.MustCompile(`(?i)(\b` + regexp.QuoteMeta(column) + `\s+)TEXT\b`)
			query = pattern.ReplaceAllString(query, "${1}NVARCHAR(191)")
		}
	}
	return query
}

func sqlServerUpsert(query string) string {
	if match := portableInsertPattern.FindStringSubmatch(query); len(match) == 5 {
		columns := splitSQLCSV(match[2])
		values := splitSQLCSV(match[3])
		keys := splitSQLCSV(match[4])
		if len(keys) > 0 && len(columns) == len(values) {
			for _, col := range columns {
				if strings.EqualFold(col, keys[0]) {
					var sourceColumns, inserted []string
					for _, column := range columns {
						sourceColumns = append(sourceColumns, "["+column+"]")
						inserted = append(inserted, "source.["+column+"]")
					}
					return "MERGE " + match[1] + " WITH (HOLDLOCK) AS target USING (VALUES (" + match[3] + ")) AS source (" + strings.Join(sourceColumns, ",") + ") ON target.[" + keys[0] + "] = source.[" + keys[0] + "] WHEN NOT MATCHED THEN INSERT (" + match[2] + ") VALUES (" + strings.Join(inserted, ",") + ");"
				}
			}
		}
	}
	if match := portableUpsertWherePattern.FindStringSubmatch(query); len(match) == 7 {
		columns := splitSQLCSV(match[2])
		values := splitSQLCSV(match[3])
		keys := splitSQLCSV(match[4])
		updates := sqlServerUpdateAssignments(match[5], match[1])
		if len(keys) > 0 && len(columns) == len(values) && updates != "" {
			var sourceColumns, inserted []string
			for _, column := range columns {
				sourceColumns = append(sourceColumns, "["+column+"]")
				inserted = append(inserted, "source.["+column+"]")
			}
			condition := strings.ReplaceAll(match[6], "excluded.", "source.")
			condition = strings.ReplaceAll(condition, match[1]+".", "target.")
			return "MERGE " + match[1] + " WITH (HOLDLOCK) AS target USING (VALUES (" + match[3] + ")) AS source (" + strings.Join(sourceColumns, ",") + ") ON " + sqlServerMergeCondition(keys) + " WHEN MATCHED AND " + condition + " THEN UPDATE SET " + updates + " WHEN NOT MATCHED THEN INSERT (" + match[2] + ") VALUES (" + strings.Join(inserted, ",") + ");"
		}
	}
	if match := portableUpsertPattern.FindStringSubmatch(query); len(match) == 6 {
		columns := splitSQLCSV(match[2])
		values := splitSQLCSV(match[3])
		keys := splitSQLCSV(match[4])
		updates := sqlServerUpdateAssignments(match[5], match[1])
		if len(keys) > 0 && len(columns) == len(values) && updates != "" {
			var sourceColumns []string
			for _, column := range columns {
				sourceColumns = append(sourceColumns, "["+strings.TrimSpace(column)+"]")
			}
			var inserted []string
			for _, column := range columns {
				inserted = append(inserted, "source.["+strings.TrimSpace(column)+"]")
			}
			return "MERGE " + match[1] + " WITH (HOLDLOCK) AS target USING (VALUES (" + match[3] + ")) AS source (" + strings.Join(sourceColumns, ",") + ") ON " + sqlServerMergeCondition(keys) + " WHEN MATCHED THEN UPDATE SET " + updates + " WHEN NOT MATCHED THEN INSERT (" + match[2] + ") VALUES (" + strings.Join(inserted, ",") + ");"
		}
	}
	return query
}

func sqlServerMergeCondition(keys []string) string {
	conditions := make([]string, 0, len(keys))
	for _, key := range keys {
		key = strings.TrimSpace(key)
		conditions = append(conditions, "target.["+key+"] = source.["+key+"]")
	}
	return strings.Join(conditions, " AND ")
}

func splitSQLCSV(value string) []string {
	var parts []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(value); i++ {
		if quote != 0 {
			if value[i] == quote {
				if i+1 < len(value) && value[i+1] == quote {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		switch value[i] {
		case '\'', '"', '`':
			quote = value[i]
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(value[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(value[start:]))
	return parts
}

func sqlServerUpdateAssignments(raw, table string) string {
	var updates []string
	for _, assignment := range splitSQLCSV(raw) {
		index := strings.Index(assignment, "=")
		if index < 1 {
			return ""
		}
		column, expression := strings.TrimSpace(assignment[:index]), strings.TrimSpace(assignment[index+1:])
		if !schemaIdentifierPattern.MatchString(column) {
			return ""
		}
		expression = regexp.MustCompile(`(?i)\bexcluded\.([a-z_][a-z0-9_]*)`).ReplaceAllString(expression, "source.[$1]")
		expression = regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(table)+`\.([a-z_][a-z0-9_]*)`).ReplaceAllString(expression, "target.[$1]")
		updates = append(updates, "target.["+column+"] = "+expression)
	}
	return strings.Join(updates, ",")
}

func quoteSQLReservedIdentifier(query string, pattern *regexp.Regexp, quotedIdentifier string, keywordPrefixes map[string]struct{}) string {
	var out strings.Builder
	for i := 0; i < len(query); {
		if delimiter, ok := quotedDelimiter(query, i); ok {
			end := scanQuoted(query, i, delimiter, false)
			out.WriteString(query[i:end])
			i = end
			continue
		}
		if end, ok := scanLineComment(query, i); ok {
			out.WriteString(query[i:end])
			i = end
			continue
		}
		if end, ok := scanBlockComment(query, i); ok {
			out.WriteString(query[i:end])
			i = end
			continue
		}
		start := i
		for i < len(query) && query[i] != '\'' && query[i] != '"' && query[i] != '`' && query[i] != '[' && !strings.HasPrefix(query[i:], "--") && !strings.HasPrefix(query[i:], "/*") {
			i++
		}
		segment := query[start:i]
		matches := pattern.FindAllStringIndex(segment, -1)
		last := 0
		for _, match := range matches {
			out.WriteString(segment[last:match[0]])
			before := strings.TrimSpace(segment[:match[0]])
			previous := ""
			if before != "" {
				fields := strings.Fields(before)
				previous = strings.TrimRight(fields[len(fields)-1], "([,")
			}
			if _, keepKeyword := keywordPrefixes[strings.ToLower(previous)]; keepKeyword {
				out.WriteString(segment[match[0]:match[1]])
			} else {
				out.WriteString(quotedIdentifier)
			}
			last = match[1]
		}
		out.WriteString(segment[last:])
	}
	return out.String()
}

func adaptSQLDialect(query, dialect string) string {
	switch dialect {
	case "postgres":
		if schemaDDLPattern.MatchString(query) {
			query = autoIncrementPattern.ReplaceAllString(query, "BIGSERIAL PRIMARY KEY")
			query = blobPattern.ReplaceAllString(query, "BYTEA")
			query = textKeyPattern.ReplaceAllString(query, "VARCHAR(255) $1")
			query = sqliteEpochPattern.ReplaceAllString(query, "(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT)")
			query = datetimePattern.ReplaceAllString(query, "TIMESTAMP")
			query = sqlTimestampColumnPattern.ReplaceAllString(query, "${1}TIMESTAMPTZ")
			query = booleanDefaultPattern.ReplaceAllStringFunc(query, func(match string) string {
				parts := booleanDefaultPattern.FindStringSubmatch(match)
				defaultValue := "FALSE"
				if parts[2] == "1" {
					defaultValue = "TRUE"
				}
				return "BOOLEAN" + parts[1] + " DEFAULT " + defaultValue
			})
		}
		query = sqliteEpochFunctionPattern.ReplaceAllString(query, "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT")
		query = sqliteDateFunctionPattern.ReplaceAllString(query, "TO_CHAR($1, 'YYYY-MM-DD')")
		if isInsertOrIgnore(query) {
			query = insertOrIgnorePattern.ReplaceAllString(query, "INSERT INTO")
			query += " ON CONFLICT DO NOTHING"
		}
	case "mysql":
		if schemaDDLPattern.MatchString(query) {
			query = autoIncrementPattern.ReplaceAllString(query, "INTEGER PRIMARY KEY AUTO_INCREMENT")
			query = textKeyPattern.ReplaceAllString(query, "VARCHAR(191) $1")
			query = sqlTimestampColumnPattern.ReplaceAllString(query, "${1}DATETIME")
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(query)), "CREATE TABLE") {
				query = adaptMySQLTextDefaults(query)
			} else {
				query = adaptMySQLTextColumnDefault(query)
			}
			query = sqliteEpochPattern.ReplaceAllString(query, "0")
			query = partialIndexPredicatePattern.ReplaceAllString(query, "$1")
			if strings.Contains(strings.ToUpper(query), "CREATE ") && strings.Contains(strings.ToUpper(query), " INDEX ") {
				query = mysqlIndexedTextColumnPattern.ReplaceAllStringFunc(query, func(match string) string {
					parts := mysqlIndexedTextColumnPattern.FindStringSubmatch(match)
					indexPrefix := "191"
					if strings.EqualFold(parts[1], "source") || strings.EqualFold(parts[1], "external_id") {
						if strings.Contains(strings.ToLower(query), "source") && strings.Contains(strings.ToLower(query), "external_id") {
							indexPrefix = "95"
						}
					} else if strings.EqualFold(parts[1], "owner_type") || strings.EqualFold(parts[1], "user_type") || strings.EqualFold(parts[1], "ip") {
						indexPrefix = "180"
					}
					return parts[1] + "(" + indexPrefix + ")" + parts[2]
				})
			}
			query = strings.ReplaceAll(query, "CREATE INDEX IF NOT EXISTS", "CREATE INDEX")
			query = strings.ReplaceAll(query, "CREATE UNIQUE INDEX IF NOT EXISTS", "CREATE UNIQUE INDEX")
		}
		query = sqliteEpochFunctionPattern.ReplaceAllString(query, "UNIX_TIMESTAMP()")
		query = sqliteDateFunctionPattern.ReplaceAllString(query, "DATE_FORMAT($1, '%Y-%m-%d')")
		if isInsertOrIgnore(query) {
			query = insertOrIgnorePattern.ReplaceAllString(query, "INSERT IGNORE INTO")
		}
		if conflictNothingPattern.MatchString(query) {
			match := conflictNothingPattern.FindStringSubmatch(query)
			key := strings.TrimSpace(strings.Split(match[1], ",")[0])
			query = conflictNothingPattern.ReplaceAllString(query, " ON DUPLICATE KEY UPDATE "+key+"="+key)
		} else if match := conflictUpdateWherePattern.FindStringSubmatch(query); len(match) == 3 {
			assignments := upsertAssignmentPattern.FindAllStringSubmatch(match[1], -1)
			condition := excludedValuePattern.ReplaceAllString(match[2], "VALUES($1)")
			condition = regexp.MustCompile(`(?i)\b[a-z_][a-z0-9_]*\.([a-z_][a-z0-9_]*)`).ReplaceAllString(condition, "$1")
			var updates []string
			for _, assignment := range assignments {
				updates = append(updates, assignment[1]+"=IF("+condition+",VALUES("+assignment[2]+"),"+assignment[1]+")")
			}
			query = conflictUpdateWherePattern.ReplaceAllString(query, " ON DUPLICATE KEY UPDATE "+strings.Join(updates, ","))
		} else if match := conflictUpdatePattern.FindStringSubmatch(query); len(match) == 2 {
			updates := excludedValuePattern.ReplaceAllString(match[1], "VALUES($1)")
			query = conflictUpdatePattern.ReplaceAllString(query, " ON DUPLICATE KEY UPDATE "+updates)
		}
		query = quoteSQLReservedIdentifier(query, keyIdentifierPattern, "`key`", keyKeywordPrefixes)
		query = quoteSQLReservedIdentifier(query, mysqlGroupsIdentifierPattern, "`groups`", nil)
		query = quoteSQLReservedIdentifier(query, mysqlEventIdentifierPattern, "`event`", nil)
	case "sqlserver":
		if schemaDDLPattern.MatchString(query) {
			query = autoIncrementPattern.ReplaceAllString(query, "INT IDENTITY(1,1) PRIMARY KEY")
			query = textKeyPattern.ReplaceAllString(query, "NVARCHAR(450) $1")
			query = sqlServerConstrainedTextColumns(query)
			query = sqlServerIndexedTextPattern.ReplaceAllString(query, "$1 NVARCHAR(191)")
			query = sqlTimestampColumnPattern.ReplaceAllString(query, "${1}DATETIME2(7)")
			query = regexp.MustCompile(`(?i)\bTEXT\b`).ReplaceAllString(query, "NVARCHAR(MAX)")
			query = regexp.MustCompile(`(?i)\bBOOLEAN\b`).ReplaceAllString(query, "BIT")
			query = regexp.MustCompile(`(?i)\bDEFAULT\s+FALSE\b`).ReplaceAllString(query, "DEFAULT 0")
			query = regexp.MustCompile(`(?i)\bDEFAULT\s+TRUE\b`).ReplaceAllString(query, "DEFAULT 1")
			query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "VARBINARY(MAX)")
			query = sqliteEpochPattern.ReplaceAllString(query, "(DATEDIFF(SECOND, '1970-01-01', SYSUTCDATETIME()))")
			query = sqlServerAddColumnPattern.ReplaceAllString(query, "ALTER TABLE $1 ADD ")
			query = sqlServerTableDDL(query)
		}
		query = sqliteEpochFunctionPattern.ReplaceAllString(query, "DATEDIFF(SECOND, '1970-01-01', SYSUTCDATETIME())")
		query = sqliteDateFunctionPattern.ReplaceAllString(query, "CONVERT(VARCHAR(10), $1, 23)")
		if isInsertOrIgnore(query) {
			query = insertOrIgnorePattern.ReplaceAllString(query, "INSERT INTO")
		}
		query = sqlServerUpsert(query)
		query = sqlServerExistsPattern.ReplaceAllString(query, "SELECT CASE WHEN EXISTS $1 THEN 1 ELSE 0 END")
		query = quoteSQLReservedIdentifier(query, keyIdentifierPattern, "[key]", keyKeywordPrefixes)
	}
	return query
}

func adaptMySQLTextDefaults(query string) string {
	open := strings.IndexByte(query, '(')
	if open < 0 {
		return query
	}
	depth := 0
	var quote byte
	close := -1
	for idx := open; idx < len(query); idx++ {
		current := query[idx]
		if quote != 0 {
			if current == quote {
				if idx+1 < len(query) && query[idx+1] == quote {
					idx++
					continue
				}
				quote = 0
			}
			continue
		}
		switch current {
		case '\'', '"', '`':
			quote = current
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				close = idx
				idx = len(query)
			}
		}
	}
	if close < 0 {
		return query
	}
	columns := splitSQLCSV(query[open+1 : close])
	for clauseIndex, clause := range columns {
		match := mysqlTableKeyPattern.FindStringSubmatch(clause)
		if len(match) != 2 {
			continue
		}
		for _, key := range splitSQLCSV(match[1]) {
			key = strings.Trim(strings.TrimSpace(key), "`\"[]")
			for columnIndex, column := range columns {
				fields := strings.Fields(column)
				if len(fields) == 0 || !strings.EqualFold(strings.Trim(fields[0], "`\"[]"), key) {
					continue
				}
				columns[columnIndex] = mysqlTextTypePattern.ReplaceAllString(column, "VARCHAR(191)")
				break
			}
		}
		columns[clauseIndex] = clause
	}
	for idx, column := range columns {
		if strings.Contains(strings.ToUpper(column), " REFERENCES ") {
			column = mysqlTextTypePattern.ReplaceAllString(column, "VARCHAR(191)")
		}
		if !mysqlTextColumnTypePattern.MatchString(column) {
			columns[idx] = column
			continue
		}
		columns[idx] = adaptMySQLTextColumnDefault(column)
	}
	return query[:open+1] + strings.Join(columns, ", ") + query[close:]
}

func adaptMySQLTextColumnDefault(column string) string {
	column = mysqlTextTimestampDefaultPattern.ReplaceAllString(column, "DATETIME${1}CURRENT_TIMESTAMP")
	return mysqlTextLiteralDefaultPattern.ReplaceAllString(column, "${1}(${2})")
}

func qualifyRoleObject(name, prefix string) string {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "srv_") || strings.HasPrefix(lower, "usr_") {
		return name
	}
	return prefix + name
}

func prefixSQLTables(query, prefix string) string {
	hasRolePrefix := func(name string) bool {
		name = strings.ToLower(name)
		return strings.HasPrefix(name, "srv_") || strings.HasPrefix(name, "usr_")
	}
	tableNames := map[string]struct{}{}
	for i := 0; i < len(query); {
		if delimiter, ok := quotedDelimiter(query, i); ok {
			i = scanQuoted(query, i, delimiter, false)
			continue
		}
		if end, ok := scanLineComment(query, i); ok {
			i = end
			continue
		}
		if end, ok := scanBlockComment(query, i); ok {
			i = end
			continue
		}
		start := i
		for i < len(query) && query[i] != '\'' && query[i] != '"' && query[i] != '`' && query[i] != '[' && !strings.HasPrefix(query[i:], "--") && !strings.HasPrefix(query[i:], "/*") {
			i++
		}
		for _, match := range tableTargetPattern.FindAllStringSubmatch(query[start:i], -1) {
			name := strings.ToLower(match[3])
			if !systemSchemaNames[name] && !hasRolePrefix(name) {
				tableNames[name] = struct{}{}
			}
		}
	}
	// SQL in this store uses static identifiers. Avoid modifying literals and
	// comments by applying the narrowly scoped patterns to lexical segments.
	var out strings.Builder
	for i := 0; i < len(query); {
		if delimiter, ok := quotedDelimiter(query, i); ok {
			end := scanQuoted(query, i, delimiter, false)
			out.WriteString(query[i:end])
			i = end
			continue
		}
		if end, ok := scanLineComment(query, i); ok {
			out.WriteString(query[i:end])
			i = end
			continue
		}
		if end, ok := scanBlockComment(query, i); ok {
			out.WriteString(query[i:end])
			i = end
			continue
		}
		start := i
		for i < len(query) && query[i] != '\'' && query[i] != '"' && query[i] != '`' && query[i] != '[' && !strings.HasPrefix(query[i:], "--") && !strings.HasPrefix(query[i:], "/*") {
			i++
		}
		segment := query[start:i]
		segment = tableTargetPattern.ReplaceAllStringFunc(segment, func(match string) string {
			parts := tableTargetPattern.FindStringSubmatch(match)
			if systemSchemaNames[strings.ToLower(parts[3])] || strings.EqualFold(parts[3], "set") || hasRolePrefix(parts[3]) {
				return match
			}
			return parts[1] + parts[2] + prefix + parts[3] + parts[4]
		})
		segment = indexNamePattern.ReplaceAllStringFunc(segment, func(match string) string {
			parts := indexNamePattern.FindStringSubmatch(match)
			if hasRolePrefix(parts[3]) {
				return match
			}
			return parts[1] + parts[2] + prefix + parts[3] + parts[4]
		})
		segment = indexTablePattern.ReplaceAllStringFunc(segment, func(match string) string {
			parts := indexTablePattern.FindStringSubmatch(match)
			if hasRolePrefix(parts[2]) {
				return match
			}
			return parts[1] + prefix + parts[2]
		})
		for name := range tableNames {
			pattern := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(name) + `\.`)
			segment = pattern.ReplaceAllString(segment, prefix+name+".")
		}
		out.WriteString(segment)
	}
	return out.String()
}

func (c rebindConn) Prepare(query string) (driver.Stmt, error) {
	ignoreDuplicates := isInsertOrIgnore(query) && c.dialect == "sqlserver"
	rewritten, swap := c.rewriteArgs(query)
	stmt, err := c.Conn.Prepare(rewritten)
	if err != nil {
		return nil, err
	}
	return rebindingStmt{Stmt: stmt, swapLimitOffset: swap, ignoreDuplicates: ignoreDuplicates}, nil
}

func (c rebindConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	ignoreDuplicates := isInsertOrIgnore(query) && c.dialect == "sqlserver"
	var swap bool
	query, swap = c.rewriteArgs(query)
	if preparer, ok := c.Conn.(driver.ConnPrepareContext); ok {
		stmt, err := preparer.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return rebindingStmt{Stmt: stmt, swapLimitOffset: swap, ignoreDuplicates: ignoreDuplicates}, nil
	}
	stmt, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return rebindingStmt{Stmt: stmt, swapLimitOffset: swap, ignoreDuplicates: ignoreDuplicates}, nil
}

func (c rebindConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if beginner, ok := c.Conn.(driver.ConnBeginTx); ok {
		return beginner.BeginTx(ctx, opts)
	}
	if opts.Isolation != driver.IsolationLevel(sql.LevelDefault) || opts.ReadOnly {
		return nil, driver.ErrSkip
	}
	//lint:ignore SA1019 driver.Conn.Begin is required when the underlying driver lacks ConnBeginTx.
	return c.Conn.Begin() //nolint:staticcheck // compatibility fallback for drivers without ConnBeginTx.
}

func (c rebindConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	ignoreDuplicates := isInsertOrIgnore(query) && c.dialect == "sqlserver"
	query, swap := c.rewriteArgs(query)
	if execer, ok := c.Conn.(driver.ExecerContext); ok {
		if swap {
			swapNamedValues(args)
		}
		result, err := execer.ExecContext(ctx, query, args)
		if ignoreDuplicates && isDuplicateKeyError(err) {
			return driver.RowsAffected(0), nil
		}
		return result, err
	}
	return nil, driver.ErrSkip
}

func (c rebindConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	query, swap := c.rewriteArgs(query)
	if queryer, ok := c.Conn.(driver.QueryerContext); ok {
		if swap {
			swapNamedValues(args)
		}
		return queryer.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c rebindConn) Exec(query string, args []driver.Value) (driver.Result, error) {
	ignoreDuplicates := isInsertOrIgnore(query) && c.dialect == "sqlserver"
	query, swap := c.rewriteArgs(query)
	if swap {
		swapDriverValues(args)
	}
	//lint:ignore SA1019 support legacy drivers that implement Execer but not ExecerContext.
	if execer, ok := c.Conn.(driver.Execer); ok { //nolint:staticcheck // legacy fallback for drivers without ExecerContext.
		result, err := execer.Exec(query, args)
		if ignoreDuplicates && isDuplicateKeyError(err) {
			return driver.RowsAffected(0), nil
		}
		return result, err
	}
	return nil, driver.ErrSkip
}

func (c rebindConn) Query(query string, args []driver.Value) (driver.Rows, error) {
	query, swap := c.rewriteArgs(query)
	if swap {
		swapDriverValues(args)
	}
	//lint:ignore SA1019 support legacy drivers that implement Queryer but not QueryerContext.
	if queryer, ok := c.Conn.(driver.Queryer); ok { //nolint:staticcheck // legacy fallback for drivers without QueryerContext.
		return queryer.Query(query, args)
	}
	return nil, driver.ErrSkip
}

func (c rebindConn) Ping(ctx context.Context) error {
	if pinger, ok := c.Conn.(driver.Pinger); ok {
		return pinger.Ping(ctx)
	}
	return driver.ErrSkip
}

func (c rebindConn) ResetSession(ctx context.Context) error {
	if resetter, ok := c.Conn.(driver.SessionResetter); ok {
		return resetter.ResetSession(ctx)
	}
	return nil
}

func (c rebindConn) IsValid() bool {
	if validator, ok := c.Conn.(driver.Validator); ok {
		return validator.IsValid()
	}
	return true
}

func (c rebindConn) CheckNamedValue(value *driver.NamedValue) error {
	if checker, ok := c.Conn.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

// rebindSQL converts positional question-mark placeholders for the selected
// backend while leaving quoted text, identifiers, comments, and dollar-quoted
// PostgreSQL bodies intact. A doubled question mark is an escaped literal '?'.
func rebindSQL(query string, style bindStyle) string {
	if style == bindQuestion || !strings.ContainsRune(query, '?') {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 8)
	placeholder := 0
	for i := 0; i < len(query); {
		if delimiter, ok := quotedDelimiter(query, i); ok {
			end := scanQuoted(query, i, delimiter, style == bindDollarNumbered && isPostgresEscapeString(query, i))
			out.WriteString(query[i:end])
			i = end
			continue
		}
		if end, ok := scanLineComment(query, i); ok {
			out.WriteString(query[i:end])
			i = end
			continue
		}
		if end, ok := scanBlockComment(query, i); ok {
			out.WriteString(query[i:end])
			i = end
			continue
		}
		if delimiter, ok := dollarQuoteDelimiter(query, i); ok {
			end := strings.Index(query[i+len(delimiter):], delimiter)
			if end < 0 {
				out.WriteString(query[i:])
				break
			}
			end += i + len(delimiter) + len(delimiter)
			out.WriteString(query[i:end])
			i = end
			continue
		}
		if query[i] != '?' {
			out.WriteByte(query[i])
			i++
			continue
		}
		if i+1 < len(query) && query[i+1] == '?' {
			out.WriteByte('?')
			i += 2
			continue
		}
		// PostgreSQL's JSON existence operators are not bind markers.
		if style == bindDollarNumbered && ((i+1 < len(query) && (query[i+1] == '|' || query[i+1] == '&')) || (i > 0 && query[i-1] == '@')) {
			out.WriteByte('?')
			i++
			continue
		}
		placeholder++
		switch style {
		case bindDollarNumbered:
			out.WriteByte('$')
			out.WriteString(itoa(placeholder))
		case bindAtPNumbered:
			out.WriteString("@p")
			out.WriteString(itoa(placeholder))
		default:
			out.WriteByte('?')
		}
		i++
	}
	return out.String()
}

func quotedDelimiter(query string, at int) (byte, bool) {
	if at >= len(query) {
		return 0, false
	}
	switch query[at] {
	case '\'', '"', '`', '[':
		if query[at] == '[' {
			return ']', true
		}
		return query[at], true
	default:
		return 0, false
	}
}

func scanQuoted(query string, start int, delimiter byte, backslashEscapes bool) int {
	for i := start + 1; i < len(query); i++ {
		if backslashEscapes && query[i] == '\\' && i+1 < len(query) {
			i++
			continue
		}
		if query[i] != delimiter {
			continue
		}
		if i+1 < len(query) && query[i+1] == delimiter {
			i++
			continue
		}
		return i + 1
	}
	return len(query)
}

func isPostgresEscapeString(query string, quote int) bool {
	if quote <= 0 || (query[quote-1] != 'e' && query[quote-1] != 'E') {
		return false
	}
	if quote == 1 {
		return true
	}
	prev := query[quote-2]
	return (prev < 'a' || prev > 'z') && (prev < 'A' || prev > 'Z') && (prev < '0' || prev > '9') && prev != '_' && prev != '$'
}

func scanLineComment(query string, start int) (int, bool) {
	if strings.HasPrefix(query[start:], "--") {
		for i := start + 2; i < len(query); i++ {
			if query[i] == '\n' {
				return i, true
			}
		}
		return len(query), true
	}
	return 0, false
}

func scanBlockComment(query string, start int) (int, bool) {
	if !strings.HasPrefix(query[start:], "/*") {
		return 0, false
	}
	depth := 1
	for i := start + 2; i < len(query); i++ {
		switch {
		case strings.HasPrefix(query[i:], "/*"):
			depth++
			i++
		case strings.HasPrefix(query[i:], "*/"):
			depth--
			i++
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return len(query), true
}

func dollarQuoteDelimiter(query string, start int) (string, bool) {
	if start >= len(query) || query[start] != '$' {
		return "", false
	}
	if start > 0 && isSQLIdentifierByte(query[start-1]) {
		return "", false
	}
	end := strings.IndexByte(query[start+1:], '$')
	if end < 0 {
		return "", false
	}
	end += start + 1
	tag := query[start+1 : end]
	for i, r := range tag {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return "", false
	}
	return query[start : end+1], true
}

func isSQLIdentifierByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buf[i:])
}
