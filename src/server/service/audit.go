package service

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/server/store"
)

// AuditService appends authoritative events to audit.log and mirrors them in
// the server.db audit_log table, as required by AI.md PART 11.
type AuditService struct {
	store       *store.Store
	auditLogger *logger.Logger
}

type auditSourceContextKey struct{}

// WithAuditSource marks audit events created while processing ctx with their
// entry point. An unsupported value falls back to api.
func WithAuditSource(ctx context.Context, source string) context.Context {
	switch source {
	case "web", "api", "mcp", "cli", "scheduler", "config_file":
	default:
		source = "api"
	}
	return context.WithValue(ctx, auditSourceContextKey{}, source)
}

// AuditSourceFromContext returns the marked source, defaulting to api for
// service calls outside an HTTP request.
func AuditSourceFromContext(ctx context.Context) string {
	if source, ok := ctx.Value(auditSourceContextKey{}).(string); ok {
		return source
	}
	return "api"
}

// NewAuditService creates a new audit service.
func NewAuditService(st *store.Store) *AuditService {
	if st == nil {
		return &AuditService{}
	}
	return &AuditService{store: st, auditLogger: st.AuditLogger()}
}

// AuditEntry is a single audit_log row.
type AuditEntry struct {
	ID        int64
	Source    string
	UserID    *int64
	UserType  string
	Action    string
	Resource  string
	Details   string
	IPAddress string
	UserAgent string
	CreatedAt time.Time
}

// ComplianceAuditFilter selects a bounded slice of compliance-only audit
// events. Cursor values are opaque base64url-encoded timestamp and row ID pairs.
type ComplianceAuditFilter struct {
	Cursor    string
	Limit     int
	EventType string
	From      *time.Time
	To        *time.Time
}

// ComplianceAuditPage is a cursor-paginated compliance audit result.
type ComplianceAuditPage struct {
	Entries    []AuditEntry
	NextCursor string
	HasMore    bool
}

var ErrInvalidComplianceAuditFilter = errors.New("invalid compliance audit filter")

// RecordEvent appends one entry to the audit log. userID may be nil for
// anonymous/system events (e.g. a failed login with an unknown username).
// Never pass raw credentials in details.
func (a *AuditService) RecordEvent(ctx context.Context, userID *int64, userType, action, resource, details, ipAddress, userAgent string) error {
	if a == nil || a.store == nil {
		return fmt.Errorf("audit service is unavailable")
	}
	resource = logger.SanitizeAuditText(resource)
	details = logger.SanitizeAuditText(details)
	userAgent = logger.SanitizeAuditText(userAgent)
	auditID, err := a.appendAuthoritative(ctx, userID, userType, action, resource, details, ipAddress, userAgent)
	if err != nil {
		return fmt.Errorf("append authoritative audit event: %w", err)
	}
	if a.auditLogger != nil && auditID == "" {
		return nil
	}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = a.writeMirror(qctx, nil, userID, userType, action, resource, details, ipAddress, userAgent, auditID)
	if err != nil {
		if a.auditLogger != nil {
			a.recordMirrorFailure(ctx, action, auditID, err)
			return nil
		}
		return fmt.Errorf("failed to record audit event: %w", err)
	}
	return nil
}

// RecordEventTx appends the authoritative event before best-effort mirroring.
// The queryable mirror lives in server.db and is independent of caller state.
func (a *AuditService) RecordEventTx(ctx context.Context, tx *sql.Tx, userID *int64, userType, action, resource, details, ipAddress, userAgent string) error {
	if a == nil || a.store == nil || tx == nil {
		return fmt.Errorf("audit transaction is unavailable")
	}
	resource = logger.SanitizeAuditText(resource)
	details = logger.SanitizeAuditText(details)
	userAgent = logger.SanitizeAuditText(userAgent)
	auditID, err := a.appendAuthoritative(ctx, userID, userType, action, resource, details, ipAddress, userAgent)
	if err != nil {
		return fmt.Errorf("append authoritative audit event: %w", err)
	}
	if a.auditLogger != nil && auditID == "" {
		return nil
	}
	err = a.writeMirror(ctx, tx, userID, userType, action, resource, details, ipAddress, userAgent, auditID)
	if err != nil {
		if a.auditLogger != nil {
			a.recordMirrorFailure(ctx, action, auditID, err)
			return nil
		}
		return fmt.Errorf("failed to record audit event: %w", err)
	}
	return nil
}

func (a *AuditService) writeMirror(ctx context.Context, tx *sql.Tx, userID *int64, userType, action, resource, details, ipAddress, userAgent, auditID string) error {
	actorType, actorID := auditActorIdentity(userID, userType)
	if a.auditLogger == nil || !a.auditLogger.AuditPCIEnabled() {
		ipAddress = ""
	}
	if a.auditLogger != nil && !a.auditLogger.IncludeAuditUserAgent() {
		userAgent = ""
	}
	targetType, targetID := auditTargetIdentity(resource)
	result := auditEventResult(action)
	success := 0
	if result == "success" {
		success = 1
	}
	now := time.Now().UTC()
	query := `INSERT INTO audit_log (timestamp, level, category, action, actor_type, actor_id, actor_ip, target_type, target_id, details, success)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	args := []any{now.Unix(), logger.AuditSeverity(action, result), logger.AuditCategory(action), action, actorType, actorID, ipAddress,
		targetType, targetID, auditMirrorDetails(details, auditID, AuditSourceFromContext(ctx), userAgent), success}
	if tx != nil && a.store.ServerUsersShareDatabase() {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}
	_, err := a.store.ServerDB.ExecContext(ctx, query, args...)
	return err
}

func (a *AuditService) appendAuthoritative(ctx context.Context, userID *int64, userType, action, resource, details, ipAddress, userAgent string) (string, error) {
	if a.auditLogger == nil {
		return "", nil
	}
	actorType, actorID := auditActorIdentity(userID, userType)
	targetType, targetID := auditTargetIdentity(resource)
	result := auditEventResult(action)
	id, err := a.auditLogger.AppendAudit(logger.AuditEvent{
		Event:   action,
		Actor:   logger.AuditActor{Type: actorType, ID: actorID, IP: ipAddress, UserAgent: userAgent},
		Target:  &logger.AuditTarget{Type: targetType, ID: targetID},
		Details: details,
		Result:  result,
		Source:  AuditSourceFromContext(ctx),
	})
	return id, err
}

func auditActorIdentity(userID *int64, userType string) (string, string) {
	actorType := strings.ToLower(strings.TrimSpace(userType))
	switch actorType {
	case "admin", "administrator", "server_admin":
		actorType = "admin"
	case "user", "regular_user":
		actorType = "user"
	case "anonymous", "visitor":
		actorType = "anonymous"
	case "system", "scheduler":
		actorType = "system"
	case "cluster_api_key":
		actorType = "cluster_api_key"
	default:
		if userID == nil {
			actorType = "anonymous"
		} else {
			actorType = "user"
		}
	}
	actorID := ""
	if userID != nil && actorType != "system" && actorType != "anonymous" {
		actorID = strconv.FormatInt(*userID, 10)
	}
	return actorType, actorID
}

func auditTargetIdentity(resource string) (string, string) {
	targetType, targetID, found := strings.Cut(resource, ":")
	if !found {
		return "resource", resource
	}
	return targetType, targetID
}

func auditEventResult(action string) string {
	lowerAction := strings.ToLower(action)
	if strings.Contains(lowerAction, "failed") || strings.Contains(lowerAction, "failure") || strings.Contains(lowerAction, "rejected") || strings.Contains(lowerAction, "skipped") || lowerAction == "auth_failure" {
		return "failure"
	}
	return "success"
}

func auditMirrorDetails(details, auditID, source, userAgent string) string {
	payload := make(map[string]any, 4)
	if details != "" {
		payload["message"] = details
	}
	if auditID != "" {
		payload["audit_id"] = auditID
	}
	payload["source"] = source
	if userAgent != "" {
		payload["user_agent"] = userAgent
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func (a *AuditService) recordMirrorFailure(ctx context.Context, action, auditID string, err error) {
	a.auditLogger.Audit(logger.AuditEvent{
		Event:    "audit.mirror_failed",
		Category: "server",
		Severity: "error",
		Actor:    logger.AuditActor{Type: "system"},
		Target:   &logger.AuditTarget{Type: "audit_event", ID: auditID},
		Details:  map[string]any{"event": action, "error": err.Error()},
		Result:   "failure",
		Source:   AuditSourceFromContext(ctx),
	})
}

// ListEvents returns a paginated, most-recent-first slice of audit log
// entries along with the total row count.
func (a *AuditService) ListEvents(ctx context.Context, page, limit int) ([]AuditEntry, int, error) {
	return a.listEvents(ctx, page, limit, "")
}

// ListIPBlockEvents returns recent block lifecycle events for an address or CIDR.
func (a *AuditService) ListIPBlockEvents(ctx context.Context, address string, limit int) ([]AuditEntry, error) {
	if a == nil || a.store == nil || a.store.ServerDB == nil {
		return nil, fmt.Errorf("audit service is unavailable")
	}
	if limit < 1 || limit > 100 {
		return nil, fmt.Errorf("audit limit must be between 1 and 100")
	}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := a.store.ServerDB.QueryContext(qctx, `SELECT id,timestamp,actor_type,actor_id,action,target_type,target_id,details,actor_ip FROM audit_log WHERE action IN ('security.ip_blocked','security.ip_unblocked','security.ip_block_extended') AND (target_id=? OR actor_ip=?) ORDER BY timestamp DESC,id DESC LIMIT ?`, address, address, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list IP block audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	entries := make([]AuditEntry, 0, limit)
	for rows.Next() {
		var entry AuditEntry
		var timestamp int64
		var userType, userID, targetType, targetID, details, ipAddress sql.NullString
		if err := rows.Scan(&entry.ID, &timestamp, &userType, &userID, &entry.Action, &targetType, &targetID, &details, &ipAddress); err != nil {
			return nil, fmt.Errorf("failed to scan IP block audit event: %w", err)
		}
		if userID.Valid {
			if id, parseErr := strconv.ParseInt(userID.String, 10, 64); parseErr == nil {
				entry.UserID = &id
			}
		}
		entry.UserType = userType.String
		entry.Resource = targetID.String
		entry.Details, entry.Source, entry.UserAgent = auditMirrorDisplayDetails(details.String)
		entry.IPAddress = ipAddress.String
		entry.CreatedAt = time.Unix(timestamp, 0).UTC()
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read IP block audit events: %w", err)
	}
	return entries, nil
}

// ListComplianceEvents returns only compliance audit events, newest first.
func (a *AuditService) ListComplianceEvents(ctx context.Context, page, limit int) ([]AuditEntry, int, error) {
	return a.listEvents(ctx, page, limit, ` WHERE action LIKE 'compliance.%'`)
}

// ListComplianceEventsCursor returns compliance events newest first with
// optional event and time filters.
func (a *AuditService) ListComplianceEventsCursor(ctx context.Context, filter ComplianceAuditFilter) (ComplianceAuditPage, error) {
	if a == nil || a.store == nil || a.store.ServerDB == nil {
		return ComplianceAuditPage{}, fmt.Errorf("audit service is unavailable")
	}
	if filter.Limit < 1 || filter.Limit > 100 {
		return ComplianceAuditPage{}, fmt.Errorf("%w: limit must be between 1 and 100", ErrInvalidComplianceAuditFilter)
	}
	if filter.EventType != "" && (!strings.HasPrefix(filter.EventType, "compliance.") || len(filter.EventType) > 128) {
		return ComplianceAuditPage{}, fmt.Errorf("%w: event type", ErrInvalidComplianceAuditFilter)
	}
	if filter.From != nil && filter.To != nil && filter.From.After(*filter.To) {
		return ComplianceAuditPage{}, fmt.Errorf("%w: time range", ErrInvalidComplianceAuditFilter)
	}

	conditions := []string{`action LIKE 'compliance.%'`}
	args := make([]any, 0, 7)
	if filter.EventType != "" {
		conditions = append(conditions, "action=?")
		args = append(args, filter.EventType)
	}
	if filter.From != nil {
		conditions = append(conditions, "timestamp>=?")
		args = append(args, filter.From.UTC().Unix())
	}
	if filter.To != nil {
		conditions = append(conditions, "timestamp<=?")
		args = append(args, filter.To.UTC().Unix())
	}
	if filter.Cursor != "" {
		cursorTimestamp, cursorID, err := parseComplianceAuditCursor(filter.Cursor)
		if err != nil {
			return ComplianceAuditPage{}, fmt.Errorf("%w: cursor", ErrInvalidComplianceAuditFilter)
		}
		conditions = append(conditions, "(timestamp<? OR (timestamp=? AND id<?))")
		args = append(args, cursorTimestamp, cursorTimestamp, cursorID)
	}
	query := `SELECT id,timestamp,actor_type,actor_id,action,target_type,target_id,details,actor_ip FROM audit_log WHERE ` + strings.Join(conditions, " AND ") + ` ORDER BY timestamp DESC,id DESC LIMIT ?`
	args = append(args, filter.Limit+1)

	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := a.store.ServerDB.QueryContext(qctx, query, args...)
	if err != nil {
		return ComplianceAuditPage{}, fmt.Errorf("failed to list compliance audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	page := ComplianceAuditPage{Entries: make([]AuditEntry, 0, filter.Limit)}
	for rows.Next() {
		var entry AuditEntry
		var timestamp int64
		var userType, userID, targetType, targetID, details, ipAddress sql.NullString
		if err := rows.Scan(&entry.ID, &timestamp, &userType, &userID, &entry.Action, &targetType, &targetID, &details, &ipAddress); err != nil {
			return ComplianceAuditPage{}, fmt.Errorf("failed to scan compliance audit event: %w", err)
		}
		if len(page.Entries) == filter.Limit {
			page.HasMore = true
			break
		}
		if userID.Valid {
			if id, parseErr := strconv.ParseInt(userID.String, 10, 64); parseErr == nil {
				entry.UserID = &id
			}
		}
		entry.UserType = userType.String
		entry.IPAddress = ipAddress.String
		entry.Details, _, entry.UserAgent = auditMirrorDisplayDetails(details.String)
		entry.CreatedAt = time.Unix(timestamp, 0).UTC()
		page.Entries = append(page.Entries, entry)
	}
	if err := rows.Err(); err != nil {
		return ComplianceAuditPage{}, fmt.Errorf("failed to iterate compliance audit events: %w", err)
	}
	if err := rows.Close(); err != nil {
		return ComplianceAuditPage{}, fmt.Errorf("failed to close compliance audit events: %w", err)
	}
	if page.HasMore && len(page.Entries) != 0 {
		last := page.Entries[len(page.Entries)-1]
		page.NextCursor = encodeComplianceAuditCursor(last.CreatedAt.Unix(), last.ID)
	}
	return page, nil
}

func encodeComplianceAuditCursor(timestamp int64, id int64) string {
	value := strconv.FormatInt(timestamp, 10) + ":" + strconv.FormatInt(id, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(value))
}

func parseComplianceAuditCursor(cursor string) (int64, int64, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != cursor {
		return 0, 0, ErrInvalidComplianceAuditFilter
	}
	parts := strings.Split(string(decoded), ":")
	if len(parts) != 2 {
		return 0, 0, ErrInvalidComplianceAuditFilter
	}
	timestamp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return 0, 0, ErrInvalidComplianceAuditFilter
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id <= 0 {
		return 0, 0, ErrInvalidComplianceAuditFilter
	}
	return timestamp, id, nil
}

func (a *AuditService) listEvents(ctx context.Context, page, limit int, filter string) ([]AuditEntry, int, error) {
	if page <= 0 {
		page = 1
	}
	if limit <= 0 || limit > 250 {
		limit = 250
	}
	offset := (page - 1) * limit

	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var total int
	if err := a.store.ServerDB.QueryRowContext(qctx, `SELECT COUNT(*) FROM audit_log`+filter).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count audit log: %w", err)
	}

	rows, err := a.store.ServerDB.QueryContext(qctx,
		`SELECT id, timestamp, actor_type, actor_id, action, target_type, target_id, details, actor_ip
		 FROM audit_log`+filter+` ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?`,
		limit, offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list audit log: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var entries []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var timestamp int64
		var userType, userID, targetType, targetID, details, ipAddress sql.NullString
		if err := rows.Scan(&e.ID, &timestamp, &userType, &userID, &e.Action, &targetType, &targetID, &details, &ipAddress); err != nil {
			return nil, 0, fmt.Errorf("failed to scan audit entry: %w", err)
		}
		if userID.Valid {
			if id, parseErr := strconv.ParseInt(userID.String, 10, 64); parseErr == nil {
				e.UserID = &id
			}
		}
		e.UserType = userType.String
		if targetType.Valid {
			e.Resource = targetType.String
			if targetType.String == "resource" {
				e.Resource = ""
			}
			if targetID.Valid {
				if e.Resource == "" {
					e.Resource = targetID.String
				} else {
					e.Resource += ":" + targetID.String
				}
			}
		}
		e.Details, e.Source, e.UserAgent = auditMirrorDisplayDetails(details.String)
		e.IPAddress = ipAddress.String
		e.CreatedAt = time.Unix(timestamp, 0).UTC()
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("failed to iterate audit log: %w", err)
	}

	return entries, total, nil
}

func auditMirrorDisplayDetails(value string) (string, string, string) {
	var payload map[string]any
	if err := json.Unmarshal([]byte(value), &payload); err != nil {
		return value, "", ""
	}
	message, _ := payload["message"].(string)
	source, _ := payload["source"].(string)
	userAgent, _ := payload["user_agent"].(string)
	delete(payload, "message")
	delete(payload, "audit_id")
	delete(payload, "source")
	delete(payload, "user_agent")
	if len(payload) == 0 {
		return message, source, userAgent
	}
	if encoded, err := json.Marshal(payload); err == nil {
		return string(encoded), source, userAgent
	}
	return message, source, userAgent
}
