package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/webappsgo/caslink/src/server/store"
)

// OrgAuditEntry is an immutable organization-scoped audit event.
type OrgAuditEntry struct {
	ID        int64     `json:"id"`
	OrgID     int64     `json:"org_id"`
	ActorID   *int64    `json:"actor_id,omitempty"`
	Action    string    `json:"action"`
	Target    string    `json:"target,omitempty"`
	Details   string    `json:"details,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// OrgAuditService stores organization audit events separately from server events.
type OrgAuditService struct{ store *store.Store }

// OrgAuditFilter limits a query to matching audit records. Empty fields are ignored.
type OrgAuditFilter struct {
	From, To               time.Time
	Action, Target, Search string
	ActorID                int64
}

// OrgAuditExport is an immutable, short-lived export owned by one organization.
type OrgAuditExport struct {
	ID          string `json:"id"`
	ContentType string `json:"content_type"`
	Body        []byte `json:"-"`
}

// NewOrgAuditService creates an organization audit service.
func NewOrgAuditService(st *store.Store) *OrgAuditService { return &OrgAuditService{store: st} }

// Record appends one event to the organization's immutable audit stream.
func (s *OrgAuditService) Record(ctx context.Context, orgID int64, actorID *int64, action, target, details string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := s.store.UsersDB.ExecContext(ctx, `INSERT INTO org_audit_log (org_id, actor_id, action, target, details, created_at) VALUES (?, ?, ?, ?, ?, ?)`, orgID, actorID, action, target, details, time.Now().UTC())
	return err
}

// List returns one organization's events, newest first, and the matching total.
func (s *OrgAuditService) List(ctx context.Context, orgID int64, page, limit int) ([]OrgAuditEntry, int, error) {
	return s.ListFiltered(ctx, orgID, page, limit, OrgAuditFilter{})
}

// ListFiltered returns one organization's matching events, newest first.
func (s *OrgAuditService) ListFiltered(ctx context.Context, orgID int64, page, limit int, filter OrgAuditFilter) ([]OrgAuditEntry, int, error) {
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > 250 {
		limit = 50
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	where := ` WHERE org_id = ?`
	args := []any{orgID}
	if !filter.From.IsZero() {
		where += ` AND created_at >= ?`
		args = append(args, filter.From.UTC())
	}
	if !filter.To.IsZero() {
		where += ` AND created_at < ?`
		args = append(args, filter.To.UTC())
	}
	if filter.Action != "" {
		where += ` AND action = ?`
		args = append(args, filter.Action)
	}
	if filter.Target != "" {
		where += ` AND target = ?`
		args = append(args, filter.Target)
	}
	if filter.ActorID > 0 {
		where += ` AND actor_id = ?`
		args = append(args, filter.ActorID)
	}
	if filter.Search != "" {
		where += ` AND (action LIKE ? OR target LIKE ? OR details LIKE ?)`
		needle := "%" + filter.Search + "%"
		args = append(args, needle, needle, needle)
	}
	var total int
	if err := s.store.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM org_audit_log`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, (page-1)*limit)
	rows, err := s.store.UsersDB.QueryContext(ctx, `SELECT id, org_id, actor_id, action, target, details, created_at FROM org_audit_log`+where+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	entries := make([]OrgAuditEntry, 0)
	for rows.Next() {
		var e OrgAuditEntry
		var actor sql.NullInt64
		if err := rows.Scan(&e.ID, &e.OrgID, &actor, &e.Action, &e.Target, &e.Details, &e.CreatedAt); err != nil {
			return nil, 0, errors.Join(err, rows.Close())
		}
		if actor.Valid {
			id := actor.Int64
			e.ActorID = &id
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, 0, fmt.Errorf("close organization audit rows: %w", err)
	}
	return entries, total, nil
}

// CreateExport stores a filtered JSON, CSV, or PDF snapshot for its organization.
func (s *OrgAuditService) CreateExport(ctx context.Context, orgID int64, orgSlug string, actorID int64, format string, filter OrgAuditFilter) (OrgAuditExport, error) {
	entries, total, err := s.ListFiltered(ctx, orgID, 1, 250, filter)
	if err != nil {
		return OrgAuditExport{}, err
	}
	for page := 2; len(entries) < total; page++ {
		batch, _, err := s.ListFiltered(ctx, orgID, page, 250, filter)
		if err != nil {
			return OrgAuditExport{}, err
		}
		if len(batch) == 0 {
			break
		}
		entries = append(entries, batch...)
	}
	var body []byte
	contentType := "application/json"
	switch format {
	case "json":
		events, marshalErr := json.Marshal(entries)
		if marshalErr != nil {
			return OrgAuditExport{}, marshalErr
		}
		hash := sha256.Sum256(events)
		from, to := "", ""
		if !filter.From.IsZero() {
			from = filter.From.UTC().Format(time.RFC3339)
		}
		if !filter.To.IsZero() {
			to = filter.To.Add(-time.Second).UTC().Format(time.RFC3339)
		}
		info := map[string]any{"org_id": fmt.Sprintf("org_%d", orgID), "org_slug": orgSlug, "exported_at": time.Now().UTC().Format(time.RFC3339), "exported_by": fmt.Sprintf("user_%d", actorID), "date_range": map[string]string{"from": from, "to": to}, "total_events": len(entries), "hash": "sha256:" + hex.EncodeToString(hash[:])}
		body, err = json.Marshal(map[string]any{"export_info": info, "events": entries})
	case "csv":
		contentType = "text/csv; charset=utf-8"
		var b bytes.Buffer
		w := csv.NewWriter(&b)
		err = w.Write([]string{"id", "org_id", "actor_id", "action", "target", "details", "created_at"})
		for _, e := range entries {
			if err != nil {
				break
			}
			actor := ""
			if e.ActorID != nil {
				actor = strconv.FormatInt(*e.ActorID, 10)
			}
			err = w.Write([]string{strconv.FormatInt(e.ID, 10), strconv.FormatInt(e.OrgID, 10), actor, e.Action, e.Target, e.Details, e.CreatedAt.UTC().Format(time.RFC3339Nano)})
		}
		w.Flush()
		if err == nil {
			err = w.Error()
		}
		body = b.Bytes()
	case "pdf":
		contentType = "application/pdf"
		events, marshalErr := json.Marshal(entries)
		if marshalErr != nil {
			return OrgAuditExport{}, marshalErr
		}
		hash := sha256.Sum256(events)
		from, to := "", ""
		if !filter.From.IsZero() {
			from = filter.From.UTC().Format(time.RFC3339)
		}
		if !filter.To.IsZero() {
			to = filter.To.Add(-time.Second).UTC().Format(time.RFC3339)
		}
		info := map[string]string{
			"Organization ID": fmt.Sprintf("org_%d", orgID),
			"Organization":    orgSlug,
			"Exported at":     time.Now().UTC().Format(time.RFC3339),
			"Exported by":     fmt.Sprintf("user_%d", actorID),
			"Date range":      from + " to " + to,
			"Total events":    strconv.Itoa(len(entries)),
			"SHA-256":         "sha256:" + hex.EncodeToString(hash[:]),
		}
		body, err = makeOrgAuditPDF(info, entries)
	default:
		return OrgAuditExport{}, fmt.Errorf("unsupported audit export format")
	}
	if err != nil {
		return OrgAuditExport{}, err
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return OrgAuditExport{}, err
	}
	id := hex.EncodeToString(idBytes[:])
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := s.store.UsersDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS org_audit_exports (id TEXT PRIMARY KEY, org_id INTEGER NOT NULL, actor_id INTEGER NOT NULL, content_type TEXT NOT NULL, body BLOB NOT NULL, created_at DATETIME NOT NULL)`); err != nil {
		return OrgAuditExport{}, err
	}
	if _, err := s.store.UsersDB.ExecContext(ctx, `INSERT INTO org_audit_exports (id,org_id,actor_id,content_type,body,created_at) VALUES (?,?,?,?,?,?)`, id, orgID, actorID, contentType, body, time.Now().UTC()); err != nil {
		return OrgAuditExport{}, err
	}
	return OrgAuditExport{ID: id, ContentType: contentType}, nil
}

func makeOrgAuditPDF(info map[string]string, entries []OrgAuditEntry) ([]byte, error) {
	lines := []string{"Organization Audit Export"}
	for _, label := range []string{"Organization ID", "Organization", "Exported at", "Exported by", "Date range", "Total events", "SHA-256"} {
		lines = append(lines, label+": "+info[label])
	}
	lines = append(lines, "", "Audit events")
	for _, entry := range entries {
		actor := "system"
		if entry.ActorID != nil {
			actor = strconv.FormatInt(*entry.ActorID, 10)
		}
		record := fmt.Sprintf("ID: %d | Time: %s | Actor: %s | Event: %s | Target: %s | Details: %s", entry.ID, entry.CreatedAt.UTC().Format(time.RFC3339Nano), actor, entry.Action, entry.Target, entry.Details)
		lines = append(lines, wrapAuditLine(record, 92)...)
	}
	if len(entries) == 0 {
		lines = append(lines, "No audit events matched the selected filters.")
	}
	const linesPerPage = 49
	pageCount := (len(lines) + linesPerPage - 1) / linesPerPage
	if pageCount == 0 {
		pageCount = 1
	}
	fontID := 3 + 2*pageCount
	objects := make([][]byte, fontID+1)
	pageIDs := make([]string, 0, pageCount)
	for page := 0; page < pageCount; page++ {
		pageID, contentID := 3+2*page, 4+2*page
		pageIDs = append(pageIDs, fmt.Sprintf("%d 0 R", pageID))
		start, end := page*linesPerPage, (page+1)*linesPerPage
		if end > len(lines) {
			end = len(lines)
		}
		var stream strings.Builder
		stream.WriteString("BT /F1 9 Tf 45 750 Td 12 TL\n")
		for _, line := range lines[start:end] {
			stream.WriteString("/Span << /ActualText <")
			stream.WriteString(pdfActualText(line))
			stream.WriteString("> >> BDC (" + pdfDisplayText(line) + ") Tj EMC T*\n")
		}
		stream.WriteString("ET\n")
		content := stream.String()
		objects[pageID] = []byte(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>", fontID, contentID))
		objects[contentID] = []byte(fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(content), content))
	}
	objects[1] = []byte("<< /Type /Catalog /Pages 2 0 R >>")
	objects[2] = []byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(pageIDs, " "), pageCount))
	objects[fontID] = []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.7\n%âãÏÓ\n")
	offsets := make([]int, len(objects))
	for id := 1; id < len(objects); id++ {
		offsets[id] = pdf.Len()
		fmt.Fprintf(&pdf, "%d 0 obj\n%s\nendobj\n", id, objects[id])
	}
	xrefOffset := pdf.Len()
	fmt.Fprintf(&pdf, "xref\n0 %d\n0000000000 65535 f \n", len(objects))
	for id := 1; id < len(objects); id++ {
		fmt.Fprintf(&pdf, "%010d 00000 n \n", offsets[id])
	}
	fmt.Fprintf(&pdf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects), xrefOffset)
	return pdf.Bytes(), nil
}

func wrapAuditLine(text string, width int) []string {
	runes := []rune(text)
	lines := make([]string, 0, (len(runes)+width-1)/width)
	for len(runes) > width {
		breakAt := width
		for breakAt > 0 && runes[breakAt] != ' ' {
			breakAt--
		}
		if breakAt == 0 {
			breakAt = width
		}
		lines = append(lines, string(runes[:breakAt]))
		runes = []rune(strings.TrimSpace(string(runes[breakAt:])))
	}
	if len(runes) > 0 {
		lines = append(lines, string(runes))
	}
	return lines
}

func pdfActualText(text string) string {
	encoded := utf16.Encode([]rune(text))
	var out strings.Builder
	out.WriteString("FEFF")
	for _, unit := range encoded {
		fmt.Fprintf(&out, "%04X", unit)
	}
	return out.String()
}

func pdfDisplayText(text string) string {
	var out strings.Builder
	for _, r := range text {
		if r < 32 || r > 126 {
			r = '?'
		}
		switch r {
		case '(', ')', '\\':
			out.WriteByte('\\')
		}
		out.WriteRune(r)
	}
	return out.String()
}

// GetExport returns an export only to its owning organization and removes stale snapshots.
func (s *OrgAuditService) GetExport(ctx context.Context, orgID int64, id string) (OrgAuditExport, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := s.store.UsersDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS org_audit_exports (id TEXT PRIMARY KEY, org_id INTEGER NOT NULL, actor_id INTEGER NOT NULL, content_type TEXT NOT NULL, body BLOB NOT NULL, created_at DATETIME NOT NULL)`); err != nil {
		return OrgAuditExport{}, err
	}
	_, _ = s.store.UsersDB.ExecContext(ctx, `DELETE FROM org_audit_exports WHERE created_at < ?`, time.Now().UTC().Add(-24*time.Hour))
	var out OrgAuditExport
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT id,content_type,body FROM org_audit_exports WHERE id=? AND org_id=?`, id, orgID).Scan(&out.ID, &out.ContentType, &out.Body)
	return out, err
}

// RetentionDays returns the org setting, defaulting to two years.
func (s *OrgAuditService) RetentionDays(ctx context.Context, orgID int64) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := s.store.UsersDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS org_audit_retention (org_id INTEGER PRIMARY KEY, retention_days INTEGER NOT NULL)`); err != nil {
		return 0, err
	}
	var days int
	err := s.store.UsersDB.QueryRowContext(ctx, `SELECT retention_days FROM org_audit_retention WHERE org_id=?`, orgID).Scan(&days)
	if err == sql.ErrNoRows {
		return 730, nil
	}
	return days, err
}

// SetRetentionDays updates the retention policy for an organization.
func (s *OrgAuditService) SetRetentionDays(ctx context.Context, orgID int64, days int) error {
	if days < 90 {
		return fmt.Errorf("audit retention must be at least 90 days")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := s.store.UsersDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS org_audit_retention (org_id INTEGER PRIMARY KEY, retention_days INTEGER NOT NULL)`); err != nil {
		return err
	}
	_, err := s.store.UsersDB.ExecContext(ctx, `INSERT INTO org_audit_retention(org_id,retention_days) VALUES(?,?) ON CONFLICT(org_id) DO UPDATE SET retention_days=excluded.retention_days`, orgID, days)
	return err
}

// Cleanup removes audit events only after each organization's configured retention window.
func (s *OrgAuditService) Cleanup(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	schemaCtx, cancelSchema := context.WithTimeout(ctx, 10*time.Second)
	_, schemaErr := s.store.UsersDB.ExecContext(schemaCtx, `CREATE TABLE IF NOT EXISTS org_audit_retention (org_id INTEGER PRIMARY KEY, retention_days INTEGER NOT NULL)`)
	cancelSchema()
	if schemaErr != nil {
		return 0, schemaErr
	}
	rows, err := s.store.UsersDB.QueryContext(ctx, `SELECT org_id,retention_days FROM org_audit_retention`)
	if err != nil {
		return 0, err
	}
	retention := make(map[int64]int)
	for rows.Next() {
		var id int64
		var days int
		if err := rows.Scan(&id, &days); err != nil {
			_ = rows.Close()
			return 0, err
		}
		retention[id] = days
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()
	orgRows, err := s.store.UsersDB.QueryContext(ctx, `SELECT DISTINCT org_id FROM org_audit_log`)
	if err != nil {
		return 0, err
	}
	orgIDs := make([]int64, 0)
	for orgRows.Next() {
		var id int64
		if err := orgRows.Scan(&id); err != nil {
			_ = orgRows.Close()
			return 0, err
		}
		orgIDs = append(orgIDs, id)
	}
	if err := orgRows.Err(); err != nil {
		_ = orgRows.Close()
		return 0, err
	}
	_ = orgRows.Close()
	var removed int64
	for _, id := range orgIDs {
		days := retention[id]
		if days < 90 {
			days = 730
		}
		cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour)
		res, err := s.execUsersWriteWithTimeout(ctx, 60*time.Second, `DELETE FROM org_audit_log WHERE org_id=? AND created_at<?`, id, cutoff)
		if err != nil {
			return removed, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return removed, err
		}
		removed += n
	}
	_, _ = s.execUsersWriteWithTimeout(ctx, 60*time.Second, `DELETE FROM org_audit_exports WHERE created_at < ?`, time.Now().UTC().Add(-24*time.Hour))
	return removed, nil
}

func (s *OrgAuditService) execUsersWriteWithTimeout(ctx context.Context, timeout time.Duration, query string, args ...any) (sql.Result, error) {
	if writer, ok := s.store.UsersDB.(interface {
		ExecContextWithTimeout(context.Context, time.Duration, string, ...any) (sql.Result, error)
	}); ok {
		return writer.ExecContextWithTimeout(ctx, timeout, query, args...)
	}
	writeCtx, cancelWrite := context.WithTimeout(ctx, timeout)
	defer cancelWrite()
	return s.store.UsersDB.ExecContext(writeCtx, query, args...)
}
