package handler

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
)

const (
	adminLogDefaultLimit   = 100
	adminLogPageMaxLimit   = 100
	adminLogAPIMaxLimit    = 500
	adminLogMaxBytes       = 8 << 20
	adminLogCursorVersion  = 1
	adminLogMaxCursorBytes = 2048
)

var errInvalidAdminLogCursor = errors.New("invalid admin log cursor")

var adminLogKinds = map[string]string{
	"access":   "access.log",
	"server":   "server.log",
	"error":    "error.log",
	"audit":    "audit.log",
	"security": "security.log",
	"debug":    "debug.log",
}

type adminLogFile struct {
	Type        string    `json:"type"`
	Name        string    `json:"name"`
	Size        int64     `json:"size"`
	Modified    time.Time `json:"modified"`
	Truncatable bool      `json:"truncatable"`
}

type auditLogActor struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
}

type auditLogTarget struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type auditLogRecord struct {
	ID       string         `json:"id"`
	Time     string         `json:"time"`
	Event    string         `json:"event"`
	Category string         `json:"category"`
	Severity string         `json:"severity"`
	Actor    auditLogActor  `json:"actor"`
	Target   auditLogTarget `json:"target"`
	Details  map[string]any `json:"details"`
	Result   string         `json:"result"`
	NodeID   string         `json:"node_id,omitempty"`
	Prev     string         `json:"prev"`
}

type auditLogFilters struct {
	Category string
	Severity string
	Result   string
	Date     string
	From     string
	To       string
	Actor    string
	IP       string
	Event    string
}

type adminLogEntryFilter struct {
	Query    string
	Since    time.Time
	Until    time.Time
	HasSince bool
	HasUntil bool
}

type adminLogCursor struct {
	Version      int    `json:"v"`
	Kind         string `json:"k"`
	SnapshotSize int64  `json:"s"`
	EndOffset    int64  `json:"e"`
	FilterHash   string `json:"f"`
}

type adminLogLine struct {
	Value  string
	Offset int64
}

func (f auditLogFilters) matches(event auditLogRecord, now time.Time) bool {
	if f.Category != "" && event.Category != f.Category {
		return false
	}
	if f.Severity != "" && event.Severity != f.Severity {
		return false
	}
	if f.Result != "" && event.Result != f.Result {
		return false
	}
	when, _ := time.Parse(time.RFC3339Nano, event.Time)
	switch f.Date {
	case "today":
		start := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
		if when.Before(start) {
			return false
		}
	case "7d":
		if when.Before(now.Add(-7 * 24 * time.Hour)) {
			return false
		}
	case "30d":
		if when.Before(now.Add(-30 * 24 * time.Hour)) {
			return false
		}
	case "custom":
		if f.From != "" {
			from, err := time.Parse("2006-01-02", f.From)
			if err == nil && when.Before(from) {
				return false
			}
		}
		if f.To != "" {
			to, err := time.Parse("2006-01-02", f.To)
			if err == nil && when.After(to.Add(24*time.Hour-time.Nanosecond)) {
				return false
			}
		}
	}
	if f.Actor != "" && !strings.Contains(strings.ToLower(event.Actor.ID+" "+event.Actor.Type), strings.ToLower(f.Actor)) {
		return false
	}
	if f.IP != "" && !strings.Contains(strings.ToLower(event.Actor.IP+" "+event.Target.ID), strings.ToLower(f.IP)) {
		return false
	}
	if f.Event != "" && !strings.Contains(strings.ToLower(event.Event), strings.ToLower(f.Event)) {
		return false
	}
	return true
}

func auditFiltersFromRequest(r *http.Request) auditLogFilters {
	q := r.URL.Query()
	return auditLogFilters{Category: q.Get("category"), Severity: q.Get("severity"), Result: q.Get("result"), Date: q.Get("date"), From: q.Get("from"), To: q.Get("to"), Actor: strings.TrimSpace(q.Get("actor")), IP: strings.TrimSpace(q.Get("ip")), Event: strings.TrimSpace(q.Get("event"))}
}

func scanAuditLog(path string, filters auditLogFilters, callback func(auditLogRecord) error) (int, map[string]int, map[string]int, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return 0, map[string]int{}, map[string]int{}, nil
	}
	if err != nil {
		return 0, nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return 0, nil, nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = f.Close() }()
	openedInfo, err := f.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		return 0, nil, nil, os.ErrInvalid
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	total := 0
	categories, severities := map[string]int{}, map[string]int{}
	now := time.Now().UTC()
	for scanner.Scan() {
		decoded, decodeErr := logger.DecodeAuditLine(scanner.Bytes())
		if decodeErr != nil || decoded.Event == "" {
			continue
		}
		event := auditLogRecord{ID: decoded.ID, Time: decoded.Time, Event: decoded.Event, Category: decoded.Category, Severity: decoded.Severity, Result: decoded.Result, NodeID: decoded.NodeID, Prev: decoded.Prev, Details: map[string]any{}}
		event.Actor = auditLogActor{Type: decoded.Actor.Type, ID: decoded.Actor.ID, IP: decoded.Actor.IP, UserAgent: decoded.Actor.UserAgent}
		if decoded.Target != nil {
			event.Target = auditLogTarget{Type: decoded.Target.Type, ID: decoded.Target.ID}
		}
		if details, ok := decoded.Details.(map[string]any); ok {
			event.Details = details
		}
		if !filters.matches(event, now) {
			continue
		}
		total++
		categories[event.Category]++
		severities[event.Severity]++
		if callback != nil {
			if err := callback(event); err != nil {
				return total, categories, severities, err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return total, categories, severities, err
	}
	return total, categories, severities, nil
}

func auditPageRecords(path string, filters auditLogFilters, page, limit int) ([]auditLogRecord, int, map[string]int, map[string]int, error) {
	total, categories, severities, err := scanAuditLog(path, filters, nil)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	start := total - (page * limit)
	end := total - ((page - 1) * limit)
	if start < 0 {
		start = 0
	}
	if end > total {
		end = total
	}
	if end <= start {
		return []auditLogRecord{}, total, categories, severities, nil
	}
	selected := make([]auditLogRecord, 0, end-start)
	index := 0
	_, _, _, err = scanAuditLog(path, filters, func(event auditLogRecord) error {
		if index >= start && index < end {
			selected = append(selected, event)
		}
		index++
		return nil
	})
	if err != nil {
		return nil, 0, nil, nil, err
	}
	return selected, total, categories, severities, nil
}

func validAuditFilters(filters auditLogFilters) bool {
	if filters.Severity != "" && filters.Severity != "info" && filters.Severity != "warn" && filters.Severity != "error" && filters.Severity != "critical" {
		return false
	}
	if filters.Result != "" && filters.Result != "success" && filters.Result != "failure" {
		return false
	}
	if filters.Date != "" && filters.Date != "today" && filters.Date != "7d" && filters.Date != "30d" && filters.Date != "custom" {
		return false
	}
	if len(filters.Actor) > 200 || len(filters.IP) > 100 || len(filters.Event) > 200 || len(filters.Category) > 100 || len(filters.From) > 10 || len(filters.To) > 10 {
		return false
	}
	if filters.Date == "custom" {
		if filters.From != "" {
			if _, err := time.Parse("2006-01-02", filters.From); err != nil {
				return false
			}
		}
		if filters.To != "" {
			if _, err := time.Parse("2006-01-02", filters.To); err != nil {
				return false
			}
		}
	}
	return true
}

func auditPageQuery(r *http.Request, page int) string {
	q := r.URL.Query()
	q.Del("format")
	q.Del("range")
	q.Set("page", strconv.Itoa(page))
	if q.Get("limit") == "" {
		q.Set("limit", strconv.Itoa(adminLogDefaultLimit))
	}
	return "?" + q.Encode()
}

func auditStatCards(lang string, categories, severities map[string]int) string {
	var b strings.Builder
	b.WriteString(`<section class="section-card" aria-labelledby="audit-event-statistics-title"><h2 id="audit-event-statistics-title">` + template.HTMLEscapeString(i18n.T(lang, "admin.logs.event_counts")) + `</h2><h3>` + template.HTMLEscapeString(i18n.T(lang, "admin.logs.category")) + `</h3><ul>`)
	keys := make([]string, 0, len(categories))
	for key := range categories {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fmt.Fprintf(&b, `<li>%s: %s</li>`, template.HTMLEscapeString(key), commonformat.Count(lang, int64(categories[key])))
	}
	b.WriteString(`</ul><h3>` + template.HTMLEscapeString(i18n.T(lang, "admin.logs.severity")) + `</h3><ul>`)
	keys = keys[:0]
	for key := range severities {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		fmt.Fprintf(&b, `<li>%s: %s</li>`, template.HTMLEscapeString(key), commonformat.Count(lang, int64(severities[key])))
	}
	b.WriteString(`</ul></section>`)
	return b.String()
}

func auditFilterForm(r *http.Request, filters auditLogFilters, categories map[string]int) string {
	var b strings.Builder
	tr := func(key string) string { return template.HTMLEscapeString(i18n.Tr(r, "admin.logs."+key)) }
	b.WriteString(`<section class="section-card" aria-labelledby="audit-filter-title"><h2 id="audit-filter-title">` + tr("filters") + `</h2><form method="get"><label>` + tr("category") + `<select name="category"><option value="">` + template.HTMLEscapeString(i18n.Tr(r, "common.all")) + `</option>`)
	categoryNames := make([]string, 0, len(categories))
	for key := range categories {
		categoryNames = append(categoryNames, key)
	}
	sort.Strings(categoryNames)
	for _, category := range categoryNames {
		selected := ""
		if category == filters.Category {
			selected = ` selected`
		}
		fmt.Fprintf(&b, `<option value="%s"%s>%s</option>`, template.HTMLEscapeString(category), selected, template.HTMLEscapeString(category))
	}
	b.WriteString(`</select></label><label>` + tr("severity") + `<select name="severity"><option value="">` + template.HTMLEscapeString(i18n.Tr(r, "common.all")) + `</option>`)
	for _, value := range []string{"info", "warn", "error", "critical"} {
		selected := ""
		if value == filters.Severity {
			selected = ` selected`
		}
		label := value
		switch value {
		case "warn":
			label = tr("warning")
		case "critical":
			label = tr("critical")
		case "info":
			label = template.HTMLEscapeString(i18n.Tr(r, "common.info"))
		case "error":
			label = template.HTMLEscapeString(i18n.Tr(r, "common.error"))
		}
		fmt.Fprintf(&b, `<option value="%s"%s>%s</option>`, value, selected, label)
	}
	b.WriteString(`</select></label><label>` + tr("result") + `<select name="result"><option value="">` + template.HTMLEscapeString(i18n.Tr(r, "common.all")) + `</option>`)
	for _, value := range []string{"success", "failure"} {
		selected := ""
		if value == filters.Result {
			selected = ` selected`
		}
		label := template.HTMLEscapeString(i18n.Tr(r, "common.success"))
		if value == "failure" {
			label = template.HTMLEscapeString(i18n.Tr(r, "common.error"))
		}
		fmt.Fprintf(&b, `<option value="%s"%s>%s</option>`, value, selected, label)
	}
	b.WriteString(`</select></label><label>` + tr("date_range") + `<select name="date">`)
	for _, option := range [][2]string{{"", "all"}, {"today", "today"}, {"7d", "last_7_days"}, {"30d", "last_30_days"}, {"custom", "custom"}} {
		selected := ""
		if option[0] == filters.Date {
			selected = ` selected`
		}
		label := template.HTMLEscapeString(i18n.Tr(r, "common.all"))
		if option[1] != "all" {
			label = tr(option[1])
		}
		fmt.Fprintf(&b, `<option value="%s"%s>%s</option>`, option[0], selected, label)
	}
	b.WriteString(`</select></label><label>` + tr("from") + ` <input type="date" name="from" value="` + template.HTMLEscapeString(filters.From) + `"></label><label>` + tr("to") + ` <input type="date" name="to" value="` + template.HTMLEscapeString(filters.To) + `"></label><label>` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.actor")) + ` <input name="actor" value="` + template.HTMLEscapeString(filters.Actor) + `"></label><label>` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.ip")) + ` <input name="ip" value="` + template.HTMLEscapeString(filters.IP) + `"></label><label>` + tr("event") + ` <input name="event" value="` + template.HTMLEscapeString(filters.Event) + `"></label><button type="submit">` + tr("apply_filters") + `</button></form></section>`)
	return b.String()
}

func auditRecordHTML(r *http.Request, event auditLogRecord) string {
	when := event.Time
	if parsed, err := time.Parse(time.RFC3339Nano, event.Time); err == nil {
		when = requestTimestamp(r, parsed)
	}
	actor := strings.TrimSpace(event.Actor.Type + " " + event.Actor.ID)
	target := strings.TrimSpace(event.Target.Type + " " + event.Target.ID)
	result := event.Result
	switch result {
	case "success":
		result = i18n.Tr(r, "common.success")
	case "failure":
		result = i18n.Tr(r, "common.error")
	}
	details, _ := json.Marshal(event.Details)
	details = bytes.ReplaceAll(details, []byte(`\u0026`), []byte("&"))
	sanitize := func(value, field string) string {
		return template.HTMLEscapeString(jsonutil.SanitizeText(value, field))
	}
	return fmt.Sprintf(`<tr><td>%s</td><td><code translate="no">%s</code></td><td>%s</td><td>%s</td><td>%s</td><td><span class="badge">%s</span></td><td><details><summary>%s</summary><pre tabindex="0">%s</pre></details></td></tr>`,
		sanitize(when, ""), sanitize(event.Event, ""), sanitize(actor, ""), sanitize(target, ""),
		sanitize(event.Actor.IP, ""), sanitize(result, ""), template.HTMLEscapeString(i18n.Tr(r, "common.details")), sanitize(string(details), "message"))
}

func (h *AdminHandler) AdminLogAudit(w http.ResponseWriter, r *http.Request) {
	filters := auditFiltersFromRequest(r)
	if !validAuditFilters(filters) {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if r.URL.Query().Get("format") != "" {
		h.exportAuditLog(w, r, filters)
		return
	}
	page, limit := adminLogPagination(r)
	if page > 1000000 {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	path, ok := h.logPath("audit")
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	entries, total, categories, severities, err := auditPageRecords(path, filters, page, limit)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	_, allCategories, _, err := scanAuditLog(path, auditLogFilters{}, nil)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if h.cfg != nil {
		for category := range h.cfg.Logs.Audit.Events {
			allCategories[category] = 0
		}
	}
	pages := 1
	if total > 0 {
		pages = (total + limit - 1) / limit
	}
	var rows strings.Builder
	for _, event := range entries {
		rows.WriteString(auditRecordHTML(r, event))
	}
	if len(entries) == 0 {
		rows.WriteString(`<tr><td colspan="7">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.no_matching_events")) + `</td></tr>`)
	}
	var content strings.Builder
	content.WriteString(`<h1 class="page-title">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.audit")) + `</h1>`)
	retention := "0"
	if h.cfg != nil && h.cfg.Logs.Audit.Keep != "" {
		retention = h.cfg.Logs.Audit.Keep
	}
	lang := i18n.LangFromContext(r.Context())
	content.WriteString(`<section class="section-card" aria-labelledby="audit-summary-title"><h2 id="audit-summary-title">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.summary_title")) + `</h2><p>` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.retention_label")) + ` <code>` + template.HTMLEscapeString(retention) + `</code></p><p>` + template.HTMLEscapeString(i18n.Trf(r, "admin.logs.total_matching", "count", commonformat.Count(lang, int64(total)))) + `</p></section>`)
	content.WriteString(auditStatCards(lang, categories, severities))
	content.WriteString(auditFilterForm(r, filters, allCategories))
	content.WriteString(`<section class="section-card" aria-labelledby="audit-events-title"><h2 id="audit-events-title">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.events_title")) + `</h2><p>` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export")) + `: <a href="` + template.HTMLEscapeString(auditExportURL(r, "json", "current")) + `">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.current_page_json")) + `</a> · <a href="` + template.HTMLEscapeString(auditExportURL(r, "csv", "matching")) + `">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.filtered_csv")) + `</a> · <a href="` + template.HTMLEscapeString(auditExportURL(r, "json", "full")) + `">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.full_json")) + `</a></p><table><thead><tr><th>` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.time")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.event")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "admin_config.ui.actor")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.target")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "admin.ip_blocks.ip")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.result")) + `</th><th>` + template.HTMLEscapeString(i18n.Tr(r, "common.details")) + `</th></tr></thead><tbody>`)
	content.WriteString(rows.String())
	content.WriteString(`</tbody></table><nav aria-label="` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.pages_label")) + `">`)
	if page > 1 {
		content.WriteString(`<a href="` + template.HTMLEscapeString(auditPageQuery(r, page-1)) + `">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.prev")) + `</a> `)
	}
	_, _ = fmt.Fprintf(&content, `<span>%s</span>`, template.HTMLEscapeString(i18n.Trf(r, "admin_config.ui.page_of", "current", commonformat.Count(lang, int64(page)), "total", commonformat.Count(lang, int64(pages)))))
	if page < pages {
		content.WriteString(` <a href="` + template.HTMLEscapeString(auditPageQuery(r, page+1)) + `">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.next")) + `</a>`)
	}
	content.WriteString(`</nav></section>`)
	h.adminLayout(w, r, i18n.Tr(r, "admin.logs.audit"), "/logs/audit", template.HTML(content.String()), "", "")
}

func auditExportURL(r *http.Request, format, exportRange string) string {
	q := r.URL.Query()
	q.Set("format", format)
	q.Set("range", exportRange)
	return r.URL.Path + "?" + q.Encode()
}

func (h *AdminHandler) exportAuditLog(w http.ResponseWriter, r *http.Request, filters auditLogFilters) {
	format := r.URL.Query().Get("format")
	if format != "json" && format != "csv" {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	exportRange := r.URL.Query().Get("range")
	if exportRange == "" {
		exportRange = "current"
	}
	if exportRange != "current" && exportRange != "matching" && exportRange != "full" {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if exportRange == "full" {
		filters = auditLogFilters{}
	}
	path, ok := h.logPath("audit")
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	var current []auditLogRecord
	if exportRange == "current" {
		page, limit := adminLogPagination(r)
		var err error
		current, _, _, _, err = auditPageRecords(path, filters, page, limit)
		if err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
	}
	filename := "audit-log." + format
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		writer := csv.NewWriter(w)
		if err := writer.Write([]string{"time", "event", "category", "severity", "actor_type", "actor_id", "target_type", "target_id", "ip", "result", "details"}); err != nil {
			return
		}
		writeRecord := func(event auditLogRecord) error {
			details, _ := json.Marshal(event.Details)
			fields := []string{event.Time, event.Event, event.Category, event.Severity, event.Actor.Type, event.Actor.ID, event.Target.Type, event.Target.ID, event.Actor.IP, event.Result, string(details)}
			for index, value := range fields {
				fields[index] = jsonutil.SanitizeText(value, "")
			}
			return writer.Write(fields)
		}
		if exportRange == "current" {
			for _, event := range current {
				if err := writeRecord(event); err != nil {
					return
				}
			}
		} else {
			_, _, _, err := scanAuditLog(path, filters, writeRecord)
			if err != nil {
				return
			}
		}
		writer.Flush()
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if _, err := io.WriteString(w, "[\n"); err != nil {
		return
	}
	first := true
	writeRecord := func(event auditLogRecord) error {
		if !first {
			if _, err := io.WriteString(w, ",\n"); err != nil {
				return err
			}
		}
		var encoded bytes.Buffer
		if err := jsonutil.Write(&encoded, event); err != nil {
			return err
		}
		first = false
		if _, err := w.Write(bytes.TrimSuffix(encoded.Bytes(), []byte("\n"))); err != nil {
			return err
		}
		_, err := io.WriteString(w, "\n")
		return err
	}
	if exportRange == "current" {
		for _, event := range current {
			if err := writeRecord(event); err != nil {
				return
			}
		}
	} else {
		if _, _, _, err := scanAuditLog(path, filters, writeRecord); err != nil {
			return
		}
	}
	_, _ = io.WriteString(w, "]\n")
}

func (h *AdminHandler) logPath(kind string) (string, bool) {
	name, ok := h.logKinds()[kind]
	if !ok || h.cfg == nil || strings.TrimSpace(h.cfg.Paths.Log) == "" {
		return "", false
	}
	path, err := config.ResolveLogPath(h.cfg.Paths.Log, name)
	return path, err == nil
}

func (h *AdminHandler) logKinds() map[string]string {
	kinds := make(map[string]string, len(adminLogKinds))
	for kind, name := range adminLogKinds {
		kinds[kind] = name
	}
	if h.cfg != nil && strings.TrimSpace(h.cfg.Logs.Audit.Filename) != "" {
		kinds["audit"] = h.cfg.Logs.Audit.Filename
	}
	if h.cfg != nil {
		for kind, name := range map[string]string{
			"access": h.cfg.Logs.Access.File, "server": h.cfg.Logs.Server.File,
			"error": h.cfg.Logs.Error.File, "security": h.cfg.Logs.Security.File,
			"debug": h.cfg.Logs.Debug.File,
		} {
			if strings.TrimSpace(name) != "" {
				kinds[kind] = name
			}
		}
	}
	return kinds
}

func (h *AdminHandler) logFiles() ([]adminLogFile, error) {
	if h.cfg == nil || strings.TrimSpace(h.cfg.Paths.Log) == "" {
		return nil, fmt.Errorf("log directory is not configured")
	}
	kinds := h.logKinds()
	files := make([]adminLogFile, 0, len(kinds))
	for kind, name := range kinds {
		path, pathErr := config.ResolveLogPath(h.cfg.Paths.Log, name)
		if pathErr != nil {
			continue
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect log file: %w", err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		files = append(files, adminLogFile{Type: kind, Name: name, Size: info.Size(), Modified: info.ModTime().UTC(), Truncatable: kind != "audit"})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

func parseAdminLogEntryFilter(query url.Values) (adminLogEntryFilter, error) {
	filter := adminLogEntryFilter{Query: strings.TrimSpace(query.Get("q"))}
	if len(filter.Query) > 200 {
		return adminLogEntryFilter{}, errors.New("log query is too long")
	}
	for name, destination := range map[string]*time.Time{"since": &filter.Since, "until": &filter.Until} {
		value := strings.TrimSpace(query.Get(name))
		if value == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, value)
		_, offset := parsed.Zone()
		if err != nil || offset != 0 {
			return adminLogEntryFilter{}, fmt.Errorf("%s must be a UTC RFC 3339 timestamp", name)
		}
		*destination = parsed.UTC()
		if name == "since" {
			filter.HasSince = true
		} else {
			filter.HasUntil = true
		}
	}
	if filter.HasSince && filter.HasUntil && !filter.Since.Before(filter.Until) {
		return adminLogEntryFilter{}, errors.New("since must be earlier than until")
	}
	return filter, nil
}

func adminLogEntryMatches(line string, filter adminLogEntryFilter) bool {
	if filter.Query != "" && !strings.Contains(strings.ToLower(line), strings.ToLower(filter.Query)) {
		return false
	}
	if !filter.HasSince && !filter.HasUntil {
		return true
	}
	when, ok := exportLineTime(line)
	if !ok {
		return false
	}
	if filter.HasSince && when.Before(filter.Since) {
		return false
	}
	return !filter.HasUntil || when.Before(filter.Until)
}

func (h *AdminHandler) readLogPage(kind string, page, limit int, filter adminLogEntryFilter) ([]string, int, bool, error) {
	path, ok := h.logPath(kind)
	if !ok {
		return nil, 0, false, os.ErrNotExist
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, false, os.ErrNotExist
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, false, err
	}
	defer func() { _ = f.Close() }()
	openedInfo, err := f.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		return nil, 0, false, os.ErrNotExist
	}
	startOffset := int64(0)
	if info.Size() > adminLogMaxBytes {
		startOffset = info.Size() - adminLogMaxBytes
	}
	if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
		return nil, 0, false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, adminLogMaxBytes))
	if err != nil {
		return nil, 0, false, err
	}
	truncated := startOffset > 0
	if truncated {
		if newline := strings.IndexByte(string(data), '\n'); newline >= 0 {
			data = data[newline+1:]
		}
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		lines = nil
	}
	if filter.Query != "" || filter.HasSince || filter.HasUntil {
		filtered := make([]string, 0, len(lines))
		for _, line := range lines {
			if adminLogEntryMatches(line, filter) {
				filtered = append(filtered, line)
			}
		}
		lines = filtered
	}
	total := len(lines)
	end := total - ((page - 1) * limit)
	if end <= 0 {
		return []string{}, total, truncated, nil
	}
	start := end - limit
	if start < 0 {
		start = 0
	}
	pageLines := lines[start:end]
	for left, right := 0, len(pageLines)-1; left < right; left, right = left+1, right-1 {
		pageLines[left], pageLines[right] = pageLines[right], pageLines[left]
	}
	return pageLines, total, truncated, nil
}

func adminLogPagination(r *http.Request) (int, int) {
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 {
		limit = adminLogDefaultLimit
	}
	if limit > adminLogPageMaxLimit {
		limit = adminLogPageMaxLimit
	}
	return page, limit
}

func adminLogFilterHash(kind string, filter adminLogEntryFilter) string {
	bindings := struct {
		Kind  string `json:"kind"`
		Query string `json:"query"`
		Since string `json:"since"`
		Until string `json:"until"`
	}{Kind: kind, Query: filter.Query}
	if filter.HasSince {
		bindings.Since = filter.Since.Format(time.RFC3339Nano)
	}
	if filter.HasUntil {
		bindings.Until = filter.Until.Format(time.RFC3339Nano)
	}
	encoded, _ := json.Marshal(bindings)
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

func encodeAdminLogCursor(kind string, snapshotSize, endOffset int64, filter adminLogEntryFilter) string {
	cursor := adminLogCursor{
		Version:      adminLogCursorVersion,
		Kind:         kind,
		SnapshotSize: snapshotSize,
		EndOffset:    endOffset,
		FilterHash:   adminLogFilterHash(kind, filter),
	}
	encoded, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func decodeAdminLogCursor(value, kind string, filter adminLogEntryFilter) (adminLogCursor, error) {
	if value == "" || len(value) > adminLogMaxCursorBytes {
		return adminLogCursor{}, errInvalidAdminLogCursor
	}
	encoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return adminLogCursor{}, errInvalidAdminLogCursor
	}
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.DisallowUnknownFields()
	var cursor adminLogCursor
	if err := decoder.Decode(&cursor); err != nil || cursor.Version != adminLogCursorVersion || cursor.Kind != kind || cursor.SnapshotSize < 0 || cursor.EndOffset < 0 || cursor.EndOffset > cursor.SnapshotSize || cursor.FilterHash != adminLogFilterHash(kind, filter) {
		return adminLogCursor{}, errInvalidAdminLogCursor
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return adminLogCursor{}, errInvalidAdminLogCursor
	}
	return cursor, nil
}

func parseAdminLogAPILimit(query url.Values) (int, error) {
	limit := adminLogDefaultLimit
	values, ok := query["limit"]
	if !ok {
		return limit, nil
	}
	if len(values) != 1 {
		return 0, errors.New("limit must be supplied once")
	}
	parsed, err := strconv.Atoi(values[0])
	if err != nil || parsed < 1 || parsed > adminLogAPIMaxLimit {
		return 0, errors.New("limit must be between 1 and 500")
	}
	return parsed, nil
}

func parseAdminLogAPIQuery(query url.Values) (int, adminLogEntryFilter, string, error) {
	allowed := map[string]bool{"cursor": true, "lang": true, "limit": true, "q": true, "since": true, "until": true}
	for key, values := range query {
		if !allowed[key] || len(values) != 1 {
			return 0, adminLogEntryFilter{}, "", errors.New("unsupported or repeated query parameter")
		}
	}
	limit, err := parseAdminLogAPILimit(query)
	if err != nil {
		return 0, adminLogEntryFilter{}, "", err
	}
	filter, err := parseAdminLogEntryFilter(query)
	if err != nil {
		return 0, adminLogEntryFilter{}, "", err
	}
	return limit, filter, query.Get("cursor"), nil
}

func (h *AdminHandler) readLogCursorPage(kind string, limit int, filter adminLogEntryFilter, rawCursor string) ([]string, string, error) {
	path, ok := h.logPath(kind)
	if !ok {
		return nil, "", os.ErrNotExist
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, "", os.ErrNotExist
	}
	f, err := safeOpenLog(path, info)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = f.Close() }()

	snapshotSize := info.Size()
	endOffset := snapshotSize
	if rawCursor != "" {
		cursor, err := decodeAdminLogCursor(rawCursor, kind, filter)
		if err != nil {
			return nil, "", err
		}
		if snapshotSize < cursor.SnapshotSize {
			return nil, "", errInvalidAdminLogCursor
		}
		snapshotSize = cursor.SnapshotSize
		endOffset = cursor.EndOffset
	}
	if endOffset == 0 {
		return []string{}, "", nil
	}

	blockStart := endOffset - adminLogMaxBytes
	if blockStart < 0 {
		blockStart = 0
	}
	section := io.NewSectionReader(f, blockStart, endOffset-blockStart)
	data, err := io.ReadAll(section)
	if err != nil {
		return nil, "", err
	}
	if endOffset < snapshotSize {
		lastNewline := strings.LastIndexByte(string(data), '\n')
		if lastNewline < 0 {
			if blockStart > 0 {
				return []string{}, encodeAdminLogCursor(kind, snapshotSize, blockStart, filter), nil
			}
			return []string{}, "", nil
		}
		data = data[:lastNewline+1]
	}
	lineOffset := blockStart
	if blockStart > 0 {
		newline := strings.IndexByte(string(data), '\n')
		if newline < 0 {
			return []string{}, encodeAdminLogCursor(kind, snapshotSize, blockStart, filter), nil
		}
		lineOffset += int64(newline + 1)
		data = data[newline+1:]
	}

	matched := make([]adminLogLine, 0, min(limit, 500))
	remaining := string(data)
	for len(remaining) > 0 {
		lineStart := lineOffset
		lineEnd := strings.IndexByte(remaining, '\n')
		line := remaining
		lineBytes := len(remaining)
		if lineEnd >= 0 {
			line = remaining[:lineEnd]
			lineBytes = lineEnd + 1
		}
		lineOffset += int64(lineBytes)
		remaining = remaining[lineBytes:]
		line = strings.TrimSuffix(line, "\r")
		if line != "" && adminLogEntryMatches(line, filter) {
			matched = append(matched, adminLogLine{Value: line, Offset: lineStart})
		}
	}

	start := 0
	if len(matched) > limit {
		start = len(matched) - limit
	}
	entries := make([]string, 0, len(matched)-start)
	for i := len(matched) - 1; i >= start; i-- {
		entries = append(entries, matched[i].Value)
	}
	if start > 0 {
		return entries, encodeAdminLogCursor(kind, snapshotSize, matched[start].Offset, filter), nil
	}
	if blockStart > 0 {
		return entries, encodeAdminLogCursor(kind, snapshotSize, lineOffset, filter), nil
	}
	return entries, "", nil
}

func (h *AdminHandler) AdminLogFiles(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("type") != "" {
		h.AdminLogEntries(w, r)
		return
	}
	files, err := h.logFiles()
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	var rows strings.Builder
	for _, file := range files {
		fmt.Fprintf(&rows, `<tr><td><a href="%s/logs/%s">%s</a></td><td>%s</td><td>%s</td><td><a href="%s/logs/%s/download">%s</a></td></tr>`,
			template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(file.Type), `<code translate="no">`+template.HTMLEscapeString(file.Name)+`</code>`,
			template.HTMLEscapeString(commonformat.Size(i18n.LangFromContext(r.Context()), uint64(file.Size))), template.HTMLEscapeString(requestTimestamp(r, file.Modified)),
			template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(file.Type), template.HTMLEscapeString(i18n.Tr(r, "common.download")))
	}
	var types strings.Builder
	for _, file := range files {
		label := i18n.Tr(r, "admin.logs."+file.Type)
		if label == "admin.logs."+file.Type {
			label = file.Type
		}
		fmt.Fprintf(&types, `<option value="%s">%s</option>`, template.HTMLEscapeString(file.Type), template.HTMLEscapeString(label))
	}
	tr := func(key string) string { return template.HTMLEscapeString(i18n.Tr(r, "admin.logs."+key)) }
	dataView := `<div class="empty-state" aria-labelledby="log-files-empty-title"><svg class="empty-state-icon" aria-hidden="true" focusable="false" viewBox="0 0 24 24"><path fill="currentColor" d="M12 2 2 21h20L12 2zm0 5.2 6.1 11.3H5.9L12 7.2zm-1 3.3v4h2v-4h-2zm0 5v2h2v-2h-2z"/></svg><h3 class="empty-state-title" id="log-files-empty-title">` + tr("empty_title") + `</h3><p class="empty-state-message">` + tr("empty_message") + `</p></div>`
	if len(files) > 0 {
		dataView = `<form method="get" action="` + template.HTMLEscapeString(h.basePath()) + `/logs"><label>` + tr("type_label") + `<select name="type">` + types.String() + `</select></label><label>` + tr("lines_label") + `<select name="limit"><option value="25">` + tr("last_25") + `</option><option value="50">` + tr("last_50") + `</option><option value="100" selected>` + tr("last_100") + `</option></select></label><label>` + template.HTMLEscapeString(i18n.Tr(r, "common.search")) + ` <input type="search" name="q" maxlength="200"></label><button type="submit">` + tr("view") + `</button></form><div class="table-wrapper"><table class="data-table"><caption>` + tr("files_heading") + `</caption><thead><tr><th scope="col">` + tr("file") + `</th><th scope="col">` + tr("bytes") + `</th><th scope="col">` + tr("modified") + `</th><th scope="col">` + template.HTMLEscapeString(i18n.Tr(r, "common.download")) + `</th></tr></thead><tbody>` + rows.String() + `</tbody></table></div>`
	}
	content := `<h1 class="page-title">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.title")) + `</h1><section class="section-card" aria-labelledby="log-files-title"><h2 id="log-files-title">` + tr("files_heading") + `</h2>` + dataView + `<p><a href="` + template.HTMLEscapeString(h.basePath()) + `/logs/audit">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.audit")) + `</a></p></section>`
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "admin_config.renderer_unavailable"), http.StatusInternalServerError)
		return
	}
	settings, err := h.renderer.RenderContent("template/admin/log_settings.tmpl", h.AdminLogSettingsData(r))
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	content += string(settings)
	h.adminLayout(w, r, i18n.Tr(r, "admin.logs.title"), "/logs", template.HTML(content), "", "")
}

func (h *AdminHandler) AdminLogEntries(w http.ResponseWriter, r *http.Request) {
	kind := chi.URLParam(r, "type")
	if kind == "" {
		kind = r.URL.Query().Get("type")
	}
	page, limit := adminLogPagination(r)
	if page > 1000000 {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	refresh := r.URL.Query().Get("refresh")
	if refresh != "" && refresh != "30" {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	refreshOn := refresh == "30"
	if refreshOn {
		page = 1
	}
	filter, err := parseAdminLogEntryFilter(r.URL.Query())
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	entries, total, truncated, err := h.readLogPage(kind, page, limit, filter)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	path, _ := h.logPath(kind)
	name := filepath.Base(path)
	if label := i18n.Tr(r, "admin.logs."+kind); label != "admin.logs."+kind {
		name = label
	}
	var lines strings.Builder
	for _, entry := range entries {
		lines.WriteString(template.HTMLEscapeString(entry))
		lines.WriteByte('\n')
	}
	pages := 1
	if total > 0 {
		pages = (total + limit - 1) / limit
	}
	query := func(p int) string { return logPageQuery(r, kind, p, limit) }
	var pager strings.Builder
	if page > 1 {
		fmt.Fprintf(&pager, `<a href="%s%s">%s</a> `, template.HTMLEscapeString(r.URL.Path), query(page-1), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.prev")))
	}
	lang := i18n.LangFromContext(r.Context())
	fmt.Fprintf(&pager, `<span>%s</span>`, template.HTMLEscapeString(i18n.Trf(r, "admin.logs.page_lines", "current", commonformat.Count(lang, int64(page)), "total", commonformat.Count(lang, int64(pages)), "lines", commonformat.Count(lang, int64(total)))))
	if page < pages {
		fmt.Fprintf(&pager, ` <a href="%s%s">%s</a>`, template.HTMLEscapeString(r.URL.Path), query(page+1), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.next")))
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1><section class="section-card" aria-labelledby="log-entries-title"><h2 id="log-entries-title">%s</h2><form method="get" action="%s/logs"><label>%s<select name="type">`, template.HTMLEscapeString(name), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.entries_title")), template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.type_label")))
	files, _ := h.logFiles()
	for _, file := range files {
		selected := ""
		if file.Type == kind {
			selected = ` selected`
		}
		label := i18n.Tr(r, "admin.logs."+file.Type)
		if label == "admin.logs."+file.Type {
			label = file.Type
		}
		content += fmt.Sprintf(`<option value="%s"%s>%s</option>`, template.HTMLEscapeString(file.Type), selected, template.HTMLEscapeString(label))
	}
	content += `</select></label><label>` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.lines_label")) + `<select name="limit">`
	for _, option := range []int{25, 50, 100} {
		selected := ""
		if option == limit {
			selected = ` selected`
		}
		limitLabel := i18n.Tr(r, "admin.logs.last_100")
		switch option {
		case 25:
			limitLabel = i18n.Tr(r, "admin.logs.last_25")
		case 50:
			limitLabel = i18n.Tr(r, "admin.logs.last_50")
		}
		content += fmt.Sprintf(`<option value="%d"%s>%s</option>`, option, selected, template.HTMLEscapeString(limitLabel))
	}
	refreshURL := logPageRefreshURL(r, kind, limit, !refreshOn)
	refreshLabel := "auto_refresh_on"
	if !refreshOn {
		refreshLabel = "auto_refresh_off"
	}
	sinceValue := strings.TrimSpace(r.URL.Query().Get("since"))
	untilValue := strings.TrimSpace(r.URL.Query().Get("until"))
	content += fmt.Sprintf(`</select></label><label>%s <input type="search" name="q" maxlength="200" value="%s"></label><label>%s <input type="text" name="since" maxlength="35" inputmode="text" value="%s"></label><label>%s <input type="text" name="until" maxlength="35" inputmode="text" value="%s"></label><button type="submit">%s</button></form><p><a href="%s">%s</a> · %s`,
		template.HTMLEscapeString(i18n.Tr(r, "common.search")), template.HTMLEscapeString(filter.Query), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_since")), template.HTMLEscapeString(sinceValue), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_until")), template.HTMLEscapeString(untilValue), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.apply")), template.HTMLEscapeString(refreshURL), template.HTMLEscapeString(i18n.Tr(r, "admin.logs."+refreshLabel)), template.HTMLEscapeString(i18n.Trf(r, "admin.logs.showing_recent_lines", "count", commonformat.Count(lang, int64(limit)))))
	if truncated {
		content += ` ` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.truncated_notice"))
	}
	content += fmt.Sprintf(`</p><p><a href="%s/logs/%s/download">%s</a></p><pre tabindex="0" class="admin-log-entries">%s</pre><nav aria-label="%s">%s</nav>`,
		template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(kind), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.download_complete")), lines.String(), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.pages_label")), pager.String())
	content += fmt.Sprintf(`<div class="log-export-controls" aria-labelledby="log-export-title"><h3 id="log-export-title">%s</h3><p id="log-export-help">%s</p><form method="get" action="%s/logs/%s/export"><fieldset><legend>%s</legend><label for="log-export-format">%s</label><select id="log-export-format" name="format"><option value="text">%s</option><option value="json">%s</option>`,
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_filtered")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_help")),
		template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(kind),
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_filtered")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_format")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_text")), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_json")))
	if kind == "security" && h.cfg != nil && h.cfg.Logs.Security.Type == "cef" {
		content += `<option value="cef">` + template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_cef")) + `</option>`
	}
	content += fmt.Sprintf(`</select><label for="log-export-since">%s</label><input id="log-export-since" name="since" type="text" maxlength="35" inputmode="text" aria-describedby="log-export-help"><label for="log-export-until">%s</label><input id="log-export-until" name="until" type="text" maxlength="35" inputmode="text" aria-describedby="log-export-help"><label for="log-export-query">%s</label><input id="log-export-query" name="q" type="search" maxlength="200"><label for="log-export-limit">%s</label><input id="log-export-limit" name="limit" type="number" min="1" max="100000" value="100000"><div class="form-actions"><button class="btn" type="submit">%s</button></div></fieldset></form></div>`,
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_since")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_until")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_query")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_limit")),
		template.HTMLEscapeString(i18n.Tr(r, "admin.logs.export_filtered")))
	if kind != "audit" {
		content += fmt.Sprintf(`<form method="post" action="%s/logs/%s/clear"><input type="hidden" name="csrf_token" value="%s"><label>%s <input name="confirm" autocomplete="off" required></label><button type="submit">%s</button></form>`,
			template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(kind), template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.confirm_clear")), template.HTMLEscapeString(i18n.Tr(r, "admin.logs.clear_logs")))
	}
	content += `</section>`
	h.adminLayoutWithMetaRefresh(w, r, name, "/logs", template.HTML(content), "", "", refreshOn)
}

func logPageQuery(r *http.Request, kind string, page, limit int) string {
	q := r.URL.Query()
	q.Del("type")
	q.Del("auto_refresh")
	q.Del("refresh")
	q.Set("page", strconv.Itoa(page))
	q.Set("limit", strconv.Itoa(limit))
	if kind != "" {
		q.Set("type", kind)
	}
	return "?" + q.Encode()
}

func logPageRefreshURL(r *http.Request, kind string, limit int, enabled bool) string {
	query := r.URL.Query()
	query.Del("type")
	query.Del("auto_refresh")
	query.Set("page", "1")
	query.Set("limit", strconv.Itoa(limit))
	if kind != "" {
		query.Set("type", kind)
	}
	if enabled {
		query.Set("refresh", "30")
	} else {
		query.Del("refresh")
	}
	return r.URL.Path + "?" + query.Encode()
}

func (h *AdminHandler) AdminLogTruncate(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	kind := chi.URLParam(r, "type")
	if kind == "audit" {
		http.Error(w, i18n.Tr(r, "admin.logs.audit_not_clearable"), http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil || len(r.PostForm["confirm"]) != 1 || r.PostForm.Get("confirm") != "CLEAR" {
		http.Error(w, i18n.Tr(r, "admin_config.invalid_request"), http.StatusBadRequest)
		return
	}
	path, ok := h.logPath(kind)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := truncateAdminLog(path); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	h.recordAudit(r, nil, "admin.log.truncated", "logs/"+kind, "")
	http.Redirect(w, r, h.basePath()+"/logs/"+kind+"?truncated=1", http.StatusSeeOther)
}

func truncateAdminLog(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return os.ErrInvalid
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	openedInfo, err := f.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		return os.ErrInvalid
	}
	return f.Truncate(0)
}

func (h *AdminHandler) APIAdminLogFiles(w http.ResponseWriter, r *http.Request) {
	files, err := h.logFiles()
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.Tr(r, "errors.server_error"))
		return
	}
	jsonAdminOK(w, map[string]any{"logs": files})
}

func (h *AdminHandler) APIAdminLogEntries(w http.ResponseWriter, r *http.Request) {
	kind := chi.URLParam(r, "type")
	limit, filter, cursor, err := parseAdminLogAPIQuery(r.URL.Query())
	if err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Tr(r, "errors.bad_request"))
		return
	}
	entries, nextCursor, err := h.readLogCursorPage(kind, limit, filter, cursor)
	if errors.Is(err, errInvalidAdminLogCursor) {
		jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "errors.not_found"))
		} else {
			jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.Tr(r, "errors.server_error"))
		}
		return
	}
	var next any
	if nextCursor != "" {
		next = nextCursor
	}
	jsonAdminOK(w, map[string]any{"entries": entries, "next_cursor": next})
}

func (h *AdminHandler) APIAdminLogDownload(w http.ResponseWriter, r *http.Request) {
	kind := chi.URLParam(r, "type")
	path, ok := h.logPath(kind)
	if !ok {
		http.NotFound(w, r)
		return
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()
	openedInfo, err := f.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, filepath.Base(path), info.ModTime(), f)
}

func (h *AdminHandler) APIAdminLogTruncate(w http.ResponseWriter, r *http.Request) {
	kind := chi.URLParam(r, "type")
	if kind == "audit" {
		jsonAdminErr(w, http.StatusForbidden, "FORBIDDEN", i18n.Tr(r, "errors.forbidden"))
		return
	}
	path, ok := h.logPath(kind)
	if !ok {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "errors.not_found"))
		return
	}
	if err := truncateAdminLog(path); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, nil, "admin.log.truncated", "logs/"+kind, "")
	jsonAdminOK(w, map[string]any{"truncated": true, "type": kind})
}

func (h *AdminHandler) APIAdminLogRoutes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if chi.URLParam(r, "type") == "" {
			h.APIAdminLogFiles(w, r)
			return
		}
		h.APIAdminLogEntries(w, r)
	case http.MethodDelete:
		h.APIAdminLogTruncate(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
