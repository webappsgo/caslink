package handler

import (
	"bufio"
	"bytes"
	"container/heap"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
)

const adminLogExportMaxBytes = 100 << 20

type logExportFilter struct {
	format   string
	query    string
	since    time.Time
	until    time.Time
	hasSince bool
	hasUntil bool
	limit    int
}

type fail2banFile struct {
	File      string `json:"file"`
	InstallTo string `json:"install_to"`
	Content   string `json:"content"`
}

func (h *AdminHandler) AdminLogFail2banPage(w http.ResponseWriter, r *http.Request) {
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	unavailable := h.cfg == nil || h.cfg.Logs.Security.Type != "fail2ban"
	if unavailable {
		w.WriteHeader(http.StatusConflict)
	}
	var page struct {
		adminPageData
		Unavailable bool
		InstallLine string
		Filter      fail2banFile
		Jail        fail2banFile
	}
	page.adminPageData = h.adminTemplateData(r, admin, i18n.Tr(r, "admin.logs.fail2ban.title"), "logs")
	page.Unavailable = unavailable
	page.InstallLine = i18n.Tr(r, "admin.logs.fail2ban.install_instruction")
	if !unavailable {
		securityPath, _ := h.logPath("security")
		files := generatedFail2banFiles(securityPath)
		page.Filter, page.Jail = files["filter"], files["jail"]
	}
	fragment, err := h.renderer.RenderContent("template/admin/fail2ban.tmpl", page)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	layout := h.adminTemplateData(r, admin, i18n.Tr(r, "admin.logs.fail2ban.title"), "logs")
	layout.Content = applyAdminBreadcrumb(conformAdminContent(fragment, r, i18n.Tr(r, "admin.logs.fail2ban.title"), "", ""), layout.Breadcrumb, layout.Lang)
	h.renderer.Render(w, "template/admin/generic.tmpl", layout)
}

func (h *AdminHandler) APIAdminLogExport(w http.ResponseWriter, r *http.Request) {
	kind := chi.URLParam(r, "type")
	path, ok := h.logPath(kind)
	if !ok {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "Log type was not found.")
		return
	}
	cefAllowed := kind == "security" && h.cfg != nil && h.cfg.Logs.Security.Type == "cef"
	filter, err := parseLogExportFilter(r, kind, cefAllowed)
	if err != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	if err := h.streamLogExport(w, r, path, kind, filter); err != nil {
		if errors.Is(err, errLogExportResponseStarted) {
			return
		}
		if err == errLogExportTooLarge {
			jsonAdminErr(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "The filtered export exceeds 100 MiB; narrow the filters.")
			return
		}
		if errorsIsNotExist(err) {
			jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "Log type was not found.")
			return
		}
		jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The log export could not be read.")
	}
}

func (h *AdminHandler) AdminLogExport(w http.ResponseWriter, r *http.Request) {
	h.APIAdminLogExport(w, r)
}

var errLogExportTooLarge = fmt.Errorf("filtered log export exceeds the configured limit")
var errLogExportResponseStarted = fmt.Errorf("log export response already started")

func parseLogExportFilter(r *http.Request, kind string, cefAllowed bool) (logExportFilter, error) {
	query := r.URL.Query()
	allowed := map[string]bool{"format": true, "since": true, "until": true, "q": true, "limit": true}
	for key := range query {
		if !allowed[key] {
			return logExportFilter{}, fmt.Errorf("unknown query parameter %q", key)
		}
	}
	filter := logExportFilter{format: query.Get("format"), query: query.Get("q"), limit: 100000}
	if filter.format == "" {
		filter.format = "text"
	}
	formatValid := filter.format == "json" || filter.format == "text"
	if filter.format == "cef" && kind == "security" && cefAllowed {
		formatValid = true
	}
	if !formatValid {
		return logExportFilter{}, fmt.Errorf("format is not supported for this log type")
	}
	if value := query.Get("limit"); value != "" {
		limit, err := strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 100000 {
			return logExportFilter{}, fmt.Errorf("limit must be between 1 and 100000")
		}
		filter.limit = limit
	}
	for name, destination := range map[string]*time.Time{"since": &filter.since, "until": &filter.until} {
		value := query.Get(name)
		if value == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, value)
		_, offset := parsed.Zone()
		if err != nil || offset != 0 {
			return logExportFilter{}, fmt.Errorf("%s must be a UTC RFC 3339 timestamp", name)
		}
		*destination = parsed.UTC()
		if name == "since" {
			filter.hasSince = true
		} else {
			filter.hasUntil = true
		}
	}
	if filter.hasSince && filter.hasUntil && !filter.since.Before(filter.until) {
		return logExportFilter{}, fmt.Errorf("since must be earlier than until")
	}
	return filter, nil
}

func (h *AdminHandler) streamLogExport(w http.ResponseWriter, r *http.Request, path, kind string, filter logExportFilter) (resultErr error) {
	responseStarted := false
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return os.ErrNotExist
	}
	input, err := safeOpenLog(path, info)
	if err != nil {
		return err
	}
	defer func() {
		resultErr = errors.Join(resultErr, input.Close())
	}()
	tempRoot, err := paths.GetProjectTempRoot()
	if err != nil {
		return fmt.Errorf("resolve project temporary directory: %w", err)
	}
	runsDir := filepath.Join(tempRoot, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(runsDir, 0o700); err != nil {
		return err
	}
	workDir, err := os.MkdirTemp(runsDir, "caslink-log-export-")
	if err != nil {
		return err
	}
	if err := os.Chmod(workDir, 0o700); err != nil {
		_ = os.RemoveAll(workDir)
		return err
	}
	defer func() {
		if cleanupErr := os.RemoveAll(workDir); cleanupErr != nil {
			if responseStarted {
				resultErr = errors.Join(resultErr, fmt.Errorf("%w: remove export workspace: %v", errLogExportResponseStarted, cleanupErr))
			} else {
				resultErr = errors.Join(resultErr, fmt.Errorf("remove export workspace: %w", cleanupErr))
			}
		}
	}()
	output, err := os.CreateTemp(workDir, "export-*.tmp")
	if err != nil {
		return err
	}
	if err := output.Chmod(0o600); err != nil {
		_ = output.Close()
		return err
	}
	defer func() {
		if closeErr := output.Close(); closeErr != nil {
			if responseStarted {
				resultErr = errors.Join(resultErr, fmt.Errorf("%w: close export file: %v", errLogExportResponseStarted, closeErr))
			} else {
				resultErr = errors.Join(resultErr, closeErr)
			}
		}
	}()
	// Stage the filtered representation outside the checkout so the server can
	// return a complete 413 response before sending any download bytes.
	var size int64
	var count int
	selected, matched, err := scanExportLines(input, info.Size(), filter)
	if err != nil {
		return err
	}
	for _, entry := range selected {
		encoded, err := renderExportLine(entry.raw, entry.line, kind, filter.format, logKindIsJSON(h.cfg, kind))
		if err != nil {
			return err
		}
		size += int64(len(encoded))
		count++
		if size > adminLogExportMaxBytes {
			return errLogExportTooLarge
		}
		if _, err := output.Write(encoded); err != nil {
			return err
		}
	}
	if _, err := output.Seek(0, io.SeekStart); err != nil {
		return err
	}
	now := time.Now().UTC()
	extension := ".log"
	contentType := "text/plain; charset=utf-8"
	if filter.format == "json" {
		extension = ".ndjson"
		contentType = "application/x-ndjson"
	}
	filename := fmt.Sprintf("caslink-%s-%s%s", kind, now.Format("20060102150405"), extension)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if matched > len(selected) {
		w.Header().Set("X-Export-Truncated", "true")
	}
	w.WriteHeader(http.StatusOK)
	responseStarted = true
	if _, err := io.Copy(w, output); err != nil {
		return fmt.Errorf("%w: %v", errLogExportResponseStarted, err)
	}
	h.recordAudit(r, nil, "log.exported", "logs/"+kind, fmt.Sprintf("format=%s;since=%s;until=%s;q=%s;limit=%d;entries=%d", filter.format, filter.sinceText(), filter.untilText(), filter.query, filter.limit, count))
	return nil
}

func (f logExportFilter) sinceText() string {
	if !f.hasSince {
		return ""
	}
	return f.since.Format(time.RFC3339)
}

func (f logExportFilter) untilText() string {
	if !f.hasUntil {
		return ""
	}
	return f.until.Format(time.RFC3339)
}

type exportEntry struct {
	raw   string
	line  string
	when  time.Time
	order int64
}

type exportEntryHeap []exportEntry

func (entries exportEntryHeap) Len() int { return len(entries) }
func (entries exportEntryHeap) Less(i, j int) bool {
	if entries[i].when.Equal(entries[j].when) {
		return entries[i].order < entries[j].order
	}
	return entries[i].when.Before(entries[j].when)
}
func (entries exportEntryHeap) Swap(i, j int)   { entries[i], entries[j] = entries[j], entries[i] }
func (entries *exportEntryHeap) Push(value any) { *entries = append(*entries, value.(exportEntry)) }
func (entries *exportEntryHeap) Pop() any {
	old := *entries
	last := old[len(old)-1]
	*entries = old[:len(old)-1]
	return last
}

func scanExportLines(file *os.File, snapshotSize int64, filter logExportFilter) ([]exportEntry, int, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, 0, err
	}
	reader := bufio.NewReaderSize(io.LimitReader(file, snapshotSize), 64*1024)
	needle := filter.query
	selected := make(exportEntryHeap, 0, min(filter.limit, 100000))
	matched := 0
	var order int64
	for {
		raw, readErr := reader.ReadString('\n')
		line := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
		if line != "" || readErr == nil {
			if exportLineMatches(line, needle, filter) {
				matched++
				when, ok := exportLineTime(line)
				if !ok {
					when = time.Time{}
				}
				entry := exportEntry{raw: raw, line: line, when: when, order: order}
				if len(selected) < filter.limit {
					heap.Push(&selected, entry)
				} else if selected[0].when.Before(entry.when) || (selected[0].when.Equal(entry.when) && selected[0].order < entry.order) {
					selected[0] = entry
					heap.Fix(&selected, 0)
				}
			}
			order++
		}
		if readErr == io.EOF {
			sort.Slice(selected, func(i, j int) bool { return selected.Less(i, j) })
			return selected, matched, nil
		}
		if readErr != nil {
			return nil, 0, readErr
		}
	}
}

func exportLineMatches(line, needle string, filter logExportFilter) bool {
	if needle != "" && !strings.Contains(line, needle) {
		return false
	}
	if !filter.hasSince && !filter.hasUntil {
		return true
	}
	when, ok := exportLineTime(line)
	if !ok {
		return false
	}
	if filter.hasSince && when.Before(filter.since) {
		return false
	}
	return !filter.hasUntil || when.Before(filter.until)
}

func exportLineTime(line string) (time.Time, bool) {
	var fields map[string]any
	if json.Unmarshal([]byte(line), &fields) == nil {
		for _, key := range []string{"time", "timestamp", "created_at"} {
			if value, ok := fields[key].(string); ok {
				parsed, err := time.Parse(time.RFC3339Nano, value)
				if err == nil {
					return parsed, true
				}
			}
		}
	}
	words := strings.Fields(line)
	for _, field := range words {
		parsed, err := time.Parse(time.RFC3339Nano, strings.Trim(field, "[]<>"))
		if err == nil {
			return parsed, true
		}
	}
	if left, right := strings.IndexByte(line, '['), strings.IndexByte(line, ']'); left >= 0 && right > left {
		parsed, err := time.Parse("02/Jan/2006:15:04:05 -0700", line[left+1:right])
		if err == nil {
			return parsed, true
		}
	}
	if len(words) >= 2 {
		parsed, err := time.ParseInLocation("2006/01/02 15:04:05", words[0]+" "+words[1], time.UTC)
		if err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

func renderExportLine(raw, line, kind, format string, storedJSON bool) ([]byte, error) {
	switch format {
	case "text":
		return []byte(jsonutil.SanitizeText(raw, "message")), nil
	case "cef":
		return []byte(jsonutil.SanitizeText(raw, "message")), nil
	case "json":
		when, ok := exportLineTime(line)
		if !ok {
			return nil, fmt.Errorf("log entry has no valid timestamp")
		}
		entry := map[string]any{"time": when.UTC().Format(time.RFC3339Nano)}
		if storedJSON {
			if !json.Valid([]byte(line)) {
				return nil, fmt.Errorf("JSON log entry is invalid")
			}
			entry["entry"] = json.RawMessage(line)
		} else {
			entry["line"] = line
		}
		var encoded bytes.Buffer
		if err := jsonutil.Write(&encoded, entry); err != nil {
			return nil, err
		}
		return encoded.Bytes(), nil
	default:
		return nil, fmt.Errorf("unsupported export format")
	}
}

func logKindIsJSON(cfg *config.ServerConfig, kind string) bool {
	if cfg == nil {
		return kind == "audit"
	}
	switch kind {
	case "access":
		return cfg.Logs.Access.Type == "json"
	case "server":
		return cfg.Logs.Server.Type == "json"
	case "error":
		return cfg.Logs.Error.Type == "json"
	case "audit":
		return cfg.Logs.Audit.Format == "ocsf"
	case "security":
		return cfg.Logs.Security.Type == "json"
	case "debug":
		return cfg.Logs.Debug.Format == "json"
	default:
		return false
	}
}

func safeOpenLog(path string, before os.FileInfo) (*os.File, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		_ = f.Close()
		return nil, os.ErrNotExist
	}
	return f, nil
}

func (h *AdminHandler) APIAdminLogFail2ban(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil || h.cfg.Logs.Security.Type != "fail2ban" {
		jsonAdminErr(w, http.StatusConflict, "CONFLICT", "Fail2ban rules require the security log format to be fail2ban.")
		return
	}
	securityPath, _ := h.logPath("security")
	files := generatedFail2banFiles(securityPath)
	for key := range r.URL.Query() {
		if key != "part" {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Only the part query parameter is supported.")
			return
		}
	}
	part := r.URL.Query().Get("part")
	if part == "" {
		jsonAdminOK(w, map[string]fail2banFile{"filter": files["filter"], "jail": files["jail"]})
		return
	}
	file, ok := files[part]
	if !ok {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "part must be filter or jail.")
		return
	}
	writeFail2banDownload(w, file)
}

func (h *AdminHandler) AdminLogFail2banDownload(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil || h.cfg.Logs.Security.Type != "fail2ban" {
		http.Error(w, "Fail2ban rules require the security log format to be fail2ban.", http.StatusConflict)
		return
	}
	securityPath, _ := h.logPath("security")
	files := generatedFail2banFiles(securityPath)
	for key := range r.URL.Query() {
		if key != "part" {
			http.Error(w, "Only the part query parameter is supported.", http.StatusUnprocessableEntity)
			return
		}
	}
	part := r.URL.Query().Get("part")
	file, ok := files[part]
	if !ok {
		http.Error(w, "part must be filter or jail", http.StatusUnprocessableEntity)
		return
	}
	writeFail2banDownload(w, file)
}

func generatedFail2banFiles(securityPath string) map[string]fail2banFile {
	const internalName = "caslink"
	filter := "[Definition]\n" +
		"failregex = ^\\S+ \\[security\\] Failed login attempt from <HOST> for user .*$\n" +
		"            ^\\S+ \\[security\\] Rate limit exceeded from <HOST>$\n\n"
	jail := fmt.Sprintf("[%s]\nenabled  = true\nfilter   = %s\nlogpath  = %s\nmaxretry = 5\n", internalName, internalName, securityPath)
	return map[string]fail2banFile{
		"filter": {File: internalName + ".conf", InstallTo: "/etc/fail2ban/filter.d/", Content: filter},
		"jail":   {File: internalName + ".local", InstallTo: "/etc/fail2ban/jail.d/", Content: jail},
	}
}

func writeFail2banDownload(w http.ResponseWriter, file fail2banFile) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+file.File+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(w, file.Content)
}

func errorsIsNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}
