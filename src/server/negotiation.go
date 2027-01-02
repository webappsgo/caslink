package server

import (
	"bytes"
	"encoding/json"
	"errors"
	stdhtml "html"
	"net/http"
	"strconv"
	"strings"

	htmlnode "golang.org/x/net/html"

	"github.com/webappsgo/caslink/src/common/httputil"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/routecontract"
)

type negotiationResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
	writer http.ResponseWriter
	stream bool
}

type textRepresentationContextKey struct{}

type frontendNotAcceptableContextKey struct{}

type binaryTextNotFoundContextKey struct{}

const negotiationBodyLimit = 8 << 20

func newNegotiationResponse(writer http.ResponseWriter) *negotiationResponse {
	return &negotiationResponse{header: make(http.Header), writer: writer}
}

func (w *negotiationResponse) Header() http.Header { return w.header }

func (w *negotiationResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
		if w.stream {
			w.writer.WriteHeader(status)
		}
	}
}

func (w *negotiationResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.header.Get("Content-Type") == "" && w.body.Len() == 0 && !w.stream {
		w.header.Set("Content-Type", http.DetectContentType(body))
	}
	if w.stream {
		return w.writer.Write(body)
	}
	if w.body.Len()+len(body) > negotiationBodyLimit {
		w.stream = true
		for key, values := range w.header {
			w.writer.Header()[key] = append([]string(nil), values...)
		}
		w.writer.WriteHeader(w.status)
		if _, err := w.writer.Write(w.body.Bytes()); err != nil {
			return 0, err
		}
		w.body.Reset()
		return w.writer.Write(body)
	}
	return w.body.Write(body)
}

// ContentNegotiationMiddleware renders API JSON and frontend HTML as plain
// text when requested by an HTTP tool or an explicit text/plain preference.
func ContentNegotiationMiddleware(apiBasePath string) func(http.Handler) http.Handler {
	return contentNegotiationMiddleware(apiBasePath, "")
}

func contentNegotiationMiddleware(apiBasePath, adminPath string, registries ...*routecontract.Registry) func(http.Handler) http.Handler {
	var registry *routecontract.Registry
	if len(registries) > 0 {
		registry = registries[0]
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			api := isAPIRequestPath(r.URL.Path, apiBasePath)
			adminPage := !api && isServerAdminPage(r.URL.Path, adminPath)
			textBrowser := httputil.IsTextBrowser(r)
			textResponse := !adminPage && (shouldRenderText(r, api) || isTextRepresentationRequest(r))
			noJSResponse := !api && !textResponse && textBrowser &&
				!httputil.AcceptsMediaType(r.Header.Get("Accept"), "application/json") &&
				!httputil.AcceptsMediaType(r.Header.Get("Accept"), "text/plain")
			if (!textResponse || r.Method != http.MethodGet && r.Method != http.MethodHead) && !noJSResponse || r.Header.Get("Upgrade") != "" ||
				strings.Contains(r.URL.Path, "/mcp") || strings.Contains(r.URL.Path, "/static/") || strings.Contains(r.URL.Path, "/assets/") {
				next.ServeHTTP(w, r)
				return
			}
			captured := newNegotiationResponse(w)
			next.ServeHTTP(captured, r)
			if captured.stream {
				return
			}
			contentType := strings.ToLower(captured.header.Get("Content-Type"))
			body := captured.body.Bytes()
			if isTextRepresentationRequest(r) && captured.status < http.StatusBadRequest && isBinaryRepresentation(contentType, captured.header.Get("Content-Disposition")) {
				captured.status = http.StatusNotFound
				captured.header.Set("Content-Type", "application/json; charset=utf-8")
				body = []byte("{\"ok\": false, \"error\": \"NOT_FOUND\", \"message\": \"Resource not found\"}\n")
				contentType = "application/json; charset=utf-8"
			}
			if api && strings.Contains(contentType, "application/json") && textResponse {
				var route routecontract.Route
				if registry != nil {
					route, _ = registry.RouteForRequest(r.Method, r.URL.Path)
				}
				status := captured.status
				if status == 0 {
					status = http.StatusOK
				}
				if text, ok := serializeAPIText(body, status, route); ok {
					body = []byte(text)
					if status != http.StatusNoContent && status != http.StatusNotModified {
						captured.header.Set("Content-Type", "text/plain; charset=utf-8")
					}
				}
			} else if noJSResponse && strings.Contains(contentType, "text/html") {
				if noJS, ok := renderNoJSHTML(body); ok {
					body = noJS
				}
			} else if !api && textResponse && strings.Contains(contentType, "text/html") {
				if text, ok := htmlAsText(body); ok {
					body = []byte(text)
					captured.header.Set("Content-Type", "text/plain; charset=utf-8")
				}
			}
			for key, values := range captured.header {
				w.Header()[key] = append([]string(nil), values...)
			}
			w.Header().Del("Content-Length")
			addVary(w.Header(), "Accept")
			addVary(w.Header(), "User-Agent")
			if captured.status == 0 {
				captured.status = http.StatusOK
			}
			w.WriteHeader(captured.status)
			if r.Method != http.MethodHead {
				_, _ = w.Write(body)
			}
		})
	}
}

func frontendJSONRequested(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	if httputil.AcceptsMediaType(accept, "application/json") {
		return true
	}
	if httputil.AcceptsMediaType(accept, "text/html") || httputil.AcceptsMediaType(accept, "text/plain") {
		return false
	}
	return httputil.IsOurCLIClient(r)
}

func shouldDispatchFrontendJSON(r *http.Request, apiBasePath, adminPath string) bool {
	return apiBasePath != "" && !isAPIRequestPath(r.URL.Path, apiBasePath) &&
		!isServerAdminPage(r.URL.Path, adminPath) && frontendJSONRequested(r)
}

func frontendAPIPath(path, apiBasePath string) string {
	base := strings.TrimRight(apiBasePath, "/")
	switch path {
	case "/healthz":
		return base + "/server/healthz"
	case "/server/docs/swagger":
		return base + "/server/swagger"
	case "/server/docs/graphql":
		return base + "/server/graphql"
	case "/":
		return base
	default:
		return base + path
	}
}

func declaredFrontendAPIPath(route routecontract.Route, fallbackPath, apiBasePath string) (string, string) {
	if route.PairedAPI != "" {
		pair := strings.TrimSpace(strings.Split(route.PairedAPI, ";")[0])
		parts := strings.Fields(pair)
		if len(parts) == 2 && strings.HasPrefix(parts[1], "/api/") {
			return strings.ToUpper(parts[0]), parts[1]
		}
	}
	return "", frontendAPIPath(fallbackPath, apiBasePath)
}

func writeNotAcceptable(w http.ResponseWriter, head bool) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotAcceptable)
	if !head {
		_ = jsonutil.Write(w, map[string]any{"ok": false, "error": "NOT_ACCEPTABLE", "message": "This page does not have a JSON representation"})
	}
}

func writeBinaryTextNotFound(w http.ResponseWriter, head bool) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if !head {
		_ = jsonutil.Write(w, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "Resource not found"})
	}
}

func isServerAdminPage(path, adminPath string) bool {
	if adminPath == "" {
		return false
	}
	adminPrefix := "/server/" + adminPath
	return path == adminPrefix || strings.HasPrefix(path, adminPrefix+"/") ||
		strings.Contains(path, "/server/"+adminPath+"/")
}

func renderNoJSHTML(body []byte) ([]byte, bool) {
	doc, err := htmlnode.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, false
	}
	var strip func(*htmlnode.Node)
	strip = func(parent *htmlnode.Node) {
		for child := parent.FirstChild; child != nil; {
			next := child.NextSibling
			remove := child.Type == htmlnode.ElementNode && (child.Data == "script" || child.Data == "noscript")
			if !remove && child.Type == htmlnode.ElementNode {
				if child.Data == "link" && (strings.EqualFold(nodeAttribute(child, "as"), "script") || strings.EqualFold(nodeAttribute(child, "rel"), "modulepreload")) {
					remove = true
				}
				filtered := child.Attr[:0]
				for _, attr := range child.Attr {
					key := strings.ToLower(attr.Key)
					value := strings.TrimSpace(strings.ToLower(attr.Val))
					if strings.HasPrefix(key, "on") || (key == "href" || key == "src" || key == "action" || key == "formaction") && strings.HasPrefix(value, "javascript:") {
						continue
					}
					filtered = append(filtered, attr)
				}
				child.Attr = filtered
				if child.Data == "button" && strings.EqualFold(nodeAttribute(child, "type"), "button") {
					remove = true
				}
				if child.Data == "input" && strings.EqualFold(nodeAttribute(child, "type"), "button") {
					remove = true
				}
			}
			if remove {
				parent.RemoveChild(child)
			} else {
				strip(child)
			}
			child = next
		}
	}
	strip(doc)
	var out bytes.Buffer
	if err := htmlnode.Render(&out, doc); err != nil {
		return nil, false
	}
	return append(bytes.TrimRight(out.Bytes(), "\r\n"), '\n'), true
}

func isAPIRequestPath(path, apiBasePath string) bool {
	base := strings.TrimRight(apiBasePath, "/")
	return base != "" && (path == base || strings.HasPrefix(path, base+"/")) ||
		path == "/api" || strings.HasPrefix(path, "/api/") || strings.Contains(path, "/api/")
}

func shouldRenderText(r *http.Request, api bool) bool {
	accept := r.Header.Get("Accept")
	jsonRequested := httputil.AcceptsMediaType(accept, "application/json")
	htmlRequested := httputil.AcceptsMediaType(accept, "text/html")
	textRequested := httputil.AcceptsMediaType(accept, "text/plain")
	if api {
		if strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), ".txt") {
			return true
		}
		if jsonRequested {
			return false
		}
		return textRequested || httputil.IsTextBrowser(r) || httputil.IsNonInteractiveClient(r)
	}
	if jsonRequested || htmlRequested {
		return false
	}
	return textRequested || httputil.IsNonInteractiveClient(r)
}

func isTextRepresentationRequest(r *http.Request) bool {
	requested, _ := r.Context().Value(textRepresentationContextKey{}).(bool)
	return requested
}

func isBinaryRepresentation(contentType, disposition string) bool {
	if strings.HasPrefix(contentType, "image/") || strings.HasPrefix(contentType, "audio/") || strings.HasPrefix(contentType, "video/") {
		return true
	}
	if contentType == "application/octet-stream" || contentType == "application/pdf" || contentType == "application/zip" {
		return true
	}
	return strings.Contains(strings.ToLower(disposition), "attachment")
}

func jsonAsText(body []byte) (string, bool) {
	return serializeAPIText(body, http.StatusOK, routecontract.Route{Method: http.MethodGet})
}

type orderedJSONField struct {
	name  string
	value any
}

type orderedJSONObject []orderedJSONField

func serializeAPIText(body []byte, status int, route routecontract.Route) (string, bool) {
	if status == http.StatusNoContent || status == http.StatusNotModified {
		return "", true
	}
	if route.Binary != "" && status < http.StatusBadRequest {
		return "", false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	value, err := decodeOrderedJSON(decoder)
	if err != nil {
		return "", false
	}
	envelope, _ := value.(orderedJSONObject)
	if status >= http.StatusBadRequest {
		code := orderedString(field(envelope, "error"))
		message := orderedString(field(envelope, "message"))
		if code == "" {
			code = http.StatusText(status)
		}
		if message == "" {
			message = code
		}
		return "ERROR: " + code + ": " + message + "\n", true
	}
	data := field(envelope, "data")
	message := route.Message
	if responseMessage := orderedString(field(envelope, "message")); responseMessage != "" {
		message = responseMessage
	}
	if message == "" {
		message = defaultTextMessage(route.Method, status)
	}
	if route.Primary != "" {
		if primary := field(data, route.Primary); primary != nil {
			return textScalar(primary) + "\n", true
		}
	}
	var out strings.Builder
	switch result := data.(type) {
	case []any:
		fmtTextItemCount(&out, len(result))
		for index, item := range result {
			if index > 0 {
				out.WriteByte('\n')
			}
			if object, ok := item.(orderedJSONObject); ok {
				writeOrderedFields(&out, object, "")
			} else {
				out.WriteString(textScalar(item) + "\n")
			}
		}
	case orderedJSONObject:
		out.WriteString("OK: " + message + "\n")
		writeOrderedFields(&out, result, "")
	case nil:
		out.WriteString("OK: " + message + "\n")
	default:
		out.WriteString("OK: " + message + "\n")
	}
	return strings.TrimRight(out.String(), "\n") + "\n", true
}

func decodeOrderedJSON(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			object := make(orderedJSONObject, 0)
			for decoder.More() {
				keyToken, tokenErr := decoder.Token()
				if tokenErr != nil {
					return nil, tokenErr
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errors.New("JSON object key is not a string")
				}
				child, childErr := decodeOrderedJSON(decoder)
				if childErr != nil {
					return nil, childErr
				}
				object = append(object, orderedJSONField{name: key, value: child})
			}
			_, err = decoder.Token()
			return object, err
		case '[':
			list := make([]any, 0)
			for decoder.More() {
				child, childErr := decodeOrderedJSON(decoder)
				if childErr != nil {
					return nil, childErr
				}
				list = append(list, child)
			}
			_, err = decoder.Token()
			return list, err
		}
	}
	return token, nil
}

func field(value any, name string) any {
	object, ok := value.(orderedJSONObject)
	if !ok {
		return nil
	}
	for _, item := range object {
		if item.name == name {
			return item.value
		}
	}
	return nil
}

func orderedString(value any) string {
	text, _ := value.(string)
	return text
}

func defaultTextMessage(method string, status int) string {
	switch strings.ToUpper(method) {
	case http.MethodGet:
		return "Retrieved successfully"
	case http.MethodPost:
		if status == http.StatusCreated {
			return "Created successfully"
		}
		return "OK"
	case http.MethodPut, http.MethodPatch:
		return "Updated successfully"
	case http.MethodDelete:
		return "Deleted successfully"
	default:
		return "OK"
	}
}

func fmtTextItemCount(out *strings.Builder, count int) {
	itemWord := "items"
	if count == 1 {
		itemWord = "item"
	}
	out.WriteString("OK: " + strconv.Itoa(count) + " " + itemWord + " found\n")
}

func writeOrderedFields(out *strings.Builder, object orderedJSONObject, prefix string) {
	for _, item := range object {
		name := item.name
		if prefix != "" {
			name = prefix + "." + name
		}
		if nested, ok := item.value.(orderedJSONObject); ok {
			writeOrderedFields(out, nested, name)
			continue
		}
		if list, ok := item.value.([]any); ok {
			values := make([]string, 0, len(list))
			for _, value := range list {
				values = append(values, textScalar(value))
			}
			out.WriteString(name + ": " + strings.Join(values, ", ") + "\n")
			continue
		}
		out.WriteString(name + ": " + textScalar(item.value) + "\n")
	}
}

func textScalar(value any) string {
	if value == nil {
		return "null"
	}
	if text, ok := value.(string); ok {
		return text
	}
	if ordered, ok := value.(orderedJSONObject); ok {
		var out strings.Builder
		writeOrderedFields(&out, ordered, "")
		return strings.TrimRight(out.String(), "\n")
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func htmlAsText(body []byte) (string, bool) {
	text, ok := HTML2TextConverter(string(body), 80), true
	return text, ok
}

func HTML2TextConverter(source string, width int) string {
	if width < 20 {
		width = 80
	}
	doc, err := htmlnode.Parse(strings.NewReader(source))
	if err != nil {
		return wrapText(stripHTMLTags(source), width)
	}
	var out strings.Builder
	var render func(*htmlnode.Node)
	render = func(node *htmlnode.Node) {
		if node.Type == htmlnode.ElementNode {
			switch node.Data {
			case "script", "style", "noscript", "svg", "form", "button", "input", "textarea", "select":
				return
			case "h1":
				title := strings.ToUpper(strings.TrimSpace(inlineText(node)))
				line := strings.Repeat("═", width)
				out.WriteString(line + "\n" + centerText(title, width) + "\n" + line + "\n\n")
				return
			case "h2":
				out.WriteString("─── " + strings.TrimSpace(inlineText(node)) + " ───\n\n")
				return
			case "h3":
				out.WriteString("► " + strings.TrimSpace(inlineText(node)) + "\n\n")
				return
			case "p":
				out.WriteString(wrapText(strings.TrimSpace(inlineText(node)), width) + "\n")
				return
			case "ul", "ol":
				index := 0
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					if child.Type != htmlnode.ElementNode || child.Data != "li" {
						continue
					}
					index++
					marker := "• "
					if node.Data == "ol" {
						marker = strconv.Itoa(index) + ". "
					}
					out.WriteString(wrapText(strings.TrimSpace(inlineText(child)), width, "  "+marker))
				}
				out.WriteByte('\n')
				return
			case "table":
				if table := tableText(node, width); table != "" {
					out.WriteString(table + "\n")
				}
				return
			case "pre":
				for _, line := range strings.Split(strings.TrimRight(inlineText(node), "\n"), "\n") {
					out.WriteString("    " + line + "\n")
				}
				out.WriteByte('\n')
				return
			case "blockquote":
				for _, line := range strings.Split(wrapText(strings.TrimSpace(inlineText(node)), width-2), "\n") {
					if line != "" {
						out.WriteString("│ " + line + "\n")
					}
				}
				out.WriteByte('\n')
				return
			case "hr":
				out.WriteString(strings.Repeat("─", width) + "\n\n")
				return
			case "br":
				out.WriteByte('\n')
				return
			case "a", "strong", "b", "em", "i", "code":
				out.WriteString(inlineText(node))
				return
			}
		}
		if node.Type == htmlnode.TextNode {
			text := strings.Join(strings.Fields(stdhtml.UnescapeString(node.Data)), " ")
			if text != "" {
				if out.Len() > 0 && !strings.HasSuffix(out.String(), " ") && !strings.HasSuffix(out.String(), "\n") {
					out.WriteByte(' ')
				}
				out.WriteString(text)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			render(child)
		}
		if node.Type == htmlnode.ElementNode && isTextBlock(node.Data) && out.Len() > 0 && !strings.HasSuffix(out.String(), "\n\n") {
			out.WriteByte('\n')
		}
	}
	for child := doc.FirstChild; child != nil; child = child.NextSibling {
		render(child)
	}
	return strings.TrimRight(out.String(), "\n") + "\n"
}

func inlineText(node *htmlnode.Node) string {
	var out strings.Builder
	var walk func(*htmlnode.Node)
	walk = func(current *htmlnode.Node) {
		if current.Type == htmlnode.ElementNode {
			switch current.Data {
			case "script", "style", "noscript", "svg", "form", "button", "input", "textarea", "select":
				return
			case "br":
				out.WriteByte(' ')
				return
			case "strong", "b":
				out.WriteByte('*')
			case "em", "i":
				out.WriteByte('_')
			case "code":
				out.WriteByte('`')
			}
		}
		if current.Type == htmlnode.TextNode {
			out.WriteString(stdhtml.UnescapeString(current.Data))
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
		if current.Type == htmlnode.ElementNode {
			switch current.Data {
			case "a":
				if href := nodeAttribute(current, "href"); href != "" {
					out.WriteString(" [" + href + "]")
				}
			case "strong", "b":
				out.WriteByte('*')
			case "em", "i":
				out.WriteByte('_')
			case "code":
				out.WriteByte('`')
			}
		}
	}
	walk(node)
	return strings.Join(strings.Fields(out.String()), " ")
}

func tableText(table *htmlnode.Node, width int) string {
	rows := make([][]string, 0)
	var collect func(*htmlnode.Node)
	collect = func(node *htmlnode.Node) {
		if node.Type == htmlnode.ElementNode && node.Data == "tr" {
			row := make([]string, 0)
			for cell := node.FirstChild; cell != nil; cell = cell.NextSibling {
				if cell.Type == htmlnode.ElementNode && (cell.Data == "td" || cell.Data == "th") {
					row = append(row, strings.TrimSpace(inlineText(cell)))
				}
			}
			if len(row) > 0 {
				rows = append(rows, row)
			}
			return
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collect(child)
		}
	}
	collect(table)
	if len(rows) == 0 {
		return ""
	}
	columns := 0
	for _, row := range rows {
		if len(row) > columns {
			columns = len(row)
		}
	}
	cellWidth := (width - 3*columns - 1) / columns
	if cellWidth < 1 {
		cellWidth = 1
	}
	widths := make([]int, columns)
	for col := range widths {
		widths[col] = 1
		for _, row := range rows {
			if col < len(row) && len([]rune(row[col])) > widths[col] {
				widths[col] = len([]rune(row[col]))
			}
		}
		if widths[col] > cellWidth {
			widths[col] = cellWidth
		}
	}
	border := func(left, join, right string) string {
		var line strings.Builder
		line.WriteString(left)
		for col, colWidth := range widths {
			line.WriteString(strings.Repeat("─", colWidth+2))
			if col < len(widths)-1 {
				line.WriteString(join)
			}
		}
		line.WriteString(right)
		return line.String()
	}
	var out strings.Builder
	out.WriteString(border("┌", "┬", "┐") + "\n")
	for rowIndex, row := range rows {
		out.WriteString("│")
		for col, colWidth := range widths {
			value := ""
			if col < len(row) {
				value = truncateRunes(row[col], colWidth)
			}
			out.WriteString(" " + value + strings.Repeat(" ", colWidth-len([]rune(value))+1) + "│")
		}
		out.WriteByte('\n')
		if rowIndex == 0 && len(rows) > 1 {
			out.WriteString(border("├", "┼", "┤") + "\n")
		}
	}
	out.WriteString(border("└", "┴", "┘"))
	return out.String()
}

func truncateRunes(value string, width int) string {
	runes := []rune(value)
	if len(runes) <= width {
		return value
	}
	if width <= 1 {
		return string(runes[:width])
	}
	return string(runes[:width-1]) + "…"
}

func centerText(value string, width int) string {
	length := len([]rune(value))
	if length >= width {
		return truncateRunes(value, width)
	}
	left := (width - length) / 2
	return strings.Repeat(" ", left) + value + strings.Repeat(" ", width-length-left)
}

func isTextBlock(name string) bool {
	switch name {
	case "div", "section", "article", "main", "header", "footer", "nav", "body", "html", "li":
		return true
	default:
		return false
	}
}

func stripHTMLTags(value string) string {
	var out strings.Builder
	inside := false
	for _, r := range value {
		switch r {
		case '<':
			inside = true
		case '>':
			inside = false
		default:
			if !inside {
				out.WriteRune(r)
			}
		}
	}
	return out.String()
}

func nodeAttribute(node *htmlnode.Node, key string) string {
	for _, attribute := range node.Attr {
		if attribute.Key == key {
			return attribute.Val
		}
	}
	return ""
}

func addVary(header http.Header, value string) {
	values := header.Values("Vary")
	for _, existing := range values {
		for _, item := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(item), value) {
				return
			}
		}
	}
	values = append(values, value)
	header.Set("Vary", strings.Join(values, ", "))
}

func wrapText(value string, width int, prefixes ...string) string {
	var out strings.Builder
	prefix := ""
	if len(prefixes) > 0 {
		prefix = prefixes[0]
	}
	column := 0
	for _, word := range strings.Fields(value) {
		if column == 0 {
			out.WriteString(prefix)
			column = len([]rune(prefix))
		}
		if column > len([]rune(prefix)) && column+1+len([]rune(word)) > width {
			out.WriteString("\n" + strings.Repeat(" ", len([]rune(prefix))))
			column = len([]rune(prefix))
		} else if column > len([]rune(prefix)) {
			out.WriteByte(' ')
			column++
		}
		out.WriteString(word)
		column += len([]rune(word))
	}
	if out.Len() != 0 {
		out.WriteByte('\n')
	}
	return out.String()
}
