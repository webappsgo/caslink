package handler

import (
	"html/template"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
	"github.com/webappsgo/caslink/src/server/tmpl"
	"github.com/webappsgo/caslink/src/swagger"
	apktor "github.com/webappsgo/caslink/src/tor"
)

type MCPHelpHandler struct {
	cfg           *config.ServerConfig
	renderer      *tmpl.Renderer
	routes        chi.Routes
	getTorManager func() *apktor.TorManager
	getI2PManager func() *i2psvc.Manager
}

type mcpHelpPageData struct {
	tmpl.Data
	URL         string
	APIURL      string
	RootURL     string
	Protocol    string
	Tools       []map[string]string
	ToolNames   string
	ProjectHTML template.HTML
}

func NewMCPHelpHandler(cfg *config.ServerConfig, renderer *tmpl.Renderer, routes chi.Routes) *MCPHelpHandler {
	return &MCPHelpHandler{cfg: cfg, renderer: renderer, routes: routes}
}

func (h *MCPHelpHandler) SetOverlayManagers(tor func() *apktor.TorManager, i2p func() *i2psvc.Manager) {
	h.getTorManager, h.getI2PManager = tor, i2p
}

func (h *MCPHelpHandler) projectContent(lang string) string {
	if h.cfg != nil {
		if content := strings.TrimSpace(h.cfg.Server.Pages.Help.MCP); content != "" {
			return content
		}
	}
	var content strings.Builder
	content.WriteString(i18n.T(lang, "help.mcp.project_content"))
	content.WriteString("\n\n")
	content.WriteString(i18n.T(lang, "help.mcp.read_tool_reference"))
	content.WriteString("\n\n")
	for _, tool := range h.tools() {
		content.WriteString("- `" + tool["name"] + "` — " + tool["description"] + "\n")
	}
	return strings.TrimSpace(content.String())
}

func (h *MCPHelpHandler) baseURL(r *http.Request) string {
	if h.cfg == nil {
		return ""
	}
	scheme := config.RequestProto(r)
	if h.getTorManager != nil {
		if manager := h.getTorManager(); manager != nil && manager.IsRunning() && requestHostMatches(r, manager.OnionAddress()) {
			return "http://" + strings.TrimSpace(manager.OnionAddress()) + strings.TrimRight(config.NormalizeBaseURL(h.cfg.Server.BaseURL), "/")
		}
	}
	if h.getI2PManager != nil {
		if manager := h.getI2PManager(); manager != nil {
			status := manager.Status()
			if status.State == i2psvc.StateRunning && requestHostMatches(r, status.EepsiteAddress) {
				return "http://" + strings.TrimSpace(status.EepsiteAddress) + strings.TrimRight(config.NormalizeBaseURL(h.cfg.Server.BaseURL), "/")
			}
		}
	}
	host := config.RequestAuthorityConfigured(r, h.cfg, h.cfg.Server.EffectivePortForProto(scheme))
	if host == "" {
		return ""
	}
	return scheme + "://" + host + strings.TrimRight(config.RequestBaseURL(r, h.cfg.Server.BaseURL), "/")
}

func (h *MCPHelpHandler) tools() []map[string]string {
	items := make([]map[string]string, 0)
	apiPath := "/api/v1"
	if h.cfg != nil {
		apiPath = h.cfg.Server.APIBasePath()
	}
	adminPath := "administration"
	if h.cfg != nil {
		adminPath = h.cfg.Server.AdminPath
	}
	for _, op := range swagger.Operations(h.routes, apiPath, adminPath) {
		if op.AdminOnly || op.Method != http.MethodGet {
			continue
		}
		items = append(items, map[string]string{"name": op.ID, "description": op.Description})
	}
	return items
}

func (h *MCPHelpHandler) pageData(r *http.Request) mcpHelpPageData {
	apiPath := "/api/v1"
	if h.cfg != nil {
		apiPath = h.cfg.Server.APIBasePath()
	}
	base := h.baseURL(r)
	lang := i18n.LangFromContext(r.Context())
	project := h.projectContent(lang)
	tools := h.tools()
	toolNames := make([]string, 0, len(tools))
	for _, tool := range tools {
		toolNames = append(toolNames, tool["name"])
	}
	return mcpHelpPageData{
		Data: newPageData(h.cfg, r, i18n.T(lang, "help.mcp.page_title"), nil),
		URL:  base + apiPath + "/server/mcp", APIURL: base + "/api/mcp", RootURL: base + "/mcp",
		Protocol: "2026-07-28", Tools: tools, ToolNames: strings.Join(toolNames, ", "),
		ProjectHTML: renderHelpMarkdown(project),
	}
}

func (h *MCPHelpHandler) Page(w http.ResponseWriter, r *http.Request) {
	h.renderer.Render(w, "template/page/server/help_mcp.tmpl", h.pageData(r))
}

func (h *MCPHelpHandler) API(w http.ResponseWriter, r *http.Request) {
	apiPath := "/api/v1"
	if h.cfg != nil {
		apiPath = h.cfg.Server.APIBasePath()
	}
	base := h.baseURL(r)
	lang := i18n.LangFromContext(r.Context())
	respondJSON(w, http.StatusOK, map[string]any{
		"enabled": true,
		"url":     base + apiPath + "/server/mcp",
		"aliases": []string{base + "/api/mcp", base + "/mcp"},
		"auth":    map[string]string{"scheme": "Bearer"},
		"tools":   h.tools(),
		"project": h.projectContent(lang),
	})
}
