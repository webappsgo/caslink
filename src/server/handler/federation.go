package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type FederationHandler struct {
	service    *service.FederationService
	urlService *service.URLService
	cfg        *config.ServerConfig
	renderer   *tmpl.Renderer
	admin      *AdminHandler
}

func federationError(w http.ResponseWriter, r *http.Request, status int, key string) {
	respondError(w, status, i18n.T(i18n.LangFromContext(r.Context()), "federation."+key))
}

func NewFederationHandler(svc *service.FederationService, urls *service.URLService, cfg *config.ServerConfig, renderer *tmpl.Renderer, admin *AdminHandler) *FederationHandler {
	return &FederationHandler{service: svc, urlService: urls, cfg: cfg, renderer: renderer, admin: admin}
}

func (h *FederationHandler) WellKnown(w http.ResponseWriter, r *http.Request) {
	if !h.service.Enabled() {
		http.NotFound(w, r)
		return
	}
	base := strings.TrimRight(h.cfg.Server.BaseURL, "/")
	if base == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	respondJSON(w, http.StatusOK, h.service.Identity(base+h.cfg.Server.APIBasePath()+"/federation/announcements"))
}

func (h *FederationHandler) Feed(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		federationError(w, r, http.StatusRequestEntityTooLarge, "error_request_too_large")
		return
	}
	if err = h.service.AuthenticateRequest(r.Context(), r.Method, r.URL.RequestURI(), r.Header.Get("X-Caslink-Node-ID"), r.Header.Get("X-Caslink-Key-ID"), r.Header.Get("X-Caslink-Timestamp"), r.Header.Get("X-Caslink-Nonce"), r.Header.Get("X-Caslink-Signature"), body, time.Now().UTC()); err != nil {
		if strings.Contains(err.Error(), "rate limit") {
			federationError(w, r, http.StatusTooManyRequests, "error_rate_limit")
		} else {
			federationError(w, r, http.StatusUnauthorized, "error_auth")
		}
		return
	}
	since, err := time.Parse(time.RFC3339, r.URL.Query().Get("since"))
	if err != nil {
		federationError(w, r, http.StatusBadRequest, "error_since")
		return
	}
	until, err := time.Parse(time.RFC3339, r.URL.Query().Get("until"))
	if err != nil {
		federationError(w, r, http.StatusBadRequest, "error_until")
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil {
			federationError(w, r, http.StatusBadRequest, "error_limit")
			return
		}
	}
	feed, err := h.service.Feed(r.Context(), r.Header.Get("X-Caslink-Node-ID"), since, until, limit, r.URL.Query().Get("cursor"))
	if err != nil {
		federationError(w, r, http.StatusBadRequest, "error_feed")
		return
	}
	_ = writeIndentedJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "data": map[string]interface{}{"key_id": feed.KeyID, "signature": feed.Signature, "announcements": feed.Data}, "pagination": map[string]interface{}{"limit": feed.Pagination.Limit, "cursor": feed.Pagination.Cursor, "has_more": feed.Pagination.HasMore}})
}

func (h *FederationHandler) Publish(w http.ResponseWriter, r *http.Request) {
	rec, ok := getBearerFromRequest(r)
	if !ok || !strings.EqualFold(rec.OwnerType, "user") {
		federationError(w, r, http.StatusForbidden, "error_user_required")
		return
	}
	url, err := h.urlService.GetURLByCodeForOwner(r.Context(), chi.URLParam(r, "code"), "user", rec.OwnerID)
	if err != nil {
		federationError(w, r, http.StatusNotFound, "error_link_not_found")
		return
	}
	var req struct {
		Published bool `json:"published"`
	}
	if err = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		federationError(w, r, http.StatusBadRequest, "error_body")
		return
	}
	if req.Published {
		err = h.service.PublishURL(r.Context(), url.ID, rec.OwnerID)
	} else {
		err = h.service.UnpublishURL(r.Context(), url.ID, rec.OwnerID)
	}
	if err != nil {
		federationError(w, r, http.StatusBadRequest, "error_link_ineligible")
		return
	}
	respondJSON(w, http.StatusOK, map[string]bool{"published": req.Published})
}

func (h *FederationHandler) AdminPeersAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		peers, err := h.service.ListPeers(r.Context())
		if err != nil {
			federationError(w, r, http.StatusInternalServerError, "error_peers_load")
			return
		}
		respondJSON(w, http.StatusOK, peers)
		return
	}
	var req struct {
		Origin   string                     `json:"origin"`
		Identity service.FederationIdentity `json:"identity"`
		Enabled  *bool                      `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		federationError(w, r, http.StatusBadRequest, "error_body")
		return
	}
	var err error
	switch r.Method {
	case http.MethodPost:
		err = h.service.AddPeer(r.Context(), req.Origin, req.Identity)
	case http.MethodPatch:
		if req.Enabled == nil {
			federationError(w, r, http.StatusBadRequest, "error_enabled_required")
			return
		}
		err = h.service.SetPeerEnabled(r.Context(), req.Origin, *req.Enabled)
	case http.MethodDelete:
		err = h.service.RemovePeer(r.Context(), req.Origin)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err != nil {
		federationError(w, r, http.StatusBadRequest, "error_peer_update")
		return
	}
	if r.Method != http.MethodGet {
		h.admin.recordAudit(r, apiActorID(r), "federation.peer."+strings.ToLower(r.Method), req.Origin, "")
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *FederationHandler) PurgeReceivedAPI(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Confirm string `json:"confirm"`
	}
	if err := decoder.Decode(&request); err != nil || request.Confirm != "all imported announcements" {
		federationError(w, r, http.StatusUnprocessableEntity, "error_body")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		federationError(w, r, http.StatusUnprocessableEntity, "error_body")
		return
	}
	count, err := h.service.PurgeReceived(r.Context())
	if err != nil {
		federationError(w, r, http.StatusInternalServerError, "error_purge")
		return
	}
	h.admin.recordAudit(r, apiActorID(r), "federation.imported.purge", "imported", "")
	respondJSON(w, http.StatusOK, map[string]int64{"purged": count})
}

func (h *FederationHandler) PurgeReceivedForm(w http.ResponseWriter, r *http.Request) {
	admin := h.admin.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.admin.basePath(), http.StatusFound)
		return
	}
	validForm := r.ParseForm() == nil
	if validForm {
		for key, values := range r.PostForm {
			if (key != "confirm" && key != "csrf_token") || len(values) != 1 {
				validForm = false
				break
			}
		}
	}
	confirmations := r.PostForm["confirm"]
	if !validForm || len(confirmations) != 1 || confirmations[0] != "all imported announcements" {
		query := r.URL.Query()
		query.Set("error", "purge-confirm")
		r.URL.RawQuery = query.Encode()
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.AdminPeersPage(w, r)
		return
	}
	if _, err := h.service.PurgeReceived(r.Context()); err != nil {
		query := r.URL.Query()
		query.Set("error", "purge")
		r.URL.RawQuery = query.Encode()
		w.WriteHeader(http.StatusInternalServerError)
		h.AdminPeersPage(w, r)
		return
	}
	h.admin.recordAudit(r, &admin.ID, "federation.imported.purge", "imported", "")
	http.Redirect(w, r, h.admin.basePath()+"/federation?saved=purge", http.StatusSeeOther)
}

func (h *FederationHandler) Browse(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListReceived(r.Context(), 100)
	if err != nil {
		federationError(w, r, http.StatusInternalServerError, "error_announcements_load")
		return
	}
	lang := i18n.LangFromContext(r.Context())
	data := struct {
		tmpl.Data
		Announcements []service.FederationAnnouncement
	}{Data: newPageData(h.cfg, r, i18n.T(lang, "federation.public_title"), nil), Announcements: items}
	h.renderer.Render(w, "template/page/federation.tmpl", data)
}

func (h *FederationHandler) RotatePeerKeyAPI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Origin   string                     `json:"origin"`
		Identity service.FederationIdentity `json:"identity"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		federationError(w, r, http.StatusBadRequest, "error_body")
		return
	}
	if err := h.service.RotatePeerKey(r.Context(), req.Origin, req.Identity); err != nil {
		federationError(w, r, http.StatusBadRequest, "error_rotation")
		return
	}
	if actor, ok := getBearerFromRequest(r); ok {
		h.admin.recordAudit(r, &actor.OwnerID, "federation.peer.rotate", req.Origin, "")
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *FederationHandler) AdminEnableAPI(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil || request.Enabled == nil {
		federationError(w, r, http.StatusBadRequest, "error_enabled_required")
		return
	}
	if err := h.saveEnabled(*request.Enabled); err != nil {
		federationError(w, r, http.StatusInternalServerError, "error_setting_save")
		return
	}
	h.admin.recordAudit(r, apiActorID(r), "federation.enabled", "server", "")
	respondJSON(w, http.StatusOK, map[string]bool{"enabled": *request.Enabled})
}

func (h *FederationHandler) AdminEnableForm(w http.ResponseWriter, r *http.Request) {
	admin := h.admin.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.admin.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "federation.error_body"), http.StatusBadRequest)
		return
	}
	enabled := r.FormValue("enabled") == "true"
	if err := h.saveEnabled(enabled); err != nil {
		http.Redirect(w, r, h.admin.basePath()+"/federation?error=save", http.StatusSeeOther)
		return
	}
	h.admin.recordAudit(r, &admin.ID, "federation.enabled", "server", "")
	http.Redirect(w, r, h.admin.basePath()+"/federation?saved=1", http.StatusSeeOther)
}

func (h *FederationHandler) saveEnabled(enabled bool) error {
	updated := *h.cfg
	updated.Server.Features.Federation.Enabled = enabled
	if err := config.SetConfigValues(h.admin.configDir, map[string]any{"server.features.federation.enabled": enabled}); err != nil {
		return err
	}
	*h.cfg = updated
	h.service.SetEnabled(enabled)
	return nil
}

func (h *FederationHandler) AdminPeersPage(w http.ResponseWriter, r *http.Request) {
	admin := h.admin.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.admin.basePath(), http.StatusFound)
		return
	}
	peers, err := h.service.ListPeers(r.Context())
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "federation.error_peers_load"), http.StatusInternalServerError)
		return
	}
	imports, err := h.service.ListReceived(r.Context(), 100)
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "federation.error_announcements_load"), http.StatusInternalServerError)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	data := h.admin.adminTemplateData(r, admin, i18n.T(lang, "federation.admin_title"), "/federation")
	data.CSRFToken = csrfTokenFromRequest(r)
	errorMessage := ""
	switch r.URL.Query().Get("error") {
	case "purge":
		errorMessage = i18n.T(lang, "federation.error_purge")
	case "purge-confirm":
		errorMessage = i18n.Tr(r, "errors.invalid_format")
	case "invalid-peer", "peer-update":
		errorMessage = i18n.T(lang, "federation.error_peer_update")
	case "save":
		errorMessage = i18n.T(lang, "federation.error_setting_save")
	}
	h.renderer.Render(w, "template/admin/federation.tmpl", struct {
		adminPageData
		Peers                 []service.FederationPeer
		Enabled               bool
		ImportedAnnouncements []service.FederationAnnouncement
		ErrorMessage          string
		PurgeLabel            string
		PurgeHelp             string
	}{data, peers, h.service.Enabled(), imports, errorMessage, i18n.T(lang, "federation.purge_imported"), i18n.T(lang, "federation.purge_help")})
}

func (h *FederationHandler) AddPeerForm(w http.ResponseWriter, r *http.Request) {
	admin := h.admin.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.admin.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "federation.error_body"), http.StatusBadRequest)
		return
	}
	origin := strings.TrimSpace(r.FormValue("origin"))
	identity := service.FederationIdentity{ProtocolVersion: r.FormValue("protocol_version"), NodeID: r.FormValue("node_id"), KeyID: r.FormValue("key_id"), PublicKey: r.FormValue("public_key")}
	action := r.FormValue("action")
	var err error
	if action == "rotate" {
		err = h.service.RotatePeerKey(r.Context(), origin, identity)
	} else {
		err = h.service.AddPeer(r.Context(), origin, identity)
	}
	if err != nil {
		http.Redirect(w, r, h.admin.basePath()+"/federation?error=invalid-peer", http.StatusSeeOther)
		return
	}
	auditAction := "federation.peer.add"
	if action == "rotate" {
		auditAction = "federation.peer.rotate"
	}
	h.admin.recordAudit(r, &admin.ID, auditAction, origin, "")
	http.Redirect(w, r, h.admin.basePath()+"/federation", http.StatusSeeOther)
}

func (h *FederationHandler) PeerFormAction(w http.ResponseWriter, r *http.Request) {
	admin := h.admin.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.admin.basePath(), http.StatusFound)
		return
	}
	origin, err := url.QueryUnescape(r.FormValue("origin"))
	if err != nil || origin == "" {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "federation.error_body"), http.StatusBadRequest)
		return
	}
	switch r.FormValue("action") {
	case "enable":
		err = h.service.SetPeerEnabled(r.Context(), origin, true)
	case "disable":
		err = h.service.SetPeerEnabled(r.Context(), origin, false)
	case "remove":
		err = h.service.RemovePeer(r.Context(), origin)
	default:
		err = errors.New("invalid action")
	}
	if err != nil {
		http.Redirect(w, r, h.admin.basePath()+"/federation?error=peer-update", http.StatusSeeOther)
		return
	}
	h.admin.recordAudit(r, &admin.ID, "federation.peer.update", origin, "")
	http.Redirect(w, r, h.admin.basePath()+"/federation", http.StatusSeeOther)
}
