package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/service"
)

type clusterIdentityUpdate struct {
	ID          *string `json:"id,omitempty"`
	DisplayName string  `json:"display_name"`
	PublicURL   string  `json:"public_url"`
}

// ConfigClusterSettings renders node identity settings as a no-JavaScript form.
func (h *AdminHandler) ConfigClusterSettings(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil {
		http.Error(w, i18n.Tr(r, "admin_config.cluster_unavailable"), http.StatusServiceUnavailable)
		return
	}
	identity := h.clusterService.LocalIdentity()
	joined := h.clusterService.NodeIdentityJoined()
	var idField string
	if joined {
		idField = fmt.Sprintf(`<p><strong>%s:</strong> <code>%s</code></p>`,
			template.HTMLEscapeString(i18n.Tr(r, "admin_cluster.node_id")), template.HTMLEscapeString(jsonutil.SanitizeText(identity.ID, "")))
	} else {
		idField = fmt.Sprintf(`<label for="cluster-node-id">%s</label><input class="input" id="cluster-node-id" name="node_id" value="%s" required maxlength="63" pattern="[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?">`,
			template.HTMLEscapeString(i18n.Tr(r, "admin_cluster.node_id")), template.HTMLEscapeString(jsonutil.SanitizeText(identity.ID, "")))
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<p>%s</p>
<form method="post" action="%s/nodes/settings">
<input type="hidden" name="csrf_token" value="%s">
%s
<label for="cluster-display-name">%s</label><input class="input" id="cluster-display-name" name="display_name" value="%s" required minlength="1" maxlength="80">
<label for="cluster-public-url">%s</label><input class="input" id="cluster-public-url" name="public_url" type="url" value="%s" required>
<button class="btn btn-primary" type="submit">%s</button></form>`,
		template.HTMLEscapeString(i18n.Tr(r, "admin_cluster.settings_title")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_cluster.settings_description")), template.HTMLEscapeString(h.basePath()),
		template.HTMLEscapeString(csrfTokenFromRequest(r)), idField,
		template.HTMLEscapeString(i18n.Tr(r, "admin_cluster.display_name")), template.HTMLEscapeString(jsonutil.SanitizeText(identity.DisplayName, "")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_cluster.public_url")), template.HTMLEscapeString(jsonutil.SanitizeText(identity.PublicURL, "url")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_cluster.save_settings")))
	message := ""
	if r.URL.Query().Get("saved") == "1" {
		message = i18n.Tr(r, "admin_cluster.settings_saved")
	}
	h.adminLayout(w, r, i18n.Tr(r, "admin_cluster.settings_title"), "/nodes/settings", template.HTML(localizeAdminHeadings(r, content)), message, "")
}

// ConfigClusterSettingsAction validates and saves this node's identity.
func (h *AdminHandler) ConfigClusterSettingsAction(w http.ResponseWriter, r *http.Request) {
	input := clusterIdentityUpdate{DisplayName: r.FormValue("display_name"), PublicURL: r.FormValue("public_url")}
	if raw := r.FormValue("node_id"); raw != "" {
		input.ID = &raw
	}
	if err := h.updateClusterIdentity(r, input); err != nil {
		status := clusterIdentityErrorStatus(err)
		http.Error(w, i18n.Tr(r, "admin_cluster.settings_save_failed"), status)
		return
	}
	http.Redirect(w, r, h.basePath()+"/nodes/settings?saved=1", http.StatusSeeOther)
}

// APIClusterSettings reads or updates the authenticated node's identity.
func (h *AdminHandler) APIClusterSettings(w http.ResponseWriter, r *http.Request) {
	if h.clusterService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "admin_config.cluster_unavailable"))
		return
	}
	if r.Method == http.MethodGet {
		identity := h.clusterService.LocalIdentity()
		jsonAdminOK(w, identity)
		return
	}
	if r.Method != http.MethodPatch {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	var input clusterIdentityUpdate
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin_cluster.settings_invalid"))
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "admin_cluster.settings_invalid"))
		return
	}
	if err := h.updateClusterIdentity(r, input); err != nil {
		respondError(w, clusterIdentityErrorStatus(err), i18n.Tr(r, "admin_cluster.settings_invalid"))
		return
	}
	jsonAdminOK(w, h.clusterService.LocalIdentity())
}

func (h *AdminHandler) updateClusterIdentity(r *http.Request, input clusterIdentityUpdate) error {
	if h.clusterService == nil {
		return errors.New("cluster identity unavailable")
	}
	old := h.clusterService.LocalIdentity()
	if input.PublicURL != old.PublicURL && input.PublicURL == jsonutil.SanitizeText(old.PublicURL, "url") {
		input.PublicURL = old.PublicURL
	}
	if input.DisplayName != old.DisplayName && input.DisplayName == jsonutil.SanitizeText(old.DisplayName, "") {
		input.DisplayName = old.DisplayName
	}
	identity := service.NodeIdentity{ID: old.ID, DisplayName: strings.TrimSpace(input.DisplayName), PublicURL: strings.TrimSpace(input.PublicURL)}
	if utf8.RuneCountInString(identity.DisplayName) < 1 || utf8.RuneCountInString(identity.DisplayName) > 80 {
		return service.ErrInvalidNodeIdentity
	}
	if input.ID != nil {
		if h.clusterService.NodeIdentityJoined() {
			return service.ErrNodeIdentityJoined
		}
		identity.ID = strings.TrimSpace(*input.ID)
		if len(identity.ID) < 1 || len(identity.ID) > 63 || !service.ValidNodeIdentityID(identity.ID) {
			return service.ErrInvalidNodeIdentity
		}
	}
	if identity.ID == "" || identity.PublicURL == "" {
		return service.ErrInvalidNodeIdentity
	}
	checkCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := service.ValidateNodePublicURL(checkCtx, identity.PublicURL); err != nil {
		return err
	}
	if err := h.clusterService.PersistLocalIdentity(identity); err != nil {
		return err
	}
	if err := h.clusterService.UpdateLocalNodeIdentity(r.Context(), old.ID, identity.ID, identity.DisplayName, identity.PublicURL); err != nil {
		if restoreErr := h.clusterService.PersistLocalIdentity(old); restoreErr != nil {
			return fmt.Errorf("update node registry: %v; restore local configuration: %w", err, restoreErr)
		}
		return err
	}
	h.clusterService.SetLocalIdentity(identity)
	h.recordAudit(r, apiActorID(r), "cluster.identity_updated", "cluster node identity", "node identity settings updated")
	return nil
}

func clusterIdentityErrorStatus(err error) int {
	switch {
	case errors.Is(err, service.ErrNodeIdentityExists):
		return http.StatusConflict
	case errors.Is(err, service.ErrNodeIdentityJoined):
		return http.StatusConflict
	case errors.Is(err, service.ErrInvalidNodeIdentity):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}
