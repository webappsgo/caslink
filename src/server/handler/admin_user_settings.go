package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/validate"
)

func (h *AdminHandler) saveReservedUsernames(w http.ResponseWriter, r *http.Request, admin *service.Admin) {
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "action", "reserved_names") {
		h.renderReservedUsernameError(w, r, admin, r.PostFormValue("reserved_names"), i18n.Tr(r, "admin_config.invalid_form"))
		return
	}

	seen := make(map[string]struct{})
	names := make([]string, 0)
	for _, entry := range strings.Split(r.PostFormValue("reserved_names"), "\n") {
		name := validate.NormalizeNameCandidate(entry)
		if name == "" {
			continue
		}
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}

	var err error
	if h.store.ClusterEnabled() {
		var encoded []byte
		encoded, err = json.Marshal(names)
		if err == nil {
			err = h.store.SetConfigValue("user.reserved_names", string(encoded), admin.Username)
		}
		if err == nil {
			err = h.regenerateClusterConfig(r.Context())
		}
	} else {
		err = config.SetServerValues(h.configDir, map[string]any{"user.reserved_names": names})
	}
	if err != nil {
		h.renderReservedUsernameError(w, r, admin, r.PostFormValue("reserved_names"), i18n.Tr(r, "admin_config.save_failed"))
		return
	}

	h.cfg.User.ReservedNames = append([]string(nil), names...)
	h.cfg.Server.Users.ReservedNames = append([]string(nil), names...)
	if h.authService != nil {
		h.authService.SetReservedUsernames(names)
	}
	h.recordAudit(r, &admin.ID, "user.reserved_names_updated", "user.reserved_names", fmt.Sprintf("count=%d", len(names)))
	http.Redirect(w, r, h.basePath()+"/users?reserved_names_saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) renderReservedUsernameError(w http.ResponseWriter, r *http.Request, admin *service.Admin, value, message string) {
	users, total, err := h.userAdminService.ListUsers(r.Context(), 1, 50, r.URL.Query().Get("q"))
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	state := adminUserListState{
		ReservedNames: value,
		SettingsError: message,
	}
	w.WriteHeader(http.StatusUnprocessableEntity)
	h.renderUserList(w, r, admin, users, total, r.URL.Query().Get("q"), state)
}
