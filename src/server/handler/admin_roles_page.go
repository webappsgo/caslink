package handler

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

var regularUserPermissions = []string{"read", "write", "delete", "moderate"}

func (h *AdminHandler) AdminRolesPage(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		h.handleAdminRolesPost(w, r, admin)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin.roles.saved")
	}
	h.renderAdminRolesPage(w, r, flash, "")
}

func (h *AdminHandler) AdminRoleDetail(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, err := h.userRoleService.Get(r.Context(), chi.URLParam(r, "id")); err != nil {
		http.NotFound(w, r)
		return
	}
	h.renderAdminRoleDetail(w, r, "", "")
}

func (h *AdminHandler) AdminRoleUpdate(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.renderAdminRoleDetail(w, r, "", i18n.Tr(r, "admin.roles.invalid"))
		return
	}
	id := chi.URLParam(r, "id")
	name := r.FormValue("name")
	permissions := r.Form["permissions"]
	role, err := h.userRoleService.Update(r.Context(), id, &name, &permissions)
	if err != nil {
		w.WriteHeader(roleErrorStatus(err))
		h.renderAdminRoleDetail(w, r, "", i18n.Tr(r, "admin.roles.invalid"))
		return
	}
	h.recordAudit(r, &admin.ID, "role.updated", "role:"+role.ID, "regular-user role changed")
	http.Redirect(w, r, h.basePath()+"/users/roles/"+url.PathEscape(role.ID)+"?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminRoleDelete(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.renderAdminRoleDetail(w, r, "", i18n.Tr(r, "admin.roles.invalid"))
		return
	}
	id := chi.URLParam(r, "id")
	role, err := h.userRoleService.Get(r.Context(), id)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		h.renderAdminRoleDetail(w, r, "", i18n.Tr(r, "admin.roles.invalid"))
		return
	}
	if r.FormValue("confirm") != role.Name {
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderAdminRoleDetail(w, r, "", i18n.Tr(r, "admin.roles.invalid"))
		return
	}
	if err := h.userRoleService.Delete(r.Context(), id, r.FormValue("replacement_role_id")); err != nil {
		w.WriteHeader(roleErrorStatus(err))
		h.renderAdminRoleDetail(w, r, "", i18n.Tr(r, "admin.roles.invalid"))
		return
	}
	h.recordAudit(r, &admin.ID, "role.deleted", "role:"+id, "regular-user role deleted")
	http.Redirect(w, r, h.basePath()+"/users/roles?saved=1", http.StatusSeeOther)
}

func roleErrorStatus(err error) int {
	if errors.Is(err, service.ErrRoleConflict) || errors.Is(err, service.ErrRoleBuiltin) {
		return http.StatusConflict
	}
	if errors.Is(err, service.ErrRoleValidation) || errors.Is(err, service.ErrRoleNotFound) {
		return http.StatusUnprocessableEntity
	}
	return http.StatusInternalServerError
}

func (h *AdminHandler) handleAdminRolesPost(w http.ResponseWriter, r *http.Request, admin *service.Admin) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.renderAdminRolesPage(w, r, "", i18n.Tr(r, "admin.roles.invalid"))
		return
	}
	var err error
	var action, resource string
	switch r.FormValue("action") {
	case "create":
		var role *service.UserRole
		role, err = h.userRoleService.Create(r.Context(), r.FormValue("name"), r.Form["permissions"])
		if err == nil {
			action, resource = "role.created", "role:"+role.ID
		}
	default:
		err = service.ErrRoleValidation
	}
	if err != nil {
		status := http.StatusBadRequest
		if err == service.ErrRoleConflict || err == service.ErrRoleBuiltin {
			status = http.StatusConflict
		}
		if errors.Is(err, service.ErrRoleValidation) || errors.Is(err, service.ErrRoleNotFound) {
			status = http.StatusUnprocessableEntity
		}
		w.WriteHeader(status)
		h.renderAdminRolesPage(w, r, "", i18n.Tr(r, "admin.roles.invalid"))
		return
	}
	h.recordAudit(r, &admin.ID, action, resource, "regular-user role changed")
	http.Redirect(w, r, h.basePath()+"/users/roles?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) renderAdminRolesPage(w http.ResponseWriter, r *http.Request, flash, errorMessage string) {
	roles, err := h.userRoleService.List(r.Context())
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.roles.title"), "/users/roles", "", "", i18n.Tr(r, "admin.roles.load_failed"))
		return
	}
	lang := i18n.LangFromContext(r.Context())
	var rows strings.Builder
	for _, role := range roles {
		fmt.Fprintf(&rows, `<tr><td><a href="%s/users/roles/%s">%s</a></td></tr>`,
			template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(url.PathEscape(role.ID)),
			template.HTMLEscapeString(role.Name))
	}
	createForm := roleCreateForm(lang, h.basePath(), csrfTokenFromRequest(r))
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<p class="help-text">%s</p>
%s%s
<div class="table-wrap" tabindex="0"><table><thead><tr><th scope="col">%s</th></tr></thead><tbody>%s</tbody></table></div>
<section><h2>%s</h2>%s</section>`,
		template.HTMLEscapeString(i18n.T(lang, "admin.roles.title")),
		template.HTMLEscapeString(i18n.T(lang, "admin.roles.description")),
		roleFlash(flash), roleError(errorMessage),
		template.HTMLEscapeString(i18n.T(lang, "admin.roles.all_roles")), rows.String(),
		template.HTMLEscapeString(i18n.T(lang, "admin.roles.create")), createForm)
	h.adminLayout(w, r, i18n.Tr(r, "admin.roles.title"), "/users/roles", template.HTML(content), "", "")
}

func (h *AdminHandler) renderAdminRoleDetail(w http.ResponseWriter, r *http.Request, flash, errorMessage string) {
	id := chi.URLParam(r, "id")
	role, err := h.userRoleService.Get(r.Context(), id)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.roles.title"), "/users/roles", "", flash, i18n.Tr(r, "admin.roles.invalid"))
		return
	}
	lang := i18n.LangFromContext(r.Context())
	nameInput := fmt.Sprintf(`<label for="role-name">%s</label><input id="role-name" name="name" value="%s" required maxlength="40">`,
		template.HTMLEscapeString(i18n.T(lang, "admin.roles.name")), template.HTMLEscapeString(role.Name))
	permissions := rolePermissionInputs(lang, role.Permissions)
	update := ""
	deleteForm := ""
	if role.Builtin {
		update = `<p class="help-text">` + template.HTMLEscapeString(i18n.T(lang, "admin.roles.builtin")) + `</p>`
	} else {
		update = fmt.Sprintf(`<form method="post" action="%s/users/roles/%s"><input type="hidden" name="csrf_token" value="%s">%s<fieldset><legend>%s</legend>%s</fieldset><button class="btn btn-primary" type="submit">%s</button></form>`,
			template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(url.PathEscape(role.ID)), template.HTMLEscapeString(csrfTokenFromRequest(r)), nameInput,
			template.HTMLEscapeString(i18n.T(lang, "admin.roles.permissions")), permissions, template.HTMLEscapeString(i18n.T(lang, "admin.roles.save")))
		roles, listErr := h.userRoleService.List(r.Context())
		if listErr == nil {
			deleteForm = roleDeleteForm(lang, h.basePath(), r, roles, *role)
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin.roles.saved")
	}
	content := `<h1 class="page-title">` + template.HTMLEscapeString(role.Name) + `</h1>` + roleFlash(flash) + roleError(errorMessage) + update + deleteForm
	h.adminLayout(w, r, i18n.Tr(r, "admin.roles.title"), "/users/roles", template.HTML(content), "", "")
}

func rolePermissionInputs(lang string, selected []string) string {
	selectedSet := make(map[string]bool, len(selected))
	for _, permission := range selected {
		selectedSet[permission] = true
	}
	var html strings.Builder
	for _, permission := range regularUserPermissions {
		checked := ""
		if selectedSet[permission] {
			checked = " checked"
		}
		fmt.Fprintf(&html, `<label><input type="checkbox" name="permissions" value="%s"%s> %s</label> `,
			template.HTMLEscapeString(permission), checked,
			template.HTMLEscapeString(i18n.T(lang, "admin.roles.permission_"+permission)))
	}
	return html.String()
}

func roleCreateForm(lang, base, csrf string) string {
	return fmt.Sprintf(`<form method="post" action="%s/users/roles"><input type="hidden" name="csrf_token" value="%s">
<input type="hidden" name="action" value="create"><label for="new-role-name">%s</label>
<input id="new-role-name" name="name" required maxlength="40"><fieldset><legend>%s</legend>%s</fieldset>
<button class="btn btn-primary" type="submit">%s</button></form>`,
		template.HTMLEscapeString(base), template.HTMLEscapeString(csrf),
		template.HTMLEscapeString(i18n.T(lang, "admin.roles.name")),
		template.HTMLEscapeString(i18n.T(lang, "admin.roles.permissions")),
		rolePermissionInputs(lang, nil), template.HTMLEscapeString(i18n.T(lang, "admin.roles.create")))
}

func roleDeleteForm(lang, base string, r *http.Request, roles []service.UserRole, role service.UserRole) string {
	var options strings.Builder
	for _, candidate := range roles {
		if candidate.ID == role.ID {
			continue
		}
		fmt.Fprintf(&options, `<option value="%s">%s</option>`, template.HTMLEscapeString(candidate.ID), template.HTMLEscapeString(candidate.Name))
	}
	return fmt.Sprintf(`<form method="post" action="%s/users/roles/%s/delete"><input type="hidden" name="csrf_token" value="%s">
<label for="confirm-role">%s: %s</label><input id="confirm-role" name="confirm" required>
<label for="replacement-%s">%s</label><select id="replacement-%s" name="replacement_role_id" required>%s</select>
<button class="btn btn-secondary" type="submit">%s</button></form>`,
		template.HTMLEscapeString(base), template.HTMLEscapeString(url.PathEscape(role.ID)),
		template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.T(lang, "admin.roles.confirm_name")), template.HTMLEscapeString(role.Name),
		template.HTMLEscapeString(role.ID), template.HTMLEscapeString(i18n.T(lang, "admin.roles.replacement")),
		template.HTMLEscapeString(role.ID), options.String(), template.HTMLEscapeString(i18n.T(lang, "common.delete")))
}

func roleFlash(message string) string {
	if message == "" {
		return ""
	}
	return `<p role="status">` + template.HTMLEscapeString(message) + `</p>`
}

func roleError(message string) string {
	if message == "" {
		return ""
	}
	return `<p role="alert">` + template.HTMLEscapeString(message) + `</p>`
}
