package handler

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type userDataPageData struct {
	tmpl.Data
	Requests   []userDataPageRequest
	Capability string
}

type userDataPageRequest struct {
	service.UserDataRequest
	StatusLabel string
}

type userDataStatusPageData struct {
	tmpl.Data
	RequestID   string
	StatusLabel string
}

type userDataRequestStatusPageData struct {
	tmpl.Data
	Request     service.UserDataRequest
	StatusLabel string
}

func (h *UserHandler) UserDataRequestStatusPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if h.userDataService == nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	request, err := h.userDataService.GetRequest(r.Context(), user.ID, chi.URLParam(r, "request_id"))
	if errors.Is(err, service.ErrUserDataRequestNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusInternalServerError)
		return
	}
	data := userDataRequestStatusPageData{
		Data:        h.userPageData(r, i18n.Tr(r, "users.data_requests.status_page"), user),
		Request:     request,
		StatusLabel: i18n.Tr(r, "users.data_requests.status_"+request.Status),
	}
	h.renderer.Render(w, "template/user/data_request.tmpl", data)
}

func (h *UserHandler) UserDataExportPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if h.userDataService == nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		if !h.queueBrowserRequest(w, r, user, "export") {
			return
		}
		http.Redirect(w, r, "/users/data/export?requested=1", http.StatusSeeOther)
		return
	}
	h.renderUserDataRequests(w, r, user)
}

func (h *UserHandler) UserDataDeletionPageAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if h.userDataService == nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if r.ParseForm() != nil || r.PostFormValue("confirm") != "on" {
		http.Error(w, i18n.Tr(r, "users.data_requests.confirm_delete"), http.StatusBadRequest)
		return
	}
	capability, ok := h.queueBrowserRequestWithCapability(w, r, user, "deletion")
	if !ok {
		return
	}
	if err := h.endDeletionRequestSession(w, r, user.ID); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	setClearSiteDataHeader(w, clearSiteDataAccountDeletion)
	h.renderUserDataRequestsWithCapability(w, r, user, capability)
}

func (h *UserHandler) UserDataDeletionCancelPageAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if h.userDataService == nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	r = r.WithContext(service.WithAuditSource(r.Context(), "web"))
	if !h.verifyBrowserIdentity(w, r, user) {
		return
	}
	if err := h.userDataService.ConsumeReauthenticationProof(r.Context(), user.ID, credentialFingerprint(r)); err != nil {
		respondError(w, http.StatusUnauthorized, "reauthentication required")
		return
	}
	if err := h.userDataService.CancelDeletion(r.Context(), user.ID, chi.URLParam(r, "request_id")); err != nil {
		http.Error(w, i18n.Tr(r, "users.data_requests.no_requests"), http.StatusNotFound)
		return
	}
	http.Redirect(w, r, "/users/data/export?requested=1", http.StatusSeeOther)
}

func (h *UserHandler) UserDataDeletionStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if h.userDataService == nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusServiceUnavailable)
		return
	}
	requestID := chi.URLParam(r, "request_id")
	page := userDataStatusPageData{
		Data:      newPageData(h.cfg, r, i18n.Tr(r, "users.data_requests.status_page"), nil),
		RequestID: requestID,
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "users.data_requests.status_unavailable"), http.StatusBadRequest)
			return
		}
		status, err := h.userDataService.ConsumeDeletionStatus(r.Context(), requestID, strings.TrimSpace(r.PostFormValue("status_capability")))
		if errors.Is(err, service.ErrUserDataRequestNotFound) {
			http.Error(w, i18n.Tr(r, "users.data_requests.status_unavailable"), http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusInternalServerError)
			return
		}
		page.StatusLabel = i18n.Tr(r, "users.data_requests.status_"+status)
	} else {
		if _, err := h.userDataService.GetPublicDeletionStatus(r.Context(), requestID); errors.Is(err, service.ErrUserDataRequestNotFound) {
			http.Error(w, i18n.Tr(r, "users.data_requests.status_unavailable"), http.StatusNotFound)
			return
		} else if err != nil {
			http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusInternalServerError)
			return
		}
	}
	h.renderer.Render(w, "template/user/deletion_status.tmpl", page)
}

func (h *UserHandler) queueBrowserRequest(w http.ResponseWriter, r *http.Request, user *service.User, kind string) bool {
	_, ok := h.queueBrowserRequestWithCapability(w, r, user, kind)
	return ok
}

func (h *UserHandler) queueBrowserRequestWithCapability(w http.ResponseWriter, r *http.Request, user *service.User, kind string) (string, bool) {
	r = r.WithContext(service.WithAuditSource(r.Context(), "web"))
	if kind == "deletion" && r.PostFormValue("confirm") != "on" {
		http.Error(w, i18n.Tr(r, "users.data_requests.confirm_delete"), http.StatusBadRequest)
		return "", false
	}
	if kind == "deletion" {
		ownsOrganizations, err := h.userDataService.UserOwnsOrganizations(r.Context(), user.ID)
		if err != nil {
			http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusInternalServerError)
			return "", false
		}
		if ownsOrganizations {
			http.Error(w, i18n.Tr(r, "users.data_requests.transfer_ownership_required"), http.StatusConflict)
			return "", false
		}
	}
	if !h.verifyBrowserIdentity(w, r, user) {
		return "", false
	}
	fingerprint := credentialFingerprint(r)
	if err := h.userDataService.ConsumeReauthenticationProof(r.Context(), user.ID, fingerprint); err != nil {
		respondError(w, http.StatusUnauthorized, "reauthentication required")
		return "", false
	}
	var capability string
	var err error
	if kind == "deletion" {
		_, _, capability, err = h.userDataService.CreateDeletionRequest(r.Context(), user.ID)
	} else {
		_, _, err = h.userDataService.CreateRequest(r.Context(), user.ID, kind)
	}
	if err != nil {
		http.Error(w, i18n.Tr(r, "users.data_requests.no_requests"), http.StatusInternalServerError)
		return "", false
	}
	return capability, true
}

func (h *UserHandler) verifyBrowserIdentity(w http.ResponseWriter, r *http.Request, user *service.User) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "users.data_requests.password_prompt"), http.StatusBadRequest)
		return false
	}
	if h.authService == nil || h.authService.VerifyPassword(user.ID, r.PostFormValue("password")) != nil {
		http.Error(w, i18n.Tr(r, "users.data_requests.reauth_required"), http.StatusUnauthorized)
		return false
	}
	typeName, proof := strings.TrimSpace(r.PostFormValue("second_factor_type")), strings.TrimSpace(r.PostFormValue("second_factor_proof"))
	var factor *struct {
		Type  string `json:"type"`
		Proof string `json:"proof"`
	}
	if typeName != "" || proof != "" {
		factor = &struct {
			Type  string `json:"type"`
			Proof string `json:"proof"`
		}{Type: typeName, Proof: proof}
	}
	if !h.verifyUserSecondFactor(r, user, factor) {
		http.Error(w, i18n.Tr(r, "users.data_requests.reauth_required"), http.StatusUnauthorized)
		return false
	}
	fingerprint := credentialFingerprint(r)
	if fingerprint == "" {
		http.Error(w, i18n.Tr(r, "users.data_requests.reauth_required"), http.StatusUnauthorized)
		return false
	}
	r = r.WithContext(service.WithAuditSource(r.Context(), "web"))
	if _, err := h.userDataService.IssueReauthenticationProof(r.Context(), user.ID, fingerprint); err != nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusInternalServerError)
		return false
	}
	return true
}

func (h *UserHandler) renderUserDataRequests(w http.ResponseWriter, r *http.Request, user *service.User) {
	h.renderUserDataRequestsWithCapability(w, r, user, "")
}

func (h *UserHandler) renderUserDataRequestsWithCapability(w http.ResponseWriter, r *http.Request, user *service.User, capability string) {
	requests, err := h.userDataService.ListRequests(r.Context(), user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "notifications.center_unavailable"), http.StatusInternalServerError)
		return
	}
	data := userDataPageData{Data: h.userPageData(r, i18n.Tr(r, "users.data_requests.title"), user), Capability: capability}
	for _, request := range requests {
		data.Requests = append(data.Requests, userDataPageRequest{
			UserDataRequest: request,
			StatusLabel:     i18n.Tr(r, "users.data_requests.status_"+request.Status),
		})
	}
	if r.URL.Query().Get("requested") == "1" {
		data.Flash = &tmpl.Flash{Type: "success", Message: i18n.Tr(r, "users.data_requests.queued")}
	}
	h.renderer.Render(w, "template/user/data_requests.tmpl", data)
}

func credentialFingerprint(r *http.Request) string {
	fingerprint, _ := r.Context().Value(CredentialFingerprintContextKey).(string)
	return fingerprint
}
