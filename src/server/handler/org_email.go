package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
	"github.com/webappsgo/caslink/src/server/validate"
)

type organizationEmailVerifier interface {
	SendEmailVerification(email, verifyLink string, requestTimestamp ...string) error
}

var errInvalidOrganizationEmail = errors.New("invalid organization email address")

// SetOrganizationEmailVerifier attaches the SMTP delivery service.
func (h *OrgHandler) SetOrganizationEmailVerifier(email organizationEmailVerifier) {
	h.orgEmailVerifier = email
}

func (h *OrgHandler) orgEmailAccess(r *http.Request) (*service.User, *service.Organization, bool) {
	user, ok := getUserFromRequest(r)
	if !ok {
		return nil, nil, false
	}
	org, err := h.orgService.GetOrganizationBySlug(r.Context(), chi.URLParam(r, "slug"))
	if err != nil {
		return user, nil, false
	}
	member, role, err := h.orgService.IsMember(r.Context(), org.ID, user.ID)
	if err != nil || !member || (role != "owner" && role != "admin") {
		return user, nil, false
	}
	return user, org, true
}

func (h *OrgHandler) OrgEmailPage(w http.ResponseWriter, r *http.Request) {
	user, org, ok := h.orgEmailAccess(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	settings, err := h.orgService.GetOrgEmailSettings(r.Context(), org.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := struct {
		tmpl.Data
		Org         *service.Organization
		Email       string
		Verified    bool
		Pending     bool
		Preferences *service.OrgEmailPreferences
	}{Data: h.pageData(r, "Organization email", user), Org: org, Email: settings.Email, Verified: settings.Verified, Pending: settings.Pending}
	data.Preferences, err = h.orgService.GetOrgEmailPreferences(r.Context(), org.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	h.renderer.Render(w, "template/org/email.tmpl", data)
}

func (h *OrgHandler) OrgEmailPreferencesAction(w http.ResponseWriter, r *http.Request) {
	user, org, ok := h.orgEmailAccess(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	allowed := map[string]bool{"csrf_token": true, "use_owner_email": true, "notify_new_member": true, "notify_member_leave": true, "notify_role_change": true, "notify_token_activity": true, "notify_activity_summary": true, "notify_billing": true}
	for key := range r.Form {
		if !allowed[key] {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
	}
	prefs := orgEmailPreferencesFromForm(r)
	if err := h.orgService.UpdateOrgEmailPreferences(r.Context(), org.ID, prefs); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if err := h.recordOrgEmailPreferencesChange(r, user, org); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/orgs/"+org.Slug+"/email", http.StatusSeeOther)
}

func orgEmailPreferencesFromForm(r *http.Request) service.OrgEmailPreferences {
	return service.OrgEmailPreferences{
		UseOwnerEmail:         r.FormValue("use_owner_email") != "",
		NotifyNewMember:       r.FormValue("notify_new_member") != "",
		NotifyMemberLeave:     r.FormValue("notify_member_leave") != "",
		NotifyRoleChange:      r.FormValue("notify_role_change") != "",
		NotifyTokenActivity:   r.FormValue("notify_token_activity") != "",
		NotifyActivitySummary: r.FormValue("notify_activity_summary") != "",
		NotifyBilling:         r.FormValue("notify_billing") != "",
	}
}

func (h *OrgHandler) recordOrgEmailPreferencesChange(r *http.Request, user *service.User, org *service.Organization) error {
	if h.auditService == nil {
		return nil
	}
	return h.auditService.Record(r.Context(), org.ID, &user.ID, "org.email_preferences_changed", "org:"+org.Slug, "")
}

// APIOrgEmailPreferences implements the complete organization preference read/replace contract.
func (h *OrgHandler) APIOrgEmailPreferences(w http.ResponseWriter, r *http.Request) {
	user, org, ok := h.orgEmailAccess(r)
	if !ok {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if r.Method == http.MethodGet {
		prefs, err := h.orgService.GetOrgEmailPreferences(r.Context(), org.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		respondJSON(w, http.StatusOK, prefs)
		return
	}
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	var fields map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	if err := decoder.Decode(&fields); err != nil || fields == nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	allowed := map[string]bool{"use_owner_email": true, "notify_new_member": true, "notify_member_leave": true, "notify_role_change": true, "notify_token_activity": true, "notify_activity_summary": true, "notify_billing": true}
	for key := range fields {
		if !allowed[key] {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}
	for key := range allowed {
		if _, ok := fields[key]; !ok {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}
	for _, raw := range fields {
		value := strings.TrimSpace(string(raw))
		if value != "true" && value != "false" {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}
	var prefs service.OrgEmailPreferences
	encodedFields, err := json.Marshal(fields)
	if err != nil || json.Unmarshal(encodedFields, &prefs) != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := h.orgService.UpdateOrgEmailPreferences(r.Context(), org.ID, prefs); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if err := h.recordOrgEmailPreferencesChange(r, user, org); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	respondJSON(w, http.StatusOK, prefs)
}

func (h *OrgHandler) OrgEmailAction(w http.ResponseWriter, r *http.Request) {
	_, org, ok := h.orgEmailAccess(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if err := h.beginOrgEmailChange(r, org, strings.TrimSpace(r.FormValue("email"))); errors.Is(err, errInvalidOrganizationEmail) {
		http.Error(w, i18n.Tr(r, "errors.invalid_email"), http.StatusBadRequest)
		return
	} else if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/orgs/"+org.Slug+"/email", http.StatusSeeOther)
}

func (h *OrgHandler) beginOrgEmailChange(r *http.Request, org *service.Organization, email string) error {
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || validate.ValidateEmail(email) != nil {
		return errInvalidOrganizationEmail
	}
	if h.orgEmailVerifier == nil {
		return errors.New("email delivery unavailable")
	}
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return err
	}
	token := hex.EncodeToString(tokenBytes[:])
	hash := sha256.Sum256([]byte(token))
	link := requestBaseURL(r, h.config) + "/orgs/" + org.Slug + "/email/verify/" + token
	if err := h.orgEmailVerifier.SendEmailVerification(email, link, requestTimestamp(r, time.Now())); err != nil {
		return err
	}
	return h.orgService.BeginOrgEmailVerification(r.Context(), org.ID, email, hex.EncodeToString(hash[:]), time.Now().Add(48*time.Hour))
}

func (h *OrgHandler) OrgEmailVerify(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	hash := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(hash[:])
	if r.Method == http.MethodGet {
		valid, err := h.orgService.OrgEmailVerificationValid(r.Context(), tokenHash, time.Now())
		if err != nil || !valid {
			http.NotFound(w, r)
			return
		}
		data := struct {
			tmpl.Data
			Token string
		}{Data: h.pageData(r, "Verify organization email", nil), Token: token}
		h.renderer.Render(w, "template/org/email_verify.tmpl", data)
		return
	}
	orgID, err := h.orgService.VerifyOrgEmail(r.Context(), tokenHash, time.Now())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	org, err := h.orgService.GetOrganizationByID(r.Context(), orgID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if h.auditService != nil {
		_ = h.auditService.Record(r.Context(), org.ID, nil, "org.email_changed", "org:"+org.Slug, "verification_completed=true")
	}
	http.Redirect(w, r, "/orgs/"+org.Slug+"/email", http.StatusSeeOther)
}

func (h *OrgHandler) APIOrgEmail(w http.ResponseWriter, r *http.Request) {
	_, org, ok := h.orgEmailAccess(r)
	if !ok {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if r.Method == http.MethodGet {
		settings, err := h.orgService.GetOrgEmailSettings(r.Context(), org.ID)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"email": settings.Email, "verified": settings.Verified, "pending_email": settings.Pending})
		return
	}
	var request struct {
		Email string `json:"email"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := h.beginOrgEmailChange(r, org, strings.TrimSpace(request.Email)); errors.Is(err, errInvalidOrganizationEmail) {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.invalid_email"))
		return
	} else if err != nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.server_error"))
		return
	}
	respondJSON(w, http.StatusAccepted, map[string]string{"status": "pending_verification"})
}

// APIOrgEmailRead returns the current organization email and verification state.
func (h *OrgHandler) APIOrgEmailRead(w http.ResponseWriter, r *http.Request) {
	h.APIOrgEmail(w, r)
}
