package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/validate"
)

type userActivationDelivery struct {
	Pending   *service.PendingUserActivation
	URL       string
	ExpiresAt time.Time
	Delivery  string
}

var errInvalidUserRequest = errors.New("invalid user request")
var errPublicOriginRequired = errors.New("public activation origin is required")

// CreateUser creates a user from the no-JavaScript admin page and shows the
// activation link only in the immediate response when email delivery fails.
func (h *AdminHandler) CreateUser(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if h.userAdminService == nil {
		http.Error(w, i18n.Tr(r, "admin.user_list.service_unavailable"), http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin.user_list.invalid_request"), http.StatusBadRequest)
		return
	}
	if action := r.PostFormValue("action"); action != "" {
		if action != "save_reserved_names" {
			http.Error(w, i18n.Tr(r, "admin_config.invalid_form"), http.StatusUnprocessableEntity)
			return
		}
		h.saveReservedUsernames(w, r, admin)
		return
	}
	state := adminUserListState{
		CreateUsername: r.PostFormValue("username"),
		CreateEmail:    r.PostFormValue("email"),
		CreateRole:     r.PostFormValue("role"),
	}
	result, err := h.createPendingUser(r, state.CreateUsername, state.CreateEmail, state.CreateRole)
	switch {
	case errors.Is(err, errInvalidUserRequest):
		state.CreateError = i18n.T(i18n.LangFromContext(r.Context()), "auth.registration_failed")
	case errors.Is(err, service.ErrPendingUserConflict):
		state.CreateError = i18n.T(i18n.LangFromContext(r.Context()), "admin.user_list.duplicate_user")
	case errors.Is(err, errPublicOriginRequired):
		state.CreateError = i18n.Tr(r, "errors.maintenance_mode")
	case err != nil:
		http.Error(w, i18n.Tr(r, "admin.user_list.create_failed"), http.StatusInternalServerError)
		return
	default:
		state.CreateUsername = result.Pending.Username
		state.CreateEmail = ""
		state.CreateRole = result.Pending.Role
		state.ActivationURL = result.URL
		state.Delivery = result.Delivery
		actorID := admin.ID
		h.recordAudit(r, &actorID, "user.activation_issued", "user", "delivery="+result.Delivery)
		setOneShotLinkHeaders(w)
	}
	users, total, listErr := h.userAdminService.ListUsers(r.Context(), 1, 50, r.URL.Query().Get("q"))
	if listErr != nil {
		http.Error(w, i18n.Tr(r, "admin.user_list.load_failed"), http.StatusInternalServerError)
		return
	}
	status := http.StatusCreated
	if state.CreateError != "" {
		status = http.StatusUnprocessableEntity
		if errors.Is(err, errPublicOriginRequired) {
			status = http.StatusServiceUnavailable
		}
	}
	w.WriteHeader(status)
	h.renderUserList(w, r, admin, users, total, r.URL.Query().Get("q"), state)
}

func (h *AdminHandler) createPendingUser(r *http.Request, username, email, role string) (*userActivationDelivery, error) {
	username = validate.NormalizeNameCandidate(username)
	email = strings.ToLower(strings.TrimSpace(email))
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = "user"
	}
	if validate.ValidateUsernameWithCustomNames(username, false, h.cfg.Server.Users.ReservedNames) != nil || validate.ValidateEmail(email) != nil || (role != "admin" && role != "moderator" && role != "user") {
		return nil, errInvalidUserRequest
	}
	baseURL := config.ActivationBaseURL(h.cfg)
	if baseURL == "" {
		return nil, errPublicOriginRequired
	}
	expiresAt := time.Now().Add(24 * time.Hour).UTC()
	pending, err := h.userAdminService.CreatePendingUserActivation(r.Context(), username, email, role, expiresAt)
	if errors.Is(err, service.ErrRoleNotFound) {
		return nil, errInvalidUserRequest
	}
	if err != nil {
		return nil, err
	}
	actor := apiActorID(r)
	if actor == nil {
		if admin := h.getAdminFromSession(r); admin != nil {
			actor = &admin.ID
		}
	}
	createdBy := h.auditAdminUsername(r, actor)
	h.recordAudit(r, actor, "user.created", "user:"+strconv.FormatInt(pending.ID, 10), fmt.Sprintf("created_by=%s", createdBy))
	activationURL := baseURL + "/server/auth/activate/" + url.PathEscape(pending.Token)
	delivery := "unavailable"
	if h.emailService != nil && h.emailService.SMTPConfigured() {
		if err := h.emailService.SendUserActivation(pending.Email, pending.Username, activationURL, expiresAt.Format(time.RFC3339)); err == nil {
			delivery = "sent"
			activationURL = ""
		}
	}
	return &userActivationDelivery{Pending: pending, URL: activationURL, ExpiresAt: expiresAt, Delivery: delivery}, nil
}

// APICreateUser creates a pending user and returns its one-time activation URL
// only when synchronous SMTP delivery is unavailable or fails.
func (h *AdminHandler) APICreateUser(w http.ResponseWriter, r *http.Request) {
	setOneShotLinkHeaders(w)
	if h.userAdminService == nil {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Role     string `json:"role"`
	}
	if err := decoder.Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	result, err := h.createPendingUser(r, request.Username, request.Email, request.Role)
	if errors.Is(err, errInvalidUserRequest) {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if errors.Is(err, service.ErrPendingUserConflict) {
		respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
		return
	}
	if errors.Is(err, errPublicOriginRequired) {
		respondErrorCode(w, http.StatusServiceUnavailable, "PUBLIC_ORIGIN_REQUIRED", i18n.Tr(r, "errors.maintenance_mode"))
		return
	}
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	actor := apiActorID(r)
	h.recordAudit(r, actor, "user.activation_issued", "user:"+strconv.FormatInt(result.Pending.ID, 10), "delivery="+result.Delivery)
	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"id": result.Pending.ID, "username": result.Pending.Username, "email": result.Pending.MaskedEmail,
		"status": "pending_activation", "activation_url": optionalActivationURL(result.URL), "delivery": result.Delivery,
	})
}

func optionalActivationURL(value string) interface{} {
	if value == "" {
		return nil
	}
	return value
}
