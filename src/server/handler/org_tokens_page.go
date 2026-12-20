package handler

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type orgTokensPageData struct {
	tmpl.Data
	Org              OrgView
	Role             string
	Tokens           []*service.OrgToken
	NewToken         string
	Name             string
	Scope            string
	Expiration       string
	CustomExpiration string
	MinimumExpiry    string
}

type orgTokenFormValues struct {
	Name             string
	Scope            string
	Expiration       string
	CustomExpiration string
}

// OrgTokensPage manages organization-owned API tokens for organization owners and admins.
func (h *OrgHandler) OrgTokensPage(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	org, err := h.orgService.GetOrganizationBySlug(ctx, chi.URLParam(r, "slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	member, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if !member || (role != "owner" && role != "admin") {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}

	values := orgTokenFormValues{
		Scope:      "global",
		Expiration: "default",
	}
	var flash *tmpl.Flash
	if r.URL.Query().Get("revoked") == "1" {
		flash = &tmpl.Flash{Type: "success", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.revoked")}
	}
	tokenPath := "/orgs/" + org.Slug + "/tokens"
	newToken := ""
	if r.Method == http.MethodGet {
		newToken = consumeOneTimeTokenCookie(w, r, tokenPath)
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			h.renderOrgTokensPage(w, r, user, org, role, values, "", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.invalid_form")}, http.StatusBadRequest)
			return
		}
		action := r.PostFormValue("action")
		if chi.URLParam(r, "tokenID") != "" {
			action = "revoke"
		}
		switch action {
		case "create":
			values = orgTokenFormValues{
				Name:             strings.TrimSpace(r.PostFormValue("name")),
				Scope:            r.PostFormValue("scope"),
				Expiration:       r.PostFormValue("expiration"),
				CustomExpiration: r.PostFormValue("custom_expiration"),
			}
			if values.Name == "" {
				h.renderOrgTokensPage(w, r, user, org, role, values, "", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.invalid_name")}, http.StatusBadRequest)
				return
			}
			if values.Scope == "" {
				values.Scope = "global"
			}
			if values.Scope != "global" && values.Scope != "read-write" && values.Scope != "read" {
				h.renderOrgTokensPage(w, r, user, org, role, values, "", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.invalid_scope")}, http.StatusBadRequest)
				return
			}
			var expiresAt *time.Time
			if values.Expiration != "default" {
				expiresAt, err = parseOrgTokenExpiry(time.Now(), values.Expiration, values.CustomExpiration)
			}
			if err != nil {
				h.renderOrgTokensPage(w, r, user, org, role, values, "", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.invalid_expiration")}, http.StatusBadRequest)
				return
			}
			permissions := []string{}
			if values.Scope != "global" {
				permissions = []string{values.Scope}
			}
			var token *service.OrgToken
			var plain string
			if values.Expiration == "default" {
				token, plain, err = h.orgService.CreateOrgAPIToken(ctx, org.ID, user.ID, values.Name, permissions, nil)
			} else {
				token, plain, err = h.orgService.CreateOrgTokenWithExpiry(ctx, org.ID, user.ID, values.Name, permissions, expiresAt)
			}
			if err != nil {
				if errors.Is(err, service.ErrTokenExpiryTooLong) {
					h.renderOrgTokensPage(w, r, user, org, role, values, "", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.invalid_expiration")}, http.StatusBadRequest)
					return
				}
				h.renderOrgTokensPage(w, r, user, org, role, values, "", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.create_failed")}, http.StatusInternalServerError)
				return
			}
			newToken = plain
			flash = &tmpl.Flash{Type: "success", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.created")}
			if h.auditService != nil {
				if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.token_created", "token:"+strconv.FormatInt(token.ID, 10), values.Scope); err != nil {
					flash = &tmpl.Flash{Type: "warn", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.audit_failed")}
				}
			}
		case "revoke":
			tokenValue := r.PostFormValue("token_id")
			if routeTokenID := chi.URLParam(r, "tokenID"); routeTokenID != "" {
				tokenValue = routeTokenID
			}
			tokenID, err := strconv.ParseInt(tokenValue, 10, 64)
			if err != nil || tokenID < 1 {
				h.renderOrgTokensPage(w, r, user, org, role, values, "", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.invalid_token")}, http.StatusBadRequest)
				return
			}
			if err := h.orgService.RevokeOrgToken(ctx, tokenID, org.ID); err != nil {
				h.renderOrgTokensPage(w, r, user, org, role, values, "", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.revoke_failed")}, http.StatusInternalServerError)
				return
			}
			if h.auditService != nil {
				if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.token_revoked", "token:"+strconv.FormatInt(tokenID, 10), ""); err != nil {
					http.Redirect(w, r, tokenPath+"?revoked=1", http.StatusSeeOther)
					return
				}
			}
			http.Redirect(w, r, tokenPath+"?revoked=1", http.StatusSeeOther)
			return
		default:
			h.renderOrgTokensPage(w, r, user, org, role, values, "", &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.invalid_action")}, http.StatusBadRequest)
			return
		}
	}

	h.renderOrgTokensPage(w, r, user, org, role, values, newToken, flash, http.StatusOK)
}

// OrgTokenRevokeAction handles revocation from the token row form.
func (h *OrgHandler) OrgTokenRevokeAction(w http.ResponseWriter, r *http.Request) {
	h.OrgTokensPage(w, r)
}

func (h *OrgHandler) OrgTokenRotateAction(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	org, err := h.orgService.GetOrganizationBySlug(ctx, chi.URLParam(r, "slug"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	member, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if !member || (role != "owner" && role != "admin") {
		http.Error(w, i18n.Tr(r, "errors.forbidden"), http.StatusForbidden)
		return
	}
	tokenID, err := strconv.ParseInt(chi.URLParam(r, "tokenID"), 10, 64)
	if err != nil || tokenID < 1 {
		http.Error(w, i18n.Tr(r, "errors.invalid_format"), http.StatusBadRequest)
		return
	}
	plaintext, token, err := h.tokenService.RotateToken(ctx, tokenID, "org", org.ID)
	if errors.Is(err, service.ErrTokenNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if h.auditService != nil {
		if err := h.auditService.Record(ctx, org.ID, &user.ID, "org.token_rotated", partialOrgAuditTokenID(token.ID), ""); err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
	}
	tokenPath := "/orgs/" + org.Slug + "/tokens"
	setOneTimeTokenCookie(w, r, tokenPath, plaintext)
	http.Redirect(w, r, tokenPath, http.StatusSeeOther)
}

func parseOrgTokenExpiry(now time.Time, period, customDate string) (*time.Time, error) {
	now = now.UTC()
	var expiry time.Time
	switch period {
	case "", "never":
		return nil, nil
	case "7d":
		expiry = now.AddDate(0, 0, 7)
	case "1m":
		expiry = now.AddDate(0, 1, 0)
	case "6m":
		expiry = now.AddDate(0, 6, 0)
	case "1y":
		expiry = now.AddDate(1, 0, 0)
	case "custom":
		parsed, err := time.Parse("2006-01-02", customDate)
		if err != nil {
			return nil, err
		}
		expiry = parsed.Add(24*time.Hour - time.Nanosecond)
		if expiry.Before(now) {
			return nil, errors.New("custom expiry date is in the past")
		}
	default:
		return nil, errors.New("unsupported token expiry")
	}
	return &expiry, nil
}

func (h *OrgHandler) renderOrgTokensPage(w http.ResponseWriter, r *http.Request, user *service.User, org *service.Organization, role string, values orgTokenFormValues, newToken string, flash *tmpl.Flash, status int) {
	tokens, err := h.orgService.ListOrgTokens(r.Context(), org.ID)
	if err != nil {
		if newToken == "" {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		flash = &tmpl.Flash{Type: "danger", Message: i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.load_failed")}
		tokens = nil
	}
	data := orgTokensPageData{
		Data:             h.pageData(r, org.Name+" — "+i18n.T(i18n.LangFromContext(r.Context()), "users.org_tokens.title"), user),
		Org:              OrgView{Name: org.Name, Slug: org.Slug},
		Role:             role,
		Tokens:           tokens,
		NewToken:         newToken,
		Name:             values.Name,
		Scope:            values.Scope,
		Expiration:       values.Expiration,
		CustomExpiration: values.CustomExpiration,
		MinimumExpiry:    time.Now().UTC().Format("2006-01-02"),
	}
	if data.Scope == "" {
		data.Scope = "global"
	}
	if data.Expiration == "" {
		data.Expiration = "never"
	}
	if newToken != "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	data.Flash = flash
	w.WriteHeader(status)
	h.renderer.Render(w, "template/org/tokens.tmpl", data)
}
