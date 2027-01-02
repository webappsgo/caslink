package handler

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/acmedns"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type domainWebPage struct {
	tmpl.Data
	Kind           string
	DomainBasePath string
	OrgSlug        string
	Domains        []*service.CustomDomain
	Domain         *service.CustomDomain
	DNS            service.DNSInstructions
	SSL            service.SSLStatusInfo
	Providers      []string
	Updated        bool
	Error          string
}

func (h *DomainHandler) UserDomainsPage(w http.ResponseWriter, r *http.Request) {
	h.renderDomainList(w, r, "user", "", "users.domains.title")
}

func (h *DomainHandler) OrgDomainsPage(w http.ResponseWriter, r *http.Request) {
	h.renderDomainList(w, r, "org", chi.URLParam(r, "slug"), "users.domains.org_title")
}

func (h *DomainHandler) UserDomainAddPage(w http.ResponseWriter, r *http.Request) {
	h.addDomainPage(w, r, "user", "")
}

func (h *DomainHandler) OrgDomainAddPage(w http.ResponseWriter, r *http.Request) {
	h.addDomainPage(w, r, "org", chi.URLParam(r, "slug"))
}

func (h *DomainHandler) UserDomainDetailPage(w http.ResponseWriter, r *http.Request) {
	h.renderOwnedDomainPage(w, r, "user", "detail")
}

func (h *DomainHandler) OrgDomainDetailPage(w http.ResponseWriter, r *http.Request) {
	h.renderOwnedDomainPage(w, r, "org", "detail")
}

func (h *DomainHandler) UserDomainTargetAction(w http.ResponseWriter, r *http.Request) {
	h.domainTargetAction(w, r, "user", "")
}

func (h *DomainHandler) OrgDomainTargetAction(w http.ResponseWriter, r *http.Request) {
	h.domainTargetAction(w, r, "org", chi.URLParam(r, "slug"))
}

func (h *DomainHandler) domainTargetAction(w http.ResponseWriter, r *http.Request, ownerType, slug string) {
	_, ownerID, ok := h.domainPageOwner(w, r, ownerType, slug, true)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		h.renderDomainNotFound(w, r)
		return
	}
	if !backupFormHasOnly(r.PostForm, "csrf_token", "target") || (r.FormValue("target") != "" && r.FormValue("target") != "null") {
		h.renderDomainNotFound(w, r)
		return
	}
	domainName := chi.URLParam(r, "domain")
	if _, ok := h.findOwnedDomain(r, ownerType, ownerID, domainName); !ok {
		h.renderDomainNotFound(w, r)
		return
	}
	if _, err := h.domainService.SetDomainTarget(r.Context(), ownerType, ownerID, domainName, nil); err != nil {
		h.renderDomainNotFound(w, r)
		return
	}
	http.Redirect(w, r, domainWebBase(ownerType, slug)+"/"+url.PathEscape(domainName)+"?updated=1", http.StatusSeeOther)
}

func (h *DomainHandler) UserDomainSubdomainsAction(w http.ResponseWriter, r *http.Request) {
	h.domainUseAction(w, r, "user", "", "cover_subdomains")
}

func (h *DomainHandler) UserDomainWebAction(w http.ResponseWriter, r *http.Request) {
	h.domainUseAction(w, r, "user", "", "web_enabled")
}

func (h *DomainHandler) OrgDomainSubdomainsAction(w http.ResponseWriter, r *http.Request) {
	h.domainUseAction(w, r, "org", chi.URLParam(r, "slug"), "cover_subdomains")
}

func (h *DomainHandler) OrgDomainWebAction(w http.ResponseWriter, r *http.Request) {
	h.domainUseAction(w, r, "org", chi.URLParam(r, "slug"), "web_enabled")
}

func (h *DomainHandler) domainUseAction(w http.ResponseWriter, r *http.Request, ownerType, slug, field string) {
	_, ownerID, ok := h.domainPageOwner(w, r, ownerType, slug, true)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", field) {
		h.renderDomainNotFound(w, r)
		return
	}
	value := r.PostFormValue(field)
	if value != "true" && value != "false" {
		h.renderDomainNotFound(w, r)
		return
	}
	enabled := value == "true"
	domainName := chi.URLParam(r, "domain")
	if field == "cover_subdomains" {
		_, err := h.domainService.SetDomainCoverSubdomains(r.Context(), ownerType, ownerID, domainName, enabled)
		if err != nil {
			h.renderDomainNotFound(w, r)
			return
		}
	} else {
		_, err := h.domainService.SetDomainWebEnabled(r.Context(), ownerType, ownerID, domainName, enabled)
		if err != nil {
			h.renderDomainNotFound(w, r)
			return
		}
	}
	http.Redirect(w, r, domainWebBase(ownerType, slug)+"/"+url.PathEscape(domainName)+"?updated=1", http.StatusSeeOther)
}

func (h *DomainHandler) UserDomainDNSPage(w http.ResponseWriter, r *http.Request) {
	h.renderOwnedDomainPage(w, r, "user", "dns")
}

func (h *DomainHandler) OrgDomainDNSPage(w http.ResponseWriter, r *http.Request) {
	h.renderOwnedDomainPage(w, r, "org", "dns")
}

func (h *DomainHandler) UserDomainSSLPage(w http.ResponseWriter, r *http.Request) {
	h.domainSSLPage(w, r, "user")
}

func (h *DomainHandler) OrgDomainSSLPage(w http.ResponseWriter, r *http.Request) {
	h.domainSSLPage(w, r, "org")
}

func (h *DomainHandler) domainSSLPage(w http.ResponseWriter, r *http.Request, ownerType string) {
	slug := ""
	if ownerType == "org" {
		slug = chi.URLParam(r, "slug")
	}
	user, ownerID, ok := h.domainPageOwner(w, r, ownerType, slug, true)
	if !ok {
		return
	}
	domain, ok := h.findOwnedDomain(r, ownerType, ownerID, chi.URLParam(r, "domain"))
	if !ok {
		h.renderDomainNotFound(w, r)
		return
	}
	page := domainWebPage{
		Kind: "ssl", DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug,
		Domain: domain, Providers: acmedns.SupportedProviders(), Updated: r.URL.Query().Get("updated") == "1",
	}
	sort.Strings(page.Providers)
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			page.Error = domainPageText(r, "users.domains.invalid_ssl_form")
			h.renderDomainSSLPage(w, r, user, page)
			return
		}
		var err error
		switch r.FormValue("action") {
		case "configure":
			err = h.configureDomainSSLForm(r, ownerType, ownerID, domain)
		case "renew":
			_, err = h.domainService.IssueDNS01Cert(r.Context(), ownerType, ownerID, domain.Domain)
		default:
			err = model.ErrSSLProviderInvalid
		}
		if err != nil {
			page.Error = domainPageText(r, "users.domains.ssl_operation_failed")
			h.renderDomainSSLPage(w, r, user, page)
			return
		}
		http.Redirect(w, r, domainWebBase(ownerType, slug)+"/"+url.PathEscape(domain.Domain)+"/ssl?updated=1", http.StatusSeeOther)
		return
	}
	page.SSL = h.domainService.SSLStatusFor(r.Context(), domain)
	h.renderDomainSSLPage(w, r, user, page)
}

func (h *DomainHandler) configureDomainSSLForm(r *http.Request, ownerType string, ownerID int64, domain *service.CustomDomain) error {
	challenge := strings.TrimSpace(r.FormValue("challenge"))
	if challenge == "" || challenge == "auto" {
		return nil
	}
	if challenge != "dns-01" {
		return model.ErrSSLProviderInvalid
	}
	var credentials map[string]string
	if err := json.Unmarshal([]byte(r.FormValue("credentials")), &credentials); err != nil || len(credentials) == 0 {
		return model.ErrSSLCredentialsInvalid
	}
	provider := strings.TrimSpace(r.FormValue("provider"))
	if err := h.domainService.SetDNSProvider(r.Context(), ownerType, ownerID, domain.Domain, provider, credentials); err != nil {
		return err
	}
	_, err := h.domainService.IssueDNS01Cert(r.Context(), ownerType, ownerID, domain.Domain)
	return err
}

func (h *DomainHandler) renderDomainSSLPage(w http.ResponseWriter, r *http.Request, user *service.User, page domainWebPage) {
	page.DNS = h.domainService.BuildDNSInstructions(r.Context(), page.Domain)
	page.SSL = h.domainService.SSLStatusFor(r.Context(), page.Domain)
	page.Data = newPageData(h.cfg, r, domainPageText(r, "users.domains.ssl_title"), user)
	h.renderer.Render(w, "template/user/domains.tmpl", page)
}

func (h *DomainHandler) UserDomainDeletePage(w http.ResponseWriter, r *http.Request) {
	h.deleteDomainPage(w, r, "user")
}

func (h *DomainHandler) OrgDomainDeletePage(w http.ResponseWriter, r *http.Request) {
	h.deleteDomainPage(w, r, "org")
}

func (h *DomainHandler) UserDomainVerifyPage(w http.ResponseWriter, r *http.Request) {
	h.verifyDomainPage(w, r, "user")
}

func (h *DomainHandler) OrgDomainVerifyPage(w http.ResponseWriter, r *http.Request) {
	h.verifyDomainPage(w, r, "org")
}

func (h *DomainHandler) renderDomainList(w http.ResponseWriter, r *http.Request, ownerType, slug, title string) {
	user, ownerID, ok := h.domainPageOwner(w, r, ownerType, slug, true)
	if !ok {
		return
	}
	var domains []*service.CustomDomain
	var err error
	if ownerType == "org" {
		domains, err = h.domainService.GetOrgDomains(r.Context(), ownerID)
	} else {
		domains, err = h.domainService.GetUserDomains(r.Context(), ownerID)
	}
	if err != nil {
		http.Error(w, domainPageText(r, "users.domains.load_failed"), http.StatusInternalServerError)
		return
	}
	h.renderDomainPage(w, r, user, domainWebPage{Kind: "list", DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug, Domains: domains}, domainPageText(r, title))
}

func (h *DomainHandler) addDomainPage(w http.ResponseWriter, r *http.Request, ownerType, slug string) {
	user, ownerID, ok := h.domainPageOwner(w, r, ownerType, slug, true)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			h.renderDomainPage(w, r, user, domainWebPage{Kind: "add", DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug, Error: domainPageText(r, "users.domains.invalid_domain")}, domainPageText(r, "users.domains.add_title"))
			return
		}
		created, err := h.domainService.AddDomain(r.Context(), ownerType, ownerID, r.PostFormValue("domain"))
		if err != nil {
			h.renderDomainPage(w, r, user, domainWebPage{Kind: "add", DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug, Error: domainPageText(r, "users.domains.operation_failed")}, domainPageText(r, "users.domains.add_title"))
			return
		}
		http.Redirect(w, r, domainWebBase(ownerType, slug)+"/"+url.PathEscape(created.Domain), http.StatusSeeOther)
		return
	}
	h.renderDomainPage(w, r, user, domainWebPage{Kind: "add", DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug}, domainPageText(r, "users.domains.add_title"))
}

func (h *DomainHandler) renderOwnedDomainPage(w http.ResponseWriter, r *http.Request, ownerType, kind string) {
	slug := ""
	if ownerType == "org" {
		slug = chi.URLParam(r, "slug")
	}
	user, ownerID, ok := h.domainPageOwner(w, r, ownerType, slug, true)
	if !ok {
		return
	}
	domain, ok := h.findOwnedDomain(r, ownerType, ownerID, chi.URLParam(r, "domain"))
	if !ok {
		h.renderDomainNotFound(w, r)
		return
	}
	page := domainWebPage{Kind: kind, DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug, Domain: domain}
	page.DNS = h.domainService.BuildDNSInstructions(r.Context(), domain)
	page.SSL = h.domainService.SSLStatusFor(r.Context(), domain)
	titleKey := "users.domains.detail_title"
	switch kind {
	case "dns":
		titleKey = "users.domains.dns_title"
	case "ssl":
		titleKey = "users.domains.ssl_title"
	}
	h.renderDomainPage(w, r, user, page, domainPageText(r, titleKey))
}

func (h *DomainHandler) verifyDomainPage(w http.ResponseWriter, r *http.Request, ownerType string) {
	slug := ""
	if ownerType == "org" {
		slug = chi.URLParam(r, "slug")
	}
	user, ownerID, ok := h.domainPageOwner(w, r, ownerType, slug, true)
	if !ok {
		return
	}
	domain, ok := h.findOwnedDomain(r, ownerType, ownerID, chi.URLParam(r, "domain"))
	if !ok {
		h.renderDomainNotFound(w, r)
		return
	}
	if err := h.domainService.VerifyDomain(r.Context(), domain.ID); err != nil {
		page := domainWebPage{Kind: "detail", DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug, Domain: domain, DNS: h.domainService.BuildDNSInstructions(r.Context(), domain), Error: domainPageText(r, "users.domains.operation_failed")}
		h.renderDomainPage(w, r, user, page, domainPageText(r, "users.domains.detail_title"))
		return
	}
	http.Redirect(w, r, domainWebBase(ownerType, slug)+"/"+url.PathEscape(domain.Domain), http.StatusSeeOther)
}

func (h *DomainHandler) deleteDomainPage(w http.ResponseWriter, r *http.Request, ownerType string) {
	slug := ""
	if ownerType == "org" {
		slug = chi.URLParam(r, "slug")
	}
	user, ownerID, ok := h.domainPageOwner(w, r, ownerType, slug, true)
	if !ok {
		return
	}
	domain, ok := h.findOwnedDomain(r, ownerType, ownerID, chi.URLParam(r, "domain"))
	if !ok {
		h.renderDomainNotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "confirm") || r.PostFormValue("confirm") != domain.Domain {
			w.WriteHeader(http.StatusBadRequest)
			h.renderDomainPage(w, r, user, domainWebPage{Kind: "delete", DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug, Domain: domain, Error: domainPageText(r, "users.domains.operation_failed")}, domainPageText(r, "users.domains.delete_page_title"))
			return
		}
		if err := h.domainService.DeleteOwnedDomain(r.Context(), ownerType, ownerID, domain.ID); err != nil {
			h.renderDomainPage(w, r, user, domainWebPage{Kind: "delete", DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug, Domain: domain, Error: domainPageText(r, "users.domains.operation_failed")}, domainPageText(r, "users.domains.delete_page_title"))
			return
		}
		http.Redirect(w, r, domainWebBase(ownerType, slug), http.StatusSeeOther)
		return
	}
	h.renderDomainPage(w, r, user, domainWebPage{Kind: "delete", DomainBasePath: domainWebBase(ownerType, slug), OrgSlug: slug, Domain: domain}, domainPageText(r, "users.domains.delete_page_title"))
}

func (h *DomainHandler) domainPageOwner(w http.ResponseWriter, r *http.Request, ownerType, slug string, requireAdmin bool) (*service.User, int64, bool) {
	user, ok := getUserFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return nil, 0, false
	}
	if ownerType == "user" {
		return user, user.ID, true
	}
	org, err := h.orgService.GetOrganizationBySlug(r.Context(), slug)
	if err != nil {
		h.renderDomainNotFound(w, r)
		return nil, 0, false
	}
	_, role, err := h.orgService.IsMember(r.Context(), org.ID, user.ID)
	if err != nil || role == "" || (requireAdmin && role != "owner" && role != "admin") {
		http.Error(w, domainPageText(r, "users.domains.organization_forbidden"), http.StatusForbidden)
		return nil, 0, false
	}
	return user, org.ID, true
}

func (h *DomainHandler) findOwnedDomain(r *http.Request, ownerType string, ownerID int64, name string) (*service.CustomDomain, bool) {
	var domains []*service.CustomDomain
	var err error
	if ownerType == "org" {
		domains, err = h.domainService.GetOrgDomains(r.Context(), ownerID)
	} else {
		domains, err = h.domainService.GetUserDomains(r.Context(), ownerID)
	}
	if err == nil {
		for _, domain := range domains {
			if strings.EqualFold(domain.Domain, name) {
				return domain, true
			}
		}
	}
	return nil, false
}

func (h *DomainHandler) renderDomainPage(w http.ResponseWriter, r *http.Request, user *service.User, page domainWebPage, title string) {
	page.Data = newPageData(h.cfg, r, title, user)
	h.renderer.Render(w, "template/user/domains.tmpl", page)
}

func (h *DomainHandler) renderDomainNotFound(w http.ResponseWriter, r *http.Request) {
	title := domainPageText(r, "users.domains.not_found")
	w.WriteHeader(http.StatusNotFound)
	data := newPageData(h.cfg, r, title, nil)
	data.OnionLocation = ""
	h.renderer.Render(w, "template/page/error.tmpl", themedErrorData{Data: data, Code: http.StatusNotFound, Title: title, Message: title})
}

func domainPageText(r *http.Request, key string) string {
	return i18n.T(i18n.LangFromContext(r.Context()), key)
}

func domainWebBase(ownerType, slug string) string {
	if ownerType == "org" {
		return "/orgs/" + url.PathEscape(slug) + "/domains"
	}
	return "/users/domains"
}
