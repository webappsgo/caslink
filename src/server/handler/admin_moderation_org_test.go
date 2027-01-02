package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestModerationOrganizationFormErrorsAreLocalized(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/moderation/orgs?lang=fr", strings.NewReader("unexpected=value"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigModerationOrgCreate)).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), i18n.T("fr", "errors.bad_request")) {
		t.Fatalf("moderation form error status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestModerationOrganizationPagesLocalizeEmptyStatesAndInviteCopy(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	listRequest := httptest.NewRequest(http.MethodGet, "/server/admin/moderation/orgs?lang=fr", nil)
	listRequest.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigModerationOrgs)).ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), i18n.T("fr", "admin_config.ui.no_moderation_orgs")) {
		t.Fatalf("French organization list status=%d body=%s", listResponse.Code, listResponse.Body.String())
	}

	inviteRequest := httptest.NewRequest(http.MethodGet, "/server/admin/moderation/orgs/invites?lang=fr", nil)
	inviteRequest.AddCookie(cookie)
	inviteResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigModerationOrgInvites)).ServeHTTP(inviteResponse, inviteRequest)
	inviteBody := inviteResponse.Body.String()
	if inviteResponse.Code != http.StatusOK || !strings.Contains(inviteBody, i18n.T("fr", "admin.org_creation_codes.title")) || !strings.Contains(inviteBody, i18n.T("fr", "admin.org_creation_codes.issue")) || strings.Contains(inviteBody, "Organization creation codes") || strings.Contains(inviteBody, ">Issue code<") || !strings.Contains(inviteBody, `for="creation-code-label"`) || !strings.Contains(inviteBody, `id="creation-code-label"`) {
		t.Fatalf("French organization invite page status=%d body=%s", inviteResponse.Code, inviteResponse.Body.String())
	}
	for _, expected := range []string{
		`class="empty-state"`,
		`class="empty-state-icon"`,
		i18n.T("fr", "admin.org_creation_codes.history"),
		i18n.T("fr", "admin.org_creation_codes.empty_title"),
		i18n.T("fr", "admin.org_creation_codes.empty_message"),
		`href="#creation-code-form"`,
	} {
		if !strings.Contains(inviteBody, expected) {
			t.Errorf("French organization invite history missing %q: %s", expected, inviteBody)
		}
	}
	if strings.Contains(inviteBody, `class="data-table"`) {
		t.Fatal("empty organization invite history rendered a blank table")
	}

	newRequest := httptest.NewRequest(http.MethodGet, "/server/admin/moderation/orgs/new?lang=fr", nil)
	newRequest.AddCookie(cookie)
	newResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigModerationOrgNew)).ServeHTTP(newResponse, newRequest)
	if newResponse.Code != http.StatusOK || !strings.Contains(newResponse.Body.String(), i18n.T("fr", "admin.nav.create_org")) || !strings.Contains(newResponse.Body.String(), i18n.T("fr", "pages.slug")) || strings.Contains(newResponse.Body.String(), "Owner username") {
		t.Fatalf("French organization creation page status=%d body=%s", newResponse.Code, newResponse.Body.String())
	}
}

func TestConfigModerationOrgPagesExposeOnlyOrganizationDetails(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	owner, err := auth.RegisterUser(t.Context(), "sasha-cove", "private-owner@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	orgs := service.NewOrgService(st)
	org, err := orgs.CreateOrganization(t.Context(), owner.ID, "Moderated Org", "moderated-org")
	if err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRequest(http.MethodGet, "/server/admin/moderation/orgs", nil)
	list.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	h.ConfigModerationOrgs(listResponse, list)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), org.Slug) || !strings.Contains(listResponse.Body.String(), requestTimestamp(list, org.CreatedAt)) || strings.Contains(listResponse.Body.String(), owner.Email) {
		t.Fatalf("moderation list status=%d body=%s", listResponse.Code, listResponse.Body.String())
	}
	detail := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/moderation/orgs/"+org.Slug, nil), "slug", org.Slug)
	detail.AddCookie(cookie)
	detailResponse := httptest.NewRecorder()
	h.ConfigModerationOrgDetail(detailResponse, detail)
	if detailResponse.Code != http.StatusOK || !strings.Contains(detailResponse.Body.String(), org.Name) || !strings.Contains(detailResponse.Body.String(), strconv.FormatInt(org.OwnerID, 10)) || strings.Contains(detailResponse.Body.String(), owner.Email) {
		t.Fatalf("moderation detail status=%d body=%s", detailResponse.Code, detailResponse.Body.String())
	}
	frenchDetail := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/moderation/orgs/"+org.Slug+"?lang=fr", nil), "slug", org.Slug)
	frenchDetail.AddCookie(cookie)
	frenchResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigModerationOrgDetail)).ServeHTTP(frenchResponse, frenchDetail)
	if frenchResponse.Code != http.StatusOK || strings.Contains(frenchResponse.Body.String(), "Disable organization") || strings.Contains(frenchResponse.Body.String(), "Delete organization") {
		t.Fatalf("French organization detail page status=%d body=%s", frenchResponse.Code, frenchResponse.Body.String())
	}
}

func TestModerationOrganizationWebActionsAndOneTimeCodeDisclosure(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cookie := seedAdminSession(t, h, auth)
	owner, err := auth.RegisterUser(t.Context(), "nina-cove", "moderation-web-owner@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	createForm := url.Values{"slug": {"moderation-web-org"}, "name": {"Moderation Web Org"}, "owner": {owner.Username}, "csrf_token": {"csrf-test"}}
	create := httptest.NewRequest(http.MethodPost, "/server/admin/moderation/orgs", strings.NewReader(createForm.Encode()))
	create.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	create.AddCookie(cookie)
	createResponse := httptest.NewRecorder()
	h.ConfigModerationOrgCreate(createResponse, create)
	if createResponse.Code != http.StatusSeeOther {
		t.Fatalf("create organization status=%d body=%s", createResponse.Code, createResponse.Body.String())
	}
	org, err := h.orgService.GetModerationOrganization(t.Context(), "moderation-web-org")
	if err != nil {
		t.Fatal(err)
	}
	statusForm := url.Values{"csrf_token": {"csrf-test"}}
	disable := withChiParam(httptest.NewRequest(http.MethodPost, "/server/admin/moderation/orgs/moderation-web-org/disable", strings.NewReader(statusForm.Encode())), "slug", org.Slug)
	disable.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	disable.AddCookie(cookie)
	disableResponse := httptest.NewRecorder()
	h.ConfigModerationOrgDisable(disableResponse, disable)
	if disableResponse.Code != http.StatusSeeOther {
		t.Fatalf("disable organization status=%d body=%s", disableResponse.Code, disableResponse.Body.String())
	}
	detail := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/moderation/orgs/moderation-web-org", nil), "slug", org.Slug)
	detail.AddCookie(cookie)
	detailResponse := httptest.NewRecorder()
	h.ConfigModerationOrgDetail(detailResponse, detail)
	for _, want := range []string{`name="csrf_token"`, `/moderation/orgs/moderation-web-org/enable`, `/moderation/orgs/moderation-web-org/delete`, `name="confirm"`, `name="reason"`} {
		if !strings.Contains(detailResponse.Body.String(), want) {
			t.Errorf("moderation detail omits %q", want)
		}
	}

	h.cfg.Server.Orgs.Creation.Mode = "invite"
	issueForm := url.Values{"label": {"Review team"}, "expires_in_days": {"14"}, "csrf_token": {"csrf-test"}}
	issue := httptest.NewRequest(http.MethodPost, "/server/admin/moderation/orgs/invites", strings.NewReader(issueForm.Encode()))
	issue.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	issue.AddCookie(cookie)
	issueResponse := httptest.NewRecorder()
	h.ConfigModerationOrgInviteCreate(issueResponse, issue)
	if issueResponse.Code != http.StatusSeeOther {
		t.Fatalf("issue invite status=%d body=%s", issueResponse.Code, issueResponse.Body.String())
	}
	var deliveryCookie *http.Cookie
	for _, setCookie := range issueResponse.Result().Cookies() {
		if setCookie.Name == deliveryViewCookieName {
			deliveryCookie = setCookie
		}
	}
	if deliveryCookie == nil || deliveryCookie.Path != "/server/admin/moderation/orgs/invites" || !deliveryCookie.HttpOnly || deliveryCookie.MaxAge != 60 {
		t.Fatalf("creation code delivery cookie is invalid: %#v", deliveryCookie)
	}
	page := httptest.NewRequest(http.MethodGet, "/server/admin/moderation/orgs/invites?lang=fr", nil)
	page.AddCookie(cookie)
	page.AddCookie(deliveryCookie)
	pageResponse := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigModerationOrgInvites)).ServeHTTP(pageResponse, page)
	code := regexp.MustCompile(`ocr_[A-Za-z0-9]{32}`).FindString(pageResponse.Body.String())
	if pageResponse.Code != http.StatusOK || pageResponse.Header().Get("Cache-Control") != "no-store" || code == "" || !strings.Contains(pageResponse.Body.String(), i18n.T("fr", "admin.org_creation_codes.issued")) || !strings.Contains(pageResponse.Body.String(), i18n.T("fr", "admin.org_creation_codes.one_time_notice")) || strings.Contains(pageResponse.Body.String(), "Creation code issued") {
		t.Fatalf("creation code was not disclosed once: status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}
	for _, want := range []string{`class="table-wrapper"`, `class="data-table"`, `<caption class="visually-hidden">`, `scope="col"`, "Review team"} {
		if !strings.Contains(pageResponse.Body.String(), want) {
			t.Errorf("populated organization invite history is missing %q", want)
		}
	}
	secondPage := httptest.NewRequest(http.MethodGet, "/server/admin/moderation/orgs/invites", nil)
	secondPage.AddCookie(cookie)
	secondPage.AddCookie(deliveryCookie)
	secondPageResponse := httptest.NewRecorder()
	h.ConfigModerationOrgInvites(secondPageResponse, secondPage)
	if strings.Contains(secondPageResponse.Body.String(), code) {
		t.Fatal("creation code was disclosed more than once")
	}
}

func TestAPIModerationOrgCreationAndCreationCodes(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Server.Orgs.Creation.Mode = "invite"
	owner, err := auth.RegisterUser(t.Context(), "createdorgowner", "created-org-owner@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	createOrg := httptest.NewRecorder()
	h.APIModerationOrgCreate(createOrg, httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/orgs", strings.NewReader(`{"slug":"created-by-admin","name":"Created By Admin","owner":"`+owner.Username+`"}`)))
	if createOrg.Code != http.StatusCreated || !strings.Contains(createOrg.Body.String(), `"slug": "created-by-admin"`) {
		t.Fatalf("create organization status=%d body=%s", createOrg.Code, createOrg.Body.String())
	}
	issue := httptest.NewRecorder()
	h.APIModerationOrgInvites(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/orgs/invites", strings.NewReader(`{"label":"Review team","expires_in_days":14}`)))
	var response struct {
		Data struct {
			ID    int64  `json:"id"`
			Code  string `json:"code"`
			Label string `json:"label"`
		} `json:"data"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if issue.Code != http.StatusCreated || !strings.HasPrefix(response.Data.Code, "ocr_") || response.Data.Label != "Review team" {
		t.Fatalf("issue code status=%d data=%+v body=%s", issue.Code, response.Data, issue.Body.String())
	}
	if issue.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("one-time creation code cache policy = %q", issue.Header().Get("Cache-Control"))
	}
	list := httptest.NewRecorder()
	h.APIModerationOrgInvites(list, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/moderation/orgs/invites", nil))
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), response.Data.Code) || !strings.Contains(list.Body.String(), `"label": "Review team"`) {
		t.Fatalf("invite list exposed code or omitted label: %s", list.Body.String())
	}
	revokeRequest := withChiParam(httptest.NewRequest(http.MethodDelete, "/invites/1", nil), "invite_id", strconv.FormatInt(response.Data.ID, 10))
	revoke := httptest.NewRecorder()
	h.APIModerationOrgInviteRevoke(revoke, revokeRequest)
	if revoke.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", revoke.Code, revoke.Body.String())
	}
}

func TestOrganizationModerationAPIPrivacyPaginationAndActions(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	owner, err := auth.RegisterUser(t.Context(), "ella-cove", "api-private-owner@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	org, err := h.orgService.CreateOrganization(t.Context(), owner.ID, "API Moderation Org", "api-moderation-org")
	if err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRecorder()
	h.APIModerationOrgs(list, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/moderation/orgs?limit=1&q=API", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), org.Slug) || strings.Contains(list.Body.String(), owner.Email) || !strings.Contains(list.Body.String(), `"next_cursor": null`) {
		t.Fatalf("moderation list status=%d body=%s", list.Code, list.Body.String())
	}
	parameterized := func(method, path, body string) *http.Request {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		return withChiParam(request, "slug", org.Slug)
	}
	disable := httptest.NewRecorder()
	h.APIModerationOrgDisable(disable, parameterized(http.MethodPost, "/disable", ""))
	if disable.Code != http.StatusOK || !strings.Contains(disable.Body.String(), `"status": "disabled"`) {
		t.Fatalf("disable status=%d body=%s", disable.Code, disable.Body.String())
	}
	detail := httptest.NewRecorder()
	h.APIModerationOrgDetail(detail, parameterized(http.MethodGet, "/", ""))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), `"status": "disabled"`) || strings.Contains(detail.Body.String(), owner.Email) {
		t.Fatalf("detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	delete := httptest.NewRecorder()
	h.APIModerationOrgDelete(delete, parameterized(http.MethodDelete, "/", `{"confirm":true,"slug":"api-moderation-org","reason":"Policy violation"}`))
	if delete.Code != http.StatusAccepted || !strings.Contains(delete.Body.String(), `"status": "deleted"`) || !strings.Contains(delete.Body.String(), `"purge_after":`) {
		t.Fatalf("delete status=%d body=%s", delete.Code, delete.Body.String())
	}
}
