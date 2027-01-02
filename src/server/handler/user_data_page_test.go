package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestUserDataExportPageRendersNoJavaScriptFormsAndOwnedHistory(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "data-page-user", "data-page@example.test")
	if _, _, err := data.CreateRequest(context.Background(), user.ID, "export"); err != nil {
		t.Fatal(err)
	}
	request := withUser(httptest.NewRequest(http.MethodGet, "/users/data/export", nil), user)
	response := httptest.NewRecorder()
	h.UserDataExportPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("page status = %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{`action="/users/data/export"`, `action="/users/data/delete"`, `name="csrf_token"`, "Queued", "type=\"password\""} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("page missing %q", expected)
		}
	}
}

func TestUserDataRequestStatusPageIsOwnerScoped(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	owner := seedUser(t, auth, "data-status-owner", "data-status-owner@example.test")
	other := seedUser(t, auth, "data-status-other", "data-status-other@example.test")
	requestRecord, _, err := data.CreateRequest(context.Background(), owner.ID, "export")
	if err != nil {
		t.Fatal(err)
	}
	withRequestID := func(request *http.Request) *http.Request {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("request_id", requestRecord.ID)
		return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	}
	request := withUser(httptest.NewRequest(http.MethodGet, "/users/data/requests/"+requestRecord.ID, nil), owner)
	response := httptest.NewRecorder()
	h.UserDataRequestStatusPage(response, withRequestID(request))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), requestRecord.ID) || !strings.Contains(response.Body.String(), "Queued") {
		t.Fatalf("owner status page = %d %q", response.Code, response.Body.String())
	}
	request = withUser(httptest.NewRequest(http.MethodGet, "/users/data/requests/"+requestRecord.ID, nil), other)
	response = httptest.NewRecorder()
	h.UserDataRequestStatusPage(response, withRequestID(request))
	if response.Code != http.StatusNotFound {
		t.Fatalf("non-owner status page status=%d, want 404", response.Code)
	}
}

func TestUserDataExportBrowserActionVerifiesPasswordAndQueues(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "data-action-user", "data-action@example.test")
	form := url.Values{
		"password":            {"correct-horse-battery-staple"},
		"second_factor_type":  {""},
		"second_factor_proof": {""},
	}
	request := httptest.NewRequest(http.MethodPost, "/users/data/export", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = requestWithFingerprint(withUser(request, user), strings.Repeat("d", 64))
	response := httptest.NewRecorder()
	h.UserDataExportPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/data/export?requested=1" {
		t.Fatalf("POST status=%d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	requests, err := data.ListRequests(context.Background(), user.ID)
	if err != nil || len(requests) != 1 || requests[0].Kind != "export" || requests[0].Status != "queued" {
		t.Fatalf("requests = %+v, err %v", requests, err)
	}
}

func TestUserDataDeletionBrowserActionRequiresOrganizationOwnershipTransfer(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "data-org-owner", "data-org-owner@example.test")
	if _, err := service.NewOrgService(st).CreateOrganization(context.Background(), user.ID, "Owned Org", "owned-org-browser"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"confirm": {"on"}, "password": {"correct-horse-battery-staple"}}
	request := httptest.NewRequest(http.MethodPost, "/users/data/delete", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = withUser(request, user)
	response := httptest.NewRecorder()
	h.UserDataDeletionPageAction(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "Transfer ownership") {
		t.Fatalf("deletion response = %d %q, want localized ownership-transfer conflict", response.Code, response.Body.String())
	}
	requests, err := data.ListRequests(context.Background(), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(requests) != 0 {
		t.Fatalf("queued deletion requests = %d, want 0", len(requests))
	}
}

func TestUserDataDeletionStatusFormConsumesCapabilityWithoutAccountSession(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "status-page-user", "status-page@example.test")
	requestRecord, _, capability, err := data.CreateDeletionRequest(context.Background(), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(context.Background(), `UPDATE privacy_requests SET run_after=? WHERE id=?`, int64(946684800), requestRecord.ID); err != nil {
		t.Fatal(err)
	}
	if err := data.ProcessNextDeletion(context.Background()); err != nil {
		t.Fatal(err)
	}
	withRequestID := func(request *http.Request) *http.Request {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("request_id", requestRecord.ID)
		return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	}
	getRequest := withRequestID(httptest.NewRequest(http.MethodGet, "/users/data/requests/"+requestRecord.ID+"/status", nil))
	getResponse := httptest.NewRecorder()
	h.UserDataDeletionStatus(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `name="status_capability"`) || strings.Contains(getResponse.Body.String(), capability) {
		t.Fatalf("status GET = %d %q", getResponse.Code, getResponse.Body.String())
	}
	form := url.Values{"status_capability": {capability}}
	postRequest := httptest.NewRequest(http.MethodPost, "/users/data/requests/"+requestRecord.ID+"/status", strings.NewReader(form.Encode()))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResponse := httptest.NewRecorder()
	h.UserDataDeletionStatus(postResponse, withRequestID(postRequest))
	if postResponse.Code != http.StatusOK || !strings.Contains(postResponse.Body.String(), "Completed") || strings.Contains(postResponse.Body.String(), capability) {
		t.Fatalf("status POST = %d %q", postResponse.Code, postResponse.Body.String())
	}
}

func TestUserDataDeletionBrowserShowsNewCapabilityOnce(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "browser-capability-user", "browser-capability@example.test")
	form := url.Values{
		"confirm":            {"on"},
		"password":           {"correct-horse-battery-staple"},
		"second_factor_type": {""},
	}
	request := httptest.NewRequest(http.MethodPost, "/users/data/delete", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request = requestWithFingerprint(withUser(request, user), strings.Repeat("g", 64))
	response := httptest.NewRecorder()
	h.UserDataDeletionPageAction(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Save your one-time deletion status code") {
		t.Fatalf("deletion response = %d %q", response.Code, response.Body.String())
	}
	requests, err := data.ListRequests(context.Background(), user.ID)
	if err != nil || len(requests) != 1 {
		t.Fatalf("deletion requests = %+v, err %v", requests, err)
	}
	var storedHash string
	if err := st.UsersDB.QueryRowContext(context.Background(), `SELECT status_hash FROM privacy_requests WHERE id=?`, requests[0].ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if len(storedHash) != 64 || strings.Contains(response.Body.String(), storedHash) {
		t.Fatalf("stored capability hash length=%d disclosed=%t", len(storedHash), strings.Contains(response.Body.String(), storedHash))
	}
}

func TestUserDataDeletionRequestRevokesCurrentBrowserSession(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	data := service.NewUserDataService(st)
	h.SetUserDataServices(data, nil, nil)
	user := seedUser(t, auth, "deletion-session-user", "deletion-session@example.test")
	sessionID, err := auth.CreateUserSession(context.Background(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"confirm": {"on"}, "password": {"correct-horse-battery-staple"}}
	request := httptest.NewRequest(http.MethodPost, "/users/data/delete", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: sessionID})
	request = requestWithFingerprint(withUser(request, user), strings.Repeat("h", 64))
	response := httptest.NewRecorder()
	h.UserDataDeletionPageAction(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("deletion response = %d: %s", response.Code, response.Body.String())
	}
	if _, err := auth.ValidateUserSession(context.Background(), sessionID); err == nil {
		t.Fatal("deletion request left the current browser session active")
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "user_session" && cookie.MaxAge < 0 {
			return
		}
	}
	t.Fatal("deletion response did not expire the user session cookie")
}
