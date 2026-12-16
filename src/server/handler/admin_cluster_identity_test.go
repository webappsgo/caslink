package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestConfigClusterSettingsRendersNoJavaScriptIdentityForm(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/nodes/settings", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigClusterSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{`method="post"`, `action="/server/admin/nodes/settings"`, `name="csrf_token"`, `name="node_id"`, `name="display_name"`, `name="public_url"`} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page missing %q", want)
		}
	}
}

func TestAPIClusterSettingsReturnsPersistedNodeIdentity(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	response := httptest.NewRecorder()
	h.APIClusterSettings(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/nodes/settings", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
			PublicURL   string `json:"public_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.OK || body.Data.ID == "" || body.Data.DisplayName == "" {
		t.Fatalf("identity = %#v, want a successful node identity", body)
	}
}

func TestAPIClusterIdentityUnauthorizedErrorIsLocalized(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	h.clusterService = service.NewClusterService(st)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity?lang=fr", nil)
	response := httptest.NewRecorder()
	handler := i18n.LanguageMiddleware(http.HandlerFunc(h.APIClusterIdentity))
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.token_invalid")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French cluster authentication error %q missing: %s", want, response.Body.String())
	}
}

func TestAPIClusterSettingsRejectsUnknownFieldsAndJoinedIDChange(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	for _, input := range []string{
		`{"display_name":"node","public_url":"https://node.example.com","unexpected":true}`,
		`{"id":"bad/id","display_name":"node","public_url":"https://node.example.com"}`,
	} {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/nodes/settings", strings.NewReader(input))
		response := httptest.NewRecorder()
		h.APIClusterSettings(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("input %s status = %d, want 400: %s", input, response.Code, response.Body.String())
		}
	}
}

func TestAPIClusterAPIKeyAndAutomatedIdentity(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	key := strings.Repeat("k", 64)
	put := httptest.NewRequest(http.MethodPut, "/api/v1/server/admin/nodes/api-key", strings.NewReader(`{"key":"`+key+`"}`))
	putResponse := httptest.NewRecorder()
	h.APIClusterAPIKey(putResponse, put)
	if putResponse.Code != http.StatusOK {
		t.Fatalf("set key status = %d: %s", putResponse.Code, putResponse.Body.String())
	}
	var stored string
	if err := st.ServerDB.QueryRow(`SELECT value FROM srv_cluster_state WHERE key='cluster.api_key_hash'`).Scan(&stored); err != nil {
		t.Fatalf("read stored hash: %v", err)
	}
	if stored == key || len(stored) != 64 {
		t.Fatal("API key was not stored as a hash")
	}
	identity := httptest.NewRecorder()
	unauthorized := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	h.APIClusterIdentity(identity, unauthorized)
	if identity.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated identity status = %d", identity.Code)
	}
	authorized := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	authorized.Header.Set("Authorization", "Bearer "+key)
	identity = httptest.NewRecorder()
	h.APIClusterIdentity(identity, authorized)
	if identity.Code != http.StatusOK || !strings.Contains(identity.Body.String(), `"role": "standalone"`) {
		t.Fatalf("authenticated identity response = %d %s", identity.Code, identity.Body.String())
	}
	invalid := httptest.NewRecorder()
	bad := httptest.NewRequest(http.MethodPut, "/api/v1/server/admin/nodes/api-key", strings.NewReader(`{"key":"short"}`))
	h.APIClusterAPIKey(invalid, bad)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid key status = %d: %s", invalid.Code, invalid.Body.String())
	}
	remove := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/nodes/api-key", nil)
	removeResponse := httptest.NewRecorder()
	h.APIClusterAPIKey(removeResponse, remove)
	if removeResponse.Code != http.StatusOK {
		t.Fatalf("remove key status = %d: %s", removeResponse.Code, removeResponse.Body.String())
	}
}
