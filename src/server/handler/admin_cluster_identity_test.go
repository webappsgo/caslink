package handler

import (
	"context"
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
	identity := h.clusterService.LocalIdentity()
	identity.DisplayName = "Node 10.0.0.5 /etc/caslink"
	identity.PublicURL = "https://node.example.test/?token=qzidentity123&keep=yes"
	h.clusterService.SetLocalIdentity(identity)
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
	if strings.Contains(response.Body.String(), "10.0.0.5") || strings.Contains(response.Body.String(), "/etc/caslink") || strings.Contains(response.Body.String(), "qzidentity123") || !strings.Contains(response.Body.String(), "keep=yes") {
		t.Fatal("cluster identity page did not sanitize configured public values")
	}
}

func TestConfigClusterNodesRendersClusterAPIKeyFormsWithoutJavaScript(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.clusterService = service.NewClusterService(h.store)
	if err := h.clusterService.SetClusterAPIKey(t.Context(), strings.Repeat("k", 64)); err != nil {
		t.Fatalf("set test cluster API key: %v", err)
	}
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/nodes", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigClusterNodes(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{`action="/server/admin/nodes/api-key"`, `action="/server/admin/nodes/api-key/remove"`, `method="post"`, `name="csrf_token"`, `name="key"`, `name="password"`, `name="server_token"`, `name="totp_code"`, `name="reason"`, `SET CLUSTER API KEY`} {
		if !strings.Contains(body, want) {
			t.Errorf("cluster Nodes page missing %q", want)
		}
	}
}

func TestConfigClusterAPIKeySetRequiresTypedConfirmationAndReauthenticates(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	called := false
	h.clusterAPIKeyAction = func(_ context.Context, _ *service.Admin, _ *http.Request, remove bool, key, reason, password, token, totp, challenge, assertion string) error {
		called = true
		if remove || key != strings.Repeat("k", 64) || reason != "scheduled automation" || password != "fresh-password" || token != "" || totp != "123456" || challenge != "" || assertion != "" {
			t.Fatalf("unexpected sensitive action values: remove=%t key_len=%d reason=%q password=%q token=%q totp=%q challenge=%q assertion_len=%d", remove, len(key), reason, password, token, totp, challenge, len(assertion))
		}
		return nil
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/nodes/api-key", strings.NewReader("key="+strings.Repeat("k", 64)+"&password=fresh-password&totp_code=123456&reason=scheduled+automation&confirm=SET+CLUSTER+API+KEY"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigClusterAPIKeySet(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/nodes?cluster_api_key_updated=1" || !called {
		t.Fatalf("action status/location/called = %d/%q/%t", response.Code, response.Header().Get("Location"), called)
	}

	called = false
	invalid := httptest.NewRequest(http.MethodPost, "/server/admin/nodes/api-key", strings.NewReader("key="+strings.Repeat("k", 64)+"&password=fresh-password&totp_code=123456&reason=scheduled+automation&confirm=wrong"))
	invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalid.AddCookie(cookie)
	invalidResponse := httptest.NewRecorder()
	h.ConfigClusterAPIKeySet(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusSeeOther || invalidResponse.Header().Get("Location") != "/server/admin/nodes?error=cluster_api_key_invalid" || called {
		t.Fatalf("invalid confirmation status/location/called = %d/%q/%t", invalidResponse.Code, invalidResponse.Header().Get("Location"), called)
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

func TestAPIClusterIdentityAllowsPreinitConfiguredKeyForSelfDetection(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	key := strings.Repeat("k", 64)
	t.Setenv("CLUSTER_API_KEY", key)
	t.Setenv("CLUSTER_API_SERVER", "https://primary.example.test")
	h.clusterService = service.NewClusterService(st)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	h.APIClusterIdentity(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"role": "standalone"`) {
		t.Fatalf("pre-initialization identity status=%d body=%s", response.Code, response.Body.String())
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
	t.Setenv("CLUSTER_API_KEY", key)
	t.Setenv("CLUSTER_API_SERVER", "https://primary.example.test")
	if _, err := st.ServerDB.Exec(`INSERT INTO srv_cluster_state(key,node_id,value) VALUES('cluster.id','','cluster_test')`); err != nil {
		t.Fatalf("seed cluster identity: %v", err)
	}
	put := httptest.NewRequest(http.MethodPut, "/api/v1/server/admin/nodes/api-key", strings.NewReader(`{"key":"`+key+`","confirm":"SET CLUSTER API KEY","reason":"automation onboarding"}`))
	putResponse := httptest.NewRecorder()
	h.APIClusterAPIKey(putResponse, put)
	if putResponse.Code != http.StatusOK {
		t.Fatalf("set key status = %d: %s", putResponse.Code, putResponse.Body.String())
	}
	if strings.Contains(putResponse.Body.String(), key) {
		t.Fatal("cluster API key response exposed the secret")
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
	if identity.Code != http.StatusOK || !strings.Contains(identity.Body.String(), `"role": "primary"`) {
		t.Fatalf("authenticated identity response = %d %s", identity.Code, identity.Body.String())
	}
	invalid := httptest.NewRecorder()
	bad := httptest.NewRequest(http.MethodPut, "/api/v1/server/admin/nodes/api-key", strings.NewReader(`{"key":"short","confirm":"SET CLUSTER API KEY","reason":"automation onboarding"}`))
	h.APIClusterAPIKey(invalid, bad)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid key status = %d: %s", invalid.Code, invalid.Body.String())
	}
	remove := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/nodes/api-key", strings.NewReader(`{"confirm":"REMOVE CLUSTER API KEY","reason":"automation retired"}`))
	removeResponse := httptest.NewRecorder()
	h.APIClusterAPIKey(removeResponse, remove)
	if removeResponse.Code != http.StatusOK {
		t.Fatalf("remove key status = %d: %s", removeResponse.Code, removeResponse.Body.String())
	}
	removedIdentity := httptest.NewRecorder()
	removedRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/cluster/identity", nil)
	removedRequest.Header.Set("Authorization", "Bearer "+key)
	h.APIClusterIdentity(removedIdentity, removedRequest)
	if removedIdentity.Code != http.StatusUnauthorized {
		t.Fatalf("removed environment key identity status=%d body=%s, want 401", removedIdentity.Code, removedIdentity.Body.String())
	}
}
