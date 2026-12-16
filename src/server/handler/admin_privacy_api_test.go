package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAPIAdminPrivacyReadsAndUpdatesPagePolicy(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/privacy", nil)
	getResponse := httptest.NewRecorder()
	h.APIAdminPrivacy(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET status = %d: %s", getResponse.Code, getResponse.Body.String())
	}
	var response struct {
		Data adminPrivacyAPISettings `json:"data"`
	}
	if err := json.Unmarshal(getResponse.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	if response.Data.Retention.Period == "" || response.Data.Cookies.Essential.Description == "" {
		t.Fatalf("GET omitted page policy fields: %+v", response.Data)
	}
	response.Data.Data.Sold = true
	response.Data.Consent.Message = "Updated consent"
	body, err := json.Marshal(response.Data)
	if err != nil {
		t.Fatal(err)
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/privacy", bytes.NewReader(body))
	patch.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	h.APIAdminPrivacy(patchResponse, patch)
	if patchResponse.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d: %s", patchResponse.Code, patchResponse.Body.String())
	}
	if !h.cfg.Server.Privacy.Data.Sold || h.cfg.Server.Privacy.Consent.Message != "Updated consent" {
		t.Fatalf("privacy policy was not updated: %+v", h.cfg.Server.Privacy)
	}
}

func TestAPIAdminPrivacyRejectsUnsafePolicyURL(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	policy := adminPrivacyAPISettings{Data: h.cfg.Server.Privacy.Data, Consent: h.cfg.Server.Privacy.Consent, Cookies: h.cfg.Server.Privacy.Cookies, Retention: h.cfg.Server.Privacy.Retention, ThirdParty: h.cfg.Server.Privacy.ThirdParty}
	policy.Consent.Policy.URL = "javascript:alert(1)"
	body, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/privacy", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIAdminPrivacy(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("PATCH status = %d, want 400: %s", w.Code, w.Body.String())
	}
}
