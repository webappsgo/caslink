package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestUserConsentAPIAppendsHistoryAndAuditsChanges(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetConsentServices(service.NewUserConsentService(st, service.NewAuditService(st)), service.NewAuditService(st))
	user := seedUser(t, auth, "consent-owner", "consent-owner@example.test")

	request := httptest.NewRequest(http.MethodPatch, "/api/v1/users/consents", strings.NewReader(`{"consents":{"preferences":true,"analytics":false}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIUpdateUserConsents(response, withUser(request, user))
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH consents status = %d: %s", response.Code, response.Body.String())
	}

	get := httptest.NewRecorder()
	h.APIUserConsents(get, withUser(httptest.NewRequest(http.MethodGet, "/api/v1/users/consents", nil), user))
	if get.Code != http.StatusOK {
		t.Fatalf("GET consents status = %d: %s", get.Code, get.Body.String())
	}
	data := decodeAPIResponse(t, get).Data.(map[string]any)
	history := data["history"].([]any)
	if len(history) != 2 {
		t.Fatalf("consent history has %d entries, want 2: %+v", len(history), history)
	}
	latest := data["latest"].(map[string]any)
	if latest["essential"] != true || latest["preferences"] != true || latest["analytics"] != false {
		t.Fatalf("latest consent values = %+v", latest)
	}
	for _, entry := range history {
		row := entry.(map[string]any)
		if row["policy_version"] != h.cfg.Server.Privacy.Consent.Policy.Version || row["source"] != "account_update" {
			t.Fatalf("consent row has caller-controlled or missing metadata: %+v", row)
		}
	}

	if err := h.consentService.Append(context.Background(), user.ID, map[string]bool{"preferences": false}, h.cfg.Server.Privacy.Consent.Policy.Version, "account_update", time.Time{}, "", ""); err != nil {
		t.Fatal(err)
	}
	after, err := h.consentService.List(context.Background(), user.ID)
	if err != nil || len(after) != 3 || after[2].Value {
		t.Fatalf("append-only history after withdrawal = %+v, %v", after, err)
	}
	events, _, err := h.auditService.ListComplianceEvents(context.Background(), 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 || events[0].Action != "compliance.consent_updated" {
		t.Fatalf("consent audit events = %+v", events)
	}
}

func TestUserConsentAPIPatchRejectsInvalidSchemas(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetConsentServices(service.NewUserConsentService(st, service.NewAuditService(st)), service.NewAuditService(st))
	user := seedUser(t, auth, "consent-invalid", "consent-invalid@example.test")
	for _, body := range []string{
		`{"consents":{"essential":true}}`,
		`{"consents":{"preferences":"true"}}`,
		`{"consents":{"unknown":true}}`,
		`{"consents":{"analytics":true},"user_id":2}`,
		`{"consents":{}}`,
	} {
		t.Run(body, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/users/consents", strings.NewReader(body))
			response := httptest.NewRecorder()
			h.APIUpdateUserConsents(response, withUser(request, user))
			if response.Code != http.StatusBadRequest {
				t.Fatalf("PATCH invalid consent schema status = %d, want 400: %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestUserConsentAPIImportsExactCookieSnapshot(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetConsentServices(service.NewUserConsentService(st, service.NewAuditService(st)), service.NewAuditService(st))
	user := seedUser(t, auth, "consent-import", "consent-import@example.test")
	cookie := url.PathEscape(`{"essential":true,"preferences":false,"analytics":true,"timestamp":1704067200}`)
	body, err := json.Marshal(map[string]string{"cookie_consent": cookie})
	if err != nil {
		t.Fatal(err)
	}
	importStarted := time.Now().UTC().Add(-time.Second)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/consents/import", strings.NewReader(string(body)))
	response := httptest.NewRecorder()
	h.APIImportUserConsents(response, withUser(request, user))
	if response.Code != http.StatusCreated {
		t.Fatalf("POST consent import status = %d: %s", response.Code, response.Body.String())
	}
	history, err := h.consentService.List(context.Background(), user.ID)
	if err != nil || len(history) != 3 {
		t.Fatalf("imported consent history = %+v, %v", history, err)
	}
	for _, entry := range history {
		if entry.Source != "user_import" || entry.CreatedAt.Before(importStarted) {
			t.Fatalf("imported consent metadata = %+v", entry)
		}
	}
}

func TestUserConsentAPIImportRejectsNonCanonicalOrExtraCookieFields(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetConsentServices(service.NewUserConsentService(st, service.NewAuditService(st)), service.NewAuditService(st))
	user := seedUser(t, auth, "consent-malformed", "consent-malformed@example.test")
	for name, cookie := range map[string]string{
		"unescaped":          `{"essential":true,"preferences":false,"analytics":true,"timestamp":1704067200}`,
		"duplicate category": url.PathEscape(`{"essential":true,"preferences":false,"preferences":true,"analytics":true,"timestamp":1704067200}`),
		"extra field":        url.PathEscape(`{"essential":true,"preferences":false,"analytics":true,"timestamp":1704067200,"source":"caller"}`),
		"missing field":      url.PathEscape(`{"essential":true,"preferences":false,"timestamp":1704067200}`),
	} {
		t.Run(name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"cookie_consent": cookie})
			request := httptest.NewRequest(http.MethodPost, "/api/v1/users/consents/import", strings.NewReader(string(body)))
			response := httptest.NewRecorder()
			h.APIImportUserConsents(response, withUser(request, user))
			if response.Code != http.StatusBadRequest {
				t.Fatalf("malformed consent import status = %d, want 400: %s", response.Code, response.Body.String())
			}
		})
	}
}
