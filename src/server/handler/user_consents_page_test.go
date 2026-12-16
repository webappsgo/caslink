package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestConsentSettingsRendersHistoryAndSavesWithoutJavaScript(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	consents := service.NewUserConsentService(st, service.NewAuditService(st))
	h.SetConsentServices(consents, service.NewAuditService(st))
	user := seedUser(t, auth, "consent-page", "consent-page@example.test")
	if err := consents.Append(context.Background(), user.ID, map[string]bool{"preferences": true, "analytics": false}, h.cfg.Server.Privacy.Consent.Policy.Version, "account_update", time.Now(), "", ""); err != nil {
		t.Fatal(err)
	}
	get := withUser(httptest.NewRequest(http.MethodGet, "/users/consents", nil), user)
	page := httptest.NewRecorder()
	h.ConsentSettings(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("GET consent settings status = %d: %s", page.Code, page.Body.String())
	}
	for _, fragment := range []string{
		`<form method="POST" action="/users/consents">`,
		`name="csrf_token"`, `name="preferences" checked`, `name="analytics"`,
		time.Now().UTC().Format("2006-01-02"),
	} {
		if !strings.Contains(page.Body.String(), fragment) {
			t.Errorf("consent settings page is missing %q", fragment)
		}
	}

	post := httptest.NewRequest(http.MethodPost, "/users/consents", strings.NewReader("csrf_token=test"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.ConsentSettings(response, withUser(post, user))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/consents?saved=1" {
		t.Fatalf("POST consent settings = %d, Location %q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	history, err := consents.List(context.Background(), user.ID)
	if err != nil || len(history) != 4 {
		t.Fatalf("consent browser form history = %+v, %v", history, err)
	}
	if history[2].Value || history[3].Value {
		t.Fatalf("unchecked categories were not saved as false: %+v", history[2:])
	}
}

func TestConsentSettingsRequiresSignedInUser(t *testing.T) {
	h, _, _, _, st := newUserTestHandler(t)
	h.SetConsentServices(service.NewUserConsentService(st, service.NewAuditService(st)), service.NewAuditService(st))
	response := httptest.NewRecorder()
	h.ConsentSettings(response, httptest.NewRequest(http.MethodGet, "/users/consents", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated consent page status = %d, want 401", response.Code)
	}
}
