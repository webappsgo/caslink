package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func TestNormalizeAllowlistCIDRRejectsOverlyBroadPrefixes(t *testing.T) {
	for input, want := range map[string]string{
		"10.0.0.0/8":   "10.0.0.0/8",
		"fd00::/16":    "fd00::/16",
		"192.0.2.1/24": "192.0.2.0/24",
	} {
		got, err := normalizeAllowlistCIDR(input)
		if err != nil || got != want {
			t.Errorf("normalizeAllowlistCIDR(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"0.0.0.0/0", "10.0.0.0/7", "::/0", "fd00::/15"} {
		if _, err := normalizeAllowlistCIDR(input); err == nil {
			t.Errorf("normalizeAllowlistCIDR(%q) accepted an overly broad prefix", input)
		}
	}
}

func TestAPIAllowlistCanonicalCRUDAndCheck(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	refreshes := 0
	h.SetAllowlistRefresh(func() error { refreshes++; return nil })
	post := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.7","description":"monitor"}`))
	post.AddCookie(cookie)
	created := httptest.NewRecorder()
	h.APIAllowlist(created, post)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body=%s", created.Code, created.Body.String())
	}
	if refreshes != 1 {
		t.Fatalf("allowlist refreshes after create = %d, want 1", refreshes)
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			ID          string `json:"id"`
			CIDR        string `json:"cidr"`
			Description string `json:"description"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.ID != "MTkyLjAuMi43LzMy" || result.Data.CIDR != "192.0.2.7/32" || result.Data.Description != "monitor" {
		t.Fatalf("unexpected create response: %+v", result)
	}
	allowed, err := auth.IsAllowlistedIP(context.Background(), "192.0.2.7")
	if err != nil || !allowed {
		t.Fatalf("allowlisted lookup = %v, err=%v", allowed, err)
	}
	checkRouter := chi.NewRouter()
	checkRouter.Get("/api/v1/server/admin/security/allowlist/check/{ip}", h.APIAllowlist)
	check := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/allowlist/check/192.0.2.7", nil)
	check.AddCookie(cookie)
	checkResponse := httptest.NewRecorder()
	checkRouter.ServeHTTP(checkResponse, check)
	var checkResult struct {
		OK   bool `json:"ok"`
		Data struct {
			Allowlisted bool   `json:"allowlisted"`
			CIDR        string `json:"cidr"`
			Description string `json:"description"`
		} `json:"data"`
	}
	if err := json.Unmarshal(checkResponse.Body.Bytes(), &checkResult); err != nil {
		t.Fatal(err)
	}
	if checkResponse.Code != http.StatusOK || !checkResult.OK || !checkResult.Data.Allowlisted || checkResult.Data.CIDR != "192.0.2.7/32" || checkResult.Data.Description != "monitor" {
		t.Fatalf("allowlist check = %d %+v, body=%s", checkResponse.Code, checkResult.Data, checkResponse.Body.String())
	}
	nonMatch := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/allowlist/check/192.0.2.8", nil)
	nonMatch.AddCookie(cookie)
	nonMatchResponse := httptest.NewRecorder()
	checkRouter.ServeHTTP(nonMatchResponse, nonMatch)
	var nonMatchResult struct {
		OK   bool `json:"ok"`
		Data struct {
			Allowlisted bool `json:"allowlisted"`
		} `json:"data"`
	}
	if err := json.Unmarshal(nonMatchResponse.Body.Bytes(), &nonMatchResult); err != nil {
		t.Fatal(err)
	}
	if nonMatchResponse.Code != http.StatusOK || !nonMatchResult.OK || nonMatchResult.Data.Allowlisted {
		t.Fatalf("non-matching allowlist check = %d %+v, body=%s", nonMatchResponse.Code, nonMatchResult.Data, nonMatchResponse.Body.String())
	}
	invalidCheck := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/allowlist/check/not-an-ip", nil)
	invalidCheck.AddCookie(cookie)
	invalidResponse := httptest.NewRecorder()
	checkRouter.ServeHTTP(invalidResponse, invalidCheck)
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid allowlist check status = %d, want %d", invalidResponse.Code, http.StatusUnprocessableEntity)
	}
	duplicate := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.7/32"}`))
	duplicate.AddCookie(cookie)
	duplicateResponse := httptest.NewRecorder()
	h.APIAllowlist(duplicateResponse, duplicate)
	if duplicateResponse.Code != http.StatusConflict {
		t.Fatalf("duplicate status = %d, want %d", duplicateResponse.Code, http.StatusConflict)
	}
	tooLong := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.9","description":"`+strings.Repeat("x", 201)+`"}`))
	tooLong.AddCookie(cookie)
	tooLongResponse := httptest.NewRecorder()
	h.APIAllowlist(tooLongResponse, tooLong)
	if tooLongResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("long description status = %d, want %d", tooLongResponse.Code, http.StatusUnprocessableEntity)
	}
	remove := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/security/allowlist/MTkyLjAuMi43LzMy", nil)
	remove.AddCookie(cookie)
	removeRouter := chi.NewRouter()
	removeRouter.Delete("/api/v1/server/admin/security/allowlist/{id}", h.APIAllowlist)
	removeResponse := httptest.NewRecorder()
	removeRouter.ServeHTTP(removeResponse, remove)
	if removeResponse.Code != http.StatusOK || refreshes != 2 {
		t.Fatalf("remove status=%d refreshes=%d, want status 200 and two refreshes", removeResponse.Code, refreshes)
	}
}

func TestAPIAllowlistMergesConfigSeedsAsReadOnly(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Security.Allowlist = []config.AllowlistConfigEntry{{CIDR: "192.0.2.8", Description: "Monitoring"}, {CIDR: "10.0.0.0/8", Description: "Internal network"}}
	if _, err := h.store.ServerDB.Exec(`INSERT INTO security_allowlist (cidr,description,added_at,added_by) VALUES (?,?,?,?)`, "192.0.2.8/32", "legacy duplicate", "2026-12-01T00:00:00Z", "operator"); err != nil {
		t.Fatalf("insert duplicate table entry: %v", err)
	}
	cookie := seedAdminSession(t, h, auth)
	entries, err := h.loadAllowlistEntries(context.Background())
	if err != nil || len(entries) != 2 || entries[0].CIDR != "10.0.0.0/8" || entries[1].CIDR != "192.0.2.8/32" || entries[1].AddedBy != "config" {
		t.Fatalf("config allowlist entries = %+v, err=%v", entries, err)
	}
	duplicate := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.8/32"}`))
	duplicate.AddCookie(cookie)
	duplicateResponse := httptest.NewRecorder()
	h.APIAllowlist(duplicateResponse, duplicate)
	if duplicateResponse.Code != http.StatusConflict {
		t.Fatalf("config duplicate status = %d, want %d", duplicateResponse.Code, http.StatusConflict)
	}
	remove := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/security/allowlist/MTkyLjAuMi44LzMy", nil)
	remove.AddCookie(cookie)
	removeResponse := httptest.NewRecorder()
	removeRouter := chi.NewRouter()
	removeRouter.Delete("/api/v1/server/admin/security/allowlist/{id}", h.APIAllowlist)
	removeRouter.ServeHTTP(removeResponse, remove)
	if removeResponse.Code != http.StatusConflict {
		t.Fatalf("config delete status = %d, want %d", removeResponse.Code, http.StatusConflict)
	}
	var remaining int
	if err := h.store.ServerDB.QueryRow(`SELECT COUNT(*) FROM security_allowlist WHERE cidr=?`, "192.0.2.8/32").Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("config duplicate table rows after rejected removal=%d err=%v", remaining, err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/admin/security/allowlist", nil)
	pageRequest.AddCookie(cookie)
	pageResponse := httptest.NewRecorder()
	h.ConfigSecurityAllowlist(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || strings.Contains(pageResponse.Body.String(), "/security/allowlist/MTkyLjAuMi44LzMy/delete") {
		t.Fatalf("config-seeded allowlist page is not read-only: status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}
}

func TestLoadAllowlistEntriesHonorsCanceledRequestContext(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.loadAllowlistEntries(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("loadAllowlistEntries() error = %v, want context canceled", err)
	}
	if _, err := h.authService.IsAllowlistedIP(ctx, "192.0.2.7"); !errors.Is(err, context.Canceled) {
		t.Fatalf("IsAllowlistedIP() error = %v, want context canceled", err)
	}
}

func TestAPIAllowlistErrorsAreLocalized(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, h.authService)
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/security/allowlist/invalid?lang=fr", nil)
	request.AddCookie(cookie)
	handler := i18n.LanguageMiddleware(http.HandlerFunc(h.APIAllowlist))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.bad_request")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French allowlist error %q missing: %s", want, response.Body.String())
	}
}

func TestNormalizeAllowlistCIDRMasksNetwork(t *testing.T) {
	got, err := normalizeAllowlistCIDR("192.0.2.9/24")
	if err != nil || got != "192.0.2.0/24" {
		t.Fatalf("normalizeAllowlistCIDR = %q, err=%v", got, err)
	}
}
