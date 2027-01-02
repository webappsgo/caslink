package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
)

func TestValidateI2PConfigAcceptsOptionalSAMAndRejectsInvalidValues(t *testing.T) {
	cfg := config.DefaultConfig().Server.I2P
	if got := ValidateI2PConfig(cfg); len(got) != 0 {
		t.Fatalf("default I2P config should be valid, got %v", got)
	}
	cfg.SAMAddress = ""
	if got := ValidateI2PConfig(cfg); len(got) != 0 {
		emptySAMShouldBeValid := got
		t.Fatalf("empty optional SAM address should be valid, got %v", emptySAMShouldBeValid)
	}
	tempFile := filepath.Join(t.TempDir(), "i2pd")
	if err := os.WriteFile(tempFile, []byte("binary"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Binary = tempFile
	if got := ValidateI2PConfig(cfg); len(got) != 0 {
		t.Fatalf("existing binary file should be accepted, got %v", got)
	}
	cfg.SAMAddress, cfg.Binary = "localhost:0", filepath.Join(t.TempDir(), "missing")
	got := ValidateI2PConfig(cfg)
	for _, field := range []string{"sam_address", "binary"} {
		if got[field] == "" {
			t.Errorf("expected validation error for %q, got %v", field, got)
		}
	}
}

func TestI2PValidationMessagesAreLocalized(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/i2p", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	var portMessages, addressMessages map[string]string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		portMessages = localizeI2PValidation(r, map[string]string{
			"sam_address": "invalid_port",
			"binary":      "invalid_binary",
		})
		addressMessages = localizeI2PValidation(r, map[string]string{"sam_address": "invalid_address"})
	})
	i18n.LanguageMiddleware(next).ServeHTTP(response, request)

	want := map[string]string{
		"sam_address": "Le port doit être compris entre 1 et 65535.",
		"binary":      "Le chemin i2pd doit désigner un fichier existant.",
	}
	if portMessages["sam_address"] != want["sam_address"] {
		t.Errorf("localized SAM port message = %q, want %q", portMessages["sam_address"], want["sam_address"])
	}
	if portMessages["binary"] != want["binary"] {
		t.Errorf("localized binary message = %q, want %q", portMessages["binary"], want["binary"])
	}
	if got, wantAddress := addressMessages["sam_address"], "Saisissez une adresse hôte:port valide."; got != wantAddress {
		t.Errorf("localized SAM address message = %q, want %q", got, wantAddress)
	}
}

func TestAPIConfigNetworkI2PReportsCurrentStateAndValidationWithoutSaving(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	get := httptest.NewRecorder()
	h.APIConfigNetworkI2P(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/network/i2p", nil))
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Status i2psvc.Status    `json:"status"`
			Config i2pAdminSettings `json:"config"`
		} `json:"data"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode I2P response: %v", err)
	}
	if get.Code != http.StatusOK || !result.OK || result.Data.Status.State != i2psvc.StateDisabled || result.Data.Status.Provider != i2psvc.ProviderNone {
		t.Fatalf("default I2P response status=%d result=%+v body=%s", get.Code, result, get.Body.String())
	}
	if strings.Contains(get.Body.String(), "virtual_port") || strings.Contains(get.Body.String(), "bootstrap_timeout") || strings.Contains(get.Body.String(), "expose") || !strings.Contains(get.Body.String(), "enabled") {
		t.Fatalf("I2P response must expose only configurable settings: %s", get.Body.String())
	}

	badJSON := httptest.NewRecorder()
	h.APIConfigNetworkI2PValidate(badJSON, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/network/i2p/validate", strings.NewReader("{")))
	if badJSON.Code != http.StatusBadRequest || !strings.Contains(badJSON.Body.String(), "INVALID_JSON") {
		t.Fatalf("invalid JSON response = %d %s", badJSON.Code, badJSON.Body.String())
	}
	badBoolean := httptest.NewRecorder()
	h.APIConfigNetworkI2PValidate(badBoolean, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/network/i2p/validate", strings.NewReader(`{"enabled":"maybe"}`)))
	if badBoolean.Code != http.StatusUnprocessableEntity || !strings.Contains(badBoolean.Body.String(), `"enabled"`) {
		t.Fatalf("invalid enablement boolean response = %d %s", badBoolean.Code, badBoolean.Body.String())
	}
	candidate := h.cfg.Server.I2P
	candidate.SAMAddress = "localhost:0"
	body, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	validate := httptest.NewRecorder()
	h.APIConfigNetworkI2PValidate(validate, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/network/i2p/validate", strings.NewReader(string(body))))
	var validation struct {
		OK   bool `json:"ok"`
		Data struct {
			Valid  bool              `json:"valid"`
			Errors map[string]string `json:"errors"`
		} `json:"data"`
	}
	if err := json.Unmarshal(validate.Body.Bytes(), &validation); err != nil {
		t.Fatal(err)
	}
	if validate.Code != http.StatusOK || !validation.OK || validation.Data.Valid || validation.Data.Errors["sam_address"] == "" {
		t.Fatalf("invalid config validation response = %d %+v body=%s", validate.Code, validation, validate.Body.String())
	}
}

func TestAPIConfigNetworkI2PSavePersistsAndRestartsDisabledManager(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.configDir = t.TempDir()
	h.SetI2PManager(func() *i2psvc.Manager { return nil })
	candidate := h.cfg.Server.I2P
	candidate.Enabled = true
	candidate.Expose = true
	candidate.SetEnabled(true, true)
	body, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/network/i2p", strings.NewReader(string(body)))
	response := httptest.NewRecorder()
	h.APIConfigNetworkI2PSave(response, request)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, response.Body.String()), `"success":true`) {
		t.Fatalf("save response = %d %s", response.Code, response.Body.String())
	}
	reloaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("reload saved I2P config: %v", err)
	}
	if !reloaded.Server.I2P.Enabled || !h.cfg.Server.I2P.Enabled || reloaded.Server.I2P.Expose || h.cfg.Server.I2P.Expose {
		t.Fatalf("I2P config not updated: persisted=%+v live=%+v", reloaded.Server.I2P, h.cfg.Server.I2P)
	}

	invalid := candidate
	invalid.SAMAddress = "localhost:70000"
	invalidBody, _ := json.Marshal(invalid)
	badSave := httptest.NewRecorder()
	h.APIConfigNetworkI2PSave(badSave, httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/network/i2p", strings.NewReader(string(invalidBody))))
	if badSave.Code != http.StatusUnprocessableEntity || h.cfg.Server.I2P.SAMAddress != candidate.SAMAddress {
		t.Fatalf("invalid save response=%d live config=%+v body=%s", badSave.Code, h.cfg.Server.I2P, badSave.Body.String())
	}
}

func TestI2PWebSaveRequiresAdminAndPersistsValidatedSettings(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.configDir = t.TempDir()
	unauthorized := httptest.NewRecorder()
	h.ConfigNetworkI2PSave(unauthorized, httptest.NewRequest(http.MethodPost, "/server/admin/network/i2p", strings.NewReader("enabled=true")))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("anonymous save status=%d, want redirect", unauthorized.Code)
	}
	cookie := seedAdminSession(t, h, auth)
	values := url.Values{
		"enabled": {"true"}, "binary": {""}, "sam_address": {"127.0.0.1:7656"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/i2p", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigNetworkI2PSave(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/network/i2p?saved=1" {
		t.Fatalf("valid save response=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	reloaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.Server.I2P.Enabled || reloaded.Server.I2P.SAMAddress != "127.0.0.1:7656" || reloaded.Server.I2P.Expose {
		t.Fatalf("saved I2P config = %+v", reloaded.Server.I2P)
	}

	values.Set("sam_address", "localhost:70000")
	invalid := httptest.NewRequest(http.MethodPost, "/server/admin/network/i2p", strings.NewReader(values.Encode()))
	invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalid.AddCookie(cookie)
	invalidResponse := httptest.NewRecorder()
	h.ConfigNetworkI2PSave(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusOK || !strings.Contains(invalidResponse.Body.String(), "Port must be between 1 and 65535") {
		t.Fatalf("invalid form response=%d body=%s", invalidResponse.Code, invalidResponse.Body.String())
	}
}

func TestI2PRestartAndRegenerateReportUnavailableAndConfirmationErrors(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	restart := httptest.NewRecorder()
	h.APIConfigNetworkI2PRestart(restart, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/network/i2p/restart", nil))
	if restart.Code != http.StatusServiceUnavailable || !strings.Contains(restart.Body.String(), "I2P_UNAVAILABLE") {
		t.Fatalf("restart without manager = %d %s", restart.Code, restart.Body.String())
	}
	missingConfirmation := httptest.NewRecorder()
	h.APIConfigNetworkI2PRegenerate(missingConfirmation, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/network/i2p/regenerate", strings.NewReader(`{"confirm":false}`)))
	if missingConfirmation.Code != http.StatusBadRequest || !strings.Contains(missingConfirmation.Body.String(), "CONFIRMATION_REQUIRED") {
		t.Fatalf("regenerate without confirmation = %d %s", missingConfirmation.Code, missingConfirmation.Body.String())
	}
	confirmedUnavailable := httptest.NewRecorder()
	h.APIConfigNetworkI2PRegenerate(confirmedUnavailable, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/network/i2p/regenerate", strings.NewReader(`{"confirm":true}`)))
	if confirmedUnavailable.Code != http.StatusServiceUnavailable || !strings.Contains(confirmedUnavailable.Body.String(), "I2P_UNAVAILABLE") {
		t.Fatalf("confirmed regenerate without manager = %d %s", confirmedUnavailable.Code, confirmedUnavailable.Body.String())
	}
	manager := i2psvc.NewManager(context.Background(), i2psvc.Config{}, i2psvc.Directories{})
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	h.SetI2PManager(func() *i2psvc.Manager { return manager })
	failedRestart := httptest.NewRecorder()
	h.APIConfigNetworkI2PRestart(failedRestart, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/network/i2p/restart", nil))
	if failedRestart.Code != http.StatusInternalServerError || !strings.Contains(failedRestart.Body.String(), "RESTART_FAILED") {
		t.Fatalf("failed restart = %d %s", failedRestart.Code, failedRestart.Body.String())
	}
}

func TestI2PWebActionsRequireConfirmationAndAdminSession(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	unauthorized := httptest.NewRecorder()
	h.ConfigNetworkI2PRegeneratePage(unauthorized, httptest.NewRequest(http.MethodPost, "/server/admin/network/i2p/regenerate", strings.NewReader("")))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("anonymous action status=%d, want redirect", unauthorized.Code)
	}
	cookie := seedAdminSession(t, h, auth)
	manager := i2psvc.NewManager(context.Background(), i2psvc.Config{}, i2psvc.Directories{})
	t.Cleanup(func() { _ = manager.Close() })
	h.SetI2PManager(func() *i2psvc.Manager { return manager })
	values := url.Values{"confirm": {"no"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/i2p/regenerate", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigNetworkI2PRegeneratePage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Confirm address regeneration to continue.") {
		t.Fatalf("unconfirmed action response=%d body=%s", response.Code, response.Body.String())
	}
}

func TestI2PSettingsValidationDoesNotSave(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	original := h.cfg.Server.I2P
	values := url.Values{
		"enabled": {"false"}, "binary": {""}, "sam_address": {"127.0.0.1:7656"}, "expose": {"false"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/i2p/validate", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigNetworkI2PValidatePage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "I2P settings are valid.") {
		t.Fatalf("validation response=%d body=%s", response.Code, response.Body.String())
	}
	if h.cfg.Server.I2P != original {
		t.Fatal("validation changed the saved I2P configuration")
	}
}
