package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestDecodeDatabaseSettingsDistinguishesSecretClearFromEmpty(t *testing.T) {
	body := `{"driver":"postgres","url":"","host":"db.example.test","port":5432,"name":"caslink","username":"caslink","ssl_mode":"require","password":"","token":null}`
	input, err := decodeDatabaseSettings(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	if input.Password == nil || *input.Password != "" || input.PasswordClear {
		t.Fatalf("empty password should mean unchanged: %+v", input)
	}
	if input.Token == nil || *input.Token != "" || !input.TokenClear {
		t.Fatalf("null token should mean clear: %+v", input)
	}
}

func TestDecodeDatabaseSettingsRejectsUnknownAndUntypedValues(t *testing.T) {
	for _, body := range []string{
		`{"driver":"sqlite","url":"","host":"","port":"","name":"","username":"","ssl_mode":"","unexpected":true}`,
		`{"driver":"sqlite","url":"","host":"","port":null,"name":"","username":"","ssl_mode":""}`,
		`{"driver":"sqlite","url":"","host":"","port":0,"name":"","username":"","ssl_mode":""}`,
		`{"driver":"sqlite","url":"","host":"","port":"0","name":"","username":"","ssl_mode":""}`,
		`{"driver":"sqlite","url":null,"host":"","port":"","name":"","username":"","ssl_mode":""}`,
	} {
		_, err := decodeDatabaseSettings(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body)))
		if err == nil {
			t.Errorf("decodeDatabaseSettings(%s) succeeded", body)
		}
	}
}

func TestAPIDatabaseSettingsPersistsRedactedSecretsForRestart(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	before := h.cfg.Server.Database
	restartKeys := []string(nil)
	h.markRestartRequired = func(keys []string) { restartKeys = append(restartKeys, keys...) }
	body := `{"driver":"postgres","url":"","host":"db.example.test","port":5432,"name":"caslink","username":"caslink","ssl_mode":"require","password":"database-password","token":""}`
	request := httptest.NewRequest(http.MethodPut, "/api/v1/server/admin/settings/database", strings.NewReader(body))
	response := httptest.NewRecorder()
	h.APIDatabaseSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "database-password") || !strings.Contains(response.Body.String(), `"restart_required": true`) || !strings.Contains(response.Body.String(), `"driver": "postgres"`) {
		t.Fatalf("PUT response exposed a secret or missed restart contract: %s", response.Body.String())
	}
	if !reflect.DeepEqual(h.cfg.Server.Database, before) {
		t.Fatal("saved database settings changed the active in-memory configuration")
	}
	stored, found, err := config.GetSecretValue(h.configDir, "db.password")
	if err != nil || !found || !strings.HasPrefix(stored, "enc:v1:") || strings.Contains(stored, "database-password") {
		t.Fatalf("database password is not encrypted in secrets.yml: found=%t err=%v", found, err)
	}
	if len(restartKeys) == 0 {
		t.Fatal("database save did not mark restart-required settings")
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Saved           bool   `json:"saved"`
			RestartRequired bool   `json:"restart_required"`
			Driver          string `json:"driver"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || !envelope.OK || !envelope.Data.Saved || !envelope.Data.RestartRequired || envelope.Data.Driver != "postgres" {
		t.Fatalf("unexpected success envelope: %+v err=%v body=%s", envelope, err, response.Body.String())
	}
}

func TestAPIDatabaseSettingsRejectsInvalidFieldWithoutSaving(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.Database.Host = "before.example.test"
	body := `{"driver":"unknown","url":"","host":"after.example.test","port":5432,"name":"caslink","username":"caslink","ssl_mode":"prefer"}`
	request := httptest.NewRequest(http.MethodPut, "/api/v1/server/admin/settings/database", strings.NewReader(body))
	response := httptest.NewRecorder()
	h.APIDatabaseSettings(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "db.driver") {
		t.Fatalf("invalid driver response=%d body=%s", response.Code, response.Body.String())
	}
	if h.cfg.Server.Database.Host != "before.example.test" {
		t.Fatal("invalid settings mutated active config")
	}
}

func TestAPIDatabaseSettingsTestDoesNotSaveOrExposeCredential(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	serverConfigPath := filepath.Join(h.configDir, "server.yml")
	secretsPath := filepath.Join(h.configDir, "secrets.yml")
	readOptional := func(file string) ([]byte, bool) {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, false
			}
			t.Fatalf("read %s before connection test: %v", filepath.Base(file), err)
		}
		return data, true
	}
	serverBefore, serverExists := readOptional(serverConfigPath)
	secretsBefore, secretsExist := readOptional(secretsPath)
	secret := "database-probe-secret"
	body := `{"driver":"postgres","url":"","host":"127.0.0.1","port":1,"name":"caslink","username":"caslink","ssl_mode":"require","password":"` + secret + `"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/settings/database/test", strings.NewReader(body))
	response := httptest.NewRecorder()
	h.APIDatabaseSettingsTest(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST status=%d body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), secret) || !strings.Contains(response.Body.String(), "Database connection failed") {
		t.Fatalf("failed connection response exposed a credential or missed its generic error: %s", response.Body.String())
	}
	serverAfter, serverExistsAfter := readOptional(serverConfigPath)
	secretsAfter, secretsExistsAfter := readOptional(secretsPath)
	if serverExistsAfter != serverExists || !reflect.DeepEqual(serverAfter, serverBefore) {
		t.Fatal("database connection test changed server.yml")
	}
	if secretsExistsAfter != secretsExist || !reflect.DeepEqual(secretsAfter, secretsBefore) {
		t.Fatal("database connection test changed secrets.yml")
	}
}

func TestAdminDatabaseFormRejectsZeroPortForSaveAndTest(t *testing.T) {
	for _, action := range []struct {
		name   string
		handle func(*AdminHandler, http.ResponseWriter, *http.Request)
	}{
		{name: "save", handle: (*AdminHandler).AdminDatabaseSave},
		{name: "test", handle: (*AdminHandler).AdminDatabaseTest},
	} {
		t.Run(action.name, func(t *testing.T) {
			h, authService, _ := newAdminTestHandler(t)
			cookie := seedAdminSession(t, h, authService)
			configPath := filepath.Join(h.configDir, "server.yml")
			before, readErr := os.ReadFile(configPath)
			if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
				t.Fatalf("read config before request: %v", readErr)
			}
			beforeExists := readErr == nil

			body := "driver=postgres&url=&host=db.example.test&port=0&name=caslink&username=caslink&ssl_mode=require"
			request := httptest.NewRequest(http.MethodPost, "/server/admin/database", strings.NewReader(body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			action.handle(h, response, request)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("port=0 %s status=%d body=%s", action.name, response.Code, response.Body.String())
			}
			after, readErr := os.ReadFile(configPath)
			if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
				t.Fatalf("read config after request: %v", readErr)
			}
			afterExists := readErr == nil
			if afterExists != beforeExists || (afterExists && !reflect.DeepEqual(after, before)) {
				t.Fatalf("port=0 %s changed persisted settings", action.name)
			}
		})
	}
}

func TestAdminDatabasePageRendersForAuthenticatedAdmin(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/database", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminDatabasePage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("database page status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `id="database-connection-title"`) {
		t.Fatalf("database page content missing: %s", response.Body.String())
	}
}
