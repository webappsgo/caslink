package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
)

const maxDatabaseSettingsBody = 16 << 10

type databaseSettingsInput struct {
	Driver        string
	URL           string
	Host          string
	Port          int
	Name          string
	User          string
	TLSMode       string
	Password      *string
	Token         *string
	PasswordClear bool
	TokenClear    bool
	URLSet        bool
}

type databaseFieldError struct {
	field string
	err   error
}

func (e *databaseFieldError) Error() string {
	return fmt.Sprintf("db.%s: %v", e.field, e.err)
}

func (h *AdminHandler) APIDatabaseSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	input, err := decodeDatabaseSettings(w, r)
	if err != nil {
		writeDatabaseSettingsError(w, err)
		return
	}
	keys, err := h.saveDatabaseSettings(input)
	if err != nil {
		writeDatabaseSettingsError(w, err)
		return
	}
	h.recordAudit(r, adminActorID(r), "config.updated", "database", strings.Join(keys, ","))
	h.markRestartSettings(keys...)
	jsonAdminOK(w, map[string]any{"saved": true, "restart_required": true, "driver": input.Driver})
}

func (h *AdminHandler) APIDatabaseSettingsTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	input, err := decodeDatabaseSettings(w, r)
	if err != nil {
		writeDatabaseSettingsError(w, err)
		return
	}
	validationInput := input
	if !input.URLSet {
		validationInput.URL = h.currentDatabaseURL()
	}
	if err := validateDatabaseSettings(validationInput); err != nil {
		writeDatabaseSettingsError(w, err)
		return
	}
	probe := h.databaseConfigForInput(input)
	if h.cfg == nil {
		jsonAdminErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Database settings are unavailable.")
		return
	}
	if !input.URLSet {
		probe.URL = h.currentDatabaseURL()
	}
	if (input.Password == nil || *input.Password == "") && !input.PasswordClear {
		probe.Password = h.currentDatabaseSecret("db.password")
	}
	if (input.Token == nil || *input.Token == "") && !input.TokenClear {
		probe.Token = h.currentDatabaseSecret("db.token")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := store.ProbeDatabaseConnection(ctx, probe, h.cfg.Paths.Data); err != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Database connection failed; check the submitted settings.")
		return
	}
	jsonAdminOK(w, map[string]bool{"ok": true})
}

func decodeDatabaseSettings(w http.ResponseWriter, r *http.Request) (databaseSettingsInput, error) {
	var fields map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDatabaseSettingsBody))
	if decoder.Decode(&fields) != nil || decoder.Decode(new(any)) != io.EOF || fields == nil {
		return databaseSettingsInput{}, errors.New("request must be a JSON object")
	}
	allowed := map[string]bool{
		"driver": true, "url": true, "token": true, "host": true,
		"port": true, "name": true, "user": true, "password": true,
		"tls_mode": true,
	}
	for key := range fields {
		if !allowed[key] {
			return databaseSettingsInput{}, &databaseFieldError{field: key, err: errors.New("unknown setting")}
		}
	}
	var input databaseSettingsInput
	if err := decodeDatabaseText(fields, "driver", &input.Driver, true); err != nil {
		return input, err
	}
	if raw, ok := fields["url"]; ok {
		input.URLSet = true
		if string(raw) != "null" && json.Unmarshal(raw, &input.URL) != nil {
			return input, &databaseFieldError{field: "url", err: errors.New("must be a string or null")}
		}
		input.URL = strings.TrimSpace(input.URL)
	}
	if err := decodeDatabaseText(fields, "host", &input.Host, true); err != nil {
		return input, err
	}
	if raw, ok := fields["port"]; ok {
		if string(raw) == "null" {
			return input, &databaseFieldError{field: "port", err: errors.New("must be an integer between 1 and 65535, or empty")}
		}
		if string(raw) == `""` {
			input.Port = 0
		} else if json.Unmarshal(raw, &input.Port) != nil {
			var text string
			if json.Unmarshal(raw, &text) != nil || text == "" {
				return input, &databaseFieldError{field: "port", err: errors.New("must be an integer between 1 and 65535, or empty")}
			}
			port, err := strconv.Atoi(text)
			if err != nil {
				return input, &databaseFieldError{field: "port", err: errors.New("must be an integer between 1 and 65535, or empty")}
			}
			input.Port = port
		}
		if string(raw) != `""` && input.Port == 0 {
			return input, &databaseFieldError{field: "port", err: errors.New("must be an integer between 1 and 65535, or empty")}
		}
	} else {
		return input, &databaseFieldError{field: "port", err: errors.New("is required")}
	}
	if err := decodeDatabaseText(fields, "name", &input.Name, true); err != nil {
		return input, err
	}
	if err := decodeDatabaseText(fields, "user", &input.User, true); err != nil {
		return input, err
	}
	if err := decodeDatabaseText(fields, "tls_mode", &input.TLSMode, true); err != nil {
		return input, err
	}
	if raw, ok := fields["password"]; ok {
		value, clear, err := decodeDatabaseSecret(raw, "password")
		if err != nil {
			return input, err
		}
		input.Password, input.PasswordClear = value, clear
	}
	if raw, ok := fields["token"]; ok {
		value, clear, err := decodeDatabaseSecret(raw, "token")
		if err != nil {
			return input, err
		}
		input.Token, input.TokenClear = value, clear
	}
	return input, nil
}

func decodeDatabaseText(fields map[string]json.RawMessage, key string, target *string, required bool) error {
	raw, ok := fields[key]
	if !ok {
		if required {
			return &databaseFieldError{field: key, err: errors.New("is required")}
		}
		return nil
	}
	if string(raw) == "null" || json.Unmarshal(raw, target) != nil {
		return &databaseFieldError{field: key, err: errors.New("must be a string")}
	}
	*target = strings.TrimSpace(*target)
	return nil
}

func decodeDatabaseSecret(raw json.RawMessage, key string) (*string, bool, error) {
	if string(raw) == "null" {
		cleared := ""
		return &cleared, true, nil
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return nil, false, &databaseFieldError{field: key, err: errors.New("must be a string or null")}
	}
	return &value, false, nil
}

func validateDatabaseSettings(input databaseSettingsInput) error {
	switch strings.ToLower(input.Driver) {
	case "sqlite", "libsql", "postgres", "mysql", "mariadb", "mssql":
	default:
		return &databaseFieldError{field: "driver", err: errors.New("must be sqlite, libsql, postgres, mysql, mariadb, or mssql")}
	}
	if input.Port < 0 || input.Port > 65535 {
		return &databaseFieldError{field: "port", err: errors.New("must be between 1 and 65535, or empty")}
	}
	switch input.TLSMode {
	case "", "disable", "prefer", "require", "verify-ca", "verify-full":
	default:
		return &databaseFieldError{field: "tls_mode", err: errors.New("must be empty, disable, prefer, require, verify-ca, or verify-full")}
	}
	dbConfig := config.DatabaseConfig{
		Driver: input.Driver, URL: input.URL, Host: input.Host, Port: input.Port,
		Name: input.Name, Username: input.User, SSLMode: input.TLSMode,
	}
	if input.Password != nil {
		dbConfig.Password = *input.Password
	}
	if input.Token != nil {
		dbConfig.Token = *input.Token
	}
	if err := store.ValidateDatabaseConfig(dbConfig); err != nil {
		return &databaseFieldError{field: "url", err: errors.New("is invalid for the selected database driver")}
	}
	if input.URL == "" && input.Driver != "sqlite" && input.Driver != "libsql" && strings.TrimSpace(input.Host) == "" {
		return &databaseFieldError{field: "host", err: errors.New("is required when URL is empty")}
	}
	if input.URL == "" && input.Driver == "libsql" && strings.TrimSpace(input.Host) == "" {
		return &databaseFieldError{field: "url", err: errors.New("is required for libSQL")}
	}
	return nil
}

func (h *AdminHandler) databaseConfigForInput(input databaseSettingsInput) config.DatabaseConfig {
	return config.DatabaseConfig{
		Driver: input.Driver, URL: input.URL, Host: input.Host, Port: input.Port,
		Name: input.Name, Username: input.User, SSLMode: input.TLSMode,
		Password: databaseSecretValue(input.Password), Token: databaseSecretValue(input.Token),
	}
}

func databaseSecretValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func (h *AdminHandler) saveDatabaseSettings(input databaseSettingsInput) ([]string, error) {
	if h.cfg == nil {
		return nil, errors.New("database settings are unavailable")
	}
	validationInput := input
	if !input.URLSet {
		validationInput.URL = h.currentDatabaseURL()
	}
	if err := validateDatabaseSettings(validationInput); err != nil {
		return nil, err
	}
	values := map[string]any{
		"db.driver":   strings.ToLower(input.Driver),
		"db.host":     input.Host,
		"db.port":     input.Port,
		"db.name":     input.Name,
		"db.user":     input.User,
		"db.tls.mode": input.TLSMode,
	}
	secrets := make(map[string]*string)
	if input.URLSet {
		if input.URL == "" {
			values["db.url"] = ""
		} else if config.IsConnectionURLSecret(input.URL) {
			secret, err := h.encryptDatabaseSecret(input.URL)
			if err != nil {
				return nil, errors.New("unable to save database settings")
			}
			secrets["db.url"] = &secret
			values["db.url"] = ""
		} else {
			values["db.url"] = input.URL
		}
	}
	if input.Password != nil && !input.PasswordClear && *input.Password != "" {
		secret, err := h.encryptDatabaseSecret(*input.Password)
		if err != nil {
			return nil, errors.New("unable to save database settings")
		}
		secrets["db.password"] = &secret
	}
	if input.Token != nil && !input.TokenClear && *input.Token != "" {
		secret, err := h.encryptDatabaseSecret(*input.Token)
		if err != nil {
			return nil, errors.New("unable to save database settings")
		}
		secrets["db.token"] = &secret
	}
	keys := []string{"db.driver", "db.host", "db.port", "db.name", "db.user", "db.tls.mode"}
	if input.URLSet {
		keys = append(keys, "db.url")
	}
	if err := config.SetConfigValues(h.configDir, values); err != nil {
		return nil, errors.New("unable to save database settings")
	}
	if input.URLSet && (input.URL == "" || !config.IsConnectionURLSecret(input.URL)) {
		if err := config.RemoveSecretValue(h.configDir, "db.url"); err != nil {
			return nil, errors.New("unable to save database settings")
		}
	}
	for key, value := range secrets {
		if err := config.SetSecretValue(h.configDir, key, *value); err != nil {
			return nil, errors.New("unable to save database settings")
		}
		keys = append(keys, key)
	}
	for _, secret := range []struct {
		key   string
		value *string
		clear bool
	}{{"db.password", input.Password, input.PasswordClear}, {"db.token", input.Token, input.TokenClear}} {
		if secret.clear {
			if err := config.RemoveSecretValue(h.configDir, secret.key); err != nil {
				return nil, errors.New("unable to save database settings")
			}
			keys = append(keys, secret.key)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

func (h *AdminHandler) encryptDatabaseSecret(value string) (string, error) {
	key, err := appcrypto.DecodeKey(h.cfg.Server.Security.EncryptionKey)
	if err != nil {
		return "", err
	}
	return config.EncryptSecretValue(key, value)
}

func (h *AdminHandler) currentDatabaseSecret(key string) string {
	value, found, err := config.GetSecretValue(h.configDir, key)
	if err != nil || !found {
		return ""
	}
	if strings.HasPrefix(value, "enc:v1:") && h.cfg != nil {
		keyBytes, keyErr := appcrypto.DecodeKey(h.cfg.Server.Security.EncryptionKey)
		if keyErr != nil {
			return ""
		}
		plaintext, decryptErr := config.DecryptSecretValue(keyBytes, value)
		if decryptErr != nil {
			return ""
		}
		return plaintext
	}
	return value
}

func writeDatabaseSettingsError(w http.ResponseWriter, err error) {
	var fieldError *databaseFieldError
	if errors.As(err, &fieldError) {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", fieldError.Error())
		return
	}
	if strings.Contains(err.Error(), "request must be") {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save database settings.")
}
