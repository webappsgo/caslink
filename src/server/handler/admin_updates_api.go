package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/updater"
)

var checkServerUpdate = updater.CheckForUpdateWithBuildEpoch
var stageServerUpdate = updater.StageUpdate

func persistServerUpdateCheck(ctx context.Context, st *store.Store, branch, current string, release *updater.Release) error {
	latest, available := current, false
	if release != nil {
		latest, available = release.TagName, true
	}
	return st.PersistUpdateCheck(ctx, branch, current, latest, available, time.Now().UTC())
}

func updateDeferValue(days int) string {
	if days == 0 {
		return "0"
	}
	return strconv.Itoa(days) + "d"
}

func parseUpdateDeferValue(value string) (int, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if strings.HasSuffix(strings.ToLower(value), "d") {
		days, err := strconv.Atoi(value[:len(value)-1])
		return days, err == nil && days >= 0 && days <= 365
	}
	if days, err := strconv.Atoi(value); err == nil {
		return days, days >= 0 && days <= 365
	}
	duration, err := config.ParseSessionTimeoutDuration(value)
	if err != nil || duration%(24*time.Hour) != 0 {
		return 0, false
	}
	days := int(duration / (24 * time.Hour))
	return days, days >= 0 && days <= 365
}

func updateSettingsJSON(settings config.UpdateConfig) map[string]any {
	return map[string]any{"update": map[string]any{
		"branch":       settings.Branch,
		"auto_install": settings.AutoInstall,
		"defer":        updateDeferValue(settings.DeferDays),
		"min_version": map[string]string{
			"cli":   settings.CLIMinVersion,
			"agent": settings.AgentMinVersion,
		},
	}}
}

func (h *AdminHandler) APIAdminUpdates(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Update settings are unavailable.")
		return
	}
	if h.cfg.Paths.Data == "" {
		jsonAdminErr(w, http.StatusServiceUnavailable, "DATA_PATH_UNAVAILABLE", "Update state is unavailable.")
		return
	}

	stagedVersion, err := stagedServerUpdateVersion(h.cfg.Paths.Data)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "UPDATE_STATE_UNAVAILABLE", "Staged update state could not be read.")
		return
	}
	pending, _, err := pendingServerUpdateVersion()
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "UPDATE_STATE_UNAVAILABLE", "Pending update state could not be read.")
		return
	}

	settings := h.cfg.Server.Update
	if settings.Branch == "" {
		settings.Branch = "stable"
	}
	var staged any
	if stagedVersion != "" {
		staged = stagedVersion
	}
	jsonAdminOK(w, map[string]any{
		"current":        h.version,
		"channel":        settings.Branch,
		"staged":         staged,
		"update_pending": pending,
		"settings":       updateSettingsJSON(settings),
	})
}

func (h *AdminHandler) APIAdminUpdatesPatch(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil || h.configDir == "" {
		jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", "Update settings are unavailable.")
		return
	}
	var body map[string]json.RawMessage
	if !decodeWebAPIJSON(w, r, &body) {
		return
	}
	if len(body) != 1 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "At least one update setting is required.")
		return
	}
	raw, ok := body["update"]
	if !ok {
		jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown update setting.")
		return
	}
	var settingsRaw map[string]json.RawMessage
	if err := json.Unmarshal(raw, &settingsRaw); err != nil || len(settingsRaw) == 0 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "At least one update setting is required.")
		return
	}

	settings := h.cfg.Server.Update
	if settings.Branch == "" {
		settings.Branch = "stable"
	}
	if branchValue, exists := settingsRaw["branch"]; exists {
		var branch string
		canonical, valid := "", false
		if json.Unmarshal(branchValue, &branch) == nil {
			canonical, valid = updater.CanonicalBranch(strings.TrimSpace(branch))
		}
		if !valid {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The update channel must be stable, beta, or devel.")
			return
		}
		settings.Branch = canonical
	}
	values := make(map[string]any, len(settingsRaw)+2)
	for key, value := range settingsRaw {
		if strings.TrimSpace(string(value)) == "null" {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The update setting value is invalid.")
			return
		}
		switch key {
		case "branch":
			var branch string
			if json.Unmarshal(value, &branch) != nil {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The update channel is invalid.")
				return
			}
			canonical, ok := updater.CanonicalBranch(strings.TrimSpace(branch))
			if !ok {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The update channel must be stable, beta, or devel.")
				return
			}
			values["update.branch"] = canonical
		case "auto_install":
			var enabled bool
			if json.Unmarshal(value, &enabled) != nil {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The auto-install setting must be a boolean.")
				return
			}
			settings.AutoInstall = enabled
			values["update.auto_install"] = enabled
		case "defer":
			var rawDefer string
			if err := json.Unmarshal(value, &rawDefer); err != nil {
				rawDefer = strings.TrimSpace(string(value))
			}
			days, valid := parseUpdateDeferValue(rawDefer)
			if !valid {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The update defer period must be between 0 and 365 days.")
				return
			}
			settings.DeferDays = days
			values["update.defer"] = days
		case "min_version":
			var minimums map[string]json.RawMessage
			if err := json.Unmarshal(value, &minimums); err != nil || len(minimums) == 0 {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The minimum versions are invalid.")
				return
			}
			for minimumKey, rawVersion := range minimums {
				var version string
				if json.Unmarshal(rawVersion, &version) != nil {
					jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The minimum version is invalid.")
					return
				}
				version = strings.TrimSpace(version)
				if !validUpdateMinimumVersionForBranch(version, settings.Branch) {
					jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The minimum version is invalid.")
					return
				}
				switch minimumKey {
				case "cli":
					settings.CLIMinVersion = version
					settings.MinVersion.CLI = version
					values["update.min_version.cli"] = version
				case "agent":
					settings.AgentMinVersion = version
					settings.MinVersion.Agent = version
					values["update.min_version.agent"] = version
				default:
					jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown minimum version setting.")
					return
				}
			}
		default:
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown update setting.")
			return
		}
	}
	if err := config.SetConfigValues(h.configDir, values); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Update settings could not be saved.")
		return
	}
	h.cfg.Server.Update = settings
	if h.scheduler != nil {
		h.scheduler.SetUpdateSettings(settings.Branch, settings.AutoInstall, settings.DeferDays)
	}
	h.recordAudit(r, adminActorID(r), "update.settings_changed", "update", "Update policy changed")
	jsonAdminOK(w, map[string]any{"settings": updateSettingsJSON(settings)})
}

func (h *AdminHandler) APIAdminUpdatesCheck(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil || h.version == "" {
		jsonAdminErr(w, http.StatusServiceUnavailable, "UPDATE_CHECK_UNAVAILABLE", "Update checks are unavailable.")
		return
	}
	branch, ok := updater.CanonicalBranch(h.cfg.Server.Update.Branch)
	if !ok {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The configured update channel is invalid.")
		return
	}
	buildEpoch := h.cfg.BuildEpoch
	release, err := checkServerUpdate(r.Context(), h.version, buildEpoch, branch)
	if err != nil {
		jsonAdminErr(w, http.StatusBadGateway, "UPDATE_CHECK_FAILED", "The update source could not be checked.")
		return
	}
	if err := persistServerUpdateCheck(r.Context(), h.store, branch, h.version, release); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "UPDATE_STATE_UNAVAILABLE", "The successful update result could not be saved.")
		return
	}
	latest := h.version
	available := release != nil
	if release != nil {
		latest = release.TagName
	}
	jsonAdminOK(w, map[string]any{
		"current":          h.version,
		"latest":           latest,
		"channel":          branch,
		"update_available": available,
	})
}

func (h *AdminHandler) APIAdminUpdatesApply(w http.ResponseWriter, r *http.Request) {
	if !paths.IsSystemMode() {
		_ = writeIndentedJSON(w, http.StatusConflict, APIResponse{
			OK:      false,
			Error:   "NOT_ELEVATED",
			Message: "The server was not started with update privileges.",
			Data:    map[string]string{"manual_command": "sudo caslink --update yes"},
		})
		return
	}
	if h.cfg == nil || h.cfg.Paths.Data == "" || h.version == "" {
		jsonAdminErr(w, http.StatusServiceUnavailable, "UPDATE_UNAVAILABLE", "Server update is unavailable.")
		return
	}
	if h.updateRestartServer == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "RESTART_UNAVAILABLE", "Server restart is unavailable.")
		return
	}
	stagedVersion, err := stagedServerUpdateVersion(h.cfg.Paths.Data)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "UPDATE_STATE_UNAVAILABLE", "Staged update state could not be read.")
		return
	}
	pending, _, err := pendingServerUpdateVersion()
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "UPDATE_STATE_UNAVAILABLE", "Pending update state could not be read.")
		return
	}
	if stagedVersion != "" || pending {
		jsonAdminErr(w, http.StatusConflict, "UPDATE_PENDING", "A server update is already staged or pending.")
		return
	}
	branch, ok := updater.CanonicalBranch(h.cfg.Server.Update.Branch)
	if !ok {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The configured update channel is invalid.")
		return
	}
	release, err := checkServerUpdate(r.Context(), h.version, h.cfg.BuildEpoch, branch)
	if err != nil {
		jsonAdminErr(w, http.StatusBadGateway, "UPDATE_CHECK_FAILED", "The update source could not be checked.")
		return
	}
	if release == nil {
		jsonAdminErr(w, http.StatusConflict, "NO_UPDATE_AVAILABLE", "There is no newer release to apply.")
		return
	}
	if err := stageServerUpdate(r.Context(), release, h.cfg.Paths.Data); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "UPDATE_STAGE_FAILED", "The server update could not be staged.")
		return
	}
	h.recordAudit(r, adminActorID(r), "update.staged", "update", "version="+release.TagName)
	respondJSON(w, http.StatusAccepted, map[string]string{"status": "restarting", "version": release.TagName})
	h.scheduleUpdateRestart()
}

func (h *AdminHandler) APIAdminUpdatesDismiss(w http.ResponseWriter, r *http.Request) {
	actor := adminActorID(r)
	if actor == nil || h.store == nil || h.store.UsersDB == nil {
		jsonAdminErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "An authenticated Server Admin is required.")
		return
	}
	var body struct {
		Version string `json:"version"`
	}
	if !decodeWebAPIJSON(w, r, &body) {
		return
	}
	body.Version = strings.TrimSpace(body.Version)
	if !validUpdateMinimumVersion(body.Version) || body.Version == "" {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The dismissed version is invalid.")
		return
	}
	prefsService := service.NewAdminPreferenceService(h.store)
	if _, err := prefsService.Get(r.Context(), *actor); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "PREFERENCE_READ_FAILED", "Admin preferences could not be loaded.")
		return
	}
	if err := saveDismissedUpdateVersion(r.Context(), h.store, *actor, body.Version); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "PREFERENCE_SAVE_FAILED", "The update dismissal could not be saved.")
		return
	}
	h.recordAudit(r, actor, "update.dismissed", "update", "version="+body.Version)
	jsonAdminOK(w, map[string]string{"update_dismissed_version": body.Version})
}

func stagedServerUpdateVersion(dataDir string) (string, error) {
	binaryPath := updater.StagedBinaryPath(dataDir)
	metadataPath := updater.StagedUpdateMetadataPath(dataDir)
	_, binaryErr := os.Lstat(binaryPath)
	metadata, metadataErr := os.ReadFile(metadataPath)
	if errors.Is(binaryErr, os.ErrNotExist) && errors.Is(metadataErr, os.ErrNotExist) {
		return "", nil
	}
	if binaryErr != nil || metadataErr != nil {
		return "", errors.New("staged update files are incomplete")
	}
	var staged struct {
		Tag string `json:"tag"`
	}
	if json.Unmarshal(metadata, &staged) != nil || staged.Tag == "" || strings.ContainsAny(staged.Tag, `/\\`) {
		return "", errors.New("staged update metadata is invalid")
	}
	return staged.Tag, nil
}

func pendingServerUpdateVersion() (bool, string, error) {
	executable, err := os.Executable()
	if err != nil {
		return false, "", err
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return false, "", err
	}
	record, err := updater.ReadPendingUpdate(updater.PendingUpdatePath(resolved))
	if errors.Is(err, os.ErrNotExist) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	return true, record.AttemptedVersion, nil
}

func validUpdateMinimumVersion(version string) bool {
	if len(version) > 64 || strings.ContainsAny(version, `/\\\r\n\x00`) {
		return false
	}
	for _, char := range version {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '.' && char != '-' && char != '_' && char != '+' {
			return false
		}
	}
	return true
}

func validUpdateMinimumVersionForBranch(version, branch string) bool {
	version = strings.TrimSpace(version)
	if version == "" {
		return true
	}
	if branch == "" {
		branch = "stable"
	}
	if branch == "stable" {
		parts := strings.Split(version, ".")
		if len(parts) != 3 {
			return false
		}
		for _, part := range parts {
			if part == "" || (len(part) > 1 && part[0] == '0') {
				return false
			}
			for _, char := range part {
				if char < '0' || char > '9' {
					return false
				}
			}
		}
		return true
	}
	if branch != "beta" && branch != "devel" {
		return false
	}
	if len(version) != len("20060102150405-beta") || !strings.HasSuffix(version, "-beta") {
		return false
	}
	_, err := time.Parse("20060102150405-beta", version)
	return err == nil
}

func saveDismissedUpdateVersion(ctx context.Context, db *store.Store, adminID int64, version string) error {
	return db.WriteUsers(ctx, func(tx *sql.Tx) error {
		var raw string
		err := tx.QueryRowContext(ctx, `SELECT preferences_json FROM admin_preferences WHERE admin_id = ?`, adminID).Scan(&raw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		missing := errors.Is(err, sql.ErrNoRows)
		preferences := make(map[string]json.RawMessage)
		if !missing {
			if err := json.Unmarshal([]byte(raw), &preferences); err != nil {
				return err
			}
			if preferences == nil {
				preferences = make(map[string]json.RawMessage)
			}
		}
		dismissed, err := json.Marshal(version)
		if err != nil {
			return err
		}
		preferences["update_dismissed_version"] = dismissed
		encoded, err := json.Marshal(preferences)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if missing {
			_, err = tx.ExecContext(ctx, `INSERT INTO admin_preferences(admin_id,preferences_json,updated_at) VALUES(?,?,?)`, adminID, string(encoded), now)
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE admin_preferences SET preferences_json = ?, updated_at = ? WHERE admin_id = ?`, string(encoded), now, adminID)
		return err
	})
}
