package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/server/service"
)

type userConsentsResponse struct {
	Latest  map[string]*bool      `json:"latest"`
	History []service.UserConsent `json:"history"`
}

// APIUserConsents returns the authenticated account's latest choices and full
// append-only consent history.
func (h *UserHandler) APIUserConsents(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if h.consentService == nil {
		respondError(w, http.StatusInternalServerError, "consent history unavailable")
		return
	}
	history, err := h.consentService.List(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "unable to read consent history")
		return
	}
	latest := map[string]*bool{"essential": boolPointer(true), "preferences": nil, "analytics": nil}
	for _, entry := range history {
		latest[entry.Category] = boolPointer(entry.Value)
	}
	respondJSON(w, http.StatusOK, userConsentsResponse{Latest: latest, History: history})
}

// APIUpdateUserConsents appends authenticated account choices with the active
// policy version supplied by the server.
func (h *UserHandler) APIUpdateUserConsents(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		Consents map[string]json.RawMessage `json:"consents"`
	}
	if !decodeUserConsentJSON(w, r, &body) || len(body.Consents) == 0 {
		respondError(w, http.StatusBadRequest, "invalid consent request")
		return
	}
	consents := make(map[string]bool, len(body.Consents))
	for category, raw := range body.Consents {
		if category != "preferences" && category != "analytics" {
			respondError(w, http.StatusBadRequest, "invalid consent category")
			return
		}
		var value bool
		if err := json.Unmarshal(raw, &value); err != nil {
			respondError(w, http.StatusBadRequest, "consent values must be booleans")
			return
		}
		consents[category] = value
	}
	if !h.appendUserConsents(w, r, user.ID, consents, "account_update", time.Time{}) {
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"updated": consents})
}

// APIImportUserConsents binds the current browser snapshot to the authenticated
// account as a user assertion, not as proof of when the choice was made.
func (h *UserHandler) APIImportUserConsents(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body struct {
		CookieConsent string `json:"cookie_consent"`
	}
	if !decodeUserConsentJSON(w, r, &body) || body.CookieConsent == "" {
		respondError(w, http.StatusBadRequest, "invalid consent import")
		return
	}
	decoded, err := url.PathUnescape(body.CookieConsent)
	if err != nil || url.PathEscape(decoded) != body.CookieConsent {
		respondError(w, http.StatusBadRequest, "invalid consent encoding")
		return
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(decoded)); err != nil || !bytes.Equal(compact.Bytes(), []byte(decoded)) {
		respondError(w, http.StatusBadRequest, "invalid consent encoding")
		return
	}
	var snapshot struct {
		Essential   *bool  `json:"essential"`
		Preferences *bool  `json:"preferences"`
		Analytics   *bool  `json:"analytics"`
		Timestamp   *int64 `json:"timestamp"`
	}
	decoder := json.NewDecoder(strings.NewReader(decoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&snapshot); err != nil || snapshot.Essential == nil || snapshot.Preferences == nil || snapshot.Analytics == nil || snapshot.Timestamp == nil || !*snapshot.Essential {
		respondError(w, http.StatusBadRequest, "invalid consent snapshot")
		return
	}
	if err := requireJSONEOF(decoder); err != nil {
		respondError(w, http.StatusBadRequest, "invalid consent snapshot")
		return
	}
	canonical, err := json.Marshal(snapshot)
	if err != nil || !bytes.Equal(canonical, []byte(decoded)) {
		respondError(w, http.StatusBadRequest, "invalid consent snapshot")
		return
	}
	consents := map[string]bool{
		"essential":   *snapshot.Essential,
		"preferences": *snapshot.Preferences,
		"analytics":   *snapshot.Analytics,
	}
	if !h.appendUserConsents(w, r, user.ID, consents, "user_import", time.Time{}) {
		return
	}
	respondJSON(w, http.StatusCreated, map[string]any{"imported": true})
}

func (h *UserHandler) appendUserConsents(w http.ResponseWriter, r *http.Request, userID int64, consents map[string]bool, source string, at time.Time) bool {
	if h.consentService == nil || h.auditService == nil {
		respondError(w, http.StatusInternalServerError, "consent history unavailable")
		return false
	}
	if err := h.consentService.Append(r.Context(), userID, consents, h.cfg.Server.Privacy.Consent.Policy.Version, source, at, realClientIP(r), r.UserAgent()); err != nil {
		respondError(w, http.StatusInternalServerError, "unable to save consent history")
		return false
	}
	return true
}

func decodeUserConsentJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return false
	}
	return requireJSONEOF(decoder) == nil
}

func requireJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func boolPointer(value bool) *bool { return &value }
