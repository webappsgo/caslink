package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
)

type allowlistAPIEntry struct {
	ID          string    `json:"id"`
	CIDR        string    `json:"cidr"`
	Description string    `json:"description,omitempty"`
	AddedAt     time.Time `json:"added_at"`
	AddedBy     string    `json:"added_by"`
}

func allowlistMatch(entries []allowlistAPIEntry, address netip.Addr) (allowlistAPIEntry, bool) {
	address = address.Unmap()
	var match allowlistAPIEntry
	matchedBits := -1
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry.CIDR)
		if err != nil {
			continue
		}
		prefix = prefix.Masked()
		if prefix.Contains(address) && prefix.Bits() > matchedBits {
			match = entry
			matchedBits = prefix.Bits()
		}
	}
	return match, matchedBits >= 0
}

func normalizeAllowlistCIDR(value string) (string, error) {
	if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
		address = address.Unmap()
		bits := 128
		if address.Is4() {
			bits = 32
		}
		return netip.PrefixFrom(address, bits).String(), nil
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
	if err != nil {
		return "", err
	}
	prefix = prefix.Masked()
	if prefix.Addr().Is4In6() {
		address := prefix.Addr().Unmap()
		bits := prefix.Bits() - 96
		if bits < 0 {
			return "", errors.New("invalid IPv4-mapped prefix")
		}
		prefix = netip.PrefixFrom(address, bits).Masked()
	}
	minimum := 8
	if prefix.Addr().Is6() {
		minimum = 16
	}
	if prefix.Bits() < minimum {
		return "", errors.New("prefix is too broad")
	}
	return prefix.String(), nil
}

func allowlistEntryID(cidr string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(cidr))
}

func (h *AdminHandler) APIAllowlist(w http.ResponseWriter, r *http.Request) {
	if adminActorID(r) == nil && h.getAdminFromSession(r) == nil {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if r.Method == http.MethodDelete {
		id := chi.URLParam(r, "id")
		decoded, err := base64.RawURLEncoding.DecodeString(id)
		if err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		wanted, err := normalizeAllowlistCIDR(string(decoded))
		if err != nil || allowlistEntryID(wanted) != id {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		entries, err := h.loadAllowlistEntries()
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		filtered := make([]allowlistAPIEntry, 0, len(entries))
		found := false
		for _, entry := range entries {
			if entry.CIDR == wanted {
				found = true
				continue
			}
			filtered = append(filtered, entry)
		}
		if !found {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		if err := h.saveAllowlistEntries(r, filtered); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		h.recordAudit(r, adminActorID(r), "security.ip_allowlist_removed", wanted, "")
		respondJSON(w, http.StatusOK, map[string]bool{"removed": true})
		return
	}
	if r.Method == http.MethodGet {
		if ip := chi.URLParam(r, "ip"); ip != "" {
			address, err := netip.ParseAddr(ip)
			if err != nil {
				respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.allowlist.invalid_cidr"))
				return
			}
			entries, err := h.loadAllowlistEntries()
			if err != nil {
				respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
				return
			}
			entry, allowed := allowlistMatch(entries, address)
			if !allowed {
				respondJSON(w, http.StatusOK, map[string]bool{"allowlisted": false})
				return
			}
			respondJSON(w, http.StatusOK, map[string]any{"allowlisted": true, "cidr": entry.CIDR, "description": entry.Description})
			return
		}
		entries, err := h.loadAllowlistEntries()
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		respondJSON(w, http.StatusOK, entries)
		return
	}
	if r.Method != http.MethodPost {
		respondError(w, http.StatusMethodNotAllowed, i18n.Tr(r, "errors.method_not_allowed"))
		return
	}
	var input struct {
		CIDR        string `json:"cidr"`
		IP          string `json:"ip"`
		Description string `json:"description"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&input) != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	value := input.CIDR
	if value == "" {
		value = input.IP
	}
	cidr, err := normalizeAllowlistCIDR(value)
	if err != nil {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.allowlist.invalid_cidr"))
		return
	}
	entries, err := h.loadAllowlistEntries()
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	for _, entry := range entries {
		if entry.CIDR == cidr {
			respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
			return
		}
	}
	by, err := h.allowlistActor(r)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	description := strings.TrimSpace(input.Description)
	if description == "" {
		description = "(no description)"
	}
	entry := allowlistAPIEntry{ID: allowlistEntryID(cidr), CIDR: cidr, Description: description, AddedAt: time.Now().UTC(), AddedBy: by}
	entries = append(entries, entry)
	if err := h.saveAllowlistEntries(r, entries); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, adminActorID(r), "security.ip_allowlisted", cidr, "description="+entry.Description)
	respondJSON(w, http.StatusCreated, entry)
}

func (h *AdminHandler) loadAllowlistEntries() ([]allowlistAPIEntry, error) {
	value, found, err := h.store.GetConfigValue("security.allowlist_ips")
	if err != nil || !found || strings.TrimSpace(value) == "" {
		return []allowlistAPIEntry{}, err
	}
	var entries []allowlistAPIEntry
	if json.Unmarshal([]byte(value), &entries) == nil {
		return entries, nil
	}
	for _, raw := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' ' }) {
		cidr, err := normalizeAllowlistCIDR(raw)
		if err != nil {
			continue
		}
		entries = append(entries, allowlistAPIEntry{ID: allowlistEntryID(cidr), CIDR: cidr, AddedBy: "config"})
	}
	return entries, nil
}

func (h *AdminHandler) saveAllowlistEntries(r *http.Request, entries []allowlistAPIEntry) error {
	encoded, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	by, err := h.allowlistActor(r)
	if err != nil {
		return err
	}
	return h.store.SetConfigValue("security.allowlist_ips", string(encoded), by)
}

func (h *AdminHandler) allowlistActor(r *http.Request) (string, error) {
	if admin := h.getAdminFromSession(r); admin != nil {
		return admin.Username, nil
	}
	if id := adminActorID(r); id != nil {
		admin, err := h.authService.GetAdminByID(r.Context(), *id)
		if err != nil {
			return "", err
		}
		return admin.Username, nil
	}
	return "unknown", nil
}
