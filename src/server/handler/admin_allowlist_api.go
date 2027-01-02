package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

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

func normalizeAllowlistSeed(value string) (string, error) {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		bits := 128
		if address.Is4() {
			bits = 32
		}
		return netip.PrefixFrom(address, bits).String(), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return "", err
	}
	prefix = prefix.Masked()
	if prefix.Addr().Is4In6() {
		bits := prefix.Bits() - 96
		if bits < 0 {
			return "", errors.New("invalid IPv4-mapped prefix")
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), bits).Masked()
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
		entries, err := h.loadAllowlistEntries(r.Context())
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		var selected *allowlistAPIEntry
		for _, entry := range entries {
			if entry.CIDR == wanted {
				selected = &entry
				break
			}
		}
		if selected == nil {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		if selected.AddedBy == "config" {
			respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
			return
		}
		writeCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		result, err := h.store.ServerDB.ExecContext(writeCtx, `DELETE FROM `+h.store.SecurityAllowlistTable()+` WHERE cidr=?`, wanted)
		cancel()
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		removed, err := result.RowsAffected()
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		if removed == 0 {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return
		}
		h.recordAudit(r, adminActorID(r), "security.ip_allowlist_removed", wanted, "")
		if h.refreshAllowlist != nil {
			if err := h.refreshAllowlist(); err != nil {
				respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
				return
			}
		}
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
			entries, err := h.loadAllowlistEntries(r.Context())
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
		entries, err := h.loadAllowlistEntries(r.Context())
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
	entries, err := h.loadAllowlistEntries(r.Context())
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
	if utf8.RuneCountInString(description) > 200 {
		respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.allowlist.invalid_description"))
		return
	}
	if description == "" {
		description = "(no description)"
	}
	entry := allowlistAPIEntry{ID: allowlistEntryID(cidr), CIDR: cidr, Description: description, AddedAt: time.Now().UTC(), AddedBy: by}
	writeCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	_, err = h.store.ServerDB.ExecContext(writeCtx, `INSERT INTO `+h.store.SecurityAllowlistTable()+` (cidr,description,added_at,added_by) VALUES (?,?,?,?)`, entry.CIDR, entry.Description, entry.AddedAt.Format(time.RFC3339Nano), entry.AddedBy)
	cancel()
	if err != nil {
		checkCtx, checkCancel := context.WithTimeout(r.Context(), 5*time.Second)
		existing, lookupErr := h.store.ServerDB.QueryContext(checkCtx, `SELECT 1 FROM `+h.store.SecurityAllowlistTable()+` WHERE cidr=?`, entry.CIDR)
		if lookupErr == nil {
			duplicate := existing.Next()
			_ = existing.Close()
			checkCancel()
			if duplicate {
				respondError(w, http.StatusConflict, i18n.Tr(r, "errors.conflict"))
				return
			}
		} else {
			checkCancel()
		}
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	h.recordAudit(r, adminActorID(r), "security.ip_allowlisted", cidr, "description="+entry.Description)
	if h.refreshAllowlist != nil {
		if err := h.refreshAllowlist(); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
	}
	respondJSON(w, http.StatusCreated, entry)
}

func (h *AdminHandler) loadAllowlistEntries(parent context.Context) ([]allowlistAPIEntry, error) {
	byCIDR := make(map[string]allowlistAPIEntry)
	seeds := h.cfg.Security.Allowlist
	if len(seeds) == 0 {
		seeds = h.cfg.Server.Security.Allowlist
	}
	for _, seed := range seeds {
		cidr, err := normalizeAllowlistSeed(seed.CIDR)
		if err != nil {
			continue
		}
		if _, exists := byCIDR[cidr]; exists {
			continue
		}
		byCIDR[cidr] = allowlistAPIEntry{ID: allowlistEntryID(cidr), CIDR: cidr, Description: strings.TrimSpace(seed.Description), AddedBy: "config"}
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	rows, err := h.store.ServerDB.QueryContext(ctx, `SELECT cidr,description,added_at,added_by FROM `+h.store.SecurityAllowlistTable()+` ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cidr, description, addedAt, addedBy string
		if err := rows.Scan(&cidr, &description, &addedAt, &addedBy); err != nil {
			return nil, err
		}
		normalized, err := normalizeAllowlistCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid stored allowlist entry: %w", err)
		}
		if _, configEntry := byCIDR[normalized]; configEntry {
			continue
		}
		parsedAt, _ := time.Parse(time.RFC3339Nano, addedAt)
		byCIDR[normalized] = allowlistAPIEntry{ID: allowlistEntryID(normalized), CIDR: normalized, Description: description, AddedAt: parsedAt, AddedBy: addedBy}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	entries := make([]allowlistAPIEntry, 0, len(byCIDR))
	for _, entry := range byCIDR {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].CIDR < entries[j].CIDR })
	return entries, nil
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
