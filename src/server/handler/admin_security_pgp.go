package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
)

// AdminSecurityKeypair displays the current project key and its management actions.
func (h *AdminHandler) AdminSecurityKeypair(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "admin.security_keypair.unauthorized"), http.StatusUnauthorized)
		return
	}
	h.renderSecurityKeypair(w, r, "")
}

func (h *AdminHandler) renderSecurityKeypair(w http.ResponseWriter, r *http.Request, errorKey string) {
	meta, found, err := h.store.GetSecurityPGPMetadata(r.Context())
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "admin.security_keypair.load_error"), http.StatusInternalServerError)
		return
	}
	active := false
	if h.pgpManager != nil {
		_, keyErr := h.pgpManager.PublicKey()
		active = keyErr == nil
	}
	admin := h.getAdminFromSession(r)
	data := adminSecurityKeypairData{adminPageData: h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.security_keypair.title"), "security/keypair"), Admin: admin, HasKey: found && !meta.Revoked, Active: active && found && !meta.Revoked, Fingerprint: meta.Fingerprint, CreatedAt: requestTimestamp(r, meta.CreatedAt), ExpiresAt: i18n.T(i18n.LangFromContext(r.Context()), "admin.security_keypair.never")}
	if !meta.ExpiresAt.IsZero() {
		data.ExpiresAt = requestTimestamp(r, meta.ExpiresAt)
	}
	data.PublicKeyURL = config.PathWithBaseURL(r, h.cfg.Server.BaseURL, "/.well-known/pgp-key.asc")
	if errorKey != "" {
		data.Error = i18n.T(i18n.LangFromContext(r.Context()), "admin.security_keypair."+errorKey)
	}
	if r.URL.Query().Get("installation_rotated") == "1" {
		data.Success = i18n.T(i18n.LangFromContext(r.Context()), "admin.security_encryption.rotated")
	}
	h.renderer.Render(w, "template/admin/security/keypair.tmpl", data)
}

type adminSecurityKeypairData struct {
	adminPageData
	Admin        *service.Admin
	HasKey       bool
	Active       bool
	Fingerprint  string
	CreatedAt    string
	ExpiresAt    string
	PublicKeyURL string
	Success      string
}

// AdminSecurityKeypairAction generates, rotates, republishes, or deletes the project keypair.
func (h *AdminHandler) AdminSecurityKeypairAction(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "admin.security_keypair.unauthorized"), http.StatusUnauthorized)
		return
	}
	if h.pgpManager == nil || h.store == nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "admin.security_keypair.unavailable"), http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "admin.security_keypair.invalid_request"), http.StatusBadRequest)
		return
	}
	action := r.FormValue("action")
	for _, routeAction := range []string{"generate", "publish", "rotate", "export", "import", "delete"} {
		if strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/"+routeAction) {
			action = routeAction
			break
		}
	}
	securityEmail := strings.TrimSpace(h.cfg.Server.Contact.Security.Email)
	identity := strings.TrimSpace(h.cfg.Server.Branding.Title)
	if identity == "" {
		identity = "Caslink"
	}
	if securityEmail != "" {
		identity += " Security <" + securityEmail + ">"
	} else {
		identity += " Security"
	}
	var err error
	switch action {
	case "generate":
		var meta securitykey.KeyMetadata
		meta, err = h.pgpManager.Generate(r.Context(), identity)
		if err == nil {
			err = h.store.SaveSecurityPGPMetadata(r.Context(), h.pgpMetadata(meta, false))
			if err != nil {
				_ = h.pgpManager.Delete()
			}
		}
	case "rotate":
		_, err = h.pgpManager.Rotate(r.Context(), identity, func(meta securitykey.KeyMetadata, transform func(string) (string, error)) error {
			return h.store.CommitSecurityPGPRotation(r.Context(), h.pgpMetadata(meta, false), transform)
		})
		if err == nil {
			err = h.updatePGPPublishedHosts(r)
		}
	case "publish", "republish":
		var meta store.SecurityPGPMetadata
		var found bool
		meta, found, err = h.store.GetSecurityPGPMetadata(r.Context())
		if err == nil && !found {
			err = fmt.Errorf("security keypair does not exist")
		}
		if err == nil {
			err = h.pgpManager.PublishCurrent(r.Context(), meta.Fingerprint)
		}
		if err == nil {
			err = h.updatePGPPublishedHosts(r)
		}
	case "export":
		reason := cleanSensitiveReason(r.FormValue("reason"))
		if err = h.confirmSensitiveAdmin(r, admin, r.FormValue("password"), reason); err != nil {
			break
		}
		var key []byte
		key, err = h.pgpManager.ExportPrivate()
		if err != nil {
			break
		}
		err = h.store.ReserveSecurityPGPExport(r.Context(), int64(admin.ID), time.Now().UTC())
		if err != nil {
			break
		}
		if err = h.auditSensitiveKeyAction(r, admin, "security.private_key_exported", reason); err != nil {
			break
		}
		w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="pgp.priv.asc"`)
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(key)
		return
	case "import":
		reason := cleanSensitiveReason(r.FormValue("reason"))
		if err = h.confirmSensitiveAdmin(r, admin, r.FormValue("password"), reason); err != nil {
			break
		}
		file, _, fileErr := r.FormFile("private_key")
		if fileErr != nil {
			err = fmt.Errorf("private key file is required")
			break
		}
		defer func() { _ = file.Close() }()
		data, readErr := io.ReadAll(io.LimitReader(file, (1<<20)+1))
		if readErr != nil {
			err = fmt.Errorf("could not read private key file")
			break
		}
		if len(data) == 0 || len(data) > 1<<20 {
			err = fmt.Errorf("private key file exceeds the size limit")
			break
		}
		var meta securitykey.KeyMetadata
		meta, err = h.pgpManager.ImportPrivate(r.Context(), data, r.FormValue("key_passphrase"), identity, r.FormValue("override_identity") == "on")
		if errors.Is(err, securitykey.ErrIdentityMismatch) {
			h.renderSecurityKeypairError(w, r, "identity_mismatch")
			return
		}
		if err == nil {
			err = h.store.SaveSecurityPGPMetadata(r.Context(), h.pgpMetadata(meta, false))
		}
		if err == nil {
			err = h.auditSensitiveKeyAction(r, admin, "security.private_key_imported", reason)
		}
	case "delete":
		if r.FormValue("confirmation") != "DELETE" {
			err = fmt.Errorf("type DELETE to confirm key removal")
			break
		}
		reason := cleanSensitiveReason(r.FormValue("reason"))
		if err = h.confirmSensitiveAdmin(r, admin, r.FormValue("password"), reason); err != nil {
			break
		}
		if err = h.pgpManager.Delete(); err == nil {
			var meta store.SecurityPGPMetadata
			var found bool
			meta, found, err = h.store.GetSecurityPGPMetadata(r.Context())
			if err == nil && found {
				meta.Revoked = true
				err = h.store.SaveSecurityPGPMetadata(r.Context(), meta)
			}
			if err == nil {
				err = h.auditSensitiveKeyAction(r, admin, "security.private_key_deleted", reason)
			}
		}
	default:
		err = fmt.Errorf("unsupported security key action")
	}
	if err != nil {
		log.Printf("security.keypair_action_failed action=%s admin=%d", action, admin.ID)
		h.renderSecurityKeypairError(w, r, "action_failed")
		return
	}
	h.recordAudit(r, &admin.ID, "security.keypair_"+action, "security/keypair", "")
	http.Redirect(w, r, h.basePath()+"/security/keypair", http.StatusSeeOther)
}

func (h *AdminHandler) renderSecurityKeypairError(w http.ResponseWriter, r *http.Request, key string) {
	h.renderSecurityKeypair(w, r, key)
}

func (h *AdminHandler) confirmSensitiveAdmin(r *http.Request, admin *service.Admin, password, reason string) error {
	if reason == "" {
		return fmt.Errorf("a reason is required")
	}
	if _, err := h.authService.AuthenticateAdmin(r.Context(), admin.Username, password); err != nil {
		return fmt.Errorf("admin password confirmation failed")
	}
	return nil
}

func (h *AdminHandler) auditSensitiveKeyAction(r *http.Request, admin *service.Admin, event, reason string) error {
	if h.auditService == nil {
		return fmt.Errorf("audit logging is unavailable")
	}
	details := "admin_username=" + admin.Username + " reason=" + reason
	return h.auditService.RecordEvent(r.Context(), &admin.ID, "admin", event, "security/keypair", details, realClientIP(r), r.UserAgent())
}

func cleanSensitiveReason(value string) string {
	value = strings.TrimSpace(value)
	if len([]rune(value)) > 300 {
		value = string([]rune(value)[:300])
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return value
}

func (h *AdminHandler) pgpMetadata(meta securitykey.KeyMetadata, revoked bool) store.SecurityPGPMetadata {
	published, _ := json.Marshal(h.pgpManager.PublicationRecords(meta.Fingerprint))
	return store.SecurityPGPMetadata{Fingerprint: meta.Fingerprint, CreatedAt: meta.CreatedAt, ExpiresAt: meta.ExpiresAt, LastRotatedAt: meta.LastRotatedAt, KeyserversPublished: string(published), Revoked: revoked}
}

func (h *AdminHandler) updatePGPPublishedHosts(r *http.Request) error {
	meta, found, err := h.store.GetSecurityPGPMetadata(r.Context())
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("security key metadata is missing")
	}
	encoded, err := json.Marshal(h.pgpManager.PublicationRecords(meta.Fingerprint))
	if err != nil {
		return err
	}
	meta.KeyserversPublished = string(encoded)
	return h.store.SaveSecurityPGPMetadata(r.Context(), meta)
}
