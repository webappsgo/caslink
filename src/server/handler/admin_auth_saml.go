package handler

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service/extauth"
)

const samlCertificateUploadLimit = 2 << 20

func decodeSAMLSPMaterial(provider config.SAMLProvider, encryptionKey []byte, configDirs ...string) (*x509.Certificate, *rsa.PrivateKey, error) {
	configDir := ""
	if len(configDirs) > 0 {
		configDir = configDirs[0]
	}
	certificatePEM := provider.SPCertificate
	if provider.SPCertPath != "" {
		path, err := config.ResolveSAMLProviderPath(configDir, provider.SPCertPath)
		if err != nil {
			return nil, nil, err
		}
		contents, err := readSAMLProviderFile(path)
		if err != nil {
			return nil, nil, err
		}
		certificatePEM = string(contents)
	}
	keyPEM := provider.SPPrivateKey
	if strings.HasPrefix(keyPEM, "enc:") {
		plain, err := config.DecryptSecret(encryptionKey, keyPEM)
		if err != nil {
			return nil, nil, fmt.Errorf("decrypt SP private key: %w", err)
		}
		keyPEM = plain
	}
	if provider.SPKeyPath != "" {
		path, err := config.ResolveSAMLProviderPath(configDir, provider.SPKeyPath)
		if err != nil {
			return nil, nil, err
		}
		if err := validateSAMLPrivateKeyFile(path); err != nil {
			return nil, nil, err
		}
		contents, err := readSAMLProviderFile(path)
		if err != nil {
			return nil, nil, err
		}
		keyPEM = string(contents)
	}
	certBlock, _ := pem.Decode([]byte(certificatePEM))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, errors.New("SP certificate is missing or invalid")
	}
	certificate, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse SP certificate: %w", err)
	}
	keyBlock, _ := pem.Decode([]byte(keyPEM))
	if keyBlock == nil {
		return nil, nil, errors.New("SP private key is missing or invalid")
	}
	var key *rsa.PrivateKey
	switch keyBlock.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	default:
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err == nil {
			var ok bool
			key, ok = parsed.(*rsa.PrivateKey)
			if !ok {
				err = errors.New("SP private key must be RSA")
			}
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("parse SP private key: %w", err)
	}
	if err := key.Validate(); err != nil {
		return nil, nil, fmt.Errorf("validate SP private key: %w", err)
	}
	certKey, ok := certificate.PublicKey.(*rsa.PublicKey)
	if !ok || certKey.E != key.E || certKey.N.Cmp(key.N) != 0 {
		return nil, nil, errors.New("SP private key does not match its certificate")
	}
	return certificate, key, nil
}

func readSAMLProviderFile(path string) ([]byte, error) {
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect configured SAML file %s: %w", path, err)
	}
	if pathInfo.Mode()&os.ModeSymlink != 0 || !pathInfo.Mode().IsRegular() || pathInfo.Size() > samlCertificateUploadLimit {
		return nil, fmt.Errorf("configured SAML file %s must be a regular non-symlink file within the size limit", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open configured SAML file %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pathInfo, info) || info.Size() > samlCertificateUploadLimit {
		return nil, fmt.Errorf("configured SAML file %s changed or is invalid", path)
	}
	contents, err := io.ReadAll(io.LimitReader(file, samlCertificateUploadLimit+1))
	if err != nil || len(contents) > samlCertificateUploadLimit {
		return nil, fmt.Errorf("configured SAML file %s is unreadable or too large", path)
	}
	return contents, nil
}

func samlSPMetadata(provider config.SAMLProvider, key []byte, configDirs ...string) ([]byte, *x509.Certificate, error) {
	if provider.SPEntityID == "" || provider.ACSURL == "" {
		return nil, nil, errors.New("SAML SP entity ID and ACS URL are required")
	}
	entityID, err := url.Parse(provider.SPEntityID)
	if err != nil || !validSAMLMetadataURL(entityID) {
		return nil, nil, errors.New("SAML SP entity ID must be an absolute HTTPS URL")
	}
	acsURL, err := url.Parse(provider.ACSURL)
	if err != nil || !validSAMLMetadataURL(acsURL) {
		return nil, nil, errors.New("SAML ACS URL must be an absolute HTTPS URL")
	}
	sloURL := *acsURL
	sloURL.Path = strings.TrimSuffix(sloURL.Path, "/acs") + "/slo/callback"
	certificate, signingKey, err := decodeSAMLSPMaterial(provider, key, configDirs...)
	if err != nil {
		return nil, nil, err
	}
	if certificate.NotAfter.Before(time.Now()) {
		return nil, nil, errors.New("SAML SP certificate has expired")
	}
	if certificate.NotBefore.After(time.Now().Add(5 * time.Minute)) {
		return nil, nil, errors.New("SAML SP certificate is not yet valid")
	}
	sp := &saml.ServiceProvider{
		EntityID:              provider.SPEntityID,
		MetadataURL:           *entityID,
		AcsURL:                *acsURL,
		SloURL:                sloURL,
		Key:                   signingKey,
		Certificate:           certificate,
		SignatureMethod:       dsig.RSASHA256SignatureMethod,
		MetadataValidDuration: 48 * time.Hour,
	}
	metadata, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("marshal SAML SP metadata: %w", err)
	}
	return append([]byte(xml.Header), metadata...), certificate, nil
}

func validSAMLMetadataURL(value *url.URL) bool {
	if value == nil || value.Hostname() == "" || value.User != nil || value.RawQuery != "" || value.Fragment != "" {
		return false
	}
	if value.Scheme == "https" {
		return true
	}
	return value.Scheme == "http" && (value.Hostname() == "localhost" || value.Hostname() == "127.0.0.1" || value.Hostname() == "::1")
}

func samlCertificateSummary(certificate *x509.Certificate) (string, string) {
	fingerprint := sha256.Sum256(certificate.Raw)
	encoded := strings.ToUpper(hex.EncodeToString(fingerprint[:]))
	var formatted strings.Builder
	for i := 0; i < len(encoded); i += 2 {
		if i > 0 {
			formatted.WriteByte(':')
		}
		formatted.WriteString(encoded[i : i+2])
	}
	return formatted.String(), certificate.NotAfter.UTC().Format(time.RFC3339)
}

func (h *AdminHandler) samlCertificatePanel(r *http.Request, provider config.SAMLProvider) string {
	key, keyErr := h.authKey()
	var certificate *x509.Certificate
	var err error
	if keyErr == nil {
		certificate, _, err = decodeSAMLSPMaterial(provider, key, h.configDir)
	} else {
		err = keyErr
	}
	var summary string
	if err == nil {
		fingerprint, expires := samlCertificateSummary(certificate)
		summary = fmt.Sprintf(`<dl><dt>%s</dt><dd class="break-anywhere">%s</dd><dt>%s</dt><dd><time datetime="%s">%s</time></dd></dl>`,
			template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.certificate_fingerprint")), template.HTMLEscapeString(fingerprint),
			template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.certificate_expires")), template.HTMLEscapeString(expires), template.HTMLEscapeString(expires))
	} else {
		summary = `<p>` + template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.certificate_unavailable")) + `</p>`
	}
	base := template.HTMLEscapeString(h.basePath() + "/security/auth/saml/" + url.PathEscape(provider.Name))
	csrf := template.HTMLEscapeString(csrfToken(r))
	return fmt.Sprintf(`<section class="card"><h2>%s</h2>%s
<p><a class="btn btn-secondary" href="%s/metadata">%s</a></p>
<form method="post" enctype="multipart/form-data" action="%s/certificate">
<input type="hidden" name="csrf_token" value="%s">
<label for="saml-cert-mode">%s</label><select id="saml-cert-mode" name="mode"><option value="generate">%s</option><option value="upload">%s</option></select>
<label for="saml-cert-file">%s</label><input id="saml-cert-file" type="file" name="certificate" accept=".pem,.crt,.cer">
<label for="saml-key-file">%s</label><input id="saml-key-file" type="file" name="private_key" accept=".pem,.key">
<button class="btn btn-primary" type="submit">%s</button></form></section>`,
		template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.certificate_title")), summary,
		base, template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.sp_metadata")), base, csrf,
		template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.certificate_mode")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.certificate_generate")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.certificate_upload")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.sp_certificate")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.sp_private_key")),
		template.HTMLEscapeString(i18n.Tr(r, "admin_auth_providers.certificate_save")))
}

func (h *AdminHandler) SAMLMetadata(w http.ResponseWriter, r *http.Request) {
	h.writeSAMLMetadata(w, r, false)
}

func (h *AdminHandler) AdminSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	h.writeSAMLMetadata(w, r, true)
}

func (h *AdminHandler) APIPublicSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	h.writeSAMLMetadata(w, r, false)
}

func (h *AdminHandler) APIAdminSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	h.writeSAMLMetadata(w, r, true)
}

func (h *AdminHandler) writeSAMLMetadata(w http.ResponseWriter, r *http.Request, admin bool) {
	name := chi.URLParam(r, "provider")
	if !admin && !h.cfg.Server.Auth.SAML.Enabled {
		http.NotFound(w, r)
		return
	}
	idx := h.cfg.Server.Auth.SAML.Index(name)
	if idx == -1 {
		http.NotFound(w, r)
		return
	}
	if !admin && !h.cfg.Server.Auth.SAML.Providers[idx].IsEnabled() {
		http.NotFound(w, r)
		return
	}
	if !admin && !h.cfg.Server.Auth.SAML.Providers[idx].IsEnabled() {
		http.NotFound(w, r)
		return
	}
	key, err := h.authKey()
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	metadata, _, err := samlSPMetadata(h.cfg.Server.Auth.SAML.Providers[idx], key, h.configDir)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if admin {
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`-metadata.xml"`)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(metadata)
}

func (h *AdminHandler) SAMLCertificateAction(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	name := chi.URLParam(r, "provider")
	if err := h.updateSAMLProviderCertificate(w, r, name); err != nil {
		if errors.Is(err, errAuthNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, h.basePath()+"/security/auth/saml/"+url.PathEscape(name)+"?err="+url.QueryEscape("operation_failed"), http.StatusSeeOther)
		return
	}
	h.recordAudit(r, &admin.ID, "auth_saml_certificate_changed", "saml:"+name, "")
	http.Redirect(w, r, h.basePath()+"/security/auth/saml/"+url.PathEscape(name)+"?saved=certificate", http.StatusSeeOther)
}

func (h *AdminHandler) APIUpdateSAMLCertificate(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "provider")
	if err := h.updateSAMLProviderCertificate(w, r, name); err != nil {
		if errors.Is(err, errAuthNotFound) {
			jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", i18n.Tr(r, "admin_auth_providers.not_found"))
			return
		}
		if errors.Is(err, errSAMLConfigSave) {
			jsonAdminErr(w, http.StatusInternalServerError, "PERSISTENCE_FAILED", i18n.Tr(r, "admin_auth_providers.operation_failed"))
			return
		}
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_CERTIFICATE", i18n.Tr(r, "admin_auth_providers.invalid_configuration"))
		return
	}
	h.recordAudit(r, apiActorID(r), "auth_saml_certificate_changed", "saml:"+name, "")
	idx := h.cfg.Server.Auth.SAML.Index(name)
	key, err := h.authKey()
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "CERTIFICATE_UNAVAILABLE", i18n.Tr(r, "admin_auth_providers.operation_failed"))
		return
	}
	certificate, _, err := decodeSAMLSPMaterial(h.cfg.Server.Auth.SAML.Providers[idx], key, h.configDir)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "CERTIFICATE_UNAVAILABLE", i18n.Tr(r, "admin_auth_providers.operation_failed"))
		return
	}
	fingerprint, expires := samlCertificateSummary(certificate)
	jsonAdminOK(w, map[string]string{"fingerprint": fingerprint, "expires_at": expires})
}

var errSAMLConfigSave = errors.New("persist SAML certificate configuration")

func (h *AdminHandler) updateSAMLProviderCertificate(w http.ResponseWriter, r *http.Request, name string) error {
	idx := h.cfg.Server.Auth.SAML.Index(name)
	if idx == -1 {
		return errAuthNotFound
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" {
		return errors.New("certificate request must use multipart/form-data")
	}
	r.Body = http.MaxBytesReader(w, r.Body, samlCertificateUploadLimit*2+(64<<10))
	if err := r.ParseMultipartForm(samlCertificateUploadLimit * 2); err != nil {
		return errors.New("invalid multipart certificate request")
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	for key := range r.MultipartForm.Value {
		if key != "mode" && key != "csrf_token" {
			return errors.New("unknown certificate form field")
		}
	}
	for key := range r.MultipartForm.File {
		if key != "certificate" && key != "private_key" {
			return errors.New("unknown certificate file field")
		}
	}
	provider := h.cfg.Server.Auth.SAML.Providers[idx]
	mode := r.FormValue("mode")
	var certificatePEM, privateKeyPEM string
	switch mode {
	case "generate":
		if len(r.MultipartForm.File) != 0 {
			return errors.New("certificate generation does not accept uploaded files")
		}
		var err error
		certificatePEM, privateKeyPEM, err = extauth.GenerateSAMLSPKeyPair(provider.Name, provider.SPEntityID, provider.CertExpiryDays)
		if err != nil {
			return err
		}
		autoGenerate := true
		provider.AutoGenerateCert = &autoGenerate
		provider.SPCertPath, provider.SPKeyPath = "", ""
	case "upload":
		certificateFile, certificateHeader, err := r.FormFile("certificate")
		if err != nil {
			return errors.New("certificate file is required")
		}
		certificatePEMBytes, err := readLimitedMultipartFile(certificateFile, certificateHeader.Size)
		_ = certificateFile.Close()
		if err != nil {
			return err
		}
		keyFile, keyHeader, err := r.FormFile("private_key")
		if err != nil {
			return errors.New("private key file is required")
		}
		privateKeyBytes, err := readLimitedMultipartFile(keyFile, keyHeader.Size)
		_ = keyFile.Close()
		if err != nil {
			return err
		}
		certificatePEM, privateKeyPEM = string(certificatePEMBytes), string(privateKeyBytes)
		autoGenerate := false
		provider.AutoGenerateCert = &autoGenerate
		provider.SPCertPath, provider.SPKeyPath = "", ""
	default:
		return errors.New("certificate mode must be generate or upload")
	}
	provider.SPCertificate, provider.SPPrivateKey = certificatePEM, privateKeyPEM
	key, err := h.authKey()
	if err != nil {
		return errSAMLConfigSave
	}
	if _, _, err := decodeSAMLSPMaterial(provider, key, h.configDir); err != nil {
		return err
	}
	if err := h.upsertSAML(name, provider); err != nil {
		return fmt.Errorf("%w: %v", errSAMLConfigSave, err)
	}
	return nil
}

func readLimitedMultipartFile(file multipart.File, declaredSize int64) ([]byte, error) {
	if declaredSize <= 0 || declaredSize > samlCertificateUploadLimit {
		return nil, errors.New("uploaded certificate file is empty or too large")
	}
	contents, err := io.ReadAll(io.LimitReader(file, samlCertificateUploadLimit+1))
	if err != nil || len(contents) == 0 || len(contents) > samlCertificateUploadLimit {
		return nil, errors.New("uploaded certificate file is invalid or too large")
	}
	return contents, nil
}
