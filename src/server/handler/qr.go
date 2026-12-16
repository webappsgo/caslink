package handler

import (
	"net/http"
	"strconv"

	"fmt"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

// QRHandler handles QR code endpoints
type QRHandler struct {
	qrService  *service.QRService
	urlService *service.URLService
	config     *config.ServerConfig
}

// NewQRHandler creates a new QR handler
func NewQRHandler(qrService *service.QRService, urlService *service.URLService, configs ...*config.ServerConfig) *QRHandler {
	handler := &QRHandler{
		qrService:  qrService,
		urlService: urlService,
	}
	if len(configs) > 0 {
		handler.config = configs[0]
	}
	return handler
}

// GenerateQR handles GET /api/v1/qr/{code}
func (h *QRHandler) GenerateQR(w http.ResponseWriter, r *http.Request) {
	code := chi.URLParam(r, "code")
	if code == "" {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "qr.short_code_required"))
		return
	}

	// Get URL by code
	url, err := h.urlService.GetURLByCode(r.Context(), code)
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "qr.url_not_found"))
		return
	}

	// Parse query parameters for QR options
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "png"
	}

	sizeStr := r.URL.Query().Get("size")
	size := 200
	if sizeStr != "" {
		if s, err := strconv.Atoi(sizeStr); err == nil {
			size = s
		}
	}
	// Clamp to a sane range: reject negative/huge values that would cause
	// excessive allocation during image generation (DoS guard).
	if size < 64 {
		size = 64
	}
	if size > 2048 {
		size = 2048
	}

	style := r.URL.Query().Get("style")
	if style == "" {
		style = "square"
	}

	// Normalise format: svg is served as-is; pdf and other formats fall back to png.
	if format != "svg" && format != "png" {
		format = "png"
	}

	opts := &service.QRCodeOptions{
		Format: format,
		Size:   size,
		Style:  style,
	}

	baseURL := requestBaseURL(r, h.config)
	if baseURL == "" {
		respondError(w, http.StatusServiceUnavailable, i18n.Tr(r, "qr.public_url_unavailable"))
		return
	}
	fullURL := fmt.Sprintf("%s/%s", baseURL, code)

	data, contentType, err := h.qrService.GenerateQRCode(r.Context(), url.ID, fullURL, opts)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "qr.generation_failed"))
		return
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
