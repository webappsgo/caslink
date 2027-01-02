package handler

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
	"golang.org/x/image/bmp"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

const avatarUploadLimit = 2 << 20

var errInvalidAvatarSettings = errors.New("invalid avatar settings")

// APIUserAvatar returns the authenticated user's avatar selection and sizes.
func (h *UserHandler) APIUserAvatar(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	settings, email, err := h.authService.GetUserAvatar(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"type": settings.Type,
		"urls": avatarURLsForRequest(r, settings, email, "user", user.ID),
	})
}

// APIUploadUserAvatar validates, normalizes, and persists a raster avatar.
func (h *UserHandler) APIUploadUserAvatar(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	if h.cfg == nil || !h.cfg.Server.Users.Profile.AllowAvatar {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return
	}
	assets, err := readAvatarUpload(w, r)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	directory := h.avatarDirectory()
	if directory == "" {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if err := writeAvatarAssets(directory, "user", user.ID, assets); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if err := h.authService.SetUserAvatarWithAssets(r.Context(), user.ID, service.AvatarSettings{Type: "upload"}, userAvatarAssetReferences(user.ID)); err != nil {
		removeAvatarAssets(directory, "user", user.ID)
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	settings := service.AvatarSettings{Type: "upload"}
	respondJSON(w, http.StatusOK, map[string]any{"type": settings.Type, "urls": avatarURLsForRequest(r, settings, user.Email, "user", user.ID)})
}

// APIUpdateUserAvatar selects Gravatar or keeps an existing uploaded avatar.
func (h *UserHandler) APIUpdateUserAvatar(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	var request struct {
		Type string `json:"type"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	settings := service.AvatarSettings{Type: strings.ToLower(strings.TrimSpace(request.Type))}
	previous, _, err := h.authService.GetUserAvatar(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	var updateErr error
	if settings.Type == "upload" {
		if previous.Type != "upload" {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		updateErr = h.authService.SetUserAvatarWithAssets(r.Context(), user.ID, settings, userAvatarAssetReferences(user.ID))
	} else {
		updateErr = h.authService.SetUserAvatar(r.Context(), user.ID, settings)
	}
	if updateErr != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if previous.Type == "upload" && settings.Type != "upload" {
		removeAvatarAssets(h.avatarDirectory(), "user", user.ID)
	}
	respondJSON(w, http.StatusOK, map[string]any{"type": settings.Type, "urls": avatarURLsForRequest(r, settings, user.Email, "user", user.ID)})
}

func userAvatarAssetReferences(userID int64) []string {
	return []string{
		fmt.Sprintf("user_%d_original.png", userID),
		fmt.Sprintf("user_%d_256.png", userID),
		fmt.Sprintf("user_%d_128.png", userID),
		fmt.Sprintf("user_%d_64.png", userID),
		fmt.Sprintf("user_%d_32.png", userID),
	}
}

// APIResetUserAvatar restores the user's default Gravatar selection.
func (h *UserHandler) APIResetUserAvatar(w http.ResponseWriter, r *http.Request) {
	user, ok := h.currentAPIUser(r)
	if !ok {
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return
	}
	previous, _, err := h.authService.GetUserAvatar(r.Context(), user.ID)
	if err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	settings := service.AvatarSettings{Type: "gravatar"}
	if err := h.authService.SetUserAvatar(r.Context(), user.ID, settings); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if previous.Type == "upload" {
		removeAvatarAssets(h.avatarDirectory(), "user", user.ID)
	}
	respondJSON(w, http.StatusOK, map[string]any{"type": settings.Type, "urls": avatarURLsForRequest(r, settings, user.Email, "user", user.ID)})
}

// APIOrgAvatar returns an organization's avatar selection and sizes.
func (h *OrgHandler) APIOrgAvatar(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	settings, email, org, err := h.orgService.GetOrganizationAvatar(ctx, chi.URLParam(r, "slug"))
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if !h.canAccessOrgAvatar(w, r, ctx, org, false) {
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"type": settings.Type, "urls": avatarURLsForRequest(r, settings, email, "org", org.ID)})
}

// APIUploadOrgAvatar validates, normalizes, and persists an organization avatar.
func (h *OrgHandler) APIUploadOrgAvatar(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	_, email, org, err := h.orgService.GetOrganizationAvatar(ctx, chi.URLParam(r, "slug"))
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if !h.canAccessOrgAvatar(w, r, ctx, org, true) {
		return
	}
	if h.config == nil || !h.config.Server.Users.Profile.AllowAvatar {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return
	}
	assets, err := readAvatarUpload(w, r)
	if err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	directory := h.avatarDirectory()
	if directory == "" {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if err := writeAvatarAssets(directory, "org", org.ID, assets); err != nil {
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	if err := h.orgService.SetOrganizationAvatar(ctx, org.ID, service.AvatarSettings{Type: "upload"}); err != nil {
		removeAvatarAssets(directory, "org", org.ID)
		respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"type": "upload", "urls": avatarURLsForRequest(r, service.AvatarSettings{Type: "upload"}, email, "org", org.ID)})
}

// APIUpdateOrgAvatar selects Gravatar or keeps an existing uploaded avatar.
func (h *OrgHandler) APIUpdateOrgAvatar(w http.ResponseWriter, r *http.Request) {
	h.updateOrgAvatar(w, r, false)
}

// APIResetOrgAvatar restores the organization's default Gravatar selection.
func (h *OrgHandler) APIResetOrgAvatar(w http.ResponseWriter, r *http.Request) {
	h.updateOrgAvatar(w, r, true)
}

func (h *OrgHandler) updateOrgAvatar(w http.ResponseWriter, r *http.Request, reset bool) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	previous, email, org, err := h.orgService.GetOrganizationAvatar(ctx, chi.URLParam(r, "slug"))
	if err != nil {
		respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
		return
	}
	if !h.canAccessOrgAvatar(w, r, ctx, org, true) {
		return
	}
	settings := service.AvatarSettings{Type: "gravatar"}
	if !reset {
		var request struct {
			Type string `json:"type"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		settings.Type = strings.ToLower(strings.TrimSpace(request.Type))
		if settings.Type == "upload" && previous.Type != "upload" {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
	}
	if err := h.orgService.SetOrganizationAvatar(ctx, org.ID, settings); err != nil {
		respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
		return
	}
	if previous.Type == "upload" && settings.Type != "upload" {
		removeAvatarAssets(h.avatarDirectory(), "org", org.ID)
	}
	respondJSON(w, http.StatusOK, map[string]any{"type": settings.Type, "urls": avatarURLsForRequest(r, settings, email, "org", org.ID)})
}

func (h *OrgHandler) canAccessOrgAvatar(w http.ResponseWriter, r *http.Request, ctx context.Context, org *service.Organization, write bool) bool {
	if record, ok := getBearerFromRequest(r); ok && strings.EqualFold(record.OwnerType, "org") && record.OwnerID == org.ID {
		if !write || record.Scope == "read-write" {
			return true
		}
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return false
	}
	user, ok := getUserFromRequest(r)
	if !ok {
		if record, hasBearer := getBearerFromRequest(r); hasBearer && strings.EqualFold(record.OwnerType, "user") {
			user, _ = h.authService.GetUserByID(ctx, record.OwnerID)
			ok = user != nil
		}
	}
	if !ok {
		if !write {
			if org.Visibility == "public" {
				return true
			}
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return false
		}
		respondError(w, http.StatusUnauthorized, i18n.Tr(r, "errors.unauthorized"))
		return false
	}
	if !write {
		allowed, err := h.orgService.CanViewOrg(ctx, org, user.ID)
		if err != nil || !allowed {
			respondError(w, http.StatusNotFound, i18n.Tr(r, "errors.not_found"))
			return false
		}
		return true
	}
	_, role, err := h.orgService.IsMember(ctx, org.ID, user.ID)
	if err != nil || (role != "owner" && role != "admin") {
		respondError(w, http.StatusForbidden, i18n.Tr(r, "errors.forbidden"))
		return false
	}
	return true
}

type avatarAssets map[string][]byte

func readAvatarUpload(w http.ResponseWriter, r *http.Request) (avatarAssets, error) {
	requestLimit := int64(avatarUploadLimit + (1 << 10))
	r.Body = http.MaxBytesReader(w, r.Body, requestLimit)
	if err := r.ParseMultipartForm(requestLimit); err != nil {
		return nil, errors.New("invalid avatar upload")
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		return nil, errors.New("avatar file is required")
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, avatarUploadLimit+1))
	if err != nil || len(data) == 0 || len(data) > avatarUploadLimit {
		return nil, errors.New("avatar must be no larger than 2 MB")
	}
	decoded, _, err := decodeAvatar(data)
	if err != nil {
		return nil, errors.New("avatar must be a valid PNG, JPEG, GIF, BMP, WEBP, or ICO image")
	}
	bounds := decoded.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	if width < 64 || height < 64 {
		return nil, errors.New("avatar must be at least 64 by 64 pixels")
	}
	decoded = squareAvatar(decoded)
	bounds = decoded.Bounds()
	width, height = bounds.Dx(), bounds.Dy()
	if width > 1024 || height > 1024 {
		if width > height {
			height = height * 1024 / width
			width = 1024
		} else {
			width = width * 1024 / height
			height = 1024
		}
		decoded = resizeAvatar(decoded, width, height)
	}
	assets := make(avatarAssets, 5)
	var original bytes.Buffer
	if err := png.Encode(&original, decoded); err != nil {
		return nil, errors.New("avatar could not be encoded")
	}
	assets["original"] = original.Bytes()
	for _, size := range []int{256, 128, 64, 32} {
		resized := resizeAvatar(decoded, size, size)
		var output bytes.Buffer
		if err := png.Encode(&output, resized); err != nil {
			return nil, errors.New("avatar could not be resized")
		}
		assets[strconv.Itoa(size)] = output.Bytes()
	}
	return assets, nil
}

func decodeAvatar(data []byte) (image.Image, string, error) {
	if len(data) >= 4 && bytes.Equal(data[:4], []byte{0, 0, 1, 0}) {
		return decodeIcon(data)
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || config.Width < 1 || config.Height < 1 || int64(config.Width)*int64(config.Height) > 32*1024*1024 {
		return nil, "", errors.New("image dimensions are invalid or exceed the safe decode limit")
	}
	img, format, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, "", err
	}
	switch format {
	case "png", "jpeg", "gif", "bmp", "webp":
		return img, format, nil
	default:
		return nil, "", fmt.Errorf("unsupported image format %q", format)
	}
}

func decodeIcon(data []byte) (image.Image, string, error) {
	if len(data) < 22 || binary.LittleEndian.Uint16(data[2:4]) != 1 {
		return nil, "", errors.New("invalid icon file")
	}
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if count < 1 || len(data) < 6+count*16 {
		return nil, "", errors.New("invalid icon directory")
	}
	type iconImage struct {
		width, height int
		offset, size  int
	}
	var entries []iconImage
	for i := 0; i < count; i++ {
		entry := data[6+i*16 : 6+(i+1)*16]
		width, height := int(entry[0]), int(entry[1])
		if width == 0 {
			width = 256
		}
		if height == 0 {
			height = 256
		}
		size := int(binary.LittleEndian.Uint32(entry[8:12]))
		offset := int(binary.LittleEndian.Uint32(entry[12:16]))
		if size > 0 && offset >= 0 && offset+size <= len(data) {
			entries = append(entries, iconImage{width: width, height: height, offset: offset, size: size})
		}
	}
	if len(entries) == 0 {
		return nil, "", errors.New("icon has no valid images")
	}
	for i := range entries {
		for j := i + 1; j < len(entries); j++ {
			if entries[j].width*entries[j].height > entries[i].width*entries[i].height {
				entries[i], entries[j] = entries[j], entries[i]
			}
		}
	}
	for _, entry := range entries {
		payload := data[entry.offset : entry.offset+entry.size]
		if len(payload) >= 8 && bytes.Equal(payload[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) {
			config, _, configErr := image.DecodeConfig(bytes.NewReader(payload))
			if configErr != nil || config.Width < 1 || config.Height < 1 || int64(config.Width)*int64(config.Height) > 32*1024*1024 {
				continue
			}
			img, _, err := image.Decode(bytes.NewReader(payload))
			if err == nil {
				return img, "ico", nil
			}
			continue
		}
		if img, err := decodeIconBMP(payload); err == nil {
			return img, "ico", nil
		}
	}
	return nil, "", errors.New("icon image could not be decoded")
}

func decodeIconBMP(data []byte) (image.Image, error) {
	if len(data) < 40 {
		return nil, errors.New("icon bitmap header is incomplete")
	}
	dib := append([]byte(nil), data...)
	headerSize := int(binary.LittleEndian.Uint32(dib[:4]))
	if headerSize < 40 || headerSize > len(dib) {
		return nil, errors.New("unsupported icon bitmap header")
	}
	doubledHeight := int32(binary.LittleEndian.Uint32(dib[8:12]))
	width := int32(binary.LittleEndian.Uint32(dib[4:8]))
	if doubledHeight <= 0 || width <= 0 || int64(width)*int64(doubledHeight/2) > 32*1024*1024 {
		return nil, errors.New("invalid icon bitmap dimensions")
	}
	binary.LittleEndian.PutUint32(dib[8:12], uint32(doubledHeight/2))
	bitsPerPixel := binary.LittleEndian.Uint16(dib[14:16])
	colorsUsed := int(binary.LittleEndian.Uint32(dib[32:36]))
	paletteSize := 0
	if bitsPerPixel <= 8 {
		if colorsUsed == 0 {
			colorsUsed = 1 << bitsPerPixel
		}
		paletteSize = colorsUsed * 4
	}
	dataOffset := 14 + headerSize + paletteSize
	if dataOffset > 14+len(dib) {
		return nil, errors.New("icon bitmap palette is truncated")
	}
	bitmap := make([]byte, 14+len(dib))
	bitmap[0], bitmap[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(bitmap[2:6], uint32(len(bitmap)))
	binary.LittleEndian.PutUint32(bitmap[10:14], uint32(dataOffset))
	copy(bitmap[14:], dib)
	img, err := bmpDecode(bytes.NewReader(bitmap))
	return img, err
}

func resizeAvatar(src image.Image, width, height int) image.Image {
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	draw.CatmullRom.Scale(dst, dst.Bounds(), src, src.Bounds(), draw.Over, nil)
	return dst
}

func squareAvatar(src image.Image) image.Image {
	bounds := src.Bounds()
	size := bounds.Dx()
	if bounds.Dy() < size {
		size = bounds.Dy()
	}
	x := bounds.Min.X + (bounds.Dx()-size)/2
	y := bounds.Min.Y + (bounds.Dy()-size)/2
	cropped := image.NewRGBA(image.Rect(0, 0, size, size))
	draw.Draw(cropped, cropped.Bounds(), src, image.Pt(x, y), draw.Src)
	if size > 1024 {
		return resizeAvatar(cropped, 1024, 1024)
	}
	return cropped
}

func writeAvatarAssets(root, ownerType string, ownerID int64, assets avatarAssets) error {
	directory := filepath.Join(root, "uploads", "avatars")
	if err := os.MkdirAll(directory, 0755); err != nil {
		return err
	}
	prefix := avatarOwnerPrefix(ownerType, ownerID)
	type stagedAsset struct{ tempPath, finalPath string }
	staged := make([]stagedAsset, 0, len(assets))
	defer func() {
		for _, asset := range staged {
			_ = os.Remove(asset.tempPath)
		}
	}()
	for name, data := range assets {
		path := filepath.Join(directory, prefix+"_"+name+".png")
		file, err := os.CreateTemp(directory, ".avatar-*")
		if err != nil {
			return err
		}
		tempPath := file.Name()
		writeErr := file.Chmod(0644)
		if writeErr == nil {
			_, writeErr = file.Write(data)
		}
		if writeErr == nil {
			writeErr = file.Sync()
		}
		closeErr := file.Close()
		if writeErr == nil {
			writeErr = closeErr
		}
		if writeErr != nil {
			_ = os.Remove(tempPath)
			return writeErr
		}
		staged = append(staged, stagedAsset{tempPath: tempPath, finalPath: path})
	}
	for _, asset := range staged {
		_ = os.Remove(asset.finalPath)
		if err := os.Rename(asset.tempPath, asset.finalPath); err != nil {
			return err
		}
	}
	return nil
}

func removeAvatarAssets(root, ownerType string, ownerID int64) {
	if root == "" {
		return
	}
	directory := filepath.Join(root, "uploads", "avatars")
	prefix := avatarOwnerPrefix(ownerType, ownerID)
	for _, name := range []string{"original", "256", "128", "64", "32"} {
		_ = os.Remove(filepath.Join(directory, prefix+"_"+name+".png"))
	}
}

func avatarOwnerPrefix(ownerType string, ownerID int64) string {
	if ownerType == "org" {
		return "org_" + strconv.FormatInt(ownerID, 10)
	}
	return "user_" + strconv.FormatInt(ownerID, 10)
}

func (h *UserHandler) avatarDirectory() string {
	if h.cfg == nil {
		return ""
	}
	return h.cfg.Paths.Data
}

func (h *OrgHandler) avatarDirectory() string {
	if h.config == nil {
		return ""
	}
	return h.config.Paths.Data
}

func parseAvatarSettingsForm(w http.ResponseWriter, r *http.Request) error {
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		limit := int64(avatarUploadLimit + (1 << 10))
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		return r.ParseMultipartForm(limit)
	}
	return r.ParseForm()
}

func avatarSettingsFromForm(r *http.Request) (service.AvatarSettings, error) {
	settings := service.AvatarSettings{Type: strings.ToLower(strings.TrimSpace(r.PostFormValue("avatar_type")))}
	switch settings.Type {
	case "gravatar":
		return settings, nil
	case "url":
		value := strings.TrimSpace(r.PostFormValue("avatar_url"))
		settings.URL = &value
		return settings, nil
	default:
		return service.AvatarSettings{}, errInvalidAvatarSettings
	}
}

func (h *UserHandler) updateUserAvatarFromForm(w http.ResponseWriter, r *http.Request, user *service.User) error {
	if h.cfg == nil || !h.cfg.Server.Users.Profile.AllowAvatar {
		return errInvalidAvatarSettings
	}
	previous, _, err := h.authService.GetUserAvatar(r.Context(), user.ID)
	if err != nil {
		return err
	}
	var settings service.AvatarSettings
	switch r.PostFormValue("avatar_action") {
	case "upload":
		assets, err := readAvatarUpload(w, r)
		if err != nil {
			return err
		}
		if err := writeAvatarAssets(h.avatarDirectory(), "user", user.ID, assets); err != nil {
			return err
		}
		settings.Type = "upload"
	case "select":
		settings, err = avatarSettingsFromForm(r)
		if err != nil {
			return err
		}
	case "reset":
		settings.Type = "gravatar"
	default:
		return errInvalidAvatarSettings
	}
	var updateErr error
	if settings.Type == "upload" {
		updateErr = h.authService.SetUserAvatarWithAssets(r.Context(), user.ID, settings, userAvatarAssetReferences(user.ID))
	} else {
		updateErr = h.authService.SetUserAvatar(r.Context(), user.ID, settings)
	}
	if updateErr != nil {
		if settings.Type == "upload" {
			removeAvatarAssets(h.avatarDirectory(), "user", user.ID)
		}
		return updateErr
	}
	if previous.Type == "upload" && settings.Type != "upload" {
		removeAvatarAssets(h.avatarDirectory(), "user", user.ID)
	}
	return nil
}

func (h *OrgHandler) updateOrgAvatarFromForm(w http.ResponseWriter, r *http.Request, org *service.Organization) error {
	if h.config == nil || !h.config.Server.Users.Profile.AllowAvatar {
		return errInvalidAvatarSettings
	}
	previous, _, _, err := h.orgService.GetOrganizationAvatar(r.Context(), org.Slug)
	if err != nil {
		return err
	}
	var settings service.AvatarSettings
	avatarType := r.PostFormValue("type")
	if avatarType == "" {
		avatarType = r.PostFormValue("avatar_action")
	}
	switch avatarType {
	case "upload":
		assets, err := readAvatarUpload(w, r)
		if err != nil {
			return err
		}
		if err := writeAvatarAssets(h.avatarDirectory(), "org", org.ID, assets); err != nil {
			return err
		}
		settings.Type = "upload"
	case "gravatar":
		settings.Type = "gravatar"
	case "select":
		settings, err = avatarSettingsFromForm(r)
		if err != nil {
			return err
		}
	case "reset":
		settings.Type = "gravatar"
	default:
		return errInvalidAvatarSettings
	}
	if err := h.orgService.SetOrganizationAvatar(r.Context(), org.ID, settings); err != nil {
		if settings.Type == "upload" {
			removeAvatarAssets(h.avatarDirectory(), "org", org.ID)
		}
		return err
	}
	if previous.Type == "upload" && settings.Type != "upload" {
		removeAvatarAssets(h.avatarDirectory(), "org", org.ID)
	}
	return nil
}

// OrgAvatarAction handles the organization avatar selection or upload form.
func (h *OrgHandler) OrgAvatarAction(w http.ResponseWriter, r *http.Request) {
	r.PostForm = make(map[string][]string)
	if err := parseAvatarSettingsForm(w, r); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	r.PostForm.Set("action", "avatar")
	if r.PostFormValue("type") == "upload" {
		r.PostForm.Set("avatar_action", "upload")
	} else {
		r.PostForm.Set("avatar_action", "gravatar")
	}
	h.OrgSettingsSave(w, r)
}

// OrgAvatarResetAction handles the default organization avatar form.
func (h *OrgHandler) OrgAvatarResetAction(w http.ResponseWriter, r *http.Request) {
	r.PostForm = make(map[string][]string)
	if err := parseAvatarSettingsForm(w, r); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	r.PostForm.Set("action", "avatar")
	r.PostForm.Set("avatar_action", "reset")
	h.OrgSettingsSave(w, r)
}

func bmpDecode(data io.Reader) (image.Image, error) {
	img, err := bmp.Decode(data)
	return img, err
}
