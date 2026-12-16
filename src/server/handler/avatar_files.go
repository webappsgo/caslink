package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

var avatarAssetNamePattern = regexp.MustCompile(`^(user|org)_([1-9][0-9]*)_(original|256|128|64|32)\.png$`)

// AvatarFileHandler serves generated PNG derivatives only when the matching
// user profile or organization is visible to the request.
func AvatarFileHandler(dataDir string, auth *service.AuthService, orgs *service.OrgService, tokens *service.TokenService) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := chi.URLParam(r, "asset")
		match := avatarAssetNamePattern.FindStringSubmatch(name)
		if filepath.Base(name) != name || match == nil {
			http.NotFound(w, r)
			return
		}
		id, err := strconv.ParseInt(match[2], 10, 64)
		if err != nil || id <= 0 {
			http.NotFound(w, r)
			return
		}
		viewer := avatarViewerFromRequest(r, tokens)
		visible, public := false, false
		switch match[1] {
		case "user":
			visible, public = userAvatarVisibility(r, auth, orgs, viewer, id)
		case "org":
			visible, public = organizationAvatarVisibility(r, orgs, viewer, id)
		}
		if !visible {
			http.NotFound(w, r)
			return
		}
		path := filepath.Join(dataDir, "uploads", "avatars", name)
		file, err := os.Open(path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer func() { _ = file.Close() }()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if public {
			digest := sha256.New()
			if _, err := io.Copy(digest, file); err != nil {
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			}
			etag := `"` + hex.EncodeToString(digest.Sum(nil)) + `"`
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.Header().Set("ETag", etag)
			if avatarETagMatches(r.Header.Get("If-None-Match"), etag) {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			if _, err := file.Seek(0, io.SeekStart); err != nil {
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			}
		} else {
			w.Header().Set("Cache-Control", "private, no-store")
		}
		http.ServeContent(w, r, name, info.ModTime(), file)
	})
}

type avatarViewer struct {
	userID int64
	orgID  int64
}

func avatarViewerFromRequest(r *http.Request, tokens *service.TokenService) avatarViewer {
	var viewer avatarViewer
	if user, ok := getUserFromRequest(r); ok && user != nil {
		viewer.userID = user.ID
	}
	if token, ok := getBearerFromRequest(r); ok {
		if strings.EqualFold(token.OwnerType, "user") {
			viewer.userID = token.OwnerID
		} else if strings.EqualFold(token.OwnerType, "org") {
			viewer.orgID = token.OwnerID
		}
		return viewer
	}
	if tokens == nil {
		return viewer
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return viewer
	}
	token, err := tokens.ValidateToken(r.Context(), parts[1])
	if err != nil || token == nil {
		return viewer
	}
	if strings.EqualFold(token.OwnerType, "user") {
		viewer.userID = token.OwnerID
	} else if strings.EqualFold(token.OwnerType, "org") {
		viewer.orgID = token.OwnerID
	}
	return viewer
}

func userAvatarVisibility(r *http.Request, auth *service.AuthService, orgs *service.OrgService, viewer avatarViewer, userID int64) (bool, bool) {
	if auth == nil {
		return false, false
	}
	user, err := auth.GetUserByID(r.Context(), userID)
	if err != nil || user == nil {
		return false, false
	}
	public := user.Visibility == "public"
	if public || viewer.userID == userID {
		return true, public
	}
	if !user.OrgVisibility || orgs == nil || viewer.userID == 0 && viewer.orgID == 0 {
		return false, false
	}
	organizations, err := orgs.GetUserOrganizations(r.Context(), userID)
	if err != nil {
		return false, false
	}
	for _, organization := range organizations {
		if viewer.orgID == organization.ID {
			return true, false
		}
		if viewer.userID == 0 {
			continue
		}
		member, _, err := orgs.IsMember(r.Context(), organization.ID, viewer.userID)
		if err == nil && member {
			return true, false
		}
	}
	return false, false
}

func organizationAvatarVisibility(r *http.Request, orgs *service.OrgService, viewer avatarViewer, orgID int64) (bool, bool) {
	if orgs == nil {
		return false, false
	}
	organization, err := orgs.GetOrganizationByID(r.Context(), orgID)
	if err != nil || organization == nil {
		return false, false
	}
	public := organization.Visibility == "public"
	if public || viewer.orgID == organization.ID {
		return true, public
	}
	if viewer.userID == 0 {
		return false, false
	}
	visible, err := orgs.CanViewOrg(r.Context(), organization, viewer.userID)
	return err == nil && visible, false
}

func avatarETagMatches(header, etag string) bool {
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}
