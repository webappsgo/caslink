package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestUserAvatarUploadSettingsAndReset(t *testing.T) {
	h, auth, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, auth, "avatar-user", "avatar-user@caslink.test")
	root := avatarTestRoot(t)
	h.cfg.Paths.Data = root

	get := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/users/avatar", nil), user)
	response := httptest.NewRecorder()
	h.APIUserAvatar(response, get)
	if response.Code != http.StatusOK {
		t.Fatalf("default avatar status = %d: %s", response.Code, response.Body.String())
	}
	var defaultResponse struct {
		Data struct {
			Type string            `json:"type"`
			URLs map[string]string `json:"urls"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &defaultResponse); err != nil {
		t.Fatal(err)
	}
	if defaultResponse.Data.Type != "gravatar" || !strings.Contains(defaultResponse.Data.URLs["256"], "gravatar.com/avatar/") {
		t.Fatalf("default avatar response = %#v", defaultResponse.Data)
	}

	upload := withUser(avatarUploadRequest(t, "/api/v1/users/avatar", testAvatarPNG(t, 96, 80)), user)
	response = httptest.NewRecorder()
	h.APIUploadUserAvatar(response, upload)
	if response.Code != http.StatusOK {
		t.Fatalf("avatar upload status = %d: %s", response.Code, response.Body.String())
	}
	for _, name := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(root, "uploads", "avatars", "user_"+strconv.FormatInt(user.ID, 10)+"_"+name+".png")
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			t.Errorf("avatar variant %s was not persisted: %v", name, err)
		}
	}
	settings, _, err := auth.GetUserAvatar(context.Background(), user.ID)
	if err != nil || settings.Type != "upload" {
		t.Fatalf("stored avatar settings = %#v, %v", settings, err)
	}

	patch := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users/avatar", strings.NewReader(`{"type":"url","url":"http://example.test/avatar.png"}`)), user)
	patch.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	h.APIUpdateUserAvatar(response, patch)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("insecure avatar URL status = %d: %s", response.Code, response.Body.String())
	}

	selectUpload := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users/avatar", strings.NewReader(`{"type":"upload"}`)), user)
	selectUpload.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	h.APIUpdateUserAvatar(response, selectUpload)
	if response.Code != http.StatusOK {
		t.Fatalf("existing upload selection status = %d: %s", response.Code, response.Body.String())
	}
	for _, name := range []string{"original", "256", "128", "64", "32"} {
		path := filepath.Join(root, "uploads", "avatars", "user_"+strconv.FormatInt(user.ID, 10)+"_"+name+".png")
		if _, err := os.Stat(path); err != nil {
			t.Errorf("existing avatar variant %s disappeared after selecting upload: %v", name, err)
		}
	}

	reset := withUser(httptest.NewRequest(http.MethodDelete, "/api/v1/users/avatar", nil), user)
	response = httptest.NewRecorder()
	h.APIResetUserAvatar(response, reset)
	if response.Code != http.StatusOK {
		t.Fatalf("avatar reset status = %d: %s", response.Code, response.Body.String())
	}
	settings, _, err = auth.GetUserAvatar(context.Background(), user.ID)
	if err != nil || settings.Type != "gravatar" {
		t.Fatalf("reset avatar settings = %#v, %v", settings, err)
	}
}

func TestUserAvatarUploadRejectsInvalidImage(t *testing.T) {
	h, auth, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, auth, "bad-avatar", "bad-avatar@caslink.test")
	h.cfg.Paths.Data = avatarTestRoot(t)
	request := withUser(avatarUploadRequest(t, "/api/v1/users/avatar?lang=fr", []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)), user)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIUploadUserAvatar)).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("SVG avatar upload status = %d, want 400: %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), i18n.T("fr", "errors.bad_request")) {
		t.Fatalf("SVG avatar error is not localized: %s", response.Body.String())
	}
}

func TestOrganizationAvatarRequiresOwnerForWrites(t *testing.T) {
	h, orgs, auth, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "avatar-owner", "avatar-owner@caslink.test")
	member := registerTestUser(t, auth, "avatar-member", "avatar-member@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Avatar Org", "avatar-org")
	if err != nil {
		t.Fatal(err)
	}
	if err := orgs.AddMemberByUserID(context.Background(), org.ID, member.ID, "member"); err != nil {
		t.Fatal(err)
	}
	h.config.Paths.Data = avatarTestRoot(t)

	request := withUser(avatarUploadRequest(t, "/api/v1/orgs/avatar-org/avatar", testAvatarPNG(t, 64, 64)), member)
	request = withChiParams(request, map[string]string{"slug": org.Slug})
	response := httptest.NewRecorder()
	h.APIUploadOrgAvatar(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("non-manager organization avatar upload status = %d, want 403: %s", response.Code, response.Body.String())
	}

	request = withUser(avatarUploadRequest(t, "/api/v1/orgs/avatar-org/avatar", testAvatarPNG(t, 64, 64)), owner)
	request = withChiParams(request, map[string]string{"slug": org.Slug})
	response = httptest.NewRecorder()
	h.APIUploadOrgAvatar(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("owner organization avatar upload status = %d: %s", response.Code, response.Body.String())
	}
	settings, _, _, err := orgs.GetOrganizationAvatar(context.Background(), org.Slug)
	if err != nil || settings.Type != "upload" {
		t.Fatalf("organization avatar settings = %#v, %v", settings, err)
	}
}

func TestOrganizationAvatarHidesPrivateOrgFromAnonymousReaders(t *testing.T) {
	h, orgs, auth, _ := newOrgTestHandler(t)
	owner := registerTestUser(t, auth, "private-avatar-owner", "private-avatar-owner@caslink.test")
	org, err := orgs.CreateOrganization(context.Background(), owner.ID, "Private Avatar", "private-avatar")
	if err != nil {
		t.Fatal(err)
	}
	if err := orgs.UpdateOrganization(context.Background(), org.ID, service.OrgProfileUpdate{
		Name: "Private Avatar", Visibility: "private",
	}); err != nil {
		t.Fatal(err)
	}
	request := withChiParams(httptest.NewRequest(http.MethodGet, "/api/v1/orgs/private-avatar/avatar", nil), map[string]string{"slug": org.Slug})
	response := httptest.NewRecorder()
	h.APIOrgAvatar(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("anonymous private organization avatar status = %d, want 404: %s", response.Code, response.Body.String())
	}
}

func TestAvatarFileHandlerEnforcesPrivateUserVisibility(t *testing.T) {
	_, auth, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, auth, "private-avatar-file", "private-avatar-file@caslink.test")
	visibility := "private"
	orgVisibility := false
	if _, err := auth.UpdateUserPrivacy(context.Background(), user.ID, service.UserPrivacyUpdate{
		Visibility: &visibility, OrgVisibility: &orgVisibility,
	}); err != nil {
		t.Fatal(err)
	}

	root := avatarTestRoot(t)
	directory := filepath.Join(root, "uploads", "avatars")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	assetName := "user_" + strconv.FormatInt(user.ID, 10) + "_256.png"
	if err := os.WriteFile(filepath.Join(directory, assetName), testAvatarPNG(t, 64, 64), 0600); err != nil {
		t.Fatal(err)
	}
	avatarHandler := AvatarFileHandler(root, auth, nil, nil)
	request := withChiParams(httptest.NewRequest(http.MethodGet, "/uploads/avatars/"+assetName, nil), map[string]string{"asset": assetName})
	response := httptest.NewRecorder()
	avatarHandler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("anonymous private avatar response = %d, want 404", response.Code)
	}

	request = withUser(request, user)
	response = httptest.NewRecorder()
	avatarHandler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("owner private avatar response = %d %q, want 200 image/png", response.Code, response.Header().Get("Content-Type"))
	}
	if response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("private avatar cache policy = %q, want private, no-store", response.Header().Get("Cache-Control"))
	}
}

func TestPublicAvatarIgnoresDirectoryPreferenceAndUsesETag(t *testing.T) {
	_, auth, _, _, st := newUserTestHandler(t)
	user := seedUser(t, auth, "public-avatar-file", "public-avatar-file@caslink.test")
	if _, err := st.UsersDB.Exec(`UPDATE users SET searchable=0 WHERE id=?`, user.ID); err != nil {
		t.Fatalf("disable legacy directory preference: %v", err)
	}
	root := avatarTestRoot(t)
	directory := filepath.Join(root, "uploads", "avatars")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	assetName := "user_" + strconv.FormatInt(user.ID, 10) + "_256.png"
	if err := os.WriteFile(filepath.Join(directory, assetName), testAvatarPNG(t, 64, 64), 0600); err != nil {
		t.Fatal(err)
	}
	avatarHandler := AvatarFileHandler(root, auth, nil, nil)
	request := withChiParams(httptest.NewRequest(http.MethodGet, "/uploads/avatars/"+assetName, nil), map[string]string{"asset": assetName})
	response := httptest.NewRecorder()
	avatarHandler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("public profile avatar was hidden by directory preference: %d", response.Code)
	}
	if response.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("public avatar cache policy = %q", response.Header().Get("Cache-Control"))
	}
	etag := response.Header().Get("ETag")
	if etag == "" {
		t.Fatal("public avatar response did not include an ETag")
	}
	request = withChiParams(httptest.NewRequest(http.MethodGet, "/uploads/avatars/"+assetName, nil), map[string]string{"asset": assetName})
	request.Header.Set("If-None-Match", etag)
	response = httptest.NewRecorder()
	avatarHandler.ServeHTTP(response, request)
	if response.Code != http.StatusNotModified {
		t.Fatalf("matching avatar ETag status = %d, want 304", response.Code)
	}
}

func avatarTestRoot(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func avatarUploadRequest(t *testing.T, target string, payload []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", "avatar.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, target, &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	return request
}

func testAvatarPNG(t *testing.T, width, height int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, color.NRGBA{R: uint8(x), G: uint8(y), B: 40, A: 255})
		}
	}
	var output bytes.Buffer
	if err := png.Encode(&output, img); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func withChiParams(request *http.Request, params map[string]string) *http.Request {
	ctx := chi.NewRouteContext()
	for key, value := range params {
		ctx.URLParams.Add(key, value)
	}
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
}
