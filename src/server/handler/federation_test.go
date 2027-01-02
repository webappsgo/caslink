package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service"
)

func newFederationTestHandler(t *testing.T, enabled bool) (*FederationHandler, *service.FederationService, *service.URLService, *AdminHandler, *service.AuthService) {
	t.Helper()

	admin, auth, st := newAdminTestHandler(t)
	federation, err := service.NewFederationService(st, t.TempDir(), enabled)
	if err != nil {
		t.Fatalf("create federation service: %v", err)
	}
	urls := service.NewURLService(st)
	return NewFederationHandler(federation, urls, admin.cfg, admin.renderer, admin), federation, urls, admin, auth
}

func withFederationBearer(r *http.Request, ownerType string, ownerID int64) *http.Request {
	token := &service.TokenRecord{OwnerType: ownerType, OwnerID: ownerID}
	return r.WithContext(context.WithValue(r.Context(), BearerContextKey, token))
}

func TestFederationWellKnownEnabledAndDisabled(t *testing.T) {
	t.Run("disabled is not found", func(t *testing.T) {
		h, _, _, _, _ := newFederationTestHandler(t, false)
		w := httptest.NewRecorder()
		h.WellKnown(w, httptest.NewRequest(http.MethodGet, "/.well-known/caslink", nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 while federation is disabled, got %d", w.Code)
		}
	})

	t.Run("enabled advertises stable identity and feed", func(t *testing.T) {
		h, federation, _, _, _ := newFederationTestHandler(t, true)
		request := httptest.NewRequest(http.MethodGet, "/.well-known/caslink", nil)
		request.Host = "links.example.test"
		w := httptest.NewRecorder()
		h.WellKnown(w, request)
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
		}
		var discovery struct {
			OK   bool                       `json:"ok"`
			Data service.FederationIdentity `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &discovery); err != nil {
			t.Fatalf("decode discovery response: %v", err)
		}
		identity := discovery.Data
		if !discovery.OK {
			t.Fatal("discovery response did not use the success envelope")
		}
		if identity.ProtocolVersion != service.FederationProtocolVersion || identity.NodeID == "" || identity.KeyID == "" || identity.PublicKey == "" {
			t.Fatalf("discovery omitted protocol identity fields: %#v", identity)
		}
		if want := "http://links.example.test" + h.cfg.Server.APIBasePath() + "/federation/announcements"; identity.FeedURL != want {
			t.Fatalf("feed URL = %q, want %q", identity.FeedURL, want)
		}
		if got := federation.Identity(identity.FeedURL).NodeID; got != identity.NodeID {
			t.Fatalf("node ID changed across discovery calls: %q != %q", got, identity.NodeID)
		}
	})
}

func TestFederationFeedRequiresAuthenticatedPeerAndValidWindow(t *testing.T) {
	h, federation, _, _, _ := newFederationTestHandler(t, true)
	unauthenticated := httptest.NewRecorder()
	h.Feed(unauthenticated, httptest.NewRequest(http.MethodGet, "/api/federation/announcements", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated feed status = %d, want 401", unauthenticated.Code)
	}

	peer := federation.Identity("https://local.example.test/feed")
	if peer.NodeID == "" {
		t.Fatal("local node identity has no node ID")
	}
	// A syntactically valid time window still needs a trusted peer signature.
	request := httptest.NewRequest(http.MethodGet, "/api/federation/announcements?since=2026-01-01T00:00:00Z&until=2026-01-02T00:00:00Z", nil)
	request.Header.Set("X-Caslink-Node-ID", peer.NodeID)
	request.Header.Set("X-Caslink-Key-ID", peer.KeyID)
	request.Header.Set("X-Caslink-Timestamp", "2026-01-01T00:00:00Z")
	request.Header.Set("X-Caslink-Nonce", "valid-nonce-value")
	request.Header.Set("X-Caslink-Signature", "invalid-signature")
	w := httptest.NewRecorder()
	h.Feed(w, request)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("untrusted peer feed status = %d, want 401", w.Code)
	}
}

func TestFederationPublishEnforcesUserOwnershipAndEligibility(t *testing.T) {
	h, federation, urls, _, auth := newFederationTestHandler(t, true)
	noBearer := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/urls/owned/federation", strings.NewReader(`{"published":true}`))
	request = chiCtxParam(request, "code", "owned")
	h.Publish(noBearer, request)
	if noBearer.Code != http.StatusForbidden {
		t.Fatalf("missing bearer status = %d, want 403", noBearer.Code)
	}

	adminToken := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/urls/owned/federation", strings.NewReader(`{"published":true}`))
	request = withFederationBearer(request, "admin", 1)
	request = chiCtxParam(request, "code", "owned")
	h.Publish(adminToken, request)
	if adminToken.Code != http.StatusForbidden {
		t.Fatalf("admin bearer status = %d, want 403", adminToken.Code)
	}

	user, err := auth.RegisterUser(t.Context(), "federation-user", "federation-user@example.test", "StrongPass123!")
	if err != nil {
		t.Fatalf("register user: %v", err)
	}
	link, err := urls.CreateURLForUser(t.Context(), user.ID, &model.CreateURLRequest{LongURL: "https://destination.example.test/path", CustomCode: "owned", Visibility: "public"})
	if err != nil {
		t.Fatalf("create public URL: %v", err)
	}
	callPublish := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/urls/owned/federation", strings.NewReader(body))
		r = withFederationBearer(r, "user", user.ID)
		r = chiCtxParam(r, "code", "owned")
		w := httptest.NewRecorder()
		h.Publish(w, r)
		return w
	}
	if w := callPublish(`{"published":true}`); w.Code != http.StatusOK {
		t.Fatalf("publish status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if !federation.IsPublished(t.Context(), link.ID) {
		t.Fatal("successful publish did not publish the owned URL")
	}
	if w := callPublish(`not-json`); w.Code != http.StatusBadRequest {
		t.Fatalf("malformed publication status = %d, want 400", w.Code)
	}
	if w := callPublish(`{"published":false}`); w.Code != http.StatusOK {
		t.Fatalf("unpublish status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if federation.IsPublished(t.Context(), link.ID) {
		t.Fatal("successful unpublish left the URL published")
	}
}

func TestFederationAdminControlsAndPagesRequireAdminSession(t *testing.T) {
	h, federation, _, admin, auth := newFederationTestHandler(t, false)
	page := httptest.NewRecorder()
	h.AdminPeersPage(page, httptest.NewRequest(http.MethodGet, "/admin/federation", nil))
	if page.Code != http.StatusFound || page.Header().Get("Location") != admin.basePath() {
		t.Fatalf("unauthenticated admin page response = %d %q", page.Code, page.Header().Get("Location"))
	}
	form := httptest.NewRecorder()
	h.AdminEnableForm(form, httptest.NewRequest(http.MethodPost, "/admin/federation/enabled", strings.NewReader("enabled=true")))
	if form.Code != http.StatusFound {
		t.Fatalf("unauthenticated setting form status = %d, want 302", form.Code)
	}

	cookie := seedAdminSession(t, admin, auth)
	pageRequest := httptest.NewRequest(http.MethodGet, "/admin/federation", nil)
	pageRequest.AddCookie(cookie)
	page = httptest.NewRecorder()
	h.AdminPeersPage(page, pageRequest)
	if page.Code != http.StatusOK {
		t.Fatalf("authenticated admin page status = %d: %s", page.Code, page.Body.String())
	}
	if !strings.Contains(page.Body.String(), `name="csrf_token"`) {
		t.Fatal("admin federation page did not render its CSRF token")
	}

	formRequest := httptest.NewRequest(http.MethodPost, "/admin/federation/enabled", strings.NewReader("enabled=true"))
	formRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formRequest.AddCookie(cookie)
	form = httptest.NewRecorder()
	h.AdminEnableForm(form, formRequest)
	if form.Code != http.StatusSeeOther || !federation.Enabled() || !h.cfg.Server.Features.Federation.Enabled {
		t.Fatalf("authenticated enable form response = %d enabled=%v config=%v", form.Code, federation.Enabled(), h.cfg.Server.Features.Federation.Enabled)
	}

	apiMissing := httptest.NewRecorder()
	h.AdminEnableAPI(apiMissing, httptest.NewRequest(http.MethodPatch, "/api/admin/federation", strings.NewReader(`{}`)))
	if apiMissing.Code != http.StatusBadRequest {
		t.Fatalf("API enable without enabled value status = %d, want 400", apiMissing.Code)
	}
	apiEnable := httptest.NewRecorder()
	h.AdminEnableAPI(apiEnable, httptest.NewRequest(http.MethodPatch, "/api/admin/federation", strings.NewReader(`{"enabled":false}`)))
	if apiEnable.Code != http.StatusOK || federation.Enabled() {
		t.Fatalf("API disable status=%d enabled=%v body=%s", apiEnable.Code, federation.Enabled(), apiEnable.Body.String())
	}
}

func TestFederationAdminPagePrimaryActionsAndDestructiveConfirmations(t *testing.T) {
	h, _, _, admin, auth := newFederationTestHandler(t, true)
	now := time.Now().UTC()
	_, err := admin.store.UsersDB.Exec(`INSERT INTO federation_peers(origin,node_id,key_id,public_key,enabled,created_at,updated_at) VALUES(?,?,?,?,1,?,?)`, "https://peer.example.test", "peer-node", "peer-key", "public-key", now, now)
	if err != nil {
		t.Fatalf("seed federation peer: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/admin/federation", nil)
	request.AddCookie(seedAdminSession(t, admin, auth))
	response := httptest.NewRecorder()
	h.AdminPeersPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("federation page status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	peerAction := "/federation/peer-action"
	peerActionAt := strings.Index(body, peerAction)
	if peerActionAt < 0 {
		t.Fatal("federation peer action form is missing")
	}
	formStart := strings.LastIndex(body[:peerActionAt], "<form")
	formEndOffset := strings.Index(body[peerActionAt:], "</form>")
	if formStart < 0 || formEndOffset < 0 {
		t.Fatal("federation peer action form is malformed")
	}
	peerForm := body[formStart : peerActionAt+formEndOffset+len("</form>")]
	if got := strings.Count(peerForm, `class="btn btn-primary"`); got != 1 {
		t.Fatalf("peer action form has %d primary buttons, want one", got)
	}
	if !strings.Contains(peerForm, `popovertarget="remove-federation-peer-https://peer.example.test"`) || !strings.Contains(peerForm, "Remove this trusted federation peer?") || !strings.Contains(peerForm, `class="btn btn-danger" name="action" value="remove"`) {
		t.Fatal("peer removal is missing its native confirmation or destructive styling")
	}
	if !strings.Contains(body, "Remove all imported announcements? Local links and peers will be kept.") || !strings.Contains(body, `popovertarget="purge-federation-imports"`) {
		t.Fatal("imported-announcement purge is missing its native confirmation")
	}
	if !strings.Contains(body, `id="purge-federation-confirm" name="confirm"`) || !strings.Contains(body, "Type all imported announcements to confirm deletion") {
		t.Fatal("imported-announcement purge is missing its typed confirmation")
	}
}

func TestFederationPeersAPIAndBrowse(t *testing.T) {
	h, _, _, admin, auth := newFederationTestHandler(t, true)
	peers := httptest.NewRecorder()
	h.AdminPeersAPI(peers, httptest.NewRequest(http.MethodGet, "/api/admin/federation/peers", nil))
	if peers.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, peers.Body.String()), `"ok":true`) {
		t.Fatalf("peer list response = %d: %s", peers.Code, peers.Body.String())
	}
	malformed := httptest.NewRecorder()
	h.AdminPeersAPI(malformed, httptest.NewRequest(http.MethodPost, "/api/admin/federation/peers", strings.NewReader("{")))
	if malformed.Code != http.StatusBadRequest {
		t.Fatalf("malformed peer request status = %d, want 400", malformed.Code)
	}

	adminPage := httptest.NewRecorder()
	adminRequest := httptest.NewRequest(http.MethodGet, "/admin/federation", nil)
	adminRequest.AddCookie(seedAdminSession(t, admin, auth))
	h.AdminPeersPage(adminPage, adminRequest)
	if adminPage.Code != http.StatusOK || !strings.Contains(adminPage.Body.String(), "Federation") {
		t.Fatalf("authenticated peers page response = %d: %s", adminPage.Code, adminPage.Body.String())
	}

	browse := httptest.NewRecorder()
	h.Browse(browse, httptest.NewRequest(http.MethodGet, "/federation", nil))
	if browse.Code != http.StatusOK || !strings.Contains(browse.Body.String(), "Imported link announcements") {
		t.Fatalf("public browse response = %d: %s", browse.Code, browse.Body.String())
	}

	purge := httptest.NewRecorder()
	h.PurgeReceivedForm(purge, httptest.NewRequest(http.MethodPost, "/admin/federation/purge", nil))
	if purge.Code != http.StatusFound {
		t.Fatalf("unauthenticated purge form status = %d, want 302", purge.Code)
	}
}

func TestFederationPurgeFormRejectsMissingTypedConfirmation(t *testing.T) {
	h, _, _, admin, auth := newFederationTestHandler(t, true)
	request := httptest.NewRequest(http.MethodPost, "/admin/federation/imported/purge", strings.NewReader(""))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(seedAdminSession(t, admin, auth))
	response := httptest.NewRecorder()
	h.PurgeReceivedForm(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "Invalid format") {
		t.Fatalf("missing purge confirmation response = %d: %s", response.Code, response.Body.String())
	}
}

func TestFederationPurgeFormRendersFailureWithoutRedirect(t *testing.T) {
	h, _, _, admin, auth := newFederationTestHandler(t, true)
	_, err := h.admin.store.UsersDB.ExecContext(t.Context(), `CREATE TRIGGER reject_federation_purge BEFORE DELETE ON federation_received BEGIN SELECT RAISE(ABORT, 'purge blocked'); END`)
	if err != nil {
		t.Fatalf("create purge failure trigger: %v", err)
	}
	if _, err := h.admin.store.UsersDB.ExecContext(t.Context(), `INSERT INTO federation_received (origin_node_id, announcement_id, url, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`, "peer-node", "announcement-1", "https://destination.example.test/", time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatalf("seed imported announcement: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/admin/federation/imported/purge", strings.NewReader("confirm=all+imported+announcements"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(seedAdminSession(t, admin, auth))
	response := httptest.NewRecorder()
	h.PurgeReceivedForm(response, request)
	if response.Code != http.StatusInternalServerError || response.Header().Get("Location") != "" {
		t.Fatalf("failed purge response = %d, Location=%q; want same-page 500", response.Code, response.Header().Get("Location"))
	}
	if !strings.Contains(response.Body.String(), "Could not purge imported announcements") {
		t.Fatalf("failed purge did not show the translated page error: %s", response.Body.String())
	}
}

func TestFederationPurgeAPIRequiresTypedConfirmation(t *testing.T) {
	h, _, _, _, _ := newFederationTestHandler(t, true)
	for _, body := range []string{"", `{"confirm":"wrong"}`, `{"confirm":"all imported announcements","extra":true}`} {
		request := httptest.NewRequest(http.MethodDelete, "/api/server/federation/imported", strings.NewReader(body))
		response := httptest.NewRecorder()
		h.PurgeReceivedAPI(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid confirmation %q status = %d, want 422", body, response.Code)
		}
	}

	request := httptest.NewRequest(http.MethodDelete, "/api/server/federation/imported", strings.NewReader(`{"confirm":"all imported announcements"}`))
	response := httptest.NewRecorder()
	h.PurgeReceivedAPI(response, request)
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Purged int64 `json:"purged"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode confirmed purge response: %v", err)
	}
	if response.Code != http.StatusOK || !result.OK || result.Data.Purged != 0 {
		t.Fatalf("confirmed purge status = %d, body = %s", response.Code, response.Body.String())
	}
}

func chiCtxParam(r *http.Request, key, value string) *http.Request {
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add(key, value)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
}
