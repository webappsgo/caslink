package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/routecontract"
	"github.com/webappsgo/caslink/src/server/service/securitykey"
	"github.com/webappsgo/caslink/src/server/store"
)

func securityReportRecord(t *testing.T, st *store.Store, h *AdminHandler, id, algorithm string, body []byte) {
	t.Helper()
	var encrypted string
	var err error
	switch algorithm {
	case "pgp":
		encrypted, err = h.pgpManager.EncryptReport(body)
	default:
		key, keyErr := appcrypto.GenerateKey()
		if keyErr != nil {
			t.Fatalf("generate report encryption key: %v", keyErr)
		}
		h.cfg.Server.Security.EncryptionKey = key
		decoded, decodeErr := appcrypto.DecodeKey(key)
		if decodeErr != nil {
			t.Fatalf("decode report encryption key: %v", decodeErr)
		}
		encrypted, err = appcrypto.EncryptGCM(decoded, body)
		algorithm = "aes-256-gcm"
	}
	if err != nil {
		t.Fatalf("encrypt report body: %v", err)
	}
	if err := st.InsertSecurityReport(store.SecurityReport{
		TrackingID: id, IDWindow: 1, Severity: "high", Component: "admin", Status: "received",
		BodyEncrypted: encrypted, BodyAlgorithm: algorithm, CreditPreference: "no",
	}); err != nil {
		t.Fatalf("insert encrypted report: %v", err)
	}
}

func securityReportRouteRequest(method, path, id string, cookie *http.Cookie) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("tracking_id", id)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
}

func TestSecurityReportAdminListRendersEmptyState(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	response := httptest.NewRecorder()
	request := securityReportRouteRequest(http.MethodGet, "/server/admin/security/reports?status=received", "", cookie)
	h.AdminSecurityReports(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("empty security report list status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		`class="empty-state"`,
		`class="empty-state-icon"`,
		i18n.T("en", "admin.security_reports.empty_title"),
		i18n.T("en", "admin.security_reports.empty_message"),
		`href="/server/admin/security/reports"`,
		i18n.T("en", "admin.security_reports.clear_filter"),
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("empty security report list missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, `class="data-table"`) {
		t.Fatal("empty security report list rendered a blank table")
	}
}

func TestSecurityReportAdminPagesRequireSession(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	securityReportRecord(t, st, h, "sec_0123456789abcdef", "aes-256-gcm", []byte(`{"summary":"Private vulnerability"}`))

	for name, handler := range map[string]http.HandlerFunc{
		"list":   h.AdminSecurityReports,
		"detail": h.AdminSecurityReport,
	} {
		t.Run(name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := securityReportRouteRequest(http.MethodGet, "/server/admin/security/reports/sec_0123456789abcdef", "sec_0123456789abcdef", nil)
			handler(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("unauthenticated status = %d, want %d", response.Code, http.StatusUnauthorized)
			}
			if strings.Contains(response.Body.String(), "Private vulnerability") {
				t.Fatal("unauthenticated response exposed report content")
			}
		})
	}
}

func TestSecurityReportAdminViewsDecryptAndEscapeReportContent(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	plain := []byte(`{"summary":"<script>alert(1)</script> https://example.test/?token=qzreport123 and 10.0.0.7 /etc/caslink","steps":"private reproduction steps","impact":"account takeover"}`)
	securityReportRecord(t, st, h, "sec_0123456789abcdef", "aes-256-gcm", plain)

	for name, handler := range map[string]http.HandlerFunc{"list": h.AdminSecurityReports, "detail": h.AdminSecurityReport} {
		t.Run(name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := securityReportRouteRequest(http.MethodGet, "/server/admin/security/reports/sec_0123456789abcdef", "sec_0123456789abcdef", cookie)
			handler(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("authenticated status = %d: %s", response.Code, response.Body.String())
			}
			body := response.Body.String()
			if name == "detail" {
				for _, expected := range []string{
					`href="/server/admin/security/reports"`,
					`<h1 class="page-title">Security report: sec_0123456789abcdef</h1>`,
				} {
					if !strings.Contains(body, expected) {
						t.Errorf("security report detail page is missing conformance markup %q", expected)
					}
				}
			}
			if !strings.Contains(body, "private reproduction steps") && name == "detail" {
				t.Fatal("authenticated detail did not render decrypted report data")
			}
			if strings.Contains(body, "<script>alert(1)</script>") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
				t.Fatal("report summary was not HTML escaped")
			}
			if strings.Contains(body, "qzreport123") || strings.Contains(body, "10.0.0.7") || strings.Contains(body, "/etc/caslink") {
				t.Fatal("report summary exposed unsanitized content")
			}
		})
	}

	stored, err := st.GetSecurityReport("sec_0123456789abcdef")
	if err != nil {
		t.Fatalf("read stored report: %v", err)
	}
	if strings.Contains(stored.BodyEncrypted, "private reproduction steps") || json.Valid([]byte(stored.BodyEncrypted)) {
		t.Fatal("plaintext report content was persisted instead of ciphertext")
	}
}

func TestSecurityReportGraceReadReencryptsBodyAndContact(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	db := &deadlineRecordingHandlerDB{DatabaseAccess: st.ServerDB}
	st.ServerDB = db
	h.store.ServerDB = db
	previous, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	current, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	previousKey, err := appcrypto.DecodeKey(previous)
	if err != nil {
		t.Fatal(err)
	}
	currentKey, err := appcrypto.DecodeKey(current)
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.Server.Security.EncryptionKey = current
	bodyCiphertext, err := appcrypto.EncryptGCM(previousKey, []byte(`{"summary":"grace body"}`))
	if err != nil {
		t.Fatal(err)
	}
	contactCiphertext, err := appcrypto.EncryptGCM(previousKey, []byte(`{"email":"researcher@example.test"}`))
	if err != nil {
		t.Fatal(err)
	}
	wrappedPrevious, err := appcrypto.EncryptGCM(currentKey, previousKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := h.store.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous',?,1,?),('encryption_key_previous_until',?,1,?)`, "enc:v1:"+wrappedPrevious, time.Now().UTC().Format(time.RFC3339Nano), time.Now().UTC().Add(time.Hour).Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := h.store.InsertSecurityReport(store.SecurityReport{
		TrackingID: "grace-report", IDWindow: 1, Severity: "high", Component: "admin", Status: "received",
		BodyEncrypted: bodyCiphertext, BodyAlgorithm: "aes-256-gcm", ContactEncrypted: contactCiphertext,
	}); err != nil {
		t.Fatal(err)
	}
	plain, err := h.decryptSecurityReportWithContext(ctx, store.SecurityReport{
		TrackingID: "grace-report", BodyEncrypted: bodyCiphertext, BodyAlgorithm: "aes-256-gcm",
	})
	if err != nil || string(plain) != `{"summary":"grace body"}` {
		t.Fatalf("grace body read = %q, %v", plain, err)
	}
	plain, err = h.decryptSecurityReportValue(ctx, "grace-report", "contact_enc", contactCiphertext)
	if err != nil || string(plain) != `{"email":"researcher@example.test"}` {
		t.Fatalf("grace contact read = %q, %v", plain, err)
	}
	for column, oldValue := range map[string]string{"body_enc": bodyCiphertext, "contact_enc": contactCiphertext} {
		var migrated string
		if err := h.store.ServerDB.QueryRowContext(ctx, `SELECT `+column+` FROM security_reports WHERE tracking_id='grace-report'`).Scan(&migrated); err != nil {
			t.Fatal(err)
		}
		if migrated == oldValue {
			t.Errorf("%s was not re-encrypted after grace read", column)
		}
		decrypted, err := appcrypto.DecryptGCM(currentKey, migrated)
		if err != nil || len(decrypted) == 0 {
			t.Errorf("%s is not encrypted under the current key: %v", column, err)
		}
	}
}

func TestSecurityReportAdminPagesLocalizeLabelsAndKeepMachineValues(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	id := "sec_0123456789abcdef"
	securityReportRecord(t, st, h, id, "aes-256-gcm", []byte(`{"summary":"Disclosure workflow","steps":"private steps"}`))
	for _, test := range []struct {
		name    string
		handler http.HandlerFunc
		wants   []string
	}{
		{name: "list", handler: h.AdminSecurityReports, wants: []string{"Rapports de sécurité", "Identifiant de suivi", "Résumé", "Gravité", "Reçu", `value="received"`}},
		{name: "detail", handler: h.AdminSecurityReport, wants: []string{"Rapport de sécurité", "Étapes de reproduction", "Commentaire du chercheur", "Enregistrer la mise à jour", `value="received"`, `value="high"`}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := securityReportRouteRequest(http.MethodGet, "/server/admin/security/reports/"+id, id, cookie)
			r.Header.Set("Accept-Language", "fr")
			w := httptest.NewRecorder()
			i18n.LanguageMiddleware(test.handler).ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("localized security report status = %d: %s", w.Code, w.Body.String())
			}
			for _, want := range test.wants {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("localized security report page missing %q", want)
				}
			}
			if strings.Contains(w.Body.String(), "Security reports") || strings.Contains(w.Body.String(), "Security report") {
				t.Fatal("security report page exposed English interface labels for French")
			}
		})
	}
}

func TestSecurityReportPGPBodyRequiresManagerAndDecryptsWithProjectKey(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	plain := []byte(`{"summary":"PGP-only report","steps":"secret steps"}`)

	if _, err := h.decryptSecurityReport(store.SecurityReport{BodyAlgorithm: "pgp", BodyEncrypted: "ciphertext"}); err == nil {
		t.Fatal("PGP body decrypted without an installed project key manager")
	}
	manager, err := securitykey.NewManager(t.TempDir(), []byte("security-report-contract-test-secret-32-bytes"), nil)
	if err != nil {
		t.Fatalf("create PGP manager: %v", err)
	}
	if _, err := manager.Generate(context.Background(), "caslink security test"); err != nil {
		t.Fatalf("generate project PGP keypair: %v", err)
	}
	h.SetPGPManager(manager)
	securityReportRecord(t, st, h, "sec_fedcba9876543210", "pgp", plain)

	response := httptest.NewRecorder()
	h.AdminSecurityReport(response, securityReportRouteRequest(http.MethodGet, "/server/admin/security/reports/sec_fedcba9876543210", "sec_fedcba9876543210", cookie))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "PGP-only report") || !strings.Contains(response.Body.String(), "secret steps") {
		t.Fatalf("PGP-encrypted report not available to authenticated admin: status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestSecurityReportAdminHeadDoesNotWriteViewAudit(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	const id = "sec_0123456789abcdef"
	securityReportRecord(t, st, h, id, "aes-256-gcm", []byte(`{"summary":"Private report"}`))
	registry := routecontract.NewRegistry(routecontract.Options{APIVersion: "v1", AdminPath: "admin"}, nil)
	router := routecontract.WrapRouter(chi.NewRouter(), registry)
	router.Get("/server/admin/security/reports/{tracking_id}", h.AdminSecurityReport)
	target := "/server/admin/security/reports/" + id
	makeRequest := func(method string) *http.Request {
		r := httptest.NewRequest(method, target, nil)
		r.AddCookie(cookie)
		return r
	}
	viewCount := func() int {
		t.Helper()
		var count int
		if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='security.report_viewed' AND target_id=?`, id).Scan(&count); err != nil {
			t.Fatalf("count security report view audits: %v", err)
		}
		return count
	}
	beforeHead := viewCount()
	head := httptest.NewRecorder()
	router.ServeHTTP(head, makeRequest(http.MethodHead))
	if head.Code != http.StatusOK {
		t.Fatalf("authenticated report HEAD status = %d, want 200: %s", head.Code, head.Body.String())
	}
	if got := viewCount(); got != beforeHead {
		t.Fatalf("report HEAD wrote %d view audits, want none", got-beforeHead)
	}
	get := httptest.NewRecorder()
	router.ServeHTTP(get, makeRequest(http.MethodGet))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Private report") {
		t.Fatalf("authenticated report GET status/body = %d %s", get.Code, get.Body.String())
	}
	if got := viewCount(); got != beforeHead+1 {
		t.Fatalf("report GET wrote %d view audits, want one", got-beforeHead)
	}
	for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control", "Referrer-Policy", "Vary"} {
		want := get.Header().Get(name)
		if name == "Content-Length" && want == "" && get.Body.Len() > 0 {
			want = strconv.Itoa(get.Body.Len())
		}
		if got := head.Header().Get(name); got != want {
			t.Errorf("report HEAD %s = %q, GET = %q", name, got, want)
		}
	}
	if head.Body.Len() != 0 {
		t.Errorf("report HEAD returned %d body bytes", head.Body.Len())
	}
	if cookies := head.Header().Values("Set-Cookie"); len(cookies) != 0 {
		t.Errorf("report HEAD set cookies: %q", cookies)
	}
}

func TestSecurityReportUpdateValidatesAndAdvancesStatus(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	id := "sec_abcdef0123456789"
	securityReportRecord(t, st, h, id, "aes-256-gcm", []byte(`{"summary":"Disclosure workflow"}`))
	post := func(form string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/server/admin/security/reports/"+id, strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		ctx := chi.NewRouteContext()
		ctx.URLParams.Add("tracking_id", id)
		r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
		w := httptest.NewRecorder()
		h.AdminSecurityReportUpdate(w, r)
		return w
	}
	if response := post("status=disclosed&severity=high"); response.Code != http.StatusSeeOther {
		t.Fatalf("valid update status = %d, body = %s", response.Code, response.Body.String())
	}
	stored, err := st.GetSecurityReport(id)
	if err != nil || stored.Status != "disclosed" {
		t.Fatalf("stored report status = %q, err = %v", stored.Status, err)
	}
	if response := post("status=received&severity=critical"); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("backwards transition status = %d, want 422", response.Code)
	}
	if response := post("status=disclosed&severity=high&disclosure_date=not-a-date"); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid disclosure date status = %d, want 422", response.Code)
	}
	if response := post("status=disclosed&severity=high&researcher_update=follow-up"); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("researcher update without contact status = %d, want 422", response.Code)
	}
}

func TestSecurityReportAPIListsAndAuditsDecryptedDetail(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	id := "sec_0123456789abcdef"
	securityReportRecord(t, st, h, id, "aes-256-gcm", []byte(`{"summary":"Private vulnerability","steps":"secret reproduction"}`))

	list := httptest.NewRecorder()
	h.APISecurityReports(list, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/reports?page=1&per_page=1", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "Private vulnerability") || strings.Contains(list.Body.String(), "secret reproduction") || strings.Contains(list.Body.String(), "body_enc") {
		t.Fatalf("unexpected API list response: status=%d body=%s", list.Code, list.Body.String())
	}

	detail := httptest.NewRecorder()
	h.APISecurityReport(detail, securityReportRouteRequest(http.MethodGet, "/api/v1/server/admin/security/reports/"+id, id, nil))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "secret reproduction") {
		t.Fatalf("API detail did not return the decrypted report: status=%d body=%s", detail.Code, detail.Body.String())
	}
	var events int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='security.report_viewed' AND target_type='security_report' AND target_id=?`, id).Scan(&events); err != nil || events != 1 {
		t.Fatalf("detail access audit count = %d, err=%v; want 1", events, err)
	}
}

func TestSecurityReportAPIPatchPersistsCVEAndRejectsMalformedCVE(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	id := "sec_fedcba9876543210"
	securityReportRecord(t, st, h, id, "aes-256-gcm", []byte(`{"summary":"CVE assignment"}`))
	patch := func(cve string) *httptest.ResponseRecorder {
		body := `{"cve_id":"` + cve + `"}`
		r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/reports/"+id, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.APISecurityReport(w, securityReportRouteRequestWithBody(r, id))
		return w
	}
	if response := patch("CVE-2026-N1234"); response.Code != http.StatusOK {
		t.Fatalf("valid CVE patch status = %d: %s", response.Code, response.Body.String())
	}
	stored, err := st.GetSecurityReport(id)
	if err != nil || stored.CVEID != "CVE-2026-N1234" {
		t.Fatalf("stored CVE = %q, err=%v", stored.CVEID, err)
	}
	if response := patch("not-a-cve"); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid CVE patch status = %d, want 422", response.Code)
	}
}

func securityReportRouteRequestWithBody(r *http.Request, id string) *http.Request {
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("tracking_id", id)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
}
