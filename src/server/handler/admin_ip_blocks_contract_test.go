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
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestConfigBlockedIPsRequiresAdminSessionAndEscapesRenderedValues(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	unauthorized := httptest.NewRecorder()
	h.ConfigBlockedIPs(unauthorized, httptest.NewRequest(http.MethodGet, "/server/admin/security/blocked-ips", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous page status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	admin, err := auth.AuthenticateAdmin(t.Context(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.BlockIP(t.Context(), "203.0.113.7", "", `<script>alert("x")</script>`, admin.ID, "198.51.100.2", "contract-test"); err != nil {
		t.Fatalf("BlockIP: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "/server/admin/security/blocked-ips", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigBlockedIPs(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated page status = %d, want %d; body=%s", response.Code, http.StatusOK, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{"Blocked IPs", "203.0.113.7", "Never", "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("blocked IP page does not contain %q", want)
		}
	}
	if !strings.Contains(body, "/security/blocked-ips/203.0.113.7/delete") {
		t.Fatal("active block does not use the AI.md browser delete route")
	}
	if strings.Contains(body, "/security/blocked-ips/1/remove") {
		t.Fatal("active block still uses the unlisted legacy remove route")
	}
	if strings.Contains(body, `<script>alert("x")</script>`) {
		t.Fatal("blocked IP reason was rendered without HTML escaping")
	}
	if info, err := st.UsersDB.ExecContext(t.Context(), `UPDATE security_ip_blocks SET expires_at=? WHERE ip=?`, time.Now().Add(time.Hour).Unix(), "203.0.113.7"); err != nil {
		t.Fatal(err)
	} else if affected, _ := info.RowsAffected(); affected != 1 {
		t.Fatalf("updated block rows = %d, want 1", affected)
	}
}

func TestConfigBlockedIPsShowsLocalizedActiveExpiryCountdown(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	admin, err := auth.AuthenticateAdmin(t.Context(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.BlockIP(t.Context(), "203.0.113.17", "", "manual", admin.ID, "198.51.100.2", "contract-test"); err != nil {
		t.Fatalf("BlockIP: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `UPDATE security_ip_blocks SET expires_at=? WHERE ip=?`, time.Now().Add(3*time.Hour).Unix(), "203.0.113.17"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/admin/security/blocked-ips", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigBlockedIPs(response, request)
	if !strings.Contains(response.Body.String(), "Expires in ") || !strings.Contains(response.Body.String(), " hour") {
		t.Fatalf("active expiry countdown is missing or not human-readable: %s", response.Body.String())
	}
}

func TestConfigBlockedIPsRendersEveryLocale(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	if err := auth.BlockIP(t.Context(), "203.0.113.9", "", "brute_force", 1, "198.51.100.2", "contract-test"); err != nil {
		t.Fatalf("BlockIP: %v", err)
	}
	if _, err := h.store.UsersDB.ExecContext(t.Context(), `UPDATE security_ip_blocks SET expires_at=? WHERE ip=?`, time.Now().Add(3*time.Hour).Unix(), "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	titles := map[string]string{
		"ar": "عناوين IP المحظورة",
		"de": "Gesperrte IP-Adressen",
		"en": "Blocked IPs",
		"es": "Direcciones IP bloqueadas",
		"fr": "Adresses IP bloquées",
		"it": "IP bloccati",
		"ja": "ブロック中のIPアドレス",
		"zh": "已封锁的 IP",
	}
	activeHeadings := map[string]string{
		"ar": "الحظر النشط", "de": "Aktive Sperren", "en": "Active Blocks", "es": "Bloqueos activos",
		"fr": "Blocages actifs", "it": "Blocchi attivi", "ja": "有効なブロック", "zh": "活动封锁",
	}
	types := map[string]string{
		"ar": "دائم", "de": "Dauerhaft", "en": "Permanent", "es": "Permanente",
		"fr": "Permanent", "it": "Permanente", "ja": "恒久", "zh": "永久",
	}
	reasons := map[string]string{
		"ar": "هجوم بالقوة الغاشمة", "de": "Brute-Force-Angriff", "en": "Brute force", "es": "Ataque por fuerza bruta",
		"fr": "Attaque par force brute", "it": "Attacco a forza bruta", "ja": "総当たり攻撃", "zh": "暴力破解攻击",
	}
	expiresIn := map[string]string{
		"ar": "تنتهي خلال", "de": "Läuft ab in", "en": "Expires in", "es": "Caduca en",
		"fr": "Expire dans", "it": "Scade tra", "ja": "後に期限切れ", "zh": "后过期",
	}
	for lang, title := range titles {
		t.Run(lang, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/admin/security/blocked-ips?lang="+lang, nil)
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigBlockedIPs)).ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("page status = %d, want %d", response.Code, http.StatusOK)
			}
			if !strings.Contains(response.Body.String(), title) {
				t.Errorf("page does not contain localized title %q", title)
			}
			for _, translated := range []string{types[lang], reasons[lang], activeHeadings[lang], expiresIn[lang]} {
				if !strings.Contains(response.Body.String(), translated) {
					t.Errorf("page does not contain localized value %q", translated)
				}
			}
		})
	}
}

func TestConfigBlockedIPsShowsReleasedBlocksInHistoryWithoutUnblockAction(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	admin, err := auth.AuthenticateAdmin(t.Context(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.BlockIP(t.Context(), "203.0.113.28", "", "manual", admin.ID, "198.51.100.2", "contract-test"); err != nil {
		t.Fatalf("BlockIP: %v", err)
	}
	blocks, err := auth.ListIPBlocks(t.Context())
	if err != nil || len(blocks) != 1 {
		t.Fatalf("ListIPBlocks = %+v, err=%v", blocks, err)
	}
	if err := auth.UnblockIP(t.Context(), blocks[0].ID, admin.ID, "198.51.100.2", "contract-test"); err != nil {
		t.Fatalf("UnblockIP: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/admin/security/blocked-ips", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigBlockedIPs(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("page status = %d, want %d", response.Code, http.StatusOK)
	}
	body := response.Body.String()
	for _, want := range []string{"Block History", "Released", "203.0.113.28"} {
		if !strings.Contains(body, want) {
			t.Errorf("history page does not contain %q", want)
		}
	}
	if strings.Contains(body, "/security/blocked-ips/203.0.113.28/delete") {
		t.Fatal("released block still exposes an unblock action")
	}
}

func TestConfigBlockedIPsAPIListsPersistedBlocks(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	if err := auth.BlockIP(t.Context(), "203.0.113.8", "", "manual test", 1, "198.51.100.2", "contract-test"); err != nil {
		t.Fatalf("BlockIP: %v", err)
	}
	response := httptest.NewRecorder()
	request := withAdminTokenOwner(httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/blocked-ips", nil), 1)
	h.APIListBlockedIPs(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("API list status = %d, want %d", response.Code, http.StatusOK)
	}
	var result struct {
		OK   bool              `json:"ok"`
		Data []service.IPBlock `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode API list: %v", err)
	}
	blocks := result.Data
	if !result.OK {
		t.Fatal("API list did not use the success envelope")
	}
	if len(blocks) != 1 || blocks[0].IP != "203.0.113.8" || blocks[0].Type != "permanent" || blocks[0].AutoBlocked {
		t.Fatalf("API blocks = %+v", blocks)
	}
}

func TestBlockIPActionChecksMethodAuthenticationAndInput(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	getResponse := httptest.NewRecorder()
	h.APIBlockIPAction(getResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/blocked-ips", nil))
	if getResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET block status = %d, want %d", getResponse.Code, http.StatusMethodNotAllowed)
	}
	unauthorized := httptest.NewRecorder()
	h.APIBlockIPAction(unauthorized, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/blocked-ips", strings.NewReader(`{"ip":"203.0.113.9"}`)))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous block status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}
	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/blocked-ips", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = withAdminTokenOwner(req, 1)
		response := httptest.NewRecorder()
		h.APIBlockIPAction(response, req)
		return response
	}
	if response := post(`{`); response.Code != http.StatusBadRequest {
		t.Errorf("malformed JSON status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	if response := post(`{"ip":"not an IP"}`); response.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid IP status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
	if response := post(`{"ip":"203.0.113.9","unexpected":true}`); response.Code != http.StatusBadRequest {
		t.Errorf("unknown field status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	response := post(`{"ip":"203.0.113.19/24","reason":"manual"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("valid CIDR status = %d, want %d; body=%s", response.Code, http.StatusCreated, response.Body.String())
	}
	var result struct {
		OK   bool            `json:"ok"`
		Data service.IPBlock `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || !result.OK || result.Data.Type != "permanent" || result.Data.CIDR != "203.0.113.0/24" {
		t.Fatalf("valid CIDR response = %q, err=%v", response.Body.String(), err)
	}
	if response := post(`{"cidr":"203.0.113.0/24"}`); response.Code != http.StatusBadRequest {
		t.Errorf("non-contract CIDR field status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	response = post(`{"ip":"203.0.113.10","duration":"5m"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("temporary block status = %d, body=%s", response.Code, response.Body.String())
	}
	blocks, err := auth.ListIPBlocks(t.Context())
	if err != nil || len(blocks) != 2 || blocks[1].Type != "temporary" || blocks[1].ExpiresAt == nil || time.Until(*blocks[1].ExpiresAt) <= 0 {
		t.Fatalf("temporary block = %+v, err=%v", blocks, err)
	}
	if response := post(`{"ip":"203.0.113.11","duration":"1s"}`); response.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid duration status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
	if response := post(`{"ip":"203.0.113.10"}`); response.Code != http.StatusConflict {
		t.Errorf("duplicate active block status = %d, want %d", response.Code, http.StatusConflict)
	}
	blocks, err = auth.ListIPBlocks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 2 || blocks[0].CIDR != "203.0.113.0/24" || blocks[0].Reason != "manual" || blocks[1].IP != "203.0.113.10" {
		t.Fatalf("persisted blocks = %+v", blocks)
	}
}

func TestBlockIPBrowserFormCreatesTemporaryBlockWithoutJavaScript(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodPost, "/server/admin/security/blocked-ips", strings.NewReader("ip=203.0.113.41&reason=manual&duration=15m&csrf_token=test"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.BlockIPAction(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/security/blocked-ips" {
		t.Fatalf("browser form response = %d, Location %q; want 303 to blocked-IP page", response.Code, response.Header().Get("Location"))
	}
	blocks, err := auth.ListIPBlocks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].IP != "203.0.113.41" || blocks[0].Type != "temporary" || blocks[0].ExpiresAt == nil || time.Until(*blocks[0].ExpiresAt) <= 0 {
		t.Fatalf("browser form created blocks = %+v; want an active temporary 15-minute block", blocks)
	}
}

func TestIPBlockDetailReturnsBlockNotFoundAndBadPath(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	if err := auth.BlockIP(t.Context(), "203.0.113.10", "", "manual", 1, "198.51.100.2", "contract-test"); err != nil {
		t.Fatal(err)
	}
	request := withIPBlockRouteParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/blocked-ips/203.0.113.10", nil), "ip", "203.0.113.10")
	response := httptest.NewRecorder()
	h.IPBlockDetail(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("existing detail status = %d, want %d", response.Code, http.StatusOK)
	}
	var result struct {
		OK   bool            `json:"ok"`
		Data service.IPBlock `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Data.IP != "203.0.113.10" {
		t.Fatalf("detail response = %q, block=%+v, err=%v", response.Body.String(), result.Data, err)
	}
	if !result.OK {
		t.Fatal("detail response did not use the success envelope")
	}
	missing := withIPBlockRouteParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/blocked-ips/192.0.2.100", nil), "ip", "192.0.2.100")
	missingResponse := httptest.NewRecorder()
	h.IPBlockDetail(missingResponse, missing)
	if missingResponse.Code != http.StatusNotFound {
		t.Errorf("missing detail status = %d, want %d", missingResponse.Code, http.StatusNotFound)
	}
	malformed := withIPBlockRouteParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/blocked-ips/bad", nil), "ip", "%zz")
	malformedResponse := httptest.NewRecorder()
	h.IPBlockDetail(malformedResponse, malformed)
	if malformedResponse.Code != http.StatusBadRequest {
		t.Errorf("malformed path status = %d, want %d", malformedResponse.Code, http.StatusBadRequest)
	}
	if err := st.UsersDB.Close(); err != nil {
		t.Fatal(err)
	}
	databaseFailure := withIPBlockRouteParam(httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/blocked-ips/203.0.113.10", nil), "ip", "203.0.113.10")
	databaseFailureResponse := httptest.NewRecorder()
	h.IPBlockDetail(databaseFailureResponse, databaseFailure)
	if databaseFailureResponse.Code != http.StatusInternalServerError {
		t.Errorf("database failure detail status = %d, want %d", databaseFailureResponse.Code, http.StatusInternalServerError)
	}
}

func TestIPBlockRemoveRequiresAdminAndRetainsHistoryByAddress(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	unauthorized := httptest.NewRecorder()
	h.APIIPBlockRemove(unauthorized, withIPBlockRouteParam(httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/security/blocked-ips/203.0.113.11", nil), "ip", "203.0.113.11"))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous remove status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}
	cookie := seedAdminSessionWithPassword(t, h, auth, "SuperSecret123!")
	admin, err := auth.AuthenticateAdmin(t.Context(), "steward", "SuperSecret123!")
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.BlockIP(t.Context(), "203.0.113.11", "", "manual", admin.ID, "198.51.100.2", "contract-test"); err != nil {
		t.Fatal(err)
	}
	blocks, err := auth.ListIPBlocks(t.Context())
	if err != nil || len(blocks) != 1 {
		t.Fatalf("initial blocks=%+v err=%v", blocks, err)
	}
	byID := httptest.NewRequest(http.MethodPost, "/server/admin/security/blocked-ips/203.0.113.11/delete", nil)
	byID.AddCookie(cookie)
	byID = withIPBlockRouteParam(byID, "ip", "203.0.113.11")
	removeID := httptest.NewRecorder()
	h.IPBlockRemove(removeID, byID)
	if removeID.Code != http.StatusSeeOther {
		t.Fatalf("web remove by ID status = %d, want %d; body=%s", removeID.Code, http.StatusSeeOther, removeID.Body.String())
	}
	missingAddress := httptest.NewRequest(http.MethodPost, "/server/admin/security/blocked-ips/192.0.2.33/delete", nil)
	missingAddress.AddCookie(cookie)
	missingAddress = withIPBlockRouteParam(missingAddress, "ip", "192.0.2.33")
	missingResponse := httptest.NewRecorder()
	h.IPBlockRemove(missingResponse, missingAddress)
	if missingResponse.Code != http.StatusNotFound {
		t.Errorf("missing IP remove status = %d, want %d", missingResponse.Code, http.StatusNotFound)
	}
	if err := auth.BlockIP(t.Context(), "203.0.113.12", "", "manual", admin.ID, "198.51.100.2", "contract-test"); err != nil {
		t.Fatal(err)
	}
	byAddress := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/security/blocked-ips/203.0.113.12", nil)
	byAddress = withIPBlockRouteParam(byAddress, "ip", "203.0.113.12")
	byAddress = withAdminTokenOwner(byAddress, admin.ID)
	removeAddress := httptest.NewRecorder()
	h.APIIPBlockRemove(removeAddress, byAddress)
	if removeAddress.Code != http.StatusOK {
		t.Fatalf("remove by address status = %d, want %d; body=%s", removeAddress.Code, http.StatusOK, removeAddress.Body.String())
	}
	missing := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/security/blocked-ips/192.0.2.1", nil)
	missing = withIPBlockRouteParam(missing, "ip", "192.0.2.1")
	missing = withAdminTokenOwner(missing, admin.ID)
	missingAPIResponse := httptest.NewRecorder()
	h.APIIPBlockRemove(missingAPIResponse, missing)
	if missingAPIResponse.Code != http.StatusNotFound {
		t.Errorf("missing address remove status = %d, want %d", missingAPIResponse.Code, http.StatusNotFound)
	}
	if err := auth.BlockIP(t.Context(), "", "192.0.2.0/24", "manual", admin.ID, "198.51.100.2", "contract-test"); err != nil {
		t.Fatal(err)
	}
	cidrRemove := httptest.NewRequest(http.MethodPost, "/server/admin/security/blocked-ips/192.0.2.0_24/delete", nil)
	cidrRemove.AddCookie(cookie)
	cidrRemove = withIPBlockRouteParam(cidrRemove, "ip", "192.0.2.0_24")
	cidrResponse := httptest.NewRecorder()
	h.IPBlockRemove(cidrResponse, cidrRemove)
	if cidrResponse.Code != http.StatusSeeOther {
		t.Fatalf("CIDR browser remove status = %d, want %d; body=%s", cidrResponse.Code, http.StatusSeeOther, cidrResponse.Body.String())
	}
	blocked, err := auth.IPBlocked(t.Context(), "192.0.2.5")
	if err != nil || blocked {
		t.Errorf("IPBlocked(192.0.2.5) = %v, err=%v after CIDR release", blocked, err)
	}
	remaining, err := auth.ListIPBlocks(t.Context())
	if err != nil || len(remaining) != 3 || remaining[0].ReleasedAt == nil || remaining[1].ReleasedAt == nil || remaining[2].ReleasedAt == nil {
		t.Fatalf("released block history=%+v err=%v", remaining, err)
	}
	for _, ip := range []string{"203.0.113.11", "203.0.113.12"} {
		blocked, err := auth.IPBlocked(t.Context(), ip)
		if err != nil || blocked {
			t.Errorf("IPBlocked(%s) = %v, err=%v after release", ip, blocked, err)
		}
	}
}

func TestIPBlockPurgeExpiredRemovesOnlyExpiredHistory(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	now := time.Now().UTC().Unix()
	for _, row := range []struct {
		ip      string
		expires int64
	}{
		{ip: "203.0.113.20", expires: now - 60},
		{ip: "203.0.113.21", expires: now + 3600},
		{ip: "203.0.113.22", expires: 0},
	} {
		var expiry any
		if row.expires != 0 {
			expiry = row.expires
		}
		if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO security_ip_blocks(ip,cidr,type,reason,blocked_at,expires_at,offense_count,auto_blocked) VALUES(?,'','temporary','test',?,?,0,1)`, row.ip, now-7200, expiry); err != nil {
			t.Fatalf("insert block %s: %v", row.ip, err)
		}
	}
	response := httptest.NewRecorder()
	h.IPBlockPurgeExpired(response, httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/security/blocked-ips/expired", nil))
	if response.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, response.Body.String()), `"purged":1`) {
		t.Fatalf("purge response = %d %s, want purged=1", response.Code, response.Body.String())
	}
	blocks, err := auth.ListIPBlocks(t.Context())
	if err != nil || len(blocks) != 2 {
		t.Fatalf("remaining blocks=%+v err=%v; want active and permanent records", blocks, err)
	}
}

func TestIPBlockDetailPageAndUpdateExportBulkContracts(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	if err := auth.BlockIP(t.Context(), "203.0.113.71", "", "manual", 1, "198.51.100.2", "contract-test"); err != nil {
		t.Fatal(err)
	}
	if err := h.auditService.RecordEvent(t.Context(), nil, "system", "security.ip_blocked", "ip:203.0.113.71", "https://example.test/?token=qzblock123&keep=yes /etc/caslink 10.0.0.6", "203.0.113.71", ""); err != nil {
		t.Fatal(err)
	}
	detailRequest := withIPBlockRouteParam(httptest.NewRequest(http.MethodGet, "/server/admin/security/blocked-ips/203.0.113.71", nil), "ip", "203.0.113.71")
	detailRequest.AddCookie(cookie)
	detailResponse := httptest.NewRecorder()
	h.IPBlockDetailPage(detailResponse, detailRequest)
	if detailResponse.Code != http.StatusOK {
		t.Fatalf("detail status=%d body=%s", detailResponse.Code, detailResponse.Body.String())
	}
	for _, want := range []string{"Related Events", "security.ip_blocked", "/logs/audit?q=203.0.113.71", "name=\"duration\"", "/permanent"} {
		if !strings.Contains(detailResponse.Body.String(), want) {
			t.Errorf("detail page missing %q", want)
		}
	}
	for _, forbidden := range []string{"qzblock123", "/etc/caslink", "10.0.0.6"} {
		if strings.Contains(detailResponse.Body.String(), forbidden) {
			t.Errorf("IP block detail exposed %q", forbidden)
		}
	}
	if !strings.Contains(detailResponse.Body.String(), "[redacted]") {
		t.Fatal("IP block detail omitted safe context or redaction markers")
	}
	update := withIPBlockRouteParam(httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/blocked-ips/203.0.113.71", strings.NewReader(`{"extend":"24h"}`)), "ip", "203.0.113.71")
	update = withAdminTokenOwner(update, 1)
	updateResponse := httptest.NewRecorder()
	h.APIIPBlockUpdate(updateResponse, update)
	if updateResponse.Code != http.StatusOK || !strings.Contains(updateResponse.Body.String(), `"type": "extended"`) {
		t.Fatalf("extend response=%d %s", updateResponse.Code, updateResponse.Body.String())
	}
	bad := withIPBlockRouteParam(httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/blocked-ips/203.0.113.71", strings.NewReader(`{"extend":"1s","unknown":true}`)), "ip", "203.0.113.71")
	bad = withAdminTokenOwner(bad, 1)
	badResponse := httptest.NewRecorder()
	h.APIIPBlockUpdate(badResponse, bad)
	if badResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid update status=%d body=%s", badResponse.Code, badResponse.Body.String())
	}
	bulk := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/security/blocked-ips/bulk", strings.NewReader(`{"action":"unblock","ips":["203.0.113.71","203.0.113.72"]}`))
	bulk = withAdminTokenOwner(bulk, 1)
	bulkResponse := httptest.NewRecorder()
	h.APIIPBlockBulk(bulkResponse, bulk)
	if bulkResponse.Code != http.StatusOK || !strings.Contains(bulkResponse.Body.String(), `"unblocked": 1`) || !strings.Contains(bulkResponse.Body.String(), `"203.0.113.72"`) {
		t.Fatalf("bulk response=%d %s", bulkResponse.Code, bulkResponse.Body.String())
	}
	export := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/blocked-ips/export?format=csv", nil)
	export = withAdminTokenOwner(export, 1)
	exportResponse := httptest.NewRecorder()
	h.APIIPBlockExport(exportResponse, export)
	if exportResponse.Code != http.StatusOK || exportResponse.Header().Get("Content-Disposition") != `attachment; filename="blocked-ips.csv"` || !strings.Contains(exportResponse.Body.String(), "offense_count") {
		t.Fatalf("export response=%d headers=%v body=%s", exportResponse.Code, exportResponse.Header(), exportResponse.Body.String())
	}
}

func withIPBlockRouteParam(r *http.Request, key, value string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add(key, value)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext))
}
