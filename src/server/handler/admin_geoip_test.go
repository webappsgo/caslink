package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/geoip"
)

func TestAdminGeoIPAPIReadsAndUpdatesPolicy(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.GeoIP = config.GeoIPConfig{UnknownBehavior: "allow", TorBehavior: "allow"}
	service, err := geoip.New(h.cfg.Server.GeoIP, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	h.SetGeoIPService(service)

	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/network/geoip", strings.NewReader(`{"deny_countries":["CN"],"unknown_behavior":"block"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminGeoIP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d; body = %s", response.Code, response.Body.String())
	}
	if got := service.Config(); got.UnknownBehavior != "block" || len(got.DenyCountries) != 1 || got.DenyCountries[0] != "CN" {
		t.Fatalf("live GeoIP policy = %+v", got)
	}

	response = httptest.NewRecorder()
	h.APIAdminGeoIP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/network/geoip", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"database_type"`) || !strings.Contains(response.Body.String(), `"deny_countries"`) || !strings.Contains(response.Body.String(), `"CN"`) {
		t.Fatalf("GET status/body = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminGeoIPAPIRejectsUnknownAndInvalidFields(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Server.GeoIP = config.GeoIPConfig{UnknownBehavior: "allow", TorBehavior: "allow"}
	for _, test := range []struct {
		body string
		want int
	}{
		{`{"enabled":false}`, http.StatusBadRequest},
		{`{"deny_countries":["cn"]}`, http.StatusUnprocessableEntity},
		{`{"unknown_behavior":"deny"}`, http.StatusUnprocessableEntity},
	} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/network/geoip", strings.NewReader(test.body))
		request.Header.Set("Content-Type", "application/json")
		h.APIAdminGeoIP(response, request)
		if response.Code != test.want {
			t.Errorf("PATCH %s status = %d, want %d: %s", test.body, response.Code, test.want, response.Body.String())
		}
	}
}

func TestGeoIPPresetLoadsIntoServerFormWithoutSaving(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Server.GeoIP = config.GeoIPConfig{
		UnknownBehavior: "allow", TorBehavior: "allow",
		Presets: map[string][]string{"reviewed": {"US", "CA"}},
	}
	cookie := seedAdminSession(t, h, auth)
	form := "action=load_preset&selected_preset=reviewed&preset_apply_source=allow"
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/geoip", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigNetworkGeoIPSave(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "US") || !strings.Contains(response.Body.String(), "CA") {
		t.Fatalf("preset response = %d %s", response.Code, response.Body.String())
	}
	if len(h.cfg.Server.GeoIP.AllowCountries) != 0 {
		t.Fatalf("loading a preset persisted policy unexpectedly: %+v", h.cfg.Server.GeoIP)
	}
}
