package handler

import (
	"encoding/json"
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

	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/network/geoip", strings.NewReader(`{"deny_countries":["CN"],"unknown":"block"}`))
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
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d: %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool                       `json:"ok"`
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode GET envelope: %v", err)
	}
	wantFields := map[string]struct{}{
		"deny_countries": {}, "allow_countries": {}, "unknown": {}, "tor": {},
		"content_restrictions": {}, "presets": {}, "databases": {},
	}
	if !envelope.OK || len(envelope.Data) != len(wantFields) {
		t.Fatalf("GET envelope fields = %v, ok=%v", envelope.Data, envelope.OK)
	}
	for field := range wantFields {
		if _, ok := envelope.Data[field]; !ok {
			t.Errorf("GET is missing spec field %q", field)
		}
	}
	var unknown, tor string
	var denyCountries []string
	if err := json.Unmarshal(envelope.Data["unknown"], &unknown); err != nil || unknown != "block" {
		t.Errorf("GET unknown = %q, err=%v; want block", unknown, err)
	}
	if err := json.Unmarshal(envelope.Data["tor"], &tor); err != nil || tor != "allow" {
		t.Errorf("GET tor = %q, err=%v; want allow", tor, err)
	}
	if err := json.Unmarshal(envelope.Data["deny_countries"], &denyCountries); err != nil || len(denyCountries) != 1 || denyCountries[0] != "CN" {
		t.Errorf("GET deny_countries = %v, err=%v; want [CN]", denyCountries, err)
	}
	var databases []map[string]json.RawMessage
	if err := json.Unmarshal(envelope.Data["databases"], &databases); err != nil {
		t.Fatalf("decode GeoIP database status: %v", err)
	}
	if len(databases) == 0 {
		t.Fatal("GET omitted the state of the configured GeoIP databases")
	}
	for index, database := range databases {
		for _, field := range []string{"file", "database_type", "build_epoch", "size"} {
			if _, ok := database[field]; !ok {
				t.Errorf("database status %d is missing %q", index, field)
			}
		}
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
		{`{"unknown_behavior":"block"}`, http.StatusBadRequest},
		{`{"deny_countries":["cn"]}`, http.StatusUnprocessableEntity},
		{`{"unknown":"deny"}`, http.StatusUnprocessableEntity},
		{`{"tor":null}`, http.StatusUnprocessableEntity},
		{`{"presets":{"reviewed":null}}`, http.StatusUnprocessableEntity},
		{`{"content_restrictions":{"US":null}}`, http.StatusUnprocessableEntity},
		{`null`, http.StatusBadRequest},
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
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/admin/network/geoip", nil)
	pageRequest.AddCookie(cookie)
	pageResponse := httptest.NewRecorder()
	h.ConfigNetworkGeoIP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || strings.Count(pageResponse.Body.String(), `<div class="form-actions">`) < 3 {
		t.Fatalf("GeoIP page did not place its submit actions in shared action rows: %d %s", pageResponse.Code, pageResponse.Body.String())
	}
	for _, field := range []string{`name="unknown"`, `name="tor"`} {
		if !strings.Contains(pageResponse.Body.String(), field) {
			t.Errorf("GeoIP page is missing canonical field %s", field)
		}
	}
	for _, obsolete := range []string{`name="unknown_behavior"`, `name="tor_behavior"`} {
		if strings.Contains(pageResponse.Body.String(), obsolete) {
			t.Errorf("GeoIP page still renders obsolete field %s", obsolete)
		}
	}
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
