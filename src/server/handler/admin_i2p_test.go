package handler

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestValidateI2PConfigRejectsInvalidNetworkValues(t *testing.T) {
	cfg := config.DefaultConfig().Server.I2P
	cfg.SAMAddress = "localhost:70000"
	cfg.Binary = filepath.Join(t.TempDir(), "missing")
	got := ValidateI2PConfig(cfg)
	for _, key := range []string{"sam_address", "binary"} {
		if got[key] == "" {
			t.Errorf("expected validation error for %q", key)
		}
	}
}

func TestI2PAdminPageRendersForAuthenticatedAdmin(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	r := httptest.NewRequest(http.MethodGet, "/server/admin/network/i2p", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigNetworkI2P(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "I2P") || !strings.Contains(w.Body.String(), "name=\"sam_address\"") {
		t.Fatalf("expected I2P status and settings form, got %q", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `name="enabled"`) || strings.Contains(w.Body.String(), `name="expose"`) || strings.Contains(w.Body.String(), `name="virtual_port"`) || strings.Contains(w.Body.String(), `name="bootstrap_timeout"`) {
		t.Fatalf("I2P form should expose configurable settings and omit fixed values: %s", w.Body.String())
	}
}
