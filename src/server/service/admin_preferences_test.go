package service

import (
	"context"
	"testing"
)

func TestAdminPreferencesDefaultSaveAndLoad(t *testing.T) {
	ctx := context.Background()
	preferences := NewAdminPreferenceService(newFullSchemaStore(t))

	defaults, err := preferences.Get(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if defaults.Theme != "dark" || defaults.FontSize != "medium" || defaults.DateFormat != "YYYY-MM-DD" || defaults.TimeFormat != "24h" {
		t.Fatalf("unexpected defaults: %+v", defaults)
	}
	if !defaults.Notifications.WebUI["admin_login"] || !defaults.Notifications.WebUI["ssl_renewal_failed"] || !defaults.Notifications.Email["ssl_renewal_failed"] || defaults.Notifications.Email["admin_login"] {
		t.Fatalf("unexpected notification defaults: %+v", defaults.Notifications)
	}

	want := defaults
	want.Theme = "light"
	want.FontSize = "large"
	want.ReduceMotion = true
	want.Notifications.WebUI["admin_login"] = false
	want.Notifications.Email["disk_low"] = false
	if err := preferences.Save(ctx, 42, want); err != nil {
		t.Fatal(err)
	}
	got, err := preferences.Get(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if got.Theme != want.Theme || got.FontSize != want.FontSize || !got.ReduceMotion || got.Notifications.WebUI["admin_login"] || got.Notifications.Email["disk_low"] {
		t.Fatalf("loaded preferences = %+v, want saved values %+v", got, want)
	}
}

func TestAdminPreferencesLegacyNotificationsAndUnknownKeys(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	preferences := NewAdminPreferenceService(st)
	if _, err := preferences.Get(ctx, 1); err != nil {
		t.Fatal(err)
	}
	_, err := st.UsersDB.ExecContext(ctx, `INSERT INTO admin_preferences(admin_id,preferences_json,updated_at) VALUES(?,?,CURRENT_TIMESTAMP)`, 1, `{"notifications":{"session":false,"updates":false,"not-a-preference":false}}`)
	if err != nil {
		t.Fatal(err)
	}

	got, err := preferences.Get(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got.Notifications.WebUI["admin_login"] || got.Notifications.WebUI["update_available"] {
		t.Fatalf("legacy values were not mapped: %+v", got.Notifications.WebUI)
	}
	if !got.Notifications.WebUI["backup_failed"] {
		t.Fatal("unknown legacy preference changed an unrelated default")
	}
}

func TestAdminPreferencesMalformedStoredJSONReturnsError(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	preferences := NewAdminPreferenceService(st)
	if _, err := preferences.Get(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO admin_preferences(admin_id,preferences_json,updated_at) VALUES(?,?,CURRENT_TIMESTAMP)`, 1, `{`); err != nil {
		t.Fatal(err)
	}
	if _, err := preferences.Get(ctx, 1); err == nil {
		t.Fatal("malformed stored JSON was accepted")
	}
}
