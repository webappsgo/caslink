package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNotificationOwnershipAndReadLifecycle(t *testing.T) {
	ctx := context.Background()
	service := NewNotificationService(newFullSchemaStore(t))
	first, err := service.CreateUserNotification(ctx, 11, "security", "New login", "Signed in from a new device", "/users/security")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateUserNotification(ctx, 12, "info", "Profile updated", "Your profile was saved", "/users/profile"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateAdminNotification(ctx, 11, "warning", "Disk space low", "Free space is below the configured limit", "/server/admin/settings"); err != nil {
		t.Fatal(err)
	}

	if err := service.MarkUserRead(ctx, 12, first.ID); !errors.Is(err, ErrNotificationNotFound) {
		t.Fatalf("cross-owner mark read error = %v, want not found", err)
	}
	items, err := service.ListUserNotifications(ctx, 11, 10)
	if err != nil || len(items) != 1 || items[0].ID != first.ID || items[0].Read {
		t.Fatalf("owner notification list = %#v, err=%v", items, err)
	}
	if err := service.MarkUserRead(ctx, 11, first.ID); err != nil {
		t.Fatal(err)
	}
	count, err := service.UserUnreadCount(ctx, 11)
	if err != nil || count != 0 {
		t.Fatalf("user unread count = %d, err=%v", count, err)
	}
	adminItems, err := service.ListAdminNotifications(ctx, 11, 10)
	if err != nil || len(adminItems) != 1 || adminItems[0].Title != "Disk space low" {
		t.Fatalf("admin list = %#v, err=%v", adminItems, err)
	}
}

func TestListUnreadAdminNotifications(t *testing.T) {
	ctx := context.Background()
	service := NewNotificationService(newFullSchemaStore(t))
	read, err := service.CreateAdminNotification(ctx, 21, "info", "Read", "Already read", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.MarkAdminRead(ctx, 21, read.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateAdminNotification(ctx, 21, "error", "Unread", "Needs attention", ""); err != nil {
		t.Fatal(err)
	}
	items, err := service.ListUnreadAdminNotifications(ctx, 21, 10)
	if err != nil || len(items) != 1 || items[0].Title != "Unread" || items[0].Read {
		t.Fatalf("unread admin list = %#v, err=%v", items, err)
	}
}

func TestNotifyOtherAdminsLoginHonorsWebUIPreferences(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	notifications := NewNotificationService(st)
	for _, admin := range []struct {
		id       int
		username string
	}{{1, "primary"}, {2, "other"}, {3, "muted"}} {
		if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO admins (id,username,email,password_hash) VALUES (?,?,?,?)`, admin.id, admin.username, admin.username+"@caslink.test", "hash"); err != nil {
			t.Fatal(err)
		}
	}
	prefs := NewAdminPreferenceService(st)
	muted, err := prefs.Get(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	muted.Notifications.WebUI["admin_login"] = false
	if err := prefs.Save(ctx, 3, muted); err != nil {
		t.Fatal(err)
	}
	if err := notifications.NotifyOtherAdminsLogin(ctx, 1, "Admin login", "Another administrator signed in", "/server/admin/other/notifications"); err != nil {
		t.Fatal(err)
	}
	items, err := notifications.ListAdminNotifications(ctx, 2, 10)
	if err != nil || len(items) != 1 || items[0].Title != "Admin login" {
		t.Fatalf("other-admin notifications = %+v, err = %v", items, err)
	}
	items, err = notifications.ListAdminNotifications(ctx, 3, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("muted-admin notifications = %+v, err = %v", items, err)
	}
	items, err = notifications.ListAdminNotifications(ctx, 1, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("signing-in admin notifications = %+v, err = %v", items, err)
	}
}

func TestNotifyAdminsUpdateEventHonorsAvailablePreferenceAndDeduplicatesVersion(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	notifications := NewNotificationService(st)
	for _, admin := range []struct {
		id       int
		username string
	}{{1, "primary"}, {2, "muted"}} {
		if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO admins (id,username,email,password_hash) VALUES (?,?,?,?)`, admin.id, admin.username, admin.username+"@caslink.test", "hash"); err != nil {
			t.Fatal(err)
		}
	}
	prefs := NewAdminPreferenceService(st)
	muted, err := prefs.Get(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	muted.Notifications.WebUI["update_available"] = false
	if err := prefs.Save(ctx, 2, muted); err != nil {
		t.Fatal(err)
	}
	if err := notifications.NotifyAdminsEvent(ctx, "update_available", "info", "Update available: v1.2.3", "A newer release is available."); err != nil {
		t.Fatal(err)
	}
	if err := notifications.NotifyAdminsEvent(ctx, "update_available", "info", "Update available: v1.2.3", "A newer release is available."); err != nil {
		t.Fatal(err)
	}
	items, err := notifications.ListAdminNotifications(ctx, 1, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("primary update notifications = %+v, err=%v; want one version-scoped event", items, err)
	}
	items, err = notifications.ListAdminNotifications(ctx, 2, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("muted update notifications = %+v, err=%v; want none", items, err)
	}
	if err := notifications.NotifyAdminsEvent(ctx, "update_failed", "error", "Update failed: v1.2.3", "The staged update could not be applied."); err != nil {
		t.Fatal(err)
	}
	items, err = notifications.ListAdminNotifications(ctx, 2, 10)
	if err != nil || len(items) != 1 || items[0].Title != "Update failed: v1.2.3" {
		t.Fatalf("critical update notifications = %+v, err=%v; want event for every admin", items, err)
	}
	muted.Notifications.WebUI["ssl_renewed"] = false
	if err := prefs.Save(ctx, 2, muted); err != nil {
		t.Fatal(err)
	}
	if err := notifications.NotifyAdminsEvent(ctx, "ssl_renewed", "success", "SSL certificate renewed: example.com", "Certificate validity was extended."); err != nil {
		t.Fatal(err)
	}
	items, err = notifications.ListAdminNotifications(ctx, 1, 10)
	sslFound := false
	for _, item := range items {
		if item.Title == "SSL certificate renewed: example.com" {
			sslFound = true
		}
	}
	if err != nil || len(items) != 3 || !sslFound {
		t.Fatalf("primary SSL notifications = %+v, err=%v; want one event", items, err)
	}
	items, err = notifications.ListAdminNotifications(ctx, 2, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("muted SSL notifications = %+v, err=%v; want no new event", items, err)
	}
}

func TestUserNotificationPreferencesDefaultsAndPersistence(t *testing.T) {
	ctx := context.Background()
	service := NewNotificationService(newFullSchemaStore(t))
	defaults, err := service.UserPreferences(ctx, 41)
	if err != nil || !defaults.WebUI["profile_updated"] || !defaults.WebUI["api_token_created"] || defaults.Email["api_token_created"] {
		t.Fatalf("default preferences = %+v, err=%v", defaults, err)
	}
	if _, err := service.store.UsersDB.ExecContext(ctx, `INSERT INTO users (id,username,email,password_hash) VALUES (41,'prefs-user','prefs@example.test','hash')`); err != nil {
		t.Fatal(err)
	}
	want := UserNotificationPreferences{WebUI: map[string]bool{"profile_updated": false, "api_token_created": true, "api_token_revoked": true}, Email: map[string]bool{}}
	if err := service.SaveUserPreferences(ctx, 41, want); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := service.store.UsersDB.QueryRowContext(ctx, `SELECT preferences FROM user_preferences WHERE user_id=41`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"login_alert", "password_changed", "two_factor_changed", "newsletter", "product_updates"} {
		if strings.Contains(stored, forbidden) {
			t.Fatalf("stored preferences contain unsupported or required event %q: %s", forbidden, stored)
		}
	}
	got, err := service.UserPreferences(ctx, 41)
	if err != nil || got.WebUI["profile_updated"] != want.WebUI["profile_updated"] || got.WebUI["api_token_created"] != want.WebUI["api_token_created"] || got.WebUI["api_token_revoked"] != want.WebUI["api_token_revoked"] || got.Email["api_token_created"] || got.Email["api_token_revoked"] {
		t.Fatalf("saved preferences = %+v, want %+v, err=%v", got, want, err)
	}
	created, err := service.CreateUserEventNotification(ctx, 41, "api_token_created", "Token created", "A new token was created", "")
	if err != nil || created.ID == "" {
		t.Fatalf("enabled event notification = %+v, err=%v", created, err)
	}
	want.WebUI["api_token_created"] = false
	if err := service.SaveUserPreferences(ctx, 41, want); err != nil {
		t.Fatal(err)
	}
	suppressed, err := service.CreateUserEventNotification(ctx, 41, "api_token_created", "Token created", "A new token was created", "")
	if err != nil || suppressed.ID != "" {
		t.Fatalf("disabled event notification = %+v, err=%v", suppressed, err)
	}
}

func TestClearNotificationsIsOwnerScoped(t *testing.T) {
	ctx := context.Background()
	service := NewNotificationService(newFullSchemaStore(t))
	if _, err := service.CreateUserNotification(ctx, 51, "info", "user one", "first", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateUserNotification(ctx, 52, "info", "user two", "second", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateAdminNotification(ctx, 51, "security", "admin", "third", ""); err != nil {
		t.Fatal(err)
	}
	if err := service.ClearUserNotifications(ctx, 51); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		name string
		list func(context.Context, int64, int) ([]Notification, error)
		id   int64
		want int
	}{{"cleared user", service.ListUserNotifications, 51, 0}, {"other user", service.ListUserNotifications, 52, 1}, {"admin", service.ListAdminNotifications, 51, 1}} {
		items, err := check.list(ctx, check.id, 10)
		if err != nil || len(items) != check.want {
			t.Errorf("%s notifications = %d, err=%v, want %d", check.name, len(items), err, check.want)
		}
	}
	if err := service.ClearAdminNotifications(ctx, 51); err != nil {
		t.Fatal(err)
	}
	items, err := service.ListAdminNotifications(ctx, 51, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("cleared admin notifications = %d, err=%v", len(items), err)
	}
}

func TestNotificationRetentionSettingControlsCleanup(t *testing.T) {
	ctx := context.Background()
	service := NewNotificationService(newFullSchemaStore(t))
	service.SetRetentionDays(1)
	item, err := service.CreateUserNotification(ctx, 61, "info", "Expired", "Older than retention", "")
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-48 * time.Hour).Unix()
	if _, err := service.store.UsersDB.ExecContext(ctx, `UPDATE user_notifications SET created_at=? WHERE id=?`, old, item.ID); err != nil {
		t.Fatal(err)
	}
	items, err := service.ListUserNotifications(ctx, 61, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("retention cleanup returned %+v, err=%v", items, err)
	}
	service.SetRetentionDays(0)
	if got := service.retentionPeriod(); got != NotificationRetention {
		t.Fatalf("invalid retention period = %s, want default %s", got, NotificationRetention)
	}
}
