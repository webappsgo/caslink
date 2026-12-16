package service

import (
	"context"
	"encoding/json"
	"testing"
)

func TestUserAppearancePreferencesDefaultToLanguageLayout(t *testing.T) {
	auth := NewAuthService(newFullSchemaStore(t))
	user, err := auth.RegisterUser(context.Background(), "appearance-default", "appearance-default@caslink.test", "password123")
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := auth.GetUserAppearancePreferences(context.Background(), user.ID)
	want := DefaultUserAppearancePreferences()
	if err != nil || prefs != want || want.DateFormat != "auto" || want.TimeFormat != "auto" {
		t.Fatalf("default appearance preferences = %+v, want %+v, err=%v", prefs, want, err)
	}
	if err := auth.SaveUserAppearancePreferences(context.Background(), user.ID, want); err != nil {
		t.Fatalf("save automatic date and time formats: %v", err)
	}
}

func TestUserAppearancePreferencesPersistAndPreserveNotifications(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	auth := NewAuthService(st)
	user, err := auth.RegisterUser(ctx, "appearance-user", "appearance@caslink.test", "password123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_preferences(user_id,preferences) VALUES(?,?)`, user.ID, `{"notifications":{"webui":{"profile_updated":false}}}`); err != nil {
		t.Fatal(err)
	}
	want := UserAppearancePreferences{Theme: "light", FontSize: "large", ReduceMotion: true, DateFormat: "DD/MM/YYYY", TimeFormat: "12h"}
	if err := auth.SaveUserAppearancePreferences(ctx, user.ID, want); err != nil {
		t.Fatal(err)
	}
	got, err := auth.GetUserAppearancePreferences(ctx, user.ID)
	if err != nil || got != want {
		t.Fatalf("appearance preferences = %+v, err = %v", got, err)
	}
	var raw string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT preferences FROM user_preferences WHERE user_id=?`, user.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		t.Fatal(err)
	}
	if _, ok := document["notifications"]; !ok {
		t.Fatal("saving appearance settings removed notification preferences")
	}
	if err := NewNotificationService(st).SaveUserPreferences(ctx, user.ID, UserNotificationPreferences{WebUI: map[string]bool{"profile_updated": true}}); err != nil {
		t.Fatal(err)
	}
	got, err = auth.GetUserAppearancePreferences(ctx, user.ID)
	if err != nil || got != want {
		t.Fatalf("notification update changed appearance settings: %+v, err=%v", got, err)
	}
}
