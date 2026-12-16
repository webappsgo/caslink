package service

import (
	"context"
	"testing"
)

func TestUserAccountSettingsPersistAndValidate(t *testing.T) {
	ctx := context.Background()
	auth := NewAuthService(newFullSchemaStore(t))
	user, err := auth.RegisterUser(ctx, "account-settings", "account-settings@caslink.test", "password123")
	if err != nil {
		t.Fatal(err)
	}
	displayName, bio, location, website, timezone := "Display", "A short bio", "New York", "https://example.test/me", "America/New_York"
	got, err := auth.UpdateUserAccountSettings(ctx, user.ID, UserAccountSettingsUpdate{
		DisplayName: &displayName, Bio: &bio, Location: &location, Website: &website, Timezone: &timezone,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.DisplayName == nil || *got.DisplayName != displayName || got.Bio == nil || *got.Bio != bio || got.Location != location || got.Website != website || got.Timezone == nil || *got.Timezone != timezone {
		t.Fatalf("account settings = %+v", got)
	}
	invalidWebsite := "http://example.test"
	if _, err := auth.UpdateUserAccountSettings(ctx, user.ID, UserAccountSettingsUpdate{Website: &invalidWebsite}); err == nil {
		t.Fatal("accepted a non-HTTPS website")
	}
	got, err = auth.GetUserAccountSettings(ctx, user.ID)
	if err != nil || got.Website != website {
		t.Fatalf("invalid update changed stored website: %+v, err=%v", got, err)
	}
}
