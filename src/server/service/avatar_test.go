package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestAvatarURLsRenderConfiguredVariants(t *testing.T) {
	gravatar := AvatarURLs(AvatarSettings{Type: "gravatar"}, " User@Example.test ", "user", 17)
	wantHash := sha256.Sum256([]byte("user@example.test"))
	if !strings.Contains(gravatar["256"], "gravatar.com/avatar/"+hex.EncodeToString(wantHash[:])) || !strings.Contains(gravatar["256"], "s=256") || gravatar["32"] == "" {
		t.Fatalf("Gravatar variants = %#v", gravatar)
	}
	upload := AvatarURLs(AvatarSettings{Type: "upload"}, "", "user", 17)
	if upload["original"] != "/uploads/avatars/user_17_original.png" || upload["128"] != "/uploads/avatars/user_17_128.png" {
		t.Fatalf("upload variants = %#v", upload)
	}
	external := "https://images.example.test/avatar.png"
	urlVariants := AvatarURLs(AvatarSettings{Type: "url", URL: &external}, "", "org", 5)
	if strings.Contains(urlVariants["64"], "images.example.test") {
		t.Fatalf("external avatar URL was rendered: %#v", urlVariants)
	}
	if isPublicAvatarIP(net.ParseIP("127.0.0.1")) || isPublicAvatarIP(net.ParseIP("192.0.2.1")) || isPublicAvatarIP(net.ParseIP("::1")) || !isPublicAvatarIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public-address classification does not match the expected ranges")
	}
}

func TestSetUserAvatarWithAssetsPersistsRegisteredReferences(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES('avatar-owner','avatar@example.test','hash')`)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{
		"user_" + strconv.FormatInt(userID, 10) + "_original.png",
		"user_" + strconv.FormatInt(userID, 10) + "_256.png",
		"user_" + strconv.FormatInt(userID, 10) + "_128.png",
		"user_" + strconv.FormatInt(userID, 10) + "_64.png",
		"user_" + strconv.FormatInt(userID, 10) + "_32.png",
	}
	if err := NewAuthService(st).SetUserAvatarWithAssets(ctx, userID, AvatarSettings{Type: "upload"}, paths); err != nil {
		t.Fatalf("persist uploaded avatar references: %v", err)
	}
	var encoded string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT avatar_paths FROM users WHERE id=?`, userID).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := json.Unmarshal([]byte(encoded), &got); err != nil {
		t.Fatalf("decode persisted avatar references: %v", err)
	}
	if len(got) != len(paths) {
		t.Fatalf("persisted avatar references = %#v", got)
	}
	for i := range paths {
		if got[i] != paths[i] {
			t.Fatalf("persisted avatar references = %#v, want %#v", got, paths)
		}
	}
	if err := NewAuthService(st).SetUserAvatarWithAssets(ctx, userID, AvatarSettings{Type: "upload"}, []string{"../../outside.png"}); err == nil {
		t.Fatal("out-of-owner avatar reference was accepted")
	}
}

func TestValidateAvatarURLRejectsExternalAvatarURL(t *testing.T) {
	if err := ValidateAvatarURL("https://images.example.test/avatar.png"); err == nil {
		t.Fatal("external avatar URL was accepted")
	}
}
