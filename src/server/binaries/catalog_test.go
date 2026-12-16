package binaries

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func provision(t *testing.T, dir, prefix, platform, contents string) string {
	t.Helper()
	name := prefix + "-" + platform
	if strings.HasPrefix(platform, "windows-") {
		name += ".exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(contents))
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte("1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sha256.txt"), []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name)), 0600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestCatalogPublishesOnlyManifestVerifiedBinaries(t *testing.T) {
	dir := t.TempDir()
	name := provision(t, dir, "caslink-cli", "linux-amd64", "release")
	catalog, err := NewCatalog(dir, "caslink-cli", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := catalog.Snapshot()
	if got["linux-amd64"].Version != "1.2.3" || got["linux-amd64"].Name != name {
		t.Fatalf("valid release was not published: %#v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := catalog.Snapshot(); len(got) != 0 {
		t.Fatalf("checksum mismatch was published: %#v", got)
	}
}

func TestDownloadHandlerRejectsTraversalAndServesVerifiedFile(t *testing.T) {
	dir := t.TempDir()
	name := provision(t, dir, "caslink-cli", "linux-amd64", "release")
	catalog, err := NewCatalog(dir, "caslink-cli", nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := &DownloadHandler{Catalog: catalog, Project: "caslink"}

	bad := httptest.NewRecorder()
	handler.ServeHTTP(bad, httptest.NewRequest("GET", "/api/v1/cli/binaries/../../version.txt", nil))
	if bad.Code != 404 {
		t.Fatalf("traversal status = %d, want 404", bad.Code)
	}
	good := httptest.NewRecorder()
	goodReq := httptest.NewRequest("GET", "/api/v1/cli/binaries/"+name, nil)
	handler.ServeHTTP(good, goodReq)
	if good.Code != 200 || good.Body.String() != "release" {
		t.Fatalf("download response = %d %q", good.Code, good.Body.String())
	}
}

func TestDownloadHandlerEnforcesConfiguredAuthAndRecordsCLIEvent(t *testing.T) {
	dir := t.TempDir()
	name := provision(t, dir, "caslink-cli", "linux-amd64", "release")
	catalog, err := NewCatalog(dir, "caslink-cli", nil)
	if err != nil {
		t.Fatal(err)
	}
	var recorded AuditEvent
	handler := &DownloadHandler{Catalog: catalog, Project: "caslink", RequireAuth: true, Authorize: func(*http.Request) bool { return false }}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/cli/binaries/"+name, nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d, want 401", w.Code)
	}
	handler.Authorize = func(*http.Request) bool { return true }
	handler.Record = func(event AuditEvent) { recorded = event }
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/cli/binaries/"+name, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("authorized status = %d, want 200", w.Code)
	}
	if recorded.Event != "cli.update_started" || recorded.Fields["os_arch"] != "linux-amd64" || recorded.Fields["version"] != "1.2.3" {
		t.Fatalf("unexpected audit event: %#v", recorded)
	}
}
