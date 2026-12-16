package updater

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStageUpdateUsesOfficialMetadataAndVerifyRefetchesChecksum(t *testing.T) {
	binary := []byte("official candidate binary")
	sum := sha256.Sum256(binary)
	checksum := fmt.Sprintf("%x  %s\n", sum, GetBinaryName())
	apiCalls := 0
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/repos/webappsgo/caslink/releases/tags/v1.2.3", func(w http.ResponseWriter, r *http.Request) {
		apiCalls++
		_ = json.NewEncoder(w).Encode(Release{TagName: "v1.2.3", Assets: []Asset{
			{Name: GetBinaryName(), BrowserDownloadURL: srv.URL + "/binary"},
			{Name: "checksums.txt", BrowserDownloadURL: srv.URL + "/checksums"},
		}})
	})
	mux.HandleFunc("/binary", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(binary) })
	mux.HandleFunc("/checksums", func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, checksum) })
	originalAPIBase := apiBaseURL
	apiBaseURL = srv.URL
	defer func() { apiBaseURL = originalAPIBase }()

	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	callerRelease := &Release{TagName: "v1.2.3", Assets: []Asset{
		{Name: GetBinaryName(), BrowserDownloadURL: "http://attacker.invalid/binary"},
		{Name: "checksums.txt", BrowserDownloadURL: "http://attacker.invalid/checksums"},
	}}
	if err := StageUpdate(t.Context(), callerRelease, dataDir); err != nil {
		t.Fatalf("StageUpdate() error = %v", err)
	}
	if apiCalls != 1 {
		t.Fatalf("official metadata calls after staging = %d, want 1", apiCalls)
	}
	updateDir := filepath.Join(dataDir, "update")
	staged, err := os.ReadFile(filepath.Join(updateDir, "caslink.new"))
	if err != nil || string(staged) != string(binary) {
		t.Fatalf("staged binary = %q, %v; want official payload", staged, err)
	}
	metadata, err := os.ReadFile(filepath.Join(updateDir, "release.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(metadata)) != `{"tag":"v1.2.3"}` {
		t.Fatalf("staged release metadata = %s, want only validated tag", metadata)
	}
	verifiedRelease, err := LoadAndVerifyStagedUpdate(t.Context(), dataDir)
	if err != nil {
		t.Fatalf("LoadAndVerifyStagedUpdate() error = %v", err)
	}
	if verifiedRelease.TagName != "v1.2.3" || len(verifiedRelease.Assets) != 2 {
		t.Fatalf("LoadAndVerifyStagedUpdate() release = %+v, want exact official release", verifiedRelease)
	}
	if apiCalls != 2 {
		t.Fatalf("official metadata calls after root verification = %d, want 2", apiCalls)
	}
	if err := StageUpdate(t.Context(), callerRelease, dataDir); err == nil {
		t.Fatal("StageUpdate() overwrote an existing staged update")
	}
	if apiCalls != 2 {
		t.Fatalf("duplicate StageUpdate() made an unnecessary API call: %d calls", apiCalls)
	}
	staged, err = os.ReadFile(filepath.Join(updateDir, "caslink.new"))
	if err != nil || string(staged) != string(binary) {
		t.Fatalf("staged binary changed after duplicate stage attempt: %q, %v", staged, err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, "caslink.new"), []byte("tampered"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStagedUpdate(t.Context(), dataDir); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("VerifyStagedUpdate() for tampered binary = %v, want checksum mismatch", err)
	}
}

func TestStageUpdateRejectsInvalidTagBeforeNetwork(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	originalAPIBase := apiBaseURL
	apiBaseURL = srv.URL
	defer func() { apiBaseURL = originalAPIBase }()
	if err := StageUpdate(t.Context(), &Release{TagName: "../other"}, t.TempDir()); err == nil {
		t.Fatal("StageUpdate() accepted an invalid release tag")
	}
	if called {
		t.Fatal("StageUpdate() made a request for an invalid release tag")
	}
}

func TestVerifyStagedUpdateRejectsCallerSuppliedChecksumURLMetadata(t *testing.T) {
	root := t.TempDir()
	updateDir := filepath.Join(root, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, "release.json"), []byte(`{"tag":"v1.2.3","checksum_url":"http://attacker.invalid/sums"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, "caslink.new"), []byte("payload"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStagedUpdate(t.Context(), root); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("VerifyStagedUpdate() accepted caller-supplied checksum URL metadata: %v", err)
	}
}
