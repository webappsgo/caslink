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
	metadata, err := os.ReadFile(StagedUpdateMetadataPath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	if string(metadata) != "v1.2.3\n" {
		t.Fatalf("staged version selector = %q, want version and newline", metadata)
	}
	digest, err := os.ReadFile(StagedDigestPath(dataDir))
	if err != nil || strings.TrimSpace(string(digest)) != fmt.Sprintf("%x", sha256.Sum256(binary)) {
		t.Fatalf("informational staged digest = %q, %v", digest, err)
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
	if err := StageUpdate(t.Context(), callerRelease, dataDir); err != nil {
		t.Fatalf("StageUpdate() did not replace stale staged files: %v", err)
	}
	if apiCalls != 3 {
		t.Fatalf("new StageUpdate() did not fetch trusted release metadata: %d calls", apiCalls)
	}
	staged, err = os.ReadFile(filepath.Join(updateDir, "caslink.new"))
	if err != nil || string(staged) != string(binary) {
		t.Fatalf("staged binary after replacement = %q, %v", staged, err)
	}
	if err := os.WriteFile(filepath.Join(updateDir, "caslink.new"), []byte("tampered"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStagedUpdate(t.Context(), dataDir); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("VerifyStagedUpdate() for tampered binary = %v, want checksum mismatch", err)
	}
}

func TestStageUpdateDoesNotRetryFailedRelease(t *testing.T) {
	dataDir := t.TempDir()
	if err := WriteStagedUpdateFailure(dataDir, StagedUpdateFailure{
		Version: "v1.2.3", FailureStage: "checksum", Reason: "staged update failed verification",
	}); err != nil {
		t.Fatal(err)
	}
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer server.Close()
	originalAPIBase := apiBaseURL
	apiBaseURL = server.URL
	defer func() { apiBaseURL = originalAPIBase }()
	if err := StageUpdate(t.Context(), &Release{TagName: "v1.2.3"}, dataDir); err == nil {
		t.Fatal("StageUpdate() retried a release already recorded as failed")
	}
	if called {
		t.Fatal("StageUpdate() made a network request for a failed release")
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
	if err := os.WriteFile(StagedUpdateMetadataPath(root), []byte(`{"tag":"v1.2.3","checksum_url":"http://attacker.invalid/sums"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(StagedBinaryPath(root), []byte("payload"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStagedUpdate(t.Context(), root); err == nil || !strings.Contains(err.Error(), "version selector is invalid") {
		t.Fatalf("VerifyStagedUpdate() accepted a non-version selector: %v", err)
	}
}

func TestPrepareStagedUpdateRejectsSymlinkAndUnexpectedOwnerBeforeNetwork(t *testing.T) {
	root := t.TempDir()
	updateDir := filepath.Join(root, "update")
	if err := os.Mkdir(updateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(StagedUpdateMetadataPath(root), []byte("v1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside")
	if err := os.WriteFile(target, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, StagedBinaryPath(root)); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	originalAPIBase := apiBaseURL
	apiBaseURL = srv.URL
	defer func() { apiBaseURL = originalAPIBase }()
	if _, _, err := PrepareStagedUpdate(t.Context(), root, t.TempDir(), "stable", uint32(os.Getuid())); err == nil {
		t.Fatal("PrepareStagedUpdate() accepted a symlinked staged binary")
	}
	if called {
		t.Fatal("PrepareStagedUpdate() fetched release metadata before rejecting the staged binary")
	}
}
