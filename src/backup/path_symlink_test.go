package backup

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateArchiveReadsThroughSelectedFileSymlink(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	backupDir := filepath.Join(root, "backup")
	tempDir := filepath.Join(root, "cache", "tmp")
	for _, dir := range []string{configDir, dataDir, backupDir, tempDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	content := []byte("server:\n  port: 8181\n")
	target := filepath.Join(root, "external-server.yml")
	if err := os.WriteFile(target, content, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(configDir, "server.yml")); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}

	archivePath, err := createArchive(configDir, dataDir, backupDir, filepath.Join(backupDir, "backup.tar.gz"), Options{TempDir: tempDir})
	if err != nil {
		t.Fatalf("createArchive: %v", err)
	}
	archive, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = archive.Close() }()
	compressed, err := gzip.NewReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	reader := tar.NewReader(compressed)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Name != "config/server.yml" {
			continue
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != string(content) {
			t.Fatalf("archived config = %q, want target content %q", data, content)
		}
		return
	}
	t.Fatal("archive omitted the selected server.yml symlink target")
}

func TestRestoreTransactionWritesThroughAppDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external-config")
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "old.yml"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	configLink := filepath.Join(root, "config")
	if err := os.Symlink(target, configLink); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}

	tx, err := newRestoreTransaction(configLink, dataDir)
	if err != nil {
		t.Fatalf("newRestoreTransaction: %v", err)
	}
	if tx.roots[0].target != target {
		t.Fatalf("restore target = %q, want resolved target %q", tx.roots[0].target, target)
	}
	if err := os.WriteFile(filepath.Join(tx.configStage, "new.yml"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tx.dataStage, "new.db"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tx.commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	info, err := os.Lstat(configLink)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("restore replaced the config directory symlink")
	}
	if _, err := os.Stat(filepath.Join(target, "new.yml")); err != nil {
		t.Fatalf("restored file missing at symlink target: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "old.yml")); !os.IsNotExist(err) {
		t.Fatalf("old target file remains after restore: %v", err)
	}
}

func TestRestoreTransactionWritesThroughNestedDirectorySymlinks(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	assetsTarget := filepath.Join(root, "external-assets")
	imagesTarget := filepath.Join(root, "external-images")
	for _, dir := range []string{configDir, dataDir, assetsTarget, imagesTarget} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	assetsLink := filepath.Join(dataDir, "assets")
	imagesLink := filepath.Join(assetsTarget, "images")
	if err := os.Symlink(assetsTarget, assetsLink); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	if err := os.Symlink(imagesTarget, imagesLink); err != nil {
		t.Fatal(err)
	}

	tx, err := newRestoreTransaction(configDir, dataDir)
	if err != nil {
		t.Fatalf("newRestoreTransaction: %v", err)
	}
	defer tx.cleanup()
	logo := filepath.Join(tx.dataStage, "assets", "images", "logo.png")
	if err := os.MkdirAll(filepath.Dir(logo), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logo, []byte("restored-logo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tx.prepareNestedAppLinks(); err != nil {
		t.Fatalf("prepareNestedAppLinks: %v", err)
	}
	if err := tx.commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	for _, link := range []string{assetsLink, imagesLink} {
		info, err := os.Lstat(link)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("restore replaced nested symlink %s", link)
		}
	}
	got, err := os.ReadFile(filepath.Join(imagesTarget, "logo.png"))
	if err != nil || string(got) != "restored-logo" {
		t.Fatalf("restored nested target content = %q, err = %v", got, err)
	}
}

func TestRestoreTransactionWritesThroughAppFileSymlink(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	fileTarget := filepath.Join(root, "external-server.yml")
	for _, dir := range []string{configDir, dataDir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	serverLink := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(fileTarget, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fileTarget, serverLink); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	tx, err := newRestoreTransaction(configDir, dataDir)
	if err != nil {
		t.Fatalf("newRestoreTransaction: %v", err)
	}
	defer tx.cleanup()
	if err := os.WriteFile(filepath.Join(tx.configStage, "server.yml"), []byte("restored"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tx.prepareNestedAppLinks(); err != nil {
		t.Fatalf("prepareNestedAppLinks: %v", err)
	}
	if err := tx.commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	info, err := os.Lstat(serverLink)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server.yml link after restore = %v, err = %v", info, err)
	}
	got, err := os.ReadFile(fileTarget)
	if err != nil || string(got) != "restored" {
		t.Fatalf("restored server.yml target = %q, err = %v", got, err)
	}
}

func TestRestoreTransactionRollsBackNestedSymlinkTargetWhenRootInstallFails(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	assetsTarget := filepath.Join(root, "external-assets")
	for _, dir := range []string{configDir, dataDir, assetsTarget} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	assetsLink := filepath.Join(dataDir, "assets")
	if err := os.Symlink(assetsTarget, assetsLink); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	oldPath := filepath.Join(assetsTarget, "old.txt")
	if err := os.WriteFile(oldPath, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}

	tx, err := newRestoreTransaction(configDir, dataDir)
	if err != nil {
		t.Fatalf("newRestoreTransaction: %v", err)
	}
	defer tx.cleanup()
	if err := os.MkdirAll(filepath.Join(tx.dataStage, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tx.dataStage, "assets", "new.txt"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tx.prepareNestedAppLinks(); err != nil {
		t.Fatalf("prepareNestedAppLinks: %v", err)
	}
	stagedConfig := tx.roots[0].stage
	if err := os.Rename(stagedConfig, stagedConfig+".held"); err != nil {
		t.Fatal(err)
	}
	if err := tx.commit(); err == nil {
		t.Fatal("commit succeeded with a missing staged config root")
	}
	got, err := os.ReadFile(oldPath)
	if err != nil || string(got) != "old" {
		t.Fatalf("original nested target after rollback = %q, err = %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(assetsTarget, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("restored nested target survived rollback: %v", err)
	}
	info, err := os.Lstat(assetsLink)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("app symlink after rollback = %v, err = %v", info, err)
	}
}
