package backup

import (
	"archive/tar"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// DependentIncrementals lists retained incremental archives that require a
// full backup before it can be deleted.
func DependentIncrementals(dir, baseName string) ([]string, error) {
	if !validArchiveBaseName(baseName) {
		return nil, fmt.Errorf("invalid backup base name")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var dependents []string
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc")) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		archivePath := filepath.Join(dir, entry.Name())
		referencedBase, incremental, err := incrementalBaseReference(archivePath)
		if err == nil && incremental && referencedBase == baseName {
			dependents = append(dependents, entry.Name())
		}
	}
	sort.Strings(dependents)
	return dependents, nil
}

func validArchiveBaseName(name string) bool {
	return name != "" && len(name) <= 255 && utf8.ValidString(name) && name != "." && name != ".." && filepath.Base(name) == name &&
		!strings.ContainsAny(name, "/\\\x00")
}

func incrementalBaseReference(path string) (baseName string, incremental bool, returnErr error) {
	file, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer func() {
		if err := file.Close(); returnErr == nil && err != nil {
			returnErr = err
		}
	}()
	if strings.HasSuffix(path, ".enc") {
		return encryptedBaseReference(file)
	}
	gz, err := gzip.NewReader(file)
	if err != nil {
		return "", false, err
	}
	manifest, readErr := readManifestFromTar(tar.NewReader(gz))
	closeErr := gz.Close()
	if readErr != nil {
		return "", false, readErr
	}
	if closeErr != nil {
		return "", false, closeErr
	}
	if manifest.Type != "incremental" || !validArchiveBaseName(manifest.BaseBackup) {
		return "", false, nil
	}
	return manifest.BaseBackup, true, nil
}

func encryptedBaseReference(file io.Reader) (string, bool, error) {
	header := make([]byte, 55)
	if _, err := io.ReadFull(file, header); err != nil {
		return "", false, err
	}
	if string(header[:5]) != "BKUP1" {
		return "", false, fmt.Errorf("invalid encrypted backup header")
	}
	nameLength := int(binary.BigEndian.Uint16(header[53:55]))
	if nameLength == 0 {
		return "", false, nil
	}
	if nameLength > 255 {
		return "", false, fmt.Errorf("invalid encrypted backup base name length")
	}
	name := make([]byte, nameLength)
	if _, err := io.ReadFull(file, name); err != nil {
		return "", false, err
	}
	baseName := string(name)
	if !validArchiveBaseName(baseName) {
		return "", false, fmt.Errorf("invalid encrypted backup base name")
	}
	return baseName, true, nil
}
