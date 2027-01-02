package paths

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maximumPathLinks = 255

// ResolvePath returns the absolute path reached by following every existing
// link component. Missing suffixes remain unresolved so their target can be
// created by the caller without replacing a dangling app-path link.
func ResolvePath(path string) (string, error) {
	return resolvePath(path, false)
}

func resolvePath(path string, allowNonDirectoryComponent bool) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("path is empty")
	}
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("make path absolute %q: %w", path, err)
	}
	root, pending := splitPathComponents(absolute)
	resolved := root
	links := 0
	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]
		candidate := filepath.Join(resolved, component)
		info, err := os.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			for _, rest := range pending {
				candidate = filepath.Join(candidate, rest)
			}
			return filepath.Clean(candidate), nil
		}
		if err != nil {
			return "", fmt.Errorf("inspect path %s: %w", candidate, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			links++
			if links > maximumPathLinks {
				return "", fmt.Errorf("resolve path %s: too many symbolic links", absolute)
			}
			target, err := os.Readlink(candidate)
			if err != nil {
				return "", fmt.Errorf("read symbolic link %s: %w", candidate, err)
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(candidate), target)
			}
			target, err = filepath.Abs(filepath.Clean(target))
			if err != nil {
				return "", fmt.Errorf("resolve symbolic link %s: %w", candidate, err)
			}
			root, targetParts := splitPathComponents(target)
			pending = append(targetParts, pending...)
			resolved = root
			continue
		}
		if len(pending) > 0 && !info.IsDir() {
			if allowNonDirectoryComponent {
				for _, rest := range pending {
					candidate = filepath.Join(candidate, rest)
				}
				return filepath.Clean(candidate), nil
			}
			return "", fmt.Errorf("path %s has a non-directory component with mode %s", candidate, info.Mode())
		}
		resolved = candidate
	}
	return filepath.Clean(resolved), nil
}

// ResolveDirectory follows links and checks an existing path is a directory.
// A missing path is returned resolved so the caller can create it.
func ResolveDirectory(path string) (string, error) {
	resolved, err := ResolvePath(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if errors.Is(err, os.ErrNotExist) {
		return resolved, nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect directory %s: %w", resolved, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("path %s must be a directory, found %s", resolved, describePathType(info.Mode()))
	}
	return resolved, nil
}

// ResolveRegularFile follows links and checks an existing path is a regular
// file. A missing path is returned resolved so the caller can create it.
func ResolveRegularFile(path string) (string, error) {
	resolved, err := ResolvePath(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if errors.Is(err, os.ErrNotExist) {
		return resolved, nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect file %s: %w", resolved, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("path %s must be a regular file, found %s", resolved, describePathType(info.Mode()))
	}
	return resolved, nil
}

// EnsureDirectory resolves a directory path, creates missing targets with
// parents, and verifies that the resulting directory is writable.
func EnsureDirectory(path string) (string, error) {
	resolved, err := resolvePath(path, true)
	if err != nil {
		return "", err
	}
	if filepath.Clean(path) != resolved {
		fmt.Fprintf(os.Stderr, "INFO: resolved app path %s -> %s\n", path, resolved)
	}
	linkInfo, linkErr := os.Lstat(path)
	if linkErr == nil && linkInfo.Mode()&os.ModeSymlink != 0 {
		if info, statErr := os.Stat(resolved); statErr == nil && !info.IsDir() {
			return "", fmt.Errorf("path %s must be a directory, found %s", path, describePathType(info.Mode()))
		} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return "", fmt.Errorf("inspect directory target %s: %w", resolved, statErr)
		}
	} else if linkErr != nil && !errors.Is(linkErr, os.ErrNotExist) {
		return "", fmt.Errorf("inspect directory path %s: %w", path, linkErr)
	}
	if err := removeAppDirectoryBlockers(resolved); err != nil {
		return "", err
	}
	permission := os.FileMode(0700)
	if isRunningAsRoot() {
		permission = 0755
	}
	_, statErr := os.Stat(resolved)
	created := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !created {
		return "", fmt.Errorf("inspect directory %s: %w", resolved, statErr)
	}
	if err := os.MkdirAll(resolved, permission); err != nil {
		return "", fmt.Errorf("create directory %s: %w", resolved, err)
	}
	if created {
		fmt.Fprintf(os.Stderr, "INFO: created directory %s\n", resolved)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("inspect directory %s: %w", resolved, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("path %s must be a directory, found %s", resolved, describePathType(info.Mode()))
	}
	probe, err := os.CreateTemp(resolved, ".write-test-*")
	if err != nil {
		return "", fmt.Errorf("directory %s is not writable: %w", resolved, err)
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return "", fmt.Errorf("close directory write probe %s: %w", probePath, err)
	}
	if err := os.Remove(probePath); err != nil {
		return "", fmt.Errorf("remove directory write probe %s: %w", probePath, err)
	}
	return resolved, nil
}

func removeAppDirectoryBlockers(path string) error {
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("make directory path absolute %q: %w", path, err)
	}
	root, components := splitPathComponents(absolute)
	current := root
	for _, component := range components {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect directory component %s: %w", current, err)
		}
		if info.IsDir() {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path %s must be a directory, found symbolic link", current)
		}
		if !info.Mode().IsRegular() || !IsAppOwnedPath(current) {
			return fmt.Errorf("path %s must be a directory, found %s", current, describePathType(info.Mode()))
		}
		if err := os.Remove(current); err != nil {
			return fmt.Errorf("remove regular file where app directory belongs %s: %w", current, err)
		}
		fmt.Fprintf(os.Stderr, "WARN: removed regular file where app directory belongs: %s\n", current)
	}
	return nil
}

func IsAppOwnedPath(path string) bool {
	absPath, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return false
	}
	defaults := GetDefaultPaths("webappsgo", "caslink")
	roots := []string{defaults.Config, defaults.Data, defaults.Cache, defaults.Log, defaults.Backup, "/config/caslink", "/data/caslink"}
	for _, root := range roots {
		absRoot, err := filepath.Abs(filepath.Clean(root))
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(absRoot, absPath)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative) {
			return true
		}
	}
	return false
}

func splitPathComponents(path string) (string, []string) {
	volume := filepath.VolumeName(path)
	root := volume + string(os.PathSeparator)
	remainder := strings.TrimLeft(strings.TrimPrefix(path, volume), string(os.PathSeparator))
	if remainder == "" {
		return filepath.Clean(root), nil
	}
	return filepath.Clean(root), strings.Split(remainder, string(os.PathSeparator))
}

func describePathType(mode os.FileMode) string {
	switch {
	case mode.IsDir():
		return "directory"
	case mode.IsRegular():
		return "regular file"
	case mode&os.ModeSocket != 0:
		return "socket"
	case mode&os.ModeNamedPipe != 0:
		return "named pipe"
	case mode&os.ModeDevice != 0:
		return "device"
	default:
		return "non-regular file"
	}
}
