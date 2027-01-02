package backup

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/webappsgo/caslink/src/paths"
)

type restoreLinkTarget struct {
	target    string
	temporary string
	backup    string
	directory bool
	movedOld  bool
	installed bool
}

type restoreAppPath struct {
	config bool
	rel    string
}

func (tx *restoreTransaction) prepareNestedAppLinks() error {
	pathsToPreserve := []restoreAppPath{
		{config: true, rel: "server.yml"},
		{config: true, rel: "secrets.yml"},
		{config: true, rel: "setup_token.txt"},
		{config: true, rel: "server.d"},
		{config: true, rel: "ssl"},
		{config: true, rel: "security"},
		{config: true, rel: "assets"},
		{config: true, rel: "tor"},
		{config: true, rel: "i2p"},
		{config: true, rel: "template"},
		{rel: "assets"},
		{rel: "security"},
		{rel: "tor"},
		{rel: "i2p"},
		{rel: filepath.Join("db", "server.db")},
		{rel: filepath.Join("db", "users.db")},
		{rel: filepath.Join("db", "cache.db")},
		{rel: "db"},
	}
	sort.SliceStable(pathsToPreserve, func(i, j int) bool {
		return pathDepth(pathsToPreserve[i].rel) > pathDepth(pathsToPreserve[j].rel)
	})

	for _, root := range tx.roots {
		for _, appPath := range pathsToPreserve {
			if appPath.config != (root.stage == tx.configStage) {
				continue
			}
			livePath := filepath.Join(root.target, appPath.rel)
			linkInfo, err := os.Lstat(livePath)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return fmt.Errorf("inspect app path %s: %w", livePath, err)
			}
			if linkInfo.Mode()&os.ModeSymlink == 0 {
				continue
			}
			linkText, err := os.Readlink(livePath)
			if err != nil {
				return fmt.Errorf("read app path symlink %s: %w", livePath, err)
			}
			resolvedTarget, err := paths.ResolvePath(livePath)
			if err != nil {
				return fmt.Errorf("resolve app path symlink %s: %w", livePath, err)
			}
			stagePath := filepath.Join(root.stage, appPath.rel)
			stageInfo, err := os.Lstat(stagePath)
			if errors.Is(err, os.ErrNotExist) {
				if err := createRestoredSymlink(stagePath, linkText); err != nil {
					return fmt.Errorf("preserve app path symlink %s: %w", livePath, err)
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("inspect staged app path %s: %w", stagePath, err)
			}

			targetInfo, targetErr := os.Stat(resolvedTarget)
			if targetErr != nil && !errors.Is(targetErr, os.ErrNotExist) {
				return fmt.Errorf("inspect app path target %s: %w", resolvedTarget, targetErr)
			}
			directory := stageInfo.IsDir()
			if targetErr == nil && targetInfo.IsDir() != directory {
				return fmt.Errorf("restored app path %s has the wrong type for target %s", livePath, resolvedTarget)
			}
			if !directory && (!stageInfo.Mode().IsRegular() || targetErr == nil && !targetInfo.Mode().IsRegular()) {
				return fmt.Errorf("restored app path %s must resolve to a regular file", livePath)
			}

			if targetRel, inside := relativePath(root.target, resolvedTarget); inside {
				if err := tx.stageInternalLinkTarget(root, stagePath, targetRel, linkText, directory); err != nil {
					return fmt.Errorf("stage app path target %s: %w", resolvedTarget, err)
				}
				continue
			}

			replacement, err := tx.prepareExternalLinkTarget(stagePath, resolvedTarget, directory)
			if err != nil {
				return fmt.Errorf("stage app path target %s: %w", resolvedTarget, err)
			}
			tx.links = append(tx.links, replacement)
			if err := createRestoredSymlink(stagePath, linkText); err != nil {
				return fmt.Errorf("preserve app path symlink %s: %w", livePath, err)
			}
		}
	}
	return nil
}

func (tx *restoreTransaction) stageInternalLinkTarget(root *restoreRoot, stagePath, targetRel, linkText string, directory bool) error {
	if targetRel == "." || targetRel == "" {
		return fmt.Errorf("app path symlink points to its containing directory")
	}
	targetPath := filepath.Join(root.stage, targetRel)
	if _, inside := relativePath(stagePath, targetPath); inside {
		return fmt.Errorf("app path symlink target is inside the restored link")
	}
	if _, contains := relativePath(targetPath, stagePath); contains {
		return fmt.Errorf("app path symlink target contains the restored link")
	}
	temporary, err := makeRestoreSibling(targetPath, directory)
	if err != nil {
		return err
	}
	if err := copyRestorePath(stagePath, temporary); err != nil {
		_ = os.RemoveAll(temporary)
		return err
	}
	if directory {
		liveTarget := filepath.Join(root.target, targetRel)
		if err := tx.preserveNestedRestoreSymlinks(liveTarget, temporary); err != nil {
			_ = os.RemoveAll(temporary)
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), 0700); err != nil {
		_ = os.RemoveAll(temporary)
		return err
	}
	if err := os.RemoveAll(targetPath); err != nil {
		_ = os.RemoveAll(temporary)
		return err
	}
	if err := os.Rename(temporary, targetPath); err != nil {
		_ = os.RemoveAll(temporary)
		return err
	}
	if err := os.RemoveAll(stagePath); err != nil {
		return err
	}
	return createRestoredSymlink(stagePath, linkText)
}

func (tx *restoreTransaction) prepareExternalLinkTarget(stagePath, targetPath string, directory bool) (*restoreLinkTarget, error) {
	if tx.preparing == nil {
		tx.preparing = make(map[string]bool)
	}
	if tx.preparing[targetPath] {
		return nil, fmt.Errorf("nested app symlink target cycle at %s", targetPath)
	}
	tx.preparing[targetPath] = true
	defer delete(tx.preparing, targetPath)
	if err := tx.ensureRestoreTargetParent(targetPath); err != nil {
		return nil, fmt.Errorf("create target parent: %w", err)
	}
	temporary, err := makeRestoreSibling(targetPath, directory)
	if err != nil {
		return nil, err
	}
	if err := copyRestorePath(stagePath, temporary); err != nil {
		_ = os.RemoveAll(temporary)
		return nil, fmt.Errorf("copy staged target: %w", err)
	}
	if directory {
		if err := tx.preserveNestedRestoreSymlinks(targetPath, temporary); err != nil {
			_ = os.RemoveAll(temporary)
			return nil, fmt.Errorf("preserve nested symlinks: %w", err)
		}
	}
	return &restoreLinkTarget{target: targetPath, temporary: temporary, directory: directory}, nil
}

func (tx *restoreTransaction) ensureRestoreTargetParent(target string) error {
	parent := filepath.Clean(filepath.Dir(target))
	var missing []string
	for current := parent; ; current = filepath.Dir(current) {
		if _, err := os.Lstat(current); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, current)
		next := filepath.Dir(current)
		if next == current {
			return fmt.Errorf("no existing parent for restore target %s", target)
		}
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	for i := len(missing) - 1; i >= 0; i-- {
		tx.createdDirs = append(tx.createdDirs, missing[i])
	}
	return nil
}

func (tx *restoreTransaction) preserveNestedRestoreSymlinks(sourceRoot, stagedRoot string) error {
	info, err := os.Stat(sourceRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() {
		if err == nil {
			err = fmt.Errorf("target is not a directory")
		}
		return err
	}
	var symlinks []string
	if err := filepath.WalkDir(sourceRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			symlinks = append(symlinks, path)
		}
		return nil
	}); err != nil {
		return err
	}
	sort.SliceStable(symlinks, func(i, j int) bool { return pathDepth(symlinks[i]) > pathDepth(symlinks[j]) })
	for _, liveLink := range symlinks {
		rel, err := filepath.Rel(sourceRoot, liveLink)
		if err != nil {
			return err
		}
		stagedLink := filepath.Join(stagedRoot, rel)
		linkText, err := os.Readlink(liveLink)
		if err != nil {
			return err
		}
		resolved, err := paths.ResolvePath(liveLink)
		if err != nil {
			return fmt.Errorf("resolve nested app symlink %s: %w", liveLink, err)
		}
		stagedInfo, stagedErr := os.Lstat(stagedLink)
		if stagedErr != nil && !errors.Is(stagedErr, os.ErrNotExist) {
			return stagedErr
		}
		if stagedErr == nil && stagedInfo.Mode()&os.ModeSymlink != 0 {
			stagedText, err := os.Readlink(stagedLink)
			if err != nil {
				return err
			}
			if stagedText != linkText {
				return fmt.Errorf("staged app symlink %s does not match its live target", stagedLink)
			}
			continue
		}
		if stagedErr == nil {
			directory := stagedInfo.IsDir()
			if !directory && !stagedInfo.Mode().IsRegular() {
				return fmt.Errorf("restored nested symlink path %s has unsupported type %s", liveLink, stagedInfo.Mode())
			}
			if targetRel, inside := relativePath(sourceRoot, resolved); inside {
				stagedTarget := filepath.Join(stagedRoot, targetRel)
				if _, contains := relativePath(stagedTarget, stagedLink); contains {
					return fmt.Errorf("nested app symlink %s targets a containing directory", liveLink)
				}
				if _, inside := relativePath(stagedLink, stagedTarget); inside {
					return fmt.Errorf("nested app symlink %s targets a child of its restored path", liveLink)
				}
				if err := overlayRestorePath(stagedLink, stagedTarget); err != nil {
					return fmt.Errorf("write restored contents through nested symlink %s: %w", liveLink, err)
				}
			} else {
				linkTarget, err := os.Stat(resolved)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				if err == nil && linkTarget.IsDir() != directory {
					return fmt.Errorf("restored nested symlink %s has the wrong target type", liveLink)
				}
				if err == nil && !directory && !linkTarget.Mode().IsRegular() {
					return fmt.Errorf("restored nested symlink target %s is not a regular file", resolved)
				}
				replacement, err := tx.prepareExternalLinkTarget(stagedLink, resolved, directory)
				if err != nil {
					return err
				}
				tx.links = append(tx.links, replacement)
			}
			if err := os.RemoveAll(stagedLink); err != nil {
				return err
			}
		}
		if err := createRestoredSymlink(stagedLink, linkText); err != nil {
			return err
		}
	}
	return nil
}

func overlayRestorePath(source, destination string) error {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.MkdirAll(destination, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(source)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := overlayRestorePath(filepath.Join(source, entry.Name()), filepath.Join(destination, entry.Name())); err != nil {
				return err
			}
		}
		return os.Chmod(destination, info.Mode().Perm())
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("unsupported restored target type %s", info.Mode())
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return err
	}
	temporary, err := makeRestoreSibling(destination, false)
	if err != nil {
		return err
	}
	if err := copyRestorePath(source, temporary); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	if existing, err := os.Lstat(destination); err == nil {
		if !existing.Mode().IsRegular() {
			_ = os.Remove(temporary)
			return fmt.Errorf("cannot replace restored target type %s", existing.Mode())
		}
		if err := os.Remove(destination); err != nil {
			_ = os.Remove(temporary)
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(temporary)
		return err
	}
	if err := os.Rename(temporary, destination); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}

func (tx *restoreTransaction) commitLinkedTargets() error {
	sort.SliceStable(tx.links, func(i, j int) bool {
		if tx.links[i].directory != tx.links[j].directory {
			return tx.links[i].directory
		}
		return pathDepth(tx.links[i].target) < pathDepth(tx.links[j].target)
	})
	for _, link := range tx.links {
		if _, err := os.Lstat(link.target); err == nil {
			backup, err := reserveRestoreSibling(link.target)
			if err != nil {
				return fmt.Errorf("stage existing symlink target %s: %w", link.target, err)
			}
			link.backup = backup
			if err := os.Rename(link.target, link.backup); err != nil {
				return fmt.Errorf("move existing symlink target %s aside: %w", link.target, err)
			}
			link.movedOld = true
			tx.rebaseLinkedPaths(link.target, link.backup)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect symlink target %s: %w", link.target, err)
		}
		if err := os.Rename(link.temporary, link.target); err != nil {
			return fmt.Errorf("install restored symlink target %s: %w", link.target, err)
		}
		link.installed = true
	}
	return nil
}

func (tx *restoreTransaction) rebaseLinkedPaths(oldRoot, newRoot string) {
	for _, link := range tx.links {
		if link.temporary != "" {
			if rel, inside := relativePath(oldRoot, link.temporary); inside && rel != "." {
				link.temporary = filepath.Join(newRoot, rel)
			}
		}
		if link.backup != "" {
			if rel, inside := relativePath(oldRoot, link.backup); inside && rel != "." {
				link.backup = filepath.Join(newRoot, rel)
			}
		}
	}
}

func makeRestoreSibling(target string, directory bool) (string, error) {
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", fmt.Errorf("create target parent %s: %w", parent, err)
	}
	if directory {
		reserved, err := os.MkdirTemp(parent, ".caslink-restore-link-stage-*")
		if err != nil {
			return "", err
		}
		if err := os.Remove(reserved); err != nil {
			return "", err
		}
		return reserved, nil
	}
	file, err := os.CreateTemp(parent, ".caslink-restore-link-stage-*")
	if err != nil {
		return "", err
	}
	name := file.Name()
	if err := file.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	if err := os.Remove(name); err != nil {
		return "", err
	}
	return name, nil
}

func reserveRestoreSibling(target string) (string, error) {
	reserved, err := os.MkdirTemp(filepath.Dir(target), ".caslink-restore-link-old-*")
	if err != nil {
		return "", err
	}
	if err := os.Remove(reserved); err != nil {
		return "", err
	}
	return reserved, nil
}

func copyRestorePath(source, destination string) (err error) {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		linkText, err := os.Readlink(source)
		if err != nil {
			return err
		}
		return os.Symlink(linkText, destination)
	case info.IsDir():
		if err := os.Mkdir(destination, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(source)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := copyRestorePath(filepath.Join(source, entry.Name()), filepath.Join(destination, entry.Name())); err != nil {
				return err
			}
		}
		return os.Chmod(destination, info.Mode().Perm())
	case info.Mode().IsRegular():
		input, err := os.Open(source)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := input.Close(); closeErr != nil && err == nil {
				err = fmt.Errorf("close restore source %s: %w", source, closeErr)
			}
		}()
		output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(output, input); err != nil {
			_ = output.Close()
			return err
		}
		if err := output.Chmod(info.Mode().Perm()); err != nil {
			_ = output.Close()
			return err
		}
		if err := output.Sync(); err != nil {
			_ = output.Close()
			return err
		}
		return output.Close()
	default:
		return fmt.Errorf("unsupported restore staging type %s", info.Mode())
	}
}

func createRestoredSymlink(path, linkText string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	return os.Symlink(linkText, path)
}

func relativePath(root, path string) (string, bool) {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
}

func pathDepth(path string) int {
	return strings.Count(filepath.Clean(path), string(filepath.Separator))
}
