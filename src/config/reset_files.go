package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func WriteResetConnectionFiles(sourceDir, destinationDir string) error {
	source, err := filepath.Abs(sourceDir)
	if err != nil {
		return fmt.Errorf("resolve reset configuration source: %w", err)
	}
	destination, err := filepath.Abs(destinationDir)
	if err != nil {
		return fmt.Errorf("resolve reset configuration destination: %w", err)
	}
	merged := map[string]any{}
	files := []string{filepath.Join(source, "server.yml")}
	files = append(files, startupDropInFiles(source)...)
	files = append(files, filepath.Join(source, "secrets.yml"))
	for _, path := range files {
		data, readErr := readRegularConfigFile(path)
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		if readErr != nil {
			return fmt.Errorf("read reset connection source %s: %w", path, readErr)
		}
		layer, _, parseErr := parseConfigFile(data)
		if parseErr != nil {
			return fmt.Errorf("parse reset connection source %s: %w", path, parseErr)
		}
		database, ok := layer["db"].(map[string]any)
		if !ok {
			continue
		}
		current, ok := merged["db"].(map[string]any)
		if !ok {
			current = map[string]any{}
		}
		merged["db"] = mergeConfigValue(current, database, "")
	}
	database, _ := merged["db"].(map[string]any)
	serverDatabase, secretDatabase := partitionResetSecrets(database)
	if err := prepareResetConfigDestination(destination); err != nil {
		return err
	}
	destination, err = filepath.EvalSymlinks(destination)
	if err != nil {
		return fmt.Errorf("resolve reset configuration target: %w", err)
	}
	secretsData, err := yaml.Marshal(map[string]any{"db": secretDatabase})
	if err != nil {
		return fmt.Errorf("encode reset secrets configuration: %w", err)
	}
	secretsPath, err := resetConfigWriteTarget(filepath.Join(destination, "secrets.yml"))
	if err != nil {
		return err
	}
	if err := atomicWriteConfigFile(secretsPath, secretsData); err != nil {
		return fmt.Errorf("write reset secrets configuration: %w", err)
	}
	serverData, err := yaml.Marshal(map[string]any{
		"db":     serverDatabase,
		"server": map[string]any{"spec_version": 0},
	})
	if err != nil {
		return fmt.Errorf("encode reset base configuration: %w", err)
	}
	serverPath, err := resetConfigWriteTarget(filepath.Join(destination, "server.yml"))
	if err != nil {
		return err
	}
	if err := atomicWriteConfigFile(serverPath, serverData); err != nil {
		return fmt.Errorf("write reset base configuration: %w", err)
	}
	return nil
}

func CheckResetConfigPaths(sourceDir, destinationDir string) error {
	if _, err := filepath.EvalSymlinks(destinationDir); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("resolve reset configuration directory: %w", err)
		}
	}
	for _, path := range []string{filepath.Join(sourceDir, "server.yml"), filepath.Join(sourceDir, "secrets.yml")} {
		_, err := readRegularConfigFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read reset configuration source %s: %w", path, err)
		}
	}
	return nil
}

func prepareResetConfigDestination(directory string) error {
	target, err := resetConfigDirectoryTarget(directory)
	if err != nil {
		return err
	}
	_, err = os.Stat(target)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect reset configuration destination: %w", err)
	}
	if err := os.MkdirAll(target, 0700); err != nil {
		return fmt.Errorf("create reset configuration directory: %w", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("inspect reset configuration directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("reset configuration destination is not a directory")
	}
	return nil
}

func resetConfigDirectoryTarget(directory string) (string, error) {
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return directory, nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect reset configuration directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		if !info.IsDir() {
			return "", fmt.Errorf("reset configuration destination is not a directory")
		}
		return directory, nil
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("resolve reset configuration directory link: %w", err)
	}
	target, err := os.Readlink(directory)
	if err != nil {
		return "", fmt.Errorf("read reset configuration directory link: %w", err)
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(directory), target)
	}
	return filepath.Clean(target), nil
}

func WriteCompletedResetSpecVersion(configDir string) error {
	path := filepath.Join(configDir, "server.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read reset base configuration: %w", err)
	}
	root, _, err := parseConfigFile(data)
	if err != nil {
		return fmt.Errorf("parse reset base configuration: %w", err)
	}
	server, ok := root["server"].(map[string]any)
	if !ok {
		server = map[string]any{}
		root["server"] = server
	}
	server["spec_version"] = RecordedSpecVersion()
	encoded, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode reset base configuration: %w", err)
	}
	writePath, err := resetConfigWriteTarget(path)
	if err != nil {
		return err
	}
	if err := atomicWriteConfigFile(writePath, encoded); err != nil {
		return fmt.Errorf("write completed reset version to base configuration: %w", err)
	}
	return nil
}

func resetConfigWriteTarget(path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return path, nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect reset configuration target: %w", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("reset configuration target %s is not a regular file", path)
		}
		return path, nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("resolve reset configuration link %s: %w", path, err)
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", fmt.Errorf("read reset configuration link %s: %w", path, err)
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	return filepath.Clean(target), nil
}

func partitionResetSecrets(value map[string]any) (map[string]any, map[string]any) {
	plain := make(map[string]any, len(value))
	secrets := make(map[string]any)
	for key, child := range value {
		if nested, ok := child.(map[string]any); ok {
			plainChild, secretChild := partitionResetSecrets(nested)
			if len(plainChild) > 0 {
				plain[key] = plainChild
			}
			if len(secretChild) > 0 {
				secrets[key] = secretChild
			}
			continue
		}
		text, isText := child.(string)
		if strings.EqualFold(key, "password") || strings.EqualFold(key, "token") || (isText && hasConnectionCredential(text)) {
			secrets[key] = child
		} else {
			plain[key] = child
		}
	}
	return plain, secrets
}
