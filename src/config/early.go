package config

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// StartupConfigPeek contains only the file-backed settings allowed before privilege drop.
type StartupConfigPeek struct {
	Port      string
	PortSet   bool
	Address   string
	Daemonize bool
	PIDFile   bool
}

// PeekStartupConfig reads only the early startup settings from server.yml and ordered server.d files.
func PeekStartupConfig(configDir string) StartupConfigPeek {
	defaults := DefaultConfig().Server
	peek := StartupConfigPeek{Address: defaults.Address, Daemonize: defaults.Daemonize, PIDFile: defaults.PIDFile}
	files := []string{filepath.Join(configDir, "server.yml")}
	files = append(files, startupDropInFiles(configDir)...)
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
			continue
		}
		serverNode := yamlMapValue(document.Content[0], "server")
		if serverNode == nil || serverNode.Kind != yaml.MappingNode {
			continue
		}
		if value := yamlMapValue(serverNode, "port"); value != nil && value.Kind == yaml.ScalarNode {
			peek.Port, peek.PortSet = value.Value, true
		}
		if value := yamlMapValue(serverNode, "address"); value != nil && value.Kind == yaml.ScalarNode {
			peek.Address = value.Value
		}
		if value := yamlMapValue(serverNode, "daemonize"); value != nil && value.Kind == yaml.ScalarNode {
			var enabled bool
			if value.Decode(&enabled) == nil {
				peek.Daemonize = enabled
			}
		}
		if value := yamlMapValue(serverNode, "pidfile"); value != nil && value.Kind == yaml.ScalarNode {
			var enabled bool
			if value.Decode(&enabled) == nil {
				peek.PIDFile = enabled
			}
		}
	}
	return peek
}

// PeekAuditLogSettings reads only the audit group and filename from merged file layers.
func PeekAuditLogSettings(configDir string) (string, string) {
	files := []string{filepath.Join(configDir, "server.yml")}
	files = append(files, startupDropInFiles(configDir)...)
	var resolved string
	filename := "audit.log"
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
			continue
		}
		logs := yamlMapValue(document.Content[0], "log")
		audit := yamlMapValue(logs, "audit")
		group := yamlMapValue(audit, "group")
		if group != nil && group.Kind == yaml.ScalarNode && group.Tag == "!!str" {
			resolved = strings.TrimSpace(group.Value)
		}
		file := yamlMapValue(audit, "file")
		if file == nil {
			continue
		}
		if file.Kind != yaml.ScalarNode || file.Tag != "!!str" || !ValidAuditLogFilename(file.Value) {
			filename = "audit.log"
			continue
		}
		filename = file.Value
	}
	return resolved, filename
}

// PeekAuditLogGroup preserves the narrow group-only startup accessor.
func PeekAuditLogGroup(configDir string) string {
	group, _ := PeekAuditLogSettings(configDir)
	return group
}

func yamlMapValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func startupDropInFiles(configDir string) []string {
	dir := resolveDropInDirectory(configDir)
	info, err := os.Lstat(dir)
	if err != nil || (!info.IsDir() && info.Mode()&os.ModeSymlink == 0) {
		return nil
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dir, name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(root, resolved)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, path)
	}
	sort.Strings(files)
	return files
}
