package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type legacyConfigRename struct {
	from string
	to   string
}

func databaseCanonicalDestinations(files []string) map[string]bool {
	destinations := make(map[string]bool)
	for _, path := range files {
		layer, _, _, ok := loadConfigLayer(path, true)
		if !ok {
			continue
		}
		if database, ok := layer["db"]; ok {
			var paths []string
			configLeafPaths(database, "db", &paths)
			for _, key := range paths {
				if key == "db.type" || strings.HasPrefix(key, "db.primary.") {
					continue
				}
				destinations[key] = true
			}
		}
	}
	return destinations
}

func normalizeLegacyDatabaseLayer(layer map[string]any, canonicalPaths map[string]bool) {
	if database, ok := layer["db"].(map[string]any); ok {
		if value, exists := database["type"]; exists {
			if !hasCanonicalDatabaseDestination(canonicalPaths, "db.driver") {
				if _, canonical := database["driver"]; !canonical {
					database["driver"] = value
				}
			}
			delete(database, "type")
		}
		if primary, ok := database["primary"].(map[string]any); ok {
			for key, value := range primary {
				path := "db." + key
				if !hasCanonicalDatabaseDestination(canonicalPaths, path) {
					if _, canonical := database[key]; !canonical {
						database[key] = value
					}
				}
			}
			delete(database, "primary")
		}
	}
	server, ok := layer["server"].(map[string]any)
	if !ok {
		return
	}
	legacy, exists := server["database"]
	if !exists {
		return
	}
	if _, valid := legacy.(map[string]any); !valid {
		return
	}
	delete(server, "database")
	setLegacyDatabaseValues(layer, legacy, nil, canonicalPaths)
}

func normalizeMetricsLayer(layer map[string]any) {
	rootMetrics, _ := layer["metrics"].(map[string]any)
	server, _ := layer["server"].(map[string]any)
	legacyMetrics, _ := server["metrics"].(map[string]any)
	if rootMetrics == nil && legacyMetrics == nil {
		return
	}
	merged := map[string]any{}
	for key, value := range legacyMetrics {
		merged[key] = value
	}
	for key, value := range rootMetrics {
		merged[key] = value
	}
	if server == nil {
		server = map[string]any{}
		layer["server"] = server
	}
	server["metrics"] = merged
	delete(layer, "metrics")
	oldAuth, _ := nestedValue(map[string]any{"metrics": merged}, []string{"metrics", "auth", "tokens"}).(map[string]any)
	for service, value := range oldAuth {
		if service != "prometheus" && service != "grafana" && service != "loki" {
			continue
		}
		serviceConfig, _ := merged[service].(map[string]any)
		if serviceConfig == nil {
			serviceConfig = map[string]any{}
			merged[service] = serviceConfig
		}
		if service == "loki" {
			token, _ := serviceConfig["token"].(map[string]any)
			if token == nil {
				token = map[string]any{}
				serviceConfig["token"] = token
			}
			if _, exists := token["pull"]; !exists {
				token["pull"] = value
			}
		} else if _, exists := serviceConfig["token"]; !exists {
			serviceConfig["token"] = value
		}
	}
	if auth, ok := merged["auth"].(map[string]any); ok {
		delete(auth, "tokens")
	}
}

func setLegacyDatabaseValues(layer map[string]any, value any, suffix []string, canonicalPaths map[string]bool) {
	if mapping, ok := value.(map[string]any); ok {
		for key, child := range mapping {
			next := append(append([]string(nil), suffix...), key)
			setLegacyDatabaseValues(layer, child, next, canonicalPaths)
		}
		return
	}
	pathParts := append([]string{"db"}, suffix...)
	path := strings.Join(pathParts, ".")
	if hasCanonicalDatabaseDestination(canonicalPaths, path) {
		return
	}
	setConfigPath(layer, path, value, true)
}

func hasCanonicalDatabaseDestination(paths map[string]bool, path string) bool {
	if paths == nil {
		return false
	}
	if paths[path] {
		return true
	}
	for parent := path; strings.Contains(parent, "."); {
		parent = parent[:strings.LastIndex(parent, ".")]
		if paths[parent] {
			return true
		}
	}
	return false
}

func migrateLegacyDatabaseConfig(files []string) error {
	canonicalPaths := databaseCanonicalDestinations(files)
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read legacy database configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy database configuration %s: %w", path, err)
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		legacy := findYAMLConfigPath(root, []string{"server", "database"})
		database := findYAMLConfigPath(root, []string{"db"})
		oldType := findYAMLConfigPath(root, []string{"db", "type"})
		primaryNode := findYAMLConfigPath(root, []string{"db", "primary"})
		legacyDBAliases := database != nil && database.Kind == yaml.MappingNode && (oldType != nil || primaryNode != nil && primaryNode.Kind == yaml.MappingNode)
		if legacy == nil && !legacyDBAliases {
			continue
		}
		if legacy != nil && legacy.Kind != yaml.MappingNode {
			fmt.Fprintf(os.Stderr, "config: warning: %s line %d key server.database is malformed; retaining it in the source file\n", path, legacy.Line)
			continue
		}
		if legacy != nil {
			if err := migrateLegacyDatabaseNode(root, legacy, nil, canonicalPaths); err != nil {
				return fmt.Errorf("migrate legacy database settings in %s: %w", path, err)
			}
			removeYAMLConfigPath(root, []string{"server", "database"})
		}
		if legacyDBAliases {
			if oldType != nil {
				if findYAMLConfigPath(root, []string{"db", "driver"}) == nil && !hasCanonicalDatabaseDestination(canonicalPaths, "db.driver") {
					if err := setYAMLNodePath(root, []string{"db", "driver"}, cloneYAMLNode(oldType)); err != nil {
						return err
					}
				}
				removeYAMLConfigPath(root, []string{"db", "type"})
			}
			if primary := primaryNode; primary != nil && primary.Kind == yaml.MappingNode {
				for index := 0; index+1 < len(primary.Content); index += 2 {
					key, value := primary.Content[index].Value, primary.Content[index+1]
					dest := []string{"db", key}
					if findYAMLConfigPath(root, dest) == nil && !hasCanonicalDatabaseDestination(canonicalPaths, strings.Join(dest, ".")) {
						if err := setYAMLNodePath(root, dest, cloneYAMLNode(value)); err != nil {
							return err
						}
					}
				}
				removeYAMLConfigPath(root, []string{"db", "primary"})
			} else if primaryNode != nil {
				fmt.Fprintf(os.Stderr, "config: warning: %s line %d key db.primary is malformed; retaining it in the source file\n", path, primaryNode.Line)
			}
		}
		if err := writeLegacyConfigWithBackup(path, data, &document); err != nil {
			return err
		}
	}
	return nil
}

func migrateLegacyDatabaseNode(root, node *yaml.Node, suffix []string, canonicalPaths map[string]bool) error {
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			next := append(append([]string(nil), suffix...), node.Content[index].Value)
			if err := migrateLegacyDatabaseNode(root, node.Content[index+1], next, canonicalPaths); err != nil {
				return err
			}
		}
		return nil
	}
	parts := append([]string{"db"}, suffix...)
	if hasCanonicalDatabaseDestination(canonicalPaths, strings.Join(parts, ".")) {
		return nil
	}
	return setYAMLNodePath(root, parts, cloneYAMLNode(node))
}

var legacyAdminConfigRenames = []legacyConfigRename{
	{from: "server.admin.email", to: "server.contact.admin.email"},
	{from: "server.admin.path", to: "server.admin_path"},
}

func migrateLegacyHTTPSPort(files []string) error {
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read legacy configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy configuration %s: %w", path, err)
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		legacyPort := findYAMLConfigPath(root, []string{"server", "https_port"})
		if legacyPort == nil {
			continue
		}
		canonicalPort := findYAMLConfigPath(root, []string{"server", "port"})
		if canonicalPort != nil && canonicalPort.Kind == yaml.ScalarNode {
			if number, parseErr := strconv.Atoi(canonicalPort.Value); parseErr == nil && number > 0 {
				if httpsPort, httpsErr := strconv.Atoi(legacyPort.Value); httpsErr == nil && httpsPort > 0 {
					canonicalPort.Value = fmt.Sprintf("%d,%d", number, httpsPort)
					canonicalPort.Tag = "!!str"
					canonicalPort.Style = yaml.DoubleQuotedStyle
				}
			}
		}
		removeYAMLConfigPath(root, []string{"server", "https_port"})
		if err := writeLegacyConfigWithBackup(path, data, &document); err != nil {
			return err
		}
	}
	return nil
}

func migrateLegacyAdminConfig(files []string) error {
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read legacy configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy configuration %s: %w", path, err)
		}
		if len(document.Content) == 0 {
			continue
		}
		changed := false
		for _, rename := range legacyAdminConfigRenames {
			legacyValue := findYAMLConfigPath(document.Content[0], strings.Split(rename.from, "."))
			if legacyValue == nil {
				continue
			}
			if !configPathWasSet(files, rename.to) {
				if err := setYAMLNodePath(document.Content[0], strings.Split(rename.to, "."), cloneYAMLNode(legacyValue)); err != nil {
					return fmt.Errorf("rename %s in %s: %w", rename.from, path, err)
				}
			}
			removeYAMLConfigPath(document.Content[0], strings.Split(rename.from, "."))
			changed = true
		}
		if !changed {
			continue
		}
		if err := writeLegacyConfigWithBackup(path, data, &document); err != nil {
			return err
		}
	}
	return nil
}

func migrateLegacySchedulerConfig(files []string) error {
	knownTasks := defaultSchedulerTasks(SchedulerConfig{})
	canonicalIDs := schedulerCanonicalDestinations(files)
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read legacy scheduler configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			continue
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		legacy := findYAMLConfigPath(root, []string{"server", "schedule"})
		if legacy == nil {
			continue
		}
		if legacy.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(legacy.Content); index += 2 {
				id, value := legacy.Content[index].Value, legacy.Content[index+1]
				if _, known := knownTasks[id]; !known || value.Kind != yaml.ScalarNode || value.Tag != "!!str" || value.Value == "" {
					fmt.Fprintf(os.Stderr, "config: warning: %s line %d key server.schedule.%s is unknown or malformed; retaining it in the .bak file\n", path, value.Line, id)
					continue
				}
				canonicalPath := "scheduler." + id + ".schedule"
				if canonicalIDs[id] {
					continue
				}
				if err := setYAMLNodePath(root, []string{"scheduler", id, "schedule"}, cloneYAMLNode(value)); err != nil {
					return fmt.Errorf("migrate %s in %s: %w", canonicalPath, path, err)
				}
			}
		} else {
			fmt.Fprintf(os.Stderr, "config: warning: %s line %d key server.schedule is malformed; retaining it in the .bak file\n", path, legacy.Line)
		}
		removeYAMLConfigPath(root, []string{"server", "schedule"})
		if err := writeLegacyConfigWithBackup(path, data, &document); err != nil {
			return err
		}
	}
	return nil
}

func findYAMLConfigPath(node *yaml.Node, keys []string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode || len(keys) == 0 {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value != keys[0] {
			continue
		}
		if len(keys) == 1 {
			return node.Content[index+1]
		}
		return findYAMLConfigPath(node.Content[index+1], keys[1:])
	}
	return nil
}

func cloneYAMLNode(node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	copy := *node
	copy.Content = make([]*yaml.Node, len(node.Content))
	for index, child := range node.Content {
		copy.Content[index] = cloneYAMLNode(child)
	}
	return &copy
}

func writeLegacyConfigWithBackup(path string, original []byte, document *yaml.Node) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect legacy configuration %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("legacy configuration %s is not a writable regular file", path)
	}
	updated, err := yaml.Marshal(document)
	if err != nil {
		return fmt.Errorf("encode migrated configuration %s: %w", path, err)
	}
	if err := atomicWriteConfigFile(path+".bak", original); err != nil {
		return fmt.Errorf("backup legacy configuration %s: %w", path, err)
	}
	if err := atomicWriteConfigFile(path, updated); err != nil {
		return fmt.Errorf("write migrated configuration %s: %w", path, err)
	}
	return nil
}

func atomicWriteConfigFile(path string, data []byte) error {
	directory := filepath.Dir(path)
	info, err := os.Stat(directory)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("configuration parent is not a directory")
	}
	temp, err := os.CreateTemp(directory, ".config-migrate-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
