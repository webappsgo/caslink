package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type legacyConfigRename struct {
	from string
	to   string
}

var legacyRateLimitPaths = [][]string{
	{"server", "rate_limit"}, {"server", "limits"}, {"rate_limit"}, {"limits"},
}

type legacyRateLimitAlias struct {
	name  string
	value map[string]any
}

func normalizeLegacyRateLimitLayer(layer map[string]any) {
	rawCanonical, hasCanonical := layer["limit"]
	canonical, canonicalIsMap := rawCanonical.(map[string]any)
	if hasCanonical && !canonicalIsMap {
		for _, path := range legacyRateLimitPaths {
			removeConfigMapPath(layer, path)
		}
		return
	}
	aliases := make([]legacyRateLimitAlias, 0, len(legacyRateLimitPaths))
	for _, path := range legacyRateLimitPaths {
		value, exists := configPathValue(layer, strings.Join(path, "."))
		if !exists {
			continue
		}
		legacy, ok := value.(map[string]any)
		if !ok {
			fmt.Fprintf(os.Stderr, "config: warning: legacy %s rate-limit settings are malformed; ignoring them\n", strings.Join(path, "."))
			continue
		}
		aliases = append(aliases, legacyRateLimitAlias{name: strings.Join(path, "."), value: legacy})
	}
	for _, path := range legacyRateLimitPaths {
		removeConfigMapPath(layer, path)
	}
	if !hasCanonical && len(aliases) > 0 {
		canonical = mergeLegacyRateLimitAliases(aliases, nil)
	}
	for _, alias := range aliases {
		if hasCanonical {
			canonical = mergeConfigValue(alias.value, canonical, "limit").(map[string]any)
		}
	}
	if canonical != nil {
		layer["limit"] = canonical
	}
}

func normalizeLegacySecurityLayer(layer map[string]any) {
	server, ok := layer["server"].(map[string]any)
	if !ok {
		return
	}
	legacy, ok := server["security"].(map[string]any)
	if !ok {
		legacy = nil
	}
	web, _ := layer["web"].(map[string]any)
	if web == nil {
		web = make(map[string]any)
		layer["web"] = web
	}
	if legacy != nil {
		for _, section := range []string{"hsts", "csrf"} {
			if value, exists := legacy[section]; exists {
				canonical, _ := web[section].(map[string]any)
				merged, _ := mergeConfigValue(value, canonical, "web."+section).(map[string]any)
				web[section] = merged
				delete(legacy, section)
			}
		}
		headers, _ := legacy["headers"].(map[string]any)
		if clear, ok := headers["clear_site_data"].(map[string]any); ok {
			webHeaders, _ := web["headers"].(map[string]any)
			if webHeaders == nil {
				webHeaders = make(map[string]any)
				web["headers"] = webHeaders
			}
			for key, value := range clear {
				if _, exists := webHeaders["clear_site_data_"+key]; !exists {
					webHeaders["clear_site_data_"+key] = value
				}
			}
		}
		delete(legacy, "headers")
		if nel, ok := legacy["nel"].(map[string]any); ok {
			webHeaders, _ := web["headers"].(map[string]any)
			if webHeaders == nil {
				webHeaders = make(map[string]any)
				web["headers"] = webHeaders
			}
			for key, value := range nel {
				if _, exists := webHeaders["nel_"+key]; !exists {
					webHeaders["nel_"+key] = value
				}
			}
			delete(legacy, "nel")
		}
	}
	if oldHeaders, ok := server["security_headers"].(map[string]any); ok {
		hsts, _ := web["hsts"].(map[string]any)
		if hsts == nil {
			hsts = make(map[string]any)
			web["hsts"] = hsts
		}
		for from, to := range map[string]string{"hsts": "enabled", "hsts_max_age": "max_age_seconds"} {
			if value, exists := oldHeaders[from]; exists {
				if _, canonical := hsts[to]; !canonical {
					hsts[to] = value
				}
			}
		}
		delete(layer["server"].(map[string]any), "security_headers")
	}
	if legacy == nil {
		return
	}
	canonical, _ := layer["security"].(map[string]any)
	merged, _ := mergeConfigValue(legacy, canonical, "security").(map[string]any)
	layer["security"] = merged
	delete(server, "security")
}

func normalizeLegacyWebCSRFLayer(layer map[string]any) {
	server, ok := layer["server"].(map[string]any)
	if !ok {
		return
	}
	legacy, ok := server["csrf"].(map[string]any)
	if !ok {
		return
	}
	web, _ := layer["web"].(map[string]any)
	if web == nil {
		web = make(map[string]any)
		layer["web"] = web
	}
	canonical, _ := web["csrf"].(map[string]any)
	merged, _ := mergeConfigValue(legacy, canonical, "web.csrf").(map[string]any)
	web["csrf"] = merged
	delete(server, "csrf")
}

func mergeYAMLConfigNode(base, override *yaml.Node) *yaml.Node {
	if base == nil {
		return cloneYAMLNode(override)
	}
	if override == nil {
		return cloneYAMLNode(base)
	}
	if base.Kind != yaml.MappingNode || override.Kind != yaml.MappingNode {
		return cloneYAMLNode(override)
	}
	merged := cloneYAMLNode(override)
	for index := 0; index+1 < len(base.Content); index += 2 {
		key, value := base.Content[index], base.Content[index+1]
		found := -1
		for candidate := 0; candidate+1 < len(merged.Content); candidate += 2 {
			if merged.Content[candidate].Value == key.Value {
				found = candidate
				break
			}
		}
		if found < 0 {
			merged.Content = append(merged.Content, cloneYAMLNode(key), cloneYAMLNode(value))
		} else if value.Kind == yaml.MappingNode && merged.Content[found+1].Kind == yaml.MappingNode {
			merged.Content[found+1] = mergeYAMLConfigNode(value, merged.Content[found+1])
		}
	}
	return merged
}

func migrateLegacySecurityConfig(files []string) error {
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read legacy security configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy security configuration %s: %w", path, err)
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		legacy := findYAMLConfigPath(root, []string{"server", "security"})
		if legacy == nil {
			continue
		}
		if legacy.Kind != yaml.MappingNode {
			fmt.Fprintf(os.Stderr, "config: warning: %s has malformed legacy server.security; retaining it for this start\n", path)
			return fmt.Errorf("malformed legacy server.security in %s", path)
		}
		canonical := findYAMLConfigPath(root, []string{"security"})
		if err := setYAMLNodePath(root, []string{"security"}, mergeYAMLConfigNode(legacy, canonical)); err != nil {
			return fmt.Errorf("migrate legacy security settings in %s: %w", path, err)
		}
		removeYAMLConfigPath(root, []string{"server", "security"})
		if err := writeLegacyConfigWithBackup(path, data, &document); err != nil {
			return err
		}
	}
	return nil
}

func migrateLegacyWebSecurityConfig(files []string) error {
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read legacy web security settings %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy web security settings %s: %w", path, err)
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		changed := false
		legacyServerCSRF := findYAMLConfigPath(root, []string{"server", "csrf"})
		if legacyServerCSRF != nil {
			to := []string{"web", "csrf"}
			if !configPathWasSet(files, strings.Join(to, ".")) {
				canonical := findYAMLConfigPath(root, to)
				if err := setYAMLNodePath(root, to, mergeYAMLConfigNode(legacyServerCSRF, canonical)); err != nil {
					return fmt.Errorf("migrate server.csrf in %s: %w", path, err)
				}
			}
			removeYAMLConfigPath(root, []string{"server", "csrf"})
			changed = true
		}
		for _, section := range []string{"hsts", "csrf"} {
			from := []string{"server", "security", section}
			legacy := findYAMLConfigPath(root, from)
			if legacy == nil {
				continue
			}
			to := []string{"web", section}
			if !configPathWasSet(files, strings.Join(to, ".")) {
				canonical := findYAMLConfigPath(root, to)
				if err := setYAMLNodePath(root, to, mergeYAMLConfigNode(legacy, canonical)); err != nil {
					return fmt.Errorf("migrate %s in %s: %w", strings.Join(from, "."), path, err)
				}
			}
			removeYAMLConfigPath(root, from)
			changed = true
		}
		legacyNEL := findYAMLConfigPath(root, []string{"server", "security", "nel"})
		if legacyNEL != nil && legacyNEL.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(legacyNEL.Content); index += 2 {
				key := legacyNEL.Content[index].Value
				to := []string{"web", "headers", "nel_" + key}
				if !configPathWasSet(files, strings.Join(to, ".")) {
					if err := setYAMLNodePath(root, to, cloneYAMLNode(legacyNEL.Content[index+1])); err != nil {
						return fmt.Errorf("migrate server.security.nel.%s in %s: %w", key, path, err)
					}
				}
			}
			removeYAMLConfigPath(root, []string{"server", "security", "nel"})
			changed = true
		}
		legacyClear := findYAMLConfigPath(root, []string{"server", "security", "headers", "clear_site_data"})
		if legacyClear != nil && legacyClear.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(legacyClear.Content); index += 2 {
				key := legacyClear.Content[index].Value
				to := []string{"web", "headers", "clear_site_data_" + key}
				if !configPathWasSet(files, strings.Join(to, ".")) {
					if err := setYAMLNodePath(root, to, cloneYAMLNode(legacyClear.Content[index+1])); err != nil {
						return fmt.Errorf("migrate server.security.headers.clear_site_data.%s in %s: %w", key, path, err)
					}
				}
			}
			removeYAMLConfigPath(root, []string{"server", "security", "headers", "clear_site_data"})
			changed = true
		}
		if headers := findYAMLConfigPath(root, []string{"server", "security", "headers"}); headers != nil {
			removeYAMLConfigPath(root, []string{"server", "security", "headers"})
			changed = true
		}
		legacyHSTS := findYAMLConfigPath(root, []string{"server", "security_headers"})
		if legacyHSTS != nil {
			for _, rename := range []struct{ from, to string }{{"hsts", "enabled"}, {"hsts_max_age", "max_age_seconds"}} {
				value := findYAMLConfigPath(legacyHSTS, []string{rename.from})
				if value == nil {
					continue
				}
				destination := []string{"web", "hsts", rename.to}
				if !configPathWasSet(files, strings.Join(destination, ".")) {
					if err := setYAMLNodePath(root, destination, cloneYAMLNode(value)); err != nil {
						return fmt.Errorf("migrate server.security_headers.%s in %s: %w", rename.from, path, err)
					}
				}
			}
			removeYAMLConfigPath(root, []string{"server", "security_headers"})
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

func migrateLegacySecuritySecrets(configDir string, files []string, encryptionKey string, version int) error {
	var changedFiles []struct {
		path     string
		original []byte
		document yaml.Node
	}
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read legacy security secrets from %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy security secrets from %s: %w", path, err)
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		key := findYAMLConfigPath(root, []string{"security", "encryption_key"})
		versionNode := findYAMLConfigPath(root, []string{"security", "encryption_key_version"})
		if key == nil && versionNode == nil {
			continue
		}
		removeYAMLConfigPath(root, []string{"security", "encryption_key"})
		removeYAMLConfigPath(root, []string{"security", "encryption_key_version"})
		changedFiles = append(changedFiles, struct {
			path     string
			original []byte
			document yaml.Node
		}{path: path, original: data, document: document})
	}
	if len(changedFiles) == 0 {
		return nil
	}
	if encryptionKey != "" {
		if version < 1 {
			version = 1
		}
		if err := SetSecretConfigValues(configDir, map[string]any{
			"security.encryption_key":         encryptionKey,
			"security.encryption_key_version": version,
		}); err != nil {
			return fmt.Errorf("persist encryption key in secrets.yml: %w", err)
		}
	}
	for _, file := range changedFiles {
		if err := writeLegacyConfigWithBackup(file.path, file.original, &file.document); err != nil {
			return fmt.Errorf("remove encryption key from %s: %w", file.path, err)
		}
	}
	return nil
}

func mergeLegacyRateLimitAliases(aliases []legacyRateLimitAlias, conflicts *[]string) map[string]any {
	merged := make(map[string]any)
	keys := make(map[string]struct{})
	for _, alias := range aliases {
		for key := range alias.value {
			keys[key] = struct{}{}
		}
	}
	for key := range keys {
		var values []legacyRateLimitAlias
		for _, alias := range aliases {
			if value, ok := alias.value[key]; ok {
				if nested, isMap := value.(map[string]any); isMap {
					values = append(values, legacyRateLimitAlias{name: alias.name + "." + key, value: nested})
				} else {
					values = append(values, legacyRateLimitAlias{name: alias.name + "." + key, value: map[string]any{"": value}})
				}
			}
		}
		if len(values) == 0 {
			continue
		}
		allMaps := true
		allScalars := true
		for _, value := range values {
			_, isMap := value.value[""]
			allScalars = allScalars && isMap
			allMaps = allMaps && !isMap
		}
		if allMaps {
			nested := mergeLegacyRateLimitAliases(values, conflicts)
			if len(nested) > 0 {
				merged[key] = nested
			}
			continue
		}
		first := values[0].value[""]
		equal := allScalars
		for _, value := range values[1:] {
			if !reflect.DeepEqual(first, value.value[""]) {
				equal = false
				break
			}
		}
		if equal {
			merged[key] = first
		} else if conflicts != nil {
			*conflicts = append(*conflicts, values[0].name, values[len(values)-1].name)
		}
	}
	return merged
}

func hasLegacyRateLimitConflict(files []string) bool {
	for _, path := range files {
		layer, _, _, ok := loadConfigLayer(path, true)
		if ok {
			if _, exists := layer["limit"]; exists {
				return false
			}
		}
	}
	for _, path := range files {
		layer, _, _, ok := loadConfigLayer(path, true)
		if !ok {
			continue
		}
		if _, exists := layer["limit"]; exists {
			continue
		}
		var aliases []legacyRateLimitAlias
		for _, aliasPath := range legacyRateLimitPaths {
			value, exists := configPathValue(layer, strings.Join(aliasPath, "."))
			if !exists {
				continue
			}
			alias, ok := value.(map[string]any)
			if ok {
				aliases = append(aliases, legacyRateLimitAlias{name: strings.Join(aliasPath, "."), value: alias})
			}
		}
		var conflicts []string
		if len(aliases) > 1 {
			mergeLegacyRateLimitAliases(aliases, &conflicts)
			if len(conflicts) > 0 {
				return true
			}
		}
	}
	return false
}

func removeConfigMapPath(root map[string]any, path []string) {
	if len(path) == 1 {
		delete(root, path[0])
		return
	}
	child, ok := root[path[0]].(map[string]any)
	if !ok {
		return
	}
	removeConfigMapPath(child, path[1:])
}

func migrateLegacyRateLimitConfig(files []string) error {
	conflictWarned := false
	canonicalLimitExists := false
	for _, path := range files {
		layer, _, _, ok := loadConfigLayer(path, true)
		if ok {
			if _, exists := layer["limit"]; exists {
				canonicalLimitExists = true
				break
			}
		}
	}
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read legacy rate-limit configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy rate-limit configuration %s: %w", path, err)
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		var legacyNodes []*yaml.Node
		for _, aliasPath := range legacyRateLimitPaths {
			if legacy := findYAMLConfigPath(root, aliasPath); legacy != nil {
				legacyNodes = append(legacyNodes, legacy)
			}
		}
		if len(legacyNodes) == 0 {
			continue
		}
		if canonicalLimitExists {
			for _, aliasPath := range legacyRateLimitPaths {
				removeYAMLConfigPath(root, aliasPath)
			}
			if err := writeLegacyConfigWithBackup(path, data, &document); err != nil {
				return err
			}
			continue
		}
		if len(legacyNodes) > 1 {
			var first map[string]any
			if legacyNodes[0].Decode(&first) != nil {
				continue
			}
			equal := true
			for _, node := range legacyNodes[1:] {
				var value map[string]any
				if node.Decode(&value) != nil || !reflect.DeepEqual(first, value) {
					equal = false
					break
				}
			}
			if !equal {
				if err := atomicWriteConfigFile(path+".bak", data); err != nil {
					return fmt.Errorf("backup conflicting legacy rate-limit configuration %s: %w", path, err)
				}
				if !conflictWarned {
					fmt.Fprintf(os.Stderr, "config: warning: %s has conflicting legacy rate_limit and limits aliases; keeping both unchanged\n", path)
					conflictWarned = true
				}
				continue
			}
		}
		if err := setYAMLNodePath(root, []string{"limit"}, cloneYAMLNode(legacyNodes[0])); err != nil {
			return fmt.Errorf("migrate legacy rate-limit settings in %s: %w", path, err)
		}
		for _, aliasPath := range legacyRateLimitPaths {
			removeYAMLConfigPath(root, aliasPath)
		}
		if err := writeLegacyConfigWithBackup(path, data, &document); err != nil {
			return err
		}
	}
	return nil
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

func normalizeLegacySSLLayer(layer map[string]any) {
	server, ok := layer["server"].(map[string]any)
	if !ok {
		return
	}
	legacy, ok := server["ssl"].(map[string]any)
	if !ok {
		return
	}
	canonical, _ := layer["ssl"].(map[string]any)
	merged, _ := mergeConfigValue(legacy, canonical, "ssl").(map[string]any)
	layer["ssl"] = merged
	delete(server, "ssl")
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

func migrateLegacySSLSection(files []string) error {
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read legacy SSL configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			continue
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		legacy := findYAMLConfigPath(root, []string{"server", "ssl"})
		if legacy == nil {
			continue
		}
		canonical := findYAMLConfigPath(root, []string{"ssl"})
		if canonical == nil {
			if err := setYAMLNodePath(root, []string{"ssl"}, cloneYAMLNode(legacy)); err != nil {
				return fmt.Errorf("migrate server.ssl in %s: %w", path, err)
			}
		} else if legacy.Kind == yaml.MappingNode && canonical.Kind == yaml.MappingNode {
			mergeLegacySSLNodes(canonical, legacy)
		}
		removeYAMLConfigPath(root, []string{"server", "ssl"})
		if err := writeLegacyConfigWithBackup(path, data, &document); err != nil {
			return err
		}
	}
	return nil
}

func migrateLegacyProxyConfig(files []string) error {
	for _, path := range files {
		if filepath.Base(path) != "server.yml" && filepath.Base(filepath.Dir(path)) != "server.d" {
			continue
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read legacy proxy configuration %s: %w", path, err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse legacy proxy configuration %s: %w", path, err)
		}
		if len(document.Content) == 0 {
			continue
		}
		root := document.Content[0]
		legacy := findYAMLConfigPath(root, []string{"server", "trusted_proxies"})
		if legacy == nil {
			continue
		}
		if legacy.Kind != yaml.MappingNode {
			return fmt.Errorf("malformed legacy server.trusted_proxies in %s", path)
		}
		canonical := findYAMLConfigPath(root, []string{"proxy"})
		if canonical != nil && canonical.Kind != yaml.MappingNode {
			return fmt.Errorf("malformed canonical proxy settings in %s", path)
		}
		changed := false
		remaining := make([]*yaml.Node, 0, len(legacy.Content))
		for index := 0; index+1 < len(legacy.Content); index += 2 {
			oldKey, value := legacy.Content[index].Value, legacy.Content[index+1]
			newKey := map[string]string{"additional": "trusted", "client_ip_header": "ip_header"}[oldKey]
			if newKey == "" {
				fmt.Fprintf(os.Stderr, "config: warning: %s line %d key server.trusted_proxies.%s is unknown; retaining it\n", path, value.Line, oldKey)
				remaining = append(remaining, legacy.Content[index], value)
				continue
			}
			if canonical == nil {
				canonical = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
				if err := setYAMLNodePath(root, []string{"proxy"}, canonical); err != nil {
					return fmt.Errorf("create canonical proxy settings in %s: %w", path, err)
				}
			}
			if findYAMLConfigPath(canonical, []string{newKey}) == nil {
				if err := setYAMLNodePath(canonical, []string{newKey}, cloneYAMLNode(value)); err != nil {
					return fmt.Errorf("migrate server.trusted_proxies.%s in %s: %w", oldKey, path, err)
				}
			}
			changed = true
		}
		if len(remaining) == 0 {
			removeYAMLConfigPath(root, []string{"server", "trusted_proxies"})
		} else {
			legacy.Content = remaining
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

func mergeLegacySSLNodes(canonical, legacy *yaml.Node) {
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		key, value := legacy.Content[index], legacy.Content[index+1]
		var existing *yaml.Node
		for canonicalIndex := 0; canonicalIndex+1 < len(canonical.Content); canonicalIndex += 2 {
			if canonical.Content[canonicalIndex].Value == key.Value {
				existing = canonical.Content[canonicalIndex+1]
				break
			}
		}
		if existing == nil {
			canonical.Content = append(canonical.Content, cloneYAMLNode(key), cloneYAMLNode(value))
			continue
		}
		if existing.Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
			mergeLegacySSLNodes(existing, value)
		}
	}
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
