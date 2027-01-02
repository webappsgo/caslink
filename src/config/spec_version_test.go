package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCurrentSpecVersionMatchesAITitle(t *testing.T) {
	data, err := os.ReadFile("../../AI.md")
	if err != nil {
		t.Fatalf("read AI.md: %v", err)
	}
	firstLine, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(firstLine)
	if len(fields) == 0 {
		t.Fatal("AI.md title line is empty")
	}
	version := fields[len(fields)-1]
	version = strings.TrimPrefix(version, "0.0.")
	if CurrentSpecVersion() != version {
		t.Fatalf("CurrentSpecVersion() = %q, AI.md title version = %q", CurrentSpecVersion(), version)
	}
}

func TestActiveAppResetCutoffWaitsUntilUTCMinute(t *testing.T) {
	cutoff := "202612311735"
	before := time.Date(2026, 12, 31, 17, 34, 59, 0, time.UTC)
	atCutoff := time.Date(2026, 12, 31, 17, 35, 0, 0, time.UTC)
	if got := activeAppResetCutoffAt(true, cutoff, before); got != "" {
		t.Fatalf("cutoff before its UTC minute = %q, want inactive", got)
	}
	if got := activeAppResetCutoffAt(true, cutoff, atCutoff); got != cutoff {
		t.Fatalf("cutoff at its UTC minute = %q, want %q", got, cutoff)
	}
	if got := activeAppResetCutoffAt(false, cutoff, atCutoff); got != "" {
		t.Fatalf("disabled cutoff = %q, want inactive", got)
	}
}

func TestInspectConfigSpecVersion(t *testing.T) {
	tests := []struct {
		name             string
		files            map[string]string
		recorded         string
		configFilesExist bool
		resetRequired    bool
	}{
		{
			name: "version at the active override does not reset",
			files: map[string]string{
				"server.yml": "server:\n  spec_version: \"202701010841\"\n",
			},
			recorded: "202701010841", configFilesExist: true,
		},
		{
			name: "older version resets",
			files: map[string]string{
				"server.yml": "server:\n  spec_version: \"202612310711\"\n",
			},
			recorded: "202612310711", configFilesExist: true, resetRequired: true,
		},
		{
			name:     "version at AI cutoff remains below active override",
			files:    map[string]string{"server.yml": "server:\n  spec_version: \"202612311211\"\n"},
			recorded: "202612311211", configFilesExist: true, resetRequired: true,
		},
		{
			name:     "version before forced cutoff resets",
			files:    map[string]string{"server.yml": "server:\n  spec_version: \"202612310715\"\n"},
			recorded: "202612310715", configFilesExist: true, resetRequired: true,
		},
		{
			name:             "missing version resets existing configuration",
			files:            map[string]string{"server.yml": "server:\n  mode: production\n"},
			configFilesExist: true, resetRequired: true,
		},
		{
			name:     "future version does not reset",
			files:    map[string]string{"server.yml": "server:\n  spec_version: \"202801010000\"\n"},
			recorded: "202801010000", configFilesExist: true,
		},
		{
			name: "fresh config directory does not reset",
		},
		{
			name:             "drop-in alone counts as configuration",
			files:            map[string]string{"server.d/10-base.yml": "server:\n  mode: production\n"},
			configFilesExist: true, resetRequired: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configDir := t.TempDir()
			for name, contents := range test.files {
				path := filepath.Join(configDir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			recorded, exists, reset, err := InspectConfigSpecVersion(configDir)
			if err != nil {
				t.Fatalf("InspectConfigSpecVersion: %v", err)
			}
			if recorded != test.recorded || exists != test.configFilesExist || reset != test.resetRequired {
				t.Fatalf("InspectConfigSpecVersion = (%q, %v, %v), want (%q, %v, %v)", recorded, exists, reset, test.recorded, test.configFilesExist, test.resetRequired)
			}
		})
	}
}
