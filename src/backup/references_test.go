package backup

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDependentIncrementals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
		suffix   string
	}{
		{name: "unencrypted", suffix: ".tar.gz"},
		{name: "encrypted", password: "backup-passphrase", suffix: ".tar.gz.enc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configDir, dataDir, backupDir := setupDirs(t)
			baseName := "caslink_backup_2026-01-01" + tc.suffix
			options := Options{Password: tc.password, DiskThreshold: 100}
			if err := RunBackup(configDir, dataDir, backupDir, filepath.Join(backupDir, baseName), options); err != nil {
				t.Fatalf("create base backup: %v", err)
			}
			if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {changed: true}\n"), 0o640); err != nil {
				t.Fatal(err)
			}
			if err := RunHourlyBackup(configDir, dataDir, backupDir, options); err != nil {
				t.Fatalf("create hourly incremental: %v", err)
			}
			if err := RunDailyBackup(configDir, dataDir, backupDir, options); err != nil {
				t.Fatalf("create incremental and next full: %v", err)
			}
			dependents, err := DependentIncrementals(backupDir, baseName)
			if err != nil {
				t.Fatalf("find dependent incrementals: %v", err)
			}
			if !reflect.DeepEqual(dependents, []string{"caslink-daily" + tc.suffix, "caslink-hourly" + tc.suffix}) {
				t.Fatalf("dependent incrementals = %v", dependents)
			}
			if _, err := DependentIncrementals(backupDir, "../outside.tar.gz"); err == nil {
				t.Fatal("unsafe base name was accepted")
			}
		})
	}
}
