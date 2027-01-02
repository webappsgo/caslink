package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
)

func (s *Server) refreshRuntimeSecrets(ctx context.Context) (map[string]int64, error) {
	if s == nil || s.store == nil {
		return nil, errors.New("cluster secret refresh is unavailable")
	}
	s.runtimeSecretRefreshMu.Lock()
	defer s.runtimeSecretRefreshMu.Unlock()
	installationSecret, err := s.store.EnsureInstallationSecret()
	if err != nil {
		return nil, fmt.Errorf("read cluster installation secret: %w", err)
	}
	var installationVersion int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.ServerDB.QueryRowContext(queryCtx, `SELECT version FROM app_secrets WHERE name='installation_secret'`).Scan(&installationVersion)
	cancelQuery()
	if err != nil {
		return nil, fmt.Errorf("read cluster installation secret version: %w", err)
	}
	previousInstallationSecret, previousUntil, err := s.store.InstallationSecretGrace(ctx, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("read cluster installation-secret grace: %w", err)
	}
	loadedInstallationSecret, _, _ := s.installationSecretsSnapshot()
	if len(loadedInstallationSecret) != len(installationSecret) || subtle.ConstantTimeCompare(loadedInstallationSecret, installationSecret) != 1 {
		if s.pgpManager != nil {
			if err := s.pgpManager.RebaseInstallationSecret(installationSecret); err != nil {
				return nil, fmt.Errorf("rebase local security key after cluster installation-secret rotation: %w", err)
			}
		}
		s.setInstallationSecrets(installationSecret, previousInstallationSecret, previousUntil)
		if s.maintenancePages != nil {
			s.maintenancePages.SetInstallationSecret(installationSecret)
			s.maintenancePages.SetPreviousInstallationSecret(previousInstallationSecret, previousUntil)
		}
	} else {
		_, loadedPrevious, loadedUntil := s.installationSecretsSnapshot()
		if !equalSecret(loadedPrevious, previousInstallationSecret) || !loadedUntil.Equal(previousUntil) {
			s.setInstallationSecrets(installationSecret, previousInstallationSecret, previousUntil)
			if s.maintenancePages != nil {
				s.maintenancePages.SetPreviousInstallationSecret(previousInstallationSecret, previousUntil)
			}
		}
	}

	updated, err := config.LoadServerConfigFromDir(s.configDir)
	if err != nil {
		return nil, fmt.Errorf("load synchronized cluster secrets: %w", err)
	}
	nextKey, err := appcrypto.DecodeKey(updated.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return nil, fmt.Errorf("decode synchronized cluster encryption key: %w", err)
	}
	s.configReloadMu.Lock()
	currentKey, keyErr := appcrypto.DecodeKey(s.config.Server.Security.RuntimeEncryptionKey())
	s.configReloadMu.Unlock()
	if keyErr != nil {
		return nil, fmt.Errorf("decode loaded cluster encryption key: %w", keyErr)
	}
	if len(currentKey) != len(nextKey) || subtle.ConstantTimeCompare(currentKey, nextKey) != 1 {
		version := updated.Server.Security.EncryptionKeyVersion
		if s.userDataService != nil && s.dataDir != "" {
			if err := s.userDataService.ReencryptExports(ctx, currentKey, nextKey); err != nil {
				return nil, fmt.Errorf("re-encrypt local privacy exports after cluster key rotation: %w", err)
			}
		}
		if s.totpService != nil {
			if err := s.totpService.SetEncryptionKey(nextKey, version); err != nil {
				return nil, fmt.Errorf("refresh TOTP encryption key after cluster rotation: %w", err)
			}
		}
		if s.billingService != nil {
			if err := s.billingService.SetEncryptionKey(nextKey); err != nil {
				return nil, fmt.Errorf("refresh billing encryption key after cluster rotation: %w", err)
			}
		}
		if s.domainService != nil {
			if err := s.domainService.SetEncryptionKey(nextKey, version); err != nil {
				return nil, fmt.Errorf("refresh domain encryption key after cluster rotation: %w", err)
			}
		}
		if s.userDataService != nil && s.dataDir != "" {
			s.userDataService.ConfigureExportStorage(filepath.Join(s.dataDir, "privacy", "exports"), nextKey)
		}
		s.configReloadMu.Lock()
		s.config.Server.Security.EncryptionKey = updated.Server.Security.RuntimeEncryptionKey()
		s.config.Server.Security.EncryptionKeyVersion = version
		s.config.Server.Security.EncryptionKeyRotatedAt = updated.Server.Security.EncryptionKeyRotatedAt
		s.config.Server.Security.SetRuntimeEncryptionKey(updated.Server.Security.RuntimeEncryptionKey(), version)
		s.initialConfig.Server.Security.EncryptionKey = updated.Server.Security.RuntimeEncryptionKey()
		s.initialConfig.Server.Security.EncryptionKeyVersion = version
		s.initialConfig.Server.Security.EncryptionKeyRotatedAt = updated.Server.Security.EncryptionKeyRotatedAt
		if s.lastReloadConfig != nil {
			s.lastReloadConfig.Server.Security.EncryptionKey = updated.Server.Security.RuntimeEncryptionKey()
			s.lastReloadConfig.Server.Security.EncryptionKeyVersion = version
			s.lastReloadConfig.Server.Security.EncryptionKeyRotatedAt = updated.Server.Security.EncryptionKeyRotatedAt
			s.lastReloadConfig.Server.Security.SetRuntimeEncryptionKey(updated.Server.Security.RuntimeEncryptionKey(), version)
		}
		s.configReloadMu.Unlock()
	}

	return map[string]int64{
		"installation_secret": installationVersion,
		"encryption_key":      int64(updated.Server.Security.EncryptionKeyVersion),
	}, nil
}

func (s *Server) runRuntimeSecretRefresh(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.refreshRuntimeSecrets(ctx); err != nil {
				log.Printf("runtime secret refresh failed: %v", err)
			}
		}
	}
}

func equalSecret(left, right []byte) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare(left, right) == 1
}
