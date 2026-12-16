package config

import "sync"

type runtimeEncryptionKey struct {
	mu      sync.RWMutex
	encoded string
	version int
}

var runtimeEncryptionKeyInitMu sync.Mutex

// InitializeRuntimeEncryptionKey creates the synchronized key snapshot shared
// by config copies used by live request handlers.
func (s *SecurityConfig) InitializeRuntimeEncryptionKey() {
	if s == nil || s.runtimeKey != nil {
		return
	}
	runtimeEncryptionKeyInitMu.Lock()
	defer runtimeEncryptionKeyInitMu.Unlock()
	if s.runtimeKey == nil {
		s.runtimeKey = &runtimeEncryptionKey{encoded: s.EncryptionKey, version: s.EncryptionKeyVersion}
	}
}

// RuntimeEncryptionKey returns a synchronized snapshot of the active key.
func (s *SecurityConfig) RuntimeEncryptionKey() string {
	key, _ := s.RuntimeEncryptionKeySnapshot()
	return key
}

// RuntimeEncryptionKeyVersion returns the version paired with the active key.
func (s *SecurityConfig) RuntimeEncryptionKeyVersion() int {
	_, version := s.RuntimeEncryptionKeySnapshot()
	return version
}

// RuntimeEncryptionKeySnapshot returns the active key and version atomically.
func (s *SecurityConfig) RuntimeEncryptionKeySnapshot() (string, int) {
	if s == nil || s.runtimeKey == nil {
		if s == nil {
			return "", 0
		}
		return s.EncryptionKey, s.EncryptionKeyVersion
	}
	s.runtimeKey.mu.RLock()
	defer s.runtimeKey.mu.RUnlock()
	return s.runtimeKey.encoded, s.runtimeKey.version
}

// SetRuntimeEncryptionKey atomically publishes a newly active key and version.
func (s *SecurityConfig) SetRuntimeEncryptionKey(encoded string, version int) {
	if s == nil {
		return
	}
	s.InitializeRuntimeEncryptionKey()
	s.runtimeKey.mu.Lock()
	s.runtimeKey.encoded = encoded
	s.runtimeKey.version = version
	s.runtimeKey.mu.Unlock()
}
