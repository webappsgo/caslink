package config

import (
	"fmt"
	"sync"
	"testing"
)

func TestRuntimeEncryptionKeySnapshotPublishesKeyAndVersionTogether(t *testing.T) {
	security := SecurityConfig{EncryptionKey: "initial", EncryptionKeyVersion: 1}
	security.InitializeRuntimeEncryptionKey()
	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		for version := 2; version < 1000; version++ {
			security.SetRuntimeEncryptionKey(fmt.Sprintf("key-%d", version), version)
		}
	}()
	go func() {
		defer wait.Done()
		for range 1000 {
			key, version := security.RuntimeEncryptionKeySnapshot()
			if key == "initial" && version == 1 {
				continue
			}
			if key != fmt.Sprintf("key-%d", version) {
				t.Errorf("runtime key snapshot = (%q, %d), want matching key and version", key, version)
				return
			}
		}
	}()
	wait.Wait()
}
