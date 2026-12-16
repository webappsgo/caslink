//go:build linux

package svcmgr

func ensureRuntimeServiceUser(dataDir string) error {
	return ensureServiceUserAt(dataDir)
}
