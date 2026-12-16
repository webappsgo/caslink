//go:build !windows

package app

import (
	"errors"
	"os"
	"syscall"
)

func openPrivateTokenFile(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open operator token file")
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, errors.New("could not inspect operator token file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || uint32(os.Getuid()) != stat.Uid {
		_ = file.Close()
		return nil, errors.New("operator token file must be a regular file owned by the caller with mode 0600")
	}
	return file, nil
}
