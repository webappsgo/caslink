//go:build !windows

package updater

import (
	"fmt"
	"os"
	"syscall"
)

func preserveBinaryOwner(candidatePath string, currentInfo os.FileInfo) error {
	stat, ok := currentInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("installed binary owner metadata is unavailable")
	}
	if stat.Uid == uint32(os.Getuid()) && stat.Gid == uint32(os.Getgid()) {
		return nil
	}
	if err := os.Chown(candidatePath, int(stat.Uid), int(stat.Gid)); err != nil {
		return err
	}
	return nil
}
