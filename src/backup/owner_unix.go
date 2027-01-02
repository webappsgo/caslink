//go:build !windows

package backup

import (
	"os"
	"strconv"
	"syscall"
)

func backupFileOwner(_ string, info os.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "unknown"
	}
	return strconv.FormatUint(uint64(stat.Uid), 10)
}

func backupCurrentUID() string {
	return strconv.Itoa(os.Getuid())
}
