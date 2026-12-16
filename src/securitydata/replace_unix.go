//go:build !windows

package securitydata

import "os"

func replaceFile(source, destination string) error {
	return os.Rename(source, destination)
}
