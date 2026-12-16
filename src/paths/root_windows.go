//go:build windows

package paths

import "golang.org/x/sys/windows"

func isWindowsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
