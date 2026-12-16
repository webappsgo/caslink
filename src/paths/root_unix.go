//go:build !windows

package paths

func isWindowsElevated() bool { return false }
