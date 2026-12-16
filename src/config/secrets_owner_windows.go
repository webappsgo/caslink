//go:build windows

package config

import "os"

func preservePrivateFileOwner(string, os.FileInfo) error { return nil }
