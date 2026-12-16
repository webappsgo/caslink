//go:build darwin

package svcmgr

import (
	"fmt"
	"os/exec"
	"os/user"
	"strconv"
)

func ensureRuntimeServiceUser(dataDir string) error {
	if _, err := user.Lookup("caslink"); err == nil {
		return nil
	}
	for id := 399; id >= 200; id-- {
		if reservedIDs[id] {
			continue
		}
		idText := strconv.Itoa(id)
		if _, err := user.LookupId(idText); err == nil {
			continue
		}
		if _, err := user.LookupGroupId(idText); err == nil {
			continue
		}
		commands := [][]string{
			{".", "-create", "/Groups/caslink"},
			{".", "-create", "/Groups/caslink", "PrimaryGroupID", idText},
			{".", "-create", "/Groups/caslink", "RealName", "caslink service group"},
			{".", "-create", "/Users/caslink"},
			{".", "-create", "/Users/caslink", "UniqueID", idText},
			{".", "-create", "/Users/caslink", "PrimaryGroupID", idText},
			{".", "-create", "/Users/caslink", "NFSHomeDirectory", dataDir},
			{".", "-create", "/Users/caslink", "UserShell", "/usr/bin/false"},
			{".", "-create", "/Users/caslink", "RealName", "caslink service account"},
			{".", "-create", "/Users/caslink", "Password", "*"},
			{".", "-create", "/Users/caslink", "IsHidden", "1"},
		}
		for _, args := range commands {
			if err := exec.Command("dscl", args...).Run(); err != nil {
				return fmt.Errorf("create caslink macOS service account: %w", err)
			}
		}
		return nil
	}
	return fmt.Errorf("no available macOS UID/GID in safe range 200-399")
}
