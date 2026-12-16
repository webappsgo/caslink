//go:build freebsd || openbsd || netbsd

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
	for id := safeIDTop; id >= safeIDBottom; id-- {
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
		if err := exec.Command("pw", "groupadd", "caslink", "-g", idText).Run(); err != nil {
			return fmt.Errorf("create caslink group: %w", err)
		}
		if err := exec.Command("pw", "useradd", "caslink", "-u", idText, "-g", "caslink", "-d", dataDir, "-s", "/usr/sbin/nologin", "-c", "caslink service account").Run(); err != nil {
			return fmt.Errorf("create caslink user: %w", err)
		}
		return nil
	}
	return fmt.Errorf("no available UID/GID in safe range %d-%d", safeIDBottom, safeIDTop)
}
