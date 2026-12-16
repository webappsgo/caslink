//go:build freebsd || openbsd || netbsd

package svcmgr

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRCDScriptSupervisesServerAndPreparesRuntimePaths(t *testing.T) {
	for _, required := range []string{
		`pidfile="/var/run/webappsgo-caslink.pid"`,
		`command="/usr/sbin/daemon"`,
		`command_args="-P ${pidfile} -r -f /usr/local/bin/caslink"`,
		`start_precmd="caslink_prestart"`,
		`install -d -m 0755 /var/run/webappsgo/caslink /var/log/webappsgo/caslink`,
	} {
		if !strings.Contains(rcdScript, required) {
			t.Errorf("rc.d script is missing %q", required)
		}
	}
	if strings.Contains(rcdScript, `pidfile="/var/run/webappsgo/caslink/caslink.pid"`) {
		t.Fatal("supervisor PID file must not collide with the server PID file")
	}
	command := exec.Command("sh", "-n")
	command.Stdin = strings.NewReader(rcdScript)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("rc.d script failed shell syntax validation: %v: %s", err, output)
	}
}
