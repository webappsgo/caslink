//go:build freebsd || openbsd || netbsd

package svcmgr

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const rcdPath = "/usr/local/etc/rc.d/caslink"

// RestartsAfterExit75 reports daemon(8)'s restart policy used by the rc.d service.
func RestartsAfterExit75() bool { return true }

func hasUserService(string) bool { return false }

const rcdScript = `#!/bin/sh

# PROVIDE: caslink
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="caslink"
rcvar="caslink_enable"
# daemon(8)'s PID is distinct from the server's own PID file.
pidfile="/var/run/webappsgo-caslink.pid"
command="/usr/sbin/daemon"
command_args="-P ${pidfile} -r -f /usr/local/bin/caslink"
start_precmd="caslink_prestart"

caslink_prestart()
{
    install -d -m 0755 /var/run/webappsgo/caslink /var/log/webappsgo/caslink
}

load_rc_config $name
run_rc_command "$1"
`

func checkStatus(name string) string {
	out, err := exec.Command("service", name, "status").Output()
	if err != nil {
		return "stopped"
	}
	if len(out) > 0 {
		return "running"
	}
	return "unknown"
}

func serviceHelpStatusFor(name string) helpStatus {
	status := helpStatus{state: "stopped", autoStart: "disabled", pid: "not_running"}
	if _, err := os.Stat(rcdPath); err != nil {
		return status
	}
	status.installed = true
	if output, err := exec.Command("service", name, "status").CombinedOutput(); err == nil {
		status.state = "running"
		status.pid = "unknown"
		for _, field := range strings.Fields(string(output)) {
			if strings.HasPrefix(field, "pid:") {
				status.pid = strings.TrimPrefix(field, "pid:")
			}
		}
	}
	if output, err := exec.Command("sysrc", "-n", name+"_enable").Output(); err == nil && strings.TrimSpace(string(output)) == "YES" {
		status.autoStart = "enabled"
	}
	return status
}

func install(m *Manager) error {
	if err := os.WriteFile(rcdPath, []byte(rcdScript), 0755); err != nil {
		return fmt.Errorf("failed to write rc.d script: %w", err)
	}
	if err := exec.Command("service", "caslink", "enable").Run(); err != nil {
		return fmt.Errorf("enable failed: %w", err)
	}
	if err := exec.Command("service", "caslink", "start").Run(); err != nil {
		return fmt.Errorf("start failed: %w", err)
	}
	fmt.Println("caslink service installed and started (rc.d)")
	return nil
}

func uninstall(m *Manager, configDir, dataDir, cacheDir, logDir, backupDir, pidFile string) error {
	fmt.Print("This will delete ALL data, configs, and the system service. Continue? [y/N] ")
	var answer string
	_, _ = fmt.Scanln(&answer)
	if answer != "y" && answer != "Y" {
		fmt.Println("Aborted.")
		return nil
	}

	_ = exec.Command("service", "caslink", "stop").Run()
	_ = exec.Command("service", "caslink", "disable").Run()
	_ = os.Remove(rcdPath)

	for _, dir := range []string{configDir, dataDir, cacheDir, logDir, backupDir} {
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
	}
	if pidFile != "" {
		_ = os.Remove(pidFile)
	}

	fmt.Printf("Service uninstalled. Delete binary manually: rm %s\n", m.BinaryPath)
	return nil
}

func disable(name string) error {
	_ = exec.Command("service", name, "stop").Run()
	return exec.Command("service", name, "disable").Run()
}

func startSvc(name string) error {
	return exec.Command("service", name, "start").Run()
}

func stopSvc(name string) error {
	return exec.Command("service", name, "stop").Run()
}

func restartSvc(name string) error {
	return exec.Command("service", name, "restart").Run()
}

func reloadSvc(name string) error {
	return exec.Command("service", name, "reload").Run()
}
