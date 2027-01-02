//go:build darwin

package svcmgr

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const plistName = "us.casapps.caslink"
const plistPath = "/Library/LaunchDaemons/" + plistName + ".plist"

// RestartsAfterExit75 reports the launchd KeepAlive policy used by this service.
func RestartsAfterExit75() bool { return true }

const launchdPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>us.casapps.caslink</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/caslink</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/webappsgo/caslink/stdout.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/webappsgo/caslink/stderr.log</string>
</dict>
</plist>
`

func checkStatus(name string) string {
	if useUserLaunchAgent(name) {
		out, err := exec.Command("launchctl", "print", userLaunchTarget(name)).Output()
		if err != nil {
			return "stopped"
		}
		if strings.Contains(string(out), "state = running") {
			return "running"
		}
		return "stopped"
	}
	out, err := exec.Command("launchctl", "list", plistName).Output()
	if err != nil {
		return "not installed"
	}
	if len(out) > 0 {
		return "running"
	}
	return "stopped"
}

func userLaunchAgentPath(name string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Library", "LaunchAgents", plistName+".plist")
}

func useUserLaunchAgent(name string) bool {
	path := userLaunchAgentPath(name)
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func hasUserService(name string) bool {
	return useUserLaunchAgent(name)
}

func userLaunchTarget(name string) string {
	return userLaunchDomain() + "/" + plistName
}

func userLaunchDomain() string {
	return "gui/" + strconv.Itoa(os.Getuid())
}

func serviceHelpStatusFor(name string) helpStatus {
	status := helpStatus{state: "stopped", autoStart: "disabled", pid: "not_running"}
	path := plistPath
	target := "system/" + plistName
	if useUserLaunchAgent(name) {
		path = userLaunchAgentPath(name)
		target = userLaunchTarget(name)
	}
	if _, err := os.Stat(path); err != nil {
		return status
	}
	status.installed = true
	domain := "system"
	if useUserLaunchAgent(name) {
		domain = userLaunchDomain()
	}
	if disabled, disableErr := exec.Command("launchctl", "print-disabled", domain).Output(); disableErr == nil && strings.Contains(string(disabled), plistName+" => true") {
		status.autoStart = "disabled"
	} else {
		status.autoStart = "enabled"
	}
	out, err := exec.Command("launchctl", "print", target).Output()
	if err != nil {
		return status
	}
	text := string(out)
	if strings.Contains(text, "state = running") {
		status.state = "running"
		status.pid = "unknown"
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 3 && fields[0] == "pid" && fields[1] == "=" && fields[2] != "0" {
				status.pid = fields[2]
				break
			}
		}
	}
	return status
}

func canEscalateDarwin() bool {
	if os.Geteuid() == 0 {
		return true
	}
	if path, err := exec.LookPath("sudo"); err == nil && exec.Command(path, "-n", "true").Run() == nil {
		return true
	}
	if current, err := user.Current(); err == nil {
		if groups, err := current.GroupIds(); err == nil {
			for _, groupID := range groups {
				group, lookupErr := user.LookupGroupId(groupID)
				if lookupErr == nil && group.Name == "admin" {
					return true
				}
			}
		}
	}
	_, scriptErr := exec.LookPath("osascript")
	manager, managerErr := exec.Command("launchctl", "managername").Output()
	return scriptErr == nil && managerErr == nil && strings.TrimSpace(string(manager)) == "Aqua"
}

func elevateDarwin() error {
	if os.Geteuid() == 0 {
		return nil
	}
	if !canEscalateDarwin() {
		return fmt.Errorf("privilege escalation is unavailable")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	args := append([]string{executable}, os.Args[1:]...)
	if sudo, lookErr := exec.LookPath("sudo"); lookErr == nil {
		cmd := exec.Command(sudo, args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if cmd.Run() == nil {
			os.Exit(0)
		}
	}
	osascript, lookErr := exec.LookPath("osascript")
	if lookErr != nil {
		return fmt.Errorf("no usable administrator prompt is available")
	}
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", `'"'"'`) + "'"
	}
	shellCommand := strings.Join(quoted, " ")
	appleScript := `do shell script "` + strings.ReplaceAll(strings.ReplaceAll(shellCommand, `\\`, `\\\\`), `"`, `\\"`) + `" with administrator privileges`
	if err := exec.Command(osascript, "-e", appleScript).Run(); err != nil {
		return fmt.Errorf("administrator prompt failed: %w", err)
	}
	os.Exit(0)
	return nil
}

func installUserLaunchAgent(m *Manager) error {
	path := userLaunchAgentPath(m.ServiceName)
	if path == "" {
		return fmt.Errorf("cannot determine the current user's home directory")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	logDir := filepath.Join(home, "Library", "Logs", "caslink")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create user launch-agent directory: %w", err)
	}
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return fmt.Errorf("create user service log directory: %w", err)
	}
	content := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>` + plistName + `</string>
<key>ProgramArguments</key><array><string>` + xmlEscape(m.BinaryPath) + `</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>` + xmlEscape(filepath.Join(logDir, "stdout.log")) + `</string>
<key>StandardErrorPath</key><string>` + xmlEscape(filepath.Join(logDir, "stderr.log")) + `</string>
</dict></plist>
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		return fmt.Errorf("write user launch agent: %w", err)
	}
	if err := exec.Command("launchctl", "enable", userLaunchTarget(m.ServiceName)).Run(); err != nil {
		return fmt.Errorf("enable user launch agent: %w", err)
	}
	if err := exec.Command("launchctl", "bootstrap", userLaunchDomain(), path).Run(); err != nil {
		return fmt.Errorf("bootstrap user launch agent: %w", err)
	}
	if err := exec.Command("launchctl", "kickstart", "-k", userLaunchTarget(m.ServiceName)).Run(); err != nil {
		return fmt.Errorf("start user launch agent: %w", err)
	}
	fmt.Println("caslink user service installed and started (launchd)")
	return nil
}

func xmlEscape(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(value)
}

func install(m *Manager) error {
	if os.Geteuid() != 0 && !canEscalateDarwin() {
		return installUserLaunchAgent(m)
	}
	if err := elevateDarwin(); err != nil {
		return err
	}
	if err := os.WriteFile(plistPath, []byte(launchdPlist), 0644); err != nil {
		return fmt.Errorf("failed to write plist: %w", err)
	}
	if err := exec.Command("launchctl", "load", plistPath).Run(); err != nil {
		return fmt.Errorf("launchctl load failed: %w", err)
	}
	fmt.Println("caslink service installed and started (launchd)")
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

	if useUserLaunchAgent(m.ServiceName) {
		_ = exec.Command("launchctl", "disable", userLaunchTarget(m.ServiceName)).Run()
		_ = exec.Command("launchctl", "bootout", userLaunchTarget(m.ServiceName)).Run()
		_ = os.Remove(userLaunchAgentPath(m.ServiceName))
	} else {
		_ = exec.Command("launchctl", "unload", plistPath).Run()
		_ = os.Remove(plistPath)
	}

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
	if useUserLaunchAgent(name) {
		_ = exec.Command("launchctl", "disable", userLaunchTarget(name)).Run()
		_ = exec.Command("launchctl", "bootout", userLaunchTarget(name)).Run()
		return nil
	}
	_ = exec.Command("launchctl", "unload", plistPath).Run()
	return nil
}

func startSvc(name string) error {
	if useUserLaunchAgent(name) {
		if err := exec.Command("launchctl", "enable", userLaunchTarget(name)).Run(); err != nil {
			return err
		}
		return exec.Command("launchctl", "bootstrap", userLaunchDomain(), userLaunchAgentPath(name)).Run()
	}
	return exec.Command("launchctl", "load", plistPath).Run()
}

func stopSvc(name string) error {
	if useUserLaunchAgent(name) {
		return exec.Command("launchctl", "bootout", userLaunchTarget(name)).Run()
	}
	return exec.Command("launchctl", "unload", plistPath).Run()
}

func restartSvc(name string) error {
	if useUserLaunchAgent(name) {
		_ = exec.Command("launchctl", "bootout", userLaunchTarget(name)).Run()
		return exec.Command("launchctl", "bootstrap", userLaunchDomain(), userLaunchAgentPath(name)).Run()
	}
	_ = exec.Command("launchctl", "unload", plistPath).Run()
	return exec.Command("launchctl", "load", plistPath).Run()
}

func reloadSvc(name string) error {
	if useUserLaunchAgent(name) {
		return exec.Command("launchctl", "kickstart", "-k", userLaunchTarget(name)).Run()
	}
	return exec.Command("launchctl", "kickstart", "-k", "system/"+plistName).Run()
}
