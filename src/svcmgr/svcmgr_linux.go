//go:build linux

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

var systemdRuntimePath = "/run/systemd/system"
var runitServiceDir = "/var/service"
var s6ServiceRoot = "/etc/s6/sv"
var s6FallbackScanDir = "/run/service"
var s6ProcRoot = "/proc"

func detectInitSystem() string {
	if _, err := os.Stat(systemdRuntimePath); err == nil {
		if _, err := exec.LookPath("systemctl"); err == nil {
			if out, err := exec.Command("systemctl", "--version").Output(); err == nil && len(out) > 0 {
				return "systemd"
			}
		}
	}
	if _, err := os.Stat("/sbin/openrc-run"); err == nil {
		if _, err := os.Stat("/run/openrc"); err == nil {
			return "openrc"
		}
	}
	if _, err := exec.LookPath("sv"); err == nil {
		if info, err := os.Stat(runitServiceDir); err == nil && info.IsDir() {
			return "runit"
		}
	}
	if _, err := exec.LookPath("s6-svscan"); err == nil {
		return "s6"
	}
	if info, err := os.Stat("/etc/init.d"); err == nil && info.IsDir() {
		if _, err := exec.LookPath("update-rc.d"); err == nil {
			return "sysvinit-update-rc.d"
		}
		if _, err := exec.LookPath("chkconfig"); err == nil {
			return "sysvinit-chkconfig"
		}
	}
	return "unknown"
}

// RestartsAfterExit75 reports whether the detected Linux supervisor restarts
// services after the staged-update exit status.
func RestartsAfterExit75() bool {
	switch detectInitSystem() {
	case "systemd", "runit", "s6":
		return true
	default:
		return false
	}
}

func checkStatus(name string) string {
	switch detectInitSystem() {
	case "systemd":
		out, err := exec.Command("systemctl", "is-active", name).Output()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	case "openrc":
		out, err := exec.Command("rc-service", name, "status").Output()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	case "runit":
		out, err := exec.Command("sv", "status", runitServiceDir+"/"+name).Output()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	case "s6":
		scanDir := s6ScanDirectory()
		out, err := exec.Command("s6-svstat", filepath.Join(scanDir, name)).CombinedOutput()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	case "sysvinit-update-rc.d", "sysvinit-chkconfig":
		out, err := exec.Command("/etc/init.d/"+name, "status").CombinedOutput()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
	}
	return "unknown"
}

func writeExecutable(path string, content []byte) error {
	if err := os.WriteFile(path, content, 0755); err != nil {
		return err
	}
	return os.Chmod(path, 0755)
}

// systemdUnit is the service unit written by --service --install.
// The binary starts with the privileges needed for initialization and drops
// to the caslink system account after directories and listeners are ready.
const systemdUnit = `[Unit]
Description=Caslink URL Shortener
Documentation=https://caslink.casapps.us
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/caslink
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
ProtectSystem=true
ProtectHome=yes
PrivateTmp=yes
ExecStartPre=+/usr/bin/install -d -m 0755 /etc/webappsgo/caslink /var/lib/webappsgo/caslink /var/cache/webappsgo/caslink /var/log/webappsgo/caslink /mnt/Backups/webappsgo/caslink
ExecStartPre=+/usr/bin/install -d -o caslink -g caslink -m 0755 /var/run/webappsgo/caslink
ReadWritePaths=-/etc/webappsgo/caslink
ReadWritePaths=-/var/lib/webappsgo/caslink
ReadWritePaths=-/var/cache/webappsgo/caslink
ReadWritePaths=-/var/log/webappsgo/caslink
ReadWritePaths=-/var/run/webappsgo/caslink
ReadWritePaths=-/mnt/Backups/webappsgo/caslink
ReadWritePaths=-/usr/local/bin

[Install]
WantedBy=multi-user.target
`

const openRCService = `#!/sbin/openrc-run
name="caslink"
description="Caslink URL Shortener"
command="/usr/local/bin/caslink"
command_args=""
pidfile="/var/run/webappsgo-caslink.pid"
command_background=true
output_log="/var/log/webappsgo/caslink/server.log"
error_log="/var/log/webappsgo/caslink/error.log"

depend() {
    need net
    after firewall
    use dns logger
}

start_pre() {
    checkpath -d -m 0755 /var/run/webappsgo
    checkpath -d -m 0755 /var/log/webappsgo
    checkpath -d -m 0755 -o caslink:caslink /var/run/webappsgo/caslink
    checkpath -d -m 0755 -o caslink:caslink /var/log/webappsgo/caslink
}
`

const sysVInitService = `#!/bin/sh
### BEGIN INIT INFO
# Provides:          caslink
# Required-Start:    $network $remote_fs $syslog
# Required-Stop:     $network $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Caslink URL Shortener
# Description:       Caslink URL Shortener daemon
### END INIT INFO

NAME=caslink
DAEMON=/usr/local/bin/caslink
DAEMON_USER=caslink
PIDFILE=/var/run/webappsgo-caslink.pid
LOGFILE=/var/log/webappsgo/caslink/server.log

case "$1" in
    start)
        echo "Starting $NAME..."
        mkdir -p "$(dirname "$LOGFILE")"
        chown -R "$DAEMON_USER:$DAEMON_USER" "$(dirname "$LOGFILE")"
        start-stop-daemon --start --quiet --background --make-pidfile \
            --pidfile "$PIDFILE" --exec "$DAEMON" --no-close >> "$LOGFILE" 2>&1
        ;;
    stop)
        echo "Stopping $NAME..."
        start-stop-daemon --stop --quiet --pidfile "$PIDFILE" --retry 30
        rm -f "$PIDFILE"
        ;;
    restart)
        "$0" stop
        sleep 1
        "$0" start
        ;;
    status)
        if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
            echo "$NAME is running (pid $(cat "$PIDFILE"))"
            exit 0
        fi
        echo "$NAME is stopped"
        exit 3
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}" >&2
        exit 2
        ;;
esac
exit 0
`

const runitServiceRun = `#!/bin/sh
exec /usr/local/bin/caslink 2>&1
`

const runitLogRun = `#!/bin/sh
exec svlogd -tt /var/log/webappsgo/caslink
`

const s6ServiceRun = `#!/bin/sh
exec /usr/local/bin/caslink 2>&1
`

const s6LogRun = `#!/bin/sh
exec s6-log n10 s1000000 /var/log/webappsgo/caslink
`

// s6ScanDirectory returns the running s6-svscan directory, with the AI.md
// specified default used when the process command line is unavailable.
func s6ScanDirectory() string {
	entries, err := os.ReadDir(s6ProcRoot)
	if err == nil {
		for _, entry := range entries {
			if _, err := strconv.Atoi(entry.Name()); err != nil {
				continue
			}
			cmdline, err := os.ReadFile(filepath.Join(s6ProcRoot, entry.Name(), "cmdline"))
			if err != nil || len(cmdline) == 0 {
				continue
			}
			args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
			if len(args) == 0 || filepath.Base(args[0]) != "s6-svscan" {
				continue
			}
			if len(args) > 1 && args[1] != "" {
				return args[1]
			}
			return s6FallbackScanDir
		}
	}
	return s6FallbackScanDir
}

// idAvailability reports whether the given numeric id is already claimed as a
// UID and/or as a GID on this system. It is a function value so tests can
// substitute a fake in place of the real /etc/passwd and /etc/group lookups.
type idAvailability func(id int) (uidTaken, gidTaken bool)

// systemIDAvailability is the production idAvailability: it consults the OS
// user and group databases via os/user (which reads /etc/passwd and
// /etc/group, plus NSS). A successful lookup means the id is in use.
func systemIDAvailability(id int) (bool, bool) {
	s := strconv.Itoa(id)
	uidTaken := false
	if _, err := user.LookupId(s); err == nil {
		uidTaken = true
	}
	gidTaken := false
	if _, err := user.LookupGroupId(s); err == nil {
		gidTaken = true
	}
	return uidTaken, gidTaken
}

// findAvailableSystemID scans the safe range top-down and returns the first id
// that is (a) not reserved and (b) unused as both a UID and a GID, so the
// caslink user and group can share the same numeric id (AI.md PART 24 requires
// UID == GID). It returns an error when the whole range is exhausted.
func findAvailableSystemID(avail idAvailability) (int, error) {
	for id := safeIDTop; id >= safeIDBottom; id-- {
		if reservedIDs[id] {
			continue
		}
		uidTaken, gidTaken := avail(id)
		if uidTaken || gidTaken {
			continue
		}
		return id, nil
	}
	return 0, fmt.Errorf("no available UID/GID in safe range %d-%d", safeIDBottom, safeIDTop)
}

// ensureServiceUser creates the caslink system user and group if they do not
// exist, per AI.md PART 24: a matching UID == GID allocated from the safe range
// (skipping reserved and in-use ids), nologin shell, and the config dir as
// home. Requires root. Called by install() before writing the unit file.
func ensureServiceUser() error {
	return ensureServiceUserAt("/var/lib/webappsgo/caslink")
}

func ensureServiceUserAt(dataDir string) error {
	if err := exec.Command("id", "caslink").Run(); err == nil {
		return nil // user already exists
	}

	id, err := findAvailableSystemID(systemIDAvailability)
	if err != nil {
		return fmt.Errorf("allocate caslink uid/gid: %w", err)
	}
	ids := strconv.Itoa(id)

	_, groupErr := user.LookupGroup("caslink")
	gidArg, err := createServiceGroup(ids, groupErr == nil)
	if err != nil {
		return err
	}
	if err := createServiceAccount(ids, gidArg, dataDir); err != nil {
		return err
	}
	return nil
}

func createServiceGroup(id string, exists bool) (string, error) {
	if exists {
		return "caslink", nil
	}
	if _, err := exec.LookPath("groupadd"); err == nil {
		if err := exec.Command("groupadd", "--system", "--gid", id, "caslink").Run(); err != nil {
			return "", fmt.Errorf("groupadd caslink (gid %s): %w", id, err)
		}
		return id, nil
	}
	if _, err := exec.LookPath("addgroup"); err == nil {
		if err := exec.Command("addgroup", "-S", "-g", id, "caslink").Run(); err != nil {
			return "", fmt.Errorf("addgroup caslink (gid %s): %w", id, err)
		}
		return "caslink", nil
	}
	return "", fmt.Errorf("create caslink group: neither groupadd nor addgroup is available")
}

func createServiceAccount(id, group, dataDir string) error {
	if _, err := exec.LookPath("useradd"); err == nil {
		if err := exec.Command("useradd", "--system", "--uid", id, "--gid", group, "--home-dir", dataDir, "--no-create-home", "--shell", "/sbin/nologin", "--comment", "caslink service account", "caslink").Run(); err != nil {
			return fmt.Errorf("useradd caslink (uid %s): %w", id, err)
		}
		return nil
	}
	if _, err := exec.LookPath("adduser"); err == nil {
		if err := exec.Command("adduser", "-S", "-D", "-H", "-u", id, "-G", "caslink", "-h", dataDir, "-s", "/sbin/nologin", "-g", "caslink service account", "caslink").Run(); err != nil {
			return fmt.Errorf("adduser caslink (uid %s): %w", id, err)
		}
		return nil
	}
	return fmt.Errorf("create caslink user: neither useradd nor adduser is available")
}

// escalateIfNeeded re-executes the binary as root when not already root.
// Returns nil and continues when already root. Escalators are tried in the
// AI.md PART 24 Linux order: sudo → su → pkexec → doas.
func escalateIfNeeded() error {
	if os.Getuid() == 0 {
		return nil
	}
	// sudo, pkexec and doas all take the command and its args directly.
	// su is different: it needs `su root -c "<command>"`, so it is handled
	// separately below.
	for _, escalator := range []string{"sudo", "su", "pkexec", "doas"} {
		path, err := exec.LookPath(escalator)
		if err != nil {
			continue
		}
		var cmd *exec.Cmd
		if escalator == "su" {
			cmd = exec.Command(path, "root", "-c", suCommandLine())
		} else {
			args := append([]string{"/proc/self/exe"}, os.Args[1:]...)
			cmd = exec.Command(path, args...)
		}
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", escalator, err)
		}
		os.Exit(0)
	}
	return fmt.Errorf("root privileges required; install sudo, su, pkexec, or doas, or run as root")
}

// suCommandLine builds the shell command string passed to `su root -c`,
// re-executing this binary with the original arguments. Each argument is
// single-quoted so paths or values containing spaces survive the shell.
func suCommandLine() string {
	parts := make([]string, 0, len(os.Args))
	parts = append(parts, "/proc/self/exe")
	parts = append(parts, os.Args[1:]...)
	for i, p := range parts {
		parts[i] = "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
	}
	return strings.Join(parts, " ")
}

func install(m *Manager) error {
	switch detectInitSystem() {
	case "systemd":
		if err := escalateIfNeeded(); err != nil {
			return err
		}
		if err := ensureServiceUser(); err != nil {
			return fmt.Errorf("create service user: %w", err)
		}
		unitPath := "/etc/systemd/system/caslink.service"
		if err := os.WriteFile(unitPath, []byte(systemdUnit), 0644); err != nil {
			return fmt.Errorf("failed to write unit file: %w", err)
		}
		if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
			return fmt.Errorf("daemon-reload failed: %w", err)
		}
		if err := exec.Command("systemctl", "enable", "caslink").Run(); err != nil {
			return fmt.Errorf("enable failed: %w", err)
		}
		if err := exec.Command("systemctl", "start", "caslink").Run(); err != nil {
			return fmt.Errorf("start failed: %w", err)
		}
		fmt.Println("caslink service installed and started (systemd) — runtime drops to caslink")
		return nil
	case "openrc":
		if err := escalateIfNeeded(); err != nil {
			return err
		}
		if err := ensureServiceUser(); err != nil {
			return fmt.Errorf("create service user: %w", err)
		}
		servicePath := "/etc/init.d/caslink"
		if err := writeExecutable(servicePath, []byte(openRCService)); err != nil {
			return fmt.Errorf("failed to write OpenRC script: %w", err)
		}
		if err := exec.Command("rc-update", "add", "caslink", "default").Run(); err != nil {
			return fmt.Errorf("enable failed: %w", err)
		}
		if err := exec.Command("rc-service", "caslink", "start").Run(); err != nil {
			return fmt.Errorf("start failed: %w", err)
		}
		fmt.Println("caslink service installed and started (OpenRC) — runtime drops to caslink")
		return nil
	case "sysvinit-update-rc.d", "sysvinit-chkconfig":
		if err := escalateIfNeeded(); err != nil {
			return err
		}
		if err := ensureServiceUser(); err != nil {
			return fmt.Errorf("create service user: %w", err)
		}
		servicePath := "/etc/init.d/caslink"
		if err := writeExecutable(servicePath, []byte(sysVInitService)); err != nil {
			return fmt.Errorf("failed to write SysVinit script: %w", err)
		}
		if detectInitSystem() == "sysvinit-update-rc.d" {
			if err := exec.Command("update-rc.d", "caslink", "defaults").Run(); err != nil {
				return fmt.Errorf("enable failed: %w", err)
			}
		} else {
			if err := exec.Command("chkconfig", "--add", "caslink").Run(); err != nil {
				return fmt.Errorf("enable failed: %w", err)
			}
			if err := exec.Command("chkconfig", "caslink", "on").Run(); err != nil {
				return fmt.Errorf("enable failed: %w", err)
			}
		}
		if err := exec.Command(servicePath, "start").Run(); err != nil {
			return fmt.Errorf("start failed: %w", err)
		}
		fmt.Println("caslink service installed and started (SysVinit) — runtime drops to caslink")
		return nil
	case "runit":
		if err := escalateIfNeeded(); err != nil {
			return err
		}
		if err := ensureServiceUser(); err != nil {
			return fmt.Errorf("create service user: %w", err)
		}
		serviceDir := "/etc/sv/caslink"
		if err := os.MkdirAll(serviceDir+"/log", 0755); err != nil {
			return fmt.Errorf("create runit service directory: %w", err)
		}
		if err := writeExecutable(serviceDir+"/run", []byte(runitServiceRun)); err != nil {
			return fmt.Errorf("write runit run script: %w", err)
		}
		if err := writeExecutable(serviceDir+"/log/run", []byte(runitLogRun)); err != nil {
			return fmt.Errorf("write runit log script: %w", err)
		}
		linkPath := runitServiceDir + "/caslink"
		if err := os.Symlink(serviceDir, linkPath); err != nil {
			if !os.IsExist(err) {
				return fmt.Errorf("enable runit service: %w", err)
			}
			target, readErr := os.Readlink(linkPath)
			if readErr != nil || target != serviceDir {
				return fmt.Errorf("enable runit service: existing service path does not point to %s", serviceDir)
			}
		}
		if err := exec.Command("sv", "up", linkPath).Run(); err != nil {
			return fmt.Errorf("start failed: %w", err)
		}
		fmt.Println("caslink service installed and started (runit) — runtime drops to caslink")
		return nil
	case "s6":
		if err := escalateIfNeeded(); err != nil {
			return err
		}
		if err := ensureServiceUser(); err != nil {
			return fmt.Errorf("create service user: %w", err)
		}
		serviceDir := filepath.Join(s6ServiceRoot, "caslink")
		if err := os.MkdirAll(filepath.Join(serviceDir, "log"), 0755); err != nil {
			return fmt.Errorf("create s6 service directory: %w", err)
		}
		if err := writeExecutable(filepath.Join(serviceDir, "run"), []byte(s6ServiceRun)); err != nil {
			return fmt.Errorf("write s6 run script: %w", err)
		}
		if err := writeExecutable(filepath.Join(serviceDir, "log", "run"), []byte(s6LogRun)); err != nil {
			return fmt.Errorf("write s6 log script: %w", err)
		}
		scanDir := s6ScanDirectory()
		if err := os.MkdirAll(scanDir, 0755); err != nil {
			return fmt.Errorf("prepare s6 scan directory: %w", err)
		}
		linkPath := filepath.Join(scanDir, "caslink")
		if err := os.Symlink(serviceDir, linkPath); err != nil {
			if !os.IsExist(err) {
				return fmt.Errorf("enable s6 service: %w", err)
			}
			target, readErr := os.Readlink(linkPath)
			if readErr != nil || target != serviceDir {
				return fmt.Errorf("enable s6 service: existing service path does not point to %s", serviceDir)
			}
		}
		if err := exec.Command("s6-svscanctl", "-a", scanDir).Run(); err != nil {
			return fmt.Errorf("reload s6 scan directory: %w", err)
		}
		if err := exec.Command("s6-svc", "-u", linkPath).Run(); err != nil {
			return fmt.Errorf("start failed: %w", err)
		}
		fmt.Println("caslink service installed and started (s6) — runtime drops to caslink")
		return nil
	default:
		return fmt.Errorf("unsupported init system: %s", detectInitSystem())
	}
}

func uninstall(m *Manager, configDir, dataDir, cacheDir, logDir, backupDir, pidFile string) error {
	fmt.Print("This will delete ALL data, configs, and the system service. Continue? [y/N] ")
	var answer string
	_, _ = fmt.Scanln(&answer)
	if answer != "y" && answer != "Y" {
		fmt.Println("Aborted.")
		return nil
	}

	_ = stopSvc(m.ServiceName)
	_ = disable(m.ServiceName)

	switch detectInitSystem() {
	case "systemd":
		_ = os.Remove("/etc/systemd/system/caslink.service")
		_ = exec.Command("systemctl", "daemon-reload").Run()
	case "openrc":
		_ = os.Remove("/etc/init.d/caslink")
	case "sysvinit-update-rc.d":
		_ = exec.Command("update-rc.d", "-f", "caslink", "remove").Run()
		_ = os.Remove("/etc/init.d/caslink")
	case "sysvinit-chkconfig":
		_ = exec.Command("chkconfig", "--del", "caslink").Run()
		_ = os.Remove("/etc/init.d/caslink")
	case "runit":
		_ = os.Remove(runitServiceDir + "/caslink")
		_ = os.RemoveAll("/etc/sv/caslink")
	case "s6":
		scanDir := s6ScanDirectory()
		_ = os.Remove(filepath.Join(scanDir, "caslink"))
		_ = exec.Command("s6-svscanctl", "-a", scanDir).Run()
		_ = os.RemoveAll(filepath.Join(s6ServiceRoot, "caslink"))
	}

	for _, dir := range []string{configDir, dataDir, cacheDir, logDir, backupDir} {
		if dir != "" {
			_ = os.RemoveAll(dir)
		}
	}
	if pidFile != "" {
		_ = os.Remove(pidFile)
	}

	exe := m.BinaryPath
	fmt.Printf("Service uninstalled. Delete binary manually: rm %s\n", exe)
	return nil
}

func disable(name string) error {
	switch detectInitSystem() {
	case "systemd":
		_ = exec.Command("systemctl", "stop", name).Run()
		return exec.Command("systemctl", "disable", name).Run()
	case "openrc":
		_ = exec.Command("rc-service", name, "stop").Run()
		return exec.Command("rc-update", "del", name, "default").Run()
	case "runit":
		if err := exec.Command("sv", "down", runitServiceDir+"/"+name).Run(); err != nil {
			return err
		}
		return os.Remove(runitServiceDir + "/" + name)
	case "s6":
		scanDir := s6ScanDirectory()
		linkPath := filepath.Join(scanDir, name)
		if err := exec.Command("s6-svc", "-d", linkPath).Run(); err != nil {
			return err
		}
		if err := os.Remove(linkPath); err != nil {
			return err
		}
		return exec.Command("s6-svscanctl", "-a", scanDir).Run()
	case "sysvinit-update-rc.d", "sysvinit-chkconfig":
		if err := exec.Command("/etc/init.d/"+name, "stop").Run(); err != nil {
			return err
		}
		if detectInitSystem() == "sysvinit-update-rc.d" {
			return exec.Command("update-rc.d", "-f", name, "remove").Run()
		}
		return exec.Command("chkconfig", "--del", name).Run()
	}
	return fmt.Errorf("unsupported init system: %s", detectInitSystem())
}

func startSvc(name string) error {
	switch detectInitSystem() {
	case "systemd":
		return exec.Command("systemctl", "start", name).Run()
	case "openrc":
		return exec.Command("rc-service", name, "start").Run()
	case "runit":
		return exec.Command("sv", "up", runitServiceDir+"/"+name).Run()
	case "s6":
		return exec.Command("s6-svc", "-u", filepath.Join(s6ScanDirectory(), name)).Run()
	case "sysvinit-update-rc.d", "sysvinit-chkconfig":
		return exec.Command("/etc/init.d/"+name, "start").Run()
	}
	return fmt.Errorf("unsupported init system: %s", detectInitSystem())
}

func stopSvc(name string) error {
	switch detectInitSystem() {
	case "systemd":
		return exec.Command("systemctl", "stop", name).Run()
	case "openrc":
		return exec.Command("rc-service", name, "stop").Run()
	case "runit":
		return exec.Command("sv", "down", runitServiceDir+"/"+name).Run()
	case "s6":
		return exec.Command("s6-svc", "-d", filepath.Join(s6ScanDirectory(), name)).Run()
	case "sysvinit-update-rc.d", "sysvinit-chkconfig":
		return exec.Command("/etc/init.d/"+name, "stop").Run()
	}
	return fmt.Errorf("unsupported init system: %s", detectInitSystem())
}

func restartSvc(name string) error {
	switch detectInitSystem() {
	case "systemd":
		return exec.Command("systemctl", "restart", name).Run()
	case "openrc":
		return exec.Command("rc-service", name, "restart").Run()
	case "runit":
		_ = exec.Command("sv", "down", runitServiceDir+"/"+name).Run()
		return exec.Command("sv", "up", runitServiceDir+"/"+name).Run()
	case "s6":
		return exec.Command("s6-svc", "-r", filepath.Join(s6ScanDirectory(), name)).Run()
	case "sysvinit-update-rc.d", "sysvinit-chkconfig":
		return exec.Command("/etc/init.d/"+name, "restart").Run()
	}
	return fmt.Errorf("unsupported init system: %s", detectInitSystem())
}

func reloadSvc(name string) error {
	switch detectInitSystem() {
	case "systemd":
		return exec.Command("systemctl", "reload", name).Run()
	case "openrc":
		return exec.Command("rc-service", name, "reload").Run()
	}
	return restartSvc(name)
}
