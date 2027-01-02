//go:build linux

package svcmgr

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDetectInitSystem_ReturnsKnownValue asserts detectInitSystem() always
// resolves to one of the recognized init systems or "unknown" — the
// actual value depends on the host, which we do not control in CI/Docker,
// so we only assert the return stays within the documented enum.
func TestDetectInitSystem_ReturnsKnownValue(t *testing.T) {
	got := detectInitSystem()
	valid := map[string]bool{"systemd": true, "openrc": true, "runit": true, "s6": true, "sysvinit-update-rc.d": true, "sysvinit-chkconfig": true, "unknown": true}
	if !valid[got] {
		t.Errorf("detectInitSystem() = %q, want one of systemd/openrc/runit/sysvinit-update-rc.d/sysvinit-chkconfig/unknown", got)
	}
}

func TestS6ScriptsSuperviseForegroundServerAndLogs(t *testing.T) {
	if s6ServiceRun != "#!/bin/sh\nexec /usr/local/bin/caslink 2>&1\n" {
		t.Fatalf("s6 run script does not exec the foreground server: %q", s6ServiceRun)
	}
	if s6LogRun != "#!/bin/sh\nexec s6-log n10 s1000000 /var/log/webappsgo/caslink\n" {
		t.Fatalf("s6 log script has unexpected content: %q", s6LogRun)
	}
	for _, script := range []string{s6ServiceRun, s6LogRun} {
		command := exec.Command("sh", "-n")
		command.Stdin = strings.NewReader(script)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("s6 script failed shell syntax validation: %v: %s", err, output)
		}
	}
}

func TestS6ScanDirectoryReadsRunningScannerArgument(t *testing.T) {
	procRoot := t.TempDir()
	scanDir := filepath.Join(t.TempDir(), "service")
	processDir := filepath.Join(procRoot, "321")
	if err := os.Mkdir(processDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(processDir, "cmdline"), []byte("s6-svscan\x00"+scanDir+"\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldProcRoot, oldFallback := s6ProcRoot, s6FallbackScanDir
	s6ProcRoot, s6FallbackScanDir = procRoot, "/run/service"
	t.Cleanup(func() { s6ProcRoot, s6FallbackScanDir = oldProcRoot, oldFallback })
	if got := s6ScanDirectory(); got != scanDir {
		t.Fatalf("s6ScanDirectory() = %q, want %q", got, scanDir)
	}
	if err := os.Remove(filepath.Join(processDir, "cmdline")); err != nil {
		t.Fatal(err)
	}
	if got := s6ScanDirectory(); got != "/run/service" {
		t.Fatalf("s6ScanDirectory() fallback = %q, want /run/service", got)
	}
}

func TestSystemdUnitStartsPrivilegedForRuntimePrivilegeDrop(t *testing.T) {
	for _, required := range []string{
		"ExecStartPre=+/usr/bin/install -d -m 0755 /etc/webappsgo/caslink",
		"ExecStartPre=+/usr/bin/install -d -o caslink -g caslink -m 0755 /var/run/webappsgo/caslink",
		"ProtectSystem=true",
		"ReadWritePaths=-/etc/webappsgo/caslink",
		"ReadWritePaths=-/var/lib/webappsgo/caslink",
		"ReadWritePaths=-/var/cache/webappsgo/caslink",
		"ReadWritePaths=-/var/log/webappsgo/caslink",
		"ReadWritePaths=-/var/run/webappsgo/caslink",
		"ReadWritePaths=-/mnt/Backups/webappsgo/caslink",
		"ReadWritePaths=-/usr/local/bin",
	} {
		if !strings.Contains(systemdUnit, required) {
			t.Errorf("systemd unit is missing %q", required)
		}
	}
	if strings.Contains(systemdUnit, "install -d -m 0755 /etc/webappsgo/caslink /var/lib/webappsgo/caslink /var/cache/webappsgo/caslink /var/log/webappsgo/caslink /var/run/webappsgo/caslink") {
		t.Fatal("PID directory must be owned by the caslink service account")
	}
	if strings.Contains(systemdUnit, "User=") || strings.Contains(systemdUnit, "Group=") {
		t.Fatal("systemd unit drops privileges before binary initialization")
	}
}

func TestServiceTemplatesSetResolvedDataDirectoryAsHome(t *testing.T) {
	dataDir := `/srv/caslink data/owner's files`
	systemd := systemdUnitFor(dataDir)
	if !strings.Contains(systemd, `Environment="HOME=/srv/caslink data/owner's files"`) {
		t.Fatalf("systemd unit does not set the resolved data directory as HOME: %s", systemd)
	}
	openrc := openRCServiceFor(dataDir)
	if !strings.Contains(openrc, `export HOME='/srv/caslink data/owner'\''s files'`) {
		t.Fatalf("OpenRC script does not safely set the resolved data directory as HOME: %s", openrc)
	}
}

func TestOpenRCServiceBackgroundsWithSeparateSupervisorPID(t *testing.T) {
	for _, required := range []string{
		"#!/sbin/openrc-run",
		"command=\"/usr/local/bin/caslink\"",
		"pidfile=\"/var/run/webappsgo-caslink.pid\"",
		"command_background=true",
		"checkpath -d -m 0755 -o caslink:caslink /var/run/webappsgo/caslink",
		"checkpath -d -m 0755 -o caslink:caslink /var/log/webappsgo/caslink",
	} {
		if !strings.Contains(openRCService, required) {
			t.Errorf("OpenRC script is missing %q", required)
		}
	}
	if strings.Contains(openRCService, "pidfile=\"/var/run/webappsgo/caslink/caslink.pid\"") {
		t.Fatal("OpenRC supervisor must use a separate PID file from the server")
	}
}

func TestSysVInitServiceUsesSeparateSupervisorPID(t *testing.T) {
	for _, required := range []string{
		"#!/bin/sh",
		"DAEMON=/usr/local/bin/caslink",
		"DAEMON_USER=caslink",
		"PIDFILE=/var/run/webappsgo-caslink.pid",
		"start-stop-daemon --start --quiet --background --make-pidfile",
		"start-stop-daemon --stop --quiet --pidfile \"$PIDFILE\" --retry 30",
	} {
		if !strings.Contains(sysVInitService, required) {
			t.Errorf("SysVinit script is missing %q", required)
		}
	}
	if strings.Contains(sysVInitService, "PIDFILE=/var/run/webappsgo/caslink/caslink.pid") {
		t.Fatal("SysVinit supervisor must use a separate PID file from the server")
	}
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(sysVInitService)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("SysVinit script failed shell syntax validation: %v: %s", err, output)
	}
}

func TestRunitScriptsUseSupervisedForegroundServerAndLogs(t *testing.T) {
	if runitServiceRun != "#!/bin/sh\nexec /usr/local/bin/caslink 2>&1\n" {
		t.Fatalf("runit run script does not exec the foreground server: %q", runitServiceRun)
	}
	if runitLogRun != "#!/bin/sh\nexec svlogd -tt /var/log/webappsgo/caslink\n" {
		t.Fatalf("runit log script does not write to the project log directory: %q", runitLogRun)
	}
	for _, script := range []string{runitServiceRun, runitLogRun} {
		cmd := exec.Command("sh", "-n")
		cmd.Stdin = strings.NewReader(script)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("runit script failed shell syntax validation: %v: %s", err, output)
		}
	}
}

func TestWriteExecutableRepairsPermissionsOnExistingFiles(t *testing.T) {
	path := t.TempDir() + "/service"
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeExecutable(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("service script mode = %04o, want 0755", got)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "new" {
		t.Fatalf("service script content = %q, want %q", content, "new")
	}
}

// TestCheckStatus_NonexistentServiceIsUnknown proves checkStatus never
// fabricates a status for a service that cannot exist: on every init-system
// branch, querying a bogus unit either errors (falls through to "unknown")
// or the branch itself isn't taken (falls through to "unknown"). This holds
// regardless of what init system the CI/Docker container actually has, so
// it's safe to assert unconditionally without mutating any real service.
func TestCheckStatus_NonexistentServiceIsUnknown(t *testing.T) {
	got := checkStatus("caslink-test-definitely-nonexistent-svc-zzz")
	if got != "unknown" {
		t.Errorf("checkStatus(bogus) = %q, want %q", got, "unknown")
	}
}

// TestStartStopRestartDisableReload_NonexistentServiceErrors exercises the
// unexported per-verb helpers directly (white-box, same package) using a
// service name that cannot exist on any init system. Whether the host has
// systemd/openrc/runit/sysvinit or none at all, this always ends in an
// error: either "unsupported init system" (no init system found) or the
// real service manager rejecting an unknown unit. No real service is
// touched either way.
func TestStartStopRestartDisableReload_NonexistentServiceErrors(t *testing.T) {
	const bogus = "caslink-test-definitely-nonexistent-svc-zzz"

	if err := startSvc(bogus); err == nil {
		t.Error("startSvc(bogus) = nil error, want error")
	}
	if err := stopSvc(bogus); err == nil {
		t.Error("stopSvc(bogus) = nil error, want error")
	}
	if err := restartSvc(bogus); err == nil {
		t.Error("restartSvc(bogus) = nil error, want error")
	}
	if err := disable(bogus); err == nil {
		t.Error("disable(bogus) = nil error, want error")
	}
	if err := reloadSvc(bogus); err == nil {
		t.Error("reloadSvc(bogus) = nil error, want error")
	}
}

// TestUninstall_AbortsOnDeclinedConfirmation feeds "n" to the interactive
// [y/N] prompt via a redirected stdin pipe and verifies uninstall() returns
// immediately without touching any directory, PID file, or service state —
// the only uninstall() path safe to exercise without root/a real init
// system. The "y" (destructive) path is intentionally never tested here: it
// would delete real directories, remove a systemd unit, and require root.
func TestUninstall_AbortsOnDeclinedConfirmation(t *testing.T) {
	dir := t.TempDir()
	marker := dir + "/should-not-be-removed"
	if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
		t.Fatalf("seed marker file: %v", err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	origStdin := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = origStdin }()

	go func() {
		_, _ = w.Write([]byte("n\n"))
		_ = w.Close()
	}()

	// Also capture and discard stdout so the prompt text doesn't pollute
	// test output.
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	origStdout := os.Stdout
	os.Stdout = outW
	defer func() { os.Stdout = origStdout }()

	m := &Manager{ServiceName: "caslink-test-definitely-nonexistent-svc-zzz"}
	uerr := m.Uninstall(dir, "", "", "", "", "")
	_ = outW.Close()
	buf := make([]byte, 4096)
	n, _ := outR.Read(buf)
	out := string(buf[:n])

	if uerr != nil {
		t.Errorf("Uninstall() with declined confirmation = %v, want nil", uerr)
	}
	if !strings.Contains(out, "Aborted") {
		t.Errorf("Uninstall() output = %q, want it to contain %q", out, "Aborted")
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Errorf("marker file was removed despite declined confirmation: %v", statErr)
	}
}

func TestSystemdUserServiceUsesUserUnitPathAndBinary(t *testing.T) {
	configHome := filepath.Join(t.TempDir(), "config")
	t.Setenv("XDG_CONFIG_HOME", configHome)
	unitPath := userSystemdUnitPath("caslink")
	if want := filepath.Join(configHome, "systemd", "user", "caslink.service"); unitPath != want {
		t.Fatalf("userSystemdUnitPath() = %q, want %q", unitPath, want)
	}
	unit := systemdUserUnitFor(&Manager{BinaryPath: `/home/user/bin/caslink beta`})
	for _, required := range []string{
		`ExecStart="/home/user/bin/caslink beta"`,
		"WantedBy=default.target",
		"Restart=on-failure",
	} {
		if !strings.Contains(unit, required) {
			t.Errorf("user systemd unit is missing %q", required)
		}
	}
}
