// Package svcmgr implements cross-platform service management for caslink.
package svcmgr

import (
	"fmt"
	"os"

	"github.com/webappsgo/caslink/src/common/i18n"
)

// Manager handles service install/uninstall/start/stop/restart/reload.
type Manager struct {
	BinaryPath  string
	ServiceName string
	DisplayName string
	Description string
	DataDir     string
}

type helpStatus struct {
	installed bool
	state     string
	autoStart string
	pid       string
}

// New returns a Manager configured for caslink.
func New() *Manager {
	exe, _ := os.Executable()
	return &Manager{
		BinaryPath:  exe,
		ServiceName: "caslink",
		DisplayName: "Caslink URL Shortener",
		Description: "Self-hosted URL shortener service",
	}
}

// Status returns a human-readable service status string.
func (m *Manager) Status() string {
	return checkStatus(m.ServiceName)
}

// Install installs, enables, and starts the service.
func (m *Manager) Install() error {
	return install(m)
}

// Uninstall stops, disables, and removes the service and all data.
func (m *Manager) Uninstall(configDir, dataDir, cacheDir, logDir, backupDir, pidFile string) error {
	return uninstall(m, configDir, dataDir, cacheDir, logDir, backupDir, pidFile)
}

// Disable stops and disables the service without removing data.
func (m *Manager) Disable() error {
	return disable(m.ServiceName)
}

// Start starts the service.
func (m *Manager) Start() error {
	return startSvc(m.ServiceName)
}

// Stop stops the service.
func (m *Manager) Stop() error {
	return stopSvc(m.ServiceName)
}

// Restart restarts the service.
func (m *Manager) Restart() error {
	return restartSvc(m.ServiceName)
}

// HasUserService reports whether this user's service manager has an installed
// service entry that can be restarted for an update handoff.
func (m *Manager) HasUserService() bool {
	return hasUserService(m.ServiceName)
}

// Reload sends a reload signal to the service.
func (m *Manager) Reload() error {
	return reloadSvc(m.ServiceName)
}

// PrintHelp prints the --service --help text.
func (m *Manager) PrintHelp() {
	lang := i18n.DefaultLanguage()
	tr := func(key string) string { return i18n.T(lang, "cli.service."+key) }
	status := serviceHelpStatusFor(m.ServiceName)
	fmt.Printf("%s:\n\n", tr("management"))
	fmt.Printf("start                                 - %s\n", tr("start"))
	fmt.Printf("stop                                  - %s\n", tr("stop"))
	fmt.Printf("restart                               - %s\n", tr("restart"))
	fmt.Printf("reload                                - %s\n", tr("reload"))
	fmt.Printf("--install                              - %s\n", tr("install"))
	fmt.Printf("--disable                              - %s\n", tr("disable"))
	fmt.Printf("--uninstall                            - %s\n", tr("uninstall"))
	fmt.Printf("--help                                 - %s\n\n", tr("help"))
	fmt.Printf("%s:\n", tr("current_status"))
	if status.installed {
		fmt.Printf("  %s:    %s\n", tr("service"), tr("installed"))
	} else {
		fmt.Printf("  %s:    %s\n", tr("service"), tr("not_installed"))
	}
	fmt.Printf("  %s:      %s\n", tr("state"), tr(status.state))
	fmt.Printf("  %s: %s\n", tr("auto_start"), tr(status.autoStart))
	fmt.Printf("  %s:        %s\n\n", tr("pid"), status.pid)
	fmt.Printf("%s\n", tr("exit_codes"))
	fmt.Printf("69  %s     77  %s\n", tr("manager_unavailable"), tr("permission_denied"))
}
