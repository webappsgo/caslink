package handler

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/caslink/src/config"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
	apktor "github.com/webappsgo/caslink/src/tor"
)

// AutodiscoverHandler returns the /api/autodiscover endpoint per AI.md PART 14.
// This endpoint is NOT versioned — clients need it BEFORE they know the API version.
// SECURITY: NEVER include admin_path, tokens, passwords, or internal IPs.
func AutodiscoverHandler(version string, cfg *config.ServerConfig, getTorManager func() *apktor.TorManager) http.HandlerFunc {
	return AutodiscoverHandlerWithI2P(version, cfg, getTorManager, nil)
}

func AutodiscoverHandlerWithI2P(version string, cfg *config.ServerConfig, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager) http.HandlerFunc {
	return AutodiscoverHandlerWithCLIVersions(version, cfg, getTorManager, getI2PManager, nil)
}

// AutodiscoverHandlerWithCLIVersions returns the canonical discovery document,
// including the currently verified server-provisioned CLI release catalog.
func AutodiscoverHandlerWithCLIVersions(version string, cfg *config.ServerConfig, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, getCLIVersions func() map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Resolve the public server URL from trusted request data and DOMAIN.
		scheme := config.RequestProto(r)
		fqdn := config.RequestAuthorityConfigured(r, cfg, cfg.Server.EffectivePortForProto(scheme))
		publicOrigins := make([]string, 0, 1+len(cfg.Server.Domains))
		overlayRequest := config.RequestOverlayHost(r) != ""
		if getTorManager != nil {
			if manager := getTorManager(); manager != nil && manager.IsRunning() && requestHostMatches(r, manager.OnionAddress()) {
				overlayRequest = true
			}
		}
		if getI2PManager != nil {
			if manager := getI2PManager(); manager != nil {
				status := manager.Status()
				if status.State == i2psvc.StateRunning && requestHostMatches(r, status.EepsiteAddress) {
					overlayRequest = true
				}
			}
		}
		addOrigin := func(authority string) {
			authority = strings.TrimSpace(authority)
			if authority == "" || strings.ContainsAny(authority, "/?#@") {
				return
			}
			parsed, err := url.Parse(scheme + "://" + authority)
			if err != nil || parsed.Hostname() == "" || !config.IsValidHost(parsed.Hostname(), cfg.Server.Mode == "development" || cfg.Server.Mode == "debug", "caslink") {
				return
			}
			origin := scheme + "://" + parsed.Host
			for _, existing := range publicOrigins {
				if existing == origin {
					return
				}
			}
			publicOrigins = append(publicOrigins, origin)
		}
		if fqdn != "" && !overlayRequest {
			addOrigin(fqdn)
			for _, domain := range cfg.Server.Domains {
				addOrigin(domain)
			}
			for _, host := range config.LearnedPublicHosts() {
				addOrigin(host)
			}
		}

		// Tor availability signal (opt-in: only include when running).
		torEnabled := false
		if getTorManager != nil {
			if tm := getTorManager(); tm != nil {
				torEnabled = tm.IsRunning()
			}
		}

		var onion any
		if torEnabled && cfg.Server.Tor.Expose {
			if tm := getTorManager(); tm != nil {
				if address := tm.OnionAddress(); address != "" {
					onion = address
				}
			}
		}
		var i2pAddress any
		if cfg.Server.I2P.Enabled && cfg.Server.I2P.Expose && getI2PManager != nil {
			if manager := getI2PManager(); manager != nil {
				status := manager.Status()
				if status.State == i2psvc.StateRunning && status.EepsiteAddress != "" {
					i2pAddress = status.EepsiteAddress
				}
			}
		}
		cliVersions := map[string]any{}
		if getCLIVersions != nil {
			cliVersions = getCLIVersions()
		}
		agentVersions := map[string]any{}
		resp := map[string]any{
			"name":              "caslink",
			"version":           version,
			"api":               map[string]any{"current_version": cfg.Server.ResolvedAPIVersion()},
			"urls":              publicOrigins,
			"onion":             onion,
			"i2p":               i2pAddress,
			"cli_versions":      cliVersions,
			"cli_min_version":   cfg.Server.Update.CLIMinVersion,
			"agent_versions":    agentVersions,
			"agent_min_version": cfg.Server.Update.AgentMinVersion,
		}

		w.Header().Set("Cache-Control", "public, max-age=3600")
		respondJSON(w, http.StatusOK, resp)
	}
}
