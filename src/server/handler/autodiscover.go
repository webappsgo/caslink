package handler

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/caslink/src/config"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
	apktor "github.com/webappsgo/caslink/src/tor"
)

// AutodiscoverRelease is one verified client release published by the server.
type AutodiscoverRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// AutodiscoverResponse is the data object inside the discovery response envelope.
type AutodiscoverResponse struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	API     struct {
		CurrentVersion string `json:"current_version"`
	} `json:"api"`
	URLs          []string                       `json:"urls"`
	Onion         string                         `json:"onion,omitempty"`
	I2P           string                         `json:"i2p,omitempty"`
	CLIVersions   map[string]AutodiscoverRelease `json:"cli_versions"`
	CLIMinVersion string                         `json:"cli_min_version"`
}

// AutodiscoverSuccessResponse is the standard JSON envelope for discovery.
type AutodiscoverSuccessResponse struct {
	OK   bool                 `json:"ok"`
	Data AutodiscoverResponse `json:"data"`
}

type autodiscoverAgentResponse struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	API     struct {
		CurrentVersion string `json:"current_version"`
	} `json:"api"`
	URLs            []string                       `json:"urls"`
	Onion           string                         `json:"onion,omitempty"`
	I2P             string                         `json:"i2p,omitempty"`
	CLIVersions     map[string]AutodiscoverRelease `json:"cli_versions"`
	CLIMinVersion   string                         `json:"cli_min_version"`
	AgentVersions   map[string]AutodiscoverRelease `json:"agent_versions"`
	AgentMinVersion string                         `json:"agent_min_version"`
}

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
func AutodiscoverHandlerWithCLIVersions(version string, cfg *config.ServerConfig, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, getCLIVersions func() map[string]AutodiscoverRelease) http.HandlerFunc {
	return AutodiscoverHandlerWithComponents(version, cfg, getTorManager, getI2PManager, getCLIVersions, false, nil)
}

// AutodiscoverHandlerWithComponents includes Agent fields only when the
// project has activated the optional PART 33 Agent component.
func AutodiscoverHandlerWithComponents(version string, cfg *config.ServerConfig, getTorManager func() *apktor.TorManager, getI2PManager func() *i2psvc.Manager, getCLIVersions func() map[string]AutodiscoverRelease, agentEnabled bool, getAgentVersions func() map[string]AutodiscoverRelease) http.HandlerFunc {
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
		cliVersions := map[string]AutodiscoverRelease{}
		if getCLIVersions != nil {
			cliVersions = getCLIVersions()
		}
		resp := AutodiscoverResponse{
			Name:          "caslink",
			Version:       version,
			URLs:          publicOrigins,
			CLIVersions:   cliVersions,
			CLIMinVersion: cfg.Server.Update.CLIMinVersion,
		}
		resp.API.CurrentVersion = cfg.Server.ResolvedAPIVersion()
		addPublishedOverlayAddresses(&resp, onion, i2pAddress)
		if agentEnabled {
			agentVersions := map[string]AutodiscoverRelease{}
			if getAgentVersions != nil {
				agentVersions = getAgentVersions()
			}
			agentResponse := autodiscoverAgentResponse{
				Name: resp.Name, Version: resp.Version, URLs: resp.URLs, Onion: resp.Onion, I2P: resp.I2P,
				CLIVersions: resp.CLIVersions, CLIMinVersion: resp.CLIMinVersion,
				AgentVersions: agentVersions, AgentMinVersion: cfg.Server.Update.AgentMinVersion,
			}
			agentResponse.API.CurrentVersion = resp.API.CurrentVersion
			w.Header().Set("Cache-Control", "public, max-age=3600")
			respondJSON(w, http.StatusOK, agentResponse)
			return
		}

		w.Header().Set("Cache-Control", "public, max-age=3600")
		respondJSON(w, http.StatusOK, resp)
	}
}

func addPublishedOverlayAddresses(response *AutodiscoverResponse, onion, i2pAddress any) {
	if address, ok := onion.(string); ok && address != "" {
		response.Onion = address
	}
	if address, ok := i2pAddress.(string); ok && address != "" {
		response.I2P = address
	}
}
