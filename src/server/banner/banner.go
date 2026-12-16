// Package banner builds the server's lines for the shared startup renderer.
package banner

import (
	"strings"

	common "github.com/webappsgo/caslink/src/common/banner"
	"github.com/webappsgo/caslink/src/common/i18n"
)

// ServerBannerInfo holds resolved values selected by the server startup flow.
type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	AdminToken      string
	SetupURL        string
	Lang            string
}

// Build maps server startup values into the shared banner contract.
func Build(info ServerBannerInfo) common.Banner {
	translate := func(key string) string { return i18n.T(info.Lang, key) }
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "development") || strings.HasPrefix(info.AppMode, "debug") {
		modeIcon = "🔧"
	}
	banner := common.Banner{Micro: info.AppName}
	banner.Groups = append(banner.Groups,
		[]common.Line{{Plain: info.AppName + " · " + info.Version, Fancy: "🚀 " + info.AppName + " · 📦 " + info.Version}},
		[]common.Line{{Icon: modeIcon, Plain: translate("cli.running_in_mode_label") + ": " + info.AppMode}},
	)
	var overlays []common.Line
	for _, item := range []struct{ icon, key, value string }{
		{"🧅", "cli.banner_onion_label", info.OnionURL},
		{"🔗", "cli.banner_i2p_label", info.I2PURL},
		{"📧", "cli.banner_smtp_label", info.SMTPAddress},
	} {
		if item.value != "" {
			overlays = append(overlays, common.Line{Icon: item.icon, Plain: translate(item.key) + ": " + item.value})
		}
	}
	if len(overlays) > 0 {
		banner.Groups = append(banner.Groups, overlays)
	}
	var tail []common.Line
	for _, address := range info.URLs {
		tail = append(tail, common.Line{Icon: "📡", Plain: translate("cli.banner_listening_label") + " " + address})
	}
	tail = append(tail, common.Line{Icon: "✅", Plain: translate("cli.banner_started_label") + " " + info.StartupDatetime})
	banner.Groups = append(banner.Groups, tail)
	if len(info.URLs) > 0 {
		banner.Micro += " " + info.URLs[0]
	}
	if info.AdminToken != "" {
		banner.After = append(banner.After, translate("cli.banner_admin_token_label")+": "+info.AdminToken)
	}
	if info.SetupURL != "" {
		banner.After = append(banner.After, translate("cli.banner_setup_url_label")+": "+info.SetupURL)
	}
	return banner
}

// Print sends the server banner through the common renderer.
func Print(info ServerBannerInfo) { common.Print(Build(info)) }
