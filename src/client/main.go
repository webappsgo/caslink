// caslink-cli is the companion CLI/TUI client for the caslink URL shortener server.
package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
	"github.com/spf13/pflag"

	"github.com/webappsgo/caslink/src/client/cli"
	clientcfg "github.com/webappsgo/caslink/src/client/config"
	"github.com/webappsgo/caslink/src/client/setup"
	"github.com/webappsgo/caslink/src/client/tui"
	commonbanner "github.com/webappsgo/caslink/src/common/banner"
	"github.com/webappsgo/caslink/src/common/display"
	"github.com/webappsgo/caslink/src/common/i18n"
)

func main() {
	args := os.Args[1:]
	flags, shellArgs, err := parseCLIFlags(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing flags: %v\n", err)
		os.Exit(2)
	}
	if flags.Shell != "" {
		if flags.Shell == "help" || flags.Shell == "--help" {
			printShellHelp()
			os.Exit(0)
		}
		os.Exit(handleShellCommand(append([]string{flags.Shell}, shellArgs...)))
	}
	if flags.Help {
		printHelp()
		os.Exit(0)
	}
	if flags.Version {
		printVersion()
		os.Exit(0)
	}
	unlock, err := clientcfg.BeginWork(flags.Config)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error preparing client state: %v\n", err)
		os.Exit(78)
	}
	defer unlock()
	if err := clientcfg.EnsureDirs(); err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing client directories: %v\n", err)
		os.Exit(78)
	}
	cfg, err := clientcfg.LoadCLIConfig(flags.Config)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
		os.Exit(78)
	}
	if err := clientcfg.ApplyEnvironmentOverrides(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "Error applying client environment: %v\n", err)
		os.Exit(78)
	}
	if err := clientcfg.InitializeLogging(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing client logging: %v\n", err)
		os.Exit(78)
	}
	logPendingClientUpdate(cfg)
	if cfg.Server == "" && OfficialSite != "" {
		cfg.Server = OfficialSite
	}
	if flags.Lang != "" {
		i18n.SetDefaultLanguage(flags.Lang)
	}

	// Apply flag overrides for server / token before any other logic.
	applyFlagOverrides(cfg, args)
	if server := flagValue(args, "--server"); server != "" {
		if !validServerURL(server) {
			fmt.Fprintf(os.Stderr, "Error: invalid server URL %q\n", server)
			os.Exit(78)
		}
		if !validServerURL(cfg.Server) {
			cfg.Server = server
			if err := clientcfg.SaveCLIConfig(cfg); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not save server URL: %v\n", err)
			}
		} else {
			cfg.Server = server
		}
	} else if server := os.Getenv("CASLINK_SERVER_PRIMARY"); server != "" {
		if !validServerURL(server) {
			fmt.Fprintln(os.Stderr, "Error: CASLINK_SERVER_PRIMARY must be an absolute HTTP(S) URL")
			os.Exit(78)
		}
		cfg.SetEnvironmentServer(server)
	}
	if token := flagValue(args, "--token"); token != "" {
		cfg.Token = token
	} else {
		cfg.Token = resolveToken(cfg, args)
	}
	if flags.Update != "" {
		if err := runUpdateCommand(cfg, args); err != nil {
			fmt.Fprintf(os.Stderr, "Update failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Detect display environment.
	denv := display.DetectDisplayEnv()

	// When no server is configured and we have an interactive terminal,
	// run the first-run setup wizard.
	if cfg.Server == "" && denv.IsTerminal {
		cfg, err = setup.Run(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Setup failed: %v\n", err)
			os.Exit(1)
		}
		if cfg.Server == "" {
			fmt.Fprintln(os.Stderr, "No server configured. Run again to set one up.")
			os.Exit(1)
		}
	}
	if cfg.Server != "" {
		continueRun, err := checkClientUpdate(cfg, args, denv.IsTerminal)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Update check failed: %v\n", err)
		}
		if !continueRun {
			os.Exit(1)
		}
	}
	// Reapply the invocation-only context in case the setup wizard replaced cfg.
	cfg.UserContext = flagValue(args, "--user")

	configuredColor, configuredEmoji, err := outputPreferences(cfg, flags.Color)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(78)
	}
	display.SetOutputPreferences(configuredColor, configuredEmoji)
	var forceColor *bool
	if flags.Color == "yes" || flags.Color == "no" {
		forceColor = boolPointer(flags.Color == "yes")
	}
	colorEnabled := display.ColorEnabled(forceColor)
	if colorEnabled {
		lipgloss.SetColorProfile(termenv.ANSI)
	} else {
		lipgloss.SetColorProfile(termenv.Ascii)
	}

	// Determine effective output format.
	outputFmt := cfg.OutputFormat
	if outputFmt == "" {
		outputFmt = "table"
	}
	if flags.Output != "" {
		outputFmt = flags.Output
	}

	// Determine debug flag.
	debug := cfg.Debug || flags.Debug

	// If no subcommand tokens remain (after stripping known global flags),
	// decide between TUI and CLI mode.
	nonFlagArgs := stripGlobalFlags(args)

	if len(nonFlagArgs) == 0 {
		if cfg.TUIEnabled && cfg.Display.Mode != "cli" && denv.IsTerminal && !denv.IsAutoDetectDisplayModeHeadless() {
			// Interactive terminal, no command → launch TUI.
			if server := flagValue(args, "--server"); server != "" {
				cfg.Server = server
			}
			cfg.Token = resolveToken(cfg, args)
			clientBanner := commonbanner.Client(filepath.Base(os.Args[0]), Version, cfg.Server)
			commonbanner.Print(clientBanner)
			p := tui.NewApp(cfg, clientBanner)
			if _, err := p.Run(); err != nil {
				fmt.Fprintf(os.Stderr, "TUI error: %v\n", err)
				os.Exit(1)
			}
			return
		}
		// Non-interactive, no command → print help.
		printHelp()
		os.Exit(0)
	}

	// CLI mode: hand off to cobra.
	gf := &cli.GlobalFlags{
		Output: outputFmt,
		Debug:  debug,
		Prompt: flags.Prompt,
	}
	// Re-apply explicit flags from CLI.
	if s := flagValue(args, "--server"); s != "" {
		gf.Server = s
	}
	if gf.Prompt {
		gf.Token = ""
	} else if t := flagValue(args, "--token"); t != "" {
		gf.Token = t
	} else {
		gf.Token = resolveToken(cfg, args)
	}
	gf.User = flagValue(args, "--user")

	rootCmd := cli.BuildRootCmd(cfg, gf)
	cli.SetVersionString(func() string { return fullVersionString() })

	// Pass only the non-global-flag arguments to cobra.
	rootCmd.SetArgs(nonFlagArgs)
	if err := rootCmd.Execute(); err != nil {
		var codeErr interface{ ExitCode() int }
		exitCode := 1
		if errors.As(err, &codeErr) {
			exitCode = codeErr.ExitCode()
		}
		if strings.HasPrefix(err.Error(), "unknown command ") {
			exitCode = 2
		}
		var revoked cli.RevokedTokenError
		if errors.As(err, &revoked) {
			fmt.Fprintln(os.Stderr, revoked.Error())
		} else {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			if exitCode == 2 {
				fmt.Fprintln(os.Stderr, "Run 'caslink-cli --help' for usage.")
			}
		}
		os.Exit(exitCode)
	}
}

func colorPreference(value string) (*bool, error) {
	switch value {
	case "", "auto":
		return nil, nil
	case "yes":
		return boolPointer(true), nil
	case "no":
		return boolPointer(false), nil
	default:
		return nil, fmt.Errorf("invalid output color %q; expected auto, yes, or no", value)
	}
}

func outputPreferences(cfg *clientcfg.CLIConfig, flagColor string) (*bool, *bool, error) {
	colorMode := cfg.Color
	if envColor := os.Getenv("CASLINK_OUTPUT_COLOR"); envColor != "" {
		colorMode = envColor
	}
	if flagColor != "" {
		colorMode = flagColor
	}
	color, err := colorPreference(colorMode)
	if err != nil {
		return nil, nil, err
	}
	return color, cfg.Emoji, nil
}

func boolPointer(value bool) *bool { return &value }

// applyFlagOverrides overlays CLI flag values onto cfg before further use.
func applyFlagOverrides(cfg *clientcfg.CLIConfig, args []string) {
	cfg.UserContext = flagValue(args, "--user")
	if v := flagValue(args, "--lang"); v != "" {
		cfg.Lang = v
	}
	if v := flagValue(args, "--color"); v != "" {
		cfg.Color = v
	}
	// Apply --lang as the process-wide i18n default for the client too.
	if cfg.Lang != "" {
		i18n.SetDefaultLanguage(cfg.Lang)
	}
	// --server and --token are handled per-command via globalFlags.
}

type parsedCLIFlags struct {
	Config    string
	Lang      string
	Server    string
	Token     string
	TokenFile string
	User      string
	Color     string
	Output    string
	Shell     string
	Update    string
	Debug     bool
	Prompt    bool
	Help      bool
	Version   bool
}

func parseCLIFlags(args []string) (parsedCLIFlags, []string, error) {
	var parsed parsedCLIFlags
	flags := pflag.NewFlagSet("caslink-cli", pflag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.SetInterspersed(true)
	flags.ParseErrorsAllowlist.UnknownFlags = true
	flags.StringVar(&parsed.Config, "config", "", "select a CLI config profile or file")
	flags.StringVar(&parsed.Lang, "lang", "", "language code")
	flags.StringVar(&parsed.Server, "server", "", "caslink server URL")
	flags.StringVar(&parsed.Token, "token", "", "API bearer token")
	flags.StringVar(&parsed.TokenFile, "token-file", "", "read token from file")
	flags.StringVar(&parsed.User, "user", "", "user or organization context")
	flags.StringVar(&parsed.Color, "color", "auto", "color output mode")
	flags.StringVar(&parsed.Output, "output", "", "output format")
	flags.BoolVar(&parsed.Debug, "debug", false, "enable debug output")
	flags.BoolVar(&parsed.Prompt, "prompt", false, "prompt for a fresh API token")
	flags.BoolVarP(&parsed.Help, "help", "h", false, "show help")
	flags.BoolVarP(&parsed.Version, "version", "v", false, "show version")
	flags.StringVar(&parsed.Shell, "shell", "", "print shell integration")
	flags.StringVar(&parsed.Update, "update", "", "check for or install a client update")
	flags.Lookup("update").NoOptDefVal = "check"
	if err := flags.Parse(args); err != nil {
		return parsed, flags.Args(), err
	}
	remaining := flags.Args()
	if parsed.Update == "check" && len(remaining) > 0 {
		parsed.Update = remaining[0]
		remaining = remaining[1:]
	}
	return parsed, remaining, nil
}

func validServerURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != ""
}

// resolveToken returns the token to use, in priority order:
//  1. --token flag (already handled by caller)
//  2. --token-file flag
//  3. CASLINK_TOKEN env var
//  4. cli.yml token field
//  5. ~/.config/webappsgo/caslink/token file
func resolveToken(cfg *clientcfg.CLIConfig, args []string) string {
	// --token-file
	if tf := flagValue(args, "--token-file"); tf != "" {
		token, err := clientcfg.ReadTokenFile(tf)
		if err == nil {
			return token
		}
		if !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Warning: refusing token file: %v\n", err)
		}
	}
	// Env var
	if t := os.Getenv("CASLINK_TOKEN"); t != "" {
		cfg.SetEnvironmentToken(t)
		return t
	}
	// Config file token
	if cfg.Token != "" {
		return cfg.Token
	}
	if cfg.TokenFile != "" {
		token, err := clientcfg.ReadTokenFile(cfg.TokenFile)
		if err == nil {
			return token
		}
		if !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Warning: refusing configured token file: %v\n", err)
		}
	}
	// Token file
	tokenFile, err := clientcfg.GetTokenFile()
	if err == nil {
		token, err := clientcfg.ReadTokenFile(tokenFile)
		if err == nil {
			return token
		}
		if !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Warning: refusing token file: %v\n", err)
		}
	}
	return ""
}

// printHelp prints the CLI usage to stdout.
func printHelp() {
	bin := filepath.Base(os.Args[0])
	fmt.Printf(`Usage: %s [flags] [command] [args]

Flags:
  -h, --help               Show this help
  -v, --version            Show version
  --server URL             caslink server URL
  --token TOKEN            API bearer token
  --token-file FILE        Read token from file
  --config NAME            Select a CLI config profile or file
  --output FORMAT          Output format: table|json|csv (default: table)
  --user NAME              User/org context (@NAME=user, +NAME=org)
  --prompt                 Prompt for a fresh API token during login
  --debug                  Enable debug output
  --color auto|yes|no      Color output (default: auto)
  --lang LANG              Language code (default: en)
  --shell completions [SHELL]  Print shell completions
  --shell init [SHELL]         Print shell initialization command
  --update [check|yes]  Check for or install the server's current release

Commands:
  login                    Authenticate with the server
  logout                   Clear saved credentials
  list                     List all links
  create <url>             Create a new short link
  get <code>               Get link details
  delete <code>            Delete a link
  qr <code>                Display QR code in terminal
  stats <code>             Show analytics for a link
  version                  Show version information

When run interactively without a command, launches the TUI dashboard.
`, bin)
}

// printVersion prints the version string to stdout.
func printVersion() {
	fmt.Println(fullVersionString())
}

func handleShellCommand(args []string) int {
	if len(args) < 1 || len(args) > 2 {
		fmt.Fprintln(os.Stderr, "Usage: --shell [completions|init] [SHELL]")
		return 2
	}
	command := args[0]
	shell := ""
	if len(args) == 2 {
		shell = args[1]
	} else {
		shell = detectShell()
	}
	if command != "completions" && command != "init" {
		fmt.Fprintf(os.Stderr, "Usage: --shell [completions|init] [SHELL]\nUnknown shell command: %s\n", command)
		return 2
	}
	if !supportedShell(shell) {
		fmt.Fprintln(os.Stderr, i18n.Tf(i18n.DefaultLanguage(), "cli.error_unsupported_shell", "shell", shell))
		return 2
	}
	if command == "init" {
		printShellInit(shell)
	} else {
		printCompletions(shell)
	}
	return 0
}

func detectShell() string {
	if shell := filepath.Base(os.Getenv("SHELL")); shell != "." && shell != "/" && shell != "" {
		return shell
	}
	return "bash"
}

func supportedShell(shell string) bool {
	switch shell {
	case "bash", "zsh", "fish", "sh", "dash", "ksh", "powershell", "pwsh":
		return true
	default:
		return false
	}
}

func printShellInit(shell string) {
	bin := filepath.Base(os.Args[0])
	switch shell {
	case "bash", "zsh":
		fmt.Printf("source <(%s --shell completions %s)\n", bin, shell)
	case "fish":
		fmt.Printf("%s --shell completions fish | source\n", bin)
	case "sh", "dash", "ksh":
		fmt.Printf("eval \"$(%s --shell completions %s)\"\n", bin, shell)
	case "powershell", "pwsh":
		fmt.Printf("Invoke-Expression (& %s --shell completions powershell)\n", bin)
	}
}

func printShellHelp() {
	fmt.Println(`Shell integration:
  --shell completions [SHELL]  Print shell completions (auto-detect if omitted)
  --shell init [SHELL]         Print the shell initialization command
  --shell --help               Show this help

Supported shells: bash, zsh, fish, sh, dash, ksh, powershell, pwsh`)
}

// fullVersionString returns the complete version string.
func fullVersionString() string {
	s := fmt.Sprintf("caslink-cli %s", Version)
	if CommitID != "N/A" && CommitID != "" {
		s += fmt.Sprintf(" (%s)", CommitID)
	}
	if BuildDate != "N/A" && BuildDate != "" {
		s += fmt.Sprintf(" built %s", BuildDate)
	}
	if OfficialSite != "" {
		s += fmt.Sprintf(" — %s", OfficialSite)
	}
	return s
}

// printCompletions writes shell completion script to stdout.
func printCompletions(shell string) {
	bin := filepath.Base(os.Args[0])
	functionName := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
			return r
		}
		return '_'
	}, bin)
	switch shell {
	case "bash":
		fmt.Printf(`# bash completion for %[1]s
_%[2]s() {
    local cur prev commands
    commands="login logout list create get delete qr stats version"
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    case "$prev" in
        --output) COMPREPLY=($(compgen -W "table json csv" -- "$cur")) ; return ;;
        --color)  COMPREPLY=($(compgen -W "auto yes no" -- "$cur")) ; return ;;
        --shell)  COMPREPLY=($(compgen -W "completions init --help" -- "$cur")) ; return ;;
        completions|init) COMPREPLY=($(compgen -W "bash zsh fish sh dash ksh powershell pwsh" -- "$cur")) ; return ;;
        --update) COMPREPLY=($(compgen -W "check yes" -- "$cur")) ; return ;;
    esac
    if [[ "$cur" == -* ]]; then
        COMPREPLY=($(compgen -W "--help --version --config --server --token --token-file --output --user --prompt --debug --color --lang --shell --update" -- "$cur"))
    else
        COMPREPLY=($(compgen -W "$commands" -- "$cur"))
    fi
}
complete -F _%[2]s %[1]s
`, bin, functionName)

	case "zsh":
		fmt.Printf(`# zsh completion for %[1]s
_%[2]s() {
    local -a cmds flags
    cmds=('login:Authenticate' 'logout:Clear credentials' 'list:List links'
          'create:Create link' 'get:Get link' 'delete:Delete link'
          'qr:Show QR code' 'stats:Show stats' 'version:Show version')
    flags=(
        '--help:Show help' '--version:Show version'
        '--config:Config profile' '--server:Server URL' '--token:API token'
        '--token-file:Token file' '--output:Output format'
        '--user:User context' '--prompt:Prompt for a token' '--debug:Debug mode'
        '--color:Color mode' '--lang:Language'
        '--shell:Shell completions' '--update:Update'
    )
    _describe 'commands' cmds
    _describe 'flags' flags
}
compdef _%[2]s %[1]s
`, bin, functionName)

	case "fish":
		fmt.Printf(`# fish completion for %[1]s
complete -c %[1]s -f
complete -c %[1]s -n __fish_use_subcommand -a login     -d 'Authenticate'
complete -c %[1]s -n __fish_use_subcommand -a logout    -d 'Clear credentials'
complete -c %[1]s -n __fish_use_subcommand -a list      -d 'List links'
complete -c %[1]s -n __fish_use_subcommand -a create    -d 'Create link'
complete -c %[1]s -n __fish_use_subcommand -a get       -d 'Get link'
complete -c %[1]s -n __fish_use_subcommand -a delete    -d 'Delete link'
complete -c %[1]s -n __fish_use_subcommand -a qr        -d 'Show QR code'
complete -c %[1]s -n __fish_use_subcommand -a stats     -d 'Show stats'
complete -c %[1]s -n __fish_use_subcommand -a version   -d 'Show version'
complete -c %[1]s -l output  -a 'table json csv' -d 'Output format'
complete -c %[1]s -l prompt -d 'Prompt for a fresh API token'
complete -c %[1]s -l color   -a 'auto yes no'    -d 'Color mode'
complete -c %[1]s -l shell   -a 'completions init' -d 'Shell integration command'
complete -c %[1]s -n '__fish_seen_subcommand_from completions init' -a 'bash zsh fish sh dash ksh powershell pwsh' -d 'Shell'
`, bin)

	case "sh", "dash", "ksh":
		fmt.Printf(`# basic shell completion helper for %[1]s
%[2]s_complete() {
    case "${1-}" in
        --*) printf '%%s\n' --help --version --config --server --token --token-file --output --user --prompt --debug --color --lang --shell --update ;;
        *) printf '%%s\n' login logout list create get delete qr stats version ;;
    esac
}
if [ -n "${KSH_VERSION-}" ]; then
    _%[2]s_ksh_complete() { %[2]s_complete "${.sh.word}"; }
    compctl -K _%[2]s_ksh_complete %[1]s
fi
`, bin, functionName)

	case "powershell", "pwsh":
		fmt.Printf(`# PowerShell completion for %[1]s
Register-ArgumentCompleter -CommandName '%[1]s' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $values = @('login','logout','list','create','get','delete','qr','stats','version','--help','--version','--config','--server','--token','--token-file','--output','--user','--prompt','--debug','--color','--lang','--shell','--update')
    $values | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`, bin)

	default:
		fmt.Fprintln(os.Stderr, i18n.Tf(i18n.DefaultLanguage(), "cli.error_unsupported_shell", "shell", shell))
		os.Exit(2)
	}
}

// stripGlobalFlags removes known global flags and their values from args,
// returning only the subcommand tokens.
func stripGlobalFlags(args []string) []string {
	valuedFlags := map[string]bool{
		"--config":     true,
		"--server":     true,
		"--token":      true,
		"--token-file": true,
		"--output":     true,
		"--user":       true,
		"--color":      true,
		"--lang":       true,
		"--shell":      true,
	}
	boolFlags := map[string]bool{
		"--debug":  true,
		"--prompt": true,
	}

	var out []string
	skip := false
	for _, a := range args {
		if skip {
			skip = false
			continue
		}
		if valuedFlags[a] {
			skip = true
			continue
		}
		if boolFlags[a] {
			continue
		}
		// --flag=value style
		isValued := false
		for f := range valuedFlags {
			if strings.HasPrefix(a, f+"=") {
				isValued = true
				break
			}
		}
		if isValued {
			continue
		}
		out = append(out, a)
	}
	return out
}

// flagValue returns a parsed string flag while preserving Cobra command arguments.
func flagValue(args []string, flag string) string {
	parsed, _, err := parseCLIFlags(args)
	if err != nil {
		return ""
	}
	switch flag {
	case "--config":
		return parsed.Config
	case "--lang":
		return parsed.Lang
	case "--server":
		return parsed.Server
	case "--token":
		return parsed.Token
	case "--token-file":
		return parsed.TokenFile
	case "--user":
		return parsed.User
	case "--color":
		return parsed.Color
	case "--output":
		return parsed.Output
	case "--shell":
		return parsed.Shell
	case "--update":
		return parsed.Update
	}
	return ""
}
