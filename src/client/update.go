package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	clientcfg "github.com/webappsgo/caslink/src/client/config"
	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/common/i18n"
	"golang.org/x/term"
)

type clientRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type clientDiscovery struct {
	OK   bool `json:"ok"`
	Data struct {
		API struct {
			CurrentVersion string `json:"current_version"`
		} `json:"api"`
		CLIVersions   map[string]clientRelease `json:"cli_versions"`
		CLIMinVersion string                   `json:"cli_min_version"`
	} `json:"data"`
}

type clientUpdateError struct {
	message string
	cause   error
}

var clientVersionChannelWarning sync.Once

func (e clientUpdateError) Error() string { return e.message }

func (e clientUpdateError) Unwrap() error { return e.cause }

func platformKey() string { return runtime.GOOS + "-" + runtime.GOARCH }

func clientUpdateLanguage(cfg *clientcfg.CLIConfig, args []string) string {
	lang := flagValue(args, "--lang")
	if lang == "" && cfg != nil {
		lang = cfg.Lang
	}
	if lang == "" || strings.EqualFold(lang, "auto") {
		lang = os.Getenv("LC_ALL")
		if lang == "" {
			lang = os.Getenv("LANG")
		}
	}
	lang = strings.ToLower(strings.TrimSpace(strings.SplitN(strings.SplitN(lang, ".", 2)[0], "_", 2)[0]))
	for _, supported := range i18n.SupportedLanguages() {
		if lang == supported {
			return lang
		}
	}
	return "en"
}

func updateText(lang, key string, args ...string) string {
	return i18n.Tf(lang, "cli.update."+key, args...)
}

func clientUpdateFailure(lang, key string, cause error) error {
	return clientUpdateError{message: updateText(lang, key), cause: cause}
}

func isTerminalFile(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

func discoverClientRelease(cfg *clientcfg.CLIConfig) (clientDiscovery, error) {
	return discoverClientReleaseWithClient(cfg, &http.Client{Timeout: 15 * time.Second})
}

func discoverClientReleaseWithClient(cfg *clientcfg.CLIConfig, client *http.Client) (clientDiscovery, error) {
	var disc clientDiscovery
	lang := clientUpdateLanguage(cfg, nil)
	base := strings.TrimRight(cfg.Server, "/")
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return disc, errors.New(updateText(lang, "invalid_server_url", "url", cfg.Server))
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	timeout := client.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	retries, retryDelay := cfg.RetryPolicy()
	var responseStatus int
	var responseStatusErr *httpretry.HTTPStatusError
	var body []byte
	err = httpretry.DoWithResponse(ctx, client, retries, retryDelay, func(requestCtx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, base+"/api/autodiscover", nil)
		if err != nil {
			return nil, err
		}
		if cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
		req.Header.Set("User-Agent", "caslink-cli/"+Version)
		return req, nil
	}, func(resp *http.Response) error {
		responseStatus = resp.StatusCode
		responseStatusErr = httpretry.StatusError(resp)
		if responseStatus != http.StatusOK {
			return responseStatusErr
		}
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if readErr == nil && len(body) > 1<<20 {
			return errors.New("autodiscover response exceeds size limit")
		}
		return readErr
	})
	if err != nil {
		var statusError *httpretry.HTTPStatusError
		if errors.As(err, &statusError) {
			return disc, errors.New(updateText(lang, "autodiscover_http", "status", fmt.Sprint(responseStatus)))
		}
		return disc, clientUpdateFailure(lang, "request_failed", err)
	}
	if responseStatus != http.StatusOK {
		return disc, errors.New(updateText(lang, "autodiscover_http", "status", fmt.Sprint(responseStatus)))
	}
	if err := json.Unmarshal(body, &disc); err != nil {
		return disc, clientUpdateFailure(lang, "autodiscover_decode_failed", err)
	}
	if !disc.OK {
		return disc, errors.New(updateText(lang, "autodiscover_failed"))
	}
	return disc, nil
}

// checkClientUpdate is called before every command. It returns false when a
// forced minimum cannot be satisfied, preventing the invocation from issuing
// any further server requests.
func checkClientUpdate(cfg *clientcfg.CLIConfig, args []string, interactive bool) (bool, error) {
	return checkClientUpdateWithInstaller(cfg, args, interactive, installClientUpdate)
}

func checkClientUpdateWithInstaller(cfg *clientcfg.CLIConfig, args []string, interactive bool, install func(*clientcfg.CLIConfig, clientDiscovery, clientRelease) error) (bool, error) {
	lang := clientUpdateLanguage(cfg, args)
	disc, err := discoverClientRelease(cfg)
	if err != nil {
		return true, err
	}
	release, available := disc.Data.CLIVersions[platformKey()]
	minimum := disc.Data.CLIMinVersion
	published := ""
	if available {
		if release.Version == "" {
			return false, errors.New(updateText(lang, "empty_version", "platform", platformKey()))
		}
		published = release.Version
	}
	if err := validateClientUpdateVersions(Version, published, minimum); err != nil {
		return false, err
	}
	serverVersion := published
	if serverVersion == "" {
		serverVersion = minimum
	}
	warnClientChannelMismatch(lang, Version, serverVersion)
	belowMinimum := minimum != "" && clientMinimumApplies(Version, minimum) && compareVersions(Version, minimum) < 0
	newer := available && release.Version != "" && clientUpdateAvailable(Version, release.Version)
	if !newer {
		if belowMinimum {
			message := updateText(lang, "too_old", "version", minimum)
			logUpdateEvent(cfg, "cli.update_forced", map[string]string{"current_version": Version, "minimum": minimum})
			fmt.Fprintln(os.Stderr, message)
			return false, errors.New(updateText(lang, "minimum_unavailable", "version", minimum, "platform", platformKey()))
		}
		return true, nil
	}
	shouldUpdate := false
	if interactive {
		fmt.Fprint(os.Stderr, updateText(lang, "available_prompt", "version", release.Version, "current", Version))
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		shouldUpdate = strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes")
	} else {
		shouldUpdate = cfg.Update.Auto
	}
	if !shouldUpdate {
		if belowMinimum {
			fmt.Fprintln(os.Stderr, updateText(lang, "too_old", "version", minimum))
			logUpdateEvent(cfg, "cli.update_forced", map[string]string{"current_version": Version, "minimum": minimum})
			return false, errors.New(updateText(lang, "required"))
		}
		return true, nil
	}
	return true, install(cfg, disc, release)
}

func runUpdateCommand(cfg *clientcfg.CLIConfig, args []string) error {
	lang := clientUpdateLanguage(cfg, args)
	flags, remaining, err := parseCLIFlags(args)
	if err != nil {
		return clientUpdateFailure(lang, "invalid_flags", err)
	}
	sub := flags.Update
	if sub == "check" && len(remaining) > 0 {
		sub = remaining[0]
	}
	if sub != "" && sub != "yes" && sub != "check" {
		return errors.New(updateText(lang, "usage"))
	}
	if flags.Server != "" {
		cfg.Server = flags.Server
	}
	if flags.Token != "" {
		cfg.Token = flags.Token
	} else {
		cfg.Token = resolveToken(cfg, args)
	}
	if cfg.Server == "" {
		return errors.New(updateText(lang, "configure_server"))
	}
	disc, err := discoverClientRelease(cfg)
	if err != nil {
		return err
	}
	release, ok := disc.Data.CLIVersions[platformKey()]
	if ok && release.Version == "" {
		return errors.New(updateText(lang, "empty_version", "platform", platformKey()))
	}
	if !ok {
		if err := validateClientUpdateVersions(Version, "", disc.Data.CLIMinVersion); err != nil {
			return err
		}
		fmt.Println(updateText(lang, "unavailable", "platform", platformKey()))
		warnClientChannelMismatch(lang, Version, disc.Data.CLIMinVersion)
		if disc.Data.CLIMinVersion != "" && clientMinimumApplies(Version, disc.Data.CLIMinVersion) && compareVersions(Version, disc.Data.CLIMinVersion) < 0 {
			logUpdateEvent(cfg, "cli.update_forced", map[string]string{"current_version": Version, "minimum": disc.Data.CLIMinVersion})
			return errors.New(updateText(lang, "too_old", "version", disc.Data.CLIMinVersion))
		}
		return nil
	}
	if err := validateClientUpdateVersions(Version, release.Version, disc.Data.CLIMinVersion); err != nil {
		return err
	}
	warnClientChannelMismatch(lang, Version, release.Version)
	if !clientUpdateAvailable(Version, release.Version) {
		fmt.Println(updateText(lang, "current"))
		if sub == "yes" && disc.Data.CLIMinVersion != "" && compareVersions(Version, disc.Data.CLIMinVersion) < 0 {
			return errors.New(updateText(lang, "minimum_exceeds_published", "minimum", disc.Data.CLIMinVersion, "published", release.Version))
		}
		return nil
	}
	if sub == "check" {
		fmt.Print(updateText(lang, "available_check", "version", release.Version))
		return nil
	}
	if sub == "yes" {
		return installClientUpdate(cfg, disc, release)
	}
	interactive := os.Stdin != nil && isTerminalFile(os.Stdin)
	if interactive {
		fmt.Fprint(os.Stderr, updateText(lang, "available_prompt", "version", release.Version, "current", Version))
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if !strings.EqualFold(strings.TrimSpace(line), "y") && !strings.EqualFold(strings.TrimSpace(line), "yes") {
			return nil
		}
	} else if !cfg.Update.Auto {
		fmt.Print(updateText(lang, "available_check", "version", release.Version))
		return nil
	}
	return installClientUpdate(cfg, disc, release)
}

func installClientUpdate(cfg *clientcfg.CLIConfig, disc clientDiscovery, release clientRelease) error {
	binaryPath, err := os.Executable()
	if err != nil {
		return clientUpdateFailure(clientUpdateLanguage(cfg, nil), "binary_path_failed", err)
	}
	return installClientUpdateWith(cfg, disc, release, &http.Client{Timeout: 2 * time.Minute}, binaryPath, restartClient)
}

func installClientUpdateWith(cfg *clientcfg.CLIConfig, disc clientDiscovery, release clientRelease, client *http.Client, binaryPath string, restart func([]string) error) error {
	lang := clientUpdateLanguage(cfg, nil)
	tmpPath, err := downloadClientUpdate(cfg, disc, release, client)
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(filepath.Dir(tmpPath)) }()
	if err := replaceClientBinary(binaryPath, tmpPath); err != nil {
		if os.IsPermission(err) {
			return errors.New(updateText(lang, "permission", "path", binaryPath))
		}
		return clientUpdateFailure(lang, "binary_replace_failed", err)
	}
	if err := os.Setenv("CASLINK_CLI_UPDATE_OLD_VERSION", Version); err != nil {
		return clientUpdateFailure(lang, "restart_failed", err)
	}
	if err := os.Setenv("CASLINK_CLI_UPDATE_NEW_VERSION", release.Version); err != nil {
		_ = os.Unsetenv("CASLINK_CLI_UPDATE_OLD_VERSION")
		return clientUpdateFailure(lang, "restart_failed", err)
	}
	if err := restart(os.Args); err != nil {
		_ = os.Unsetenv("CASLINK_CLI_UPDATE_OLD_VERSION")
		_ = os.Unsetenv("CASLINK_CLI_UPDATE_NEW_VERSION")
		return clientUpdateFailure(lang, "restart_failed", err)
	}
	_ = os.Unsetenv("CASLINK_CLI_UPDATE_OLD_VERSION")
	_ = os.Unsetenv("CASLINK_CLI_UPDATE_NEW_VERSION")
	logUpdateEvent(cfg, "cli.update_completed", map[string]string{"old_version": Version, "new_version": release.Version, "os_arch": platformKey()})
	return nil
}

func logPendingClientUpdate(cfg *clientcfg.CLIConfig) {
	oldVersion, newVersion := os.Getenv("CASLINK_CLI_UPDATE_OLD_VERSION"), os.Getenv("CASLINK_CLI_UPDATE_NEW_VERSION")
	if oldVersion == "" && newVersion == "" {
		return
	}
	_ = os.Unsetenv("CASLINK_CLI_UPDATE_OLD_VERSION")
	_ = os.Unsetenv("CASLINK_CLI_UPDATE_NEW_VERSION")
	if oldVersion == "" || newVersion != Version {
		return
	}
	logUpdateEvent(cfg, "cli.update_completed", map[string]string{"old_version": oldVersion, "new_version": newVersion, "os_arch": platformKey()})
}

func downloadClientUpdate(cfg *clientcfg.CLIConfig, disc clientDiscovery, release clientRelease, client *http.Client) (string, error) {
	lang := clientUpdateLanguage(cfg, nil)
	if release.SHA256 == "" {
		return "", errors.New(updateText(lang, "checksum_missing", "version", release.Version))
	}
	endpoint, err := clientBinaryURL(cfg.Server, disc.Data.API.CurrentVersion, platformKey(), runtime.GOOS == "windows")
	if err != nil {
		return "", err
	}
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	timeout := client.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	retries, retryDelay := cfg.RetryPolicy()
	tmpDir, err := clientUpdateRunDir()
	if err != nil {
		return "", clientUpdateFailure(lang, "temp_directory_failed", err)
	}
	tmpPath := filepath.Join(tmpDir, "cli.update.tmp")
	var actual string
	var responseStatus int
	var readStarted bool
	err = httpretry.DoWithResponse(ctx, client, retries, retryDelay, func(requestCtx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		if cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
		req.Header.Set("User-Agent", "caslink-cli/"+Version)
		return req, nil
	}, func(resp *http.Response) error {
		responseStatus = resp.StatusCode
		readStarted = false
		if responseStatus != http.StatusOK {
			return httpretry.StatusError(resp)
		}
		readStarted = true
		tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0700)
		if err != nil {
			return err
		}
		h := sha256.New()
		written, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, (256<<20)+1))
		if copyErr == nil && written > 256<<20 {
			copyErr = errors.New("CLI update exceeds size limit")
		}
		if copyErr == nil {
			copyErr = tmp.Sync()
		}
		closeErr := tmp.Close()
		if copyErr != nil || closeErr != nil {
			return errors.Join(copyErr, closeErr)
		}
		actual = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		var statusError *httpretry.HTTPStatusError
		if errors.As(err, &statusError) {
			return "", errors.New(updateText(lang, "download_http", "status", fmt.Sprint(responseStatus)))
		}
		if readStarted {
			return "", clientUpdateFailure(lang, "download_save_failed", err)
		}
		return "", clientUpdateFailure(lang, "download_request_failed", err)
	}
	if !strings.EqualFold(actual, release.SHA256) {
		_ = os.RemoveAll(tmpDir)
		logUpdateEvent(cfg, "cli.update_checksum_invalid", map[string]string{"current_version": Version, "new_version": release.Version, "os_arch": platformKey()})
		return "", errors.New(updateText(lang, "checksum_mismatch", "version", release.Version, "expected", release.SHA256, "actual", actual))
	}
	return tmpPath, nil
}

func clientUpdateRunDir() (string, error) {
	projectRoot := os.Getenv("PROJECT_TMP_DIR")
	if projectRoot == "" {
		base := os.Getenv("TMPDIR")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("resolve home directory for CLI update temp root: %w", err)
			}
			base = filepath.Join(home, ".local", "tmp")
		}
		projectRoot = filepath.Join(base, "webappsgo", "caslink")
	}
	if err := os.MkdirAll(projectRoot, 0700); err != nil {
		return "", fmt.Errorf("create project temp root: %w", err)
	}
	if err := os.Chmod(projectRoot, 0700); err != nil {
		return "", fmt.Errorf("secure project temp root: %w", err)
	}
	runsDir := filepath.Join(projectRoot, "runs")
	if err := os.MkdirAll(runsDir, 0700); err != nil {
		return "", fmt.Errorf("create project run directory: %w", err)
	}
	if err := os.Chmod(runsDir, 0700); err != nil {
		return "", fmt.Errorf("secure project run directory: %w", err)
	}
	runDir, err := os.MkdirTemp(runsDir, "caslink-")
	if err != nil {
		return "", fmt.Errorf("create CLI update run directory: %w", err)
	}
	return runDir, nil
}

func clientBinaryURL(server, apiVersion, platform string, windows bool) (string, error) {
	u, err := url.Parse(strings.TrimRight(server, "/"))
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return "", errors.New(updateText(i18n.DefaultLanguage(), "https_required"))
	}
	if apiVersion == "" {
		apiVersion = "v1"
	}
	if !validClientPathSegment(apiVersion) || strings.Count(platform, "-") != 1 {
		return "", errors.New(updateText(i18n.DefaultLanguage(), "invalid_binary_path"))
	}
	for _, part := range strings.Split(platform, "-") {
		if !validClientPathSegment(part) {
			return "", errors.New(updateText(i18n.DefaultLanguage(), "invalid_binary_path"))
		}
	}
	filename := "caslink-cli-" + platform
	if windows {
		filename += ".exe"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/" + apiVersion + "/cli/binaries/" + filename
	u.RawPath = ""
	return u.String(), nil
}

func validClientPathSegment(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func compareVersions(a, b string) int {
	type releaseVersion struct {
		kind  int
		core  [3]uint64
		pre   string
		beta  string
		devel string
	}
	parse := func(raw string) releaseVersion {
		s := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "v"), "V")
		if i := strings.IndexByte(s, '+'); i >= 0 {
			s = s[:i]
		}
		if strings.HasSuffix(s, "-beta") {
			stamp := strings.TrimSuffix(s, "-beta")
			if len(stamp) == 14 {
				valid := true
				for _, r := range stamp {
					if r < '0' || r > '9' {
						valid = false
						break
					}
				}
				if valid {
					return releaseVersion{kind: 2, beta: stamp}
				}
			}
		}
		if len(s) == 7 {
			valid := true
			for _, r := range s {
				if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
					valid = false
					break
				}
			}
			if valid {
				return releaseVersion{kind: 3, devel: strings.ToLower(s)}
			}
		}
		base, pre := s, ""
		if i := strings.IndexByte(base, '-'); i >= 0 {
			pre, base = base[i+1:], base[:i]
		}
		fields := strings.Split(base, ".")
		if len(fields) != 3 {
			return releaseVersion{}
		}
		v := releaseVersion{kind: 1, pre: pre}
		for i, field := range fields {
			if field == "" || len(field) > 1 && field[0] == '0' {
				return releaseVersion{}
			}
			value, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				return releaseVersion{}
			}
			v.core[i] = value
		}
		return v
	}
	left, right := parse(a), parse(b)
	if strings.TrimSpace(a) == strings.TrimSpace(b) {
		return 0
	}
	leftText := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(a), "v"), "V")
	rightText := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(b), "v"), "V")
	if (left.kind == 2 && right.kind == 1 && strings.HasSuffix(rightText, "-beta")) || (left.kind == 1 && right.kind == 2 && strings.HasSuffix(leftText, "-beta")) {
		return 0
	}
	if left.kind != right.kind {
		if left.kind > right.kind {
			return 1
		}
		return -1
	}
	switch left.kind {
	case 1:
		for i := range left.core {
			if left.core[i] < right.core[i] {
				return -1
			}
			if left.core[i] > right.core[i] {
				return 1
			}
		}
		if left.pre == right.pre {
			return 0
		}
		if left.pre == "" {
			return 1
		}
		if right.pre == "" {
			return -1
		}
		if left.pre < right.pre {
			return -1
		}
		return 1
	case 2:
		if left.beta < right.beta {
			return -1
		}
		if left.beta > right.beta {
			return 1
		}
		return 0
	case 3:
		if left.devel == right.devel {
			return 0
		}
		return -1
	default:
		return -1
	}
}

func clientVersionChannel(value string) (string, bool) {
	value = strings.TrimSpace(value)
	version := strings.TrimPrefix(strings.TrimPrefix(value, "v"), "V")
	if strings.HasSuffix(version, "-beta") {
		base := strings.TrimSuffix(version, "-beta")
		if version == value && len(base) == 14 && allVersionDigits(base) {
			if _, err := time.Parse("20060102150405", base); err == nil {
				return "beta", true
			}
		}
		if validClientSemver(base) {
			return "beta", true
		}
		return "", false
	}
	if len(value) == 7 {
		isCommitID := true
		for _, r := range value {
			if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
				isCommitID = false
				break
			}
		}
		if isCommitID {
			return "devel", true
		}
	}
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return "", false
	}
	for _, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return "", false
		}
		if _, err := strconv.ParseUint(part, 10, 64); err != nil {
			return "", false
		}
	}
	return "stable", true
}

func betaVersionFormat(value string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "v") || strings.HasPrefix(value, "V") {
		value = value[1:]
	}
	if strings.HasSuffix(value, "-beta") {
		base := strings.TrimSuffix(value, "-beta")
		if len(base) == 14 && allVersionDigits(base) {
			return "timestamp"
		}
		return "semver"
	}
	return ""
}

func clientUpdateAvailable(current, published string) bool {
	currentChannel, currentOK := clientVersionChannel(current)
	publishedChannel, publishedOK := clientVersionChannel(published)
	if !currentOK || !publishedOK || currentChannel != publishedChannel {
		return true
	}
	if currentChannel == "beta" && betaVersionFormat(current) != betaVersionFormat(published) {
		return true
	}
	return compareVersions(current, published) < 0
}

func clientMinimumApplies(current, minimum string) bool {
	currentChannel, currentOK := clientVersionChannel(current)
	minimumChannel, minimumOK := clientVersionChannel(minimum)
	if !currentOK || !minimumOK || currentChannel != minimumChannel {
		return false
	}
	return currentChannel != "beta" || betaVersionFormat(current) == betaVersionFormat(minimum)
}

func warnClientChannelMismatch(lang, current, server string) {
	currentChannel, currentOK := clientVersionChannel(current)
	serverChannel, serverOK := clientVersionChannel(server)
	if currentOK && serverOK && (currentChannel != serverChannel || currentChannel == "beta" && betaVersionFormat(current) != betaVersionFormat(server)) {
		clientVersionChannelWarning.Do(func() {
			fmt.Fprintln(os.Stderr, updateText(lang, "channel_warning"))
		})
	}
}

func allVersionDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func validClientSemver(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' || !allVersionDigits(part) {
			return false
		}
		if _, err := strconv.ParseUint(part, 10, 64); err != nil {
			return false
		}
	}
	return true
}

func validateClientUpdateVersions(current, published, minimum string) error {
	anchor := published
	if anchor == "" {
		anchor = minimum
	}
	if anchor == "" {
		return nil
	}
	channel, ok := clientVersionChannel(anchor)
	if !ok {
		return errors.New(updateText(i18n.DefaultLanguage(), "invalid_update_version", "version", anchor))
	}
	_, ok = clientVersionChannel(current)
	if !ok {
		return errors.New(updateText(i18n.DefaultLanguage(), "invalid_installed_version", "version", current))
	}
	if minimum == "" {
		return nil
	}
	minimumChannel, ok := clientVersionChannel(minimum)
	if !ok {
		return errors.New(updateText(i18n.DefaultLanguage(), "invalid_minimum_version", "version", minimum))
	}
	if minimumChannel != channel {
		return errors.New(updateText(i18n.DefaultLanguage(), "minimum_channel_mismatch", "minimum", minimumChannel, "server", channel))
	}
	if channel == "beta" && betaVersionFormat(minimum) != betaVersionFormat(anchor) {
		return errors.New(updateText(i18n.DefaultLanguage(), "minimum_format_mismatch", "minimum", minimum, "server", anchor))
	}
	return nil
}

func logUpdateEvent(cfg *clientcfg.CLIConfig, event string, fields map[string]string) {
	path, err := clientcfg.GetConfiguredLogFile(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", event)
		return
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", event)
		return
	}
	record := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "event": event, "fields": fields}
	data, _ := json.Marshal(record)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err == nil {
		_, _ = f.Write(append(data, '\n'))
		_ = f.Close()
		_ = os.Chmod(path, 0600)
	}
	fmt.Fprintf(os.Stderr, "%s\n", data)
}

func stageClientBinary(currentPath, downloadedPath string) (string, error) {
	info, err := os.Stat(currentPath)
	if err != nil {
		return "", fmt.Errorf("stat current binary: %w", err)
	}
	stagedPath := filepath.Join(filepath.Dir(currentPath), "."+filepath.Base(currentPath)+".new")
	staged, err := os.OpenFile(stagedPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return "", fmt.Errorf("create replacement beside current binary: %w", err)
	}
	removeStaged := true
	defer func() {
		if removeStaged {
			_ = os.Remove(stagedPath)
		}
	}()
	if err := os.Chmod(stagedPath, info.Mode().Perm()); err != nil {
		_ = staged.Close()
		return "", fmt.Errorf("set replacement permissions: %w", err)
	}
	source, err := os.Open(downloadedPath)
	if err != nil {
		_ = staged.Close()
		return "", fmt.Errorf("open downloaded binary: %w", err)
	}
	_, copyErr := io.Copy(staged, source)
	closeSourceErr := source.Close()
	if copyErr != nil {
		_ = staged.Close()
		return "", fmt.Errorf("copy downloaded binary: %w", copyErr)
	}
	if closeSourceErr != nil {
		_ = staged.Close()
		return "", fmt.Errorf("close downloaded binary: %w", closeSourceErr)
	}
	if err := staged.Sync(); err != nil {
		_ = staged.Close()
		return "", fmt.Errorf("flush replacement binary: %w", err)
	}
	if err := staged.Close(); err != nil {
		return "", fmt.Errorf("close replacement binary: %w", err)
	}
	removeStaged = false
	return stagedPath, nil
}
