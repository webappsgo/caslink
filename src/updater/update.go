package updater

import (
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
	"time"
)

const (
	githubOrg  = "webappsgo"
	githubRepo = "caslink"
)

// apiBaseURL is the GitHub API host. It is an unexported var (not a const)
// so tests can point CheckForUpdate at an httptest.Server instead of the
// real network, the same way DoUpdateFor is already mockable via its
// caller-supplied asset URLs.
var apiBaseURL = "https://api.github.com"

// httpClientTimeout is the CheckForUpdate request timeout, overridable by
// tests that need a shorter bound than the production default.
var httpClientTimeout = 30 * time.Second

// Release represents a GitHub release.
type Release struct {
	TagName     string    `json:"tag_name"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []Asset   `json:"assets"`
}

// Asset is a release asset.
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// CheckForUpdate checks GitHub releases for a newer version.
// Returns nil, nil when already up to date.
func CheckForUpdate(ctx context.Context, currentVersion, branch string) (*Release, error) {
	return CheckForUpdateWithBuildEpoch(ctx, currentVersion, "0", branch)
}

// CheckForUpdateWithBuildEpoch checks for a manual update and uses the
// embedded build epoch to detect a newer rolling devel release.
func CheckForUpdateWithBuildEpoch(ctx context.Context, currentVersion, buildEpoch, branch string) (*Release, error) {
	canonical, ok := CanonicalBranch(branch)
	if !ok {
		return nil, fmt.Errorf("unknown update channel %q", branch)
	}
	releases, err := fetchReleases(ctx)
	if err != nil {
		return nil, err
	}
	return selectRelease(releases, currentVersion, buildEpoch, canonical, time.Time{}, 0), nil
}

// DoUpdate downloads and installs the update for the server binary.
// CheckForScheduledUpdate selects the newest release newer than the running
// version whose publication age meets the scheduled defer window. Manual
// update commands use CheckForUpdate and never call this function.
func CheckForScheduledUpdate(ctx context.Context, currentVersion, branch string, deferDays int, now time.Time) (*Release, error) {
	return CheckForScheduledUpdateWithBuildEpoch(ctx, currentVersion, "0", branch, deferDays, now)
}

// CheckForScheduledUpdateWithBuildEpoch applies scheduled deferral to stable
// and beta releases, and build-time comparison to the rolling devel tag.
func CheckForScheduledUpdateWithBuildEpoch(ctx context.Context, currentVersion, buildEpoch, branch string, deferDays int, now time.Time) (*Release, error) {
	canonical, ok := CanonicalBranch(branch)
	if !ok {
		return nil, fmt.Errorf("unknown update channel %q", branch)
	}
	releases, err := fetchReleases(ctx)
	if err != nil {
		return nil, err
	}
	if deferDays < 0 {
		deferDays = 0
	}
	return selectRelease(releases, currentVersion, buildEpoch, canonical, now.UTC(), deferDays), nil
}

func fetchReleases(ctx context.Context) ([]Release, error) {
	apiURL := fmt.Sprintf("%s/repos/%s/%s/releases", apiBaseURL, githubOrg, githubRepo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := (&http.Client{Timeout: httpClientTimeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API error: %d", resp.StatusCode)
	}
	var releases []Release
	if err := json.NewDecoder(resp.Body).Decode(&releases); err != nil {
		return nil, err
	}
	return releases, nil
}

func selectRelease(releases []Release, currentVersion, buildEpoch, branch string, now time.Time, deferDays int) *Release {
	eligible := make([]Release, 0, len(releases))
	cutoff := time.Time{}
	if branch != "devel" && deferDays > 0 {
		cutoff = now.Add(-time.Duration(deferDays) * 24 * time.Hour)
	}
	for _, release := range releases {
		if !matchesBranch(release, branch) {
			continue
		}
		if !cutoff.IsZero() && (release.PublishedAt.IsZero() || release.PublishedAt.After(cutoff)) {
			continue
		}
		eligible = append(eligible, release)
	}
	var candidate *Release
	switch branch {
	case "stable":
		for index := range eligible {
			if candidate == nil || compareReleaseTags(parseReleaseTag(eligible[index].TagName), parseReleaseTag(candidate.TagName)) > 0 {
				candidate = &eligible[index]
			}
		}
	case "beta":
		var stable, beta *Release
		for index := range eligible {
			tag := parseReleaseTag(eligible[index].TagName)
			switch tag.kind {
			case releaseTagStable:
				if stable == nil || compareReleaseTags(tag, parseReleaseTag(stable.TagName)) > 0 {
					stable = &eligible[index]
				}
			case releaseTagTimestampBeta, releaseTagSemverBeta:
				if beta == nil || betaTagIsNewer(eligible[index], *beta) {
					beta = &eligible[index]
				}
			}
		}
		if stable != nil && beta != nil {
			if stable.PublishedAt.After(beta.PublishedAt) || stable.PublishedAt.Equal(beta.PublishedAt) {
				candidate = stable
			} else {
				candidate = beta
			}
		} else if stable != nil {
			candidate = stable
		} else {
			candidate = beta
		}
	case "devel":
		for index := range eligible {
			if candidate == nil || eligible[index].PublishedAt.After(candidate.PublishedAt) {
				candidate = &eligible[index]
			}
		}
	}
	if candidate == nil || !releaseIsNewer(*candidate, currentVersion, buildEpoch, releases) {
		return nil
	}
	return candidate
}

func betaTagIsNewer(candidate, current Release) bool {
	left, right := parseReleaseTag(candidate.TagName), parseReleaseTag(current.TagName)
	if left.kind == right.kind {
		return compareReleaseTags(left, right) > 0
	}
	return candidate.PublishedAt.After(current.PublishedAt)
}

func releaseIsNewer(candidate Release, currentVersion, buildEpoch string, releases []Release) bool {
	candidateTag := parseReleaseTag(candidate.TagName)
	currentTag := parseReleaseTag(currentVersion)
	if candidateTag.kind == releaseTagInvalid {
		return false
	}
	if currentTag.kind != releaseTagInvalid && sameReleaseVersion(candidate.TagName, currentVersion) {
		return false
	}
	if currentTag.kind != releaseTagInvalid && candidateTag.kind == currentTag.kind && candidateTag.kind != releaseTagDevel {
		return compareReleaseTags(candidateTag, currentTag) > 0
	}
	var currentPublished time.Time
	if currentTag.kind != releaseTagDevel && currentTag.kind != releaseTagInvalid {
		for _, release := range releases {
			if sameReleaseVersion(release.TagName, currentVersion) {
				currentPublished = release.PublishedAt
				break
			}
		}
	}
	if currentPublished.IsZero() {
		epoch, err := strconv.ParseInt(strings.TrimSpace(buildEpoch), 10, 64)
		if err == nil && epoch > 0 {
			currentPublished = time.Unix(epoch, 0).UTC()
		}
	}
	if candidate.PublishedAt.IsZero() || currentPublished.IsZero() {
		return false
	}
	if candidateTag.kind == releaseTagDevel {
		return candidate.PublishedAt.After(currentPublished.Add(time.Hour))
	}
	return candidate.PublishedAt.After(currentPublished)
}

func DoUpdate(ctx context.Context, release *Release) error {
	return DoUpdateFor(ctx, release, GetBinaryName())
}

// DoUpdateFor downloads and installs the update for the named binary asset.
func DoUpdateFor(ctx context.Context, release *Release, assetName string) error {
	var downloadURL string
	var checksumURL string
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			downloadURL = asset.BrowserDownloadURL
		}
		if asset.Name == "checksums.txt" || asset.Name == "SHA256SUMS" {
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if downloadURL == "" {
		return fmt.Errorf("no binary found for %s/%s in release %s", runtime.GOOS, runtime.GOARCH, release.TagName)
	}
	// Checksum verification is MANDATORY (PART 23): refuse to replace the running
	// binary when the release ships no checksum asset — an update we cannot verify
	// is never installed.
	if checksumURL == "" {
		return fmt.Errorf("no checksum asset found for %s - refusing unverified update", assetName)
	}

	tmpFile, err := os.CreateTemp(os.TempDir(), "caslink-update-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	client := &http.Client{Timeout: 5 * time.Minute}
	req, err := http.NewRequestWithContext(ctx, "GET", downloadURL, nil)
	if err != nil {
		return err
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: unexpected status %s", resp.Status)
	}

	if _, err := io.Copy(tmpFile, resp.Body); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to download: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temporary update file: %w", err)
	}

	// Checksum verification is mandatory — checksumURL is guaranteed non-empty above.
	if err := verifyChecksumFromURL(ctx, client, tmpPath, assetName, checksumURL); err != nil {
		return fmt.Errorf("checksum verification failed: %w", err)
	}

	return installUpdatedBinary(tmpPath)
}

type stagedRelease struct {
	Tag string `json:"tag"`
}

// StagedBinaryPath returns the server candidate path inside the update area.
func StagedBinaryPath(dataDir string) string {
	return filepath.Join(dataDir, "update", "caslink.new")
}

// StagedUpdateMetadataPath returns the file containing only the validated
// release tag for a staged server candidate.
func StagedUpdateMetadataPath(dataDir string) string {
	return filepath.Join(dataDir, "update", "release.json")
}

// StageUpdate downloads and verifies the current server binary into the
// service-writable update area. Caller-provided release assets are ignored;
// only the validated tag is used to fetch trusted official release metadata.
func StageUpdate(ctx context.Context, release *Release, dataDir string) error {
	if release == nil || !validReleaseTag(release.TagName) {
		return errors.New("release has an invalid tag")
	}
	updateDir, err := ensureStagedUpdateDir(dataDir)
	if err != nil {
		return err
	}
	stagedPath := StagedBinaryPath(dataDir)
	metadataPath := StagedUpdateMetadataPath(dataDir)
	for _, path := range []string{stagedPath, metadataPath} {
		if _, err := os.Lstat(path); err == nil {
			return errors.New("a staged server update already exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect staged update path: %w", err)
		}
	}
	official, err := fetchReleaseByTag(ctx, release.TagName)
	if err != nil {
		return fmt.Errorf("fetch official release metadata: %w", err)
	}
	if official.TagName != release.TagName {
		return errors.New("official release tag does not match requested tag")
	}
	assetName := GetBinaryName()
	binaryAsset, checksumAsset, err := releaseUpdateAssets(official, assetName)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(updateDir, ".caslink-download-*")
	if err != nil {
		return fmt.Errorf("create staged update temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	client := releaseHTTPClient()
	if err := downloadReleaseAsset(ctx, client, tmp, binaryAsset.BrowserDownloadURL); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("download server update: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync staged server update: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close staged server update: %w", err)
	}
	if err := verifyReleaseAssetChecksum(ctx, client, tmpPath, assetName, checksumAsset.BrowserDownloadURL); err != nil {
		return fmt.Errorf("verify staged server update: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return fmt.Errorf("make staged server update executable: %w", err)
		}
	}
	if err := os.Link(tmpPath, stagedPath); err != nil {
		return fmt.Errorf("install staged server update: %w", err)
	}
	if err := os.Remove(tmpPath); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("finalize staged server binary: %w", err)
	}
	metadata, err := json.Marshal(stagedRelease{Tag: official.TagName})
	if err != nil {
		return fmt.Errorf("encode staged release metadata: %w", err)
	}
	if err := writePrivateAtomic(metadataPath, metadata); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("persist staged release tag: %w", err)
	}
	return nil
}

// LoadAndVerifyStagedUpdate validates tag-only metadata, refetches the exact
// official release, verifies the candidate against its checksum asset, then
// returns the official release record.
func LoadAndVerifyStagedUpdate(ctx context.Context, dataDir string) (*Release, error) {
	_, err := ensureStagedUpdateDir(dataDir)
	if err != nil {
		return nil, err
	}
	metadataPath := StagedUpdateMetadataPath(dataDir)
	metadataFile, err := os.Open(metadataPath)
	if err != nil {
		return nil, fmt.Errorf("open staged release metadata: %w", err)
	}
	var metadata stagedRelease
	decoder := json.NewDecoder(io.LimitReader(metadataFile, 4097))
	decoder.DisallowUnknownFields()
	decodeErr := decoder.Decode(&metadata)
	if decodeErr == nil {
		if err := decoder.Decode(new(any)); err != io.EOF {
			decodeErr = errors.New("staged release metadata must contain exactly one object")
		}
	}
	closeErr := metadataFile.Close()
	if decodeErr != nil {
		return nil, fmt.Errorf("decode staged release metadata: %w", decodeErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close staged release metadata: %w", closeErr)
	}
	if !validReleaseTag(metadata.Tag) {
		return nil, errors.New("staged release metadata has an invalid tag")
	}
	official, err := fetchReleaseByTag(ctx, metadata.Tag)
	if err != nil {
		return nil, fmt.Errorf("refetch official staged release metadata: %w", err)
	}
	if official.TagName != metadata.Tag {
		return nil, errors.New("official staged release tag does not match metadata")
	}
	assetName := GetBinaryName()
	_, checksumAsset, err := releaseUpdateAssets(official, assetName)
	if err != nil {
		return nil, err
	}
	if err := verifyReleaseAssetChecksum(ctx, releaseHTTPClient(), StagedBinaryPath(dataDir), assetName, checksumAsset.BrowserDownloadURL); err != nil {
		return nil, err
	}
	return official, nil
}

// VerifyStagedUpdate is the error-only compatibility wrapper for
// LoadAndVerifyStagedUpdate.
func VerifyStagedUpdate(ctx context.Context, dataDir string) error {
	_, err := LoadAndVerifyStagedUpdate(ctx, dataDir)
	return err
}

func validReleaseTag(tag string) bool {
	if tag == "" || tag == "." || tag == ".." {
		return false
	}
	for _, r := range tag {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func fetchReleaseByTag(ctx context.Context, tag string) (*Release, error) {
	if !validReleaseTag(tag) {
		return nil, errors.New("invalid release tag")
	}
	base, err := url.Parse(apiBaseURL)
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.Path != "" && base.Path != "/" || (base.Scheme != "https" || !strings.EqualFold(base.Hostname(), "api.github.com") || base.Port() != "") && !isLoopbackHTTP(base) {
		return nil, errors.New("GitHub API base URL is invalid")
	}
	apiURL := strings.TrimRight(apiBaseURL, "/") + "/repos/" + githubOrg + "/" + githubRepo + "/releases/tags/" + url.PathEscape(tag)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := releaseAPIHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub release API returned %s", resp.Status)
	}
	var release Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&release); err != nil {
		return nil, fmt.Errorf("decode GitHub release metadata: %w", err)
	}
	return &release, nil
}

func releaseUpdateAssets(release *Release, binaryName string) (Asset, Asset, error) {
	var binaryAsset, checksumAsset Asset
	for _, asset := range release.Assets {
		if asset.Name == binaryName {
			binaryAsset = asset
		}
		if asset.Name == "checksums.txt" || asset.Name == "SHA256SUMS" {
			checksumAsset = asset
		}
	}
	if binaryAsset.BrowserDownloadURL == "" {
		return Asset{}, Asset{}, fmt.Errorf("official release has no binary asset %s", binaryName)
	}
	if checksumAsset.BrowserDownloadURL == "" {
		return Asset{}, Asset{}, errors.New("official release has no checksum asset")
	}
	return binaryAsset, checksumAsset, nil
}

func releaseHTTPClient() *http.Client {
	base, _ := url.Parse(apiBaseURL)
	allowLoopbackHTTP := isLoopbackHTTP(base)
	return &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many release asset redirects")
		}
		if req.URL.Scheme != "https" && (!allowLoopbackHTTP || !isLoopbackHTTP(req.URL)) {
			return errors.New("release asset redirect must use HTTPS")
		}
		if req.URL.Scheme == "https" && !isGitHubAssetHost(req.URL.Hostname()) {
			return errors.New("release asset redirect has an untrusted host")
		}
		return nil
	}}
}

func releaseAPIHTTPClient() *http.Client {
	base, _ := url.Parse(apiBaseURL)
	allowLoopbackHTTP := isLoopbackHTTP(base)
	return &http.Client{Timeout: httpClientTimeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many GitHub API redirects")
		}
		if allowLoopbackHTTP && isLoopbackHTTP(req.URL) {
			return nil
		}
		if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Hostname(), "api.github.com") || req.URL.Port() != "" {
			return errors.New("GitHub API redirect has an untrusted destination")
		}
		return nil
	}}
}

func isLoopbackHTTP(u *url.URL) bool {
	if u == nil || u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

func validReleaseAssetURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("release asset URL is invalid")
	}
	if u.Scheme != "https" && (!isLoopbackHTTP(mustParseURL(apiBaseURL)) || !isLoopbackHTTP(u)) {
		return errors.New("release asset URL must use HTTPS")
	}
	if u.Scheme == "https" && !strings.EqualFold(u.Hostname(), "github.com") {
		return errors.New("release asset URL has an untrusted host")
	}
	if u.Scheme == "https" && !strings.HasPrefix(u.EscapedPath(), "/"+githubOrg+"/"+githubRepo+"/releases/download/") {
		return errors.New("release asset URL is outside the official repository")
	}
	return nil
}

func isGitHubAssetHost(host string) bool {
	host = strings.ToLower(host)
	return host == "github.com" || host == "release-assets.githubusercontent.com" || strings.HasSuffix(host, ".githubusercontent.com")
}

func mustParseURL(raw string) *url.URL {
	u, _ := url.Parse(raw)
	return u
}

func downloadReleaseAsset(ctx context.Context, client *http.Client, destination *os.File, assetURL string) error {
	if err := validReleaseAssetURL(assetURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("release asset download returned %s", resp.Status)
	}
	if _, err := io.Copy(destination, io.LimitReader(resp.Body, 512<<20)); err != nil {
		return err
	}
	return nil
}

func verifyReleaseAssetChecksum(ctx context.Context, client *http.Client, filePath, assetName, checksumURL string) error {
	if err := validReleaseAssetURL(checksumURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("checksum asset download returned %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 || parts[1] != assetName && parts[1] != "./"+assetName {
			continue
		}
		if len(parts[0]) != sha256.Size*2 {
			return errors.New("release checksum is not a SHA-256 digest")
		}
		if _, err := hex.DecodeString(parts[0]); err != nil {
			return errors.New("release checksum is not a hexadecimal SHA-256 digest")
		}
		return verifyFileChecksum(filePath, parts[0])
	}
	return fmt.Errorf("official checksum manifest has no exact entry for %q", assetName)
}

func ensureStagedUpdateDir(dataDir string) (string, error) {
	if !filepath.IsAbs(dataDir) {
		return "", errors.New("data directory must be absolute")
	}
	dataInfo, err := os.Lstat(dataDir)
	if err != nil {
		return "", fmt.Errorf("inspect data directory: %w", err)
	}
	if !dataInfo.IsDir() || dataInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("data directory is not a real directory")
	}
	updateDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return "", fmt.Errorf("create update directory: %w", err)
	}
	updateInfo, err := os.Lstat(updateDir)
	if err != nil || !updateInfo.IsDir() || updateInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("update directory is not a real directory")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(updateDir, 0o700); err != nil {
			return "", fmt.Errorf("secure update directory: %w", err)
		}
	}
	return updateDir, nil
}

func writePrivateAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".release-metadata-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmpPath, path); err != nil {
		return err
	}
	if err := os.Remove(tmpPath); err != nil {
		_ = os.Remove(path)
		return err
	}
	dirFile, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = dirFile.Close() }()
	if err := dirFile.Sync(); err != nil {
		return err
	}
	return nil
}

// currentExecutable resolves the path of the running binary. It is a
// package-level seam so tests can point installUpdatedBinary at a synthetic
// file instead of the real test binary, exercising the full install path
// without a network round trip.
var currentExecutable = os.Executable

// installUpdatedBinary makes the freshly downloaded binary at tmpPath
// executable, resolves the running binary's real (symlink-free) path, and
// atomically replaces it. Split out of DoUpdateFor so the post-download
// install path is unit-testable without downloading anything.
func installUpdatedBinary(tmpPath string) error {
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0755); err != nil {
			return fmt.Errorf("failed to set permissions: %w", err)
		}
	}

	currentPath, err := currentExecutable()
	if err != nil {
		return fmt.Errorf("failed to get executable path: %w", err)
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fmt.Errorf("failed to resolve symlinks: %w", err)
	}

	return replaceBinary(currentPath, tmpPath)
}

// GetBinaryName returns the expected release asset name for the server binary.
func GetBinaryName() string {
	return BinaryNameFor("caslink")
}

// GetClientBinaryName returns the expected release asset name for the CLI binary.
func GetClientBinaryName() string {
	return BinaryNameFor("caslink-cli")
}

// BinaryNameFor returns the platform-specific asset name for a given binary prefix.
func BinaryNameFor(prefix string) string {
	name := fmt.Sprintf("%s-%s-%s", prefix, runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

func matchesBranch(r Release, branch string) bool {
	canonical, ok := CanonicalBranch(branch)
	if !ok {
		return false
	}
	branch = canonical
	switch branch {
	case "beta":
		tag := parseReleaseTag(r.TagName)
		return tag.kind == releaseTagTimestampBeta || tag.kind == releaseTagSemverBeta || isStableRelease(r)
	case "devel":
		tag := parseReleaseTag(r.TagName)
		return tag.kind == releaseTagDevel || tag.kind == releaseTagTimestampBeta || tag.kind == releaseTagSemverBeta || isStableRelease(r)
	default:
		return isStableRelease(r)
	}
}

func isStableRelease(release Release) bool {
	return !release.Prerelease && parseReleaseTag(release.TagName).kind == releaseTagStable
}

// CanonicalBranch validates and normalizes an update-channel name.
func CanonicalBranch(branch string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "", "stable":
		return "stable", true
	case "beta":
		return "beta", true
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", true
	default:
		return "", false
	}
}

func verifyChecksumFromURL(ctx context.Context, client *http.Client, filePath, assetName, checksumURL string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", checksumURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	var expectedHash string
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Fields(line)
		if len(parts) == 2 && (parts[1] == assetName || parts[1] == "./"+assetName || strings.HasSuffix(parts[1], assetName)) {
			expectedHash = parts[0]
			break
		}
	}
	// Fail closed: a missing checksum entry means we cannot verify the
	// downloaded binary, so refuse the update rather than replacing the
	// running executable with unverified content.
	if expectedHash == "" {
		return fmt.Errorf("no checksum entry found for %q; refusing unverified update", assetName)
	}

	return verifyFileChecksum(filePath, expectedHash)
}

func verifyFileChecksum(filePath, expectedHash string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}

	actualHash := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actualHash, expectedHash) {
		return fmt.Errorf("checksum mismatch: expected %s, got %s", strings.ToLower(expectedHash), actualHash)
	}
	return nil
}
