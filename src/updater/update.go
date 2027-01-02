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

	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/paths"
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
	var releases []Release
	err := httpretry.DoWithResponse(ctx, &http.Client{Timeout: httpClientTimeout}, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, apiURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github.v3+json")
		return req, nil
	}, func(resp *http.Response) error {
		releases = nil
		if resp.StatusCode == http.StatusNotFound {
			return nil
		}
		if resp.StatusCode != http.StatusOK {
			return httpretry.StatusError(resp)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&releases)
	})
	if err != nil {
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

	tempRoot, err := paths.GetProjectTempRoot()
	if err != nil {
		return fmt.Errorf("failed to resolve update temp root: %w", err)
	}
	runsDir := filepath.Join(tempRoot, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return fmt.Errorf("failed to create update run directory: %w", err)
	}
	tmpDir, err := os.MkdirTemp(runsDir, "caslink-")
	if err != nil {
		return fmt.Errorf("failed to create update run directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	tmpPath := filepath.Join(tmpDir, "update.bin")
	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}

	client := &http.Client{Timeout: 5 * time.Minute}
	err = httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, downloadURL, nil)
	}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return httpretry.StatusError(resp)
		}
		if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := tmpFile.Truncate(0); err != nil {
			return err
		}
		_, err := io.Copy(tmpFile, resp.Body)
		return err
	})
	if err != nil {
		_ = tmpFile.Close()
		var statusError *httpretry.HTTPStatusError
		if errors.As(err, &statusError) {
			return fmt.Errorf("download failed: unexpected status HTTP %d", statusError.Status)
		}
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

// StagedBinaryPath returns the server candidate path inside the update area.
func StagedBinaryPath(dataDir string) string {
	return filepath.Join(dataDir, "update", "caslink.new")
}

// StagedDigestPath returns the informational SHA-256 file for a staged server candidate.
func StagedDigestPath(dataDir string) string {
	return StagedBinaryPath(dataDir) + ".sha256"
}

// StagedUpdateMetadataPath returns the version selector for a staged server candidate.
func StagedUpdateMetadataPath(dataDir string) string {
	return StagedBinaryPath(dataDir) + ".version"
}

// ReadStagedVersionSelector reads the service-owned version selector without
// following a link and rejects values that cannot safely identify a release.
func ReadStagedVersionSelector(dataDir string, expectedUID uint32) (string, error) {
	file, err := openStagedFile(filepath.Join(dataDir, "update"), filepath.Base(StagedUpdateMetadataPath(dataDir)))
	if err != nil {
		return "", err
	}
	if err := validateStagedFileOwner(file, expectedUID); err != nil {
		_ = file.Close()
		return "", err
	}
	info, err := file.Stat()
	if err != nil || info.Size() > 64 {
		_ = file.Close()
		if err != nil {
			return "", err
		}
		return "", errors.New("staged version selector exceeds 64 bytes")
	}
	data, err := io.ReadAll(io.LimitReader(file, 65))
	closeErr := file.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	version := strings.TrimSuffix(string(data), "\n")
	if len(data) > 64 || strings.ContainsAny(version, "\r\n") || !validReleaseTag(version) {
		return "", errors.New("staged version selector is invalid")
	}
	return version, nil
}

// StageUpdate downloads and verifies the current server binary into the
// service-writable update area. Caller-provided release assets are ignored;
// only the validated tag is used to fetch trusted official release metadata.
func StageUpdate(ctx context.Context, release *Release, dataDir string) (resultErr error) {
	if release == nil || !validReleaseTag(release.TagName) {
		return errors.New("release has an invalid tag")
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve installed binary before staging: %w", err)
	}
	if resolved, resolveErr := filepath.EvalSymlinks(executable); resolveErr == nil {
		executable = resolved
	} else {
		return fmt.Errorf("resolve installed binary before staging: %w", resolveErr)
	}
	if _, err := os.Lstat(PendingUpdatePath(executable)); err == nil {
		return errors.New("a server update is already pending")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect pending update before staging: %w", err)
	}
	if failed, err := ReadStagedUpdateFailure(dataDir); err == nil {
		if failed.Version == release.TagName {
			return fmt.Errorf("release %s already failed startup verification; waiting for a newer release", release.TagName)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read failed staged update state: %w", err)
	}
	defer func() {
		if resultErr == nil {
			return
		}
		cleanupErr := removeStagedFiles(dataDir)
		failureErr := WriteStagedUpdateFailure(dataDir, StagedUpdateFailure{
			Version: release.TagName, FailureStage: "staging", Reason: "staged update download or checksum failed",
		})
		resultErr = errors.Join(resultErr, cleanupErr, failureErr)
	}()
	updateDir, err := ensureStagedUpdateDir(dataDir)
	if err != nil {
		return err
	}
	stagedPath := StagedBinaryPath(dataDir)
	metadataPath := StagedUpdateMetadataPath(dataDir)
	digestPath := StagedDigestPath(dataDir)
	if err := removeStagedFiles(dataDir); err != nil {
		return fmt.Errorf("remove stale staged update before staging a new release: %w", err)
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
	digest, err := fileSHA256(tmpPath)
	if err != nil {
		return fmt.Errorf("calculate staged server update digest: %w", err)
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
	if err := writePrivateAtomic(digestPath, []byte(digest+"\n")); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("persist informational staged digest: %w", err)
	}
	if err := writePrivateAtomic(metadataPath, []byte(official.TagName+"\n")); err != nil {
		_ = os.Remove(stagedPath)
		_ = os.Remove(digestPath)
		return fmt.Errorf("persist staged version selector: %w", err)
	}
	if failed, failureErr := ReadStagedUpdateFailure(dataDir); failureErr == nil && failed.AuditRecorded && failed.NotificationSent {
		if err := os.Remove(StagedUpdateFailurePath(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clear reported staged update failure state: %w", err)
		}
	} else if failureErr != nil && !errors.Is(failureErr, os.ErrNotExist) {
		return fmt.Errorf("read previous staged update failure state: %w", failureErr)
	}
	return nil
}

func removeStagedFiles(dataDir string) error {
	for _, path := range []string{StagedBinaryPath(dataDir), StagedDigestPath(dataDir), StagedUpdateMetadataPath(dataDir)} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

// PrepareStagedUpdate validates untrusted staged files, copies the binary from
// its opened descriptor to protected install storage, and verifies that copy.
func PrepareStagedUpdate(ctx context.Context, dataDir, protectedDir, branch string, expectedUID uint32) (*Release, string, error) {
	if _, err := ensureStagedUpdateDir(dataDir); err != nil {
		return nil, "", err
	}
	version, err := ReadStagedVersionSelector(dataDir, expectedUID)
	if err != nil {
		return nil, "", fmt.Errorf("read staged version selector: %w", err)
	}
	if !validVersionForBranch(version, branch) {
		return nil, "", errors.New("staged version selector is invalid for the active update channel")
	}
	stagedFile, err := openStagedFile(filepath.Join(dataDir, "update"), filepath.Base(StagedBinaryPath(dataDir)))
	if err != nil {
		return nil, "", fmt.Errorf("open staged server binary: %w", err)
	}
	if err := validateStagedFileOwner(stagedFile, expectedUID); err != nil {
		_ = stagedFile.Close()
		return nil, "", fmt.Errorf("validate staged server binary owner: %w", err)
	}
	stagedInfo, err := stagedFile.Stat()
	if err != nil || !stagedInfo.Mode().IsRegular() {
		_ = stagedFile.Close()
		if err != nil {
			return nil, "", fmt.Errorf("inspect staged server binary: %w", err)
		}
		return nil, "", errors.New("staged server binary is not a regular file")
	}
	if err := os.MkdirAll(protectedDir, 0o700); err != nil {
		_ = stagedFile.Close()
		return nil, "", fmt.Errorf("create protected update directory: %w", err)
	}
	protected, err := os.CreateTemp(protectedDir, ".caslink-verified-update-*")
	if err != nil {
		_ = stagedFile.Close()
		return nil, "", fmt.Errorf("create protected update copy: %w", err)
	}
	protectedPath := protected.Name()
	keepProtected := false
	defer func() {
		if !keepProtected {
			_ = os.Remove(protectedPath)
		}
	}()
	if err := protected.Chmod(0o600); err != nil {
		_ = stagedFile.Close()
		_ = protected.Close()
		return nil, "", fmt.Errorf("secure protected update copy: %w", err)
	}
	if _, err := io.Copy(protected, stagedFile); err != nil {
		_ = stagedFile.Close()
		_ = protected.Close()
		return nil, "", fmt.Errorf("copy staged server binary from open file: %w", err)
	}
	if err := stagedFile.Close(); err != nil {
		_ = protected.Close()
		return nil, "", fmt.Errorf("close staged server binary: %w", err)
	}
	if err := protected.Sync(); err != nil {
		_ = protected.Close()
		return nil, "", fmt.Errorf("sync protected update copy: %w", err)
	}
	if err := protected.Close(); err != nil {
		return nil, "", fmt.Errorf("close protected update copy: %w", err)
	}
	official, err := fetchReleaseByTag(ctx, version)
	if err != nil {
		return nil, "", fmt.Errorf("fetch official staged release: %w", err)
	}
	if official.TagName != version {
		return nil, "", errors.New("official staged release tag does not match version selector")
	}
	assetName := GetBinaryName()
	_, checksumAsset, err := releaseUpdateAssets(official, assetName)
	if err != nil {
		return nil, "", err
	}
	if err := verifyReleaseAssetChecksum(ctx, releaseHTTPClient(), protectedPath, assetName, checksumAsset.BrowserDownloadURL); err != nil {
		return nil, "", fmt.Errorf("verify protected update copy: %w", err)
	}
	keepProtected = true
	return official, protectedPath, nil
}

// LoadAndVerifyStagedUpdate validates and verifies a staged update without
// returning a path that could later be reopened from untrusted staging storage.
func LoadAndVerifyStagedUpdate(ctx context.Context, dataDir string) (*Release, error) {
	release, protectedPath, err := PrepareStagedUpdate(ctx, dataDir, filepath.Join(dataDir, "update"), "devel", uint32(os.Getuid()))
	if err != nil {
		return nil, err
	}
	if err := os.Remove(protectedPath); err != nil {
		return nil, fmt.Errorf("remove protected verification copy: %w", err)
	}
	return release, nil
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

func validVersionForBranch(version, branch string) bool {
	canonical, ok := CanonicalBranch(branch)
	if !ok {
		return false
	}
	tag := parseReleaseTag(version)
	switch canonical {
	case "stable":
		return tag.kind == releaseTagStable
	case "beta":
		return tag.kind == releaseTagStable || tag.kind == releaseTagSemverBeta || tag.kind == releaseTagTimestampBeta
	case "devel":
		return tag.kind != releaseTagInvalid
	default:
		return false
	}
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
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
	var release Release
	err = httpretry.DoWithResponse(ctx, releaseAPIHTTPClient(), 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, apiURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github.v3+json")
		return req, nil
	}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return httpretry.StatusError(resp)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
		if err != nil {
			return err
		}
		if len(data) > 2<<20 {
			return errors.New("GitHub release metadata exceeds size limit")
		}
		return json.Unmarshal(data, &release)
	})
	if err != nil {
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
	return httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, assetURL, nil)
	}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return httpretry.StatusError(resp)
		}
		if _, err := destination.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := destination.Truncate(0); err != nil {
			return err
		}
		written, err := io.Copy(destination, io.LimitReader(resp.Body, (512<<20)+1))
		if err != nil {
			return err
		}
		if written > 512<<20 {
			return errors.New("release asset exceeds size limit")
		}
		return nil
	})
}

func verifyReleaseAssetChecksum(ctx context.Context, client *http.Client, filePath, assetName, checksumURL string) error {
	if err := validReleaseAssetURL(checksumURL); err != nil {
		return err
	}
	var data []byte
	err := httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, checksumURL, nil)
	}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return httpretry.StatusError(resp)
		}
		var readErr error
		data, readErr = io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if readErr == nil && len(data) > 1<<20 {
			return errors.New("release checksum manifest exceeds size limit")
		}
		return readErr
	})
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
	var data []byte
	err := httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, checksumURL, nil)
	}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return httpretry.StatusError(resp)
		}
		var readErr error
		data, readErr = io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if readErr == nil && len(data) > 1<<20 {
			return errors.New("checksum manifest exceeds size limit")
		}
		return readErr
	})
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
