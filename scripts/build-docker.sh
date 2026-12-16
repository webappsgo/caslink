#!/usr/bin/env bash
# @@License : MIT
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

IMAGE_NAME="caslink"
TARGET="production"
PLATFORMS="linux/amd64,linux/arm64"
REGISTRY="${REGISTRY:-}"
NO_CACHE="false"
SINGLE_ARCH="false"

if [[ -z "${VERSION:-}" ]]; then
	if [[ -s "$PROJECT_ROOT/release.txt" ]]; then
		VERSION="$(<"$PROJECT_ROOT/release.txt")"
	elif COMMIT_VERSION="$(git -C "$PROJECT_ROOT" rev-parse --short=7 HEAD 2>/dev/null)"; then
		VERSION="$COMMIT_VERSION"
	else
		VERSION="devel"
	fi
fi

COMMIT_ID="${COMMIT_ID:-$(git -C "$PROJECT_ROOT" rev-parse --short=7 HEAD 2>/dev/null || printf 'N/A')}"
BUILD_EPOCH="$(date -u +%s)"
case "$(uname -s)" in
	Darwin|FreeBSD|OpenBSD|NetBSD)
		BUILD_DATE="$(date -u -r "$BUILD_EPOCH" +"%Y-%m-%dT%H:%M:%SZ")"
		;;
	*)
		BUILD_DATE="$(date -u -d "@$BUILD_EPOCH" +"%Y-%m-%dT%H:%M:%SZ")"
		;;
esac
if [[ -f "$PROJECT_ROOT/site.txt" ]]; then
	OFFICIAL_SITE="$(<"$PROJECT_ROOT/site.txt")"
else
	OFFICIAL_SITE="${OFFICIAL_SITE:-}"
fi

__help() {
	cat <<EOF
Usage: build-docker.sh [OPTIONS]

Build Caslink Docker images with Docker Buildx. Multi-platform builds are
stored in the Buildx cache. A single-platform build is loaded into Docker.

Options:
  -h, --help                  Show this help
  -t, --target TARGET         production, development, or all (default: production)
  -v, --version VERSION       Version (default: VERSION env, release.txt, or git revision)
  -r, --registry REGISTRY     Registry or image prefix (default: caslink)
      --platforms PLATFORMS   Comma-separated targets (default: linux/amd64,linux/arm64)
      --single-arch           Build for the current host architecture and load locally
      --no-cache              Build without using the layer cache

Environment:
  VERSION       Image version; defaults to release.txt, the short Git revision, or devel
  COMMIT_ID     Commit identifier embedded in the image; defaults to the short Git revision
  REGISTRY      Registry or image prefix, overridden by --registry when provided
  OFFICIAL_SITE Official site embedded in the image; site.txt takes precedence when present
EOF
}

print_status() {
	printf '[INFO] %s\n' "$1"
}

print_error() {
	printf '[ERROR] %s\n' "$1" >&2
}

check_dependencies() {
	local dependency
	for dependency in docker git; do
		if ! command -v "$dependency" >/dev/null 2>&1; then
			print_error "Required command is missing: $dependency"
			return 1
		fi
	done
	if ! docker version >/dev/null 2>&1; then
		print_error "Docker is unavailable or the daemon is not running."
		return 1
	fi
	if ! docker buildx version >/dev/null 2>&1; then
		print_error "Docker Buildx is required."
		return 1
	fi
}

build_image() {
	local target="$1"
	local dockerfile="$2"
	local image_prefix="$3"
	local image_tag="$4"
	local -a build_args

	if [[ ! -f "$PROJECT_ROOT/$dockerfile" ]]; then
		print_error "Dockerfile is missing: $dockerfile"
		return 1
	fi

	build_args=(
		buildx build
		--file "$PROJECT_ROOT/$dockerfile"
		--platform "$PLATFORMS"
		--build-arg "VERSION=$VERSION"
		--build-arg "BUILD_DATE=$BUILD_DATE"
		--build-arg "BUILD_EPOCH=$BUILD_EPOCH"
		--build-arg "COMMIT_ID=$COMMIT_ID"
		--build-arg "OFFICIAL_SITE=$OFFICIAL_SITE"
		--tag "$image_prefix:$image_tag"
	)
	if [[ "$NO_CACHE" == "true" ]]; then
		build_args+=(--no-cache)
	fi
	if [[ "$SINGLE_ARCH" == "true" ]]; then
		build_args+=(--load)
	fi

	print_status "Building $target image $image_prefix:$image_tag for $PLATFORMS"
	docker "${build_args[@]}" "$PROJECT_ROOT"
}

while (($# > 0)); do
	case "$1" in
		-h|--help)
			__help
			exit 0
			;;
		-t|--target)
			if (($# < 2)); then
				print_error "$1 requires a value."
				exit 2
			fi
			TARGET="$2"
			shift 2
			;;
		-v|--version)
			if (($# < 2)); then
				print_error "$1 requires a value."
				exit 2
			fi
			VERSION="$2"
			shift 2
			;;
		-r|--registry)
			if (($# < 2)); then
				print_error "$1 requires a value."
				exit 2
			fi
			REGISTRY="$2"
			shift 2
			;;
		--platforms)
			if (($# < 2)); then
				print_error "$1 requires a value."
				exit 2
			fi
			PLATFORMS="$2"
			shift 2
			;;
		--single-arch)
			SINGLE_ARCH="true"
			case "$(uname -m)" in
				x86_64) PLATFORMS="linux/amd64" ;;
				aarch64|arm64) PLATFORMS="linux/arm64" ;;
				*) print_error "Unsupported host architecture: $(uname -m)"; exit 69 ;;
			esac
			shift
			;;
		--no-cache)
			NO_CACHE="true"
			shift
			;;
		*)
			print_error "Unknown option: $1"
			__help >&2
			exit 2
			;;
	esac
done

case "$TARGET" in
	production|development|all) ;;
	*)
		print_error "Target must be production, development, or all."
		exit 2
		;;
esac

if [[ -n "$REGISTRY" ]]; then
	IMAGE_NAME="${REGISTRY%/}/$IMAGE_NAME"
fi

check_dependencies

case "$TARGET" in
	production)
		build_image production docker/Dockerfile "$IMAGE_NAME" "$VERSION"
		build_image production docker/Dockerfile "$IMAGE_NAME" latest
		;;
	development)
		build_image development docker/Dockerfile.dev "$IMAGE_NAME" devel
		;;
	all)
		build_image production docker/Dockerfile "$IMAGE_NAME" "$VERSION"
		build_image production docker/Dockerfile "$IMAGE_NAME" latest
		build_image development docker/Dockerfile.dev "$IMAGE_NAME" devel
		;;
esac
