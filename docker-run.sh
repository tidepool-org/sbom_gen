#!/bin/sh
set -eu

usage() {
  cat <<'EOF'
Run unified SBOM generation in Docker with minimal setup.

Usage:
  ./docker-run.sh --repo-url <git-url> [options]

Required:
  --repo-url URL          Git clone URL for target repository

Optional:
  --repo-ref REF          Branch/tag/commit to checkout
  --output-dir DIR        Host output directory (default: ./artifacts_out)
  --image TAG             Docker image tag (default: tidepool-sbom:latest)
  --project-name NAME     Override root package name
  --namespace-base URI    SPDX namespace base
  --scheme-path PATH      xcscheme path relative to cloned repo
  --include-test-deps     Include test-only SwiftPM dependencies
  --no-coverage-check     Disable coverage analysis (GHSA + OSV)
  --interactive-miss-review
                          Show unresolved misses and prompt for markdown update (TTY only)
  --fail-on-coverage-miss Exit non-zero when unresolved misses remain
  --github-token TOKEN    GitHub token for GHSA lookups in container (less secure than env pass-through)
  --ipa PATH              Host path to .ipa (mounted read-only)
  --app-path PATH         Host path to unpacked .app directory (mounted read-only)
  --build                 Build the Docker image before running
  -h, --help              Show this help

Examples:
  ./docker-run.sh --build --repo-url https://github.com/tidepool-org/LoopWorkspaceApex.git
  ./docker-run.sh --repo-url https://github.com/tidepool-org/LoopWorkspaceApex.git --repo-ref main --ipa /abs/path/Loop.ipa
EOF
}

REPO_URL=""
REPO_REF=""
OUTPUT_DIR="./artifacts_out"
IMAGE_TAG="tidepool-sbom:latest"
PROJECT_NAME=""
NAMESPACE_BASE=""
SCHEME_PATH=""
INCLUDE_TEST_DEPS="0"
COVERAGE_CHECK="1"
INTERACTIVE_MISS_REVIEW="0"
FAIL_ON_COVERAGE_MISS="0"
GITHUB_TOKEN_VALUE=""
IPA_HOST_PATH=""
APP_HOST_PATH=""
DO_BUILD="0"

while [ $# -gt 0 ]; do
  case "$1" in
    --repo-url) REPO_URL="${2:-}"; shift 2 ;;
    --repo-ref) REPO_REF="${2:-}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:-}"; shift 2 ;;
    --image) IMAGE_TAG="${2:-}"; shift 2 ;;
    --project-name) PROJECT_NAME="${2:-}"; shift 2 ;;
    --namespace-base) NAMESPACE_BASE="${2:-}"; shift 2 ;;
    --scheme-path) SCHEME_PATH="${2:-}"; shift 2 ;;
    --include-test-deps) INCLUDE_TEST_DEPS="1"; shift ;;
    --coverage-check) COVERAGE_CHECK="1"; shift ;;
    --no-coverage-check) COVERAGE_CHECK="0"; shift ;;
    --interactive-miss-review) INTERACTIVE_MISS_REVIEW="1"; shift ;;
    --fail-on-coverage-miss) FAIL_ON_COVERAGE_MISS="1"; shift ;;
    --github-token) GITHUB_TOKEN_VALUE="${2:-}"; shift 2 ;;
    --ipa) IPA_HOST_PATH="${2:-}"; shift 2 ;;
    --app-path) APP_HOST_PATH="${2:-}"; shift 2 ;;
    --build) DO_BUILD="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [ -z "$REPO_URL" ]; then
  echo "error: --repo-url is required" >&2
  usage
  exit 2
fi

if [ -n "$IPA_HOST_PATH" ] && [ -n "$APP_HOST_PATH" ]; then
  echo "error: use either --ipa or --app-path, not both" >&2
  exit 2
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
OUTPUT_DIR_ABS="$OUTPUT_DIR"
case "$OUTPUT_DIR_ABS" in
  /*) ;;
  *) OUTPUT_DIR_ABS="$(cd "$SCRIPT_DIR" && mkdir -p "$OUTPUT_DIR" && cd "$OUTPUT_DIR" && pwd)" ;;
esac
mkdir -p "$OUTPUT_DIR_ABS"

if [ "$DO_BUILD" = "1" ]; then
  docker build -t "$IMAGE_TAG" "$SCRIPT_DIR"
fi

DOCKER_ARGS="
--rm
-e REPO_URL=$REPO_URL
-e OUTPUT_DIR=/out
-v $OUTPUT_DIR_ABS:/out
"

if [ -n "$REPO_REF" ]; then
  DOCKER_ARGS="$DOCKER_ARGS -e REPO_REF=$REPO_REF"
fi
if [ -n "$PROJECT_NAME" ]; then
  DOCKER_ARGS="$DOCKER_ARGS -e PROJECT_NAME=$PROJECT_NAME"
fi
if [ -n "$NAMESPACE_BASE" ]; then
  DOCKER_ARGS="$DOCKER_ARGS -e NAMESPACE_BASE=$NAMESPACE_BASE"
fi
if [ -n "$SCHEME_PATH" ]; then
  DOCKER_ARGS="$DOCKER_ARGS -e SCHEME_PATH=$SCHEME_PATH"
fi
if [ "$INCLUDE_TEST_DEPS" = "1" ]; then
  DOCKER_ARGS="$DOCKER_ARGS -e INCLUDE_TEST_DEPS=1"
fi
if [ "$COVERAGE_CHECK" = "0" ]; then
  DOCKER_ARGS="$DOCKER_ARGS -e COVERAGE_CHECK=0"
fi
if [ "$INTERACTIVE_MISS_REVIEW" = "1" ]; then
  DOCKER_ARGS="$DOCKER_ARGS -e INTERACTIVE_MISS_REVIEW=1"
fi
if [ "$FAIL_ON_COVERAGE_MISS" = "1" ]; then
  DOCKER_ARGS="$DOCKER_ARGS -e FAIL_ON_COVERAGE_MISS=1"
fi
if [ -n "$GITHUB_TOKEN_VALUE" ]; then
  # gh supports both env names; set both for compatibility.
  DOCKER_ARGS="$DOCKER_ARGS -e GITHUB_TOKEN=$GITHUB_TOKEN_VALUE -e GH_TOKEN=$GITHUB_TOKEN_VALUE"
elif [ -n "${GITHUB_TOKEN:-}" ] || [ -n "${GH_TOKEN:-}" ]; then
  # Prefer host env pass-through when available to avoid placing secrets in shell history.
  DOCKER_ARGS="$DOCKER_ARGS -e GITHUB_TOKEN -e GH_TOKEN"
fi

if [ -n "$IPA_HOST_PATH" ]; then
  case "$IPA_HOST_PATH" in
    /*) ;;
    *) IPA_HOST_PATH="$(cd "$SCRIPT_DIR" && cd "$(dirname "$IPA_HOST_PATH")" && pwd)/$(basename "$IPA_HOST_PATH")" ;;
  esac
  DOCKER_ARGS="$DOCKER_ARGS -e IPA_PATH=/inputs/target.ipa -v $IPA_HOST_PATH:/inputs/target.ipa:ro"
fi

if [ -n "$APP_HOST_PATH" ]; then
  case "$APP_HOST_PATH" in
    /*) ;;
    *) APP_HOST_PATH="$(cd "$SCRIPT_DIR" && cd "$APP_HOST_PATH" && pwd)" ;;
  esac
  DOCKER_ARGS="$DOCKER_ARGS -e APP_PATH=/inputs/target.app -v $APP_HOST_PATH:/inputs/target.app:ro"
fi

echo "Running SBOM container..."
echo "  Repo URL:   $REPO_URL"
echo "  Output dir: $OUTPUT_DIR_ABS"
echo "  Image:      $IMAGE_TAG"

# shellcheck disable=SC2086
docker run $DOCKER_ARGS "$IMAGE_TAG"

echo "Done. Artifacts written to: $OUTPUT_DIR_ABS"
