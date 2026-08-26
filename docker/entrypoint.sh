#!/bin/sh
set -eu

REPO_URL="${REPO_URL:-}"
REPO_REF="${REPO_REF:-}"
PROJECT_NAME="${PROJECT_NAME:-}"
OUTPUT_DIR="${OUTPUT_DIR:-/out}"
WORK_DIR="${WORK_DIR:-/work}"
# When SOURCE_DIR points at an existing checkout (e.g. mounted by a CI runner
# that already handled authentication + submodules), use it as-is and skip the
# in-container clone. Otherwise REPO_URL is required and we clone it ourselves.
SOURCE_DIR="${SOURCE_DIR:-}"
IPA_PATH="${IPA_PATH:-}"
APP_PATH="${APP_PATH:-}"
NAMESPACE_BASE="${NAMESPACE_BASE:-https://sbom.tidepool.org/spdxdocs}"
SCHEME_PATH="${SCHEME_PATH:-}"
INCLUDE_TEST_DEPS="${INCLUDE_TEST_DEPS:-0}"
INCLUDE_DEXCOM="${INCLUDE_DEXCOM:-0}"
ALLOW_EMPTY="${ALLOW_EMPTY:-0}"
SWIFTPM_ALL_LOCKFILES="${SWIFTPM_ALL_LOCKFILES:-0}"
COVERAGE_CHECK="${COVERAGE_CHECK:-1}"
INTERACTIVE_MISS_REVIEW="${INTERACTIVE_MISS_REVIEW:-0}"
FAIL_ON_COVERAGE_MISS="${FAIL_ON_COVERAGE_MISS:-0}"

mkdir -p "$WORK_DIR" "$OUTPUT_DIR"

if [ -n "$SOURCE_DIR" ]; then
  if [ ! -d "$SOURCE_DIR" ]; then
    echo "error: SOURCE_DIR '$SOURCE_DIR' does not exist." >&2
    exit 2
  fi
  echo "Using pre-provided source tree: $SOURCE_DIR (skipping clone)"
  TARGET_DIR="$SOURCE_DIR"
  # The mounted checkout is owned by the CI runner user, not root; allow git
  # to operate on it despite the ownership mismatch.
  git config --global --add safe.directory "$TARGET_DIR" || true
  git config --global --add safe.directory '*' || true
else
  if [ -z "$REPO_URL" ]; then
    echo "error: set SOURCE_DIR (mounted checkout) or REPO_URL (git clone URL)." >&2
    exit 2
  fi
  TARGET_DIR="$WORK_DIR/repo"
  git clone --recurse-submodules "$REPO_URL" "$TARGET_DIR"
  if [ -n "$REPO_REF" ]; then
    git -C "$TARGET_DIR" checkout "$REPO_REF"
    # A ref checkout can move submodule pins; re-sync so lockfiles and
    # submodule trees match the analyzed revision.
    git -C "$TARGET_DIR" submodule update --init --recursive
  fi
fi

set -- \
  python3 /opt/sbom_gen/tidepool_loop_sbom.py \
  --sourcedir="$TARGET_DIR" \
  --output-dir="$OUTPUT_DIR" \
  --namespace-base="$NAMESPACE_BASE"

if [ -n "$PROJECT_NAME" ]; then
  set -- "$@" --project-name="$PROJECT_NAME"
fi
if [ -n "$SCHEME_PATH" ]; then
  set -- "$@" --scheme-path="$SCHEME_PATH"
fi
if [ "$INCLUDE_TEST_DEPS" = "1" ]; then
  set -- "$@" --include-test-deps
fi
if [ "$INCLUDE_DEXCOM" = "1" ]; then
  set -- "$@" --include-dexcom
fi
if [ "$ALLOW_EMPTY" = "1" ]; then
  set -- "$@" --allow-empty
fi
if [ "$SWIFTPM_ALL_LOCKFILES" = "1" ]; then
  set -- "$@" --all-swiftpm-lockfiles
fi
if [ "$COVERAGE_CHECK" = "1" ]; then
  set -- "$@" --coverage-check
else
  set -- "$@" --no-coverage-check
fi
if [ "$INTERACTIVE_MISS_REVIEW" = "1" ]; then
  set -- "$@" --interactive-miss-review
fi
if [ "$FAIL_ON_COVERAGE_MISS" = "1" ]; then
  set -- "$@" --fail-on-coverage-miss
fi

# If paths are relative, interpret them from inside the cloned repo.
if [ -n "$IPA_PATH" ]; then
  case "$IPA_PATH" in
    /*) set -- "$@" --ipa="$IPA_PATH" ;;
    *)  set -- "$@" --ipa="$TARGET_DIR/$IPA_PATH" ;;
  esac
fi
if [ -n "$APP_PATH" ]; then
  case "$APP_PATH" in
    /*) set -- "$@" --app-path="$APP_PATH" ;;
    *)  set -- "$@" --app-path="$TARGET_DIR/$APP_PATH" ;;
  esac
fi

exec "$@"
