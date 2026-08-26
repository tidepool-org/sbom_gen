#!/usr/bin/env bash
# Publish a normalized dashboard record to the `sbom-data` branch of
# tidepool-org/sbom_gen. Concurrency-safe: retries with rebase-fetch when a
# concurrent run pushes first, so parallel target runs don't clobber each other.
#
# Usage: publish_record.sh <record.json> <run_id>
# Requires env: DASH_TOKEN (write access to tidepool-org/sbom_gen).
set -euo pipefail

RECORD="${1:?record.json path required}"
RUN_ID="${2:-manual}"
DATA_BRANCH="${DATA_BRANCH:-sbom-data}"
DATA_REPO="${DATA_REPO:-tidepool-org/sbom_gen}"

TARGET="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["target"])' "$RECORD")"
STAMP="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["generated_at"].replace(":","").replace("-","") or "run")' "$RECORD")"
STAMP="${STAMP:-run}-${RUN_ID}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# DATA_REMOTE lets tests point at a local repo; production builds the
# token-authenticated GitHub URL from DASH_TOKEN + DATA_REPO.
if [ -n "${DATA_REMOTE:-}" ]; then
  REMOTE="$DATA_REMOTE"
else
  : "${DASH_TOKEN:?DASH_TOKEN env required}"
  REMOTE="https://x-access-token:${DASH_TOKEN}@github.com/${DATA_REPO}.git"
fi

git clone --depth 1 --branch "$DATA_BRANCH" "$REMOTE" "$WORK" 2>/dev/null || {
  echo "Data branch '$DATA_BRANCH' not found; creating it as an orphan."
  git clone --depth 1 "$REMOTE" "$WORK"
  git -C "$WORK" checkout --orphan "$DATA_BRANCH"
  git -C "$WORK" rm -rf . >/dev/null 2>&1 || true
  mkdir -p "$WORK/data"
  printf '# sbom-data\n\nMachine-managed branch of normalized SBOM records feeding the dashboard.\n' > "$WORK/README.md"
}

git -C "$WORK" config user.name "tidepool-sbom-bot"
git -C "$WORK" config user.email "sbom-bot@tidepool.org"

attempt=0
while :; do
  attempt=$((attempt + 1))
  mkdir -p "$WORK/data/$TARGET/history"
  cp "$RECORD" "$WORK/data/$TARGET/latest.json"
  cp "$RECORD" "$WORK/data/$TARGET/history/${STAMP}.json"

  git -C "$WORK" add -A
  if git -C "$WORK" diff --cached --quiet; then
    echo "No changes to publish."
    exit 0
  fi
  git -C "$WORK" commit -m "sbom: update ${TARGET} (run ${RUN_ID})" >/dev/null

  if git -C "$WORK" push origin "$DATA_BRANCH" 2>/dev/null; then
    echo "Published record for ${TARGET} to ${DATA_BRANCH}."
    exit 0
  fi

  if [ "$attempt" -ge 5 ]; then
    echo "error: could not push after ${attempt} attempts (branch contention)." >&2
    exit 1
  fi
  echo "Push rejected (attempt ${attempt}); fetching and retrying."
  git -C "$WORK" fetch origin "$DATA_BRANCH"
  # Our per-target files rarely collide; take theirs on conflict then re-apply ours.
  git -C "$WORK" reset --hard "origin/${DATA_BRANCH}"
done
