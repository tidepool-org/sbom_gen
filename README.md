# README

This repo contains tooling to generate **Software Bill of Materials (SBOM)** artifacts, primarily for **Tidepool Loop** and related SaMD / supply-chain workflows.

## Canonical generator (stdlib, SPDX 2.3 JSON)

These scripts emit SPDX **2.3** JSON **without** the `spdx-tools` Python package. They are documented in more depth in **`skill.md`** (methodology, scope, CVE audit, re-run commands).

| Script | Purpose |
| ------ | ------- |
| **`unified_sbom.py`** | Canonical standalone generator for Loop-adjacent projects. Manifest SBOM default, optional binary SBOM (`--ipa`/`--app-path`), and always emits evidence bundle (`sbom.spdx.json`, per-support-group `sbom-{partner,oss,tidepool}.spdx.json`, `component-inventory.json`, `generation-metadata.json`, `summary.txt`) plus vulnerability coverage artifacts. Dexcom partner components excluded by default (`--include-dexcom` to keep). |
| **`tidepool_loop_sbom.py`** | Compatibility wrapper over `unified_sbom.py` with `--sourcedir` alias (preferred human-facing entrypoint). |
| **`ipa_sbom.py`** | Binary-derived SBOM by walking **`Info.plist`** files inside a `.ipa` or unpacked `.app` (frameworks, appexes, bundles). |
| **`sbom_common.py`** | Shared minimal **shape validation** for emitted JSON (not a full SPDX conformance validator). |
| **`vuln_coverage.py`** | Coverage and advisory matching helpers (GHSA + OSV) used by `unified_sbom.py` to classify blind spots and write coverage artifacts. |
| **`lifecycle.py`** | Lifecycle / end-of-support enrichment (§V.A.4.b): resolves `support_level` and `end_of_support_date` per component via `gh api` plus the hardcoded exception table (Firebase Carthage 8.9.x, nanopb vendor-fork). Called by `unified_sbom.py`. |

Coverage helper entry points in `vuln_coverage.py`:

- `analyze_components()`: classify components, run GHSA/OSV lookups, and build per-component coverage records
- `summarize_records()`: compute coverage counters for metadata/summary output
- `extract_misses()`: isolate unresolved items for follow-up reporting
- `render_misses_markdown()`: generate triage-friendly `coverage-misses.md`

## Required tools and setup

- `python3` (3.8+; tested with 3.14.x)
- `git` (required; script reads `rev-parse` and recursive submodule status)
- Local checkout of your Loop-adjacent workspace with `.git` present
- Optional for metadata enrichment: `xcodebuild` on macOS (if absent, metadata records the error text)
- Optional for binary analysis: a `.ipa` file or unpacked `.app` path

Quick setup:

```shell
cd /path/to/sbom_gen
chmod +x tidepool_loop_sbom.py unified_sbom.py ipa_sbom.py
pip3 install -r requirements.txt   # openpyxl, needed only by lifecycle_export.py
```

The generation pipeline itself is stdlib-only; `requirements.txt` exists for
`lifecycle_export.py` (the FDA §V.A.4.b lifecycle mapping workbook).

## Docker execution (no host Python deps)

Build image:

```shell
cd /path/to/sbom_gen
docker build -t tidepool-sbom:latest .
```

Painless helper (recommended):

```shell
cd /path/to/sbom_gen
chmod +x ./docker-run.sh
./docker-run.sh --build --repo-url https://github.com/tidepool-org/LoopWorkspaceApex.git
```

With IPA from your host:

```shell
./docker-run.sh \
  --repo-url https://github.com/tidepool-org/LoopWorkspaceApex.git \
  --repo-ref main \
  --fail-on-coverage-miss \
  --ipa /absolute/path/to/Loop.ipa
```

Run against any repo URL and write artifacts outside container:

```shell
mkdir -p ./artifacts_out
docker run --rm \
  -e REPO_URL="https://github.com/tidepool-org/LoopWorkspaceApex.git" \
  -e REPO_REF="main" \
  -e OUTPUT_DIR="/out" \
  -v "$(pwd)/artifacts_out:/out" \
  tidepool-sbom:latest
```

Optional `.ipa` analysis in Docker:

- If IPA is in cloned repo, set relative `IPA_PATH`, e.g. `IPA_PATH=build/Loop.ipa`.
- If IPA is on host, mount it and set absolute container path.

```shell
docker run --rm \
  -e REPO_URL="https://github.com/tidepool-org/LoopWorkspaceApex.git" \
  -e OUTPUT_DIR="/out" \
  -e IPA_PATH="/inputs/Loop.ipa" \
  -v "$(pwd)/artifacts_out:/out" \
  -v "/absolute/path/to/Loop.ipa:/inputs/Loop.ipa:ro" \
  tidepool-sbom:latest
```

Docker env vars:

- `REPO_URL` (required unless `SOURCE_DIR` is set): git clone URL for target repository
- `SOURCE_DIR` (optional): path to an already-checked-out source tree mounted into the container; when set, the in-container clone is skipped (used by the CI runner path, which handles private-repo auth + submodules natively)
- `REPO_REF` (optional): branch/tag/commit to checkout
- `OUTPUT_DIR` (optional, default `/out`): output artifact directory in container (mount to host)
- `PROJECT_NAME` (optional): override root package name
- `NAMESPACE_BASE` (optional): SPDX namespace base URI
- `SCHEME_PATH` (optional): xcscheme path (relative to cloned repo)
- `INCLUDE_TEST_DEPS` (optional): `1` to include test-only deps (default excludes)
- `COVERAGE_CHECK` (optional): `1` to enable coverage analysis (GHSA + OSV), `0` to disable (default `1`)
- `INTERACTIVE_MISS_REVIEW` (optional): `1` to prompt for unresolved miss review when TTY is attached (default `0`)
- `FAIL_ON_COVERAGE_MISS` (optional): `1` to return non-zero when unresolved misses remain (default `0`)
- `GITHUB_TOKEN` / `GH_TOKEN` (optional but recommended): used by `gh` CLI for GHSA API lookups
- OSV lookups use `https://api.osv.dev/v1/query` and do not require GitHub auth
- `IPA_PATH` (optional): `.ipa` path (relative to cloned repo or absolute in container)
- `APP_PATH` (optional): unpacked `.app` path (relative to cloned repo or absolute in container)

`docker-run.sh` convenience flags also support these controls:

- `--coverage-check` / `--no-coverage-check`
- `--interactive-miss-review`
- `--fail-on-coverage-miss`
- `--github-token TOKEN` (or safer: export `GITHUB_TOKEN`/`GH_TOKEN` on host and let the wrapper pass it through)

## GitHub Actions + dashboard

The same tooling runs in CI and publishes an aggregated GitHub Pages dashboard
across Tidepool repos. Run it from the **Actions** tab (workflow **"SBOM — run"**,
which has a `loop` preset), or wire another repo up in ~10 lines
(`examples/caller-blip.yml`):

```yaml
jobs:
  sbom:
    # No release tag exists yet: pin @main for convenience or a commit SHA
    # for reproducibility. A v1 tag will be cut once the workflow stabilizes.
    uses: tidepool-org/sbom_gen/.github/workflows/sbom.yml@main
    with:
      repository: ${{ github.repository }}
      ref: ${{ github.sha }}
      target_slug: blip
      display_name: "Tidepool blip"
      publish_dashboard: true
    secrets: inherit
```

Each run writes a job summary, uploads the evidence bundle as artifacts, and
(optionally) publishes a normalized record that feeds the dashboard. The design
is analyzer-agnostic so new ecosystems (blip web, Tidepool Mobile) plug in
without touching the dashboard. Full architecture, setup, and secrets:
**[`docs/ci-dashboard.md`](docs/ci-dashboard.md)**.

Typical usage (from a clone of this repo, with LoopWorkspace checked out separately):

```shell
./tidepool_loop_sbom.py --sourcedir=/path/to/LoopWorkspace --output-dir=./artifacts/latest
# optional binary evidence
./tidepool_loop_sbom.py --sourcedir=/path/to/LoopWorkspace --ipa=/path/to/Loop.ipa --output-dir=./artifacts/latest
# optional CI gate: fail when unresolved coverage misses remain
./tidepool_loop_sbom.py --sourcedir=/path/to/LoopWorkspace --fail-on-coverage-miss
# optional interactive end-of-run review of unresolved misses
./tidepool_loop_sbom.py --sourcedir=/path/to/LoopWorkspace --interactive-miss-review
```

Default output is **`./artifacts/latest`** and always includes:

- `sbom.spdx.json`
- `sbom-partner.spdx.json` / `sbom-oss.spdx.json` / `sbom-tidepool.spdx.json` (per-support-group partitions)
- `component-inventory.json`
- `generation-metadata.json`
- `summary.txt`
- `vulnerability-coverage.json`
- `coverage-misses.json`
- `coverage-misses.md` (unless interactive mode is enabled and you choose not to write/update it)
- `lifecycle-summary.json` (unless lifecycle is disabled)

### Bundle self-validation

Every run self-validates its own bundle before reporting success
(`validate_bundle.py`, exit code 4 on failure): counts must sum across
inventory/metadata/SPDX, every SwiftPM component must come from a lockfile the
metadata declares in scope, recorded Dexcom exclusions must actually be
absent, namespaces must be clean unique URIs, suppliers and purl types must
stay within policy, per-group documents must partition the total, and the
coverage summary must be internally consistent. The same checks run
standalone against any bundle:

```shell
python3 validate_bundle.py --bundle-dir ./artifacts/latest
```

For deeper assurance, the official SPDX tooling validates the documents
themselves: `pip install spdx-tools && pyspdxtools -i sbom.spdx.json`.

### Support-group partition

Every component is assigned a `support_group` that partitions the SBOM by who carries maintenance and support:

- **`partner`** — vendor-provided maintenance/support exists. Currently the Firebase/Crashlytics umbrella components and (when included) the Dexcom iCGM SDK.
- **`tidepool`** — Tidepool-developed or Tidepool-shipped: anything from a `github.com/tidepool-org` repo (including tidepool-org forks of community projects) plus all release-target binaries. Support and maintenance are entirely on Tidepool.
- **`oss`** — purely open-source community components (Quick, Nimble, `apple/*`, `LoopKit/*`, upstream CryptoSwift, ...). No vendor-provided maintenance or support; ultimately on Tidepool.

The group appears in `component-inventory.json` (`support_group`), in each SPDX package `description` (`support-group:<group>`), as counts in `generation-metadata.json` (`counts.support_groups`) and `summary.txt`, and as three additional per-group SPDX documents (`sbom-<group>.spdx.json`) that can be distributed independently.

**Dexcom exclusion:** because no Apex partner launches with Dexcom, the Dexcom partner components (the iCGM SDK submodule, its Tidepool wrapper plugin submodule, and the `DexcomCGMKitPlugin`/`DexcomG6DemoPlugin` build targets) are **excluded by default**. Pass `--include-dexcom` to keep them. The DIY-community `dexcom-share-client-swift` is not part of the Dexcom partnership and is always retained. Exclusions are recorded in `generation-metadata.json` under `dexcom.excluded_components`.

### Lifecycle / end-of-support enrichment

Per §V.A.4.b of the Feb 2026 FDA premarket cybersecurity guidance, each component should carry a `support_level` (`actively maintained` / `no longer maintained` / `abandoned`) and an `end_of_support_date` when known. `unified_sbom.py` delegates this to `lifecycle.py`, which populates these from `gh api repos/<o>/<r>` plus a small hardcoded exception table (Firebase Carthage 8.9.x, nanopb vendor-fork). Output is reflected in:

- `component-inventory.json` — `support_level`, `end_of_support_date`, `lifecycle_comment`, `lifecycle_source` per component.
- `sbom.spdx.json` — `validUntilDate` (when known) and a structured `comment` field with the support level + source.
- `lifecycle-summary.json` — at-a-glance counts plus per-component records.
- `summary.txt` — one-line rollup.

Flags:

- `--lifecycle-check` / `--no-lifecycle-check`: enable or disable enrichment (enabled by default).
- `--lifecycle-staleness-days N`: opt into a heuristic that classifies repos pushed more than N days ago as `no longer maintained`. **Default off** (strict mode reports `unknown` instead of inferring). Strict mode keeps the FDA narrative defensible — observed facts, not inference. Enable the heuristic for internal-analysis runs where directional signal is useful.

Without `gh` auth, lifecycle gracefully degrades to `unknown` per component (visible in the summary, not silently swallowed). Lifecycle does not run its own preflight — when `--coverage-check` is on, the existing GHSA preflight already ensures `gh` is authenticated.

### Lifecycle mapping workbook (`lifecycle_export.py`)

Renders the FDA §V.A.4.b **lifecycle mapping workbook** (.xlsx) for a *submitted* SBOM — one row per submitted package, so the workbook cannot drift from what was filed:

```shell
python3 lifecycle_export.py \
  --submitted-sbom path/to/submitted-binary-sbom.spdx.json \
  --manifest-dir path/to/evidence-bundle \
  --out lifecycle-mapping.xlsx \
  --determined-by "Name, Title" --determined-on 2026-08-26
```

Rules it enforces (fails loudly rather than emitting a wrong workbook):

- Originator/category come from the pipeline's `component-inventory.json` `support_group` via the audited `CROSSWALK` table — never guessed from bundle-id prefixes.
- Level of Support is pre-filled only from an inventory lifecycle record; **an EOS date is never derived from repository activity** ("actively maintained" pre-fills the level and leaves EOS open).
- The `CROSSWALK` is validated in both directions (keys against submitted packages, targets against inventory records) and ambiguous targets abort the run.
- `--determined-on` must be ISO 8601; omitted attestation fields are left empty, never placeholder text.
- A reconciliation sheet lists every distinct manifest component with no crosswalked or exact-name row in the submitted SBOM (no many-to-one leaf-name absorption).

Requires `openpyxl` (`pip3 install -r requirements.txt`).

### Coverage flags

- `--coverage-check` / `--no-coverage-check`: enable or disable coverage analysis (GHSA + OSV; enabled by default)
- `--interactive-miss-review`: in TTY sessions, show unresolved misses and prompt whether to write/update `coverage-misses.md`
- `--fail-on-coverage-miss`: return exit code `1` if unresolved misses remain after analysis (CI-friendly)

### Coverage data sources: GHSA is load-bearing, OSV is supplementary

The pipeline queries two advisory providers, but they do not contribute equally:

- **GHSA (via `gh api /advisories`)** — the load-bearing source. GitHub's Security Advisories database has broad and well-maintained Swift ecosystem coverage. **GitHub authentication is required**: either run `gh auth login`, or export `GH_TOKEN` / `GITHUB_TOKEN`. Without auth, GHSA returns no data and the pipeline silently degrades to ~zero coverage.
- **OSV (via `api.osv.dev/v1/query`)** — supplementary. Sanity-checked 2026-05-22: OSV's `SwiftURL` ecosystem returned 0 vulns for both Alamofire 5.10.2 and the much older 4.0.0 — Swift coverage on OSV is sparse-to-absent today. OSV is retained for cross-checking and for non-Swift ecosystems, but treat it as additive evidence, not a redundant safety net.

To avoid the silent-degradation failure mode, `unified_sbom.py` runs a **GHSA preflight** before any lookup work: when `--coverage-check` is on (the default), it checks for `GH_TOKEN`/`GITHUB_TOKEN` or an authenticated `gh` CLI, and exits with an actionable message if neither is found. Pass `--no-coverage-check` to skip coverage entirely (the preflight is not run in that mode).

### Validate an existing SPDX JSON file

From the repo root (same directory as `sbom_common.py`):

```shell
python3 -c "
import json, sbom_common
path = 'artifacts/latest/sbom.spdx.json'
with open(path) as f:
    sbom_common.validate_spdx_23_document(json.load(f))
print('OK:', path)
"
```

### Testing

```shell
python3 -m py_compile sbom_common.py unified_sbom.py tidepool_loop_sbom.py ipa_sbom.py vuln_coverage.py lifecycle.py
python3 -m unittest discover -s tests -v
```

If `loop_output/` and `loop_output_binary/` contain sample `.spdx.json` files, tests will assert they still pass minimal validation.

Product-side changes are summarized in **`CHANGELOG.md`**.

---

## Legacy per-submodule generator (`archive/sbom_gen.py`)

The older per-submodule SPDX generator (uses **`spdx-tools`** and the GitHub API) lives under **`archive/`**. See **`archive/README.md`** for install and run commands.

```shell
pip3 install -r archive/requirements.txt
python3 archive/sbom_gen.py --help
```

It uses environment variables `GITHUB_USERNAME`, `GITHUB_TOKEN` (or a local `.env` in the repo root). Do not commit credentials. Optional: `SBOM_SOURCE_ROOT` as the default source folder to scan.
