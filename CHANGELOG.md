# Changelog

All notable changes to this repository are documented here. The format is inspired by [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- **Support-group partition** (2026-08-25, per Apex partner discussion with Jake): every component is assigned a `support_group` — `partner` (vendor-provided maintenance/support: Firebase/Crashlytics umbrella, Dexcom iCGM SDK), `tidepool` (Tidepool-developed/shipped: `tidepool-org` repos incl. forks, plus release-target binaries), or `oss` (purely community open source; no vendor support). Surfaced in `component-inventory.json`, SPDX package `description` (`support-group:<group>`), `generation-metadata.json` (`counts.support_groups`), `summary.txt`, dashboard records (`by_support_group`), and three new per-group SPDX documents: `sbom-partner.spdx.json`, `sbom-oss.spdx.json`, `sbom-tidepool.spdx.json`.
- **Dexcom exclusion by default**: no Apex partner launches with Dexcom, so the Dexcom partner components (iCGM SDK submodule, its wrapper plugin submodule, and the `DexcomCGMKitPlugin`/`DexcomG6DemoPlugin` build targets) are dropped from all outputs unless `--include-dexcom` is passed (available on both `unified_sbom.py` and `tidepool_loop_sbom.py`). The DIY-community `dexcom-share-client-swift` is always retained. Exclusions are recorded in `generation-metadata.json` under `dexcom.excluded_components`. 15 new tests.

### Fixed

- **`vuln_coverage.HttpOsvClient`**: OSV `/v1/query` treats `version` and `commit` as a `oneof` field; sending both in one POST returned HTTP 400. SwiftPM pins normally carry both (semver tag + the tag's resolved SHA), so the prior implementation silently failed on the majority of components. `fetch()` now issues one query per param when both are present and merges unique advisories by id. Verified against the WordPress-iOS smoke inventory: 42/42 OSV calls now succeed (previously 7/42).

### Added

- **GHSA auth preflight** in `unified_sbom.py` (`preflight_ghsa_auth()`). Runs when `--coverage-check` is enabled (the default). Requires either `GH_TOKEN` / `GITHUB_TOKEN` in the environment, or an authenticated `gh` CLI. Fails fast with an actionable message rather than silently producing zero-coverage output. Motivation: OSV's Swift ecosystem coverage is sparse (verified 2026-05-22 against Alamofire 4.0.0 and 5.10.2), so GHSA carries the load-bearing advisory data — an unauthenticated run yields effectively no coverage.
- README section "Coverage data sources: GHSA is load-bearing, OSV is supplementary" documenting the asymmetry and the preflight behavior.
- Five new tests in `tests/test_sbom_helpers.py` covering the OSV oneof contract (`TestHttpOsvClient`) and five covering the GHSA preflight branches (token, gh-auth, missing-gh, unauthed-gh).
- **Lifecycle / end-of-support enrichment** (`lifecycle.py`) addressing §V.A.4.b of the Feb 2026 FDA premarket cybersecurity guidance. Populates `support_level` (`actively maintained` / `no longer maintained` / `abandoned` / `unknown`) and `end_of_support_date` per component, sourced from `gh api repos/<o>/<r>` plus a small hardcoded exception table (Firebase Carthage 8.9.x channel, nanopb vendor-fork). New CLI flags on `unified_sbom.py` and `tidepool_loop_sbom.py`: `--lifecycle-check` / `--no-lifecycle-check` (default on) and `--lifecycle-staleness-days N` (opt-in heuristic, default strict). Outputs: new `lifecycle-summary.json` artifact, new fields in `component-inventory.json`, SPDX 2.3 `validUntilDate` and structured `comment` block, and a one-line summary in `summary.txt`. 18 new tests covering the decision tree, exception map, lookup dedupe, and graceful degradation when `gh` is unavailable.

### Changed

- **Legacy `sbom_gen.py` and `requirements.txt`** moved to **`archive/`** (see `archive/README.md`). Product SBOM scripts remain at the repo root.
- Added canonical **`unified_sbom.py`** to consolidate manifest generation, test-dep filtering defaults, and evidence bundle output (`sbom.spdx.json`, `component-inventory.json`, `generation-metadata.json`, `summary.txt`).
- A single wrapper entrypoint `tidepool_loop_sbom.py` now fronts canonical `unified_sbom.py` and supports `--sourcedir`.
- Removed `SBOM_Apex`-local script entrypoints (`generate-fda-sbom.py`, `run-fda-sbom.sh`) to avoid parallel implementations.

### Added

- `sbom_common.py`: minimal SPDX 2.3 JSON **structural validation** (`validate_spdx_23_document`) used before writing SBOM files from `tidepool_loop_sbom.py` and `ipa_sbom.py`.
- `tests/test_sbom_helpers.py`: unittest smoke tests; optional checks against `loop_output/*.spdx.json` and `loop_output_binary/*.spdx.json` when those files exist.
- `CHANGELOG.md` (this file) and expanded **README** sections for product SBOM tools, testing, and validation.

### Changed

- `tidepool_loop_sbom.py`: **preflight** `require_loop_workspace()` (directory, `.git`, `Tidepool/Tidepool.xcworkspace`); clearer **`RuntimeError`** when `git` subprocess commands fail; **exit code 2** with message on `FileNotFoundError`, `ValueError`, and `RuntimeError`.
- `ipa_sbom.py`: clear **`sys.exit`** when the root **`Info.plist`** is missing; validates document shape before write.

### Fixed (earlier in this branch / session)

- `ipa_sbom.py`: **`TemporaryDirectory`** for `--ipa` unpack (previously leaked temp dirs); **reject multiple** `.app` bundles under `Payload/` instead of picking arbitrarily; narrower **`read_plist`** exceptions.
- `tidepool_loop_sbom.py`: **case-insensitive** SwiftPM identity match for test-only exclusions; **`FileNotFoundError`** with context when `Package.resolved` is missing; corrected submodule **comment** text.

### Hygiene

- `.gitignore` extended for OS/editor/Python artifacts; removed stray `.DS_Store`, `__pycache__`, and local `.vscode/settings.json` from the working tree.

### Notes

- Full **SPDX conformance** checking is still out of scope; use SPDX project tooling or schema validators in CI if you need spec-level assurance beyond the minimal shape checks here.
