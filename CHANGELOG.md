# Changelog

All notable changes to this repository are documented here. The format is inspired by [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed (2026-08-27 lifecycle association approval)

- **Resolved categories are current assessments** (`lifecycle_export.py`):
  C1-C4 rows now emit `ASSESSED - approved association`; C4's approved
  `Date not declared` EOS outcome is no longer shown as vendor-blocked.
- **Workflow history remains auditable**: superseded PROPOSED, BLOCKED,
  PRE-FILLED, and DETERMINATION REQUIRED labels move to an `Assessment Change
  Log` sheet instead of remaining current status.
- **C5 is a fully attributed reconciliation record**: the exact
  `FirebaseCrashlytics` 8.9.0 row carries Category ID, status, assessor, and
  assessment date. Separate C5 assessor/date arguments preserve the date of
  existing C1-C4 assessments, and partial assessor/date pairs fail closed.
- **Assessment-neutral policy text**: C5 support language no longer embeds a
  build number; build identity belongs to the assessment evidence/profile.
- **No unresolved agreement placeholder**: C4 now uses the bounded definition
  `Supplied by Dexcom as a commercial partner component` without inventing a
  contract reference.

### Fixed (2026-08-26 compliance review)

- **Archived GitHub repositories no longer invent EOS dates**
  (`lifecycle.py`): archived and disabled repositories remain classified
  `abandoned`, but GitHub `pushed_at` is repository activity and is no longer
  copied into `end_of_support_date` or downstream SPDX `validUntilDate`.
  Filed Build 8811 JSON remains unchanged as historical evidence.
- **Binary evidence now preserves physical instances** (`ipa_sbom.py`): bundle
  path is part of each package identity, declared executables carry SHA-256
  checksums, and the app/Watch copies of LoopCore and LoopKit are no longer
  collapsed. Build 8811 now emits 49 packages instead of 47.
- **Binary parsing and SPDX IDs fail closed** (`ipa_sbom.py`,
  `sbom_common.py`): malformed root or subordinate plists abort generation,
  declared-but-missing executables abort, and duplicate package SPDX IDs are
  rejected before output is reported successful.
- **Binary/manifest/CI provenance is bound and validated** (`ipa_sbom.py`,
  `unified_sbom.py`, `validate_bundle.py`): the IPA digest, `codesign` result,
  CI run/job identity, expected source/product/build/signer, binary SPDX,
  binary metadata, manifest SPDX, and component inventory are recorded or
  SHA-256-bound. Once binary evidence is present, missing or mismatched inputs
  fail validation instead of being ignored.
- **Lifecycle root validation fails closed** (`lifecycle_export.py`): the sole
  `DESCRIBES` target must be an actual package in the submitted document.
- **Provenance flow documented** (`README.md`): the signed `.ipa` is primary
  bundle evidence; manifest records support static-dependency reconciliation;
  the remaining lack of direct Mach-O linkage proof and independently fetched
  CircleCI attestation is explicit.

Suite: 186 tests, 0 skips. Build 8811 hardened binary: 49 packages,
pyspdxtools PASS. Final fully bound evidence bundle: PASS with CircleCI pipeline
8800, workflow `7a7f60d9-8bd4-4525-a6cf-03efe6d4bf25`, archive job 86021, and
source revision `dc490f4fabfece88cf981f8161f08bc5e314f757`.

### Fixed (2026-08-26 external review round 3 — 16 verified findings)

The round-2 rewrite itself was re-reviewed; the findings were regressions and
gaps in that rewrite, all execution-verified. Fixed:

- **Authorship vs responsibility separated** (`lifecycle_export.py`): the
  round-2 code mapped `support_group` onto Originator, declaring tidepool-org
  FORKS (e.g. TrueTime — Instacart's library) "Tidepool Project / First-party"
  authorship. CROSSWALK entries now carry an explicit audited `origin` field
  (`upstream-oss` / `first-party`) driving Originator/Category, while
  `support_group` drives only Maintenance Responsibility; a fork keeps its
  upstream originator with Tidepool responsibility.
- **Gap sheet honesty**: no more false "NO" rows for components the submitted
  document contains (the shipped app itself was being reported missing from
  its own SBOM). A submitted name absorbs exactly one distinct inventory
  record; multiple same-named pins all surface as "AMBIGUOUS (name match
  only)" instead of being arbitrarily absorbed or falsely reported absent,
  and a crosswalk key's submitted row can no longer double-absorb a different
  same-named pin. 8811 gap mix: 50 NO / 6 AMBIGUOUS.
- **EOS provenance filter**: `gh_api_*`-sourced `end_of_support_date` values
  (an archived repo's last-push date) never pre-fill the EOS column — only
  explicitly documented dates qualify. Level still pre-fills ("Abandoned"
  for archived repos) with the archive fact in the basis.
- **Dexcom wrapper frameworks**: name-prefix detection moves DexcomCGMKit /
  DexcomCGMKitUI (org.tidepool bundle ids, built from the excluded partner
  submodule) from PROPOSED-with-false-evidence to BLOCKED (now 16 blocked).
  A CROSSWALK key the Dexcom branch would shadow now aborts instead of
  becoming a silent no-op.
- **Methodology truthfulness**: the sheet no longer denies the bundle-prefix
  branch; it states that non-crosswalked org.tidepool/com.loopkit rows are
  attributed by prefix as manufacturer policy statements pending sign-off,
  and those rows' Crosswalk cells say "none (bundle-id prefix match)".
  Manifest-inventory provenance added to the sheet.
- **Exactly-one crosswalk resolution**: a target matching multiple inventory
  records aborts (round 2 silently took the first when the records' consumed
  fields happened to agree). Root detection requires exactly one DESCRIBES
  with a target (multi-root/converter documents abort instead of producing a
  confidently wrong workbook with the guard disabled).
- **Real ISO-8601 validation**: `--determined-on` is parsed with
  `date.fromisoformat` — calendar-impossible and newline-suffixed values are
  rejected, not stamped into the attestation column.
- **Structured errors in the exporter**: `main()` wraps input loading and
  build; bad paths/JSON/shapes exit 2 with `error:` instead of tracebacks.
  `compute_rows` validates document and inventory shapes.
- **Parser edge hardening** (`unified_sbom.py`): non-dict lockfile JSON and
  non-dict pin entries raise the structured RuntimeError (no more
  AttributeError tracebacks colliding with exit 1); malformed xcschemes
  convert `ET.ParseError` (a SyntaxError subclass the except tuple missed) to
  RuntimeError, and DTD/entity declarations in xcschemes are refused outright;
  Cartfile directives without a pinned version abort instead of emitting
  unmatchable `@unknown` purls; trailing `#` comments are accepted; scp-form
  git URLs are normalized (fixing support-group misclassification); non-URL
  binary specs get `NOASSERTION` download locations.
- **Witness grammar unified** (`validate_bundle.py`): the submodule witness
  now uses the exact status-line grammar `parse_submodules` uses (and accepts
  sha256-format 64-hex ids), so the two halves of the D-1 defense can no
  longer contradict each other on a self-consistent bundle.
- **Stale artifact removed**: the tracked repo-root
  `tidepool-loop-manifest-sbom.spdx.json` (2026-07-01, 110 packages, old
  comment format) contradicted the regenerated evidence for the same build
  and is deleted; the tracked fixture is the single committed manifest SBOM.

Suite: 171 tests, 0 skips.

### Fixed (2026-08-26 external review round 2 — 21 verified findings)

Remediation of the second external review (`bb615b4..HEAD`): the D-1 parser
fix was confirmed correct but unguarded, and the new lifecycle workbook had
verified content defects. All 21 findings addressed:

- **`lifecycle_export.py` rewritten** (13 findings): attribution now comes from
  the pipeline's authoritative `component-inventory.json` `support_group` via
  the audited CROSSWALK — never bundle-id prefix guessing (Tidepool-authored
  resource bundles and crosswalked-but-lifecycle-unknown components no longer
  disclaimed as "upstream open-source"); **an EOS date is never derived from
  repository activity** ("actively maintained" pre-fills the level and leaves
  EOS open, matching the Methodology sheet's promise); CROSSWALK validated in
  both directions with ambiguous targets aborting; namespaced purls parsed
  correctly with a mostly-unclassifiable-input guard (wrong document → exit 2,
  not a plausible-looking workbook); reconciliation sheet is crosswalk-aware,
  deduplicated, and never absorbs distinct pins many-to-one by leaf name;
  versions no longer truncated mid-SHA (null-safe); `kind` restricted to the
  producer vocabulary (no IndexError on blank comments); Methodology banner and
  Dexcom basis text parameterized from the document (no hardcoded build facts);
  open-items line counts every open bucket including PRE-FILLED; attestation
  cells left empty by default (no "[Name, Title]" placeholder) and
  `--determined-on` must be ISO 8601. Row computation split from rendering
  (`compute_rows`/`build`) with 22 dedicated tests (`tests/test_lifecycle_export.py`).
- **Fail-closed parsing extended to every pipeline parser** (`unified_sbom.py`):
  `parse_carthage` now understands all three Cartfile.resolved directives
  (`github`/`git`/`binary` — both Firebase umbrella lines validate against
  `FIREBASE_UMBRELLA_MAPS`, unknown umbrella versions abort, non-Firebase
  binary specs become components) and raises on any line it cannot account
  for; `parse_swiftpm` raises on unreadable lockfiles and unrecognized pin
  schemas instead of `except: continue`; submodule paths may contain spaces;
  parser aborts surface as the structured `error:` + exit 2 convention instead
  of a bare traceback colliding with coverage-miss exit 1.
- **Independent submodule witness in self-validation** (`validate_bundle.py`):
  `check_submodule_witness` compares the raw `git submodule status` lines
  stored in generation-metadata (a separate subprocess call that never flows
  through the parser) against emitted submodule components plus recorded
  Dexcom exclusions, in both directions — the check that would have caught
  D-1 (29 raw lines = 27 components + 2 exclusions in Build 8811).
- **Deterministic lifecycle comments** (`lifecycle.py`): dropped wall-clock-
  relative "(Nd ago)" text from SPDX-embedded comments so regenerating the
  fixture on a different day no longer rewrites ~30 package comments with no
  semantic change (the review-blindness condition that let D-1 hide).
- **Fixture completeness pinned** (`tests/`): the tracked Build 8811 fixture
  must contain 79 packages including `Common/LoopKit@023736e` — deleting the
  recovered component now fails the suite. The unparsable-status-line unit
  test is hermetic (no `os.walk` of the live CWD through the unmocked
  url-map builder).
- **Evidence fully regenerated (2026-08-26)** by the remediated pipeline from a
  fresh `build-2.0.0-8811` checkout: manifest SBOM 78 components (package
  name/version set identical to the D-1-corrected run; SPDX comments now
  deterministic — the day-counter churn is gone from the tracked fixture),
  bundle self-validation PASS with the new submodule witness active,
  pyspdxtools PASS. **Binary SBOM regenerated from the signed CI `.ipa`**
  (`Loop.ipa`, build 8811): same 47-package set as the 2026-07-01 filing, now
  with registered `pkg:generic` purls and a slugged unique namespace
  (closing the two known stale-binary defects); pyspdxtools PASS. Lifecycle
  workbook rebuilt from both regenerated inputs by the rewritten exporter:
  22 proposed / 14 blocked on Dexcom (DexcomCGMKitPlugin and
  DexcomG6DemoPlugin now correctly attributed to Dexcom despite their
  org.tidepool bundle ids) / 7 pre-filled / 4 requiring determination;
  attestation cells left empty pending a named determiner.
- **`openpyxl` declared and containerized**: new `requirements.txt`;
  Dockerfile installs it and now COPYs `validate_bundle.py` (previously
  missing — an in-container run would have crashed at self-validation since
  bundle self-validation became part of the lifecycle) and
  `lifecycle_export.py`; README documents the workbook tool and its rules.

### Fixed (2026-08-26)

- **Silent first-submodule drop** (`unified_sbom.py`, D-1): `sh()` returned
  `p.stdout.strip()`, which removed the leading status column that
  `git submodule status` writes on the **first** line of its combined output
  (a space for an in-sync submodule). The anchored regex in `parse_submodules`
  therefore never matched line 1 and that component vanished from the SBOM with
  no error, no warning, and no metadata trace. Bundle self-validation could not
  catch it because every counter is derived from the already-truncated list.
  In Build 8811 this dropped `Common/LoopKit` — the core dosing library —
  making the filed component count 77 when it should have been 78.
  `sh()` now rstrips newlines only, and `parse_submodules` raises rather than
  skipping any status line it cannot parse. Three regression tests added
  (`TestSubmoduleParsingCompleteness`), revert-verified against the old code.
  Build 8811 evidence regenerated from a fresh `build-2.0.0-8811` checkout
  (`dc490f4fabfe`): 78 components, package-set diff vs the prior run is exactly
  `+Common/LoopKit@023736e`, pyspdxtools PASS ×4, bundle self-validation PASS.
  Tracked fixture, KVA-1001 docx (total 78; 27 git submodule; 27
  first-party-source), and CVE-AUDIT.md updated to match; Common/LoopKit is
  first-party-source, so the 51-component third-party audit set is unchanged
  (coverage-miss triage list grows 55 → 56 pending first-party review).
- **`lifecycle_export.py`** (new): builds the FDA §V.A.4.b lifecycle mapping
  workbook (level of support + end-of-support date per component) with its row
  set pinned 1:1 to a *submitted* SPDX document, so the spreadsheet cannot
  drift from what was filed. Values are pre-filled only from a documented
  evidence source; no EOS date is inferred. Emits a reconciliation sheet
  listing components the KVA discusses that have no row in the submitted SBOM.

### Added (2026-08-25)

- **Bundle self-validation in the generation lifecycle** (`validate_bundle.py`): every `unified_sbom.py` run validates its own output before reporting success (exit 4 on inconsistency) — counts sum across inventory/metadata/SPDX, SwiftPM scope integrity, Dexcom exclusions actually absent, clean unique namespace URIs, supplier/purl policy, per-group partition totals, coverage summary consistency. Also runnable standalone: `python3 validate_bundle.py --bundle-dir <dir>`.
- **`docs/github-actions-notes.md`**: deferred CI items (scope-input plumbing, composite-action flag parity, `job.workflow_sha` live-run confirmation, release tagging, image pinning) documented for the future automation pass; the generator is trustworthy standalone.

### Fixed (2026-08-25 validation round — worker-verified)

Machine validation of the remediation (differential testing against the OSV schema's evaluation pseudocode, official `pyspdxtools` validation, real-advisory replay against osv.dev's evaluator, adversarial diff review with revert-tests) surfaced and fixed:

- **OSV matcher spec conformance** (`vuln_coverage.py`): consumer-side event sorting (the spec sorts in the consumer; producers are only *recommended* to sort — the prior docstring claimed otherwise); full SemVer 2.0.0 prerelease precedence (truncation had flipped real results, e.g. GO-2023-1987 at `1.21.0-rc.1`); ANY-semantics for multiple `limit` events and `limit:"*"` as infinity; package scoping so one advisory's other-package ranges cannot contaminate a verdict (reproduced on GHSA-jf85-cpcp-j695 lodash/lodash-es); `affected[].versions` exact hits; malformed ranges (no/empty `introduced`) return indeterminate instead of "unaffected"; `summarize_records` counts all indeterminate-confidence records. Re-verified: ~20k differential comparisons and 28/28 real-advisory replays with zero divergences.
- **Lockfile containment** (`unified_sbom.py`): explicit `--swiftpm-lockfile` paths are resolved and must live inside `--source` — absolute-outside paths no longer crash with a traceback, symlinked spellings work, and `../` escapes are rejected instead of silently polluting the SBOM. Wrapper scope flags are mutually exclusive.
- **Binary SBOM namespace** (`ipa_sbom.py`): same fix as the manifest side — slugged plist-derived values, unique per-instance suffix.
- **Composite action** (`action.yml`): same fail-fast analyzer guard as the reusable workflow.
- **Workflow context**: `github.job_workflow_sha` does not exist in the expressions context (OIDC claim name); the documented property is `job.workflow_sha`.
- **Tests**: committed-artifact validation now runs against a tracked fixture on every clone (no skip paths anywhere; clean-clone verified 0 skips).

### Fixed (2026-08-25 external review remediation)

- **OSV multi-interval false negative** (`vuln_coverage.py`): `_version_in_osv_events` tracked a single mutable flag, so a later `introduced` event reset state and versions inside an earlier affected interval reported unaffected. Rewritten as interval accumulation over `[introduced, fixed)` / `[introduced, last_affected]` pairs. 7 new regression tests.
- **Production SwiftPM scope** : `unified_sbom.py` recursively parsed every `Package.resolved`, pulling DIY and plugin sub-workspace dependencies into the production SBOM (contradicting the skill.md pin-resolution rule). New repeatable `--swiftpm-lockfile` restriction; `tidepool_loop_sbom.py` defaults to the integrating workspace lockfile when present (`--all-swiftpm-lockfiles` opts out). Metadata now records `swiftpm_scope` plus used-vs-discovered lockfiles.
- **CVE-2023-39138 evidence**: the filled KVA and CVE-AUDIT cited NVD for CVSS 7.5/network/fix-0.9.17; the live NVD/GHSA records say 7.8, `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`, fixed 0.9.18. Corrected, with raw advisory JSON captured under `advisories/` and a consistency test (`TestEvidenceConsistency`) that fails if the tracked KVA drifts from the captured sources.
- **SPDX semantics**: `documentNamespace` embedded unescaped project names (invalid URI) and repeated across reruns at the same commit (violating per-document uniqueness); now slugged + unique-suffixed. Third-party packages no longer claim `Organization: Tidepool` as supplier (now `NOASSERTION`; only the tidepool support group asserts Tidepool).
- **Zero-component scans**: `unified_sbom.py` exits 3 when no components are discovered (a root-only SPDX previously satisfied `min_packages=1`, letting wrong-ecosystem scans succeed). `--allow-empty` opts out.
- **Reusable workflow**: fails fast on any `analyzer` other than `ios-swift` instead of silently running the iOS analyzer; new `include_dexcom` / `allow_empty` inputs plumb through `INCLUDE_DEXCOM` / `ALLOW_EMPTY` (plus `SWIFTPM_ALL_LOCKFILES`) container envs; the direct-clone path uses `--recurse-submodules` and re-syncs after ref checkout; `tools_ref` defaults to `github.job_workflow_sha` instead of floating `main`; docs no longer reference a nonexistent `@v1` tag.
- **Metadata counts**: per-type counts were computed pre-Dexcom-filter while the total was post-filter; `component_counts()` now counts the final set and reports `dexcom_excluded_components`.
- **Dashboard coverage bar**: read a nonexistent `matched` key (summary key is `matched_advisories`), so the matched segment was always zero-width; also double-counted matched inside resolved.
- **Binary SBOM purl type**: `pkg:apple` is not a registered purl type; bundle purls are now `pkg:generic`.
- **Committed-artifact tests**: referenced obsolete `loop_output/` + `loop_output_binary/` paths and skipped unconditionally; now validate the actual local evidence bundles and require at least one dependency package.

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
