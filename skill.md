# Tidepool Loop — SaMD security audit & SBOM playbook

Documents the project work that produced this repo's `tidepool_loop_sbom.py` and `ipa_sbom.py` generators, the consolidated CVE audit, and the SBOM artifacts under `loop_output/` and `loop_output_binary/`. Captures methodology so the work is repeatable on each release.

## What this body of work delivered

| Deliverable | Path | Purpose |
|---|---|---|
| Manifest-derived SBOM | `loop_output/tidepool-loop-sbom.spdx.json` | OSS supply chain + source-control provenance for what *should* ship |
| Binary-derived SBOM | `loop_output_binary/tidepool-loop-binary-sbom.spdx.json` | Framework-level enumeration of what *actually* shipped in the signed `.ipa` |
| Consolidated CVE audit | `loop_output/CVE-AUDIT.md` | FDA-submittable summary; supersedes all prior in-conversation findings |
| Manifest SBOM generator | `tidepool_loop_sbom.py` | Reproducible SBOM emission from authoritative manifests |
| Binary SBOM walker | `ipa_sbom.py` | Walks Info.plists in an unpacked `.ipa` (fills the iOS gap that syft/cdxgen don't cover) |
| Excluded-items audit log | `loop_output/excluded.txt` | Documents what's outside the SBOM and why |

## Scope

In: Tidepool Loop production build (Tidepool / Coastal / Palmtree schemes, all from `Tidepool/Tidepool.xcworkspace`). Includes Dexcom-vendored components (`Tidepool/dexcom-icgm-loop-plugin` + `dexcom-icgm-sdk-ios` v4.1.8 binary frameworks) — they ship, they're tracked.

Out: DIY workspace and DIY-only submodules; standalone plugin sub-workspace `Package.resolved` files; test-only SwiftPM packages.

## Methodology

### CVE audit per dependency

For each in-scope external dep at its pinned version, query three databases:

```bash
# NVD (no API key, ~5 req/30s without one)
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=<term>"

# OSV.dev — Swift ecosystem
curl -s -X POST https://api.osv.dev/v1/query -H 'Content-Type: application/json' \
  -d '{"version":"<v>","package":{"name":"github.com/<owner>/<repo>","ecosystem":"SwiftURL"}}'

# GHSA — full Swift ecosystem listing intersected with our deps
gh api '/advisories?ecosystem=swift&per_page=100'

# Per-repo advisories
gh api 'repos/<owner>/<repo>/security-advisories'
```

For each CVE returned, classify applicability against the pinned version using authoritative version ranges from NVD CPE blocks or OSV `affected[].ranges[]`. Out-of-scope CVEs go in a footnote with the ruling-out reason — keep the trail visible.

### Pin resolution rules (tested on this codebase)

- The integrating workspace's `Package.resolved` is the **only** authoritative resolution for what ships. Plugin sub-workspace `Package.resolved` files (`Common/LoopKit/Package.resolved`, `Tidepool/insulin-delivery-loop-plugin/.../Package.resolved`, etc.) are developer-convenience artifacts; ignore them for the production audit.
- For Carthage binary distributions (Firebase here), the umbrella version in `Cartfile.resolved` does NOT equal each component's version. Verify per-component pins by reading podspecs at the upstream tag (e.g. `firebase-ios-sdk@CocoaPods-8.9.1` shows `FirebaseCrashlytics.podspec` pinned to `8.9.0` even when umbrella is `8.9.1`). The mapping is hardcoded in `FIREBASE_UMBRELLA_MAPS` in `tidepool_loop_sbom.py` — extend when the umbrella version changes.
- Vendor-forked nanopb uses legacy version numbering. `2.30908.0` = upstream `0.3.9.8`. Verified at `firebase/nanopb` tag `2.30908.0` by reading `pb.h: NANOPB_VERSION nanopb-0.3.9.8`.
- Commit-pinned deps (e.g. `LoopKit/ZIPFoundation @ c67b7509`) cannot be looked up directly. Resolve to a fork/upstream ancestor via `gh api repos/<fork>/compare/<commit>...<upstream>:main` and consult the upstream advisory ranges.

### Two SBOMs are required, not one

Manifest-derived and binary-derived SBOMs are **complementary, not redundant**:

- Manifest SBOM catalogues the OSS supply chain (SwiftPM deps + Firebase mapping + submodules with git pins).
- Binary SBOM catalogues the bundle structure of the signed `.ipa` — every physical `.app`, `.framework`, `.appex`, and `.bundle` instance parsed via Info.plist, with declared executables hashed.

Intersection at audit time: ~7 names. Each catches what the other misses. The diff is a reconciliation control, not direct proof that a manifest-only static dependency is linked into the Mach-O binaries.

### iOS-specific tooling gap

Syft 1.43, cdxgen, and most generic SBOM tools have no iOS cataloger. They see an `.ipa` as an opaque archive (zero packages emitted). `ipa_sbom.py` exists to fill this gap by walking Info.plist files directly. Confirmed at audit time:
- `syft Loop.ipa` → 0 packages
- `syft dir:Payload/Loop.app` → 0 packages
- hardened `ipa_sbom.py --ipa Loop.ipa` → 49 physical package instances
  (the former 47-package output collapsed distinct app/Watch copies of
  LoopCore and LoopKit)

## Key decisions and reframes

### 1. Tidepool flavor is the only release that matters
Initially scoped to "all non-Dexcom dependencies workspace-wide." Reframed to Tidepool product only. Eliminated noise from DIY-only deps, plugin-standalone resolutions, and version-drift findings that didn't affect what ships.

### 2. Dexcom-vendored code IS in scope (reversed mid-engagement; re-reversed for Apex, 2026-08-25)
Initial instruction was "ignore dexcom" for security audit triage. Reversed because it ships in the Tidepool Loop App Store binary and FDA expects component completeness in the SBOM. **Re-reversed 2026-08-25 for the Apex partner SBOMs**: no Apex partner launches with Dexcom, so `unified_sbom.py` now excludes the Dexcom partner components (iCGM SDK, wrapper plugin, `DexcomCGMKitPlugin`/`DexcomG6DemoPlugin` targets) by default; pass `--include-dexcom` when generating an SBOM for a build that ships Dexcom (e.g. the Tidepool Loop App Store flavor). The DIY `dexcom-share-client-swift` is community code, not the partnership, and is always retained.

### 3. Dexcom binary SDK uses vendor-channel surveillance, not NVD
Dexcom medical-device CVEs do not reliably publish to NVD (zero hits). The authoritative feeds are:
- Dexcom iCGM Modules Release Notes (PDFs in `Tidepool/dexcom-icgm-loop-plugin/dexcom-icgm-sdk-ios/`)
- CISA ICSMA (Industrial Control Systems Medical Advisories)
- FDA Medical Device Safety Communications

Document this in the post-market surveillance plan.

### 4. SBOM generation belongs to Tidepool, not GitHub
The original SBOM provided to the audit (`tidepool-org_LoopWorkspace_9e60bb.json`) was generated by GitHub.com's Dependency Graph "Export SBOM" feature. It pulled DIY deps (cross-product contamination), missed the Firebase Carthage stack entirely, and shipped versions multiple generations out of date. Replaced with `tidepool_loop_sbom.py` for SaMD-grade reproducibility and scope.

### 5. Legacy `sbom_gen.py` archived under `archive/`
The pre-existing per-submodule generator (`archive/sbom_gen.py`) produces SPDX docs per submodule and references paths that no longer exist (`Common/Minizip`, `Common/SwiftCharts`). Different shape from what's needed for product-level FDA submission. **Preserved as-is** in `archive/` (not refactored) — different artifact, different audience.

## Audit findings (point-in-time, 2026-04-27)

One applicable CVE: **CVE-2023-39138** (High 7.8) in `LoopKit/ZIPFoundation @ c67b7509`. Unreachable in production (Loop only writes archives, never extracts). Posture remediation: bump fork to weichsel `0.9.20`+.

Everything else clean at pinned versions. Six historical nanopb CVEs catalogued but all patched at our pin (0.3.9.8 = Firebase 2.30908.0) or out of version range. Zero Dexcom CVEs in NVD (correct — Dexcom uses ICSMA/FDA channels).

Companion structural items not classified as CVE findings:
- Firebase iOS SDK 8.9.1 is 3.5 years old (silent fixes in 8.10–11.x not present)
- MockKit/LoopTestingKit observed in the audited `.ipa` (confirm whether internal CI vs production App Store build)
- ZIPFoundation fork bump for SBOM-scanner cleanliness

## Re-running this audit on a new release

```bash
cd ~/src/Tidepool/sbom_gen

# 1. Manifest SBOM
./tidepool_loop_sbom.py --source ~/src/Tidepool/private/LoopWorkspace --output-dir ./artifacts/latest

# 2. Signed binary SBOM and fail-closed provenance binding
./tidepool_loop_sbom.py \
  --source ~/src/Tidepool/private/LoopWorkspace \
  --output-dir ./artifacts/latest \
  --ipa ~/path/to/Loop.ipa \
  --ci-run-identity "$CIRCLE_WORKFLOW_ID" \
  --ci-job-identity "$CIRCLE_BUILD_URL" \
  --expected-source-commit "$CIRCLE_SHA1" \
  --expected-product Loop \
  --expected-build <CFBundleVersion> \
  --expected-signing-identity "<exact first codesign Authority value>"

# 3. Diff
python3 -c "
import json
m = {p['name'].lower() for p in json.load(open('loop_output/tidepool-loop-sbom.spdx.json'))['packages']}
b = {p['name'].lower() for p in json.load(open('loop_output_binary/tidepool-loop-binary-sbom.spdx.json'))['packages']}
print('Manifest:', len(m), 'Binary:', len(b), 'Intersect:', len(m & b))
print('Binary-only:', sorted(b - m))
print('Manifest-only:', sorted(m - b))
"

# 4. Re-run CVE queries against current pin set, update CVE-AUDIT.md
#    Update the FIREBASE_UMBRELLA_MAPS map if Firebase Carthage umbrella version moved
```

### Grabbing the `.ipa` from CircleCI

The CircleCI `archive` job does not call `store_artifacts` on the `.ipa` (only on `TestResults/*.xml`). To retrieve:

1. On the completed archive job, click "Rerun job with SSH" (requires SSH key on CircleCI account).
2. Wait for the build phase to finish; the `Enable SSH` step prints `ssh -p <port> <ip>`.
3. From the laptop, `scp -O` (force legacy SCP protocol — modern OpenSSH SFTP isn't enabled on the debug sshd):
   ```bash
   scp -O -P <port> '<ip>:Deploy/Tidepool/Tidepool\ Loop/Loop.ipa' .
   ```
   Or use `ssh ... 'cat path' > Loop.ipa` if `scp -O` still fails.

Default SSH session lifetime is 2 hours, extends with activity.

## Maintenance touchpoints (where future drift will land)

- **`FIREBASE_UMBRELLA_MAPS`** in `tidepool_loop_sbom.py` — add a new entry whenever `Tidepool/CrashlyticsPlugin/Cartfile.resolved` bumps past `8.9.1`. The script flags an unrecognized umbrella version in `excluded.txt` rather than silently dropping Firebase entirely.
- **`TIDEPOOL_PRODUCTION_SUBMODULES`** — the allowlist defining "what ships in Tidepool Loop." Add new shipping plugins; remove anything no longer in the product. Prefix-matching means nested submodules under an allowlisted parent are auto-included (e.g. `Tidepool/dexcom-icgm-loop-plugin/dexcom-icgm-sdk-ios`).
- **`TEST_ONLY_SWIFTPM`** — SwiftPM identities to drop from production SBOMs. `--include-test-deps` keeps them in.
- **Support-group partition** in `unified_sbom.py` (`assign_support_group`, `DEXCOM_*` constants) — partitions every component into `partner` (vendor-supported: Firebase/Crashlytics, Dexcom iCGM SDK), `tidepool` (tidepool-org repos + release targets), or `oss` (community). If a new partner SDK arrives, add its marker to the partner rules; if Dexcom exclusion scope changes, update `DEXCOM_EXCLUSION_MARKER` / `DEXCOM_EXCLUSION_TARGET_NAMES`.

## What this work did NOT do

- **Did not upgrade Firebase.** Recommended in companion threat model. Requires SPM migration (Firebase deprecated Carthage binaries after 9.x).
- **Did not write `sbom_diff.py` as a CI gate.** Sketched but not implemented; ~60 lines when needed.
- **Did not re-audit DIY workspace.** Out of Tidepool product scope. Separate audit if DIY ships independently.
- **Did not establish vendor-feed monitoring for Dexcom SDK.** Documented the channels (Dexcom release notes, CISA ICSMA, FDA Safety Communications); operationalizing into a recurring task is for the post-market surveillance plan.
- **Did not investigate MockKit shipping in the `.ipa`.** Open question: production App Store build vs internal CI build. Confirm via the build's signing identity and `archive_directory` config in CircleCI.

## Files in this repo

```
sbom_gen/
├── tidepool_loop_sbom.py      # Manifest SBOM generator (NEW)
├── ipa_sbom.py                # Binary SBOM walker (NEW)
├── sbom_common.py             # Shared SPDX JSON shape validation
├── README.md                  # Repo readme (product + legacy pointers)
├── skill.md                   # This file
├── CHANGELOG.md
├── tests/                     # unittest smoke tests
├── archive/                   # Legacy per-submodule tooling (preserved)
│   ├── README.md
│   ├── sbom_gen.py
│   └── requirements.txt       # spdx-tools etc.; stdlib scripts need no pip deps
├── loop_output/               # Manifest SBOM artifacts
│   ├── tidepool-loop-sbom.spdx.json
│   ├── CVE-AUDIT.md
│   ├── BUILD-INFO.txt
│   └── excluded.txt
└── loop_output_binary/        # Binary SBOM artifacts
    ├── tidepool-loop-binary-sbom.spdx.json
    ├── BINARY-INFO.json
    └── BUILD-INFO.txt
```

## Auto-memory entries created during this work

- `dexcom_in_scope.md` — Dexcom-vendored components are in scope for SaMD work. Reverses the early-conversation "ignore dexcom" instruction. Indexed in `MEMORY.md`.
