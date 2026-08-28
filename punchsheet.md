# Punchsheet — human decisions & sign-offs

_Build 8811 SBOM/KVA work, as of 2026-08-26. Binary and workbook validation is complete; structural hardening is implemented on `docs/provenance-flow-diagram`, and the hardened evidence is bound to the supplied CircleCI workflow/job identities. The remaining open items are expected human handoff work._

## 1. PR #1 — mark ready for review

- [x] External review pass completed 2026-08-26. The core approach and current Build 8811 artifacts validate; the remaining structural hardening items are listed in Section 8.
- **Decision:** Section 8 code hardening and real-provenance generation are complete. The 49-instance bound bundle and hardened workbook are ready for the single human approver; PR #1 can be flipped from draft to ready when these local/ignored artifacts are attached through the intended handoff channel.

## 2. KVA-1001 docx (`KVA-1001 - WIP- …filled.docx`, tracked at repo root + copy in `8811/`)

- [ ] **Re-review the 77 → 78 correction** (2026-08-26): three numbers changed — total components 78, git submodules 27, first-party-source 27 — after the D-1 parser fix recovered `Common/LoopKit`. This is an FDA-facing count correction; confirm the narrative still reads correctly around it.
- [ ] **Approval signatures** (org-side, confirmed 2026-08-26): fill the document-control block (Prepared By name/title — note the prepared date still reads 2026-07-01 and the doc has since had material corrections; Reviewed/Approved By name/title/date) and the end-of-document attestation block (Name / Title / Signature / Date).
- [x] **Table pagination** — revalidated 2026-08-26 with LibreOffice across all 13 pages. The long residual-risk row is now allowed to split; page 12 contains the complete float16 and binary-composition observations instead of clipping the latter at the page boundary.

## 3. Lifecycle workbook (`8811/KVA-1001-lifecycle-mapping-build8811-hardened.xlsx`, 49 rows)

> **HISTORICAL SNAPSHOT (2026-08-26):** the hardened workbook carried 22 PROPOSED / 16 BLOCKED / 7 PRE-FILLED / 4 DETERMINATION REQUIRED labels. Those labels are retained as history, not current state, in the regenerated workbook's `Assessment Change Log`.

- [x] **49 submitted rows — ASSESSED:** approved C1-C4 associations reconcile Bundle Identifier, Originator / Vendor, and Maintenance & Patch Responsibility and supply the approved LOS/EOS value.
- [x] **C4 resolved:** `Date not declared` is the approved assessed vendor EOS outcome; it is not a blocked status.
- [x] **C5 added:** exact manifest-only `FirebaseCrashlytics` 8.9.0 association, using `Supplied by Upstream Vendor under Open Source (Apache 2 license)`.
- [ ] **Final attribution:** stamp the exact assessor name/title and preserve the prior assessment date for C1-C4; use the new-row assessment date for C5. Workbook generation time is separate metadata.
- [ ] **float16 — current identified deficiency, Tidepool-owned**: `attaswift/float16` v1.1.1 is archived and abandoned upstream. It appears on the reconciliation-gap sheet because this binary SBOM inventories bundles and cannot independently enumerate statically linked SwiftPM packages; `NO` means "no matched bundle-level row," not "proven absent from the shipped product." The filed manifest JSON still carries `validUntilDate=2025-01-02T00:00:00Z` from the prior last-push-as-EOS logic; retain that file as historical evidence but do not represent this value as a published EOS date. Future generation is corrected. Record the single approver's interim disposition and Tidepool-owned replacement or maintained-fork plan before handoff.

## 4. Coverage-miss triage (`loop_output_build8811/coverage-misses.md`, 56 rows)

- [ ] Triage the 56 unresolved rows (was 55; `Common/LoopKit` was added when the D-1 fix recovered it). The new row is first-party-source — likely disposition is "audited under Tidepool SDLC controls," but that determination needs your signature, not mine.

## 5. Binary SBOM (`loop_output_build8811_bound/binary/tidepool-loop-binary-sbom.spdx.json`) — primary shipped evidence

- ~~Stale~~ **RESOLVED (2026-08-26):** you retrieved the signed CI `.ipa` (`loop_output_build8811_binary/ipa-from-ci/Loop.ipa`) and the binary SBOM was regenerated with current tooling: 47 packages, byte-for-byte identical package set to the filed one, now with valid `pkg:generic` purls and a unique slugged namespace. pyspdxtools PASS. Installed in `8811/` and `loop_output_build8811_binary/`; the workbook is rebuilt against it.
- [x] **Hardened evidence validated (2026-08-26):** the same signed `.ipa` emits 49 physical package instances rather than collapsing the app and Watch copies of LoopCore/LoopKit. Both pairs have distinct executable SHA-256 values. pyspdxtools PASS; the lifecycle workbook has 49 rows and the same 56 reconciliation gaps.
- [x] **Generated with real CircleCI provenance values:** pipeline 8800; workflow `7a7f60d9-8bd4-4525-a6cf-03efe6d4bf25`; archive job 86021 ([job evidence](https://app.circleci.com/pipelines/gh/tidepool-org/LoopWorkspace/8800/workflows/7a7f60d9-8bd4-4525-a6cf-03efe6d4bf25/jobs/86021/parallel-runs/0/steps/0-104)); source commit `dc490f4fabfece88cf981f8161f08bc5e314f757`. `loop_output_build8811_bound/provenance-binding.json` binds the IPA, verified signing identity, binary SPDX/metadata, manifest SPDX, and component inventory by SHA-256. Bundle validation PASS. The prior unbound 47-instance artifacts remain untouched as historical evidence.

## 6. Release / tag

- **Decision:** no `v1` tag has been cut for the tooling repo. Cut one (CI notes reference release tagging), or leave open.

## 7. GitHub Actions automation (deferred — explicitly not reopened without your go-ahead)

- `docs/github-actions-notes.md` holds the queue. First item when you say go: confirm `job.workflow_sha` behaves as documented on one live run (actionlint's schema lags; unverified on a real runner).

## 8. External review follow-up

The review of `bb615b4..HEAD` confirmed the D-1 parser fix but found 13 content defects in `lifecycle_export.py` (workbook mis-attribution, EOS-inference contradiction, self-contradicting gap sheet), 2 hardening gaps in `unified_sbom.py`, validator/fixture/test coverage gaps, and an undeclared `openpyxl` dependency. Findings are reported in the session and on request can go to PR #1.

**Earlier remediation, verified complete:**
- [x] Correct lifecycle attribution, EOS handling, reconciliation, CROSSWALK validation, row counting, and workbook build facts; tests cover the corrected behavior.
- [x] Add submodule witness validation and pin the Build 8811 component fixture.
- [x] Make SwiftPM/Carthage parsing fail closed and return a structured parser-abort exit code.
- [x] Regenerate and validate the manifest bundle, binary SBOM, and lifecycle workbook.

**Current structural hardening (implemented and regression-tested on the code branch):**
- [x] `ipa_sbom.py` fails closed on malformed root or subordinate `Info.plist` files; shared SPDX validation rejects duplicate package IDs before success.
- [x] Every physical binary instance is preserved with a path-specific SPDX ID and executable SHA-256 when declared. Build 8811 emits 49 packages and preserves the distinct app/Watch LoopCore and LoopKit hashes.
- [x] The sole `DESCRIBES` target in `lifecycle_export.py` must name a package that exists in the submitted SPDX document.
- [x] The fail-closed triad validator records the IPA SHA-256 and `codesign` identity/result, requires CI run/job + expected source/product/build/signer inputs, binds binary and manifest artifacts by SHA-256, and validates the optional binary document. The final Build 8811 bundle passes with the supplied workflow and archive-job identities.

**Manual steps (only you can do these):**
- [ ] **Single-approver attestation (queued, 2026-08-26)**: approver is Tapani Otala, ISSO and VP of Engineering — timing TBD (likely 2026-08-27). Cells stay EMPTY until review is complete; stamping earlier would fabricate the attestation. When approval is given, run:
  ```
  python3 lifecycle_export.py \
    --submitted-sbom loop_output_build8811_bound/binary/tidepool-loop-binary-sbom.spdx.json \
    --manifest-dir loop_output_build8811_bound \
    --out 8811/KVA-1001-lifecycle-mapping-build8811-hardened.xlsx \
    --determined-by "Tapani Otala, ISSO and VP of Engineering" \
    --determined-on <attestation-date>
  ```
- [ ] **Review the 11 CROSSWALK basis lines** after the fix — each maps a shipped binary to a manifest component and is a factual claim someone should own.
- [ ] **Record the float16 disposition** as a current Tidepool-owned lifecycle deficiency, including the interim acceptance rationale and replacement or maintained-fork tracking reference.
- [x] **Structural-hardening scope approved 2026-08-26** — fail-closed parser, physical-instance preservation, dangling-root validation, and provenance binding implemented on the code branch.
