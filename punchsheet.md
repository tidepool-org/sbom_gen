# Punchsheet — human decisions & sign-offs

_Build 8811 SBOM/KVA work, as of 2026-08-26. Everything below needs a person; the tooling side is done or in flight._

## 1. PR #1 — mark ready for review

- External review pass (code-review, high effort) is running now; findings will be reported and remediated first.
- **Decision:** once findings are cleared, flip PR #1 from draft to ready.

## 2. KVA-1001 docx (`KVA-1001 - WIP- …filled.docx`, tracked at repo root + copy in `8811/`)

- [ ] **Re-review the 77 → 78 correction** (2026-08-26): three numbers changed — total components 78, git submodules 27, first-party-source 27 — after the D-1 parser fix recovered `Common/LoopKit`. This is an FDA-facing count correction; confirm the narrative still reads correctly around it.
- [ ] **Approval signatures** (org-side, confirmed 2026-08-26): fill the document-control block (Prepared By name/title — note the prepared date still reads 2026-07-01 and the doc has since had material corrections; Reviewed/Approved By name/title/date) and the end-of-document attestation block (Name / Title / Signature / Date).
- [x] **Table pagination** — fixed 2026-08-26: `cantSplit`/`tblHeader` were present but explicitly disabled (`w:val="0"`) on every row; now rows don't split across pages and each table's header row repeats. Content untouched, consistency tests green.

## 3. Lifecycle workbook (`8811/KVA-1001-lifecycle-mapping-build8811.xlsx`, 47 rows)

> **HOLD LIFTED (2026-08-26, review round 3 complete):** exporter rewritten twice under external review (13 + 16 findings fixed, all execution-verified) and the workbook regenerated from refreshed evidence + the CI binary SBOM. Current statuses: 20 PROPOSED / **16 BLOCKED on Dexcom** (all four Dexcom-family frameworks incl. the org.tidepool-prefixed wrappers) / 7 PRE-FILLED / 4 DETERMINATION REQUIRED; gap sheet 50 NO + 6 AMBIGUOUS. Forks now keep their upstream originator (TrueTime = Instacart) with Tidepool holding maintenance responsibility. Signature collection can proceed once review round 4 is clean and you've supplied `--determined-by` / `--determined-on`.

- [ ] **4 rows — DETERMINATION REQUIRED** (no evidence source; needs a human call):
  - PotentCodables, Shield, SwiftCharts, TidepoolSecurity
  - Note: TidepoolSecurity's originator cell currently says "Upstream open-source project" because its manifest lifecycle record is `unknown`; correct to Tidepool when you determine it.
- [ ] **7 rows — PRE-FILLED, verify & sign**: CryptoSwift, TidepoolKit, TidepoolOnboarding, TidepoolServiceKit, TidepoolServiceKitUI, TidepoolSupport, TrueTime (values derived from manifest lifecycle records; confirm and set Determined By/On).
- [ ] **24 rows — PROPOSED, requires sign-off**: first-party components. Level of support is a manufacturer policy statement ("supported through device end-of-support"), not a lookup — someone with authority has to own that sentence.
- [ ] **12 rows — BLOCKED on Dexcom**: request a vendor lifecycle statement (level of support + EOS) for the iCGM SDK v4.1.8 through the partner channel. Not derivable internally.

## 4. Coverage-miss triage (`loop_output_build8811/coverage-misses.md`, 56 rows)

- [ ] Triage the 56 unresolved rows (was 55; `Common/LoopKit` was added when the D-1 fix recovered it). The new row is first-party-source — likely disposition is "audited under Tidepool SDLC controls," but that determination needs your signature, not mine.

## 5. Binary SBOM (`8811/tidepool-loop-binary-sbom.spdx.json`) — the .ipa question

- ~~Stale~~ **RESOLVED (2026-08-26):** you retrieved the signed CI `.ipa` (`loop_output_build8811_binary/ipa-from-ci/Loop.ipa`) and the binary SBOM was regenerated with current tooling: 47 packages, byte-for-byte identical package set to the filed one, now with valid `pkg:generic` purls and a unique slugged namespace. pyspdxtools PASS. Installed in `8811/` and `loop_output_build8811_binary/`; the workbook is rebuilt against it.

## 6. Release / tag

- **Decision:** no `v1` tag has been cut for the tooling repo. Cut one (CI notes reference release tagging), or leave open.

## 7. GitHub Actions automation (deferred — explicitly not reopened without your go-ahead)

- `docs/github-actions-notes.md` holds the queue. First item when you say go: confirm `job.workflow_sha` behaves as documented on one live run (actionlint's schema lags; unverified on a real runner).

## 8. External review follow-up (2026-08-26, 21 verified findings)

The review of `bb615b4..HEAD` confirmed the D-1 parser fix but found 13 content defects in `lifecycle_export.py` (workbook mis-attribution, EOS-inference contradiction, self-contradicting gap sheet), 2 hardening gaps in `unified_sbom.py`, validator/fixture/test coverage gaps, and an undeclared `openpyxl` dependency. Findings are reported in the session and on request can go to PR #1.

**Code remediation (Claude does this on your go-ahead — sequenced before the PR ready-flip):**
- [ ] Fix `lifecycle_export.py` (attribution from `support_group` not bundle-id prefixes; no EOS from last-push; crosswalk-aware gap sheet; validated CROSSWALK; purl/kind/version handling; open-items count; parameterized build facts) + add tests; declare `openpyxl`; add to Dockerfile/action.
- [ ] Add validator witness check (raw submodule status lines = components + Dexcom exclusions) and pin fixture completeness in a test; make the new mock test hermetic.
- [ ] Harden `parse_swiftpm`/`parse_carthage` against silent drops; structured exit code for parser aborts.
- [ ] Regenerate workbook (and evidence if warranted), refresh PR #1, re-run review.

**Manual steps (only you can do these):**
- [ ] **Attestation (queued, 2026-08-26)**: attester is Tapani Otala, ISSO and VP of Engineering — timing TBD (likely 2026-08-27). Cells stay EMPTY until they have actually reviewed; stamping earlier would fabricate the attestation. When they confirm, run:
  ```
  python3 lifecycle_export.py \
    --submitted-sbom 8811/tidepool-loop-binary-sbom.spdx.json \
    --manifest-dir loop_output_build8811 \
    --out 8811/KVA-1001-lifecycle-mapping-build8811.xlsx \
    --determined-by "Tapani Otala, ISSO and VP of Engineering" \
    --determined-on <attestation-date>
  ```
- [ ] **Locate the signed Build 8811 `.ipa`** (see §5) — or decide to keep the stale binary SBOM.
- [ ] **Review the 11 CROSSWALK basis lines** after the fix — each maps a shipped binary to a manifest component and is a factual claim someone should own.
- [ ] **Decide remediation scope before the PR ready-flip** — recommendation: fix all findings first; the workbook defects are in a filed FDA artifact.
