# Immutable Assessment Evidence Pipeline Design

**Date:** 2026-08-27  
**Status:** Design decisions approved in chat; written specification awaiting user review  
**Phase:** Phase 1 accepts an explicit local `.ipa`; CircleCI retrieval is documented but disabled

## 1. Purpose

Replace the current build-specific, mutable evidence workflow with a profile-driven pipeline that produces one complete, immutable, auditable evidence package per assessment.

The immediate assessment remains Tidepool Loop 2.0.0 Build 8811, including the approved Category ID and lifecycle changes. The architecture must work unchanged for later builds such as Build 9405. Production code must not contain Build 8811 policy, paths, lifecycle statements, or classification defaults.

## 2. Scope

This design covers:

- complete, versioned assessment profiles;
- strict Category ID and LOS/EOS classification rules;
- generation from an explicitly supplied local `.ipa` and source checkout;
- immutable, build-isolated evidence packages;
- validation, provenance binding, reviewer handoff, and failure behavior;
- a disabled CircleCI artifact-source placeholder for later implementation; and
- repository documentation and guardrails that prevent new evidence-directory sprawl.

This phase does not:

- download an `.ipa` from CircleCI;
- commit an `.ipa` or generated QMS evidence package to Git;
- choose a permanent QMS or binary artifact store;
- upload evidence to Google Drive, Jira, or another external system;
- invent missing lifecycle determinations, approvals, attestations, or independent review; or
- delete or rewrite historical Build 8811 evidence directories.

## 3. Selected Approach

### 3.1 Profile-driven orchestrator

Use one tracked, immutable assessment profile as the complete policy and identity input to a new orchestration layer. The orchestrator invokes the existing manifest, binary, lifecycle, workbook, KVA, and validation capabilities through explicit interfaces, stages all outputs, and publishes only a fully validated package.

This is the selected approach because it removes build policy from production code, makes each assessment self-describing, and provides one place to validate identity and provenance before generation.

### 3.2 Alternatives rejected

1. **Keep build-specific Python constants and add more CLI flags.** This would spread one assessment across code, shell history, and operator memory. It would remain difficult to prove which rules were effective for a given output.
2. **Maintain one mutable global classification catalog.** This would simplify reuse but would allow a later policy edit to change the meaning of an earlier assessment. Shared knowledge may be copied into a new profile, but an assessment must contain its complete effective rules.

## 4. Governing Principles

1. **One assessment, one complete profile, one output directory.** No hidden inheritance, mutable defaults, or shared runtime policy.
2. **Explicit inputs only.** The pipeline never discovers a nearby `.ipa`, Build 8811 directory, `loop_output_*` directory, or `artifacts/latest` output.
3. **No overwrite or merge.** A successful assessment directory is immutable. Corrections create a new revision such as `r2`.
4. **Evidence before claims.** Machine validation, reviewer approval, QMS approval, and independent review are distinct states.
5. **No binary in Git.** The `.ipa` remains in local or external artifact custody; the evidence package records its identity and provenance.

## 5. Assessment Profile

### 5.1 Location and identity

Tracked profiles live under:

```text
assessment-profiles/
  tidepool-loop/
    tidepool-loop-2.0.0-build-8811-r1.json
```

The `assessment_id` must equal the filename without `.json` and must be unique. The identifier includes product, version, build, and assessment revision. A changed assessment creates a new file and revision; an existing committed profile is not edited or deleted after it has produced a successful evidence package.

Draft profiles may be edited before first publication. CI will reject modifications or deletion of previously published profiles once the repository has a publication receipt or other configured immutable-profile marker.

### 5.2 Required content

The versioned JSON schema requires these complete sections:

- `schema_version` and `assessment_id`;
- `subject`: product name, marketing version, build number, application bundle identifier, source commit, and expected signing identity;
- `assessment`: assessment date, state, approval metadata, and revision rationale;
- `artifact_expectations`: expected application metadata and permitted local artifact type;
- `categories`: the complete C1-C5 reference definitions and associated manufacturer, originator/vendor, maintenance responsibility, LOS, EOS, and evidence basis;
- `classification_rules`: ordered selectors, expected metadata reconciliation, precedence, and exact exceptions;
- `crosswalk`: every approved manifest-to-binary association with origin and rationale;
- `lifecycle_associations`: component or category associations and any component-specific exception; and
- `kva`: the repository-relative approved KVA document path, expected SHA-256, and evidence-package filename.

The schema rejects missing and unknown fields. Production code supplies mechanics only; it supplies no Tidepool Loop category, lifecycle, crosswalk, build, or approval value.

### 5.3 Approval integrity

The profile distinguishes `draft`, `reviewed`, and `approved` assessment states. An `approved` state requires an actual approver identity, approval date, and stable evidence reference. Empty or pending fields remain explicitly empty; conversational context, filenames, and current dates are never converted into QMS approval metadata automatically.

An approved assessment may retain an explicitly owned open item. The profile must record its status, responsible party, rationale, and approval treatment. An unrecorded classification gap or conflict is not an approved open item.

## 6. Category and Lifecycle Rules

### 6.1 Category ID is separate assessment metadata

The lifecycle workbook adds a `Category ID` column containing C1-C5. It preserves the existing `Category`, `Determined By`, and `Determined On` values. Adding or correcting a column value, or replacing a superseded workflow label with `ASSESSED - approved association`, does not create a new assessment date. Superseded labels remain in an `Assessment Change Log`. Only a newly created row uses the explicit assessment date from the profile.

### 6.2 Build 8811 profile content

The Build 8811 profile captures the approved rules rather than leaving them in `lifecycle_export.py`:

| ID | Category | Required association |
|---|---|---|
| C1 | Tidepool first-party | Tidepool originator and Tidepool maintenance responsibility |
| C2 | Tidepool-maintained LoopKit forks | Tidepool originator and Tidepool maintenance responsibility |
| C3 | Tidepool-maintained third-party forks | Upstream OSS originator and Tidepool fork-maintenance responsibility |
| C4 | Dexcom-supplied | Dexcom originator and Dexcom vendor maintenance responsibility |
| C5 | Google Crashlytics | Google originator and the approved pinned-component maintenance responsibility |

C5 uses the approved definition `Supplied by Upstream Vendor under Open Source (Apache 2 license)` and an exact manifest rule for `FirebaseCrashlytics` version `8.9.0`. The category definition describes the Apache License 2.0 licensing basis; it does not claim that every possible upstream open-source license is Apache 2.0.

### 6.3 Three-field reconciliation

A bundle identifier provides a candidate category only. Assignment succeeds when all applicable evidence agrees:

1. bundle identifier or exact static selector;
2. `Originator / Vendor`; and
3. `Maintenance & Patch Responsibility`.

The rule engine returns one of three results:

- `resolved`: exactly one rule matches and all required metadata reconciles;
- `owned-gap`: the profile explicitly records the unresolved item, owner, status, rationale, and approval treatment; or
- `conflict`: zero unowned matches, multiple matches, or contradictory metadata.

A `conflict` is fatal. An `owned-gap` remains visible in the workbook and validation report and is never silently promoted to `resolved`.

Static mappings are exact, reviewable profile data. Each includes the submitted identifier, inventory target, origin classification, rationale, and any component-specific lifecycle association. Broad name fragments and incidental repository locations are not classification evidence.

### 6.4 LOS/EOS reference table

The profile is the canonical machine-readable LOS/EOS association table. The workbook's `Category Reference` sheet renders the same table with:

- Category ID and category name;
- definition and component manufacturer;
- matching rule;
- expected originator/vendor;
- expected maintenance and patch responsibility;
- LOS and EOS association; and
- evidence source.

Component-specific exceptions, such as a different support state within C3, are explicit profile records and appear in the machine-readable classification index. Repository activity, archive state, or last-push dates never establish EOS.

## 7. Runtime Inputs and Command Contract

Phase 1 requires all four inputs explicitly:

```text
--assessment-profile <tracked-json>
--ipa <local-ipa>
--source-dir <git-checkout>
--evidence-root <external-output-root>
```

There is no default evidence root, no `latest` alias, and no automatic input discovery. The runtime `.ipa` and checkout paths are operational inputs and are never copied into the profile or published as absolute paths.

The profile replaces the current separate `--expected-product`, `--expected-build`, `--expected-signing-identity`, `--expected-source-commit`, and build-specific lifecycle constants. Future provider-specific source coordinates remain separate from assessment policy.

## 8. Evidence Directory and Package Contract

The `assessment_id` determines the final directory name:

```text
<evidence-root>/
  tidepool-loop-2.0.0-build-8811-r1/
    input/
      assessment-profile.json
      source-artifact.json
      kva-source.json
    sbom/
      manifest/
      binary/
    lifecycle/
      lifecycle-mapping.xlsx
      category-classification-index.json
      KVA-1001.docx
    validation/
      validation-report.json
      reviewer-checklist.md
    artifact-index.json
```

All paths recorded inside the package are relative to its root. `artifact-index.json` records each generated or copied evidence artifact's relative path, SHA-256, size, media type, producing tool/version, and relationship to the assessment profile. It does not hash itself.

`input/assessment-profile.json` is the exact profile used for generation. `source-artifact.json` records the IPA SHA-256, size, extracted application metadata, signing identity, source commit association, source kind, and stable external coordinates when available. A local source records no machine path. Secrets, authorization headers, personal tokens, temporary paths, and signed download URLs are prohibited.

The approved KVA document is copied byte-for-byte from the repository-relative profile reference and must match the profile's SHA-256. This phase does not alter its content. That makes the unchanged FDA KVA output part of each assessment package without pretending the current repository has a deterministic DOCX authoring generator.

QMS or Jira identifiers added after generation live in an external custody receipt that references the `assessment_id` and SHA-256 of `artifact-index.json`. The immutable evidence package is not edited to add downstream links.

## 9. Orchestration and Atomic Publication

The orchestration flow is:

1. Resolve explicit inputs and validate path containment, file types, and profile schema.
2. Refuse an existing final directory and create a randomized staging directory on the same filesystem under the evidence root.
3. Verify the source checkout commit and inspect the IPA hash, bundle metadata, marketing version, build number, application bundle identifier, and signing identity against the profile.
4. Run manifest and binary SBOM generation into staging.
5. Generate the lifecycle workbook, category reference, classification index, and unchanged KVA artifact from the profile.
6. Run all package validators and write the validation report and reviewer checklist.
7. Write and verify `artifact-index.json`, then atomically rename staging to the final assessment directory.

Any failure exits nonzero, removes only the randomized staging directory, and publishes no final assessment directory. Human-readable diagnostics go to stderr; CI retains them in the failed job log. No partial evidence directory is presented as an assessment.

## 10. Fail-Closed Guardrails

Generation fails when any of these conditions holds:

- profile schema or approval-state requirements are invalid;
- the profile filename, `assessment_id`, or final directory disagree;
- product, version, build, bundle identifier, signing identity, source commit, or KVA hash disagree with observed evidence;
- a classification is conflicting, ambiguous, shadowed, or an unrecorded zero match;
- a crosswalk key or target is stale, missing, duplicated, or resolves to multiple inventory records;
- the `.ipa`, source checkout, evidence root, staging directory, and final directory overlap unsafely or escape through symlinks;
- the final directory already exists;
- a published file contains a prohibited absolute local path, credential, token, authorization header, or signed URL; or
- any SPDX, workbook, bundle, package-hash, or evidence-index validator fails.

The pipeline never repairs an identity mismatch by changing the profile, choosing a neighboring artifact, or falling back to a less strict generation mode.

## 11. CircleCI Placeholder and Future Contract

Phase 1 adds documentation and a tracked example source configuration, but no downloader. The example is explicitly disabled. Selecting `source_type: circleci` before implementation exits nonzero with configuration guidance and does not fall back to local input discovery.

The future configuration requires:

- `enabled: true` set only after the adapter exists and is tested;
- CircleCI project slug;
- explicit job number;
- exact artifact path;
- token environment-variable name, defaulting to `CIRCLE_TOKEN`; and
- expected pipeline/workflow/job identity fields copied into provenance evidence.

The adapter will list artifacts using CircleCI API v2, select exactly one path match, download it into temporary storage, validate it through the same local-IPA path, and delete the temporary copy after success or failure. It will not select a mutable "latest" artifact.

The upstream build job must explicitly persist the IPA with CircleCI's `store_artifacts` step. CircleCI documents `path` as required and `destination` as an optional API-path prefix. The API v2 job-artifacts endpoint is `GET /project/{project-slug}/{job-number}/artifacts`, authenticated through an environment-held token. See the official [configuration reference](https://circleci.com/docs/reference/configuration-reference/), [API v2 reference](https://circleci.com/docs/api/v2/index.html?section=reference), and [API developer guide](https://circleci.com/docs/guides/toolkit/api-developers-guide/).

As checked on 2026-08-27, CircleCI documents artifact retention with a default and maximum of 30 days. CircleCI is therefore a retrieval source, not the permanent QMS evidence store. The organization must transfer required evidence before expiry or configure a separate long-term artifact store. See CircleCI's [persisting data guidance](https://circleci.com/docs/guides/optimize/persist-data/).

## 12. Validation and Testing

### 12.1 Unit and schema tests

Tests cover strict schema validation, assessment ID/path rules, approval states, date retention, C1-C5 rules, crosswalk integrity, lifecycle precedence, exact static selectors, prohibited metadata, and index hashing.

The Build 8811 policy becomes profile fixture data. A production-source guard test rejects assessment-specific build identifiers and policy values in executable Python modules while allowing explicitly marked historical documentation and profile fixtures.

### 12.2 Negative tests

Tests prove fail-closed behavior for each identity mismatch, conflicting metadata, zero unowned matches, multiple matches, stale crosswalks, CircleCI-disabled selection, existing output, unsafe overlap, symlink escape, prohibited absolute paths, and injected token or signed-URL content.

### 12.3 Integration tests

A small synthetic source checkout and synthetic signed-app fixture exercise the complete orchestration contract without committing a production `.ipa`. Integration tests prove:

- successful atomic publication;
- no final directory after a failed run;
- refusal to overwrite a successful assessment;
- two different build profiles produce isolated packages with no data bleed; and
- the generated package validates using only relative paths and recorded hashes.

### 12.4 Artifact and reviewer validation

Machine validation includes SPDX schema/semantic checks, bundle reconciliation, workbook structure and formulas, profile-to-classification equality, KVA hash equality, artifact-index hashes, prohibited-content scanning, and rendered workbook page checks.

The generated reviewer checklist records machine results and the separate human checks for workbook visual inspection, policy review, approval, and external custody. The tool never labels local machine validation as independent review or QMS approval.

## 13. Repository and Documentation Changes

Implementation will make the evidence workflow discoverable from the repository front page:

- README quick start uses the profile-driven command and contains no real build number as a default;
- an evidence-pipeline guide documents profile authoring, revision rules, output custody, errors, and CircleCI configuration;
- the profile JSON schema documents every field and example;
- the lifecycle documentation describes Category ID, three-field reconciliation, LOS/EOS associations, and owned gaps; and
- `.gitignore` consistently excludes `outputs/`, evidence roots, staging directories, and `.ipa` files.

Historical `8811/`, `loop_output_build8811*`, `outputs/`, `loop-ref/`, and smoke-test directories remain read-only historical material. New code does not inspect them. They are not moved, merged, renamed, or deleted in this phase, and no mutable cross-build index or `latest` symlink is introduced.

## 14. Success Criteria

The phase is complete when:

1. Build 8811 can be represented by a complete profile with the approved C1-C5 rules, LOS/EOS associations, exact Crashlytics C5 rule, and honest approval state.
2. One command using explicit local inputs produces a new isolated evidence package without modifying historical evidence or committing the `.ipa`.
3. The KVA document is byte-identical to its approved profile reference, while the new lifecycle workbook and classification index reflect the approved Category ID changes.
4. The complete existing test suite plus new schema, negative, integration, bundle, SPDX, workbook, hash, and path-sanitization checks pass.
5. Documentation enables a later operator to configure an explicit CircleCI job artifact without code or policy changes, while the disabled adapter continues to fail closed until implemented.
