# GitHub Actions — deferred items for future review

Status as of 2026-08-25. The CI/automation surface was deliberately descoped
("fully trustable script output first; automation is another day"). The
generator is trustworthy standalone; these are the known gaps to close when
automation work resumes. Nothing here affects locally generated evidence
bundles.

## Known gaps (from the 2026-08-25 adversarial review)

1. **`SWIFTPM_ALL_LOCKFILES` has no workflow input.** `docker/entrypoint.sh`
   honors the env var, but `.github/workflows/sbom.yml` exposes no input to
   set it — CI callers analyzing a Loop-layout checkout always get the
   workspace-restricted SwiftPM scope with no opt-out. Add an
   `all_swiftpm_lockfiles` boolean input plumbed to the env (mirror the
   `include_dexcom` / `allow_empty` pattern).

2. **Composite `action.yml` lacks flag parity with the reusable workflow.**
   It got the analyzer guard, but not `include-dexcom`, `allow-empty`,
   `include-test-deps`, or the SwiftPM scope controls. Either plumb them or
   deprecate the composite action in favor of the reusable workflow.

3. **`job.workflow_sha` needs confirmation on a real run.** The `tools_ref`
   default uses `${{ inputs.tools_ref || job.workflow_sha || 'main' }}`. The
   GitHub docs contexts reference documents `job.workflow_sha` (for jobs in a
   reusable workflow: the commit SHA of the reusable workflow file), but
   actionlint 1.7.x's schema predates it (suppressed in
   `.github/actionlint.yaml`) and it is NOT available on GitHub Enterprise
   Server as of 2026-06. Verify with a debug step on the first live run:
   `run: echo "job.workflow_sha=${{ job.workflow_sha }}"` — if empty, the
   fallback silently lands on `main`, defeating the lockstep pin.

4. **No release tag.** Docs tell callers to pin `@main` or a commit SHA. Cut
   a `v1` tag once the workflow is exercised end-to-end, then update
   README/examples/action comments to `@v1`.

5. **Container image is `:latest` by default.** For reproducibility, publish
   digest-pinned or version-tagged images and default the `image` input to a
   pinned tag; keep `:latest` as an explicit opt-in.

6. **`node-web` analyzer does not exist.** The workflow and composite action
   fail fast on any analyzer other than `ios-swift` (by design). The blip
   example (`examples/caller-blip.yml`) is annotated as non-runnable until a
   node-web analyzer lands.

7. **Live smoke of the reusable workflow.** None of the workflow changes have
   executed on a real runner in this cycle (actionlint + shellcheck clean,
   but that is static analysis). First run should exercise: analyzer guard
   (expect fail on a bogus analyzer), `include_dexcom=true`, `allow_empty`
   both ways, artifact upload, and the dashboard publish path with
   `publish_dashboard: false` first.

## What already works and is verified

- `docker/entrypoint.sh`: shellcheck-clean; direct-clone path uses
  `--recurse-submodules` with post-checkout `submodule update --init
  --recursive`; all generator flags (`INCLUDE_DEXCOM`, `ALLOW_EMPTY`,
  `SWIFTPM_ALL_LOCKFILES`) map to real CLI flags on the wrapper.
- Both the reusable workflow and the composite action reject unimplemented
  analyzers instead of silently running the iOS analyzer.
- Workflow YAML parses; actionlint passes (with the documented suppression).
