# CI + Dashboard architecture

This repo runs the SBOM tooling out of **GitHub Actions** and surfaces results
three ways: a per-run **job summary**, downloadable **artifacts**, and an
aggregated **GitHub Pages dashboard** across all Tidepool repos.

## Pieces

| File | Role |
| ---- | ---- |
| `.github/workflows/sbom.yml` | **Reusable** core (`workflow_call`). Acquires source, runs the analyzer container, normalizes, writes the job summary, uploads artifacts, optionally publishes a dashboard record. |
| `.github/workflows/sbom-dispatch.yml` | The manual **UI**: `workflow_dispatch` form (+ weekly schedule) that calls the reusable workflow. Has a `loop` preset. |
| `.github/workflows/publish-image.yml` | Builds & pushes the analyzer image to **GHCR** (`ghcr.io/<owner>/sbom_gen`). |
| `.github/workflows/dashboard.yml` | Rebuilds the static site from the `sbom-data` branch and deploys to **Pages**. |
| `action.yml` | Composite action, for running SBOM as one step inside an existing job. |
| `dashboard/normalize.py` | Evidence bundle → compact `record.json`. |
| `dashboard/build_site.py` | `data/**` records → self-contained `site/index.html`. |
| `dashboard/publish_record.sh` | Commits a record to the `sbom-data` branch (race-safe). |

## Data flow

```
 dispatch form / caller repo
        │  (repo, ref, flags)
        ▼
 sbom.yml (reusable)
   1. checkout target (submodules + auth)   ── or ── container clones repo_url
   2. docker run analyzer  ──►  artifacts_out/  (SPDX + coverage + lifecycle)
   3. normalize.py         ──►  record.json
   4. job summary + upload-artifact
   5. publish_record.sh    ──►  sbom-data branch: data/<slug>/latest.json (+history)
        │
        ▼  (push to sbom-data triggers)
 dashboard.yml  ──►  build_site.py  ──►  GitHub Pages
```

The **evidence-bundle contract** (what every analyzer writes into the output
dir) is the modular seam: `sbom.spdx.json`, `component-inventory.json`,
`generation-metadata.json`, `vulnerability-coverage.json`,
`lifecycle-summary.json`, `summary.txt`. The dashboard only ever reads the
normalized `record.json`, so a new target/ecosystem needs **no dashboard
changes**.

## Adopting it in another repo (blip, Tidepool Mobile, …)

Copy `examples/caller-blip.yml` to the repo's `.github/workflows/sbom.yml` and
adjust `analyzer`, `target_slug`, `display_name`. That's the whole integration.

## Adding a new analyzer (new ecosystem)

`ios-swift` (Swift/SwiftPM/Carthage) is wired end-to-end today. A web app like
blip needs a `node-web` analyzer. To add one:

1. Add an analyzer that emits the evidence-bundle contract for that ecosystem
   (e.g. npm/yarn lockfile walk + OSV coverage), selected by an `ANALYZER` env
   in `docker/entrypoint.sh` (currently the entrypoint == the ios-swift path).
2. Publish the image (existing `publish-image.yml` covers it).
3. Callers pass `analyzer: node-web`. Dashboard, normalize, publish, and Pages
   all work unchanged.

## One-time setup

- **GHCR image**: push to `main` (or run `publish-image.yml`) once so
  `ghcr.io/<owner>/sbom_gen:latest` exists. Make the package accessible to the
  repos that will pull it.
- **Pages**: repo Settings ▸ Pages ▸ Source = "GitHub Actions".
- **Secrets** (repo or org level):
  - `SBOM_REPO_TOKEN` — read access to **private** targets (e.g.
    LoopWorkspace). Omit for public repos; the workflow falls back to
    `GITHUB_TOKEN`.
  - `SBOM_GHSA_TOKEN` — token for `gh api` advisory lookups in the container
    (raises rate limits / reaches private advisories).
  - `SBOM_DASHBOARD_TOKEN` — **write** access to `tidepool-org/sbom_gen` so
    caller repos can publish records to the shared `sbom-data` branch. Without
    it, runs still produce summaries + artifacts; they just don't feed the
    shared dashboard.

## Notes / limits

- **iOS binary SBOM in CI**: Linux runners can't build or sign an `.ipa`.
  Manifest SBOM runs from the git ref (matches the Build 8811 flow). For a
  binary SBOM, pass `ipa_url` pointing at a prebuilt/signed `.ipa` (release
  asset, artifact); it's downloaded and mounted read-only.
- **Race safety**: `publish_record.sh` retries with a fetch/reset loop, so
  parallel target runs writing the shared branch don't clobber each other.
