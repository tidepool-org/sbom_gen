#!/usr/bin/env python3
"""Compatibility wrapper for canonical unified SBOM generator.

Primary implementation lives in `unified_sbom.py`.
This wrapper preserves the familiar entrypoint, adds the `--sourcedir` alias,
and applies the Loop production default: when the integrating workspace's
Package.resolved is present, SwiftPM parsing is restricted to it (skill.md
pin-resolution rules — sub-workspace lockfiles are developer-convenience
artifacts, not what ships).
"""
from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
from typing import List, Optional, Sequence

# The only authoritative SwiftPM resolution for the shipping Tidepool Loop app.
LOOP_WORKSPACE_LOCKFILE = "Tidepool/Tidepool.xcworkspace/xcshareddata/swiftpm/Package.resolved"


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Wrapper around unified_sbom.py")
    ap.add_argument("--sourcedir", "--source", dest="source", default=".", help="Source checkout root")
    ap.add_argument("--output-dir", default="./artifacts/latest", help="Output evidence directory")
    ap.add_argument("--namespace-base", default="https://sbom.tidepool.org/spdxdocs", help="SPDX namespace base")
    ap.add_argument("--project-name", default="", help="Root package name override")
    ap.add_argument("--scheme-path", default="", help="Optional xcscheme path")
    ap.add_argument("--include-test-deps", action="store_true", default=False, help="Include test-only deps")
    ap.add_argument("--include-dexcom", action="store_true", default=False,
                    help="Include Dexcom partner components (excluded by default)")
    scope_group = ap.add_mutually_exclusive_group()
    scope_group.add_argument("--swiftpm-lockfile", dest="swiftpm_lockfiles", action="append", default=None,
                             metavar="RELPATH",
                             help="Restrict SwiftPM parsing to this Package.resolved (repeatable). "
                                  f"Default: {LOOP_WORKSPACE_LOCKFILE} when present in the checkout.")
    scope_group.add_argument("--all-swiftpm-lockfiles", action="store_true", default=False,
                             help="Parse every Package.resolved in the checkout (full inventory; "
                                  "includes DIY and plugin sub-workspace lockfiles that do not ship)")
    ap.add_argument("--allow-empty", action="store_true", default=False,
                    help="Permit an SBOM with zero discovered components")
    ap.add_argument("--ipa", default="", help="Optional .ipa for binary SBOM")
    ap.add_argument("--app-path", default="",
                    help="Local diagnostic input is not accepted for a bound audit bundle; use ipa_sbom.py directly")
    ap.add_argument("--ci-run-identity", default="",
                    help="CircleCI workflow/pipeline identity for signed IPA provenance")
    ap.add_argument("--ci-job-identity", default="",
                    help="CircleCI job URL or identity for signed IPA provenance")
    ap.add_argument("--expected-source-commit", default="",
                    help="Full source commit expected to match the analyzed checkout")
    ap.add_argument("--expected-product", default="",
                    help="Expected CFBundleName in the signed IPA")
    ap.add_argument("--expected-build", default="",
                    help="Expected CFBundleVersion in the signed IPA")
    ap.add_argument("--expected-signing-identity", default="",
                    help="Exact first Authority value expected from codesign")
    ap.add_argument("--coverage-check", dest="coverage_check", action="store_true", help="Enable GHSA + OSV coverage analysis")
    ap.add_argument("--no-coverage-check", dest="coverage_check", action="store_false", help="Disable GHSA + OSV coverage analysis")
    ap.set_defaults(coverage_check=True)
    ap.add_argument(
        "--interactive-miss-review",
        action="store_true",
        default=False,
        help="Interactively review unresolved coverage misses",
    )
    ap.add_argument(
        "--fail-on-coverage-miss",
        action="store_true",
        default=False,
        help="Exit non-zero when unresolved coverage misses remain",
    )
    ap.add_argument("--lifecycle-check", dest="lifecycle_check", action="store_true",
                    help="Enable lifecycle/EOL enrichment (default)")
    ap.add_argument("--no-lifecycle-check", dest="lifecycle_check", action="store_false",
                    help="Disable lifecycle/EOL enrichment")
    ap.set_defaults(lifecycle_check=True)
    ap.add_argument("--lifecycle-staleness-days", type=int, default=None,
                    help="Heuristic: classify repos pushed >N days ago as 'no longer maintained'")
    return ap.parse_args(argv)


def resolve_swiftpm_lockfiles(args: argparse.Namespace) -> List[str]:
    """Decide which SwiftPM lockfiles to restrict to, per skill.md scope rules."""
    if args.all_swiftpm_lockfiles:
        return []
    if args.swiftpm_lockfiles:
        return list(args.swiftpm_lockfiles)
    source = pathlib.Path(args.source).expanduser()
    if (source / LOOP_WORKSPACE_LOCKFILE).is_file():
        return [LOOP_WORKSPACE_LOCKFILE]
    return []


def build_command(args: argparse.Namespace, unified: pathlib.Path) -> List[str]:
    cmd = [
        "python3",
        str(unified),
        "--source",
        args.source,
        "--output-dir",
        args.output_dir,
        "--namespace-base",
        args.namespace_base,
    ]
    for lock in resolve_swiftpm_lockfiles(args):
        cmd.extend(["--swiftpm-lockfile", lock])
    if args.project_name:
        cmd.extend(["--project-name", args.project_name])
    if args.scheme_path:
        cmd.extend(["--scheme-path", args.scheme_path])
    if args.include_test_deps:
        cmd.append("--include-test-deps")
    if args.include_dexcom:
        cmd.append("--include-dexcom")
    if args.allow_empty:
        cmd.append("--allow-empty")
    if args.ipa:
        cmd.extend(["--ipa", args.ipa])
    if args.app_path:
        cmd.extend(["--app-path", args.app_path])
    for option, value in (
        ("--ci-run-identity", args.ci_run_identity),
        ("--ci-job-identity", args.ci_job_identity),
        ("--expected-source-commit", args.expected_source_commit),
        ("--expected-product", args.expected_product),
        ("--expected-build", args.expected_build),
        ("--expected-signing-identity", args.expected_signing_identity),
    ):
        if value:
            cmd.extend([option, value])
    if args.coverage_check:
        cmd.append("--coverage-check")
    else:
        cmd.append("--no-coverage-check")
    if args.interactive_miss_review:
        cmd.append("--interactive-miss-review")
    if args.fail_on_coverage_miss:
        cmd.append("--fail-on-coverage-miss")
    if args.lifecycle_check:
        cmd.append("--lifecycle-check")
    else:
        cmd.append("--no-lifecycle-check")
    if args.lifecycle_staleness_days is not None:
        cmd.extend(["--lifecycle-staleness-days", str(args.lifecycle_staleness_days)])
    return cmd


def main() -> int:
    args = parse_args()

    here = pathlib.Path(__file__).resolve().parent
    unified = here / "unified_sbom.py"
    if not unified.exists():
        print(f"error: canonical script not found: {unified}", file=sys.stderr)
        return 2

    cmd = build_command(args, unified)
    restricted = resolve_swiftpm_lockfiles(args)
    if restricted:
        print(
            "SwiftPM scope restricted to authoritative lockfile(s): "
            + ", ".join(restricted)
            + "  (pass --all-swiftpm-lockfiles for the full-checkout inventory)",
            flush=True,
        )
    return subprocess.run(cmd, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
