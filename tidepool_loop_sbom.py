#!/usr/bin/env python3
"""Compatibility wrapper for canonical unified SBOM generator.

Primary implementation lives in `unified_sbom.py`.
This wrapper preserves the familiar entrypoint and adds `--sourcedir` alias.
"""
from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys


def main() -> int:
    ap = argparse.ArgumentParser(description="Wrapper around unified_sbom.py")
    ap.add_argument("--sourcedir", "--source", dest="source", default=".", help="Source checkout root")
    ap.add_argument("--output-dir", default="./artifacts/latest", help="Output evidence directory")
    ap.add_argument("--namespace-base", default="https://sbom.tidepool.org/spdxdocs", help="SPDX namespace base")
    ap.add_argument("--project-name", default="", help="Root package name override")
    ap.add_argument("--scheme-path", default="", help="Optional xcscheme path")
    ap.add_argument("--include-test-deps", action="store_true", default=False, help="Include test-only deps")
    ap.add_argument("--include-dexcom", action="store_true", default=False,
                    help="Include Dexcom partner components (excluded by default)")
    ap.add_argument("--ipa", default="", help="Optional .ipa for binary SBOM")
    ap.add_argument("--app-path", default="", help="Optional unpacked .app for binary SBOM")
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
    args = ap.parse_args()

    here = pathlib.Path(__file__).resolve().parent
    unified = here / "unified_sbom.py"
    if not unified.exists():
        print(f"error: canonical script not found: {unified}", file=sys.stderr)
        return 2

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
    if args.project_name:
        cmd.extend(["--project-name", args.project_name])
    if args.scheme_path:
        cmd.extend(["--scheme-path", args.scheme_path])
    if args.include_test_deps:
        cmd.append("--include-test-deps")
    if args.include_dexcom:
        cmd.append("--include-dexcom")
    if args.ipa:
        cmd.extend(["--ipa", args.ipa])
    if args.app_path:
        cmd.extend(["--app-path", args.app_path])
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
    return subprocess.run(cmd, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
