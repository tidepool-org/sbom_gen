#!/usr/bin/env python3
"""Normalize an analyzer evidence bundle into a compact dashboard record.

The SBOM generators (``unified_sbom.py`` and any future per-ecosystem
analyzer) all emit the same *evidence bundle* into an output directory:

    sbom.spdx.json
    component-inventory.json
    generation-metadata.json
    vulnerability-coverage.json   (optional; coverage disabled -> absent)
    lifecycle-summary.json        (optional)
    summary.txt

This script reads that bundle plus a little run context (which repo, which
ref, which CI run produced it) and writes a single small ``record.json``.
The dashboard consumes only records, never the raw bundle, so adding a new
analyzer for a new Tidepool repo (blip, Tidepool Mobile, ...) requires no
dashboard changes as long as the analyzer produces the same bundle contract.

Pure stdlib, matching the rest of this repo (no third-party deps).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from typing import Any, Dict, Optional

RECORD_SCHEMA = 1


def _load_json(path: str) -> Optional[Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, OSError) as exc:
        print(f"warning: could not read {path}: {exc}", file=sys.stderr)
        return None


def _slugify(value: str) -> str:
    out = []
    for ch in value.strip().lower():
        if ch.isalnum():
            out.append(ch)
        elif ch in {"-", "_", "."}:
            out.append("-")
        else:
            out.append("-")
    slug = "".join(out)
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug.strip("-") or "target"


def _summarize_components(inventory: Any) -> Dict[str, Any]:
    if not isinstance(inventory, list):
        return {"total": 0, "by_type": {}, "by_classification": {}, "by_support_group": {}}
    by_type: Counter = Counter()
    by_class: Counter = Counter()
    by_support_group: Counter = Counter()
    for comp in inventory:
        if not isinstance(comp, dict):
            continue
        by_type[comp.get("component_type") or "unknown"] += 1
        by_class[comp.get("classification") or "unknown"] += 1
        by_support_group[comp.get("support_group") or "unknown"] += 1
    return {
        "total": len(inventory),
        "by_type": dict(sorted(by_type.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_classification": dict(sorted(by_class.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_support_group": dict(sorted(by_support_group.items(), key=lambda kv: (-kv[1], kv[0]))),
    }


def _spdx_format(spdx: Any) -> Optional[str]:
    if isinstance(spdx, dict):
        return spdx.get("spdxVersion") or spdx.get("spdx_version")
    return None


def build_record(artifacts_dir: str, ctx: Dict[str, str]) -> Dict[str, Any]:
    metadata = _load_json(os.path.join(artifacts_dir, "generation-metadata.json")) or {}
    inventory = _load_json(os.path.join(artifacts_dir, "component-inventory.json"))
    coverage = _load_json(os.path.join(artifacts_dir, "vulnerability-coverage.json"))
    lifecycle = _load_json(os.path.join(artifacts_dir, "lifecycle-summary.json"))
    spdx = _load_json(os.path.join(artifacts_dir, "sbom.spdx.json"))

    display_name = (
        ctx.get("display_name")
        or (spdx.get("name") if isinstance(spdx, dict) else None)
        or ctx.get("target")
        or "target"
    )
    target = ctx.get("target") or _slugify(display_name)

    coverage_summary = {}
    if isinstance(coverage, dict) and isinstance(coverage.get("summary"), dict):
        coverage_summary = coverage["summary"]

    lifecycle_counts = {}
    if isinstance(lifecycle, dict) and isinstance(lifecycle.get("counts"), dict):
        lifecycle_counts = lifecycle["counts"]

    record: Dict[str, Any] = {
        "schema": RECORD_SCHEMA,
        "target": _slugify(target),
        "display_name": display_name,
        "analyzer": ctx.get("analyzer") or "ios-swift",
        "repo_url": ctx.get("repo_url") or metadata.get("source_root") or "",
        "ref": ctx.get("ref") or "",
        "repo_revision": metadata.get("repo_revision") or ctx.get("repo_revision") or "",
        "generated_at": metadata.get("generated_at_utc") or ctx.get("generated_at") or "",
        "generator": metadata.get("generator") or "",
        "run_url": ctx.get("run_url") or "",
        "run_id": ctx.get("run_id") or "",
        "sbom_format": _spdx_format(spdx) or "SPDX-2.3",
        "components": _summarize_components(inventory),
        "coverage": coverage_summary,
        "lifecycle": lifecycle_counts,
        "has_binary_sbom": bool(metadata.get("binary_sbom_path")),
    }
    return record


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="Normalize an SBOM evidence bundle into a dashboard record.")
    ap.add_argument("--artifacts-dir", required=True, help="Directory containing the evidence bundle")
    ap.add_argument("--out", required=True, help="Path to write record.json")
    ap.add_argument("--target", default="", help="Target slug (e.g. loop, blip). Derived from name if omitted.")
    ap.add_argument("--display-name", default="", help="Human display name for the target")
    ap.add_argument("--analyzer", default="ios-swift", help="Analyzer id that produced the bundle")
    ap.add_argument("--repo-url", default="", help="Source repository URL")
    ap.add_argument("--ref", default="", help="Git ref that was analyzed")
    ap.add_argument("--run-url", default="", help="CI run URL for provenance")
    ap.add_argument("--run-id", default="", help="CI run id")
    args = ap.parse_args(argv)

    ctx = {
        "target": args.target,
        "display_name": args.display_name,
        "analyzer": args.analyzer,
        "repo_url": args.repo_url,
        "ref": args.ref,
        "run_url": args.run_url,
        "run_id": args.run_id,
    }
    record = build_record(args.artifacts_dir, ctx)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
        fh.write("\n")

    print(f"wrote {args.out} (target={record['target']}, components={record['components']['total']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
