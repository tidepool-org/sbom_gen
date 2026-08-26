#!/usr/bin/env python3
"""Self-validation for a generated evidence bundle.

Run automatically by unified_sbom.py after writing a bundle (the run fails if
its own output is inconsistent), and runnable standalone against any bundle
directory:

    python3 validate_bundle.py --bundle-dir ./artifacts/latest

Checks are cross-artifact consistency and SPDX semantics that structural
validation alone cannot catch: counts that must sum, scope integrity between
inventory and metadata, namespace URI validity, supplier discipline, and purl
syntax. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional

import sbom_common

ALLOWED_PURL_TYPES = {"github", "cocoapods", "swift", "generic"}
ALLOWED_SUPPLIERS = {"Organization: Tidepool", "NOASSERTION"}
NAMESPACE_RE = re.compile(r"^https://[A-Za-z0-9._~:/\-]+$")
PURL_TYPE_RE = re.compile(r"^pkg:([a-z0-9.+-]+)/.+")


def _load_json(path: pathlib.Path) -> Optional[Any]:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def _check_spdx_doc(doc: Dict[str, Any], label: str, errors: List[str]) -> None:
    try:
        sbom_common.validate_spdx_23_document(doc, min_packages=1)
    except ValueError as exc:
        errors.append(f"{label}: structural validation failed: {exc}")
        return
    ns = str(doc.get("documentNamespace") or "")
    if " " in ns or not NAMESPACE_RE.match(ns):
        errors.append(f"{label}: documentNamespace is not a clean URI: {ns!r}")
    packages = doc.get("packages") or []
    root_supplier = packages[0].get("supplier") if packages else None
    if root_supplier != "Organization: Tidepool":
        errors.append(f"{label}: root package supplier is {root_supplier!r}, expected Organization: Tidepool")
    for pkg in packages[1:]:
        supplier = pkg.get("supplier")
        if supplier not in ALLOWED_SUPPLIERS:
            errors.append(f"{label}: package {pkg.get('name')!r} has unexpected supplier {supplier!r}")
        for ref in pkg.get("externalRefs") or []:
            if ref.get("referenceType") != "purl":
                continue
            locator = str(ref.get("referenceLocator") or "")
            m = PURL_TYPE_RE.match(locator)
            if not m or m.group(1) not in ALLOWED_PURL_TYPES:
                errors.append(f"{label}: package {pkg.get('name')!r} has unexpected purl {locator!r}")


# EXACTLY the grammar parse_submodules uses (unified_sbom.py): the witness is
# independent in its DATA PATH (raw lines vs parsed components), but the two
# halves of the D-1 defense must agree on what a status line means, or a
# self-consistent bundle produces contradictory errors. Accepts sha256-format
# (64-hex) object ids as well.
SUBMODULE_LINE_RE = re.compile(r"^([ +\-U])([0-9a-f]+)\s+(.+?)(?:\s+\((.*)\))?\s*$")


def check_submodule_witness(metadata: Dict[str, Any], inventory: List[Dict[str, Any]]) -> List[str]:
    """Cross-check raw `git submodule status` lines against emitted components.

    The raw lines in generation-metadata.json come from an independent
    subprocess call that never flows through parse_submodules, so they witness
    what git actually reported. Every raw path must be accounted for — as a
    submodule component or a recorded Dexcom exclusion — and every inventory
    submodule must have a raw line. Counters derived from the parsed list
    cannot catch a parser drop (D-1); this comparison can.
    """
    errors: List[str] = []
    raw_paths = set()
    for line in metadata.get("submodule_status") or []:
        if not line.strip():
            continue
        m = SUBMODULE_LINE_RE.match(line)
        if not m:
            errors.append(f"unrecognized submodule status line in metadata: {line!r}")
            continue
        raw_paths.add(m.group(3))
    submodule_names = {c.get("name") for c in inventory if c.get("component_type") == "submodule"}
    excluded = set((metadata.get("dexcom") or {}).get("excluded_components") or [])
    for path in sorted(raw_paths - submodule_names - excluded):
        errors.append(
            f"submodule witness: raw status line for {path!r} has no inventory "
            "component and no recorded exclusion"
        )
    for name in sorted(submodule_names - raw_paths):
        errors.append(
            f"submodule witness: inventory submodule {name!r} has no raw status line"
        )
    return errors


def validate_bundle(bundle_dir: pathlib.Path) -> List[str]:
    """Return a list of consistency errors (empty when the bundle is sound)."""
    errors: List[str] = []
    bundle_dir = pathlib.Path(bundle_dir)

    sbom = _load_json(bundle_dir / "sbom.spdx.json")
    inventory = _load_json(bundle_dir / "component-inventory.json")
    metadata = _load_json(bundle_dir / "generation-metadata.json")
    if not isinstance(sbom, dict):
        errors.append("sbom.spdx.json: missing or unparseable")
    if not isinstance(inventory, list):
        errors.append("component-inventory.json: missing or unparseable")
    if not isinstance(metadata, dict):
        errors.append("generation-metadata.json: missing or unparseable")
    if errors:
        return errors

    _check_spdx_doc(sbom, "sbom.spdx.json", errors)

    counts = metadata.get("counts") or {}
    total = counts.get("total_components")
    if total != len(inventory):
        errors.append(
            f"counts.total_components ({total}) != component-inventory entries ({len(inventory)})"
        )
    n_packages = len(sbom.get("packages") or [])
    if n_packages - 1 != len(inventory):
        errors.append(
            f"sbom.spdx.json dependency packages ({n_packages - 1}) != inventory entries ({len(inventory)})"
        )
    per_type_sum = sum(
        counts.get(k, 0)
        for k in ("swiftpm_components", "carthage_components", "submodule_components",
                  "release_target_components")
    )
    if isinstance(total, int) and per_type_sum != total:
        errors.append(f"per-type counts sum ({per_type_sum}) != counts.total_components ({total})")

    # Scope integrity: every SwiftPM component must come from a lockfile the
    # metadata declares as used.
    used_lockfiles = set(metadata.get("swiftpm_lockfiles") or [])
    for comp in inventory:
        if comp.get("component_type") == "swiftpm" and comp.get("source") not in used_lockfiles:
            errors.append(
                "swiftpm scope violation: component "
                f"{comp.get('name')!r} sourced from {comp.get('source')!r}, "
                f"not in metadata swiftpm_lockfiles {sorted(used_lockfiles)}"
            )

    errors.extend(check_submodule_witness(metadata, inventory))

    # Dexcom exclusions recorded in metadata must actually be absent.
    dexcom = metadata.get("dexcom") or {}
    if not dexcom.get("included", True):
        names = {c.get("name") for c in inventory}
        for excluded in dexcom.get("excluded_components") or []:
            if excluded in names:
                errors.append(f"dexcom exclusion recorded but component present: {excluded!r}")

    # Support-group SPDX documents, when present, must partition the total.
    group_counts = (counts.get("support_groups") or {})
    group_total = 0
    for group, expected in sorted(group_counts.items()):
        group_total += expected
        path = bundle_dir / f"sbom-{group}.spdx.json"
        if not path.is_file():
            continue
        doc = _load_json(path)
        if not isinstance(doc, dict):
            errors.append(f"sbom-{group}.spdx.json: unparseable")
            continue
        _check_spdx_doc(doc, f"sbom-{group}.spdx.json", errors)
        got = len(doc.get("packages") or []) - 1
        if got != expected:
            errors.append(
                f"sbom-{group}.spdx.json packages ({got}) != counts.support_groups[{group}] ({expected})"
            )
    if group_counts and isinstance(total, int) and group_total != total:
        errors.append(f"support-group counts sum ({group_total}) != total_components ({total})")

    # Coverage report, when present, must be internally consistent.
    coverage = _load_json(bundle_dir / "vulnerability-coverage.json")
    if isinstance(coverage, dict):
        summary = coverage.get("summary") or {}
        records = coverage.get("records") or []
        analyzed = summary.get("total_analyzed")
        if records and analyzed != len(records):
            errors.append(
                f"coverage summary.total_analyzed ({analyzed}) != records ({len(records)})"
            )
        if isinstance(analyzed, int) and analyzed:
            resolved = summary.get("resolved", 0)
            unresolved = summary.get("unresolved", 0)
            if resolved + unresolved != analyzed:
                errors.append(
                    f"coverage resolved ({resolved}) + unresolved ({unresolved}) != total_analyzed ({analyzed})"
                )

    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate a generated SBOM evidence bundle.")
    ap.add_argument("--bundle-dir", default=".", help="Evidence bundle directory")
    args = ap.parse_args()
    errors = validate_bundle(pathlib.Path(args.bundle_dir))
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        print(f"Bundle validation: {len(errors)} error(s).", file=sys.stderr)
        return 1
    print("Bundle validation: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
