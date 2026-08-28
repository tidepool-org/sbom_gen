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
import hashlib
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
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _load_json(path: pathlib.Path) -> Optional[Any]:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _bound_artifact_path(
    bundle_dir: pathlib.Path,
    binding: Dict[str, Any],
    key: str,
    expected_relative_path: str,
    errors: List[str],
) -> Optional[pathlib.Path]:
    artifacts = binding.get("artifacts") or {}
    entry = artifacts.get(key)
    if not isinstance(entry, dict):
        errors.append(f"provenance-binding.json: artifacts.{key} is missing")
        return None
    relative_path = entry.get("path")
    if relative_path != expected_relative_path:
        errors.append(
            f"provenance-binding.json: artifacts.{key}.path is {relative_path!r}, "
            f"expected {expected_relative_path!r}"
        )
        return None
    expected_hash = str(entry.get("sha256") or "").lower()
    if not SHA256_RE.fullmatch(expected_hash):
        errors.append(
            f"provenance-binding.json: artifacts.{key}.sha256 is not a SHA-256 digest"
        )
        return None
    bundle_root = bundle_dir.resolve()
    path = (bundle_root / expected_relative_path).resolve()
    try:
        path.relative_to(bundle_root)
    except ValueError:
        errors.append(
            f"provenance-binding.json: artifacts.{key}.path escapes the bundle"
        )
        return None
    if not path.is_file():
        errors.append(
            f"provenance-binding.json: artifacts.{key} file is missing: "
            f"{expected_relative_path}"
        )
        return None
    actual_hash = _sha256_file(path)
    if actual_hash != expected_hash:
        errors.append(
            f"provenance-binding.json: artifacts.{key} SHA-256 mismatch "
            f"(expected {expected_hash}, got {actual_hash})"
        )
    return path


def _validate_binary_provenance(
    bundle_dir: pathlib.Path,
    metadata: Dict[str, Any],
    binary_doc: Dict[str, Any],
    errors: List[str],
) -> None:
    """Validate the fail-closed binary/manifest/CI provenance binding."""
    info_path = bundle_dir / "binary" / "BINARY-INFO.json"
    binding_path = bundle_dir / "provenance-binding.json"
    binary_info = _load_json(info_path)
    binding = _load_json(binding_path)
    if not isinstance(binary_info, dict):
        errors.append("binary/BINARY-INFO.json: missing or unparseable")
    if not isinstance(binding, dict):
        errors.append("provenance-binding.json: missing or unparseable")
    if not isinstance(binary_info, dict) or not isinstance(binding, dict):
        return
    if binary_info.get("schema_version") != 1:
        errors.append("binary/BINARY-INFO.json: unsupported schema_version")
    if binding.get("schema_version") != 1:
        errors.append("provenance-binding.json: unsupported schema_version")

    ci = binding.get("ci") or {}
    for field in ("run_identity", "job_identity"):
        if not isinstance(ci.get(field), str) or not ci[field].strip():
            errors.append(f"provenance-binding.json: ci.{field} is required")

    source_commit = str((binding.get("source") or {}).get("commit") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{40,64}", source_commit):
        errors.append("provenance-binding.json: source.commit is not a full git object id")
    metadata_commit = str(metadata.get("repo_revision") or "").lower()
    if source_commit and source_commit != metadata_commit:
        errors.append(
            f"provenance-binding.json: source.commit {source_commit!r} does not "
            f"match generation-metadata repo_revision {metadata_commit!r}"
        )

    expected = binding.get("expected_application") or {}
    application = binary_info.get("application") or {}
    expected_name = str(expected.get("name") or "")
    expected_build = str(expected.get("build") or "")
    expected_identity = str(expected.get("signing_identity") or "")
    if not expected_name:
        errors.append("provenance-binding.json: expected_application.name is required")
    elif expected_name != str(application.get("name") or ""):
        errors.append(
            f"provenance-binding.json: expected product {expected_name!r} does not "
            f"match binary product {application.get('name')!r}"
        )
    if not expected_build:
        errors.append("provenance-binding.json: expected_application.build is required")
    elif expected_build != str(application.get("build") or ""):
        errors.append(
            f"provenance-binding.json: expected build {expected_build!r} does not "
            f"match binary build {application.get('build')!r}"
        )

    signature = binary_info.get("code_signature") or {}
    if signature.get("verified") is not True:
        errors.append("binary/BINARY-INFO.json: code signature was not verified")
    actual_identity = str(signature.get("identity") or "")
    if not expected_identity:
        errors.append(
            "provenance-binding.json: expected_application.signing_identity is required"
        )
    elif actual_identity != expected_identity:
        errors.append(
            f"provenance-binding.json: signing identity {actual_identity!r} does not "
            f"match expected identity {expected_identity!r}"
        )

    ipa_hash = str(binary_info.get("ipa_sha256") or "").lower()
    bound_ipa_hash = str(
        (((binding.get("artifacts") or {}).get("ipa") or {}).get("sha256") or "")
    ).lower()
    if not SHA256_RE.fullmatch(ipa_hash):
        errors.append("binary/BINARY-INFO.json: ipa_sha256 is not a SHA-256 digest")
    if bound_ipa_hash != ipa_hash:
        errors.append(
            "provenance-binding.json: artifacts.ipa.sha256 does not match "
            "binary/BINARY-INFO.json ipa_sha256"
        )

    expected_paths = {
        "binary_spdx": "binary/tidepool-loop-binary-sbom.spdx.json",
        "binary_info": "binary/BINARY-INFO.json",
        "manifest_spdx": "sbom.spdx.json",
        "component_inventory": "component-inventory.json",
    }
    for key, relative_path in expected_paths.items():
        _bound_artifact_path(bundle_dir, binding, key, relative_path, errors)

    binary_path = bundle_dir / expected_paths["binary_spdx"]
    actual_binary_hash = _sha256_file(binary_path)
    if binary_info.get("binary_sbom_sha256") != actual_binary_hash:
        errors.append(
            "binary/BINARY-INFO.json: binary_sbom_sha256 does not match binary SPDX"
        )

    packages = binary_doc.get("packages") or []
    if packages:
        root = packages[0]
        if root.get("name") != application.get("name"):
            errors.append(
                "binary/BINARY-INFO.json: application.name does not match binary SPDX root"
            )
        expected_version = f"{application.get('version')} (build {application.get('build')})"
        if root.get("versionInfo") != expected_version:
            errors.append(
                "binary/BINARY-INFO.json: application version/build does not match "
                "binary SPDX root"
            )
    instance_ids = {
        entry.get("spdx_id") for entry in (binary_info.get("instances") or [])
        if isinstance(entry, dict)
    }
    package_ids = {pkg.get("SPDXID") for pkg in packages}
    if instance_ids != package_ids:
        errors.append(
            "binary/BINARY-INFO.json: physical instance SPDX IDs do not exactly "
            "match binary SPDX packages"
        )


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

    # Binary evidence is optional, but it is never best-effort: once declared
    # or present, its SPDX and provenance binding must both validate. The
    # canonical relative path keeps archived bundles portable and prevents an
    # absolute metadata path from redirecting validation outside the bundle.
    binary_relative = "binary/tidepool-loop-binary-sbom.spdx.json"
    binary_path = bundle_dir / binary_relative
    declared_binary = metadata.get("binary_sbom_path")
    binary_present = binary_path.is_file()
    if declared_binary or binary_present:
        if declared_binary != binary_relative:
            errors.append(
                f"generation-metadata.json: binary_sbom_path is {declared_binary!r}, "
                f"expected portable path {binary_relative!r}"
            )
        binary_doc = _load_json(binary_path)
        if not isinstance(binary_doc, dict):
            errors.append(f"{binary_relative}: missing or unparseable")
        else:
            _check_spdx_doc(binary_doc, binary_relative, errors)
            _validate_binary_provenance(bundle_dir, metadata, binary_doc, errors)
    elif (bundle_dir / "provenance-binding.json").exists() or (
        bundle_dir / "binary" / "BINARY-INFO.json"
    ).exists():
        errors.append(
            "binary provenance metadata exists without a declared binary SPDX"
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
