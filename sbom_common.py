"""Shared SPDX 2.3 JSON sanity checks for stdlib SBOM emitters.

This is not a full SPDX conformance validator; it catches accidental breakage
of the minimal document shape we emit before files are written or archived.
"""
from __future__ import annotations

REQUIRED_ROOT_KEYS = (
    "spdxVersion",
    "dataLicense",
    "SPDXID",
    "name",
    "documentNamespace",
    "creationInfo",
    "packages",
    "relationships",
)


def validate_spdx_23_document(doc: dict, *, min_packages: int = 1) -> None:
    """Raise ValueError if *doc* is not a minimal SPDX 2.3 JSON SBOM object."""
    if not isinstance(doc, dict):
        raise ValueError("SBOM root must be a JSON object")
    for key in REQUIRED_ROOT_KEYS:
        if key not in doc:
            raise ValueError(f"SBOM missing required key: {key!r}")
    if doc.get("spdxVersion") != "SPDX-2.3":
        raise ValueError(f'expected spdxVersion "SPDX-2.3", got {doc.get("spdxVersion")!r}')

    ci = doc["creationInfo"]
    if not isinstance(ci, dict) or "created" not in ci or "creators" not in ci:
        raise ValueError("creationInfo must be an object with created and creators")

    packages = doc["packages"]
    if not isinstance(packages, list) or len(packages) < min_packages:
        raise ValueError(f"packages must be a list with at least {min_packages} item(s)")
    package_ids = set()
    for i, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            raise ValueError(f"packages[{i}] must be an object")
        if "SPDXID" not in pkg or "name" not in pkg:
            raise ValueError(f"packages[{i}] must include SPDXID and name")
        package_id = pkg["SPDXID"]
        if package_id in package_ids:
            raise ValueError(f"duplicate package SPDXID: {package_id!r}")
        package_ids.add(package_id)

    rels = doc["relationships"]
    if not isinstance(rels, list) or not rels:
        raise ValueError("relationships must be a non-empty list")
    for i, rel in enumerate(rels):
        if not isinstance(rel, dict):
            raise ValueError(f"relationships[{i}] must be an object")
        for rk in ("spdxElementId", "relatedSpdxElement", "relationshipType"):
            if rk not in rel:
                raise ValueError(f"relationships[{i}] missing {rk!r}")
