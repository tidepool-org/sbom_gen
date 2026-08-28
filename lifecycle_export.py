#!/usr/bin/env python3
"""Build the FDA §V.A.4.b lifecycle mapping workbook for a SUBMITTED SBOM.

Row set is pinned 1:1 to the submitted SPDX document — one row per package,
same name/version/SPDXID — so the workbook cannot drift from what was filed.

Attribution and Category ID rules (also stated on the Methodology sheet):
- Existing Category, Determined By, and Determined On values remain their own
  assessment metadata; adding Category ID or replacing a workflow label with
  the current assessed status does not create a new assessment or change its
  date. Superseded workflow labels are retained in Assessment Change Log.
- A bundle identifier supplies a Category ID candidate, but the assignment
  succeeds only when Originator / Vendor and Maintenance & Patch
  Responsibility match the category's approved association. A mismatch
  aborts generation rather than silently classifying the row.
- C3 uses an explicit, audited five-component CROSSWALK allowlist because
  those binary identifiers do not encode the Tidepool-maintained-fork
  relationship. C5 is an exact manifest-only FirebaseCrashlytics 8.9.0 rule.

Level-of-support and EOS values come from the approved C1-C5 association
table. Repository activity is never treated as an EOS declaration: any
`gh_api_*` date (for example, an archived repository's last-push date) is
ignored for EOS. For C4, "Date not declared" is the approved assessed EOS
outcome; it is not a vendor-blocked workflow state.

The CROSSWALK is validated in both directions at build time, must resolve to
exactly ONE inventory record per target, and may not name a package the
Dexcom branch would shadow. A document with multiple DESCRIBES roots or a
mostly-unclassifiable package set aborts rather than emitting a
plausible-looking but wrong workbook.

Dependencies: stdlib + openpyxl (declared in requirements.txt).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.properties import PageSetupProperties

from unified_sbom import (
    DEXCOM_EXCLUSION_MARKER,
    DEXCOM_EXCLUSION_TARGET_NAMES,
)

TODO = "DETERMINATION REQUIRED"
STATUS_PREFILLED = "PRE-FILLED - verify"
STATUS_PROPOSED = "PROPOSED - requires sign-off"
STATUS_BLOCKED = "BLOCKED - vendor input required"
STATUS_ASSESSED = "ASSESSED - approved association"
OPEN_STATUSES = (STATUS_PREFILLED, STATUS_PROPOSED, TODO, STATUS_BLOCKED)

DEXCOM_BUNDLE_PREFIXES = ("com.dexcom.", "dexcom.")
DEXCOM_NAME_PREFIX = "Dexcom"
KIND_VOCAB = {"framework", "appex", "bundle", "app"}
ORIGINS = {"upstream-oss", "first-party"}
GAP_NO = "NO"
GAP_AMBIGUOUS = "AMBIGUOUS (name match only)"

CATEGORY_C1 = "C1"
CATEGORY_C2 = "C2"
CATEGORY_C3 = "C3"
CATEGORY_C4 = "C4"
CATEGORY_C5 = "C5"
CATEGORY_IDS = (CATEGORY_C1, CATEGORY_C2, CATEGORY_C3, CATEGORY_C4, CATEGORY_C5)
C3_COMPONENT_NAMES = {
    "CryptoSwift_CryptoSwift",
    "PotentCodables_PotentCodables",
    "Shield_Shield",
    "SwiftCharts",
    "TrueTime",
}
C1_EXACT_COMPONENT_NAMES = {"TidepoolKit_TidepoolKit"}
C5_COMPONENT_NAME = "FirebaseCrashlytics"
C5_COMPONENT_VERSION = "8.9.0"

LOS_ACTIVE = "Actively maintained"
LOS_ACTIVE_TITLE = "Actively Maintained"
LOS_NO_LONGER = "No longer maintained"
EOS_DEVICE = "Supported through device end-of-support"
EOS_VENDOR = (
    "Passed (Vendor) / Maintained internally by vendor through device EOS / "
    "Date not declared"
)
C5_LOS = "No longer maintained; pinned version remains operational in the assessed build"
C5_EOS = "Date not declared"

RESPONSIBILITY_TIDEPOOL = "Tidepool (manufacturer)"
RESPONSIBILITY_TIDEPOOL_FORK = (
    "Tidepool (maintains the tidepool-org fork; no vendor support contract exists)."
)
RESPONSIBILITY_DEXCOM = (
    "Dexcom (vendor) issues fixes; Tidepool integrates and revalidates."
)
RESPONSIBILITY_C5 = (
    "Tidepool operates and assesses the pinned component; no upstream maintenance "
    "is claimed for version 8.9.0."
)

CATEGORY_REFERENCE = {
    CATEGORY_C1: {
        "name": "Tidepool first-party",
        "definition": "Authored and maintained by Tidepool under the Tidepool QMS.",
        "manufacturer": "Tidepool",
        "matching_rule": (
            "Bundle identifier starts org.tidepool., or audited exact exception "
            "TidepoolKit_TidepoolKit; requires Tidepool originator and Tidepool "
            "maintenance responsibility."
        ),
        "originator": "Tidepool Project",
        "responsibility": RESPONSIBILITY_TIDEPOOL,
        "los": LOS_ACTIVE,
        "eos": EOS_DEVICE,
        "evidence": "Binary bundle identifier plus reconciled workbook metadata.",
    },
    CATEGORY_C2: {
        "name": "Tidepool-maintained LoopKit forks",
        "definition": (
            "Forks of LoopKit-family projects, maintained by Tidepool under the "
            "Tidepool QMS."
        ),
        "manufacturer": "Tidepool",
        "matching_rule": (
            "Bundle identifier starts com.loopkit.; requires Tidepool originator "
            "and Tidepool maintenance responsibility."
        ),
        "originator": "Tidepool Project",
        "responsibility": RESPONSIBILITY_TIDEPOOL,
        "los": LOS_ACTIVE,
        "eos": EOS_DEVICE,
        "evidence": "Binary bundle identifier plus reconciled workbook metadata.",
    },
    CATEGORY_C3: {
        "name": "Tidepool-maintained third-party forks",
        "definition": (
            "Forks of external open-source projects, maintained by Tidepool under "
            "the Tidepool QMS. Upstream status stated separately per component."
        ),
        "manufacturer": "Tidepool",
        "matching_rule": (
            "Audited static mapping for CryptoSwift, PotentCodables, Shield, "
            "SwiftCharts, and TrueTime; requires upstream originator and Tidepool "
            "fork-maintenance responsibility."
        ),
        "originator": "Upstream open-source project",
        "responsibility": RESPONSIBILITY_TIDEPOOL_FORK,
        "los": (
            "Per component: Actively Maintained except SwiftCharts, which is "
            "No longer maintained."
        ),
        "eos": EOS_DEVICE,
        "evidence": "Audited manifest-to-binary CROSSWALK entries.",
    },
    CATEGORY_C4: {
        "name": "Dexcom-supplied",
        "definition": "Supplied by Dexcom as a commercial partner component.",
        "manufacturer": "Dexcom, Inc.",
        "matching_rule": (
            "Bundle identifier starts com.dexcom. or dexcom.; requires Dexcom "
            "originator and Dexcom maintenance responsibility."
        ),
        "originator": "Dexcom, Inc.",
        "responsibility": RESPONSIBILITY_DEXCOM,
        "los": LOS_ACTIVE,
        "eos": EOS_VENDOR,
        "evidence": "Signed binary bundle identifiers; Dexcom partner channel.",
    },
    CATEGORY_C5: {
        "name": "Google Crashlytics",
        "definition": (
            "Supplied by Upstream Vendor under Open Source (Apache 2 license)"
        ),
        "manufacturer": "Google LLC",
        "matching_rule": (
            "Exact manifest reconciliation record FirebaseCrashlytics version 8.9.0; "
            "no binary bundle identifier."
        ),
        "originator": "Google LLC",
        "responsibility": RESPONSIBILITY_C5,
        "los": C5_LOS,
        "eos": C5_EOS,
        "evidence": (
            "https://github.com/firebase/firebase-ios-sdk/blob/CocoaPods-8.9.1/"
            "FirebaseCrashlytics.podspec ; https://github.com/firebase/"
            "firebase-ios-sdk/blob/CocoaPods-8.9.1/Crashlytics/LICENSE"
        ),
    },
}

# Explicit, reviewable crosswalk: submitted binary bundle ->
# (manifest component, origin, basis). `origin` is the audited authorship
# call — "upstream-oss" for upstream projects (even when shipped via a
# tidepool-org fork), "first-party" for Tidepool-authored components.
# 'basis' records WHY the mapping holds; reviewers can audit each line.
CROSSWALK = {
    "CryptoSwift_CryptoSwift":       ("cryptoswift",       "upstream-oss", "SPM resource bundle id cryptoswift.CryptoSwift.resources -> upstream krzyzanowskim/CryptoSwift pin"),
    "PotentCodables_PotentCodables": ("potentcodables",    "upstream-oss", "SPM resource bundle id potentcodables.PotentCodables.resources"),
    "Shield_Shield":                 ("shield",            "upstream-oss", "SPM resource bundle id shield.Shield.resources"),
    "TidepoolKit_TidepoolKit":       ("tidepoolkit",       "first-party",  "SPM resource bundle id tidepoolkit.TidepoolKit.resources; Tidepool-authored library"),
    "SwiftCharts":                   ("swiftcharts",       "upstream-oss", "framework name matches SwiftPM pin swiftcharts"),
    "TrueTime":                      ("Common/TrueTime",   "upstream-oss", "bundle id com.instacart.TrueTime (Instacart upstream); shipped via tidepool-org/TrueTime.swift fork submodule"),
    "TidepoolOnboarding":            ("Tidepool/TidepoolOnboarding", "first-party", "framework built from tidepool-org/TidepoolOnboarding submodule"),
    "TidepoolSecurity":              ("Tidepool/TidepoolSecurity",   "first-party", "framework built from tidepool-org/TidepoolSecurity submodule"),
    "TidepoolSupport":               ("Tidepool/TidepoolSupport",    "first-party", "framework built from tidepool-org/TidepoolSupport submodule"),
    "TidepoolServiceKit":            ("Common/TidepoolService",      "first-party", "framework built from tidepool-org/TidepoolService submodule"),
    "TidepoolServiceKitUI":          ("Common/TidepoolService",      "first-party", "UI target of tidepool-org/TidepoolService submodule"),
}

COLUMNS = [
    ("SPDXID", 42), ("Component Name", 30), ("Version (as submitted)", 20),
    ("Bundle Identifier", 40), ("Type", 11), ("Originator / Vendor", 26),
    ("Category", 24), ("Category ID", 12), ("Level of Support", 30),
    ("End-of-Support (EOS) Date", 30),
    ("Maintenance & Patch Responsibility", 44), ("Basis / Rationale", 62),
    ("Evidence Source", 34), ("Manifest SBOM Crosswalk", 30),
    ("Determined By", 16), ("Determined On", 14), ("Status", 22),
]

ROW_FIELDS = ["spdxid", "name", "version", "bid", "kind", "originator",
              "category", "category_id", "level", "eos", "responsibility", "basis",
              "evidence", "xwalk", "determined_by", "determined_on", "status"]

ORIGIN_ATTRIBUTION = {
    "upstream-oss": ("Upstream open-source project", "Open Source (community)"),
    "first-party": ("Tidepool Project", "First-party (Tidepool)"),
}


def bundle_id(pkg: Dict[str, Any]) -> str:
    """Identifier from the package purl: the last path segment before '@'.

    Handles both single-segment purls (pkg:generic/org.tidepool.Loop@v) and
    namespaced purls (pkg:github/tidepool-org/LoopKit@sha).
    """
    for ref in pkg.get("externalRefs") or []:
        if ref.get("referenceType") == "purl":
            locator = str(ref.get("referenceLocator") or "")
            body = locator.split(":", 1)[1] if locator.startswith("pkg:") else locator
            return body.split("@", 1)[0].rsplit("/", 1)[-1]
    return ""


def kind(pkg: Dict[str, Any], is_root: bool) -> str:
    """Type column, restricted to the binary-SBOM producer's vocabulary."""
    if is_root:
        return "app"
    tokens = (pkg.get("comment") or "").split()
    token = tokens[0].lower() if tokens else ""
    return token if token in KIND_VOCAB else "unknown"


def _is_dexcom(name: str, bid: str) -> bool:
    haystack = f"{name} {bid}".lower()
    return (
        bid.lower().startswith(DEXCOM_BUNDLE_PREFIXES)
        or name in DEXCOM_EXCLUSION_TARGET_NAMES
        or name.startswith(DEXCOM_NAME_PREFIX)
        or DEXCOM_EXCLUSION_MARKER in haystack
    )


def _responsibility(support_group: str, origin: str) -> str:
    if support_group == "tidepool":
        if origin == "upstream-oss":
            return RESPONSIBILITY_TIDEPOOL_FORK
        return RESPONSIBILITY_TIDEPOOL
    if support_group == "partner":
        return "Vendor issues fixes; Tidepool integrates and revalidates."
    return ("Tidepool assumes internal maintenance and patch responsibility; "
            "no vendor support contract exists.")


def _category_id(
    name: str, bid: str, originator: str, responsibility: str,
    crosswalked: bool = False,
) -> str:
    """Return a reconciled C1-C4 ID or fail on a contradictory tuple.

    Bundle identifiers are evidence, not sufficient ownership assertions.
    Every inferred ID must agree with Originator / Vendor and Maintenance &
    Patch Responsibility. C5 is manifest-only and is assigned on gap rows.
    """
    low = bid.lower()
    if low.startswith(DEXCOM_BUNDLE_PREFIXES):
        category_id = CATEGORY_C4
        expected = ("Dexcom, Inc.", RESPONSIBILITY_DEXCOM)
    elif low.startswith("com.loopkit."):
        category_id = CATEGORY_C2
        expected = ("Tidepool Project", RESPONSIBILITY_TIDEPOOL)
    elif crosswalked and name in C3_COMPONENT_NAMES:
        category_id = CATEGORY_C3
        expected = ("Upstream open-source project", RESPONSIBILITY_TIDEPOOL_FORK)
    elif low.startswith("org.tidepool.") or name in C1_EXACT_COMPONENT_NAMES:
        category_id = CATEGORY_C1
        expected = ("Tidepool Project", RESPONSIBILITY_TIDEPOOL)
    else:
        return ""

    actual = (originator, responsibility)
    if actual != expected:
        raise RuntimeError(
            f"Category ID {category_id} association mismatch for {name!r}: "
            f"bundle identifier {bid!r} implies {expected!r}, got {actual!r}"
        )
    return category_id


def _approved_los_eos(category_id: str, name: str) -> Tuple[str, str]:
    if category_id in (CATEGORY_C1, CATEGORY_C2):
        return LOS_ACTIVE, EOS_DEVICE
    if category_id == CATEGORY_C3:
        level = LOS_NO_LONGER if name == "SwiftCharts" else LOS_ACTIVE_TITLE
        return level, EOS_DEVICE
    if category_id == CATEGORY_C4:
        return LOS_ACTIVE, EOS_VENDOR
    raise RuntimeError(f"no approved LOS/EOS association for Category ID {category_id!r}")


def _resolve_crosswalk_target(
    inventory_by_name: Dict[str, List[Dict[str, Any]]], target: str
) -> Dict[str, Any]:
    records = inventory_by_name.get(target, [])
    if not records:
        raise RuntimeError(
            f"CROSSWALK target {target!r} matches no component-inventory record; "
            "the crosswalk is stale — fix it rather than shipping a wrong row"
        )
    if len(records) > 1:
        raise RuntimeError(
            f"CROSSWALK target {target!r} matches {len(records)} inventory records; "
            "a name-only target cannot say which pin the submitted binary "
            "corresponds to — disambiguate the inventory or the crosswalk"
        )
    return records[0]


def _validate_inputs(doc: Any, inventory: Any) -> None:
    if not isinstance(doc, dict) or not isinstance(doc.get("packages"), list):
        raise RuntimeError(
            "submitted SBOM must be a JSON object with a 'packages' array"
        )
    package_ids = set()
    for pkg in doc["packages"]:
        if not isinstance(pkg, dict) or "name" not in pkg or "SPDXID" not in pkg:
            raise RuntimeError(
                "submitted SBOM contains a package entry without a 'name' or 'SPDXID'"
            )
        if pkg["SPDXID"] in package_ids:
            raise RuntimeError(
                f"submitted SBOM contains duplicate package SPDXID {pkg['SPDXID']!r}"
            )
        package_ids.add(pkg["SPDXID"])
    if not isinstance(inventory, list) or any(
        not isinstance(rec, dict) for rec in inventory
    ):
        raise RuntimeError(
            "component inventory must be a JSON array of component records"
        )


def _root_ids(doc: Dict[str, Any]) -> set:
    targets = []
    for rel in doc.get("relationships") or []:
        if rel.get("relationshipType") == "DESCRIBES":
            targets.append(rel.get("relatedSpdxElement"))
    valid = [t for t in targets if t]
    if len(targets) != 1 or len(valid) != 1:
        raise RuntimeError(
            f"submitted SBOM must have exactly one DESCRIBES relationship with "
            f"a target (found {len(targets)}, {len(valid)} with a target); "
            "multi-root or converter-emitted documents need explicit review"
        )
    package_ids = {pkg["SPDXID"] for pkg in doc["packages"]}
    if valid[0] not in package_ids:
        raise RuntimeError(
            f"submitted SBOM DESCRIBES target {valid[0]!r} is not a package in "
            "the submitted document"
        )
    return set(valid)


def compute_rows(
    doc: Dict[str, Any],
    inventory: Sequence[Dict[str, Any]],
    crosswalk: Optional[Dict[str, Tuple[str, str, str]]] = None,
    determined_by: str = "",
    determined_on: str = "",
    c5_determined_by: Optional[str] = None,
    c5_determined_on: Optional[str] = None,
    allow_unclassified: bool = False,
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]], Dict[str, int], Dict[str, Any]]:
    """Pure row computation: (rows, gap_rows, status_counts, meta).

    Raises RuntimeError on: invalid inputs, an invalid --determined-on, a
    crosswalk key absent from the submitted document (or shadowed by the
    Dexcom branch), a crosswalk target absent or ambiguous in the inventory,
    an unknown crosswalk origin, a document without exactly one DESCRIBES
    root, or a mostly-unclassifiable document.
    """
    _validate_inputs(doc, inventory)
    if crosswalk is None:
        crosswalk = CROSSWALK
    if bool(determined_by) != bool(determined_on):
        raise RuntimeError(
            "--determined-by and --determined-on must be supplied together"
        )
    c5_override_requested = (
        c5_determined_by is not None or c5_determined_on is not None
    )
    if c5_override_requested and not (
        c5_determined_by and c5_determined_on
    ):
        raise RuntimeError(
            "--c5-determined-by and --c5-determined-on must be supplied together"
        )
    resolved_c5_determined_by = (
        determined_by if c5_determined_by is None else c5_determined_by
    )
    resolved_c5_determined_on = (
        determined_on if c5_determined_on is None else c5_determined_on
    )
    for option, value in (
        ("--determined-on", determined_on),
        ("--c5-determined-on", resolved_c5_determined_on),
    ):
        if not value:
            continue
        try:
            parsed = dt.date.fromisoformat(value)
        except (ValueError, TypeError):
            parsed = None
        if parsed is None or value != parsed.isoformat():
            raise RuntimeError(
                f"{option} must be a real ISO 8601 date (YYYY-MM-DD), "
                f"got {value!r}"
            )

    packages = doc["packages"]
    root_ids = _root_ids(doc)
    submitted_names = {p["name"] for p in packages}

    missing_keys = sorted(set(crosswalk) - submitted_names)
    if missing_keys:
        raise RuntimeError(
            "CROSSWALK key(s) not present in the submitted SBOM (stale crosswalk "
            f"or wrong --submitted-sbom): {', '.join(missing_keys)}"
        )
    dexcom_shadowed = sorted(
        k for k in crosswalk if _is_dexcom(k, ""))
    if dexcom_shadowed:
        raise RuntimeError(
            "CROSSWALK key(s) match the Dexcom partner heuristics and would be "
            f"silently shadowed: {', '.join(dexcom_shadowed)} — resolve the "
            "conflict explicitly instead of keeping a dead mapping"
        )
    bad_origins = sorted(
        k for k, entry in crosswalk.items()
        if len(entry) != 3 or entry[1] not in ORIGINS)
    if bad_origins:
        raise RuntimeError(
            "CROSSWALK entries must be (target, origin, basis) with origin in "
            f"{sorted(ORIGINS)}; offending key(s): {', '.join(bad_origins)}"
        )

    inventory_by_name: Dict[str, List[Dict[str, Any]]] = {}
    for rec in inventory:
        inventory_by_name.setdefault(rec.get("name"), []).append(rec)
    resolved = {
        key: _resolve_crosswalk_target(inventory_by_name, target)
        for key, (target, _origin, _basis) in crosswalk.items()
    }

    rows: List[Dict[str, str]] = []
    unclassified = 0
    for pkg in packages:
        name = pkg["name"]
        bid = bundle_id(pkg)
        low = bid.lower()
        version = str(pkg.get("versionInfo") or "")
        is_root = pkg.get("SPDXID") in root_ids

        if is_root:
            originator, category = ORIGIN_ATTRIBUTION["first-party"]
            responsibility = RESPONSIBILITY_TIDEPOOL
            level = "Actively Maintained (PROPOSED - requires sign-off)"
            eos = "N/A - supported through device end-of-support (PROPOSED)"
            basis = ("Root application package: the shipped product itself. Level of "
                     "support is a manufacturer policy statement, not a lookup.")
            evidence, xwalk, status = "Manufacturer determination", "n/a (root)", STATUS_PROPOSED
        elif _is_dexcom(name, bid) and low.startswith("org.tidepool."):
            # These are Tidepool-authored wrappers around Dexcom integration,
            # not the twelve com.dexcom./dexcom. vendor binaries. Preserve the
            # existing Commercial / Enterprise category and BLOCKED status,
            # while recording Tidepool originator and patch responsibility.
            originator, category = "Tidepool Project", "Commercial / Enterprise"
            responsibility = RESPONSIBILITY_TIDEPOOL
            level, eos = LOS_ACTIVE, EOS_DEVICE
            basis = (
                "Attributed by bundle-id prefix as Tidepool-shipped build output; "
                "Tidepool is the supplier and maintainer. Level of support is a "
                "manufacturer policy statement requiring sign-off, not a lookup."
            )
            evidence = "Manufacturer determination (pending sign-off)"
            xwalk = "n/a (excluded from manifest SBOM by partner policy)"
            status = STATUS_BLOCKED
        elif low.startswith(DEXCOM_BUNDLE_PREFIXES):
            originator, category = "Dexcom, Inc.", "Commercial / Enterprise"
            responsibility = RESPONSIBILITY_DEXCOM
            level, eos = LOS_ACTIVE, EOS_VENDOR
            basis = (
                f"Dexcom partner framework shipped in the signed app bundle "
                f"(bundle id {bid or 'n/a'}, v{version or 'unknown'}). Vendor lifecycle "
                "statement required; not derivable from any Tidepool-controlled source."
            )
            evidence = "None available - request from Dexcom partner channel"
            xwalk = "n/a (excluded from manifest SBOM by partner policy)"
            status = STATUS_BLOCKED
        elif name in crosswalk:
            target, origin, basis_text = crosswalk[name]
            rec = resolved[name]
            group = rec.get("support_group") or ""
            originator, category = ORIGIN_ATTRIBUTION[origin]
            responsibility = _responsibility(group, origin)
            if name in C3_COMPONENT_NAMES:
                # The approved C3 assessment is an explicit static
                # responsibility classification. Four current manifest
                # records still point at upstream repositories and therefore
                # cannot establish Tidepool maintenance from support_group.
                responsibility = RESPONSIBILITY_TIDEPOOL_FORK
            support_level = rec.get("support_level")
            rec_eos = rec.get("end_of_support_date")
            rec_source = str(rec.get("lifecycle_source") or "")
            if support_level and support_level != "unknown":
                level = support_level.title()
                # An EOS date is never taken from repository activity: any
                # gh_api_*-sourced date (archived-repo last push, etc.)
                # pre-fills nothing.
                if rec_eos and not rec_source.startswith("gh_api"):
                    eos = rec_eos
                else:
                    eos = TODO
                basis = f"{basis_text}. Lifecycle: {rec.get('lifecycle_comment') or ''}"
                evidence = f"component-inventory.json ({rec_source})"
                status = STATUS_PREFILLED
            else:
                level, eos = TODO, TODO
                basis = (
                    f"{basis_text}. Manifest lifecycle is 'unknown' "
                    f"({rec_source or 'no source'}); strict mode "
                    "does not infer — human determination required."
                )
                evidence = "None"
                status = TODO
            xwalk = target
        elif low.startswith("org.tidepool") or low.startswith("com.loopkit"):
            fork = low.startswith("com.loopkit")
            originator, category = ORIGIN_ATTRIBUTION["first-party"]
            responsibility = RESPONSIBILITY_TIDEPOOL
            level = "Actively Maintained (PROPOSED - requires sign-off)"
            eos = "N/A - supported through device end-of-support (PROPOSED)"
            basis = ("Attributed by bundle-id prefix as Tidepool-shipped build output; "
                     "Tidepool is the supplier and maintainer. "
                     + ("Built from a tidepool-org fork of the LoopKit community project. "
                        if fork else "")
                     + "Level of support is a manufacturer policy statement requiring "
                     "sign-off, not a lookup.")
            evidence = "Manufacturer determination (pending sign-off)"
            xwalk = "none (bundle-id prefix match: org.tidepool/com.loopkit)"
            status = STATUS_PROPOSED
        else:
            unclassified += 1
            originator, category = "Unknown", "Unclassified"
            level, eos, responsibility = TODO, TODO, TODO
            basis = "Could not attribute an originator from the crosswalk or bundle identifier."
            evidence, xwalk, status = "None", "none", TODO

        category_id = _category_id(
            name, bid, originator, responsibility, crosswalked=name in crosswalk
        )
        prior_status = status
        if category_id:
            level, eos = _approved_los_eos(category_id, name)
            reference = CATEGORY_REFERENCE[category_id]
            status = STATUS_ASSESSED
            evidence = reference["evidence"]
            basis = (
                f"Approved {category_id} association applied after bundle identifier "
                f"{bid!r}, submitted version {version!r}, Originator / Vendor "
                f"{originator!r}, and Maintenance & "
                f"Patch Responsibility {responsibility!r} reconciled. The approved "
                "association supplies Level of Support and EOS."
            )
            if name in crosswalk:
                basis += f" Audited manifest crosswalk target: {xwalk}."

        attested = status in (STATUS_ASSESSED, STATUS_PREFILLED, STATUS_PROPOSED)
        rows.append({
            "spdxid": pkg.get("SPDXID", ""), "name": name, "version": version,
            "bid": bid, "kind": kind(pkg, is_root), "originator": originator,
            "category": category, "category_id": category_id,
            "level": level, "eos": eos,
            "responsibility": responsibility, "basis": basis,
            "evidence": evidence, "xwalk": xwalk,
            "determined_by": determined_by if attested else "",
            "determined_on": determined_on if attested else "",
            "status": status, "prior_status": prior_status,
        })

    dep_rows = max(len(packages) - len(root_ids), 0)
    if not allow_unclassified and dep_rows and unclassified * 2 > dep_rows:
        raise RuntimeError(
            f"{unclassified} of {dep_rows} dependency rows are unclassifiable; "
            "this document does not look like the submitted binary SBOM this "
            "tool is configured for (check --submitted-sbom and the CROSSWALK)"
        )

    # Reconciliation gaps. The crosswalk pairs each of its keys (a submitted
    # row) with one manifest record, so both leave the matching pool. For
    # what remains, a submitted name may account for exactly ONE distinct
    # inventory record; when several distinct pins share the name, none is
    # silently absorbed and none is falsely reported absent — each surfaces
    # as AMBIGUOUS for human confirmation.
    crosswalked_targets = {target for target, _o, _b in crosswalk.values()}
    remaining_names = {p["name"].lower() for p in packages} - {
        k.lower() for k in crosswalk}
    distinct: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for rec in inventory:
        version = str(rec.get("version") or "")
        distinct.setdefault(
            (rec.get("name") or "", version, rec.get("component_type") or ""), rec)
    groups: Dict[str, List[Tuple[Tuple[str, str, str], Dict[str, Any]]]] = {}
    for key, rec in sorted(distinct.items()):
        name = key[0]
        if name in crosswalked_targets:
            continue
        groups.setdefault(name.lower(), []).append((key, rec))
    gaps: List[Dict[str, str]] = []
    for lname, members in sorted(groups.items()):
        matched = lname in remaining_names
        if matched and len(members) == 1:
            continue
        for (name, version, ctype), rec in members:
            category_id = (
                CATEGORY_C5
                if name == C5_COMPONENT_NAME and version == C5_COMPONENT_VERSION
                else ""
            )
            if matched:
                present = GAP_AMBIGUOUS
                consequence = (
                    f"Submitted SBOM has a same-named row, but {len(members)} "
                    "distinct manifest pins share this name — version "
                    "correspondence requires human confirmation."
                )
            else:
                present = GAP_NO
                consequence = ("Manifest component with no crosswalked or "
                               "exact-name row in the submitted SBOM.")
            gaps.append({
                "name": name, "component_type": ctype, "version": version,
                "support_level": rec.get("support_level") or "unknown",
                "category_id": category_id,
                "present": present, "consequence": consequence,
                "determined_by": (
                    resolved_c5_determined_by if category_id == CATEGORY_C5 else ""
                ),
                "determined_on": (
                    resolved_c5_determined_on if category_id == CATEGORY_C5 else ""
                ),
                "status": STATUS_ASSESSED if category_id == CATEGORY_C5 else "",
            })

    counts: Dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    meta = {
        "open_rows": sum(counts.get(s, 0) for s in OPEN_STATUSES),
        "unclassified": unclassified,
    }
    return rows, gaps, counts, meta


def build(
    doc: Dict[str, Any],
    inventory: Sequence[Dict[str, Any]],
    out_path: str,
    crosswalk: Optional[Dict[str, Tuple[str, str, str]]] = None,
    determined_by: str = "",
    determined_on: str = "",
    c5_determined_by: Optional[str] = None,
    c5_determined_on: Optional[str] = None,
    source_label: str = "",
    manifest_label: str = "",
) -> Tuple[Dict[str, int], int, int]:
    rows, gaps, counts, meta = compute_rows(
        doc, inventory, crosswalk=crosswalk,
        determined_by=determined_by, determined_on=determined_on,
        c5_determined_by=c5_determined_by,
        c5_determined_on=c5_determined_on)

    root_ids = _root_ids(doc)
    root_pkgs = [p for p in doc.get("packages") or [] if p.get("SPDXID") in root_ids]
    product = root_pkgs[0]["name"] if root_pkgs else doc.get("name", "")

    wb = Workbook()
    ws = wb.active
    ws.title = "Lifecycle Mapping"
    hdr_fill = PatternFill("solid", fgColor="1F3864")
    todo_fill = PatternFill("solid", fgColor="FFF2CC")
    blocked_fill = PatternFill("solid", fgColor="F8CBAD")
    ok_fill = PatternFill("solid", fgColor="E2EFDA")
    body_align = Alignment(vertical="top", wrap_text=True)

    ws.append([c[0] for c in COLUMNS])
    for i, (_title, width) in enumerate(COLUMNS, start=1):
        ws.cell(row=1, column=i).font = Font(bold=True, color="FFFFFF")
        ws.cell(row=1, column=i).fill = hdr_fill
        ws.cell(row=1, column=i).alignment = Alignment(vertical="center", wrap_text=True)
        ws.column_dimensions[get_column_letter(i)].width = width
    ws.freeze_panes = "C2"
    column_by_name = {
        title: index for index, (title, _width) in enumerate(COLUMNS, start=1)
    }

    for idx, row in enumerate(rows, start=2):
        ws.append([row[f] for f in ROW_FIELDS])
        status = row["status"]
        fill = (blocked_fill if status == STATUS_BLOCKED
                else ok_fill if status in (STATUS_ASSESSED, STATUS_PREFILLED)
                else todo_fill)
        ws.cell(row=idx, column=column_by_name["Status"]).fill = fill
        for col in (
            column_by_name["Level of Support"],
            column_by_name["End-of-Support (EOS) Date"],
        ):
            if ws.cell(row=idx, column=col).value == TODO:
                ws.cell(row=idx, column=col).fill = todo_fill
    for xrow in ws.iter_rows(min_row=2):
        for cell in xrow:
            cell.alignment = body_align

    ws2 = wb.create_sheet("Reconciliation Gap")
    ws2.append(["Manifest component", "Type", "Version (as pinned)",
                "Support level (manifest)", "Category ID",
                "Present in submitted SBOM?", "Consequence", "Determined By",
                "Determined On", "Status"])
    for i, width in enumerate(
            [34, 28, 52, 24, 12, 28, 62, 20, 14, 30], start=1):
        ws2.cell(row=1, column=i).font = Font(bold=True, color="FFFFFF")
        ws2.cell(row=1, column=i).fill = hdr_fill
        ws2.column_dimensions[get_column_letter(i)].width = width
    for gap in gaps:
        ws2.append([gap["name"], gap["component_type"], gap["version"],
                    gap["support_level"], gap["category_id"], gap["present"],
                    gap["consequence"], gap["determined_by"],
                    gap["determined_on"], gap["status"]])
    for xrow in ws2.iter_rows(min_row=2):
        for cell in xrow:
            cell.alignment = body_align
    ws2.freeze_panes = "A2"

    ws4 = wb.create_sheet("Category Reference")
    reference_headers = [
        "Category ID", "Category", "Definition", "Component Manufacturer",
        "Matching Rule", "Originator / Vendor Association",
        "Maintenance & Patch Responsibility", "LOS Association",
        "EOS Association", "Scope", "Row Count", "Unique Bundle Identifiers",
        "Evidence Source",
    ]
    ws4.append(reference_headers)
    category_counts = {
        category_id: sum(row["category_id"] == category_id for row in rows)
        for category_id in CATEGORY_IDS
    }
    category_counts[CATEGORY_C5] = sum(
        gap["category_id"] == CATEGORY_C5 for gap in gaps
    )
    unique_bundle_counts = {
        category_id: len({
            row["bid"] for row in rows
            if row["category_id"] == category_id and row["bid"]
        })
        for category_id in CATEGORY_IDS
    }
    for category_id in CATEGORY_IDS:
        ref = CATEGORY_REFERENCE[category_id]
        scope = (
            "Manifest-only reconciliation record"
            if category_id == CATEGORY_C5
            else "Submitted binary SBOM rows"
        )
        ws4.append([
            category_id, ref["name"], ref["definition"], ref["manufacturer"],
            ref["matching_rule"], ref["originator"], ref["responsibility"],
            ref["los"], ref["eos"], scope, category_counts[category_id],
            unique_bundle_counts[category_id], ref["evidence"],
        ])
    reference_widths = [12, 26, 42, 22, 44, 28, 44, 38, 40, 28, 12, 20, 46]
    for i, width in enumerate(reference_widths, start=1):
        ws4.cell(row=1, column=i).font = Font(bold=True, color="FFFFFF")
        ws4.cell(row=1, column=i).fill = hdr_fill
        ws4.cell(row=1, column=i).alignment = Alignment(
            vertical="center", wrap_text=True
        )
        ws4.column_dimensions[get_column_letter(i)].width = width
    ws4.row_dimensions[1].height = 36
    for xrow in ws4.iter_rows(min_row=2):
        for cell in xrow:
            cell.alignment = body_align
        ws4.row_dimensions[xrow[0].row].height = 96
    ws4.freeze_panes = "A2"

    ws5 = wb.create_sheet("Assessment Change Log")
    ws5.append([
        "Component Name", "Category ID", "Prior Status", "Current Status",
        "Change Basis",
    ])
    for i, width in enumerate([34, 12, 34, 34, 76], start=1):
        ws5.cell(row=1, column=i).font = Font(bold=True, color="FFFFFF")
        ws5.cell(row=1, column=i).fill = hdr_fill
        ws5.cell(row=1, column=i).alignment = Alignment(
            vertical="center", wrap_text=True
        )
        ws5.column_dimensions[get_column_letter(i)].width = width
    for row in rows:
        if row["prior_status"] == row["status"]:
            continue
        ws5.append([
            row["name"], row["category_id"], row["prior_status"], row["status"],
            f"Approved {row['category_id']} association reconciled bundle "
            "identifier, originator/vendor, and maintenance responsibility.",
        ])
    for xrow in ws5.iter_rows(min_row=2):
        for cell in xrow:
            cell.alignment = body_align
    ws5.freeze_panes = "A2"

    open_items = "; ".join(
        f"{counts.get(s, 0)} {label}" for s, label in [
            (STATUS_BLOCKED, "blocked on vendor input"),
            (TODO, "needing determination"),
            (STATUS_PROPOSED, "proposed pending sign-off"),
            (STATUS_PREFILLED, "pre-filled awaiting verification and signature"),
        ]
    )

    generated_at = (
        dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
        .replace("+00:00", "Z")
    )
    ws3 = wb.create_sheet("Methodology")
    for r in [
        [f"FDA lifecycle mapping - {product}"], [],
        ["Source SBOM (submitted)", source_label or "(in-memory document)"],
        ["Manifest inventory (attribution source)", manifest_label or "(in-memory records)"],
        ["SBOM document name", doc.get("name", "")],
        ["SBOM namespace", doc.get("documentNamespace", "")],
        ["SBOM created", doc.get("creationInfo", {}).get("created", "")],
        ["Workbook generated", generated_at],
        ["Packages in submitted SBOM", len(doc.get("packages") or [])],
        ["Rows in this workbook", len(rows)], [],
        ["Requirement", "FDA, Cybersecurity in Medical Devices (Feb 3 2026), Sec. V.A.4.b, p.17:"],
        ["", "level of support + end-of-support date for each SBOM component, in addition to the"],
        ["", "NTIA (Oct 2021) minimum elements. Statutory basis: FD&C Act Sec. 524B(b)(3)."], [],
        ["Category ID rule", "A bundle identifier supplies a category candidate; assignment also requires the"],
        ["", "approved Originator / Vendor and Maintenance & Patch Responsibility association."],
        ["", "A mismatch aborts generation. C3 is an audited five-component static CROSSWALK"],
        ["", "allowlist because its binary identifiers do not encode fork maintenance. C5 is an"],
        ["", "exact manifest-only FirebaseCrashlytics 8.9.0 reconciliation rule."],
        ["Assessment preservation", "Category, Determined By, and Determined On remain separate assessment metadata."],
        ["", "Adding Category ID does not create a new assessment or change its date; changing its"],
        ["", "workflow label to the current assessed status does not either. Prior labels are retained"],
        ["", "in Assessment Change Log."],
        ["LOS/EOS rule", "Level of Support and EOS use the approved C1-C5 association table."],
        ["", "No EOS date is inferred: gh_api_*-sourced dates (e.g. an archived repository's"],
        ["", "last-push date) never populate the EOS column."],
        ["Status legend", f"{STATUS_ASSESSED}: Category ID and approved LOS/EOS were reconciled against"],
        ["", "Bundle Identifier, Originator / Vendor, and Maintenance & Patch Responsibility."],
        ["", "Superseded workflow labels below are history in Assessment Change Log, not current status:"],
        ["", f"{STATUS_PREFILLED}: confirm and sign."],
        ["", f"{STATUS_PROPOSED}: manufacturer policy statement/sign-off required."],
        ["", f"{TODO}: human determination required."],
        ["", f"{STATUS_BLOCKED}: vendor input required."], [],
        ["Open items", open_items],
    ]:
        ws3.append(r)
    ws3.column_dimensions["A"].width = 36
    ws3.column_dimensions["B"].width = 100
    ws3["A1"].font = Font(bold=True, size=13)

    # The workbook is the filed deliverable: make every sheet print-ready
    # (header row repeats per page, landscape, fit to one page wide).
    for sheet in (ws, ws2, ws4, ws5, ws3):
        sheet.print_title_rows = "1:1"
        sheet.page_setup.orientation = "landscape"
        sheet.page_setup.fitToWidth = 1
        sheet.page_setup.fitToHeight = 0
        sheet.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True)

    wb.save(out_path)
    return counts, len(rows), len(gaps)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--submitted-sbom", required=True)
    ap.add_argument("--manifest-dir", required=True,
                    help="Evidence bundle directory containing component-inventory.json")
    ap.add_argument("--out", required=True)
    ap.add_argument("--determined-by", default="",
                    help="Name/title stamped on attested rows (default: left empty)")
    ap.add_argument("--determined-on", default="",
                    help="ISO 8601 date (YYYY-MM-DD) stamped on attested rows")
    ap.add_argument("--c5-determined-by", default=None,
                    help="C5 assessor name/title when its new-row attribution differs")
    ap.add_argument("--c5-determined-on", default=None,
                    help="C5 assessment date when it differs from existing rows")
    args = ap.parse_args()
    inventory_path = pathlib.Path(args.manifest_dir) / "component-inventory.json"
    try:
        doc = json.loads(pathlib.Path(args.submitted_sbom).read_text())
        inventory = json.loads(inventory_path.read_text())
        counts, n_rows, n_gaps = build(
            doc, inventory, args.out,
            determined_by=args.determined_by, determined_on=args.determined_on,
            c5_determined_by=args.c5_determined_by,
            c5_determined_on=args.c5_determined_on,
            source_label=str(args.submitted_sbom),
            manifest_label=str(inventory_path))
    except (OSError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {args.out}")
    print(f"  rows (== submitted SBOM packages): {n_rows}")
    print(f"  reconciliation-gap rows: {n_gaps}")
    for status, count in counts.items():
        print(f"  {status:38} {count}")
    if not args.determined_by:
        print("  note: Determined By/On left empty — pass --determined-by / --determined-on")
    return 0


if __name__ == "__main__":
    sys.exit(main())
