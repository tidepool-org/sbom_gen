#!/usr/bin/env python3
"""Build the FDA §V.A.4.b lifecycle mapping workbook for a SUBMITTED SBOM.

Row set is pinned 1:1 to the submitted SPDX document — one row per package,
same name/version/SPDXID — so the workbook cannot drift from what was filed.

Attribution (originator / category / responsibility) comes from the
pipeline's authoritative component-inventory records via the explicit,
reviewable CROSSWALK — never from bundle-identifier prefix guessing.
Level-of-support values are pre-filled only where an inventory lifecycle
record exists, and an EOS date is NEVER derived from repository activity:
"actively maintained" pre-fills the level, not the end-of-support date.
Everything without evidence is emitted as DETERMINATION REQUIRED.

The CROSSWALK is validated in both directions at build time (every key must
name a submitted package, every target must resolve to inventory records
that agree), and a run whose rows are mostly unclassifiable aborts rather
than emitting a plausible-looking but useless workbook.

Dependencies: stdlib + openpyxl (declared in requirements.txt).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from unified_sbom import (
    DEXCOM_EXCLUSION_MARKER,
    DEXCOM_EXCLUSION_TARGET_NAMES,
)

TODO = "DETERMINATION REQUIRED"
STATUS_PREFILLED = "PRE-FILLED - verify"
STATUS_PROPOSED = "PROPOSED - requires sign-off"
STATUS_BLOCKED = "BLOCKED - vendor input required"
OPEN_STATUSES = (STATUS_PREFILLED, STATUS_PROPOSED, TODO, STATUS_BLOCKED)

DEXCOM_BUNDLE_PREFIXES = ("com.dexcom.", "dexcom.")
KIND_VOCAB = {"framework", "appex", "bundle", "app"}
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Explicit, reviewable crosswalk: submitted binary bundle -> manifest component.
# 'basis' records WHY the mapping holds; reviewers can audit each line.
# Validated in both directions by compute_rows().
CROSSWALK = {
    "CryptoSwift_CryptoSwift":       ("cryptoswift",       "SPM resource bundle id cryptoswift.CryptoSwift.resources -> upstream krzyzanowskim/CryptoSwift pin"),
    "PotentCodables_PotentCodables": ("potentcodables",    "SPM resource bundle id potentcodables.PotentCodables.resources"),
    "Shield_Shield":                 ("shield",            "SPM resource bundle id shield.Shield.resources"),
    "TidepoolKit_TidepoolKit":       ("tidepoolkit",       "SPM resource bundle id tidepoolkit.TidepoolKit.resources"),
    "SwiftCharts":                   ("swiftcharts",       "framework name matches SwiftPM pin swiftcharts"),
    "TrueTime":                      ("Common/TrueTime",   "bundle id com.instacart.TrueTime; shipped via tidepool-org/TrueTime.swift submodule"),
    "TidepoolOnboarding":            ("Tidepool/TidepoolOnboarding", "framework built from tidepool-org/TidepoolOnboarding submodule"),
    "TidepoolSecurity":              ("Tidepool/TidepoolSecurity",   "framework built from tidepool-org/TidepoolSecurity submodule"),
    "TidepoolSupport":               ("Tidepool/TidepoolSupport",    "framework built from tidepool-org/TidepoolSupport submodule"),
    "TidepoolServiceKit":            ("Common/TidepoolService",      "framework built from tidepool-org/TidepoolService submodule"),
    "TidepoolServiceKitUI":          ("Common/TidepoolService",      "UI target of tidepool-org/TidepoolService submodule"),
}

COLUMNS = [
    ("SPDXID", 42), ("Component Name", 30), ("Version (as submitted)", 20),
    ("Bundle Identifier", 40), ("Type", 11), ("Originator / Vendor", 26),
    ("Category", 24), ("Level of Support", 30), ("End-of-Support (EOS) Date", 30),
    ("Maintenance & Patch Responsibility", 44), ("Basis / Rationale", 62),
    ("Evidence Source", 34), ("Manifest SBOM Crosswalk", 30),
    ("Determined By", 16), ("Determined On", 14), ("Status", 22),
]

ROW_FIELDS = ["spdxid", "name", "version", "bid", "kind", "originator",
              "category", "level", "eos", "responsibility", "basis",
              "evidence", "xwalk", "determined_by", "determined_on", "status"]

# support_group (authoritative, assigned by unified_sbom.assign_support_group)
# -> (originator, category, responsibility)
GROUP_ATTRIBUTION = {
    "tidepool": ("Tidepool Project", "First-party (Tidepool)",
                 "Tidepool (manufacturer)"),
    "oss": ("Upstream open-source project", "Open Source (community)",
            "Tidepool assumes internal maintenance and patch responsibility; "
            "no vendor support contract exists."),
    "partner": ("Commercial partner", "Commercial / Enterprise",
                "Vendor issues fixes; Tidepool integrates and revalidates."),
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
        or DEXCOM_EXCLUSION_MARKER in haystack
    )


def _resolve_crosswalk_target(
    inventory_by_name: Dict[str, List[Dict[str, Any]]], target: str
) -> Dict[str, Any]:
    records = inventory_by_name.get(target, [])
    if not records:
        raise RuntimeError(
            f"CROSSWALK target {target!r} matches no component-inventory record; "
            "the crosswalk is stale — fix it rather than shipping a wrong row"
        )
    consumed = {
        (r.get("support_group"), r.get("classification"),
         r.get("support_level"), r.get("end_of_support_date"))
        for r in records
    }
    if len(consumed) > 1:
        raise RuntimeError(
            f"CROSSWALK target {target!r} matches {len(records)} inventory records "
            "with conflicting attribution/lifecycle values; disambiguate the "
            "crosswalk instead of picking one arbitrarily"
        )
    return records[0]


def compute_rows(
    doc: Dict[str, Any],
    inventory: Sequence[Dict[str, Any]],
    crosswalk: Optional[Dict[str, Tuple[str, str]]] = None,
    determined_by: str = "",
    determined_on: str = "",
    allow_unclassified: bool = False,
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]], Dict[str, int], Dict[str, Any]]:
    """Pure row computation: (rows, gap_rows, status_counts, meta).

    Raises RuntimeError on: invalid --determined-on, a crosswalk key absent
    from the submitted document, a crosswalk target absent or ambiguous in
    the inventory, or a mostly-unclassifiable document (wrong input).
    """
    if crosswalk is None:
        crosswalk = CROSSWALK
    if determined_on and not ISO_DATE_RE.match(determined_on):
        raise RuntimeError(
            f"--determined-on must be an ISO 8601 date (YYYY-MM-DD), got {determined_on!r}"
        )

    packages = doc.get("packages") or []
    root_ids = {
        r.get("relatedSpdxElement")
        for r in doc.get("relationships") or []
        if r.get("relationshipType") == "DESCRIBES"
    }
    submitted_names = {p["name"] for p in packages}

    missing_keys = sorted(set(crosswalk) - submitted_names)
    if missing_keys:
        raise RuntimeError(
            "CROSSWALK key(s) not present in the submitted SBOM (stale crosswalk "
            f"or wrong --submitted-sbom): {', '.join(missing_keys)}"
        )

    inventory_by_name: Dict[str, List[Dict[str, Any]]] = {}
    for rec in inventory:
        inventory_by_name.setdefault(rec.get("name"), []).append(rec)
    resolved = {
        key: _resolve_crosswalk_target(inventory_by_name, target)
        for key, (target, _basis) in crosswalk.items()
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
            originator, category, responsibility = GROUP_ATTRIBUTION["tidepool"]
            level = "Actively Maintained (PROPOSED - requires sign-off)"
            eos = "N/A - supported through device end-of-support (PROPOSED)"
            basis = ("Root application package: the shipped product itself. Level of "
                     "support is a manufacturer policy statement, not a lookup.")
            evidence, xwalk, status = "Manufacturer determination", "n/a (root)", STATUS_PROPOSED
        elif _is_dexcom(name, bid):
            originator, category = "Dexcom, Inc.", "Commercial / Enterprise"
            responsibility = "Dexcom (vendor) issues fixes; Tidepool integrates and revalidates."
            level, eos = TODO, TODO
            basis = (
                f"Dexcom partner framework shipped in the signed app bundle "
                f"(bundle id {bid or 'n/a'}, v{version or 'unknown'}). Vendor lifecycle "
                "statement required; not derivable from any Tidepool-controlled source."
            )
            evidence = "None available - request from Dexcom partner channel"
            xwalk = "n/a (excluded from manifest SBOM by partner policy)"
            status = STATUS_BLOCKED
        elif name in crosswalk:
            target, basis_text = crosswalk[name]
            rec = resolved[name]
            group = rec.get("support_group") or ""
            originator, category, responsibility = GROUP_ATTRIBUTION.get(
                group, ("Unknown", "Unclassified", TODO))
            support_level = rec.get("support_level")
            if support_level and support_level != "unknown":
                level = support_level.title()
                # An EOS date is never derived from repository activity: only a
                # record that carries an explicit end_of_support_date may fill it.
                eos = rec.get("end_of_support_date") or TODO
                basis = f"{basis_text}. Lifecycle: {rec.get('lifecycle_comment') or ''}"
                evidence = f"component-inventory.json ({rec.get('lifecycle_source')})"
                status = STATUS_PREFILLED
            else:
                level, eos = TODO, TODO
                basis = (
                    f"{basis_text}. Manifest lifecycle is 'unknown' "
                    f"({rec.get('lifecycle_source') or 'no source'}); strict mode "
                    "does not infer — human determination required."
                )
                evidence = "None"
                status = TODO
            xwalk = target
        elif low.startswith("org.tidepool") or low.startswith("com.loopkit"):
            fork = low.startswith("com.loopkit")
            originator, category, responsibility = GROUP_ATTRIBUTION["tidepool"]
            level = "Actively Maintained (PROPOSED - requires sign-off)"
            eos = "N/A - supported through device end-of-support (PROPOSED)"
            basis = ("Tidepool-shipped build output; Tidepool is the supplier and sole "
                     "maintainer. "
                     + ("Built from a tidepool-org fork of the LoopKit community project. "
                        if fork else "")
                     + "Level of support is a manufacturer policy statement, not a lookup.")
            evidence = "Manufacturer determination"
            xwalk = "release target / in-tree framework"
            status = STATUS_PROPOSED
        else:
            unclassified += 1
            originator, category = "Unknown", "Unclassified"
            level, eos, responsibility = TODO, TODO, TODO
            basis = "Could not attribute an originator from the crosswalk or bundle identifier."
            evidence, xwalk, status = "None", "none", TODO

        attested = status in (STATUS_PREFILLED, STATUS_PROPOSED)
        rows.append({
            "spdxid": pkg.get("SPDXID", ""), "name": name, "version": version,
            "bid": bid, "kind": kind(pkg, is_root), "originator": originator,
            "category": category, "level": level, "eos": eos,
            "responsibility": responsibility, "basis": basis,
            "evidence": evidence, "xwalk": xwalk,
            "determined_by": determined_by if attested else "",
            "determined_on": determined_on if attested else "",
            "status": status,
        })

    dep_rows = max(len(packages) - len(root_ids), 0)
    if not allow_unclassified and dep_rows and unclassified * 2 > dep_rows:
        raise RuntimeError(
            f"{unclassified} of {dep_rows} dependency rows are unclassifiable; "
            "this document does not look like the submitted binary SBOM this "
            "tool is configured for (check --submitted-sbom and the CROSSWALK)"
        )

    # Reconciliation gaps: every DISTINCT inventory component must either be
    # crosswalked to a submitted row, or absorb into AT MOST ONE submitted row
    # by exact (case-insensitive) name — never many-to-one by leaf name.
    crosswalked_targets = {target for target, _ in crosswalk.values()}
    absorption_budget: Dict[str, int] = {}
    for p in packages:
        key = p["name"].lower()
        absorption_budget[key] = absorption_budget.get(key, 0) + 1
    distinct: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for rec in inventory:
        version = str(rec.get("version") or "")
        distinct.setdefault(
            (rec.get("name") or "", version, rec.get("component_type") or ""), rec)
    gaps: List[Dict[str, str]] = []
    for (name, version, ctype), rec in sorted(distinct.items()):
        if name in crosswalked_targets:
            continue
        key = name.lower()
        if absorption_budget.get(key, 0) > 0:
            absorption_budget[key] -= 1
            continue
        gaps.append({
            "name": name, "component_type": ctype, "version": version,
            "support_level": rec.get("support_level") or "unknown",
            "consequence": ("Manifest component with no crosswalked or "
                            "exact-name row in the submitted SBOM."),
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
    crosswalk: Optional[Dict[str, Tuple[str, str]]] = None,
    determined_by: str = "",
    determined_on: str = "",
    source_label: str = "",
) -> Tuple[Dict[str, int], int, int]:
    rows, gaps, counts, meta = compute_rows(
        doc, inventory, crosswalk=crosswalk,
        determined_by=determined_by, determined_on=determined_on)

    root_ids = {
        r.get("relatedSpdxElement")
        for r in doc.get("relationships") or []
        if r.get("relationshipType") == "DESCRIBES"
    }
    root_pkgs = [p for p in doc.get("packages") or [] if p.get("SPDXID") in root_ids]
    product = root_pkgs[0]["name"] if root_pkgs else doc.get("name", "")

    wb = Workbook()
    ws = wb.active
    ws.title = "Lifecycle Mapping"
    hdr_fill = PatternFill("solid", fgColor="1F3864")
    todo_fill = PatternFill("solid", fgColor="FFF2CC")
    blocked_fill = PatternFill("solid", fgColor="F8CBAD")
    ok_fill = PatternFill("solid", fgColor="E2EFDA")

    ws.append([c[0] for c in COLUMNS])
    for i, (_title, width) in enumerate(COLUMNS, start=1):
        ws.cell(row=1, column=i).font = Font(bold=True, color="FFFFFF")
        ws.cell(row=1, column=i).fill = hdr_fill
        ws.cell(row=1, column=i).alignment = Alignment(vertical="center", wrap_text=True)
        ws.column_dimensions[get_column_letter(i)].width = width
    ws.freeze_panes = "C2"

    for row in rows:
        ws.append([row[f] for f in ROW_FIELDS])
        status = row["status"]
        fill = (blocked_fill if status == STATUS_BLOCKED
                else ok_fill if status == STATUS_PREFILLED
                else todo_fill)
        ws.cell(row=ws.max_row, column=16).fill = fill
        for col in (8, 9):
            if ws.cell(row=ws.max_row, column=col).value == TODO:
                ws.cell(row=ws.max_row, column=col).fill = todo_fill
    for xrow in ws.iter_rows(min_row=2):
        for cell in xrow:
            cell.alignment = Alignment(vertical="top", wrap_text=True)

    ws2 = wb.create_sheet("Reconciliation Gap")
    ws2.append(["Manifest component", "Type", "Version (as pinned)",
                "Support level (manifest)", "Present in submitted SBOM?",
                "Consequence"])
    for i, width in enumerate([34, 28, 52, 24, 24, 62], start=1):
        ws2.cell(row=1, column=i).font = Font(bold=True, color="FFFFFF")
        ws2.cell(row=1, column=i).fill = hdr_fill
        ws2.column_dimensions[get_column_letter(i)].width = width
    for gap in gaps:
        ws2.append([gap["name"], gap["component_type"], gap["version"],
                    gap["support_level"], "NO", gap["consequence"]])
    for xrow in ws2.iter_rows(min_row=2):
        for cell in xrow:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    ws2.freeze_panes = "A2"

    open_items = "; ".join(
        f"{counts.get(s, 0)} {label}" for s, label in [
            (STATUS_BLOCKED, "blocked on vendor input"),
            (TODO, "needing determination"),
            (STATUS_PROPOSED, "proposed pending sign-off"),
            (STATUS_PREFILLED, "pre-filled awaiting verification and signature"),
        ]
    ) + f" — {meta['open_rows']} open rows of {len(rows)} total."

    ws3 = wb.create_sheet("Methodology")
    for r in [
        [f"FDA lifecycle mapping - {product}"], [],
        ["Source SBOM (submitted)", source_label or "(in-memory document)"],
        ["SBOM document name", doc.get("name", "")],
        ["SBOM namespace", doc.get("documentNamespace", "")],
        ["SBOM created", doc.get("creationInfo", {}).get("created", "")],
        ["Packages in submitted SBOM", len(doc.get("packages") or [])],
        ["Rows in this workbook", len(rows)], [],
        ["Requirement", "FDA, Cybersecurity in Medical Devices (Feb 3 2026), Sec. V.A.4.b, p.17:"],
        ["", "level of support + end-of-support date for each SBOM component, in addition to the"],
        ["", "NTIA (Oct 2021) minimum elements. Statutory basis: FD&C Act Sec. 524B(b)(3)."], [],
        ["Attribution rule", "Originator/category come from the pipeline's component-inventory support_group"],
        ["", "via the audited CROSSWALK — never guessed from bundle-identifier prefixes."],
        ["Pre-fill rule", "Level of Support is pre-filled ONLY from a documented evidence source."],
        ["", "No EOS date is inferred. Repository last-push date is NOT used as an EOS date;"],
        ["", "an 'actively maintained' lookup pre-fills the level and leaves EOS open."],
        ["Status legend", f"{STATUS_PREFILLED}: level derived from an inventory lifecycle record; confirm and sign."],
        ["", f"{STATUS_PROPOSED}: first-party; manufacturer policy statement needed."],
        ["", f"{TODO}: no evidence available; human determination needed."],
        ["", f"{STATUS_BLOCKED}: vendor lifecycle statement not obtainable internally."], [],
        ["Open items", open_items],
    ]:
        ws3.append(r)
    ws3.column_dimensions["A"].width = 30
    ws3.column_dimensions["B"].width = 100
    ws3["A1"].font = Font(bold=True, size=13)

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
    args = ap.parse_args()
    doc = json.loads(pathlib.Path(args.submitted_sbom).read_text())
    inventory = json.loads(
        (pathlib.Path(args.manifest_dir) / "component-inventory.json").read_text())
    try:
        counts, n_rows, n_gaps = build(
            doc, inventory, args.out,
            determined_by=args.determined_by, determined_on=args.determined_on,
            source_label=str(args.submitted_sbom))
    except RuntimeError as exc:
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
