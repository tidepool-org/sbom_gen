#!/usr/bin/env python3
"""Build the FDA §V.A.4.b lifecycle mapping workbook for a SUBMITTED SBOM.

Row set is pinned 1:1 to the submitted SPDX document — one row per package,
same name/version/SPDXID — so the workbook cannot drift from what was filed.

Attribution rules (also stated on the Methodology sheet):
- Crosswalked rows: originator/category come from the audited CROSSWALK's
  explicit `origin` field, and maintenance responsibility from the
  pipeline's component-inventory `support_group`. Authorship and
  responsibility are deliberately separate: a tidepool-org FORK of an
  upstream project keeps its upstream originator while Tidepool holds
  maintenance responsibility.
- Dexcom partner rows are BLOCKED pending a vendor lifecycle statement.
- Remaining org.tidepool/com.loopkit-prefixed rows are attributed as
  first-party release targets BY BUNDLE-ID PREFIX — a manufacturer policy
  statement requiring sign-off, not a lookup — and say so in their cells.

Level-of-support values are pre-filled only from an inventory lifecycle
record. An EOS date is NEVER taken from repository activity: any
`gh_api_*`-sourced end_of_support_date (e.g. an archived repo's last-push
date) pre-fills nothing; only explicitly documented EOS dates qualify.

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
OPEN_STATUSES = (STATUS_PREFILLED, STATUS_PROPOSED, TODO, STATUS_BLOCKED)

DEXCOM_BUNDLE_PREFIXES = ("com.dexcom.", "dexcom.")
DEXCOM_NAME_PREFIX = "Dexcom"
KIND_VOCAB = {"framework", "appex", "bundle", "app"}
ORIGINS = {"upstream-oss", "first-party"}
GAP_NO = "NO"
GAP_AMBIGUOUS = "AMBIGUOUS (name match only)"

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
    ("Category", 24), ("Level of Support", 30), ("End-of-Support (EOS) Date", 30),
    ("Maintenance & Patch Responsibility", 44), ("Basis / Rationale", 62),
    ("Evidence Source", 34), ("Manifest SBOM Crosswalk", 30),
    ("Determined By", 16), ("Determined On", 14), ("Status", 22),
]

ROW_FIELDS = ["spdxid", "name", "version", "bid", "kind", "originator",
              "category", "level", "eos", "responsibility", "basis",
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
            return ("Tidepool (maintains the tidepool-org fork; no vendor "
                    "support contract exists).")
        return "Tidepool (manufacturer)"
    if support_group == "partner":
        return "Vendor issues fixes; Tidepool integrates and revalidates."
    return ("Tidepool assumes internal maintenance and patch responsibility; "
            "no vendor support contract exists.")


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
    for pkg in doc["packages"]:
        if not isinstance(pkg, dict) or "name" not in pkg:
            raise RuntimeError(
                "submitted SBOM contains a package entry without a 'name'"
            )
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
    return set(valid)


def compute_rows(
    doc: Dict[str, Any],
    inventory: Sequence[Dict[str, Any]],
    crosswalk: Optional[Dict[str, Tuple[str, str, str]]] = None,
    determined_by: str = "",
    determined_on: str = "",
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
    if determined_on:
        try:
            parsed = dt.date.fromisoformat(determined_on)
        except (ValueError, TypeError):
            parsed = None
        if parsed is None or determined_on != parsed.isoformat():
            raise RuntimeError(
                f"--determined-on must be a real ISO 8601 date (YYYY-MM-DD), "
                f"got {determined_on!r}"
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
            responsibility = "Tidepool (manufacturer)"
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
            target, origin, basis_text = crosswalk[name]
            rec = resolved[name]
            group = rec.get("support_group") or ""
            originator, category = ORIGIN_ATTRIBUTION[origin]
            responsibility = _responsibility(group, origin)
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
            responsibility = "Tidepool (manufacturer)"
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
                "present": present, "consequence": consequence,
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
    source_label: str = "",
    manifest_label: str = "",
) -> Tuple[Dict[str, int], int, int]:
    rows, gaps, counts, meta = compute_rows(
        doc, inventory, crosswalk=crosswalk,
        determined_by=determined_by, determined_on=determined_on)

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

    for idx, row in enumerate(rows, start=2):
        ws.append([row[f] for f in ROW_FIELDS])
        status = row["status"]
        fill = (blocked_fill if status == STATUS_BLOCKED
                else ok_fill if status == STATUS_PREFILLED
                else todo_fill)
        ws.cell(row=idx, column=16).fill = fill
        for col in (8, 9):
            if ws.cell(row=idx, column=col).value == TODO:
                ws.cell(row=idx, column=col).fill = todo_fill
    for xrow in ws.iter_rows(min_row=2):
        for cell in xrow:
            cell.alignment = body_align

    ws2 = wb.create_sheet("Reconciliation Gap")
    ws2.append(["Manifest component", "Type", "Version (as pinned)",
                "Support level (manifest)", "Present in submitted SBOM?",
                "Consequence"])
    for i, width in enumerate([34, 28, 52, 24, 28, 62], start=1):
        ws2.cell(row=1, column=i).font = Font(bold=True, color="FFFFFF")
        ws2.cell(row=1, column=i).fill = hdr_fill
        ws2.column_dimensions[get_column_letter(i)].width = width
    for gap in gaps:
        ws2.append([gap["name"], gap["component_type"], gap["version"],
                    gap["support_level"], gap["present"], gap["consequence"]])
    for xrow in ws2.iter_rows(min_row=2):
        for cell in xrow:
            cell.alignment = body_align
    ws2.freeze_panes = "A2"

    open_items = "; ".join(
        f"{counts.get(s, 0)} {label}" for s, label in [
            (STATUS_BLOCKED, "blocked on vendor input"),
            (TODO, "needing determination"),
            (STATUS_PROPOSED, "proposed pending sign-off"),
            (STATUS_PREFILLED, "pre-filled awaiting verification and signature"),
        ]
    )

    ws3 = wb.create_sheet("Methodology")
    for r in [
        [f"FDA lifecycle mapping - {product}"], [],
        ["Source SBOM (submitted)", source_label or "(in-memory document)"],
        ["Manifest inventory (attribution source)", manifest_label or "(in-memory records)"],
        ["SBOM document name", doc.get("name", "")],
        ["SBOM namespace", doc.get("documentNamespace", "")],
        ["SBOM created", doc.get("creationInfo", {}).get("created", "")],
        ["Packages in submitted SBOM", len(doc.get("packages") or [])],
        ["Rows in this workbook", len(rows)], [],
        ["Requirement", "FDA, Cybersecurity in Medical Devices (Feb 3 2026), Sec. V.A.4.b, p.17:"],
        ["", "level of support + end-of-support date for each SBOM component, in addition to the"],
        ["", "NTIA (Oct 2021) minimum elements. Statutory basis: FD&C Act Sec. 524B(b)(3)."], [],
        ["Attribution rule", "Crosswalked rows: originator/category from the audited CROSSWALK origin field;"],
        ["", "maintenance responsibility from the inventory support_group (a fork keeps its"],
        ["", "upstream originator while Tidepool holds responsibility). Dexcom rows are BLOCKED"],
        ["", "pending vendor input. Remaining org.tidepool/com.loopkit rows are attributed as"],
        ["", "first-party release targets by bundle-id prefix — a manufacturer policy statement"],
        ["", "requiring sign-off, not a lookup — and their cells say so."],
        ["Pre-fill rule", "Level of Support is pre-filled ONLY from an inventory lifecycle record."],
        ["", "No EOS date is inferred: gh_api_*-sourced dates (e.g. an archived repository's"],
        ["", "last-push date) never pre-fill the EOS column."],
        ["Status legend", f"{STATUS_PREFILLED}: level derived from an inventory lifecycle record; confirm and sign."],
        ["", f"{STATUS_PROPOSED}: first-party; manufacturer policy statement needed."],
        ["", f"{TODO}: no evidence available; human determination needed."],
        ["", f"{STATUS_BLOCKED}: vendor lifecycle statement not obtainable internally."], [],
        ["Open items", open_items],
    ]:
        ws3.append(r)
    ws3.column_dimensions["A"].width = 36
    ws3.column_dimensions["B"].width = 100
    ws3["A1"].font = Font(bold=True, size=13)

    # The workbook is the filed deliverable: make every sheet print-ready
    # (header row repeats per page, landscape, fit to one page wide).
    for sheet in (ws, ws2, ws3):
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
    args = ap.parse_args()
    inventory_path = pathlib.Path(args.manifest_dir) / "component-inventory.json"
    try:
        doc = json.loads(pathlib.Path(args.submitted_sbom).read_text())
        inventory = json.loads(inventory_path.read_text())
        counts, n_rows, n_gaps = build(
            doc, inventory, args.out,
            determined_by=args.determined_by, determined_on=args.determined_on,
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
