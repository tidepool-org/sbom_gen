#!/usr/bin/env python3
"""Build the FDA §V.A.4.b lifecycle mapping workbook for a SUBMITTED SBOM.

Row set is pinned 1:1 to the submitted SPDX document -- one row per package,
same name/version/SPDXID -- so the workbook cannot drift from what was filed.

Lifecycle values are only pre-filled where evidence exists (a crosswalk to a
manifest-SBOM lifecycle record, or first-party ownership). Everything else is
emitted as DETERMINATION REQUIRED. Nothing is inferred. Stdlib + openpyxl.
"""
from __future__ import annotations
import argparse, json, pathlib
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

# Explicit, reviewable crosswalk: submitted binary bundle -> manifest component.
# 'basis' records WHY the mapping holds; reviewers can audit each line.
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
DEXCOM_PREFIXES = ("com.dexcom.", "dexcom.")
TODO = "DETERMINATION REQUIRED"

COLUMNS = [
    ("SPDXID", 42), ("Component Name", 30), ("Version (as submitted)", 20),
    ("Bundle Identifier", 40), ("Type", 11), ("Originator / Vendor", 26),
    ("Category", 24), ("Level of Support", 30), ("End-of-Support (EOS) Date", 30),
    ("Maintenance & Patch Responsibility", 44), ("Basis / Rationale", 62),
    ("Evidence Source", 34), ("Manifest SBOM Crosswalk", 30),
    ("Determined By", 16), ("Determined On", 14), ("Status", 22),
]


def bundle_id(pkg):
    for ref in pkg.get("externalRefs") or []:
        if ref.get("referenceType") == "purl":
            return ref["referenceLocator"].split("/", 1)[-1].split("@")[0]
    return ""


def kind(pkg):
    c = pkg.get("comment") or ""
    return c.split()[0].lower() if c else "app"


def classify(pkg, lc):
    """Return (originator, category, level, eos, responsibility, basis, evidence, xwalk, status)."""
    name, bid = pkg["name"], bundle_id(pkg)
    low = bid.lower()

    if low.startswith(DEXCOM_PREFIXES):
        return ("Dexcom, Inc.", "Commercial / Enterprise", TODO, TODO,
                "Dexcom (vendor) issues fixes; Tidepool integrates and revalidates.",
                "Dexcom iCGM SDK framework shipped in the signed .ipa (vendor bundle id, v4.1.8). "
                "Vendor lifecycle statement required; not derivable from any Tidepool-controlled source.",
                "None available - request from Dexcom partner channel", "n/a (excluded from manifest SBOM)",
                "BLOCKED - vendor input required")

    xw = CROSSWALK.get(name)
    if xw:
        mname, basis = xw
        rec = lc.get(mname)
        if rec and rec["support_level"] != "unknown":
            third_party = not low.startswith("org.tidepool")
            return ("Upstream open-source project" if third_party else "Tidepool Project",
                    "Open Source (community)" if third_party else "First-party (Tidepool)",
                    rec["support_level"].title(),
                    "N/A (Actively Maintained Repository)" if rec["support_level"] == "actively maintained" else TODO,
                    ("Tidepool assumes internal maintenance and patch responsibility; "
                     "no vendor support contract exists." if third_party else "Tidepool"),
                    f"{basis}. Lifecycle: {rec['comment']}",
                    f"lifecycle-summary.json ({rec['source']})", mname,
                    "PRE-FILLED - verify")
        return ("Upstream open-source project", "Open Source (community)", TODO, TODO,
                "Tidepool assumes internal maintenance and patch responsibility; no vendor support contract exists.",
                f"{basis}. Manifest lifecycle is 'unknown' ({rec['source'] if rec else 'no record'}) - "
                "strict mode does not infer; human determination required.",
                "lifecycle-summary.json (unknown)", mname, TODO)

    if low.startswith("org.tidepool") or low.startswith("com.loopkit"):
        fork = low.startswith("com.loopkit")
        return ("Tidepool Project", "First-party (Tidepool)",
                "Actively Maintained (PROPOSED - requires sign-off)",
                "N/A - supported through device end-of-support (PROPOSED)",
                "Tidepool (manufacturer)",
                ("Tidepool-shipped build output; Tidepool is the supplier and sole maintainer. "
                 + ("Built from a tidepool-org fork of the LoopKit community project. " if fork else "")
                 + "Level of support is a manufacturer policy statement, not a lookup."),
                "Manufacturer determination", "release target / in-tree framework",
                "PROPOSED - requires sign-off")

    return ("Unknown", "Unclassified", TODO, TODO, TODO,
            "Could not attribute an originator from the bundle identifier.",
            "None", "none", TODO)


def build(submitted, manifest_dir, out_path, determined_by, determined_on):
    doc = json.loads(pathlib.Path(submitted).read_text())
    lc = {r["name"]: r for r in json.loads(
        (pathlib.Path(manifest_dir) / "lifecycle-summary.json").read_text())["records"]}
    inv = json.loads((pathlib.Path(manifest_dir) / "component-inventory.json").read_text())

    wb = Workbook()
    ws = wb.active
    ws.title = "Lifecycle Mapping"
    hdr_fill = PatternFill("solid", fgColor="1F3864")
    todo_fill = PatternFill("solid", fgColor="FFF2CC")
    blocked_fill = PatternFill("solid", fgColor="F8CBAD")
    ok_fill = PatternFill("solid", fgColor="E2EFDA")

    ws.append([c[0] for c in COLUMNS])
    for i, (t, w) in enumerate(COLUMNS, start=1):
        ws.cell(row=1, column=i).font = Font(bold=True, color="FFFFFF")
        ws.cell(row=1, column=i).fill = hdr_fill
        ws.cell(row=1, column=i).alignment = Alignment(vertical="center", wrap_text=True)
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "C2"

    counts = {"PRE-FILLED - verify": 0, "PROPOSED - requires sign-off": 0,
              TODO: 0, "BLOCKED - vendor input required": 0}
    for pkg in doc["packages"]:
        orig, cat, lvl, eos, resp, basis, ev, xwalk, status = classify(pkg, lc)
        ws.append([pkg["SPDXID"], pkg["name"], pkg.get("versionInfo", ""), bundle_id(pkg),
                   kind(pkg), orig, cat, lvl, eos, resp, basis, ev, xwalk,
                   determined_by if status.startswith(("PRE", "PROP")) else "",
                   determined_on if status.startswith(("PRE", "PROP")) else "", status])
        counts[status] = counts.get(status, 0) + 1
        fill = (blocked_fill if status.startswith("BLOCKED")
                else todo_fill if status == TODO or status.startswith("PROPOSED") else ok_fill)
        ws.cell(row=ws.max_row, column=16).fill = fill
        for col in (8, 9):
            if ws.cell(row=ws.max_row, column=col).value in (TODO,):
                ws.cell(row=ws.max_row, column=col).fill = todo_fill
    for row in ws.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(vertical="top", wrap_text=True)

    # Sheet 2 - reconciliation: what the KVA discusses that the submitted SBOM omits.
    ws2 = wb.create_sheet("Reconciliation Gap")
    ws2.append(["Manifest component", "Type", "Version", "Support level (manifest)",
                "Present in submitted SBOM?", "Consequence"])
    for i in range(1, 7):
        ws2.cell(row=1, column=i).font = Font(bold=True, color="FFFFFF")
        ws2.cell(row=1, column=i).fill = hdr_fill
        ws2.column_dimensions[get_column_letter(i)].width = [34, 28, 26, 24, 24, 62][i - 1]
    submitted_names = {p["name"].lower() for p in doc["packages"]}
    for c in inv:
        leaf = c["name"].split("/")[-1].lower()
        if leaf in submitted_names or leaf.replace("-", "") in submitted_names:
            continue
        rec = lc.get(c["name"], {})
        ws2.append([c["name"], c["component_type"], c["version"][:40],
                    rec.get("support_level", "unknown"), "NO",
                    "Discussed in KVA-1001 / CVE-AUDIT but has no row in the submitted SBOM."])
    for row in ws2.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(vertical="top", wrap_text=True)
    ws2.freeze_panes = "A2"

    ws3 = wb.create_sheet("Methodology")
    for r in [
        ["FDA lifecycle mapping - Tidepool Loop 2.0 Build 8811"], [],
        ["Source SBOM (submitted)", str(submitted)],
        ["SBOM document name", doc.get("name", "")],
        ["SBOM namespace", doc.get("documentNamespace", "")],
        ["SBOM created", doc.get("creationInfo", {}).get("created", "")],
        ["Packages in submitted SBOM", len(doc["packages"])],
        ["Rows in this workbook", ws.max_row - 1], [],
        ["Requirement", "FDA, Cybersecurity in Medical Devices (Feb 3 2026), Sec. V.A.4.b, p.17:"],
        ["", "level of support + end-of-support date for each SBOM component, in addition to the"],
        ["", "NTIA (Oct 2021) minimum elements. Statutory basis: FD&C Act Sec. 524B(b)(3)."], [],
        ["Pre-fill rule", "Values are pre-filled ONLY from a documented evidence source."],
        ["", "No EOS date is inferred. Repository last-push date is NOT used as an EOS date."],
        ["Status legend", "PRE-FILLED - verify: derived from a manifest lifecycle record; confirm and sign."],
        ["", "PROPOSED - requires sign-off: first-party; manufacturer policy statement needed."],
        ["", "DETERMINATION REQUIRED: no evidence available; human determination needed."],
        ["", "BLOCKED - vendor input required: Dexcom lifecycle statement not obtainable internally."], [],
        ["Open items", f"{counts.get('BLOCKED - vendor input required',0)} blocked on Dexcom; "
                       f"{counts.get(TODO,0)} needing determination; "
                       f"{counts.get('PROPOSED - requires sign-off',0)} proposed pending sign-off."],
    ]:
        ws3.append(r)
    ws3.column_dimensions["A"].width = 30
    ws3.column_dimensions["B"].width = 100
    ws3["A1"].font = Font(bold=True, size=13)

    wb.save(out_path)
    return counts, ws.max_row - 1, ws2.max_row - 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--submitted-sbom", required=True)
    ap.add_argument("--manifest-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--determined-by", default="[Name, Title]")
    ap.add_argument("--determined-on", default="")
    a = ap.parse_args()
    counts, rows, gaps = build(a.submitted_sbom, a.manifest_dir, a.out, a.determined_by, a.determined_on)
    print(f"Wrote {a.out}\n  rows (== submitted SBOM packages): {rows}\n  reconciliation-gap rows: {gaps}")
    for k, v in counts.items():
        print(f"  {k:34} {v}")
