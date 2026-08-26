"""Tests for lifecycle_export.py — the FDA §V.A.4.b lifecycle mapping workbook.

These pin the remediation of the 2026-08-26 external-review findings (rounds
2 and 3): attribution comes from the audited CROSSWALK's explicit origin
field plus the inventory's support_group (never bundle-id prefix guessing for
crosswalked rows, and never conflating maintenance responsibility with
authorship); an EOS date is never taken from a gh_api_* lifecycle source;
the crosswalk is validated in both directions and must resolve to exactly
one inventory record; the gap sheet never emits a false "NO" for a component
the submitted document contains, and never absorbs distinct pins many-to-one.
"""
import datetime as dt
import json
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import lifecycle_export as le  # noqa: E402

TODO = le.TODO


def pkg(name, purl=None, version="1.0", comment="framework Payload/x", spdxid=None):
    p = {
        "name": name,
        "SPDXID": spdxid or f"SPDXRef-{name.replace('_', '-').replace('/', '-')}",
        "versionInfo": version,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "comment": comment,
    }
    if purl:
        p["externalRefs"] = [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": purl,
        }]
    return p


def doc(packages, root_name="TestApp"):
    root = pkg(root_name, purl=f"pkg:generic/org.example.{root_name}@1.0",
               comment="Root iOS application bundle. min_os=15.0",
               spdxid="SPDXRef-ROOT")
    return {
        "spdxVersion": "SPDX-2.3",
        "name": f"{root_name}-binary-sbom",
        "documentNamespace": f"https://example.org/spdx/{root_name}-1",
        "creationInfo": {"created": "2026-08-26T00:00:00Z"},
        "packages": [root] + packages,
        "relationships": [{
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relatedSpdxElement": "SPDXRef-ROOT",
            "relationshipType": "DESCRIBES",
        }],
    }


def inv_rec(name, ctype="swiftpm", version="1.0.0", support_group="oss",
            classification="third-party-source", support_level="unknown",
            lifecycle_source="strict_no_inference", eos=None,
            lifecycle_comment="pushed_at=2026-01-01; strict mode does not infer EOL.",
            download="https://github.com/example/x.git"):
    return {
        "name": name, "component_type": ctype, "version": version,
        "source": "s", "classification": classification,
        "download_location": download, "purl": None, "comment": None,
        "checksum_sha256": None, "support_level": support_level,
        "end_of_support_date": eos, "lifecycle_comment": lifecycle_comment,
        "lifecycle_source": lifecycle_source, "support_group": support_group,
    }


class TestClassification(unittest.TestCase):
    def test_tidepool_support_group_is_first_party_even_without_org_prefix(self):
        d = doc([pkg("TidepoolKit_TidepoolKit",
                     purl="pkg:generic/tidepoolkit.TidepoolKit.resources@1.0")])
        inv = [inv_rec("tidepoolkit", support_group="tidepool",
                       support_level="actively maintained",
                       lifecycle_source="gh_api_recent_push",
                       download="https://github.com/tidepool-org/TidepoolKit.git")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"TidepoolKit_TidepoolKit":
                               ("tidepoolkit", "first-party", "resource bundle id")})
        [r] = [r for r in rows if r["name"] == "TidepoolKit_TidepoolKit"]
        self.assertIn("Tidepool", r["originator"])
        self.assertNotIn("Upstream", r["originator"])
        self.assertIn("First-party", r["category"])

    def test_fork_of_upstream_keeps_upstream_originator(self):
        # TrueTime is Instacart's library shipped via a tidepool-org fork:
        # Tidepool holds maintenance responsibility, but declaring Tidepool
        # the ORIGINATOR in a regulatory filing is false authorship.
        d = doc([pkg("TrueTime", purl="pkg:generic/com.instacart.TrueTime@5.0")])
        inv = [inv_rec("Common/TrueTime", ctype="submodule",
                       support_group="tidepool",
                       classification="first-party-source",
                       support_level="actively maintained",
                       lifecycle_source="gh_api_recent_push",
                       download="https://github.com/tidepool-org/TrueTime.swift.git")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"TrueTime":
                               ("Common/TrueTime", "upstream-oss",
                                "bundle id com.instacart.TrueTime; tidepool-org fork")})
        [r] = [r for r in rows if r["name"] == "TrueTime"]
        self.assertIn("Upstream", r["originator"])
        self.assertNotIn("First-party", r["category"])
        self.assertIn("fork", r["responsibility"].lower())

    def test_crosswalked_first_party_with_unknown_lifecycle_stays_first_party(self):
        d = doc([pkg("TidepoolSecurity",
                     purl="pkg:generic/org.tidepool.TidepoolSecurity@1.0")])
        inv = [inv_rec("Tidepool/TidepoolSecurity", ctype="submodule",
                       support_group="tidepool",
                       classification="first-party-source")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"TidepoolSecurity":
                               ("Tidepool/TidepoolSecurity", "first-party", "submodule")})
        [r] = [r for r in rows if r["name"] == "TidepoolSecurity"]
        self.assertIn("Tidepool", r["originator"])
        self.assertNotIn("Upstream", r["originator"])
        self.assertEqual(r["status"], "DETERMINATION REQUIRED")

    def test_prefilled_level_never_prefills_eos(self):
        d = doc([pkg("CryptoSwift_CryptoSwift",
                     purl="pkg:generic/cryptoswift.CryptoSwift.resources@1.9")])
        inv = [inv_rec("cryptoswift", support_level="actively maintained",
                       lifecycle_source="gh_api_recent_push")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"CryptoSwift_CryptoSwift":
                               ("cryptoswift", "upstream-oss", "resource bundle id")})
        [r] = [r for r in rows if r["name"] == "CryptoSwift_CryptoSwift"]
        self.assertIn("Actively Maintained", r["level"])
        self.assertEqual(r["eos"], TODO)
        self.assertIn("component-inventory.json", r["evidence"])

    def test_archived_repo_push_date_never_becomes_eos(self):
        # lifecycle.py stores the last-push date as end_of_support_date for
        # archived repos (source gh_api_archived) — that is repository
        # activity, and the workbook promises never to use it as an EOS.
        d = doc([pkg("Shield_Shield", purl="pkg:generic/shield.Shield.resources@1.0")])
        inv = [inv_rec("shield", support_level="abandoned", eos="2025-01-02",
                       lifecycle_source="gh_api_archived",
                       lifecycle_comment="Repository is archived on GitHub (read-only).")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"Shield_Shield":
                               ("shield", "upstream-oss", "resource bundle id")})
        [r] = [r for r in rows if r["name"] == "Shield_Shield"]
        self.assertIn("Abandoned", r["level"])
        self.assertEqual(r["eos"], TODO)

    def test_unknown_lifecycle_does_not_cite_evidence(self):
        d = doc([pkg("Shield_Shield", purl="pkg:generic/shield.Shield.resources@1.0")])
        inv = [inv_rec("shield")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"Shield_Shield":
                               ("shield", "upstream-oss", "resource bundle id")})
        [r] = [r for r in rows if r["name"] == "Shield_Shield"]
        self.assertEqual(r["status"], "DETERMINATION REQUIRED")
        self.assertNotIn("component-inventory.json", r["evidence"])

    def test_dexcom_target_name_is_blocked_despite_tidepool_bundle_id(self):
        d = doc([pkg("DexcomCGMKitPlugin",
                     purl="pkg:generic/org.tidepool.DexcomCGMKitPlugin@4.1.8")])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={})
        [r] = [r for r in rows if r["name"] == "DexcomCGMKitPlugin"]
        self.assertIn("Dexcom", r["originator"])
        self.assertTrue(r["status"].startswith("BLOCKED"), r["status"])

    def test_dexcom_wrapper_frameworks_are_blocked_not_first_party(self):
        # DexcomCGMKit / DexcomCGMKitUI carry org.tidepool bundle ids but are
        # built from the Dexcom-excluded submodule: the prefix branch was
        # stamping them PROPOSED with false evidence/crosswalk cells.
        d = doc([pkg("DexcomCGMKit", purl="pkg:generic/org.tidepool.DexcomCGMKit@4.1.8"),
                 pkg("DexcomCGMKitUI", purl="pkg:generic/org.tidepool.DexcomCGMKitUI@4.1.8")])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={})
        for name in ("DexcomCGMKit", "DexcomCGMKitUI"):
            [r] = [r for r in rows if r["name"] == name]
            self.assertTrue(r["status"].startswith("BLOCKED"), (name, r["status"]))
            self.assertIn("Dexcom", r["originator"])

    def test_prefix_branch_states_its_basis_honestly(self):
        d = doc([pkg("SomeKit", purl="pkg:generic/org.tidepool.SomeKit@1.0")])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={})
        [r] = [r for r in rows if r["name"] == "SomeKit"]
        self.assertIn("bundle-id prefix", r["xwalk"])

    def test_dexcom_basis_uses_document_version_not_a_hardcoded_one(self):
        d = doc([pkg("DexcomSDK", purl="pkg:generic/com.dexcom.CGMKit@9.9.9",
                     version="9.9.9")])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={})
        [r] = [r for r in rows if r["name"] == "DexcomSDK"]
        self.assertIn("9.9.9", r["basis"])
        self.assertNotIn("4.1.8", r["basis"])

    def test_namespaced_purl_yields_last_segment_identifier(self):
        self.assertEqual(le.bundle_id(
            pkg("X", purl="pkg:github/tidepool-org/LoopKit@abc")), "LoopKit")
        self.assertEqual(le.bundle_id(
            pkg("X", purl="pkg:generic/org.tidepool.Loop@2.0")), "org.tidepool.Loop")

    def test_mostly_unclassifiable_input_raises(self):
        packages = [pkg(f"comp{i}", purl=f"pkg:github/org/comp{i}@1.0")
                    for i in range(10)]
        with self.assertRaises(RuntimeError):
            le.compute_rows(doc(packages), [], crosswalk={})


class TestInputValidation(unittest.TestCase):
    def test_non_dict_document_raises_runtime_error(self):
        with self.assertRaises(RuntimeError):
            le.compute_rows([], [], crosswalk={})

    def test_non_list_inventory_raises_runtime_error(self):
        with self.assertRaises(RuntimeError):
            le.compute_rows(doc([]), {"name": "x"}, crosswalk={})

    def test_multiple_describes_roots_raise(self):
        d = doc([pkg("A", purl="pkg:generic/org.tidepool.A@1.0")])
        d["relationships"].append({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relatedSpdxElement": d["packages"][1]["SPDXID"],
            "relationshipType": "DESCRIBES",
        })
        with self.assertRaises(RuntimeError) as ctx:
            le.compute_rows(d, [], crosswalk={})
        self.assertIn("DESCRIBES", str(ctx.exception))

    def test_describes_without_target_raises(self):
        d = doc([pkg("A", purl="pkg:generic/org.tidepool.A@1.0")])
        d["relationships"] = [{"spdxElementId": "SPDXRef-DOCUMENT",
                               "relationshipType": "DESCRIBES"}]
        with self.assertRaises(RuntimeError):
            le.compute_rows(d, [], crosswalk={})


class TestCrosswalkValidation(unittest.TestCase):
    def test_crosswalk_key_missing_from_submitted_doc_raises(self):
        d = doc([pkg("Present", purl="pkg:generic/org.tidepool.Present@1.0")])
        with self.assertRaises(RuntimeError) as ctx:
            le.compute_rows(d, [inv_rec("x")],
                            crosswalk={"Absent": ("x", "upstream-oss", "why")})
        self.assertIn("Absent", str(ctx.exception))

    def test_crosswalk_value_missing_from_inventory_raises(self):
        d = doc([pkg("Present", purl="pkg:generic/org.tidepool.Present@1.0")])
        with self.assertRaises(RuntimeError) as ctx:
            le.compute_rows(d, [], crosswalk={"Present": ("ghost-component", "upstream-oss", "why")})
        self.assertIn("ghost-component", str(ctx.exception))

    def test_crosswalk_target_with_multiple_records_raises(self):
        # Even records that agree on the consumed fields differ in version /
        # lifecycle provenance; resolving to records[0] is arbitrary.
        d = doc([pkg("Present", purl="pkg:generic/org.tidepool.Present@1.0")])
        inv = [inv_rec("dup", version="aaa1111"),
               inv_rec("dup", version="bbb2222")]
        with self.assertRaises(RuntimeError) as ctx:
            le.compute_rows(d, inv, crosswalk={"Present": ("dup", "upstream-oss", "why")})
        self.assertIn("dup", str(ctx.exception))

    def test_crosswalk_origin_must_be_known(self):
        d = doc([pkg("Present", purl="pkg:generic/org.tidepool.Present@1.0")])
        with self.assertRaises(RuntimeError):
            le.compute_rows(d, [inv_rec("x")],
                            crosswalk={"Present": ("x", "mystery-origin", "why")})

    def test_crosswalk_key_matching_dexcom_heuristics_raises(self):
        # A crosswalk entry the Dexcom branch would shadow is a silent no-op;
        # the conflict must be surfaced, not ignored.
        d = doc([pkg("DexcomCGMKitPlugin",
                     purl="pkg:generic/org.tidepool.DexcomCGMKitPlugin@4.1.8")])
        with self.assertRaises(RuntimeError) as ctx:
            le.compute_rows(d, [inv_rec("x")],
                            crosswalk={"DexcomCGMKitPlugin": ("x", "upstream-oss", "why")})
        self.assertIn("Dexcom", str(ctx.exception))


class TestGapSheet(unittest.TestCase):
    def test_crosswalked_component_is_not_a_gap(self):
        d = doc([pkg("TrueTime", purl="pkg:generic/com.instacart.TrueTime@5.0")])
        inv = [inv_rec("Common/TrueTime", ctype="submodule", support_group="tidepool")]
        _, gaps, _, _ = le.compute_rows(
            d, inv, crosswalk={"TrueTime": ("Common/TrueTime", "upstream-oss", "fork")})
        self.assertEqual(gaps, [])

    def test_single_name_match_absorbs(self):
        d = doc([pkg("SwiftCharts", purl="pkg:generic/swiftcharts.SwiftCharts@0.6")])
        inv = [inv_rec("swiftcharts", version="0.6.5")]
        _, gaps, _, _ = le.compute_rows(d, inv, crosswalk={},
                                        allow_unclassified=True)
        self.assertEqual(gaps, [])

    def test_multiple_same_named_pins_surface_as_ambiguous_not_absorbed(self):
        # One submitted LoopKit row cannot silently account for several
        # distinct pins; nor may the arbitrary loser be reported "NO" when a
        # same-named submitted row exists.
        d = doc([pkg("LoopKit", purl="pkg:generic/com.loopkit.LoopKit@3.2")])
        inv = [
            inv_rec("LoopKit", ctype="carthage", version="899f958"),
            inv_rec("LoopKit", ctype="carthage", version="29550a9"),
            inv_rec("Common/LoopKit", ctype="submodule", version="023736e",
                    support_group="tidepool", classification="first-party-source"),
        ]
        _, gaps, _, _ = le.compute_rows(d, inv, crosswalk={})
        by = {(g["name"], g["version"]): g for g in gaps}
        self.assertEqual(len(gaps), 3, gaps)
        self.assertEqual(by[("Common/LoopKit", "023736e")]["present"], "NO")
        self.assertEqual(by[("LoopKit", "899f958")]["present"],
                         "AMBIGUOUS (name match only)")
        self.assertEqual(by[("LoopKit", "29550a9")]["present"],
                         "AMBIGUOUS (name match only)")

    def test_root_app_is_never_reported_missing_from_its_own_sbom(self):
        d = doc([], root_name="Loop")
        inv = [inv_rec("Loop", ctype="app-bundle", version="from-build",
                       support_group="tidepool", classification="first-party-binary"),
               inv_rec("Loop", ctype="submodule", version="3dc800c",
                       support_group="tidepool", classification="first-party-source")]
        _, gaps, _, _ = le.compute_rows(d, inv, crosswalk={}, allow_unclassified=True)
        false_no = [g for g in gaps if g["name"].lower() == "loop" and g["present"] == "NO"]
        self.assertEqual(false_no, [], gaps)

    def test_crosswalk_key_consumes_its_submitted_row(self):
        # The crosswalk pairs a submitted row with a manifest record; the
        # submitted row must not ALSO absorb a different same-named pin.
        d = doc([pkg("TrueTime", purl="pkg:generic/com.instacart.TrueTime@5.0")])
        inv = [inv_rec("Common/TrueTime", ctype="submodule", support_group="tidepool"),
               inv_rec("TrueTime", ctype="carthage", version="9.9.9")]
        _, gaps, _, _ = le.compute_rows(
            d, inv, crosswalk={"TrueTime": ("Common/TrueTime", "upstream-oss", "fork")})
        self.assertEqual([(g["name"], g["present"]) for g in gaps],
                         [("TrueTime", "NO")])

    def test_duplicate_inventory_entries_do_not_duplicate_gap_rows(self):
        d = doc([pkg("Something", purl="pkg:generic/org.tidepool.Something@1.0")])
        inv = [inv_rec("TidepoolKit", ctype="carthage", version="2a1858c"),
               inv_rec("TidepoolKit", ctype="carthage", version="2a1858c")]
        _, gaps, _, _ = le.compute_rows(d, inv, crosswalk={})
        self.assertEqual(len(gaps), 1)

    def test_gap_versions_are_not_truncated_and_null_safe(self):
        long_version = "1.9.0 (e45a26384239e028ec87fbcc788f513b67e10d8f)"
        d = doc([pkg("Something", purl="pkg:generic/org.tidepool.Something@1.0")])
        inv = [inv_rec("cryptoswift", version=long_version),
               inv_rec("nullver", version=None)]
        _, gaps, _, _ = le.compute_rows(d, inv, crosswalk={})
        versions = {g["name"]: g["version"] for g in gaps}
        self.assertEqual(versions["cryptoswift"], long_version)
        self.assertEqual(versions["nullver"], "")


class TestAttestationAndCounts(unittest.TestCase):
    def _one_prefilled(self):
        d = doc([pkg("CryptoSwift_CryptoSwift",
                     purl="pkg:generic/cryptoswift.CryptoSwift.resources@1.9")])
        inv = [inv_rec("cryptoswift", support_level="actively maintained",
                       lifecycle_source="gh_api_recent_push")]
        return d, inv, {"CryptoSwift_CryptoSwift":
                        ("cryptoswift", "upstream-oss", "resource bundle id")}

    def test_default_attestation_cells_are_empty_not_placeholder(self):
        d, inv, xw = self._one_prefilled()
        rows, _, _, _ = le.compute_rows(d, inv, crosswalk=xw)
        [r] = [r for r in rows if r["name"] == "CryptoSwift_CryptoSwift"]
        self.assertEqual(r["determined_by"], "")
        self.assertEqual(r["determined_on"], "")

    def test_determined_on_must_be_a_real_iso8601_date(self):
        d, inv, xw = self._one_prefilled()
        for bad in ("8/26/26", "2026-02-31", "2026-99-99", "0000-00-00",
                    "2026-08-26\n", " 2026-08-26"):
            with self.assertRaises(RuntimeError, msg=repr(bad)):
                le.compute_rows(d, inv, crosswalk=xw,
                                determined_by="A Person, QA", determined_on=bad)
        rows, _, _, _ = le.compute_rows(d, inv, crosswalk=xw,
                                        determined_by="A Person, QA",
                                        determined_on="2026-08-26")
        [r] = [r for r in rows if r["name"] == "CryptoSwift_CryptoSwift"]
        self.assertEqual(r["determined_on"], "2026-08-26")

    def test_open_items_count_includes_prefilled_rows(self):
        d, inv, xw = self._one_prefilled()
        _, _, counts, meta = le.compute_rows(d, inv, crosswalk=xw)
        self.assertEqual(meta["open_rows"],
                         sum(v for k, v in counts.items() if k != "CONFIRMED"))
        self.assertGreaterEqual(meta["open_rows"], 1)


class TestKindColumn(unittest.TestCase):
    def test_root_package_kind_is_app(self):
        d = doc([])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={},
                                        allow_unclassified=True)
        self.assertEqual(rows[0]["kind"], "app")

    def test_unrecognized_comment_prose_is_unknown_not_first_word(self):
        d = doc([pkg("X", purl="pkg:generic/org.tidepool.X@1.0",
                     comment="support_level: unknown for this row")])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={})
        [r] = [r for r in rows if r["name"] == "X"]
        self.assertEqual(r["kind"], "unknown")

    def test_whitespace_comment_does_not_crash(self):
        d = doc([pkg("X", purl="pkg:generic/org.tidepool.X@1.0", comment=" ")])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={})
        [r] = [r for r in rows if r["name"] == "X"]
        self.assertEqual(r["kind"], "unknown")


class TestWorkbookRender(unittest.TestCase):
    def test_render_parameterizes_title_and_writes_all_rows(self):
        from openpyxl import load_workbook
        d = doc([pkg("TidepoolSecurity",
                     purl="pkg:generic/org.tidepool.TidepoolSecurity@1.0")],
                root_name="OtherApp")
        inv = [inv_rec("Tidepool/TidepoolSecurity", ctype="submodule",
                       support_group="tidepool",
                       classification="first-party-source")]
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "wb.xlsx")
            le.build(d, inv, out,
                     crosswalk={"TidepoolSecurity":
                                ("Tidepool/TidepoolSecurity", "first-party", "submodule")})
            wb = load_workbook(out)
            self.assertEqual(wb["Lifecycle Mapping"].max_row - 1, 2)
            banner = wb["Methodology"]["A1"].value
            self.assertIn("OtherApp", banner)
            self.assertNotIn("8811", banner)

    def test_workbook_sheets_are_print_ready(self):
        # The workbook is the filed FDA deliverable: every sheet must print
        # with its header row repeating on each page, landscape, fit-to-width.
        from openpyxl import load_workbook
        d = doc([pkg("SomeKit", purl="pkg:generic/org.tidepool.SomeKit@1.0")])
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "wb.xlsx")
            le.build(d, [], out, crosswalk={})
            wb = load_workbook(out)
            for name in ("Lifecycle Mapping", "Reconciliation Gap"):
                ws = wb[name]
                # openpyxl normalizes "1:1" to absolute form on round-trip
                self.assertEqual(ws.print_title_rows, "$1:$1", name)
                self.assertEqual(ws.page_setup.orientation, "landscape", name)
                self.assertEqual(ws.page_setup.fitToWidth, 1, name)
                self.assertTrue(ws.sheet_properties.pageSetUpPr.fitToPage, name)

    def test_methodology_does_not_deny_the_prefix_branch(self):
        # The sheet may not claim attribution is "never guessed from
        # bundle-identifier prefixes" while the release-target branch does
        # exactly that; it must describe the prefix branch honestly.
        from openpyxl import load_workbook
        d = doc([pkg("SomeKit", purl="pkg:generic/org.tidepool.SomeKit@1.0")])
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "wb.xlsx")
            le.build(d, [], out, crosswalk={})
            wb = load_workbook(out)
            text = " ".join(str(c.value) for row in wb["Methodology"].iter_rows()
                            for c in row if c.value)
            self.assertNotIn("never guessed from bundle-identifier prefixes", text)
            self.assertIn("bundle-id prefix", text)


if __name__ == "__main__":
    unittest.main()
