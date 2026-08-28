"""Tests for lifecycle_export.py — the FDA §V.A.4.b lifecycle mapping workbook.

These pin attribution, three-field Category ID reconciliation, approved
LOS/EOS associations, and crosswalk integrity. Repository activity never
becomes an EOS declaration; the gap sheet never emits a false "NO" for a
component the submitted document contains, and never absorbs distinct pins
many-to-one.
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
        self.assertEqual(r["status"], "ASSESSED - approved association")
        self.assertEqual(r["prior_status"], "DETERMINATION REQUIRED")

    def test_approved_support_policy_sets_eos_without_using_repo_activity(self):
        d = doc([pkg("CryptoSwift_CryptoSwift",
                     purl="pkg:generic/cryptoswift.CryptoSwift.resources@1.9")])
        inv = [inv_rec("cryptoswift", support_level="actively maintained",
                       lifecycle_source="gh_api_recent_push")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"CryptoSwift_CryptoSwift":
                               ("cryptoswift", "upstream-oss", "resource bundle id")})
        [r] = [r for r in rows if r["name"] == "CryptoSwift_CryptoSwift"]
        self.assertIn("Actively Maintained", r["level"])
        self.assertEqual(r["eos"], "Supported through device end-of-support")
        self.assertEqual(r["status"], "ASSESSED - approved association")
        self.assertEqual(r["prior_status"], "PRE-FILLED - verify")
        self.assertEqual(r["evidence"], "Audited manifest-to-binary CROSSWALK entries.")

    def test_archived_repo_push_date_never_becomes_eos(self):
        # Keep this guard for historical or externally produced inventories:
        # repository activity is not an EOS date even when a gh_api source
        # places it in end_of_support_date.
        d = doc([pkg("Shield_Shield", purl="pkg:generic/shield.Shield.resources@1.0")])
        inv = [inv_rec("shield", support_level="abandoned", eos="2025-01-02",
                       lifecycle_source="gh_api_archived",
                       lifecycle_comment="Repository is archived on GitHub (read-only).")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"Shield_Shield":
                               ("shield", "upstream-oss", "resource bundle id")})
        [r] = [r for r in rows if r["name"] == "Shield_Shield"]
        self.assertEqual(r["level"], "Actively Maintained")
        self.assertEqual(r["eos"], "Supported through device end-of-support")
        self.assertNotEqual(r["eos"], "2025-01-02")

    def test_approved_association_does_not_fabricate_inventory_evidence(self):
        d = doc([pkg("Shield_Shield", purl="pkg:generic/shield.Shield.resources@1.0")])
        inv = [inv_rec("shield")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"Shield_Shield":
                               ("shield", "upstream-oss", "resource bundle id")})
        [r] = [r for r in rows if r["name"] == "Shield_Shield"]
        self.assertEqual(r["status"], "ASSESSED - approved association")
        self.assertEqual(r["prior_status"], "DETERMINATION REQUIRED")
        self.assertEqual(r["level"], "Actively Maintained")
        self.assertEqual(r["eos"], "Supported through device end-of-support")
        self.assertNotIn("component-inventory.json", r["evidence"])

    def test_tidepool_dexcom_wrapper_is_assessed_as_c1_not_vendor_blocked(self):
        d = doc([pkg("DexcomCGMKitPlugin",
                     purl="pkg:generic/org.tidepool.DexcomCGMKitPlugin@4.1.8")])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={})
        [r] = [r for r in rows if r["name"] == "DexcomCGMKitPlugin"]
        self.assertEqual(r["originator"], "Tidepool Project")
        self.assertEqual(r["responsibility"], "Tidepool (manufacturer)")
        self.assertEqual(r["category"], "Commercial / Enterprise")
        self.assertEqual(r["category_id"], "C1")
        self.assertEqual(r["status"], "ASSESSED - approved association")
        self.assertEqual(r["prior_status"], "BLOCKED - vendor input required")

    def test_dexcom_wrapper_frameworks_preserve_legacy_block_in_change_history(self):
        # DexcomCGMKit / DexcomCGMKitUI carry org.tidepool bundle ids but are
        # built from the Dexcom-excluded submodule: the prefix branch was
        # stamping them PROPOSED with false evidence/crosswalk cells.
        d = doc([pkg("DexcomCGMKit", purl="pkg:generic/org.tidepool.DexcomCGMKit@4.1.8"),
                 pkg("DexcomCGMKitUI", purl="pkg:generic/org.tidepool.DexcomCGMKitUI@4.1.8")])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={})
        for name in ("DexcomCGMKit", "DexcomCGMKitUI"):
            [r] = [r for r in rows if r["name"] == name]
            self.assertEqual(r["status"], "ASSESSED - approved association")
            self.assertEqual(r["prior_status"], "BLOCKED - vendor input required")
            self.assertEqual(r["originator"], "Tidepool Project")
            self.assertEqual(r["responsibility"], "Tidepool (manufacturer)")
            self.assertEqual(r["category_id"], "C1")

    def test_c4_approved_date_not_declared_outcome_is_assessed(self):
        d = doc([pkg("DexcomSDK", purl="pkg:generic/com.dexcom.Core@4.1.8")])
        rows, _, _, _ = le.compute_rows(d, [], crosswalk={})
        [r] = [r for r in rows if r["name"] == "DexcomSDK"]
        self.assertEqual(r["category_id"], "C4")
        self.assertEqual(r["eos"], le.EOS_VENDOR)
        self.assertEqual(r["status"], "ASSESSED - approved association")
        self.assertEqual(r["prior_status"], "BLOCKED - vendor input required")
        self.assertEqual(r["evidence"], "Signed binary bundle identifiers; Dexcom partner channel.")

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


class TestCategoryId(unittest.TestCase):
    def test_bundle_originator_and_responsibility_reconcile_to_c1_c2_c3_c4(self):
        d = doc([
            pkg("FirstParty", purl="pkg:generic/org.tidepool.FirstParty@1.0"),
            pkg("LoopKit", purl="pkg:generic/com.loopkit.LoopKit@3.0"),
            pkg("TrueTime", purl="pkg:generic/com.instacart.TrueTime@5.0"),
            pkg("DexcomSDK", purl="pkg:generic/com.dexcom.Core@4.1.8"),
        ])
        inv = [inv_rec(
            "Common/TrueTime", ctype="submodule", support_group="tidepool",
            classification="first-party-source", support_level="actively maintained",
            lifecycle_source="gh_api_recent_push",
            download="https://github.com/tidepool-org/TrueTime.swift.git",
        )]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={
                "TrueTime": (
                    "Common/TrueTime", "upstream-oss",
                    "bundle id com.instacart.TrueTime; tidepool-org fork",
                ),
            },
        )
        by_name = {row["name"]: row for row in rows}
        self.assertEqual(by_name["FirstParty"]["category_id"], "C1")
        self.assertEqual(by_name["LoopKit"]["category_id"], "C2")
        self.assertEqual(by_name["TrueTime"]["category_id"], "C3")
        self.assertEqual(by_name["DexcomSDK"]["category_id"], "C4")

    def test_c3_requires_upstream_originator_and_tidepool_fork_responsibility(self):
        with self.assertRaisesRegex(RuntimeError, "Category ID C3"):
            le._category_id(
                "TrueTime", "com.instacart.TrueTime",
                "Upstream open-source project",
                "Vendor issues fixes; Tidepool integrates and revalidates.",
                crosswalked=True,
            )

    def test_category_associations_reproduce_approved_los_and_eos(self):
        d = doc([
            pkg("FirstParty", purl="pkg:generic/org.tidepool.FirstParty@1.0"),
            pkg("SwiftCharts", purl="pkg:generic/swiftcharts.SwiftCharts@0.6"),
            pkg("DexcomSDK", purl="pkg:generic/com.dexcom.Core@4.1.8"),
        ])
        inv = [inv_rec(
            "swiftcharts", support_group="tidepool", support_level="unknown",
            download="https://github.com/tidepool-org/SwiftCharts.git",
        )]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={
                "SwiftCharts": ("swiftcharts", "upstream-oss", "audited fork"),
            },
        )
        by_name = {row["name"]: row for row in rows}
        self.assertEqual(
            (by_name["FirstParty"]["level"], by_name["FirstParty"]["eos"]),
            ("Actively maintained", "Supported through device end-of-support"),
        )
        self.assertEqual(
            (by_name["SwiftCharts"]["level"], by_name["SwiftCharts"]["eos"]),
            ("No longer maintained", "Supported through device end-of-support"),
        )
        self.assertEqual(
            (by_name["DexcomSDK"]["level"], by_name["DexcomSDK"]["eos"]),
            (
                "Actively maintained",
                "Passed (Vendor) / Maintained internally by vendor through device EOS / Date not declared",
            ),
        )

    def test_firebase_crashlytics_gap_is_c5_without_reclassifying_wrapper(self):
        d = doc([
            pkg(
                "CrashlyticsPluginTidepool",
                purl="pkg:generic/org.tidepool.loop.CrashlyticsPlugin@1.0",
            ),
        ])
        inv = [inv_rec(
            "FirebaseCrashlytics", ctype="carthage-firebase-component",
            version="8.9.0", support_group="partner",
            support_level="no longer maintained",
            lifecycle_source="exception:firebase-carthage-8.9.x",
            download="https://github.com/firebase/firebase-ios-sdk",
        )]
        rows, gaps, _, _ = le.compute_rows(d, inv, crosswalk={})
        wrapper = next(row for row in rows if row["name"] == "CrashlyticsPluginTidepool")
        crashlytics = next(gap for gap in gaps if gap["name"] == "FirebaseCrashlytics")
        self.assertEqual(wrapper["category_id"], "C1")
        self.assertEqual(crashlytics["category_id"], "C5")
        self.assertEqual(crashlytics["support_level"], "no longer maintained")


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

    def test_describes_target_must_name_a_submitted_package(self):
        d = doc([pkg("A", purl="pkg:generic/org.tidepool.A@1.0")])
        d["relationships"][0]["relatedSpdxElement"] = "SPDXRef-Missing"
        with self.assertRaisesRegex(RuntimeError, "not a package"):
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

    def test_assessor_identity_and_date_must_be_supplied_as_a_pair(self):
        d, inv, xw = self._one_prefilled()
        with self.assertRaisesRegex(RuntimeError, "supplied together"):
            le.compute_rows(
                d, inv, crosswalk=xw,
                determined_by="A Person, QA", determined_on="",
            )
        with self.assertRaisesRegex(RuntimeError, "supplied together"):
            le.compute_rows(
                d, inv, crosswalk=xw,
                determined_by="", determined_on="2026-08-26",
            )
        with self.assertRaisesRegex(RuntimeError, "supplied together"):
            le.compute_rows(
                d, inv, crosswalk=xw,
                c5_determined_by="A Person, QA", c5_determined_on="",
            )

    def test_resolved_category_is_not_counted_open_but_unclassified_root_remains_open(self):
        d, inv, xw = self._one_prefilled()
        _, _, counts, meta = le.compute_rows(d, inv, crosswalk=xw)
        self.assertEqual(counts["ASSESSED - approved association"], 1)
        self.assertEqual(counts["PROPOSED - requires sign-off"], 1)
        self.assertEqual(meta["open_rows"], 1)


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

    def test_workbook_adds_category_id_without_replacing_category(self):
        from openpyxl import load_workbook
        d = doc([pkg("SomeKit", purl="pkg:generic/org.tidepool.SomeKit@1.0")])
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "wb.xlsx")
            le.build(d, [], out, crosswalk={})
            wb = load_workbook(out)
            ws = wb["Lifecycle Mapping"]
            headers = [cell.value for cell in ws[1]]
            self.assertEqual(headers[6:9], ["Category", "Category ID", "Level of Support"])
            by_header = {header: index + 1 for index, header in enumerate(headers)}
            self.assertEqual(ws.cell(2, by_header["Category"]).value,
                             "First-party (Tidepool)")
            self.assertIsNone(ws.cell(2, by_header["Category ID"]).value)
            self.assertEqual(ws.cell(3, by_header["Category"]).value,
                             "First-party (Tidepool)")
            self.assertEqual(ws.cell(3, by_header["Category ID"]).value, "C1")

    def test_workbook_writes_c5_gap_and_category_reference(self):
        from openpyxl import load_workbook
        d = doc([pkg(
            "CrashlyticsPluginTidepool",
            purl="pkg:generic/org.tidepool.loop.CrashlyticsPlugin@1.0",
        )])
        inv = [inv_rec(
            "FirebaseCrashlytics", ctype="carthage-firebase-component",
            version="8.9.0", support_group="partner",
            support_level="no longer maintained",
            lifecycle_source="exception:firebase-carthage-8.9.x",
            download="https://github.com/firebase/firebase-ios-sdk",
        )]
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "wb.xlsx")
            le.build(
                d, inv, out, crosswalk={},
                determined_by="Prior Assessor, QA", determined_on="2026-08-26",
                c5_determined_by="A Person, QA", c5_determined_on="2026-08-27",
            )
            wb = load_workbook(out)
            gap = wb["Reconciliation Gap"]
            gap_headers = [cell.value for cell in gap[1]]
            self.assertIn("Category ID", gap_headers)
            gap_by_header = {header: index + 1 for index, header in enumerate(gap_headers)}
            category_col = gap_by_header["Category ID"]
            c5_rows = [row for row in range(2, gap.max_row + 1)
                       if gap.cell(row, category_col).value == "C5"]
            self.assertEqual(len(c5_rows), 1)
            self.assertEqual(gap.cell(c5_rows[0], 1).value, "FirebaseCrashlytics")
            self.assertEqual(
                gap.cell(c5_rows[0], gap_by_header["Status"]).value,
                "ASSESSED - approved association",
            )
            self.assertEqual(
                gap.cell(c5_rows[0], gap_by_header["Determined By"]).value,
                "A Person, QA",
            )
            self.assertEqual(
                gap.cell(c5_rows[0], gap_by_header["Determined On"]).value,
                "2026-08-27",
            )

            reference = wb["Category Reference"]
            ref_headers = [cell.value for cell in reference[1]]
            ref_by_header = {header: index + 1 for index, header in enumerate(ref_headers)}
            c4_row = next(
                row for row in range(2, reference.max_row + 1)
                if reference.cell(row, ref_by_header["Category ID"]).value == "C4"
            )
            self.assertEqual(
                reference.cell(c4_row, ref_by_header["Definition"]).value,
                "Supplied by Dexcom as a commercial partner component.",
            )
            c5_row = next(
                row for row in range(2, reference.max_row + 1)
                if reference.cell(row, ref_by_header["Category ID"]).value == "C5"
            )
            self.assertEqual(
                reference.cell(c5_row, ref_by_header["Definition"]).value,
                "Supplied by Upstream Vendor under Open Source (Apache 2 license)",
            )
            self.assertEqual(
                reference.cell(c5_row, ref_by_header["Maintenance & Patch Responsibility"]).value,
                "Tidepool operates and assesses the pinned component; no upstream maintenance is claimed for version 8.9.0.",
            )
            self.assertEqual(
                reference.cell(c5_row, ref_by_header["LOS Association"]).value,
                "No longer maintained; pinned version remains operational in the assessed build",
            )
            self.assertEqual(
                reference.cell(c5_row, ref_by_header["EOS Association"]).value,
                "Date not declared",
            )

    def test_workbook_preserves_replaced_workflow_statuses_in_change_log(self):
        from openpyxl import load_workbook
        d = doc([pkg("SomeKit", purl="pkg:generic/org.tidepool.SomeKit@1.0")])
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "wb.xlsx")
            le.build(
                d, [], out, crosswalk={},
                determined_by="A Person, QA", determined_on="2026-08-27",
            )
            wb = load_workbook(out)
            mapping = wb["Lifecycle Mapping"]
            headers = [cell.value for cell in mapping[1]]
            by_header = {header: index + 1 for index, header in enumerate(headers)}
            somekit_row = next(
                row for row in range(2, mapping.max_row + 1)
                if mapping.cell(row, by_header["Component Name"]).value == "SomeKit"
            )
            self.assertEqual(
                mapping.cell(somekit_row, by_header["Status"]).value,
                "ASSESSED - approved association",
            )
            self.assertEqual(
                mapping.cell(somekit_row, by_header["Determined By"]).value,
                "A Person, QA",
            )

            changes = wb["Assessment Change Log"]
            values = list(changes.values)
            self.assertIn(
                ("SomeKit", "C1", "PROPOSED - requires sign-off",
                 "ASSESSED - approved association",
                 "Approved C1 association reconciled bundle identifier, originator/vendor, and maintenance responsibility."),
                values,
            )

    def test_workbook_sheets_are_print_ready(self):
        # The workbook is the filed FDA deliverable: every sheet must print
        # with its header row repeating on each page, landscape, fit-to-width.
        from openpyxl import load_workbook
        d = doc([pkg("SomeKit", purl="pkg:generic/org.tidepool.SomeKit@1.0")])
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "wb.xlsx")
            le.build(d, [], out, crosswalk={})
            wb = load_workbook(out)
            for name in ("Lifecycle Mapping", "Reconciliation Gap", "Category Reference",
                         "Assessment Change Log"):
                ws = wb[name]
                # openpyxl normalizes "1:1" to absolute form on round-trip
                self.assertEqual(ws.print_title_rows, "$1:$1", name)
                self.assertEqual(ws.page_setup.orientation, "landscape", name)
                self.assertEqual(ws.page_setup.fitToWidth, 1, name)
                self.assertTrue(ws.sheet_properties.pageSetUpPr.fitToPage, name)

    def test_methodology_documents_three_field_category_reconciliation(self):
        from openpyxl import load_workbook
        d = doc([pkg("SomeKit", purl="pkg:generic/org.tidepool.SomeKit@1.0")])
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "wb.xlsx")
            le.build(d, [], out, crosswalk={})
            wb = load_workbook(out)
            text = " ".join(str(c.value) for row in wb["Methodology"].iter_rows()
                            for c in row if c.value)
            self.assertIn("A bundle identifier supplies a category candidate", text)
            self.assertIn("Originator / Vendor", text)
            self.assertIn("Maintenance & Patch Responsibility", text)
            self.assertIn("Adding Category ID does not create a new assessment", text)
            self.assertIn("ASSESSED - approved association", text)
            self.assertIn("Assessment Change Log", text)
            self.assertNotIn("pre-filled ONLY from an inventory lifecycle record", text)


if __name__ == "__main__":
    unittest.main()
