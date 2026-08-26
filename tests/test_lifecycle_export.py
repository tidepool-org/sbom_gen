"""Tests for lifecycle_export.py — the FDA §V.A.4.b lifecycle mapping workbook.

These pin the remediation of the 2026-08-26 external-review findings: the
workbook must derive attribution from the pipeline's authoritative
component-inventory records (never bundle-id prefix guessing), must never
infer an EOS date from repository activity, must validate its CROSSWALK in
both directions, and must fail loudly on input it cannot classify.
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
        # tidepoolkit.TidepoolKit.resources fails an org.tidepool prefix test,
        # but the inventory says support_group=tidepool: it is Tidepool's.
        d = doc([pkg("TidepoolKit_TidepoolKit",
                     purl="pkg:generic/tidepoolkit.TidepoolKit.resources@1.0")])
        inv = [inv_rec("tidepoolkit", support_group="tidepool",
                       support_level="actively maintained",
                       lifecycle_source="gh_api_recent_push",
                       download="https://github.com/tidepool-org/TidepoolKit.git")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"TidepoolKit_TidepoolKit": ("tidepoolkit", "resource bundle id")})
        [r] = [r for r in rows if r["name"] == "TidepoolKit_TidepoolKit"]
        self.assertIn("Tidepool", r["originator"])
        self.assertNotIn("Upstream", r["originator"])
        self.assertIn("First-party", r["category"])

    def test_crosswalked_first_party_with_unknown_lifecycle_stays_first_party(self):
        # TidepoolSecurity's manifest lifecycle is unknown; that must not
        # downgrade its ownership to "upstream open-source project".
        d = doc([pkg("TidepoolSecurity",
                     purl="pkg:generic/org.tidepool.TidepoolSecurity@1.0")])
        inv = [inv_rec("Tidepool/TidepoolSecurity", ctype="submodule",
                       support_group="tidepool",
                       classification="first-party-source")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"TidepoolSecurity": ("Tidepool/TidepoolSecurity", "submodule")})
        [r] = [r for r in rows if r["name"] == "TidepoolSecurity"]
        self.assertIn("Tidepool", r["originator"])
        self.assertNotIn("Upstream", r["originator"])
        self.assertEqual(r["status"], "DETERMINATION REQUIRED")

    def test_prefilled_level_never_prefills_eos(self):
        # "actively maintained" comes from a last-push lookup; using it as an
        # EOS value would contradict the workbook's no-inference contract.
        d = doc([pkg("CryptoSwift_CryptoSwift",
                     purl="pkg:generic/cryptoswift.CryptoSwift.resources@1.9")])
        inv = [inv_rec("cryptoswift", support_level="actively maintained",
                       lifecycle_source="gh_api_recent_push")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"CryptoSwift_CryptoSwift": ("cryptoswift", "resource bundle id")})
        [r] = [r for r in rows if r["name"] == "CryptoSwift_CryptoSwift"]
        self.assertIn("Actively Maintained", r["level"])
        self.assertEqual(r["eos"], TODO)
        self.assertIn("component-inventory.json", r["evidence"])

    def test_unknown_lifecycle_does_not_cite_evidence(self):
        d = doc([pkg("Shield_Shield", purl="pkg:generic/shield.Shield.resources@1.0")])
        inv = [inv_rec("shield")]
        rows, _, _, _ = le.compute_rows(
            d, inv, crosswalk={"Shield_Shield": ("shield", "resource bundle id")})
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


class TestCrosswalkValidation(unittest.TestCase):
    def test_crosswalk_key_missing_from_submitted_doc_raises(self):
        d = doc([pkg("Present", purl="pkg:generic/org.tidepool.Present@1.0")])
        with self.assertRaises(RuntimeError) as ctx:
            le.compute_rows(d, [inv_rec("x")], crosswalk={"Absent": ("x", "why")})
        self.assertIn("Absent", str(ctx.exception))

    def test_crosswalk_value_missing_from_inventory_raises(self):
        d = doc([pkg("Present", purl="pkg:generic/org.tidepool.Present@1.0")])
        with self.assertRaises(RuntimeError) as ctx:
            le.compute_rows(d, [], crosswalk={"Present": ("ghost-component", "why")})
        self.assertIn("ghost-component", str(ctx.exception))

    def test_ambiguous_crosswalk_target_with_conflicting_records_raises(self):
        d = doc([pkg("Present", purl="pkg:generic/org.tidepool.Present@1.0")])
        inv = [inv_rec("dup", support_group="oss"),
               inv_rec("dup", support_group="tidepool")]
        with self.assertRaises(RuntimeError) as ctx:
            le.compute_rows(d, inv, crosswalk={"Present": ("dup", "why")})
        self.assertIn("dup", str(ctx.exception))


class TestGapSheet(unittest.TestCase):
    def test_crosswalked_component_is_not_a_gap(self):
        d = doc([pkg("TrueTime", purl="pkg:generic/com.instacart.TrueTime@5.0")])
        inv = [inv_rec("Common/TrueTime", ctype="submodule", support_group="tidepool")]
        _, gaps, _, _ = le.compute_rows(
            d, inv, crosswalk={"TrueTime": ("Common/TrueTime", "fork submodule")})
        self.assertEqual(gaps, [])

    def test_leaf_name_absorption_is_gone(self):
        # Distinct pinned components sharing a leaf name must NOT be silently
        # absorbed by one submitted row: each un-crosswalked one is a gap.
        d = doc([pkg("LoopKit", purl="pkg:generic/com.loopkit.LoopKit@3.2")])
        inv = [
            inv_rec("LoopKit", ctype="carthage", version="899f958"),
            inv_rec("LoopKit", ctype="carthage", version="29550a9"),
            inv_rec("Common/LoopKit", ctype="submodule", version="023736e",
                    support_group="tidepool", classification="first-party-source"),
        ]
        _, gaps, _, _ = le.compute_rows(d, inv, crosswalk={})
        gap_names = [(g["name"], g["version"]) for g in gaps]
        self.assertIn(("Common/LoopKit", "023736e"), gap_names)
        self.assertEqual(len(gaps), 2,
                         "exact-name match may absorb LoopKit pins only when "
                         f"names match exactly; got {gap_names}")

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
        return d, inv, {"CryptoSwift_CryptoSwift": ("cryptoswift", "resource bundle id")}

    def test_default_attestation_cells_are_empty_not_placeholder(self):
        d, inv, xw = self._one_prefilled()
        rows, _, _, _ = le.compute_rows(d, inv, crosswalk=xw)
        [r] = [r for r in rows if r["name"] == "CryptoSwift_CryptoSwift"]
        self.assertEqual(r["determined_by"], "")
        self.assertEqual(r["determined_on"], "")

    def test_determined_on_must_be_iso8601(self):
        d, inv, xw = self._one_prefilled()
        with self.assertRaises(RuntimeError):
            le.compute_rows(d, inv, crosswalk=xw,
                            determined_by="A Person, QA", determined_on="8/26/26")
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
                     crosswalk={"TidepoolSecurity": ("Tidepool/TidepoolSecurity", "submodule")})
            wb = load_workbook(out)
            self.assertEqual(wb["Lifecycle Mapping"].max_row - 1, 2)
            banner = wb["Methodology"]["A1"].value
            self.assertIn("OtherApp", banner)
            self.assertNotIn("8811", banner)


if __name__ == "__main__":
    unittest.main()
