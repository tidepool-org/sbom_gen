"""Smoke tests for stdlib SBOM generators (no third-party deps)."""
import contextlib
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import datetime as dt  # noqa: E402

import ipa_sbom as ipa  # noqa: E402
import lifecycle as lc  # noqa: E402
import sbom_common  # noqa: E402
import unified_sbom as us  # noqa: E402
import vuln_coverage as vc  # noqa: E402

_MIN_PLIST = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
    b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
    b'<plist version="1.0"><dict>'
    b'<key>CFBundleIdentifier</key><string>org.example.app</string>'
    b'<key>CFBundleShortVersionString</key><string>1.0</string>'
    b'<key>CFBundleVersion</key><string>1</string>'
    b'</dict></plist>'
)


class TestSbomCommon(unittest.TestCase):
    def test_validate_accepts_minimal_shape(self):
        doc = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "x",
            "documentNamespace": "https://example/ns",
            "creationInfo": {"created": "2020-01-01T00:00:00Z", "creators": ["Tool: test"]},
            "packages": [{"SPDXID": "SPDXRef-root", "name": "Root"}],
            "relationships": [
                {"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": "SPDXRef-root", "relationshipType": "DESCRIBES"},
            ],
        }
        sbom_common.validate_spdx_23_document(doc)

    def test_validate_rejects_bad_version(self):
        doc = {"spdxVersion": "SPDX-9.9", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "x", "documentNamespace": "n", "creationInfo": {"created": "c", "creators": []}, "packages": [{"SPDXID": "a", "name": "b"}], "relationships": [{"spdxElementId": "a", "relatedSpdxElement": "b", "relationshipType": "DESCRIBES"}]}
        with self.assertRaises(ValueError):
            sbom_common.validate_spdx_23_document(doc)

    def test_validate_rejects_duplicate_package_spdx_ids(self):
        doc = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "x",
            "documentNamespace": "https://example/ns",
            "creationInfo": {
                "created": "2020-01-01T00:00:00Z",
                "creators": ["Tool: test"],
            },
            "packages": [
                {"SPDXID": "SPDXRef-duplicate", "name": "First"},
                {"SPDXID": "SPDXRef-duplicate", "name": "Second"},
            ],
            "relationships": [{
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relatedSpdxElement": "SPDXRef-duplicate",
                "relationshipType": "DESCRIBES",
            }],
        }
        with self.assertRaisesRegex(ValueError, "duplicate package SPDXID"):
            sbom_common.validate_spdx_23_document(doc)


class TestWrapperEntrypoint(unittest.TestCase):
    def test_wrapper_help(self):
        wrapper = os.path.join(ROOT, "tidepool_loop_sbom.py")
        p = subprocess.run(["python3", wrapper, "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0)
        self.assertIn("--sourcedir", p.stdout)
        self.assertIn("--fail-on-coverage-miss", p.stdout)

    def test_wrapper_help_includes_dexcom_flag(self):
        wrapper = os.path.join(ROOT, "tidepool_loop_sbom.py")
        p = subprocess.run(["python3", wrapper, "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0)
        self.assertIn("--include-dexcom", p.stdout)


class TestSpdxDocumentSemantics(unittest.TestCase):
    NS_BASE = "https://sbom.tidepool.org/spdxdocs"

    def _component(self, **kw):
        base = dict(
            name="ExampleDep",
            component_type="swiftpm",
            version="1.0.0",
            source="Package.resolved",
            classification="third-party-source",
            download_location="https://github.com/example/ExampleDep.git",
        )
        base.update(kw)
        return us.Component(**base)

    def test_namespace_is_valid_uri_without_spaces(self):
        with tempfile.TemporaryDirectory() as td:
            doc = us.build_spdx(
                pathlib.Path(td), self.NS_BASE, "Tidepool Loop 2.0 Build 8811", [self._component()]
            )
            ns = doc["documentNamespace"]
            self.assertNotIn(" ", ns)
            self.assertRegex(ns, r"^https://sbom\.tidepool\.org/spdxdocs/[A-Za-z0-9.\-/]+$")

    def test_namespace_unique_per_document_instance(self):
        with tempfile.TemporaryDirectory() as td:
            first = us.build_spdx(pathlib.Path(td), self.NS_BASE, "proj", [self._component()])
            second = us.build_spdx(pathlib.Path(td), self.NS_BASE, "proj", [self._component()])
            self.assertNotEqual(first["documentNamespace"], second["documentNamespace"])

    def test_third_party_component_supplier_is_noassertion(self):
        with tempfile.TemporaryDirectory() as td:
            doc = us.build_spdx(
                pathlib.Path(td), self.NS_BASE, "proj",
                [self._component(support_group=us.SUPPORT_GROUP_OSS)],
            )
            root_pkg, dep_pkg = doc["packages"]
            self.assertEqual(root_pkg["supplier"], "Organization: Tidepool")
            self.assertEqual(dep_pkg["supplier"], "NOASSERTION")

    def test_tidepool_component_supplier_is_tidepool(self):
        with tempfile.TemporaryDirectory() as td:
            doc = us.build_spdx(
                pathlib.Path(td), self.NS_BASE, "proj",
                [self._component(name="TidepoolKit", support_group=us.SUPPORT_GROUP_TIDEPOOL)],
            )
            self.assertEqual(doc["packages"][1]["supplier"], "Organization: Tidepool")


class TestSwiftpmScope(unittest.TestCase):
    """Production scope: SwiftPM parsing must be restrictable to the
    integrating workspace lockfile (skill.md pin-resolution rules)."""

    WS_REL = "Tidepool/Tidepool.xcworkspace/xcshareddata/swiftpm/Package.resolved"
    SUB_REL = "Common/LoopKit/Package.resolved"

    def _write_lockfile(self, path, identity, version="1.0.0"):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = {
            "pins": [
                {
                    "identity": identity,
                    "state": {"version": version, "revision": "a" * 40},
                    "location": f"https://github.com/example/{identity}.git",
                }
            ],
            "version": 2,
        }
        with open(path, "w") as f:
            json.dump(data, f)

    def test_parse_swiftpm_explicit_lockfiles_restrict_scope(self):
        with tempfile.TemporaryDirectory() as td:
            ws = os.path.join(td, self.WS_REL)
            self._write_lockfile(ws, "workspace-dep")
            self._write_lockfile(os.path.join(td, self.SUB_REL), "subworkspace-dep")
            comps = us.parse_swiftpm(
                pathlib.Path(td), include_test_deps=False, lockfiles=[pathlib.Path(ws)]
            )
            self.assertEqual({c.name for c in comps}, {"workspace-dep"})

    def test_parse_swiftpm_default_discovers_all_lockfiles(self):
        with tempfile.TemporaryDirectory() as td:
            self._write_lockfile(os.path.join(td, self.WS_REL), "workspace-dep")
            self._write_lockfile(os.path.join(td, self.SUB_REL), "subworkspace-dep")
            comps = us.parse_swiftpm(pathlib.Path(td), include_test_deps=False)
            self.assertEqual({c.name for c in comps}, {"workspace-dep", "subworkspace-dep"})

    def test_parse_swiftpm_missing_explicit_lockfile_raises(self):
        with tempfile.TemporaryDirectory() as td:
            missing = pathlib.Path(td) / "nope" / "Package.resolved"
            with self.assertRaises(FileNotFoundError):
                us.parse_swiftpm(pathlib.Path(td), include_test_deps=False, lockfiles=[missing])

    def test_parse_swiftpm_lockfile_outside_root_rejected_cleanly(self):
        # SBOM provenance requires lockfiles from within the analyzed tree; an
        # outside path must produce a clear error, not a relative_to traceback.
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as elsewhere:
            outside = os.path.join(elsewhere, "Package.resolved")
            self._write_lockfile(outside, "outside-dep")
            with self.assertRaises(ValueError) as ctx:
                us.parse_swiftpm(
                    pathlib.Path(td), include_test_deps=False,
                    lockfiles=[pathlib.Path(outside)],
                )
            self.assertIn("outside the source root", str(ctx.exception))

    def test_parse_swiftpm_dotdot_escape_rejected(self):
        # relative_to is lexical; a '..' spelling must not smuggle an
        # out-of-tree lockfile into the SBOM.
        with tempfile.TemporaryDirectory() as parent:
            root = os.path.join(parent, "repo")
            os.makedirs(root)
            outside = os.path.join(parent, "outside", "Package.resolved")
            self._write_lockfile(outside, "outside-dep")
            escape = pathlib.Path(root) / ".." / "outside" / "Package.resolved"
            with self.assertRaises(ValueError) as ctx:
                us.parse_swiftpm(pathlib.Path(root), include_test_deps=False, lockfiles=[escape])
            self.assertIn("outside the source root", str(ctx.exception))

    def test_parse_swiftpm_unresolved_absolute_inside_root_works(self):
        # macOS tempdirs are symlinked (/var -> /private/var); an absolute
        # inside-root path spelled through the symlink must still parse.
        with tempfile.TemporaryDirectory() as td:
            ws = os.path.join(td, self.WS_REL)
            self._write_lockfile(ws, "workspace-dep")
            comps = us.parse_swiftpm(
                pathlib.Path(td), include_test_deps=False, lockfiles=[pathlib.Path(ws)]
            )
            self.assertEqual({c.name for c in comps}, {"workspace-dep"})

    def test_main_metadata_survives_symlinked_lockfile_spelling(self):
        # parse_swiftpm resolves paths; the metadata write must relativize
        # the same resolved spelling or it crashes after a successful parse.
        with tempfile.TemporaryDirectory() as td:
            real = os.path.join(td, "real")
            os.makedirs(os.path.join(real, "Sub"))
            subprocess.run(["git", "init"], cwd=real, check=True, capture_output=True)
            self._write_lockfile(os.path.join(real, "Sub", "Package.resolved"), "sym-dep")
            link = os.path.join(td, "link")
            os.symlink(real, link)
            outd = os.path.join(td, "out")
            argv = ["unified_sbom.py", "--source", real,
                    "--swiftpm-lockfile", os.path.join(link, "Sub", "Package.resolved"),
                    "--no-coverage-check", "--no-lifecycle-check", "--output-dir", outd]
            with mock.patch.object(sys, "argv", argv), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = us.main()
            self.assertEqual(rc, 0)
            with open(os.path.join(outd, "generation-metadata.json")) as f:
                meta = json.load(f)
            self.assertEqual(meta["swiftpm_lockfiles"], ["Sub/Package.resolved"])

    def test_wrapper_lockfile_and_all_lockfiles_are_mutually_exclusive(self):
        import tidepool_loop_sbom as wrapper
        with self.assertRaises(SystemExit), \
             contextlib.redirect_stderr(io.StringIO()):
            wrapper.parse_args(
                ["--swiftpm-lockfile", "X/Package.resolved", "--all-swiftpm-lockfiles"]
            )

    def test_wrapper_defaults_to_workspace_lockfile_when_present(self):
        import tidepool_loop_sbom as wrapper
        with tempfile.TemporaryDirectory() as td:
            self._write_lockfile(os.path.join(td, self.WS_REL), "workspace-dep")
            args = wrapper.parse_args(["--sourcedir", td])
            cmd = wrapper.build_command(args, pathlib.Path(ROOT) / "unified_sbom.py")
            self.assertIn("--swiftpm-lockfile", cmd)
            self.assertIn(self.WS_REL, cmd)

    def test_wrapper_all_swiftpm_lockfiles_opts_out(self):
        import tidepool_loop_sbom as wrapper
        with tempfile.TemporaryDirectory() as td:
            self._write_lockfile(os.path.join(td, self.WS_REL), "workspace-dep")
            args = wrapper.parse_args(["--sourcedir", td, "--all-swiftpm-lockfiles"])
            cmd = wrapper.build_command(args, pathlib.Path(ROOT) / "unified_sbom.py")
            self.assertNotIn("--swiftpm-lockfile", cmd)

    def test_wrapper_non_loop_source_has_no_restriction(self):
        import tidepool_loop_sbom as wrapper
        with tempfile.TemporaryDirectory() as td:
            args = wrapper.parse_args(["--sourcedir", td])
            cmd = wrapper.build_command(args, pathlib.Path(ROOT) / "unified_sbom.py")
            self.assertNotIn("--swiftpm-lockfile", cmd)


class TestDashboardNormalize(unittest.TestCase):
    def test_summarize_components_counts_support_groups(self):
        sys.path.insert(0, os.path.join(ROOT, "dashboard"))
        try:
            import normalize
        finally:
            sys.path.pop(0)
        inventory = [
            {"component_type": "swiftpm", "classification": "third-party-source", "support_group": "oss"},
            {"component_type": "swiftpm", "classification": "third-party-source", "support_group": "tidepool"},
            {"component_type": "carthage-firebase-component", "classification": "third-party-source", "support_group": "partner"},
            {"component_type": "swiftpm", "classification": "third-party-source", "support_group": "oss"},
        ]
        summary = normalize._summarize_components(inventory)
        self.assertEqual(summary["by_support_group"], {"oss": 2, "partner": 1, "tidepool": 1})


class TestDashboardBuildSite(unittest.TestCase):
    def _template(self):
        sys.path.insert(0, os.path.join(ROOT, "dashboard"))
        try:
            import build_site
        finally:
            sys.path.pop(0)
        return build_site._TEMPLATE

    def test_coverage_bar_reads_summary_keys(self):
        # The coverage summary has no 'matched' key (it is matched_advisories);
        # the bar must not index the summary object with bare segment names.
        tpl = self._template()
        self.assertNotIn("cov[k]", tpl)
        self.assertIn("vals[k]", tpl)
        self.assertIn("matched_advisories", tpl)


class TestUnifiedSbom(unittest.TestCase):
    def test_excludes_test_dep_by_default(self):
        self.assertTrue(us.should_exclude_swiftpm_identity("LoopUITestingKit", include_test_deps=False))
        self.assertFalse(us.should_exclude_swiftpm_identity("LoopUITestingKit", include_test_deps=True))
        self.assertFalse(us.should_exclude_swiftpm_identity("swift-collections", include_test_deps=False))

    def test_normalize_git_url(self):
        self.assertEqual(us.normalize_git_url("git@github.com:foo/bar.git"), "https://github.com/foo/bar.git")

    def test_sh_handles_missing_binary(self):
        code, out, err = us.sh(["definitely-not-a-real-binary-12345"], pathlib.Path(ROOT))
        self.assertEqual(code, 127)
        self.assertEqual(out, "")
        self.assertIn("No such file or directory", err)

    @staticmethod
    def _write_minimal_lockfile(td: str) -> None:
        with open(os.path.join(td, "Package.resolved"), "w") as f:
            json.dump(
                {
                    "pins": [
                        {
                            "identity": "example-dep",
                            "state": {"version": "1.0.0", "revision": "a" * 40},
                            "location": "https://github.com/example/example-dep.git",
                        }
                    ],
                    "version": 2,
                },
                f,
            )

    def test_zero_discovered_components_fails_loudly(self):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True, text=True)
            outd = os.path.join(td, "out")
            argv = ["unified_sbom.py", "--source", td, "--output-dir", outd,
                    "--no-coverage-check", "--no-lifecycle-check"]
            stderr = io.StringIO()
            with mock.patch.object(sys, "argv", argv), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(stderr):
                rc = us.main()
            self.assertEqual(rc, 3)
            self.assertIn("--allow-empty", stderr.getvalue())

    def test_zero_discovered_components_allowed_with_flag(self):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True, text=True)
            outd = os.path.join(td, "out")
            argv = ["unified_sbom.py", "--source", td, "--output-dir", outd,
                    "--no-coverage-check", "--no-lifecycle-check", "--allow-empty"]
            with mock.patch.object(sys, "argv", argv), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = us.main()
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(os.path.join(outd, "sbom.spdx.json")))

    def test_fail_on_coverage_miss_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True, text=True)
            self._write_minimal_lockfile(td)

            outd = os.path.join(td, "out")
            fake_report = {
                "records": [
                    {
                        "name": "ZIPFoundation",
                        "component_type": "swiftpm",
                        "status": "unresolved_indeterminate_advisory_match",
                        "reason": "commit pin",
                        "potential_matches": [{"ghsa_id": "GHSA-c2cc-3569-6jh2"}],
                    }
                ],
                "summary": {
                    "total_analyzed": 1,
                    "matched_advisories": 0,
                    "unresolved": 1,
                    "indeterminate": 1,
                    "swift_or_github_blindspot_components": 1,
                    "lookup_errors": 0,
                    "resolved": 0,
                },
            }
            argv = ["unified_sbom.py", "--source", td, "--output-dir", outd, "--fail-on-coverage-miss"]
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(us.vuln_coverage, "analyze_components", return_value=fake_report), \
                 mock.patch.object(us, "preflight_ghsa_auth", return_value=None):
                rc = us.main()
            self.assertEqual(rc, 1)
            self.assertTrue(os.path.isfile(os.path.join(outd, "coverage-misses.json")))

    def test_component_counts_are_post_filter(self):
        def comp(name, ctype, classification="third-party-source", location=""):
            return us.Component(
                name=name, component_type=ctype, version="1.0.0", source="s",
                classification=classification, download_location=location,
            )

        comps = [
            comp("icgm-wrapper", "swiftpm", location="https://github.com/example/dexcom-icgm-sdk.git"),
            comp("GoodDep", "swiftpm", location="https://github.com/example/GoodDep.git"),
            comp("SomeCarthage", "carthage"),
            comp("somesub", "submodule", classification="first-party-source"),
            comp("Loop", "app-bundle", classification="first-party-binary"),
        ]
        kept, excluded = us.filter_dexcom(comps, include_dexcom=False)
        counts = us.component_counts(kept, excluded)
        self.assertEqual(counts["total_components"], 4)
        self.assertEqual(counts["dexcom_excluded_components"], 1)
        per_type_sum = (
            counts["swiftpm_components"] + counts["carthage_components"]
            + counts["submodule_components"] + counts["release_target_components"]
        )
        self.assertEqual(per_type_sum, counts["total_components"])
        self.assertEqual(counts["swiftpm_components"], 1)

    def test_preflight_ghsa_auth_passes_with_gh_token(self):
        with mock.patch.dict(os.environ, {"GH_TOKEN": "x", "GITHUB_TOKEN": ""}, clear=False):
            us.preflight_ghsa_auth()

    def test_preflight_ghsa_auth_passes_with_github_token(self):
        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        env["GITHUB_TOKEN"] = "x"
        with mock.patch.dict(os.environ, env, clear=True):
            us.preflight_ghsa_auth()

    def test_preflight_ghsa_auth_passes_when_gh_authed(self):
        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(us.subprocess, "run") as m_run:
            m_run.return_value = mock.MagicMock(returncode=0, stdout="logged in", stderr="")
            us.preflight_ghsa_auth()
        m_run.assert_called_once()

    def test_preflight_ghsa_auth_exits_when_unauthed(self):
        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(us.subprocess, "run") as m_run:
            m_run.return_value = mock.MagicMock(returncode=1, stdout="", stderr="not logged in")
            with self.assertRaises(SystemExit):
                us.preflight_ghsa_auth()

    def test_preflight_ghsa_auth_exits_when_gh_missing(self):
        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(us.subprocess, "run", side_effect=FileNotFoundError("gh")):
            with self.assertRaises(SystemExit):
                us.preflight_ghsa_auth()


class TestSupportGroups(unittest.TestCase):
    def _component(self, **overrides):
        defaults = dict(
            name="swift-collections",
            component_type="swiftpm",
            version="1.0.6",
            source="Package.resolved",
            classification="third-party-source",
            download_location="https://github.com/apple/swift-collections.git",
        )
        defaults.update(overrides)
        return us.Component(**defaults)

    def test_firebase_umbrella_component_is_partner(self):
        c = self._component(
            name="FirebaseCrashlytics",
            component_type="carthage-firebase-component",
            version="8.9.0",
            source="Cartfile.resolved",
            download_location="https://github.com/firebase/firebase-ios-sdk",
        )
        self.assertEqual(us.assign_support_group(c), "partner")

    def test_dexcom_sdk_submodule_is_partner_despite_tidepool_org_fork(self):
        c = self._component(
            name="Tidepool/dexcom-icgm-loop-plugin/dexcom-icgm-sdk-ios",
            component_type="submodule",
            classification="first-party-source",
            download_location="https://github.com/tidepool-org/dexcom-icgm-sdk-ios.git",
        )
        self.assertEqual(us.assign_support_group(c), "partner")

    def test_tidepool_org_swiftpm_is_tidepool(self):
        c = self._component(
            name="tidepoolkit",
            download_location="https://github.com/tidepool-org/TidepoolKit",
        )
        self.assertEqual(us.assign_support_group(c), "tidepool")

    def test_tidepool_org_submodule_is_tidepool(self):
        c = self._component(
            name="DIY/OmniBLE",
            component_type="submodule",
            classification="first-party-source",
            download_location="https://github.com/tidepool-org/OmniBLE.git",
        )
        self.assertEqual(us.assign_support_group(c), "tidepool")

    def test_release_target_is_tidepool(self):
        c = self._component(
            name="Loop",
            component_type="app-bundle",
            version="from-build",
            source="Loop.xcscheme",
            classification="first-party-binary",
            download_location="NOASSERTION",
        )
        self.assertEqual(us.assign_support_group(c), "tidepool")

    def test_dexcom_wrapper_plugin_submodule_is_tidepool(self):
        c = self._component(
            name="Tidepool/dexcom-icgm-loop-plugin",
            component_type="submodule",
            classification="first-party-source",
            download_location="https://github.com/tidepool-org/dexcom-icgm-loop-plugin.git",
        )
        self.assertEqual(us.assign_support_group(c), "tidepool")

    def test_community_repos_are_oss(self):
        for loc in (
            "https://github.com/apple/swift-collections.git",
            "https://github.com/LoopKit/ZIPFoundation.git",
            "https://github.com/Quick/Nimble.git",
            "https://github.com/krzyzanowskim/CryptoSwift",
        ):
            c = self._component(download_location=loc)
            self.assertEqual(us.assign_support_group(c), "oss", loc)

    def test_dexcom_partner_components_detected(self):
        sdk = self._component(
            name="Tidepool/dexcom-icgm-loop-plugin/dexcom-icgm-sdk-ios",
            component_type="submodule",
            classification="first-party-source",
            download_location="https://github.com/tidepool-org/dexcom-icgm-sdk-ios.git",
        )
        wrapper = self._component(
            name="Tidepool/dexcom-icgm-loop-plugin",
            component_type="submodule",
            classification="first-party-source",
            download_location="https://github.com/tidepool-org/dexcom-icgm-loop-plugin.git",
        )
        cgm_target = self._component(
            name="DexcomCGMKitPlugin",
            component_type="loopplugin",
            version="from-build",
            source="Loop.xcscheme",
            classification="first-party-binary",
            download_location="NOASSERTION",
        )
        demo_target = self._component(
            name="DexcomG6DemoPlugin",
            component_type="loopplugin",
            version="from-build",
            source="Loop.xcscheme",
            classification="first-party-binary",
            download_location="NOASSERTION",
        )
        for c in (sdk, wrapper, cgm_target, demo_target):
            self.assertTrue(us.is_dexcom_component(c), c.name)

    def test_dexcom_share_client_is_not_dexcom_partner(self):
        c = self._component(
            name="DIY/dexcom-share-client-swift",
            component_type="submodule",
            classification="first-party-source",
            download_location="https://github.com/tidepool-org/dexcom-share-client-swift.git",
        )
        self.assertFalse(us.is_dexcom_component(c))
        self.assertEqual(us.assign_support_group(c), "tidepool")

    def test_filter_dexcom_excludes_by_default(self):
        keep = self._component()
        drop = self._component(
            name="DexcomCGMKitPlugin",
            component_type="loopplugin",
            classification="first-party-binary",
            download_location="NOASSERTION",
        )
        kept, excluded = us.filter_dexcom([keep, drop], include_dexcom=False)
        self.assertEqual([c.name for c in kept], ["swift-collections"])
        self.assertEqual([c.name for c in excluded], ["DexcomCGMKitPlugin"])

    def test_filter_dexcom_keeps_all_when_included(self):
        keep = self._component()
        drop = self._component(
            name="DexcomCGMKitPlugin",
            component_type="loopplugin",
            classification="first-party-binary",
            download_location="NOASSERTION",
        )
        kept, excluded = us.filter_dexcom([keep, drop], include_dexcom=True)
        self.assertEqual(len(kept), 2)
        self.assertEqual(excluded, [])

    def test_main_emits_partitioned_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True, text=True)
            pathlib.Path(td, "Package.resolved").write_text(json.dumps({
                "pins": [
                    {
                        "identity": "tidepoolkit",
                        "location": "https://github.com/tidepool-org/TidepoolKit",
                        "state": {"version": "1.0.0", "revision": "a" * 40},
                    },
                    {
                        "identity": "swift-collections",
                        "location": "https://github.com/apple/swift-collections.git",
                        "state": {"version": "1.0.6", "revision": "b" * 40},
                    },
                ]
            }))
            pathlib.Path(td, "Cartfile.resolved").write_text(
                'binary "https://dl.google.com/dl/firebase/ios/carthage/FirebaseCrashlyticsBinary.json" "8.9.1"\n'
            )
            outd = os.path.join(td, "out")
            argv = [
                "unified_sbom.py", "--source", td, "--output-dir", outd,
                "--no-coverage-check", "--no-lifecycle-check",
            ]
            with mock.patch.object(sys, "argv", argv), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = us.main()
            self.assertEqual(rc, 0)

            for group in ("partner", "oss", "tidepool"):
                path = os.path.join(outd, f"sbom-{group}.spdx.json")
                self.assertTrue(os.path.isfile(path), path)
                with open(path) as f:
                    sbom_common.validate_spdx_23_document(json.load(f), min_packages=1)

            with open(os.path.join(outd, "component-inventory.json")) as f:
                inventory = json.load(f)
            groups = {c["name"]: c["support_group"] for c in inventory}
            self.assertEqual(groups["tidepoolkit"], "tidepool")
            self.assertEqual(groups["swift-collections"], "oss")
            self.assertEqual(groups["FirebaseCrashlytics"], "partner")

            with open(os.path.join(outd, "generation-metadata.json")) as f:
                metadata = json.load(f)
            counts = metadata["counts"]["support_groups"]
            self.assertGreaterEqual(counts["tidepool"], 1)
            self.assertGreaterEqual(counts["oss"], 1)
            self.assertGreaterEqual(counts["partner"], 1)
            self.assertFalse(metadata["dexcom"]["included"])
            self.assertEqual(metadata["dexcom"]["excluded_components"], [])

    def test_main_records_excluded_dexcom_components(self):
        # No git submodules in the fixture, so simulate Dexcom arriving via the
        # release scheme (a build target) and check it is dropped and recorded.
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True, text=True)
            scheme_dir = pathlib.Path(td, "Loop.xcodeproj", "xcshareddata", "xcschemes")
            scheme_dir.mkdir(parents=True)
            scheme = scheme_dir / "Tidepool Loop.xcscheme"
            scheme.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<Scheme><BuildAction><BuildActionEntries>\n'
                '<BuildActionEntry buildForArchiving="YES">\n'
                '<BuildableReference BuildableName="DexcomCGMKitPlugin.loopplugin" BlueprintName="DexcomCGMKitPlugin"/>\n'
                '</BuildActionEntry>\n'
                '<BuildActionEntry buildForArchiving="YES">\n'
                '<BuildableReference BuildableName="Loop.app" BlueprintName="Loop"/>\n'
                '</BuildActionEntry>\n'
                '</BuildActionEntries></BuildAction></Scheme>\n'
            )
            outd = os.path.join(td, "out")
            argv = [
                "unified_sbom.py", "--source", td, "--output-dir", outd,
                "--no-coverage-check", "--no-lifecycle-check",
            ]
            with mock.patch.object(sys, "argv", argv), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = us.main()
            self.assertEqual(rc, 0)
            with open(os.path.join(outd, "component-inventory.json")) as f:
                names = {c["name"] for c in json.load(f)}
            self.assertNotIn("DexcomCGMKitPlugin", names)
            self.assertIn("Loop", names)
            with open(os.path.join(outd, "generation-metadata.json")) as f:
                metadata = json.load(f)
            self.assertEqual(metadata["dexcom"]["excluded_components"], ["DexcomCGMKitPlugin"])

            # Re-run with --include-dexcom: component stays and is grouped tidepool
            # (it is a Tidepool-built wrapper target, not the partner SDK itself).
            outd2 = os.path.join(td, "out2")
            argv2 = argv[:4] + [outd2] + argv[5:] + ["--include-dexcom"]
            with mock.patch.object(sys, "argv", argv2), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = us.main()
            self.assertEqual(rc, 0)
            with open(os.path.join(outd2, "component-inventory.json")) as f:
                inventory = json.load(f)
            groups = {c["name"]: c["support_group"] for c in inventory}
            self.assertEqual(groups["DexcomCGMKitPlugin"], "tidepool")


class TestVulnCoverage(unittest.TestCase):
    def test_build_target_normalizes_swift_purl(self):
        component = us.Component(
            name="CryptoSwift",
            component_type="swiftpm",
            version="1.5.0",
            source="Package.resolved",
            classification="third-party-source",
            download_location="https://github.com/krzyzanowskim/CryptoSwift.git",
            purl="pkg:swift/github.com/krzyzanowskim/CryptoSwift@1.5.0",
        )
        target = vc.build_target(component)
        self.assertEqual(target.package_key, "github.com/krzyzanowskim/CryptoSwift")
        self.assertEqual(target.normalized_version, "1.5.0")
        self.assertEqual(target.coverage_state, "ecosystem_blindspot")

    def test_build_target_commit_pin_indeterminate(self):
        component = us.Component(
            name="ZIPFoundation",
            component_type="swiftpm",
            version="c67b7509",
            source="Package.resolved",
            classification="third-party-source",
            download_location="https://github.com/LoopKit/ZIPFoundation.git",
            purl="pkg:github/LoopKit/ZIPFoundation@c67b7509",
        )
        target = vc.build_target(component)
        self.assertEqual(target.coverage_state, "commit_pinned_indeterminate")
        self.assertEqual(target.revision, "c67b7509")

    def test_analyze_components_marks_matched_advisory(self):
        component = us.Component(
            name="ZIPFoundation",
            component_type="swiftpm",
            version="0.9.17",
            source="Package.resolved",
            classification="third-party-source",
            download_location="https://github.com/weichsel/ZIPFoundation.git",
            purl="pkg:swift/github.com/weichsel/ZIPFoundation@0.9.17",
        )

        class FakeClient:
            def fetch(self, package_key: str, ecosystem: str = "swift"):
                return [
                    {
                        "ghsa_id": "GHSA-c2cc-3569-6jh2",
                        "severity": "high",
                        "summary": "Path traversal",
                        "html_url": "https://github.com/advisories/GHSA-c2cc-3569-6jh2",
                        "vulnerabilities": [
                            {
                                "package": {"name": "github.com/weichsel/ZIPFoundation"},
                                "vulnerable_version_range": "<= 0.9.17",
                                "first_patched_version": "0.9.18",
                            }
                        ],
                    }
                ]

        report = vc.analyze_components([component], ghsa_client=FakeClient(), enable_osv=False)
        self.assertEqual(report["summary"]["matched_advisories"], 1)
        self.assertEqual(report["records"][0]["status"], "matched_advisory")

    def test_osv_events_version_in_first_of_multiple_intervals_is_affected(self):
        events = [
            {"introduced": "1.0.0"},
            {"fixed": "2.0.0"},
            {"introduced": "3.0.0"},
            {"fixed": "4.0.0"},
        ]
        self.assertIs(vc._version_in_osv_events("1.5.0", events), True)

    def test_osv_events_version_between_intervals_is_unaffected(self):
        events = [
            {"introduced": "1.0.0"},
            {"fixed": "2.0.0"},
            {"introduced": "3.0.0"},
            {"fixed": "4.0.0"},
        ]
        self.assertIs(vc._version_in_osv_events("2.5.0", events), False)

    def test_osv_events_version_in_trailing_open_interval_is_affected(self):
        events = [
            {"introduced": "1.0.0"},
            {"fixed": "2.0.0"},
            {"introduced": "3.0.0"},
        ]
        self.assertIs(vc._version_in_osv_events("3.5.0", events), True)

    def test_osv_events_zero_introduced_with_later_interval_keeps_first_range(self):
        events = [
            {"introduced": "0"},
            {"last_affected": "1.5.0"},
            {"introduced": "2.0.0"},
            {"fixed": "2.2.0"},
        ]
        self.assertIs(vc._version_in_osv_events("1.0.0", events), True)

    def test_osv_events_single_interval_semantics_unchanged(self):
        events = [{"introduced": "0"}, {"fixed": "0.9.18"}]
        self.assertIs(vc._version_in_osv_events("0.9.16", events), True)
        self.assertIs(vc._version_in_osv_events("0.9.18", events), False)

    def test_osv_events_unparseable_version_returns_none(self):
        events = [{"introduced": "1.0.0"}, {"fixed": "not-a-version"}]
        self.assertIsNone(vc._version_in_osv_events("1.5.0", events))
        self.assertIsNone(vc._version_in_osv_events("abc", [{"introduced": "0"}]))

    def test_osv_events_limit_excludes_versions_at_or_beyond(self):
        events = [{"introduced": "1.0.0"}, {"limit": "2.0.0"}]
        self.assertIs(vc._version_in_osv_events("1.5.0", events), True)
        self.assertIs(vc._version_in_osv_events("2.5.0", events), False)

    def test_osv_events_consumer_sorts_unsorted_input(self):
        # The OSV spec's evaluation pseudocode sorts events in the CONSUMER;
        # producers are only recommended to sort.
        self.assertIs(
            vc._version_in_osv_events("2.0.0", [{"fixed": "1.5.0"}, {"introduced": "0"}]),
            False,
        )
        events = [
            {"introduced": "0"},
            {"introduced": "2.0.0"},
            {"fixed": "1.0.0"},
            {"fixed": "3.0.0"},
        ]
        self.assertIs(vc._version_in_osv_events("2.5.0", events), True)
        self.assertIs(vc._version_in_osv_events("1.5.0", events), False)

    def test_osv_events_prerelease_precedence(self):
        # SemVer 2.0.0: 1.0.0-beta < 1.0.0; truncating the tag flips results.
        interval = [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]
        self.assertIs(vc._version_in_osv_events("1.0.0-beta", interval), False)
        self.assertIs(vc._version_in_osv_events("2.0.0-rc.1", interval), True)
        # Real-world case (GO-2023-1987): 1.21.0-rc.1 inside [1.21.0-0, 1.21.0-rc.4)
        go_events = [
            {"introduced": "0"}, {"fixed": "1.19.12"},
            {"introduced": "1.20.0-0"}, {"fixed": "1.20.7"},
            {"introduced": "1.21.0-0"}, {"fixed": "1.21.0-rc.4"},
        ]
        self.assertIs(vc._version_in_osv_events("1.21.0-rc.1", go_events), True)
        self.assertIs(vc._version_in_osv_events("1.21.0", go_events), False)

    def test_osv_events_multiple_limits_use_any_semantics(self):
        # Spec: included if version is before ANY limit event.
        events = [{"introduced": "1.7.1"}, {"limit": "2.7.1"}, {"limit": "9.9.9"}]
        self.assertIs(vc._version_in_osv_events("2.7.2", events), True)

    def test_osv_events_limit_star_means_infinity(self):
        events = [{"introduced": "1.0.0"}, {"limit": "*"}]
        self.assertIs(vc._version_in_osv_events("2.0.0", events), True)

    def test_osv_events_empty_introduced_is_indeterminate(self):
        # Only the literal "0" means from-the-beginning; empty/missing values
        # are malformed data, not a match-everything range.
        self.assertIsNone(
            vc._version_in_osv_events("0.5.0", [{"introduced": ""}, {"fixed": "1.0.0"}])
        )

    def test_osv_match_scopes_to_queried_package(self):
        # GHSA-jf85-cpcp-j695 shape: one advisory, two packages with different
        # fix versions. lodash@4.17.13 is fixed; lodash-es is not until .14.
        payload = {
            "affected": [
                {"package": {"name": "lodash", "ecosystem": "npm"},
                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.12"}]}]},
                {"package": {"name": "lodash-es", "ecosystem": "npm"},
                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.14"}]}]},
            ]
        }
        self.assertIs(vc._match_osv_vuln_against_version(payload, "4.17.13", package_key="lodash"), False)
        self.assertIs(vc._match_osv_vuln_against_version(payload, "4.17.13", package_key="lodash-es"), True)
        # No affected entry for the queried package: indeterminate, not clean.
        self.assertIsNone(vc._match_osv_vuln_against_version(payload, "4.17.13", package_key="other-pkg"))

    def test_osv_match_versions_list_extends_ranges(self):
        payload = {
            "affected": [
                {"package": {"name": "p"},
                 "versions": ["2.5.0"],
                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]},
            ]
        }
        self.assertIs(vc._match_osv_vuln_against_version(payload, "2.5.0", package_key="p"), True)

    def test_osv_events_missing_introduced_is_indeterminate(self):
        # The schema requires an introduced event; without one, "unaffected"
        # is the dangerous guess for a security matcher.
        self.assertIsNone(vc._version_in_osv_events("1.0.0", [{"last_affected": "2.0.0"}]))
        self.assertIsNone(vc._version_in_osv_events("1.0.0", [{"fixed": "2.0.0"}]))

    def test_summarize_records_counts_indeterminate_confidence(self):
        records = [
            {"status": "unresolved_indeterminate_advisory_match", "match_confidence": "indeterminate", "coverage_state": "x"},
            {"status": "unresolved_commit_pinned", "match_confidence": "indeterminate", "coverage_state": "x"},
            {"status": "unresolved_lookup_error", "match_confidence": "indeterminate", "coverage_state": "x"},
            {"status": "resolved_no_advisories", "match_confidence": "medium", "coverage_state": "x"},
        ]
        summary = vc.summarize_records(records)
        self.assertEqual(summary["indeterminate"], 3)

    def test_analyze_components_merges_osv_provider(self):
        component = us.Component(
            name="CryptoSwift",
            component_type="swiftpm",
            version="1.5.0",
            source="Package.resolved",
            classification="third-party-source",
            download_location="https://github.com/krzyzanowskim/CryptoSwift",
            purl="pkg:swift/github.com/krzyzanowskim/CryptoSwift@1.5.0",
        )

        class EmptyGhsaClient:
            def fetch(self, package_key: str, ecosystem: str = "swift"):
                return []

        class FakeOsvClient:
            def fetch(self, package_key: str, *, version=None, commit=None, ecosystem="SwiftURL"):
                return [
                    {
                        "id": "OSV-TEST-1",
                        "aliases": ["GHSA-test-1234"],
                        "summary": "Test OSV vuln",
                        "affected": [
                            {
                                "ranges": [
                                    {
                                        "type": "SEMVER",
                                        "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}],
                                    }
                                ]
                            }
                        ],
                    }
                ]

        report = vc.analyze_components(
            [component],
            ghsa_client=EmptyGhsaClient(),
            osv_client=FakeOsvClient(),
            enable_ghsa=True,
            enable_osv=True,
        )
        self.assertEqual(report["summary"]["matched_advisories"], 1)
        self.assertEqual(report["records"][0]["status"], "matched_advisory")
        self.assertEqual(report["records"][0]["potential_matches"][0]["provider"], "osv")


class TestHttpOsvClient(unittest.TestCase):
    """Direct unit tests for HttpOsvClient request shape (OSV oneof contract)."""

    def _mock_response(self, payload):
        m = mock.MagicMock()
        m.read.return_value = json.dumps(payload).encode("utf-8")
        m.__enter__.return_value = m
        m.__exit__.return_value = False
        return m

    def test_version_and_commit_issues_two_queries_and_dedupes(self):
        client = vc.HttpOsvClient(timeout_seconds=5)
        captured_bodies = []

        def fake_urlopen(req, timeout=None):
            captured_bodies.append(json.loads(req.data.decode("utf-8")))
            # Both queries return the same advisory; dedupe should leave 1.
            return self._mock_response({"vulns": [{"id": "OSV-DUP-1", "summary": "x"}]})

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            result = client.fetch(
                "github.com/Alamofire/Alamofire",
                version="5.10.2",
                commit="513364f870f6bfc468f9d2ff0a95caccc10044c5",
            )

        self.assertEqual(len(captured_bodies), 2)
        self.assertIn("version", captured_bodies[0])
        self.assertNotIn("commit", captured_bodies[0])
        self.assertEqual(captured_bodies[0]["version"], "5.10.2")
        self.assertIn("commit", captured_bodies[1])
        self.assertNotIn("version", captured_bodies[1])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["id"], "OSV-DUP-1")

    def test_version_only_issues_one_query(self):
        client = vc.HttpOsvClient(timeout_seconds=5)
        captured_bodies = []

        def fake_urlopen(req, timeout=None):
            captured_bodies.append(json.loads(req.data.decode("utf-8")))
            return self._mock_response({"vulns": []})

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            client.fetch("github.com/x/y", version="1.0.0")

        self.assertEqual(len(captured_bodies), 1)
        self.assertEqual(captured_bodies[0].get("version"), "1.0.0")
        self.assertNotIn("commit", captured_bodies[0])

    def test_commit_only_issues_one_query(self):
        client = vc.HttpOsvClient(timeout_seconds=5)
        captured_bodies = []

        def fake_urlopen(req, timeout=None):
            captured_bodies.append(json.loads(req.data.decode("utf-8")))
            return self._mock_response({"vulns": []})

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            client.fetch("github.com/x/y", commit="abc123")

        self.assertEqual(len(captured_bodies), 1)
        self.assertEqual(captured_bodies[0].get("commit"), "abc123")
        self.assertNotIn("version", captured_bodies[0])

    def test_partial_failure_returns_other_querys_results(self):
        client = vc.HttpOsvClient(timeout_seconds=5)
        call_count = {"n": 0}

        def fake_urlopen(req, timeout=None):
            call_count["n"] += 1
            if call_count["n"] == 1:
                import urllib.error
                raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, None)
            return self._mock_response({"vulns": [{"id": "OSV-OK-1"}]})

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            result = client.fetch("github.com/x/y", version="1.0.0", commit="abc")

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["id"], "OSV-OK-1")

    def test_all_failures_raises(self):
        client = vc.HttpOsvClient(timeout_seconds=5)

        def fake_urlopen(req, timeout=None):
            import urllib.error
            raise urllib.error.HTTPError(req.full_url, 500, "Server Error", {}, None)

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            with self.assertRaises(RuntimeError):
                client.fetch("github.com/x/y", version="1.0.0", commit="abc")


class TestLifecycle(unittest.TestCase):
    NOW = dt.datetime(2026, 5, 22, tzinfo=dt.timezone.utc)

    def _component(self, **overrides):
        defaults = dict(
            name="Alamofire",
            component_type="swiftpm",
            version="5.10.2",
            source="Package.resolved",
            classification="third-party-source",
            download_location="https://github.com/Alamofire/Alamofire",
            purl="pkg:swift/github.com/Alamofire/Alamofire@5.10.2",
        )
        defaults.update(overrides)
        return us.Component(**defaults)

    def test_extract_owner_repo_from_purl(self):
        c = self._component(purl="pkg:github/Alamofire/Alamofire@x", download_location="NOASSERTION")
        self.assertEqual(lc._extract_github_owner_repo(c), "Alamofire/Alamofire")

    def test_extract_owner_repo_from_download_location_when_purl_missing(self):
        c = self._component(purl=None, download_location="https://github.com/Alamofire/Alamofire.git")
        self.assertEqual(lc._extract_github_owner_repo(c), "Alamofire/Alamofire")

    def test_extract_owner_repo_returns_none_for_non_github(self):
        c = self._component(purl=None, download_location="https://gitlab.com/x/y")
        self.assertIsNone(lc._extract_github_owner_repo(c))

    def test_classify_archived_returns_abandoned_without_inventing_eos(self):
        rec = lc.classify(
            repo_meta={"archived": True, "pushed_at": "2024-01-15T00:00:00Z"},
            staleness_days=None, now=self.NOW,
        )
        self.assertEqual(rec.support_level, "abandoned")
        self.assertIsNone(rec.end_of_support_date)
        self.assertEqual(rec.source, "gh_api_archived")

    def test_classify_disabled_returns_abandoned_without_inventing_eos(self):
        rec = lc.classify(
            repo_meta={"disabled": True, "pushed_at": "2024-01-15T00:00:00Z"},
            staleness_days=None, now=self.NOW,
        )
        self.assertEqual(rec.support_level, "abandoned")
        self.assertIsNone(rec.end_of_support_date)
        self.assertEqual(rec.source, "gh_api_disabled")

    def test_classify_strict_recent_push_is_active(self):
        # 30 days before NOW
        recent = (self.NOW - dt.timedelta(days=30)).isoformat()
        rec = lc.classify(repo_meta={"pushed_at": recent}, staleness_days=None, now=self.NOW)
        self.assertEqual(rec.support_level, "actively maintained")
        self.assertIsNone(rec.end_of_support_date)

    def test_classify_strict_old_push_is_unknown(self):
        # 500 days before NOW
        old = (self.NOW - dt.timedelta(days=500)).isoformat()
        rec = lc.classify(repo_meta={"pushed_at": old}, staleness_days=None, now=self.NOW)
        self.assertEqual(rec.support_level, "unknown")
        self.assertEqual(rec.source, "strict_no_inference")

    def test_classify_heuristic_old_push_is_no_longer_maintained(self):
        old = (self.NOW - dt.timedelta(days=500)).isoformat()
        rec = lc.classify(repo_meta={"pushed_at": old}, staleness_days=365, now=self.NOW)
        self.assertEqual(rec.support_level, "no longer maintained")
        self.assertEqual(rec.source, "heuristic_staleness")

    def test_classify_heuristic_recent_within_threshold_is_active(self):
        recent = (self.NOW - dt.timedelta(days=100)).isoformat()
        rec = lc.classify(repo_meta={"pushed_at": recent}, staleness_days=180, now=self.NOW)
        self.assertEqual(rec.support_level, "actively maintained")

    def test_classify_empty_meta_is_unknown(self):
        rec = lc.classify(repo_meta={}, staleness_days=None, now=self.NOW)
        self.assertEqual(rec.support_level, "unknown")
        self.assertEqual(rec.source, "lookup_unavailable")

    def test_classify_comments_are_deterministic_for_a_given_push_date(self):
        # Comments land in SPDX package comments; wall-clock-relative text
        # ("30d ago") rewrites the whole tracked fixture every day and buries
        # real changes in day-counter churn. Only absolute dates are allowed.
        recent = (self.NOW - dt.timedelta(days=30)).isoformat()
        old = (self.NOW - dt.timedelta(days=500)).isoformat()
        for rec in (
            lc.classify(repo_meta={"pushed_at": recent}, staleness_days=None, now=self.NOW),
            lc.classify(repo_meta={"pushed_at": old}, staleness_days=None, now=self.NOW),
            lc.classify(repo_meta={"pushed_at": old}, staleness_days=365, now=self.NOW),
        ):
            self.assertNotRegex(rec.comment, r"\d+d ago",
                                f"relative day count in comment: {rec.comment!r}")

    def test_classify_missing_pushed_at_is_unknown(self):
        rec = lc.classify(repo_meta={"name": "x"}, staleness_days=None, now=self.NOW)
        self.assertEqual(rec.support_level, "unknown")
        self.assertEqual(rec.source, "gh_api_missing_pushed_at")

    def test_firebase_exception_matches_by_purl(self):
        c = self._component(
            name="FirebaseCrashlytics",
            purl="pkg:cocoapods/FirebaseCrashlytics@8.9.0",
            download_location="NOASSERTION",
        )
        exc = lc._exception_for(c)
        self.assertIsNotNone(exc)
        self.assertEqual(exc.support_level, "no longer maintained")
        # Firebase publishes no formal EOS date for SDK lines and the Carthage
        # distribution still exists (experimental); do not fabricate a date.
        self.assertIsNone(exc.end_of_support_date)
        self.assertIn("superseded", exc.comment)

    def test_nanopb_exception_matches(self):
        c = self._component(
            name="nanopb",
            purl="pkg:cocoapods/nanopb@2.30908.0",
            download_location="NOASSERTION",
        )
        exc = lc._exception_for(c)
        self.assertIsNotNone(exc)
        self.assertIn("nanopb", exc.comment)

    def test_no_exception_returns_none(self):
        c = self._component()
        self.assertIsNone(lc._exception_for(c))

    def test_enrich_components_uses_exception_short_circuit(self):
        c_firebase = self._component(
            name="FirebaseCrashlytics",
            purl="pkg:cocoapods/FirebaseCrashlytics@8.9.0",
            download_location="NOASSERTION",
        )

        class FailIfCalled:
            def fetch(self, owner_repo):
                raise AssertionError("should not call gh api for an exception-matched component")

        records = lc.enrich_components([c_firebase], client=FailIfCalled(), now=self.NOW)
        self.assertEqual(records[0]["support_level"], "no longer maintained")
        self.assertIsNone(records[0]["end_of_support_date"])
        self.assertTrue(records[0]["source"].startswith("exception:"))

    def test_enrich_components_handles_no_github_origin(self):
        c = self._component(purl=None, download_location="https://gitlab.com/x/y")

        class EmptyClient:
            def fetch(self, owner_repo):
                return {}

        records = lc.enrich_components([c], client=EmptyClient(), now=self.NOW)
        self.assertEqual(records[0]["support_level"], "unknown")
        self.assertEqual(records[0]["source"], "no_github_origin")

    def test_enrich_components_dedupes_lookups_per_repo(self):
        c1 = self._component()
        c2 = self._component(name="AlamofireSession")  # same repo, different display name

        recent = (self.NOW - dt.timedelta(days=10)).isoformat()
        call_count = {"n": 0}

        class CountingClient:
            def fetch(self, owner_repo):
                call_count["n"] += 1
                return {"pushed_at": recent}

        records = lc.enrich_components([c1, c2], client=CountingClient(), now=self.NOW)
        self.assertEqual(call_count["n"], 1)
        self.assertEqual(records[0]["support_level"], "actively maintained")
        self.assertEqual(records[1]["support_level"], "actively maintained")

    def test_summarize_counts(self):
        records = [
            {"support_level": "actively maintained"},
            {"support_level": "actively maintained"},
            {"support_level": "abandoned"},
            {"support_level": "unknown"},
        ]
        counts = lc.summarize(records)
        self.assertEqual(counts["actively maintained"], 2)
        self.assertEqual(counts["abandoned"], 1)
        self.assertEqual(counts["unknown"], 1)
        self.assertEqual(counts["no longer maintained"], 0)
        self.assertEqual(counts["total"], 4)


class TestIpaSbom(unittest.TestCase):
    def test_kind_from_path(self):
        p = os.path.join("Foo.app", "PlugIns", "X.appex")
        self.assertEqual(ipa.kind_from_path(p), "appex")
        self.assertEqual(ipa.kind_from_path(os.path.join("Frameworks", "Y.framework")), "framework")

    def test_unpack_ipa_single_app(self):
        with tempfile.TemporaryDirectory() as td:
            ipa_path = os.path.join(td, "one.ipa")
            with zipfile.ZipFile(ipa_path, "w") as z:
                z.writestr("Payload/App.app/Info.plist", _MIN_PLIST)
            ext = os.path.join(td, "extract")
            os.makedirs(ext)
            app = ipa.unpack_ipa(ipa_path, ext)
            self.assertTrue(app.endswith(os.path.join("Payload", "App.app")))

    def test_unpack_ipa_rejects_multiple_apps(self):
        with tempfile.TemporaryDirectory() as td:
            ipa_path = os.path.join(td, "two.ipa")
            with zipfile.ZipFile(ipa_path, "w") as z:
                z.writestr("Payload/A.app/Info.plist", _MIN_PLIST)
                z.writestr("Payload/B.app/Info.plist", _MIN_PLIST)
            ext = os.path.join(td, "out")
            os.makedirs(ext)
            with self.assertRaises(SystemExit):
                ipa.unpack_ipa(ipa_path, ext)

    def test_write_binary_sbom_minimal_app(self):
        with tempfile.TemporaryDirectory() as appd, tempfile.TemporaryDirectory() as outd:
            os.makedirs(os.path.join(appd, "Minimal.app"))
            with open(os.path.join(appd, "Minimal.app", "Info.plist"), "wb") as f:
                f.write(_MIN_PLIST)
            with contextlib.redirect_stdout(io.StringIO()):
                ipa.write_binary_sbom(os.path.join(appd, "Minimal.app"), "dir://test", outd)
            out_json = os.path.join(outd, "tidepool-loop-binary-sbom.spdx.json")
            self.assertTrue(os.path.isfile(out_json))
            with open(out_json) as f:
                doc = json.load(f)
            self.assertEqual(doc.get("spdxVersion"), "SPDX-2.3")
            self.assertEqual(len(doc.get("packages", [])), 1)

    def test_malformed_root_plist_aborts_generation(self):
        with tempfile.TemporaryDirectory() as appd, tempfile.TemporaryDirectory() as outd:
            app_path = os.path.join(appd, "Broken.app")
            os.makedirs(app_path)
            with open(os.path.join(app_path, "Info.plist"), "wb") as f:
                f.write(b"not a plist")
            with self.assertRaisesRegex(RuntimeError, "Broken.app"):
                ipa.write_binary_sbom(app_path, "dir://test", outd)

    def test_declared_missing_executable_aborts_generation(self):
        plist = _MIN_PLIST.replace(
            b"<key>CFBundleIdentifier</key>",
            b"<key>CFBundleExecutable</key><string>Missing</string>"
            b"<key>CFBundleIdentifier</key>",
        )
        with tempfile.TemporaryDirectory() as appd, tempfile.TemporaryDirectory() as outd:
            app_path = os.path.join(appd, "Broken.app")
            os.makedirs(app_path)
            with open(os.path.join(app_path, "Info.plist"), "wb") as f:
                f.write(plist)
            with self.assertRaisesRegex(RuntimeError, "Missing"):
                ipa.write_binary_sbom(app_path, "dir://test", outd)

    def test_cli_reports_malformed_plist_without_traceback(self):
        with tempfile.TemporaryDirectory() as appd, tempfile.TemporaryDirectory() as outd:
            app_path = os.path.join(appd, "Broken.app")
            os.makedirs(app_path)
            with open(os.path.join(app_path, "Info.plist"), "wb") as f:
                f.write(b"not a plist")
            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "ipa_sbom.py"),
                 "--app-path", app_path, "--output-dir", outd],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("error:", proc.stderr)
            self.assertIn("Broken.app", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_binary_sbom_namespace_is_unique_valid_uri(self):
        plist = _MIN_PLIST.replace(
            b"<key>CFBundleIdentifier</key>",
            b"<key>CFBundleName</key><string>Minimal App</string><key>CFBundleIdentifier</key>",
        )
        namespaces = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as appd, tempfile.TemporaryDirectory() as outd:
                os.makedirs(os.path.join(appd, "Minimal.app"))
                with open(os.path.join(appd, "Minimal.app", "Info.plist"), "wb") as f:
                    f.write(plist)
                with contextlib.redirect_stdout(io.StringIO()):
                    ipa.write_binary_sbom(os.path.join(appd, "Minimal.app"), "dir://test", outd)
                with open(os.path.join(outd, "tidepool-loop-binary-sbom.spdx.json")) as f:
                    namespaces.append(json.load(f)["documentNamespace"])
        for ns in namespaces:
            self.assertNotIn(" ", ns)
            self.assertRegex(ns, r"^https://[A-Za-z0-9.\-/]+$")
        self.assertNotEqual(namespaces[0], namespaces[1])

    def test_binary_sbom_uses_registered_purl_type(self):
        # 'apple' is not a registered purl type; bundles are pkg:generic.
        with tempfile.TemporaryDirectory() as appd, tempfile.TemporaryDirectory() as outd:
            os.makedirs(os.path.join(appd, "Minimal.app"))
            with open(os.path.join(appd, "Minimal.app", "Info.plist"), "wb") as f:
                f.write(_MIN_PLIST)
            with contextlib.redirect_stdout(io.StringIO()):
                ipa.write_binary_sbom(os.path.join(appd, "Minimal.app"), "dir://test", outd)
            with open(os.path.join(outd, "tidepool-loop-binary-sbom.spdx.json")) as f:
                doc = json.load(f)
            locator = doc["packages"][0]["externalRefs"][0]["referenceLocator"]
            self.assertTrue(locator.startswith("pkg:generic/"), locator)
            self.assertNotIn("pkg:apple", json.dumps(doc))

    def test_malformed_subordinate_plist_aborts_generation(self):
        with tempfile.TemporaryDirectory() as appd, tempfile.TemporaryDirectory() as outd:
            app_path = os.path.join(appd, "Minimal.app")
            framework = os.path.join(app_path, "Frameworks", "Broken.framework")
            os.makedirs(framework)
            with open(os.path.join(app_path, "Info.plist"), "wb") as f:
                f.write(_MIN_PLIST)
            with open(os.path.join(framework, "Info.plist"), "wb") as f:
                f.write(b"not a plist")
            with self.assertRaisesRegex(RuntimeError, "Broken.framework"):
                ipa.write_binary_sbom(app_path, "dir://test", outd)

    def test_binary_sbom_preserves_repeated_physical_bundle_instances(self):
        framework_plist = (
            _MIN_PLIST
            .replace(b"org.example.app", b"org.example.foo")
            .replace(
                b"<key>CFBundleIdentifier</key>",
                b"<key>CFBundleName</key><string>Foo</string>"
                b"<key>CFBundleExecutable</key><string>Foo</string>"
                b"<key>CFBundleIdentifier</key>",
            )
        )
        with tempfile.TemporaryDirectory() as appd, tempfile.TemporaryDirectory() as outd:
            app_path = os.path.join(appd, "Minimal.app")
            os.makedirs(app_path)
            with open(os.path.join(app_path, "Info.plist"), "wb") as f:
                f.write(_MIN_PLIST)
            paths = (
                os.path.join(app_path, "Frameworks", "Foo.framework"),
                os.path.join(app_path, "Watch", "Frameworks", "Foo.framework"),
            )
            for index, framework in enumerate(paths):
                os.makedirs(framework)
                with open(os.path.join(framework, "Info.plist"), "wb") as f:
                    f.write(framework_plist)
                with open(os.path.join(framework, "Foo"), "wb") as f:
                    f.write(f"binary-{index}".encode())

            with contextlib.redirect_stdout(io.StringIO()):
                ipa.write_binary_sbom(app_path, "dir://test", outd)
            with open(os.path.join(outd, "tidepool-loop-binary-sbom.spdx.json")) as f:
                doc = json.load(f)

            foo = [p for p in doc["packages"] if p["name"] == "Foo"]
            self.assertEqual(len(foo), 2)
            self.assertEqual(len({p["SPDXID"] for p in foo}), 2)
            self.assertEqual(len({p["checksums"][0]["checksumValue"] for p in foo}), 2)
            self.assertTrue(any("Frameworks/Foo.framework" in p["comment"] for p in foo))
            self.assertTrue(any("Watch/Frameworks/Foo.framework" in p["comment"] for p in foo))
            with open(os.path.join(outd, "BINARY-INFO.json")) as f:
                binary_info = json.load(f)
            self.assertEqual(binary_info["schema_version"], 1)
            self.assertEqual(binary_info["binary_sbom_sha256"],
                             hashlib.sha256(pathlib.Path(
                                 outd, "tidepool-loop-binary-sbom.spdx.json"
                             ).read_bytes()).hexdigest())
            self.assertEqual(len(binary_info["instances"]), 3)
            self.assertEqual(
                {entry["spdx_id"] for entry in binary_info["instances"]},
                {package["SPDXID"] for package in doc["packages"]},
            )

    @mock.patch("ipa_sbom.shutil.which", return_value="/usr/bin/codesign")
    @mock.patch("ipa_sbom.subprocess.run")
    def test_code_signature_inspection_records_identity(self, run, _which):
        run.side_effect = [
            subprocess.CompletedProcess(["codesign"], 0, stdout="", stderr=""),
            subprocess.CompletedProcess(
                ["codesign"], 0, stdout="",
                stderr=(
                    "Authority=Apple Distribution: Tidepool Project\n"
                    "TeamIdentifier=75U4X84TEG\n"
                    "CDHash=0123456789abcdef\n"
                ),
            ),
        ]
        result = ipa.inspect_code_signature("/tmp/Loop.app")
        self.assertTrue(result["verified"])
        self.assertEqual(result["identity"],
                         "Apple Distribution: Tidepool Project")
        self.assertEqual(result["team_identifier"], "75U4X84TEG")
        self.assertEqual(result["cdhash"], "0123456789abcdef")


class TestEvidenceConsistency(unittest.TestCase):
    """The tracked KVA must agree with the captured advisory ground truth.

    The advisory JSON under advisories/ is fetched from NVD/OSV and committed
    as evidence; the KVA docx cites those numbers. This guards against the
    document drifting from (or contradicting) its cited sources.
    """

    ADVISORY_DIR = os.path.join(ROOT, "advisories", "CVE-2023-39138")
    KVA_PATH = os.path.join(
        ROOT, "KVA-1001 - WIP- Known Vulnerability and SBOM assessment for Loop 2.0.filled.docx"
    )

    def _docx_xml(self) -> str:
        with zipfile.ZipFile(self.KVA_PATH) as zf:
            return zf.read("word/document.xml").decode("utf-8")

    def test_captured_nvd_advisory_present_and_scored(self):
        path = os.path.join(self.ADVISORY_DIR, "nvd.json")
        self.assertTrue(os.path.isfile(path), f"missing captured NVD advisory at {path}")
        with open(path) as f:
            data = json.load(f)
        cve = data["vulnerabilities"][0]["cve"]
        self.assertEqual(cve["id"], "CVE-2023-39138")
        metric = cve["metrics"]["cvssMetricV31"][0]["cvssData"]
        self.assertEqual(metric["baseScore"], 7.8)
        self.assertEqual(metric["vectorString"], "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")

    def test_captured_osv_advisory_fixed_version(self):
        path = os.path.join(self.ADVISORY_DIR, "osv-GHSA-c2cc-3569-6jh2.json")
        self.assertTrue(os.path.isfile(path), f"missing captured OSV advisory at {path}")
        with open(path) as f:
            data = json.load(f)
        self.assertIn("CVE-2023-39138", data.get("aliases", []))
        events = data["affected"][0]["ranges"][0]["events"]
        self.assertIn({"fixed": "0.9.18"}, events)

    def test_kva_docx_matches_captured_advisory(self):
        xml = self._docx_xml()
        self.assertIn("base score 7.8", xml)
        self.assertIn("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", xml)
        self.assertIn("(v0.9.18)", xml)
        self.assertNotIn("base score 7.5", xml)
        self.assertNotIn("base score of 7.5", xml)
        self.assertNotIn("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", xml)
        self.assertNotIn("v0.9.17)", xml)


class TestBundleValidation(unittest.TestCase):
    """The generator must self-validate its evidence bundle before success."""

    def _generate(self, td):
        with open(os.path.join(td, "Package.resolved"), "w") as f:
            json.dump(
                {"pins": [{"identity": "dep-a",
                           "state": {"version": "1.0.0", "revision": "a" * 40},
                           "location": "https://github.com/example/dep-a.git"}],
                 "version": 2},
                f,
            )
        subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True)
        outd = os.path.join(td, "out")
        argv = ["unified_sbom.py", "--source", td, "--output-dir", outd,
                "--no-coverage-check", "--no-lifecycle-check"]
        with mock.patch.object(sys, "argv", argv), \
             contextlib.redirect_stdout(io.StringIO()):
            rc = us.main()
        self.assertEqual(rc, 0)
        return outd

    @staticmethod
    def _sha256(path):
        return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()

    def _attach_binary_provenance(self, outd):
        import validate_bundle

        bundle = pathlib.Path(outd)
        binary_dir = bundle / "binary"
        binary_dir.mkdir()
        binary_path = binary_dir / "tidepool-loop-binary-sbom.spdx.json"
        binary_doc = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "App-binary-sbom",
            "documentNamespace": "https://example.org/binary/app-1",
            "creationInfo": {
                "created": "2026-08-26T00:00:00Z",
                "creators": ["Tool: test"],
            },
            "packages": [{
                "name": "App",
                "SPDXID": "SPDXRef-root",
                "versionInfo": "1.0 (build 1)",
                "filesAnalyzed": False,
                "downloadLocation": "NOASSERTION",
                "supplier": "Organization: Tidepool",
            }],
            "relationships": [{
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relatedSpdxElement": "SPDXRef-root",
                "relationshipType": "DESCRIBES",
            }],
        }
        binary_path.write_text(json.dumps(binary_doc))
        binary_info_path = binary_dir / "BINARY-INFO.json"
        binary_info = {
            "schema_version": 1,
            "ipa_sha256": "1" * 64,
            "application": {
                "name": "App",
                "bundle_id": "org.example.app",
                "version": "1.0",
                "build": "1",
            },
            "code_signature": {
                "verified": True,
                "identity": "Apple Distribution: Example",
                "team_identifier": "TEAM123",
                "cdhash": "a" * 40,
            },
            "binary_sbom_sha256": self._sha256(binary_path),
            "instances": [{"spdx_id": "SPDXRef-root", "relative_path": "."}],
        }
        binary_info_path.write_text(json.dumps(binary_info))

        metadata_path = bundle / "generation-metadata.json"
        metadata = json.loads(metadata_path.read_text())
        metadata["repo_revision"] = "a" * 40
        metadata["binary_sbom_path"] = "binary/tidepool-loop-binary-sbom.spdx.json"
        metadata_path.write_text(json.dumps(metadata))

        binding = {
            "schema_version": 1,
            "ci": {
                "run_identity": "circleci-workflow-123",
                "job_identity": "https://app.circleci.com/pipelines/workflows/123/jobs/456",
            },
            "source": {"commit": metadata["repo_revision"]},
            "expected_application": {
                "name": "App",
                "build": "1",
                "signing_identity": "Apple Distribution: Example",
            },
            "artifacts": {
                "ipa": {"sha256": binary_info["ipa_sha256"]},
                "binary_spdx": {
                    "path": "binary/tidepool-loop-binary-sbom.spdx.json",
                    "sha256": self._sha256(binary_path),
                },
                "binary_info": {
                    "path": "binary/BINARY-INFO.json",
                    "sha256": self._sha256(binary_info_path),
                },
                "manifest_spdx": {
                    "path": "sbom.spdx.json",
                    "sha256": self._sha256(bundle / "sbom.spdx.json"),
                },
                "component_inventory": {
                    "path": "component-inventory.json",
                    "sha256": self._sha256(bundle / "component-inventory.json"),
                },
            },
        }
        (bundle / "provenance-binding.json").write_text(json.dumps(binding))
        self.assertEqual(validate_bundle.validate_bundle(bundle), [])
        return binding

    def test_valid_bundle_has_no_errors(self):
        import validate_bundle
        with tempfile.TemporaryDirectory() as td:
            outd = self._generate(td)
            self.assertEqual(validate_bundle.validate_bundle(pathlib.Path(outd)), [])

    def test_binary_evidence_requires_complete_provenance_inputs(self):
        args = mock.Mock(
            ipa="Loop.ipa",
            app_path="",
            ci_run_identity="",
            ci_job_identity="",
            expected_source_commit="",
            expected_product="",
            expected_build="",
            expected_signing_identity="",
        )
        with mock.patch.dict(os.environ, {}, clear=True), \
             self.assertRaisesRegex(RuntimeError, "ci_run_identity"):
            us.binary_provenance_inputs(args)

    def test_binary_evidence_rejects_ambiguous_ipa_and_app_inputs(self):
        args = mock.Mock(ipa="Loop.ipa", app_path="Loop.app")
        with self.assertRaisesRegex(RuntimeError, "mutually exclusive"):
            us.binary_provenance_inputs(args)

    def test_count_mismatch_is_reported(self):
        import validate_bundle
        with tempfile.TemporaryDirectory() as td:
            outd = self._generate(td)
            meta_path = os.path.join(outd, "generation-metadata.json")
            with open(meta_path) as f:
                meta = json.load(f)
            meta["counts"]["total_components"] += 1
            with open(meta_path, "w") as f:
                json.dump(meta, f)
            errors = validate_bundle.validate_bundle(pathlib.Path(outd))
            self.assertTrue(any("total_components" in e for e in errors), errors)

    def test_invalid_namespace_is_reported(self):
        import validate_bundle
        with tempfile.TemporaryDirectory() as td:
            outd = self._generate(td)
            sbom_path = os.path.join(outd, "sbom.spdx.json")
            with open(sbom_path) as f:
                doc = json.load(f)
            doc["documentNamespace"] = "https://sbom.tidepool.org/spdxdocs/has spaces-abc"
            with open(sbom_path, "w") as f:
                json.dump(doc, f)
            errors = validate_bundle.validate_bundle(pathlib.Path(outd))
            self.assertTrue(any("documentNamespace" in e for e in errors), errors)

    def test_malformed_optional_binary_sbom_is_reported(self):
        import validate_bundle
        with tempfile.TemporaryDirectory() as td:
            outd = self._generate(td)
            binary_dir = pathlib.Path(outd) / "binary"
            binary_dir.mkdir()
            (binary_dir / "tidepool-loop-binary-sbom.spdx.json").write_text("not json")
            metadata_path = pathlib.Path(outd) / "generation-metadata.json"
            metadata = json.loads(metadata_path.read_text())
            metadata["binary_sbom_path"] = "binary/tidepool-loop-binary-sbom.spdx.json"
            metadata_path.write_text(json.dumps(metadata))
            errors = validate_bundle.validate_bundle(pathlib.Path(outd))
            self.assertTrue(any("binary" in e.lower() and "unparseable" in e.lower()
                                for e in errors), errors)

    def test_provenance_binding_rejects_wrong_expected_build(self):
        import validate_bundle
        with tempfile.TemporaryDirectory() as td:
            outd = self._generate(td)
            binding = self._attach_binary_provenance(outd)
            binding["expected_application"]["build"] = "9999"
            pathlib.Path(outd, "provenance-binding.json").write_text(json.dumps(binding))
            errors = validate_bundle.validate_bundle(pathlib.Path(outd))
            self.assertTrue(any("expected build" in e.lower() for e in errors), errors)

    def test_provenance_binding_detects_manifest_tampering(self):
        import validate_bundle
        with tempfile.TemporaryDirectory() as td:
            outd = self._generate(td)
            self._attach_binary_provenance(outd)
            manifest_path = pathlib.Path(outd, "sbom.spdx.json")
            manifest = json.loads(manifest_path.read_text())
            manifest["creationInfo"]["comment"] = "tampered after binding"
            manifest_path.write_text(json.dumps(manifest))
            errors = validate_bundle.validate_bundle(pathlib.Path(outd))
            self.assertTrue(any("manifest_spdx" in e and "SHA-256" in e for e in errors), errors)

    def test_provenance_binding_requires_ci_identity_and_verified_signature(self):
        import validate_bundle
        with tempfile.TemporaryDirectory() as td:
            outd = self._generate(td)
            binding = self._attach_binary_provenance(outd)
            binding["ci"]["job_identity"] = ""
            pathlib.Path(outd, "provenance-binding.json").write_text(json.dumps(binding))
            info_path = pathlib.Path(outd, "binary", "BINARY-INFO.json")
            info = json.loads(info_path.read_text())
            info["code_signature"]["verified"] = False
            info_path.write_text(json.dumps(info))
            errors = validate_bundle.validate_bundle(pathlib.Path(outd))
            self.assertTrue(any("job_identity" in e for e in errors), errors)
            self.assertTrue(any("code signature" in e.lower() for e in errors), errors)

    def test_out_of_scope_swiftpm_source_is_reported(self):
        import validate_bundle
        with tempfile.TemporaryDirectory() as td:
            outd = self._generate(td)
            inv_path = os.path.join(outd, "component-inventory.json")
            with open(inv_path) as f:
                inventory = json.load(f)
            inventory[0]["source"] = "DIY/DIY.xcworkspace/other/Package.resolved"
            with open(inv_path, "w") as f:
                json.dump(inventory, f)
            errors = validate_bundle.validate_bundle(pathlib.Path(outd))
            self.assertTrue(any("swiftpm" in e.lower() and "scope" in e.lower() for e in errors), errors)

    def test_main_fails_when_self_validation_fails(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "Package.resolved"), "w") as f:
                json.dump(
                    {"pins": [{"identity": "dep-a",
                               "state": {"version": "1.0.0", "revision": "a" * 40},
                               "location": "https://github.com/example/dep-a.git"}],
                     "version": 2},
                    f,
                )
            subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True)
            outd = os.path.join(td, "out")
            argv = ["unified_sbom.py", "--source", td, "--output-dir", outd,
                    "--no-coverage-check", "--no-lifecycle-check"]
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(us.validate_bundle, "validate_bundle", return_value=["boom"]), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                rc = us.main()
            self.assertEqual(rc, 4)


class TestCommittedArtifacts(unittest.TestCase):
    """Validate generated evidence: a tracked fixture ALWAYS runs (no skip
    path), and any local (git-ignored) bundles are validated additionally
    when present."""

    FIXTURE_PATH = os.path.join(ROOT, "tests", "fixtures", "build8811", "sbom.spdx.json")
    LOCAL_PATHS = (
        os.path.join(ROOT, "loop_output_build8811", "sbom.spdx.json"),
        os.path.join(ROOT, "8811", "tidepool-loop-manifest-sbom.spdx.json"),
        os.path.join(ROOT, "8811", "tidepool-loop-binary-sbom.spdx.json"),
    )

    def _validate(self, path):
        with open(path) as f:
            doc = json.load(f)
        sbom_common.validate_spdx_23_document(doc, min_packages=2)
        return doc

    def test_tracked_manifest_fixture_validates(self):
        # The fixture is committed; this test must never skip.
        self.assertTrue(
            os.path.isfile(self.FIXTURE_PATH),
            f"tracked fixture missing: {self.FIXTURE_PATH}",
        )
        doc = self._validate(self.FIXTURE_PATH)
        ns = doc["documentNamespace"]
        self.assertNotIn(" ", ns)
        suppliers = {p.get("supplier") for p in doc["packages"][1:]}
        self.assertLessEqual(suppliers, {"Organization: Tidepool", "NOASSERTION"})

    def test_local_evidence_bundles_validate_when_present(self):
        # Local bundles are git-ignored; validate whichever exist. Never
        # skips: with none present it degrades to the tracked fixture.
        found = [p for p in self.LOCAL_PATHS if os.path.isfile(p)]
        for path in found or [self.FIXTURE_PATH]:
            with self.subTest(path=path):
                self._validate(path)


class TestSubmoduleParsingCompleteness(unittest.TestCase):
    """Regression cover for the first-submodule silent-drop defect (D-1).

    `git submodule status` prefixes every line with a status column (' ', '+',
    '-', 'U'). sh() used to .strip() the whole combined stdout, which removed
    the leading space of the FIRST line only, so the anchored regex never
    matched it and that submodule vanished from the SBOM with no error. In
    Build 8811 this dropped Common/LoopKit.
    """

    def _repo_with_submodules(self, td, names):
        def git(args, cwd):
            subprocess.run(["git"] + args, cwd=cwd, check=True, capture_output=True)
        for n in names:
            sub = os.path.join(td, "src_" + n)
            os.makedirs(sub)
            git(["init", "-q"], sub)
            git(["-c", "user.email=t@t", "-c", "user.name=t",
                 "commit", "-q", "--allow-empty", "-m", "x"], sub)
        parent = os.path.join(td, "parent")
        os.makedirs(parent)
        git(["init", "-q"], parent)
        git(["-c", "user.email=t@t", "-c", "user.name=t",
             "commit", "-q", "--allow-empty", "-m", "init"], parent)
        for n in names:
            git(["-c", "protocol.file.allow=always", "submodule", "add", "-q",
                 os.path.join(td, "src_" + n), n], parent)
        git(["-c", "user.email=t@t", "-c", "user.name=t",
             "commit", "-q", "-m", "subs"], parent)
        return pathlib.Path(parent)

    def test_every_submodule_is_parsed_including_the_first(self):
        names = ["aaa_first", "mmm_middle", "zzz_last"]
        with tempfile.TemporaryDirectory() as td:
            root = self._repo_with_submodules(td, names)
            comps = us.parse_submodules(root)
            self.assertEqual(sorted(c.name for c in comps), sorted(names))

    def test_sh_preserves_leading_status_column(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._repo_with_submodules(td, ["aaa_first", "zzz_last"])
            _, out, _ = us.sh(
                ["git", "submodule", "status", "--recursive"], root)
            first = out.splitlines()[0]
            self.assertIn(first[0], " +-U",
                          "first line lost its git status column: %r" % first)

    def test_unparsable_status_line_raises_instead_of_silently_dropping(self):
        # build_submodule_url_map is mocked too: it os.walks the root for
        # .gitmodules, and this unit test must not scan the real filesystem.
        with mock.patch.object(
            us, "sh",
            return_value=(0, " abc123 Common/Fine (abc123)\n<<garbage line>>", "")
        ), mock.patch.object(us, "build_submodule_url_map", return_value={}):
            with self.assertRaises(RuntimeError) as ctx:
                us.parse_submodules(pathlib.Path("."))
            self.assertIn("garbage line", str(ctx.exception))


class TestParserFailClosed(unittest.TestCase):
    """No pipeline parser may silently drop input (the D-1 defect class).

    parse_submodules gained fail-closed semantics with the D-1 fix; these
    tests extend the same invariant to sibling parsers and pin the structured
    failure surface (error: + exit 2, distinct from coverage-miss exit 1).
    """

    def test_submodule_path_with_space_is_parsed(self):
        sha = "a" * 40
        with mock.patch.object(
            us, "sh", return_value=(0, f" {sha} Common/My Kit (v1.0)", "")
        ), mock.patch.object(us, "build_submodule_url_map", return_value={}):
            comps = us.parse_submodules(pathlib.Path("/nonexistent"))
        self.assertEqual([c.name for c in comps], ["Common/My Kit"])

    def test_main_exits_2_when_a_parser_aborts(self):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True)
            outd = os.path.join(td, "out")
            argv = ["unified_sbom.py", "--source", td, "--output-dir", outd,
                    "--no-coverage-check", "--no-lifecycle-check"]
            stderr = io.StringIO()
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(us, "parse_submodules",
                                   side_effect=RuntimeError("boom-status-line")), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(stderr):
                rc = us.main()
            self.assertEqual(rc, 2)
            self.assertIn("error:", stderr.getvalue())
            self.assertIn("boom-status-line", stderr.getvalue())

    def test_malformed_swiftpm_lockfile_raises(self):
        with tempfile.TemporaryDirectory() as td:
            pathlib.Path(td, "Package.resolved").write_text("{this is not json")
            with self.assertRaises(RuntimeError) as ctx:
                us.parse_swiftpm(pathlib.Path(td), include_test_deps=False)
            self.assertIn("Package.resolved", str(ctx.exception))

    def test_unrecognized_swiftpm_schema_raises(self):
        with tempfile.TemporaryDirectory() as td:
            pathlib.Path(td, "Package.resolved").write_text(
                json.dumps({"version": 99, "entries": []})
            )
            with self.assertRaises(RuntimeError) as ctx:
                us.parse_swiftpm(pathlib.Path(td), include_test_deps=False)
            self.assertIn("Package.resolved", str(ctx.exception))

    def _carthage_root(self, td, text):
        pathlib.Path(td, "Cartfile.resolved").write_text(text)
        return pathlib.Path(td)

    def test_carthage_git_directive_is_a_component(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(
                td, 'git "https://example.com/repos/mylib.git" "abc1234"\n')
            comps = us.parse_carthage(root)
        self.assertEqual(len(comps), 1)
        self.assertEqual(comps[0].name, "mylib")
        self.assertEqual(comps[0].version, "abc1234")
        self.assertEqual(comps[0].component_type, "carthage")

    def test_carthage_unknown_binary_spec_is_a_component(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(
                td, 'binary "https://example.com/specs/MyBinary.json" "1.2.3"\n')
            comps = us.parse_carthage(root)
        self.assertEqual(len(comps), 1)
        self.assertEqual(comps[0].name, "MyBinary")
        self.assertEqual(comps[0].version, "1.2.3")

    def test_carthage_firebase_umbrella_unknown_version_raises(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(
                td,
                'binary "https://dl.google.com/dl/firebase/ios/carthage/'
                'FirebaseCrashlyticsBinary.json" "9.9.9"\n')
            with self.assertRaises(RuntimeError) as ctx:
                us.parse_carthage(root)
            self.assertIn("9.9.9", str(ctx.exception))

    def test_carthage_unrecognized_line_raises(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(
                td, 'github "org/fine" "1.0.0"\ncarthage "wat"\n')
            with self.assertRaises(RuntimeError) as ctx:
                us.parse_carthage(root)
            self.assertIn("wat", str(ctx.exception))

    def test_carthage_blank_and_comment_lines_are_fine(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(
                td, '# resolved by carthage\n\ngithub "org/fine" "1.0.0"\n')
            comps = us.parse_carthage(root)
        self.assertEqual([c.name for c in comps], ["fine"])

    def test_malformed_swiftpm_json_shapes_raise_runtime_error(self):
        # json.loads can return non-dicts; every shape must surface as the
        # structured RuntimeError, never an AttributeError/TypeError traceback.
        for content in ("[]", "null", '"pins"', '{"pins": ["foo"]}'):
            with tempfile.TemporaryDirectory() as td:
                pathlib.Path(td, "Package.resolved").write_text(content)
                with self.assertRaises(RuntimeError, msg=repr(content)) as ctx:
                    us.parse_swiftpm(pathlib.Path(td), include_test_deps=False)
                self.assertIn("Package.resolved", str(ctx.exception))

    def test_malformed_xcscheme_raises_runtime_error(self):
        with tempfile.TemporaryDirectory() as td:
            scheme = pathlib.Path(td, "Tidepool Loop.xcscheme")
            scheme.write_text("<Scheme><Unclosed")
            with self.assertRaises(RuntimeError) as ctx:
                us.parse_release_targets(pathlib.Path(td), scheme)
            self.assertIn("xcscheme", str(ctx.exception))

    def test_carthage_versionless_directive_raises(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(td, 'github "org/x"\n')
            with self.assertRaises(RuntimeError) as ctx:
                us.parse_carthage(root)
            self.assertIn("org/x", str(ctx.exception))

    def test_carthage_trailing_comment_is_accepted(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(
                td, 'github "org/repo" "1.0" # pinned by security review\n')
            comps = us.parse_carthage(root)
        self.assertEqual([(c.name, c.version) for c in comps], [("repo", "1.0")])

    def test_carthage_scp_git_url_is_normalized(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(
                td, 'git "git@github.com:tidepool-org/Foo.git" "abc1234"\n')
            comps = us.parse_carthage(root)
        self.assertEqual(comps[0].download_location,
                         "https://github.com/tidepool-org/Foo.git")

    def test_carthage_non_url_binary_spec_gets_noassertion_location(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(td, 'binary "MyFramework.json" "1.0"\n')
            comps = us.parse_carthage(root)
        self.assertEqual(comps[0].download_location, "NOASSERTION")

    def test_carthage_both_firebase_umbrella_lines_dedupe(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._carthage_root(
                td,
                'binary "https://dl.google.com/dl/firebase/ios/carthage/'
                'FirebaseAnalyticsBinary.json" "8.9.1"\n'
                'binary "https://dl.google.com/dl/firebase/ios/carthage/'
                'FirebaseCrashlyticsBinary.json" "8.9.1"\n')
            comps = us.parse_carthage(root)
        firebase = [c for c in comps if c.component_type == "carthage-firebase-component"]
        self.assertEqual(len(firebase), len(us.FIREBASE_UMBRELLA_MAPS["8.9.1"]))
        self.assertEqual(len(firebase), len({c.name for c in firebase}))


class TestSubmoduleWitness(unittest.TestCase):
    """validate_bundle must cross-check the raw `git submodule status` lines
    (an independent witness stored in generation-metadata.json) against the
    emitted submodule components — the check that would have caught D-1."""

    SHA = "b" * 40

    def _meta(self, lines, excluded=()):
        return {"submodule_status": list(lines),
                "dexcom": {"included": False,
                           "excluded_components": list(excluded)}}

    def _inv(self, names):
        return [{"name": n, "component_type": "submodule"} for n in names]

    def test_unaccounted_raw_line_is_reported(self):
        import validate_bundle
        errors = validate_bundle.check_submodule_witness(
            self._meta([f" {self.SHA} Common/LoopKit (023736e)"]), self._inv([]))
        self.assertTrue(any("Common/LoopKit" in e for e in errors), errors)

    def test_matching_component_satisfies_witness(self):
        import validate_bundle
        errors = validate_bundle.check_submodule_witness(
            self._meta([f" {self.SHA} Common/LoopKit (023736e)"]),
            self._inv(["Common/LoopKit"]))
        self.assertEqual(errors, [])

    def test_recorded_exclusion_satisfies_witness(self):
        import validate_bundle
        errors = validate_bundle.check_submodule_witness(
            self._meta([f"-{self.SHA} Tidepool/dexcom-icgm-loop-plugin"],
                       excluded=["Tidepool/dexcom-icgm-loop-plugin"]),
            self._inv([]))
        self.assertEqual(errors, [])

    def test_inventory_submodule_missing_from_raw_is_reported(self):
        import validate_bundle
        errors = validate_bundle.check_submodule_witness(
            self._meta([]), self._inv(["Ghost/Submodule"]))
        self.assertTrue(any("Ghost/Submodule" in e for e in errors), errors)

    def test_space_in_path_witnessed(self):
        import validate_bundle
        errors = validate_bundle.check_submodule_witness(
            self._meta([f" {self.SHA} Common/My Kit (v1.0)"]),
            self._inv(["Common/My Kit"]))
        self.assertEqual(errors, [])

    def test_malformed_raw_line_is_reported(self):
        import validate_bundle
        errors = validate_bundle.check_submodule_witness(
            self._meta(["fatal: not a git repository"]), self._inv([]))
        self.assertTrue(any("status line" in e for e in errors), errors)

    def test_sha256_object_format_ids_are_witnessed(self):
        import validate_bundle
        sha256 = "c" * 64
        errors = validate_bundle.check_submodule_witness(
            self._meta([f" {sha256} Common/LoopKit (023736e)"]),
            self._inv(["Common/LoopKit"]))
        self.assertEqual(errors, [])

    def test_witness_grammar_matches_parser_grammar(self):
        # The witness must derive the same path the parser derives for every
        # line the parser accepts — two grammars for one defense means
        # contradictory errors on a self-consistent bundle.
        import validate_bundle
        sha = "d" * 40
        line = f" {sha} Vendor/Foo (old) Kit (v1.0)"
        with mock.patch.object(us, "sh", return_value=(0, line, "")), \
             mock.patch.object(us, "build_submodule_url_map", return_value={}):
            comps = us.parse_submodules(pathlib.Path("/nonexistent"))
        errors = validate_bundle.check_submodule_witness(
            self._meta([line]), self._inv([c.name for c in comps]))
        self.assertEqual(errors, [])

    def test_witness_runs_inside_validate_bundle(self):
        import validate_bundle
        with tempfile.TemporaryDirectory() as td:
            outd = TestBundleValidation._generate(TestBundleValidation(
                "test_valid_bundle_has_no_errors"), td)
            meta_path = os.path.join(outd, "generation-metadata.json")
            with open(meta_path) as f:
                meta = json.load(f)
            meta["submodule_status"] = [f" {'c' * 40} Ghost/Sub (v1)"]
            with open(meta_path, "w") as f:
                json.dump(meta, f)
            errors = validate_bundle.validate_bundle(pathlib.Path(outd))
            self.assertTrue(any("Ghost/Sub" in e for e in errors), errors)


class TestTrackedFixtureCompleteness(unittest.TestCase):
    """Pin the Build 8811 fixture's completeness invariant. A regenerated or
    hand-edited fixture that loses a component must fail the suite (the D-1
    regression shipped exactly because nothing pinned this)."""

    FIXTURE = os.path.join(ROOT, "tests", "fixtures", "build8811", "sbom.spdx.json")
    EXPECTED_PACKAGES = 79  # 1 root + 78 components
    RECOVERED = "Common/LoopKit"
    RECOVERED_VERSION = "023736e"

    def test_fixture_pins_component_set(self):
        with open(self.FIXTURE) as f:
            doc = json.load(f)
        packages = doc["packages"]
        self.assertEqual(len(packages), self.EXPECTED_PACKAGES)
        loopkit = [p for p in packages if p["name"] == self.RECOVERED]
        self.assertEqual(len(loopkit), 1,
                         f"{self.RECOVERED} missing from tracked fixture")
        self.assertEqual(loopkit[0].get("versionInfo"), self.RECOVERED_VERSION)


if __name__ == "__main__":
    unittest.main()
