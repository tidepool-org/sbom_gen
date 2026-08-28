#!/usr/bin/env python3
"""Unified standalone SBOM generator for Loop-adjacent projects.

Default output contract (always):
  - sbom.spdx.json
  - component-inventory.json
  - generation-metadata.json
  - summary.txt

Optional binary artifact:
  - binary/tidepool-loop-binary-sbom.spdx.json (when --ipa/--app-path provided)
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import platform
import re
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass, replace
from typing import Dict, List, Optional, Sequence, Tuple

import lifecycle
import validate_bundle
import sbom_common
import vuln_coverage

VERSION = "1.0"

TEST_ONLY_SWIFTPM = {"cucumberswift", "cucumberswiftexpressions", "loopuitestingkit"}

# Support-group partition (per Apex partner discussion):
#   partner  - vendor-provided maintenance/support exists (Dexcom iCGM SDK, Crashlytics/Firebase)
#   tidepool - Tidepool-developed/shipped; support & maintenance entirely on Tidepool
#   oss      - community open source; no vendor support, ultimately on Tidepool
SUPPORT_GROUP_PARTNER = "partner"
SUPPORT_GROUP_TIDEPOOL = "tidepool"
SUPPORT_GROUP_OSS = "oss"

# "dexcom-icgm-sdk" matches only the partner SDK; the tidepool-org wrapper plugin
# (dexcom-icgm-loop-plugin) and DIY dexcom-share-client-swift are Tidepool/community code.
DEXCOM_PARTNER_SDK_MARKER = "dexcom-icgm-sdk"
# Exclusion scope is broader than the SDK: the wrapper submodule and the Dexcom
# build targets only exist to ship the partner SDK, so they leave with it.
DEXCOM_EXCLUSION_MARKER = "dexcom-icgm"
DEXCOM_EXCLUSION_TARGET_NAMES = {"DexcomCGMKitPlugin", "DexcomG6DemoPlugin"}

FIREBASE_UMBRELLA_MAPS = {
    "8.9.1": [
        ("FirebaseCrashlytics", "8.9.0", "pkg:cocoapods/FirebaseCrashlytics@8.9.0"),
        ("FirebaseCore", "8.9.1", "pkg:cocoapods/FirebaseCore@8.9.1"),
        ("FirebaseAnalytics", "8.9.1", "pkg:cocoapods/FirebaseAnalytics@8.9.1"),
        ("FirebaseInstallations", "8.9.0", "pkg:cocoapods/FirebaseInstallations@8.9.0"),
        ("FirebaseCoreDiagnostics", "8.9.0", "pkg:cocoapods/FirebaseCoreDiagnostics@8.9.0"),
        ("GoogleAppMeasurement", "8.9.1", "pkg:cocoapods/GoogleAppMeasurement@8.9.1"),
        ("GoogleUtilities", "7.6.x", "pkg:cocoapods/GoogleUtilities"),
        ("GoogleDataTransport", "9.1.x", "pkg:cocoapods/GoogleDataTransport"),
        ("nanopb", "2.30908.0", "pkg:cocoapods/nanopb@2.30908.0"),
        ("PromisesObjC", "1.2.x", "pkg:cocoapods/PromisesObjC"),
    ],
}


@dataclass(frozen=True)
class Component:
    name: str
    component_type: str
    version: str
    source: str
    classification: str
    download_location: str = "NOASSERTION"
    purl: Optional[str] = None
    comment: Optional[str] = None
    checksum_sha256: Optional[str] = None
    support_level: Optional[str] = None
    end_of_support_date: Optional[str] = None
    lifecycle_comment: Optional[str] = None
    lifecycle_source: Optional[str] = None
    support_group: Optional[str] = None


def sh(cmd: Sequence[str], cwd: pathlib.Path) -> Tuple[int, str, str]:
    """Run *cmd* and return (returncode, stdout, stderr).

    stdout is rstripped of newlines ONLY. A full .strip() would eat the leading
    status column that `git submodule status` puts on its first line (the
    combined output starts with a space for an in-sync submodule), which
    silently dropped the first submodule from every SBOM.
    """
    try:
        p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)
        return p.returncode, p.stdout.rstrip("\n"), p.stderr.strip()
    except FileNotFoundError as exc:
        return 127, "", str(exc)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def spdx_id(prefix: str, content: str) -> str:
    h = hashlib.sha256(content.encode("utf-8")).hexdigest()[:10]
    safe = re.sub(r"[^A-Za-z0-9.-]+", "-", prefix).strip("-")[:64]
    return f"SPDXRef-{safe}-{h}"


def uri_slug(text: str) -> str:
    """Collapse arbitrary display names into a URI-path-safe slug."""
    slug = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9.-]+", "-", text.lower())).strip("-")
    return slug or "unnamed"


def normalize_repo(url: str) -> str:
    return (url or "").replace("git@github.com:", "").replace("https://github.com/", "").replace(".git", "")


def normalize_git_url(raw: str) -> str:
    raw = (raw or "").strip()
    if raw.startswith("git@") and ":" in raw:
        host_part, repo_part = raw.split(":", 1)
        host = host_part.split("@", 1)[1]
        return f"https://{host}/{repo_part}"
    if raw.startswith("ssh://git@"):
        return "https://" + raw.split("ssh://git@", 1)[1]
    return raw


def git_ref_to_purl(url: str, version: str) -> Optional[str]:
    normalized = normalize_git_url(url).rstrip("/")
    m = re.match(r"^https://github\.com/([^/]+/[^/]+?)(?:\.git)?$", normalized)
    if not m:
        return None
    return f"pkg:github/{m.group(1)}@{version}"


def should_exclude_swiftpm_identity(identity: str, include_test_deps: bool) -> bool:
    return (not include_test_deps) and (identity or "").lower() in TEST_ONLY_SWIFTPM


def assign_support_group(c: Component) -> str:
    haystack = f"{c.name} {c.download_location or ''}".lower()
    if c.component_type == "carthage-firebase-component":
        return SUPPORT_GROUP_PARTNER
    if DEXCOM_PARTNER_SDK_MARKER in haystack:
        return SUPPORT_GROUP_PARTNER
    if "github.com/tidepool-org/" in (c.download_location or "").lower():
        return SUPPORT_GROUP_TIDEPOOL
    if c.classification == "first-party-binary":
        return SUPPORT_GROUP_TIDEPOOL
    return SUPPORT_GROUP_OSS


def is_dexcom_component(c: Component) -> bool:
    haystack = f"{c.name} {c.download_location or ''}".lower()
    return DEXCOM_EXCLUSION_MARKER in haystack or c.name in DEXCOM_EXCLUSION_TARGET_NAMES


def filter_dexcom(components: Sequence[Component], include_dexcom: bool) -> Tuple[List[Component], List[Component]]:
    if include_dexcom:
        return list(components), []
    kept = [c for c in components if not is_dexcom_component(c)]
    excluded = [c for c in components if is_dexcom_component(c)]
    return kept, excluded


def component_counts(
    components: Sequence[Component], dexcom_excluded: Sequence[Component]
) -> Dict[str, int]:
    """Per-type counts over the FINAL component set, so they always sum to the
    total (earlier versions counted pre-filter lists and could disagree)."""
    swiftpm = sum(1 for c in components if c.component_type == "swiftpm")
    carthage = sum(1 for c in components if c.component_type.startswith("carthage"))
    submodule = sum(1 for c in components if c.component_type == "submodule")
    return {
        "total_components": len(components),
        "swiftpm_components": swiftpm,
        "carthage_components": carthage,
        "submodule_components": submodule,
        "release_target_components": len(components) - swiftpm - carthage - submodule,
        "dexcom_excluded_components": len(dexcom_excluded),
    }


def discover_files(root: pathlib.Path, filename: str) -> List[pathlib.Path]:
    out: List[pathlib.Path] = []
    for dirpath, _dirs, files in os.walk(root):
        if "/.git/" in dirpath or dirpath.endswith("/.git"):
            continue
        if filename in files:
            out.append(pathlib.Path(dirpath) / filename)
    return sorted(out)


def build_submodule_url_map(root: pathlib.Path) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for gm in discover_files(root, ".gitmodules"):
        gm_dir = gm.parent
        gm_rel = os.path.relpath(gm_dir, root)
        prefix = "" if gm_rel == "." else gm_rel
        try:
            text = gm.read_text()
        except OSError:
            continue
        for body in re.findall(r'\[submodule\s+"[^"]*"\]([^\[]*)', text):
            pm = re.search(r"path\s*=\s*(\S+)", body)
            um = re.search(r"url\s*=\s*(\S+)", body)
            if pm and um:
                full = os.path.join(prefix, pm.group(1)) if prefix else pm.group(1)
                result[full] = um.group(1)
    return result


def parse_submodules(root: pathlib.Path) -> List[Component]:
    code, out, err = sh(["git", "submodule", "status", "--recursive"], root)
    if code != 0:
        raise RuntimeError(f"git submodule status failed: {err or out or '(no output)'}")
    url_map = build_submodule_url_map(root)
    comps: List[Component] = []
    unparsed: List[str] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        # Path is (.+?) not (\S+): submodule paths may legally contain spaces
        # and git does not quote them in `submodule status` output. The
        # trailing "(describe)" group stays anchored at end-of-line.
        m = re.match(r"^([ +\-U])([0-9a-f]+)\s+(.+?)(?:\s+\((.*)\))?\s*$", line)
        if not m:
            # Never skip silently: an unrecognised status line means a component
            # would vanish from the SBOM with no trace in any artifact.
            unparsed.append(line)
            continue
        sha, path, desc = m.group(2), m.group(3), m.group(4) or ""
        url = normalize_git_url(url_map.get(path, ""))
        comps.append(
            Component(
                name=path,
                component_type="submodule",
                version=desc or sha,
                source="git submodule status --recursive",
                classification="first-party-source",
                download_location=url or "NOASSERTION",
                purl=git_ref_to_purl(url, sha) if url else None,
                comment="Pinned recursive submodule discovered from checkout.",
            )
        )
    if unparsed:
        raise RuntimeError(
            "git submodule status produced line(s) this parser does not understand; "
            "refusing to emit an SBOM that would silently omit them:\n  "
            + "\n  ".join(repr(u) for u in unparsed)
        )
    return sorted(comps, key=lambda c: (c.name, c.version))


def parse_swiftpm(
    root: pathlib.Path,
    include_test_deps: bool,
    lockfiles: Optional[Sequence[pathlib.Path]] = None,
) -> List[Component]:
    """Parse SwiftPM lockfiles into components.

    By default every Package.resolved under *root* is parsed (full-checkout
    inventory). Pass *lockfiles* to restrict parsing to the authoritative
    resolution set — e.g. only the integrating workspace's lockfile for a
    production audit. Explicit lockfiles that do not exist raise
    FileNotFoundError rather than silently widening or shrinking scope.
    """
    if lockfiles is not None:
        missing = [str(p) for p in lockfiles if not pathlib.Path(p).is_file()]
        if missing:
            raise FileNotFoundError(
                "explicit SwiftPM lockfile(s) not found: " + ", ".join(missing)
            )
        # Resolve both sides before the containment check: symlinked spellings
        # (macOS /tmp -> /private/tmp) must not crash, and lexical '..' paths
        # must not smuggle out-of-tree lockfiles into the SBOM.
        root = root.resolve()
        locks, outside = [], []
        for p in lockfiles:
            rp = pathlib.Path(p).resolve()
            try:
                rp.relative_to(root)
            except ValueError:
                outside.append(str(p))
                continue
            locks.append(rp)
        if outside:
            raise ValueError(
                f"explicit SwiftPM lockfile(s) outside the source root {root}: "
                + ", ".join(outside)
            )
    else:
        locks = discover_files(root, "Package.resolved")
    comps: Dict[Tuple[str, str, str], Component] = {}
    for lock in locks:
        try:
            data = json.loads(lock.read_text())
        except Exception as exc:
            # Never skip silently: an unreadable lockfile would drop that
            # entire resolution set from the SBOM with no trace.
            raise RuntimeError(f"unreadable SwiftPM Package.resolved at {lock}: {exc}")
        if not isinstance(data, dict):
            raise RuntimeError(
                f"unrecognized SwiftPM Package.resolved schema at {lock}: "
                f"top-level JSON is {type(data).__name__}, expected an object"
            )
        if "pins" in data:
            pins = data.get("pins") or []
        elif "object" in data:
            pins = (data.get("object") or {}).get("pins") or []
        else:
            raise RuntimeError(
                f"unrecognized SwiftPM Package.resolved schema at {lock} "
                f"(version={data.get('version')!r}): no pin container found"
            )
        if not isinstance(pins, list) or any(not isinstance(p, dict) for p in pins):
            raise RuntimeError(
                f"unrecognized SwiftPM Package.resolved schema at {lock}: "
                "pin entries are not objects"
            )
        for pin in pins:
            identity = pin.get("identity") or pin.get("package") or "unknown"
            if should_exclude_swiftpm_identity(identity, include_test_deps):
                continue
            state = pin.get("state", {})
            version = state.get("version") or state.get("revision") or state.get("branch") or "unknown"
            revision = state.get("revision")
            detail = f"{version} ({revision})" if revision and revision != version else version
            location = normalize_git_url(pin.get("location") or pin.get("repositoryURL") or "NOASSERTION")
            purl = git_ref_to_purl(location, revision or version) if (revision or version) else None
            key = (identity.lower(), detail, str(lock.relative_to(root)))
            comps[key] = Component(
                name=identity,
                component_type="swiftpm",
                version=detail,
                source=str(lock.relative_to(root)),
                classification="third-party-source",
                download_location=location,
                purl=purl,
            )
    return sorted(comps.values(), key=lambda c: (c.name.lower(), c.version))


FIREBASE_UMBRELLA_JSONS = {"FirebaseAnalyticsBinary.json", "FirebaseCrashlyticsBinary.json"}


def parse_carthage(root: pathlib.Path) -> List[Component]:
    """Parse every Cartfile.resolved directive into components.

    Fail-closed like parse_submodules: every non-blank, non-comment line must
    be a directive this parser understands (github/git/binary), or the run
    aborts — a silently skipped line is a component missing from the SBOM.
    """
    comps: Dict[Tuple[str, str, str], Component] = {}
    for lock in discover_files(root, "Cartfile.resolved"):
        rel = str(lock.relative_to(root))
        for raw in lock.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r'(github|git|binary)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*(?:#.*)?$', line)
            if not m:
                raise RuntimeError(
                    f"Cartfile.resolved line this parser does not understand in {lock}; "
                    f"refusing to emit an SBOM that would silently omit it: {raw!r}"
                )
            directive, ref, ver = m.group(1), m.group(2), m.group(3)
            if not ver:
                # A resolved file without a pin is not resolved; an @unknown
                # purl would silently defeat every downstream advisory match.
                raise RuntimeError(
                    f"Cartfile.resolved directive without a pinned version in {lock}: "
                    f"{ref!r} — refusing to emit an unmatchable component"
                )
            if directive == "github":
                key = (ref.lower(), ver, rel)
                comps[key] = Component(
                    name=ref.split("/")[-1],
                    component_type="carthage",
                    version=ver,
                    source=rel,
                    classification="third-party-source",
                    download_location=f"https://github.com/{ref}.git",
                    purl=f"pkg:github/{ref}@{ver}",
                )
            elif directive == "git":
                url = normalize_git_url(ref)
                name = url.rstrip("/").rsplit("/", 1)[-1]
                name = name[:-4] if name.endswith(".git") else name
                key = (url.lower(), ver, rel)
                comps[key] = Component(
                    name=name,
                    component_type="carthage",
                    version=ver,
                    source=rel,
                    classification="third-party-source",
                    download_location=url,
                    purl=git_ref_to_purl(url, ver),
                    comment="Carthage git dependency.",
                )
            else:  # binary
                spec = ref.rsplit("/", 1)[-1]
                if spec in FIREBASE_UMBRELLA_JSONS:
                    if ver not in FIREBASE_UMBRELLA_MAPS:
                        raise RuntimeError(
                            f"Firebase umbrella {spec} pinned at {ver!r} in {lock} has no "
                            "entry in FIREBASE_UMBRELLA_MAPS; refusing to emit an SBOM "
                            "with unexpanded umbrella components — update the map"
                        )
                    for comp_name, comp_ver, purl in FIREBASE_UMBRELLA_MAPS[ver]:
                        key = (comp_name.lower(), comp_ver, f"{rel}:firebase-map")
                        comps[key] = Component(
                            name=comp_name,
                            component_type="carthage-firebase-component",
                            version=comp_ver,
                            source=rel,
                            classification="third-party-source",
                            download_location="https://github.com/firebase/firebase-ios-sdk",
                            purl=purl,
                            comment=f"Mapped from Firebase umbrella {ver}.",
                        )
                else:
                    name = spec[:-5] if spec.endswith(".json") else spec
                    key = (ref.lower(), ver, rel)
                    comps[key] = Component(
                        name=name,
                        component_type="carthage",
                        version=ver,
                        source=rel,
                        classification="third-party-source",
                        # A bare filename is not a valid SPDX downloadLocation.
                        download_location=ref if "://" in ref else "NOASSERTION",
                        comment="Carthage binary dependency spec.",
                    )
    return sorted(comps.values(), key=lambda c: (c.name.lower(), c.version))


def find_release_scheme(root: pathlib.Path, explicit: str) -> Optional[pathlib.Path]:
    if explicit:
        p = (root / explicit).resolve() if not os.path.isabs(explicit) else pathlib.Path(explicit)
        return p if p.exists() else None
    candidates = list(root.rglob("Tidepool Loop.xcscheme"))
    return sorted(candidates)[0] if candidates else None


def parse_release_targets(root: pathlib.Path, scheme_path: Optional[pathlib.Path]) -> List[Component]:
    if not scheme_path or not scheme_path.exists():
        return []
    import xml.etree.ElementTree as ET
    head = scheme_path.read_text(errors="ignore")[:4096]
    if "<!DOCTYPE" in head or "<!ENTITY" in head:
        # Repo-controlled XML: refuse DTDs outright (XXE / entity-expansion
        # vectors) instead of trusting parser defaults. Xcode never emits them.
        raise RuntimeError(f"xcscheme at {scheme_path} declares a DTD/entity; refusing to parse")
    try:
        tree = ET.parse(scheme_path)
    except ET.ParseError as exc:
        # ParseError subclasses SyntaxError, which the fail-closed except
        # tuple in main() would not catch — convert at the source.
        raise RuntimeError(f"unparseable xcscheme at {scheme_path}: {exc}")
    xml_root = tree.getroot()
    comps: Dict[Tuple[str, str], Component] = {}
    for entry in xml_root.findall(".//BuildActionEntry"):
        if entry.attrib.get("buildForArchiving") != "YES":
            continue
        ref = entry.find("./BuildableReference")
        if ref is None:
            continue
        buildable_name = ref.attrib.get("BuildableName")
        if not buildable_name:
            continue
        blueprint = ref.attrib.get("BlueprintName", buildable_name)
        ext = pathlib.Path(buildable_name).suffix.lower()
        ctype = "release-output"
        if ext == ".app":
            ctype = "app-bundle"
        elif ext == ".framework":
            ctype = "framework"
        elif ext == ".loopplugin":
            ctype = "loopplugin"
        elif ext in {".appex", ".xctest"}:
            ctype = "test-or-extension"
        key = (blueprint, ctype)
        comps[key] = Component(
            name=blueprint,
            component_type=ctype,
            version="from-build",
            source=str(scheme_path.relative_to(root)),
            classification="first-party-binary",
            comment=f"Declared archivable target product {buildable_name}.",
        )
    return sorted(comps.values(), key=lambda c: (c.component_type, c.name))


def build_spdx(
    root: pathlib.Path,
    namespace_base: str,
    project_name: str,
    components: List[Component],
    variant: str = "",
) -> Dict[str, object]:
    code, head_sha, _ = sh(["git", "rev-parse", "HEAD"], root)
    revision = head_sha if code == 0 else "unknown"
    variant_slug = f"-{variant}" if variant else ""
    doc_name = f"{uri_slug(project_name)}{variant_slug}-manifest-sbom"
    # SPDX 2.3 requires the namespace to be a valid URI that is unique per
    # document instance; the revision keeps it traceable, the random suffix
    # keeps reruns at the same commit from colliding.
    namespace = f"{namespace_base.rstrip('/')}/{doc_name}-{revision[:12]}-{uuid.uuid4().hex[:8]}"

    root_id = spdx_id(project_name, f"{project_name}-{revision}")
    root_pkg = {
        "name": project_name,
        "SPDXID": root_id,
        "versionInfo": revision,
        "supplier": "Organization: Tidepool",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseDeclared": "NOASSERTION",
        "primaryPackagePurpose": "APPLICATION",
    }
    packages = [root_pkg]
    rels = [{"spdxElementId": "SPDXRef-DOCUMENT", "relatedSpdxElement": root_id, "relationshipType": "DESCRIBES"}]

    for c in components:
        cid = spdx_id(c.component_type, f"{c.name}:{c.version}:{c.source}")
        description = f"{c.component_type} | {c.classification}"
        if c.support_group:
            description += f" | support-group:{c.support_group}"
        # Only Tidepool-supported components are supplied by Tidepool; claiming
        # Tidepool as supplier for third-party packages misstates provenance.
        supplier = (
            "Organization: Tidepool"
            if c.support_group == SUPPORT_GROUP_TIDEPOOL
            else "NOASSERTION"
        )
        pkg = {
            "name": c.name,
            "SPDXID": cid,
            "versionInfo": c.version,
            "supplier": supplier,
            "downloadLocation": c.download_location or "NOASSERTION",
            "filesAnalyzed": False,
            "licenseDeclared": "NOASSERTION",
            "description": description,
            "summary": f"Discovered from {c.source}",
        }
        if c.purl:
            pkg["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.purl}]
        comment_parts: List[str] = []
        if c.support_level:
            comment_parts.append(f"support_level: {c.support_level}")
        if c.lifecycle_source:
            comment_parts.append(f"lifecycle_source: {c.lifecycle_source}")
        if c.lifecycle_comment:
            comment_parts.append(c.lifecycle_comment)
        if c.comment:
            comment_parts.append(c.comment)
        if comment_parts:
            pkg["comment"] = "\n".join(comment_parts)
        if c.end_of_support_date:
            pkg["validUntilDate"] = f"{c.end_of_support_date}T00:00:00Z"
        if c.checksum_sha256:
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": c.checksum_sha256}]
        packages.append(pkg)
        rels.append({"spdxElementId": root_id, "relatedSpdxElement": cid, "relationshipType": "DEPENDS_ON"})

    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": doc_name,
        "documentNamespace": namespace,
        "creationInfo": {
            "creators": [f"Tool: unified_sbom.py-v{VERSION}", "Organization: Tidepool"],
            "created": utc_now(),
        },
        "documentComment": "Unified manifest SBOM with evidence bundle for Loop-adjacent projects.",
        "packages": packages,
        "relationships": rels,
    }
    sbom_common.validate_spdx_23_document(doc, min_packages=1)
    return doc


def binary_provenance_inputs(args: argparse.Namespace) -> Optional[Dict[str, str]]:
    """Resolve required audit provenance for an optional signed IPA."""
    if not getattr(args, "ipa", "") and not getattr(args, "app_path", ""):
        return None
    if getattr(args, "ipa", "") and getattr(args, "app_path", ""):
        raise RuntimeError("--ipa and --app-path are mutually exclusive")
    if getattr(args, "app_path", "") and not getattr(args, "ipa", ""):
        raise RuntimeError(
            "fail-closed binary evidence requires --ipa so the artifact SHA-256 "
            "can be bound; use ipa_sbom.py --app-path only for local diagnostics"
        )
    values = {
        "ci_run_identity": (
            getattr(args, "ci_run_identity", "")
            or os.environ.get("CIRCLE_WORKFLOW_ID", "")
            or os.environ.get("CIRCLE_PIPELINE_ID", "")
        ),
        "ci_job_identity": (
            getattr(args, "ci_job_identity", "")
            or os.environ.get("CIRCLE_BUILD_URL", "")
            or os.environ.get("CIRCLE_JOB", "")
        ),
        "expected_source_commit": (
            getattr(args, "expected_source_commit", "")
            or os.environ.get("CIRCLE_SHA1", "")
        ),
        "expected_product": getattr(args, "expected_product", ""),
        "expected_build": getattr(args, "expected_build", ""),
        "expected_signing_identity": getattr(args, "expected_signing_identity", ""),
    }
    missing = [key for key, value in values.items() if not str(value).strip()]
    if missing:
        raise RuntimeError(
            "binary evidence requires complete provenance inputs: "
            + ", ".join(missing)
        )
    values = {key: str(value).strip() for key, value in values.items()}
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", values["expected_source_commit"]):
        raise RuntimeError(
            "expected_source_commit must be a full 40-64 character git object id"
        )
    values["expected_source_commit"] = values["expected_source_commit"].lower()
    return values


def _file_sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_provenance_binding(
    output_dir: pathlib.Path,
    metadata: Dict[str, object],
    provenance: Dict[str, str],
) -> pathlib.Path:
    """Bind CI/source claims and the binary/manifest evidence by SHA-256."""
    repo_revision = str(metadata.get("repo_revision") or "").lower()
    if provenance["expected_source_commit"] != repo_revision:
        raise RuntimeError(
            f"expected source commit {provenance['expected_source_commit']!r} does not "
            f"match analyzed checkout {repo_revision!r}"
        )
    binary_path = output_dir / "binary" / "tidepool-loop-binary-sbom.spdx.json"
    binary_info_path = output_dir / "binary" / "BINARY-INFO.json"
    try:
        binary_info = json.loads(binary_info_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"cannot load binary provenance metadata: {exc}") from exc
    if not isinstance(binary_info, dict):
        raise RuntimeError("binary/BINARY-INFO.json must be a JSON object")
    binding = {
        "schema_version": 1,
        "ci": {
            "run_identity": provenance["ci_run_identity"],
            "job_identity": provenance["ci_job_identity"],
        },
        "source": {"commit": repo_revision},
        "expected_application": {
            "name": provenance["expected_product"],
            "build": provenance["expected_build"],
            "signing_identity": provenance["expected_signing_identity"],
        },
        "artifacts": {
            "ipa": {"sha256": binary_info.get("ipa_sha256")},
            "binary_spdx": {
                "path": "binary/tidepool-loop-binary-sbom.spdx.json",
                "sha256": _file_sha256(binary_path),
            },
            "binary_info": {
                "path": "binary/BINARY-INFO.json",
                "sha256": _file_sha256(binary_info_path),
            },
            "manifest_spdx": {
                "path": "sbom.spdx.json",
                "sha256": _file_sha256(output_dir / "sbom.spdx.json"),
            },
            "component_inventory": {
                "path": "component-inventory.json",
                "sha256": _file_sha256(output_dir / "component-inventory.json"),
            },
        },
    }
    binding_path = output_dir / "provenance-binding.json"
    binding_path.write_text(json.dumps(binding, indent=2) + "\n")
    return binding_path


def run_optional_binary(root: pathlib.Path, output_dir: pathlib.Path, ipa: str, app_path: str) -> Optional[str]:
    if not ipa and not app_path:
        return None
    import ipa_sbom
    binary_out = output_dir / "binary"
    if ipa:
        ipa_abs = str((root / ipa).resolve()) if not os.path.isabs(ipa) else ipa
        subprocess.run(
            ["python3", str(pathlib.Path(ipa_sbom.__file__).resolve()), "--ipa", ipa_abs, "--output-dir", str(binary_out)],
            check=True,
        )
    else:
        app_abs = str((root / app_path).resolve()) if not os.path.isabs(app_path) else app_path
        subprocess.run(
            ["python3", str(pathlib.Path(ipa_sbom.__file__).resolve()), "--app-path", app_abs, "--output-dir", str(binary_out)],
            check=True,
        )
    return "binary/tidepool-loop-binary-sbom.spdx.json"


def _print_interactive_miss_preview(misses: Sequence[Dict[str, object]], max_items: int = 10) -> None:
    print(f"Coverage misses requiring follow-up: {len(misses)}")
    for idx, miss in enumerate(misses[:max_items], start=1):
        advisory_ids = [
            str(m.get("advisory_id"))
            for m in miss.get("potential_matches", [])
            if isinstance(m, dict) and m.get("advisory_id")
        ]
        advisory_display = ", ".join(sorted(set(advisory_ids))) if advisory_ids else "none"
        print(
            f"  {idx}. {miss.get('name')} ({miss.get('component_type')}) "
            f"- {miss.get('status')} - advisories: {advisory_display}"
        )
    if len(misses) > max_items:
        print(f"  ... and {len(misses) - max_items} more (see coverage-misses.json).")


def preflight_ghsa_auth() -> None:
    # OSV's Swift ecosystem coverage is sparse-to-absent; GHSA carries the
    # load-bearing advisory data. Running without auth silently degrades to
    # ~zero coverage, a worse failure mode than crashing fast.
    if os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"):
        return
    try:
        proc = subprocess.run(
            ["gh", "auth", "status"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if proc.returncode == 0:
            return
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    raise SystemExit(
        "GHSA preflight failed: `gh` is not authenticated and no GH_TOKEN/GITHUB_TOKEN is set.\n"
        "GHSA carries the load-bearing advisory data for this pipeline; OSV's Swift ecosystem\n"
        "coverage is sparse, so running without auth yields silent near-zero coverage.\n"
        "Fix one of:\n"
        "  - run `gh auth login` (interactive)\n"
        "  - export GH_TOKEN=<token>   (or GITHUB_TOKEN)\n"
        "Or pass `--no-coverage-check` to skip vulnerability lookups entirely."
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Unified standalone SBOM generator for Loop-adjacent projects.")
    ap.add_argument("--source", default=".", help="Project root checkout path (default: current directory)")
    ap.add_argument("--output-dir", default="./artifacts/latest", help="Evidence output directory")
    ap.add_argument("--namespace-base", default="https://sbom.tidepool.org/spdxdocs", help="SPDX namespace base URI")
    ap.add_argument("--project-name", default="", help="Root package name override (default: basename of source)")
    ap.add_argument("--scheme-path", default="", help="Optional xcscheme path (relative to --source)")
    ap.add_argument("--include-test-deps", action="store_true", default=False, help="Include test-only SwiftPM deps")
    ap.add_argument(
        "--swiftpm-lockfile",
        dest="swiftpm_lockfiles",
        action="append",
        default=None,
        metavar="RELPATH",
        help="Restrict SwiftPM parsing to this Package.resolved (relative to --source; repeatable). "
             "Default: recursively discover every lockfile in the checkout.",
    )
    ap.add_argument(
        "--include-dexcom",
        action="store_true",
        default=False,
        help="Include Dexcom partner components (excluded by default; no Apex partner launches with Dexcom)",
    )
    ap.add_argument(
        "--allow-empty",
        action="store_true",
        default=False,
        help="Permit an SBOM with zero discovered components (default: fail, since an empty "
             "result usually means the analyzer does not match the target ecosystem)",
    )
    ap.add_argument("--ipa", default="", help="Optional .ipa path for binary SBOM")
    ap.add_argument("--app-path", default="",
                    help="Local diagnostic input is not accepted for a bound audit bundle; use ipa_sbom.py directly")
    ap.add_argument("--ci-run-identity", default="",
                    help="CircleCI workflow/pipeline identity for signed IPA provenance")
    ap.add_argument("--ci-job-identity", default="",
                    help="CircleCI job URL or identity for signed IPA provenance")
    ap.add_argument("--expected-source-commit", default="",
                    help="Full source commit expected to match the analyzed checkout")
    ap.add_argument("--expected-product", default="",
                    help="Expected CFBundleName in the signed IPA")
    ap.add_argument("--expected-build", default="",
                    help="Expected CFBundleVersion in the signed IPA")
    ap.add_argument("--expected-signing-identity", default="",
                    help="Exact first Authority value expected from codesign")
    ap.add_argument("--coverage-check", dest="coverage_check", action="store_true", help="Enable GHSA + OSV coverage analysis")
    ap.add_argument("--no-coverage-check", dest="coverage_check", action="store_false", help="Disable GHSA + OSV coverage analysis")
    ap.set_defaults(coverage_check=True)
    ap.add_argument(
        "--interactive-miss-review",
        action="store_true",
        default=False,
        help="Interactively review unresolved coverage misses at end of run (TTY only)",
    )
    ap.add_argument(
        "--fail-on-coverage-miss",
        action="store_true",
        default=False,
        help="Exit non-zero when unresolved coverage misses remain",
    )
    ap.add_argument(
        "--lifecycle-check",
        dest="lifecycle_check",
        action="store_true",
        help="Enable per-component lifecycle/EOL enrichment via gh api repos",
    )
    ap.add_argument(
        "--no-lifecycle-check",
        dest="lifecycle_check",
        action="store_false",
        help="Disable lifecycle/EOL enrichment",
    )
    ap.set_defaults(lifecycle_check=True)
    ap.add_argument(
        "--lifecycle-staleness-days",
        type=int,
        default=None,
        help="Opt into heuristic: classify repos pushed >N days ago as 'no longer maintained'. "
             "Default off (strict mode reports 'unknown' instead of inferring).",
    )
    args = ap.parse_args()

    try:
        provenance_inputs = binary_provenance_inputs(args)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 5

    if args.coverage_check:
        preflight_ghsa_auth()

    src = pathlib.Path(args.source).expanduser().resolve()
    if not src.is_dir():
        print(f"error: source is not a directory: {src}", file=sys.stderr)
        return 2
    if not (src / ".git").exists():
        print(f"error: source is not a git checkout: {src}", file=sys.stderr)
        return 2
    out = pathlib.Path(args.output_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    name = args.project_name or src.name

    # Resolve up front so every later relative_to(src) sees the same spelling
    # parse_swiftpm validates (src itself is already resolved above).
    explicit_locks = (
        [(src / p).resolve() for p in args.swiftpm_lockfiles] if args.swiftpm_lockfiles else None
    )
    # Fail-closed parsers raise RuntimeError on any input they cannot fully
    # account for; surface that as the structured error convention (exit 2)
    # rather than a bare traceback, and distinctly from coverage-miss exit 1.
    try:
        swiftpm = parse_swiftpm(
            src, include_test_deps=args.include_test_deps, lockfiles=explicit_locks
        )
        carthage = parse_carthage(src)
        submodules = parse_submodules(src)
        scheme = find_release_scheme(src, args.scheme_path)
        release_targets = parse_release_targets(src, scheme)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    all_components = sorted(swiftpm + carthage + submodules + release_targets, key=lambda c: (c.component_type, c.name.lower(), c.version))
    all_components, dexcom_excluded = filter_dexcom(all_components, include_dexcom=args.include_dexcom)
    all_components = [replace(c, support_group=assign_support_group(c)) for c in all_components]

    if not all_components and not args.allow_empty:
        if dexcom_excluded:
            reason = (
                f"every discovered component ({len(dexcom_excluded)}) was removed by the "
                "default Dexcom exclusion; pass --include-dexcom to keep them"
            )
        else:
            reason = (
                "this usually means the analyzer does not match the target ecosystem "
                "(this generator understands SwiftPM/Carthage/xcworkspace checkouts)"
            )
        print(
            f"error: no components in the SBOM — {reason}. "
            "Pass --allow-empty to emit a root-only SBOM anyway.",
            file=sys.stderr,
        )
        return 3

    lifecycle_summary: Dict[str, int] = {}
    if args.lifecycle_check:
        lifecycle_records = lifecycle.enrich_components(
            all_components, staleness_days=args.lifecycle_staleness_days,
        )
        all_components = [
            replace(
                c,
                support_level=rec.get("support_level"),
                end_of_support_date=rec.get("end_of_support_date"),
                lifecycle_comment=rec.get("comment"),
                lifecycle_source=rec.get("source"),
            )
            for c, rec in zip(all_components, lifecycle_records)
        ]
        lifecycle_summary = lifecycle.summarize(lifecycle_records)
        (out / "lifecycle-summary.json").write_text(
            json.dumps({"counts": lifecycle_summary, "records": lifecycle_records}, indent=2) + "\n"
        )

    spdx = build_spdx(src, args.namespace_base, name, all_components)
    spdx_path = out / "sbom.spdx.json"
    spdx_path.write_text(json.dumps(spdx, indent=2) + "\n")

    support_group_counts: Dict[str, int] = {}
    support_group_paths: Dict[str, str] = {}
    for group in (SUPPORT_GROUP_PARTNER, SUPPORT_GROUP_OSS, SUPPORT_GROUP_TIDEPOOL):
        members = [c for c in all_components if c.support_group == group]
        support_group_counts[group] = len(members)
        group_doc = build_spdx(src, args.namespace_base, name, members, variant=group)
        group_path = out / f"sbom-{group}.spdx.json"
        group_path.write_text(json.dumps(group_doc, indent=2) + "\n")
        support_group_paths[group] = str(group_path)

    (out / "component-inventory.json").write_text(json.dumps([asdict(c) for c in all_components], indent=2) + "\n")
    coverage_path = out / "vulnerability-coverage.json"
    misses_path = out / "coverage-misses.json"
    misses_md_path = out / "coverage-misses.md"
    if args.coverage_check:
        coverage_report = vuln_coverage.analyze_components(all_components, enable_lookup=True, ecosystem="swift")
    else:
        coverage_report = {
            "records": [],
            "summary": {
                "total_analyzed": 0,
                "matched_advisories": 0,
                "unresolved": 0,
                "indeterminate": 0,
                "swift_or_github_blindspot_components": 0,
                "lookup_errors": 0,
                "resolved": 0,
                "coverage_check_disabled": 1,
            },
        }
    coverage_records = coverage_report.get("records", [])
    coverage_misses = vuln_coverage.extract_misses(coverage_records)
    coverage_path.write_text(json.dumps(coverage_report, indent=2) + "\n")
    misses_path.write_text(json.dumps(coverage_misses, indent=2) + "\n")

    write_miss_md = True
    if coverage_misses and args.interactive_miss_review and sys.stdin.isatty():
        _print_interactive_miss_preview(coverage_misses)
        response = input("Write/update coverage-misses.md with triage checklist? [Y/n]: ").strip().lower()
        write_miss_md = response in {"", "y", "yes"}
    if write_miss_md:
        misses_md_path.write_text(vuln_coverage.render_misses_markdown(coverage_misses) + "\n")

    code_sha, head_sha, _ = sh(["git", "rev-parse", "HEAD"], src)
    code_sm, sm_status, sm_err = sh(["git", "submodule", "status", "--recursive"], src)
    code_xc, xcode_out, xcode_err = sh(["xcodebuild", "-version"], src)
    try:
        binary_path = run_optional_binary(src, out, args.ipa, args.app_path)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"error: binary SBOM generation failed: {exc}", file=sys.stderr)
        return 4

    metadata = {
        "generated_at_utc": utc_now(),
        "generator": f"unified_sbom.py-v{VERSION}",
        "source_root": str(src),
        "repo_revision": head_sha if code_sha == 0 else "unknown",
        "swiftpm_scope": "explicit" if explicit_locks else "recursive",
        "swiftpm_lockfiles": (
            [str(p.relative_to(src)) for p in explicit_locks]
            if explicit_locks
            else [str(p.relative_to(src)) for p in discover_files(src, "Package.resolved")]
        ),
        "swiftpm_lockfiles_discovered": [str(p.relative_to(src)) for p in discover_files(src, "Package.resolved")],
        "carthage_lockfiles": [str(p.relative_to(src)) for p in discover_files(src, "Cartfile.resolved")],
        "release_scheme": str(scheme.relative_to(src)) if scheme else None,
        "binary_sbom_path": binary_path,
        "submodule_status": sm_status.splitlines() if code_sm == 0 else [sm_err],
        "tool_versions": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "xcodebuild": xcode_out if code_xc == 0 else xcode_err,
        },
        "counts": {
            **component_counts(all_components, dexcom_excluded),
            "support_groups": support_group_counts,
        },
        "dexcom": {
            "included": bool(args.include_dexcom),
            "excluded_components": sorted(c.name for c in dexcom_excluded),
        },
        "support_group_sbom_paths": support_group_paths,
        "coverage": {
            "enabled": bool(args.coverage_check),
            "summary": coverage_report.get("summary", {}),
            "unresolved_misses": len(coverage_misses),
            "coverage_report_path": str(coverage_path),
            "coverage_misses_path": str(misses_path),
            "coverage_misses_markdown_path": str(misses_md_path) if write_miss_md else None,
        },
        "lifecycle": {
            "enabled": bool(args.lifecycle_check),
            "staleness_days": args.lifecycle_staleness_days,
            "counts": lifecycle_summary,
            "summary_path": str(out / "lifecycle-summary.json") if args.lifecycle_check else None,
        },
    }
    (out / "generation-metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")

    if binary_path:
        try:
            write_provenance_binding(out, metadata, provenance_inputs or {})
        except RuntimeError as exc:
            print(f"error: binary provenance binding: {exc}", file=sys.stderr)
            return 4

    # Lifecycle self-check: a run only succeeds if its own bundle is
    # internally consistent (counts sum, scope holds, SPDX semantics clean).
    validation_errors = validate_bundle.validate_bundle(out)
    if validation_errors:
        for err in validation_errors:
            print(f"error: bundle self-validation: {err}", file=sys.stderr)
        return 4

    summary = [
        "Unified SBOM generation summary",
        f"- Generated: {metadata['generated_at_utc']}",
        f"- Source root: {src}",
        f"- Output directory: {out}",
        f"- Project name: {name}",
        f"- Repository revision: {metadata['repo_revision']}",
        f"- Component count: {metadata['counts']['total_components']}",
        f"- SPDX file: {spdx_path}",
        f"- Support groups: partner={support_group_counts[SUPPORT_GROUP_PARTNER]} "
        f"oss={support_group_counts[SUPPORT_GROUP_OSS]} "
        f"tidepool={support_group_counts[SUPPORT_GROUP_TIDEPOOL]}",
        f"- Per-group SPDX files: {', '.join(support_group_paths.values())}",
        f"- Dexcom components: "
        + ("included (--include-dexcom)" if args.include_dexcom
           else f"excluded ({len(dexcom_excluded)}: {', '.join(sorted(c.name for c in dexcom_excluded)) or 'none found'})"),
        f"- Inventory file: {out / 'component-inventory.json'}",
        f"- Metadata file: {out / 'generation-metadata.json'}",
        "- Bundle self-validation: PASS",
    ]
    if args.coverage_check:
        coverage_summary = metadata["coverage"]["summary"]
        summary.extend(
            [
                f"- Coverage report: {coverage_path}",
                f"- Coverage misses file: {misses_path}",
                f"- Coverage unresolved misses: {metadata['coverage']['unresolved_misses']}",
                f"- Coverage matched advisories: {coverage_summary.get('matched_advisories', 0)}",
            ]
        )
        if metadata["coverage"]["coverage_misses_markdown_path"]:
            summary.append(f"- Coverage triage markdown: {misses_md_path}")
    else:
        summary.append("- Coverage check: disabled (--no-coverage-check)")
    if args.lifecycle_check:
        lc = metadata["lifecycle"]["counts"]
        mode = f"heuristic (staleness>={args.lifecycle_staleness_days}d)" if args.lifecycle_staleness_days else "strict"
        summary.append(f"- Lifecycle: {mode} | active={lc.get('actively maintained', 0)} "
                       f"no-longer={lc.get('no longer maintained', 0)} "
                       f"abandoned={lc.get('abandoned', 0)} "
                       f"unknown={lc.get('unknown', 0)}")
        summary.append(f"- Lifecycle summary: {out / 'lifecycle-summary.json'}")
    else:
        summary.append("- Lifecycle check: disabled (--no-lifecycle-check)")
    if binary_path:
        summary.append(f"- Binary SBOM: {binary_path}")
    (out / "summary.txt").write_text("\n".join(summary) + "\n")
    print("\n".join(summary))
    if args.fail_on_coverage_miss and coverage_misses:
        print(
            f"error: unresolved coverage misses remain ({len(coverage_misses)}); "
            "failing due to --fail-on-coverage-miss",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
