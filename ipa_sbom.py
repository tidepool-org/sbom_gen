#!/usr/bin/env python3
"""Binary-derived SBOM for an iOS .ipa.

Walks Info.plist files under the unpacked .app bundle and emits SPDX 2.3 JSON.
Bridges the gap that syft/cdxgen/etc have for iOS — those tools have no
cataloger for Mach-O frameworks or appexes.

Pair with tidepool_loop_sbom.py to cross-check manifest-claimed vs binary-shipped
components. Diff between the two is the supply-chain integrity check.
"""
import argparse
import datetime
import hashlib
import json
import os
import plistlib
import re
import sys
import tempfile
import uuid
import zipfile

import sbom_common

VERSION = "1.0"


def _uri_slug(text):
    """Collapse arbitrary plist-derived text into a URI-path-safe slug."""
    slug = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9.-]+", "-", str(text).lower())).strip("-")
    return slug or "unnamed"


def spdx_id(prefix, content):
    h = hashlib.sha256(content.encode()).hexdigest()[:10]
    safe = "".join(c if c.isalnum() else "-" for c in prefix)[:64]
    return f"SPDXRef-{safe}-{h}"


def find_info_plists(app_path):
    """Yield Info.plist paths for frameworks, appexes, plugins, and resource bundles inside the .app."""
    for dirpath, _dirs, files in os.walk(app_path):
        if "Info.plist" not in files:
            continue
        # Only catalog known iOS bundle types; skip arbitrary subfolder Info.plists
        leaf = os.path.basename(dirpath)
        if leaf.endswith((".framework", ".appex", ".bundle", ".app")):
            yield os.path.join(dirpath, "Info.plist")


def read_plist(path):
    try:
        with open(path, "rb") as f:
            return plistlib.load(f)
    except (OSError, ValueError, TypeError):
        return {}


def unpack_ipa(ipa_path, dest_dir):
    """Extract .ipa into dest_dir, return path to the .app under Payload/."""
    with zipfile.ZipFile(ipa_path) as z:
        z.extractall(dest_dir)
    payload = os.path.join(dest_dir, "Payload")
    if not os.path.isdir(payload):
        sys.exit(f"No Payload/ dir found inside {ipa_path}")
    apps = sorted(d for d in os.listdir(payload) if d.endswith(".app"))
    if not apps:
        sys.exit(f"No .app found inside {payload}")
    if len(apps) > 1:
        sys.exit(
            f"Multiple .app bundles in Payload (ambiguous): {apps!r}. "
            "Unpack manually and pass --app-path to the desired .app."
        )
    return os.path.join(payload, apps[0])


def kind_from_path(rel_path):
    for seg in reversed(rel_path.split(os.sep)):
        if seg.endswith(".framework"):
            return "framework"
        if seg.endswith(".appex"):
            return "appex"
        if seg.endswith(".bundle"):
            return "bundle"
        if seg.endswith(".app"):
            return "app"
    return "unknown"


def make_package(name, version, build, bundle_id, kind, rel_path):
    label = f"{kind}-{name}"
    pid = spdx_id(label, f"{bundle_id}-{version}-{build}")
    version_info = f"{version} (build {build})" if build and build != version else version
    purl = f"pkg:generic/{bundle_id}@{version}" if bundle_id else f"pkg:generic/{name}@{version}"
    return pid, {
        "name": name,
        "SPDXID": pid,
        "versionInfo": version_info,
        "filesAnalyzed": False,
        "downloadLocation": "NOASSERTION",
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": purl,
        }],
        "comment": f"{kind} parsed from {rel_path}",
    }


def write_binary_sbom(app_path, source_label, out_dir):
    """Emit SPDX JSON + BUILD-INFO for a single .app tree."""
    os.makedirs(out_dir, exist_ok=True)

    root_info = os.path.join(app_path, "Info.plist")
    if not os.path.isfile(root_info):
        sys.exit(f"Missing root Info.plist (not a .app bundle?): {root_info!r}")

    # Root .app
    root_plist = read_plist(root_info)
    app_name = root_plist.get("CFBundleName") or root_plist.get("CFBundleDisplayName") or os.path.basename(app_path)
    app_version = root_plist.get("CFBundleShortVersionString") or "unknown"
    app_build = root_plist.get("CFBundleVersion") or "unknown"
    app_bundle_id = root_plist.get("CFBundleIdentifier") or "unknown"
    app_min_os = root_plist.get("MinimumOSVersion") or "unknown"
    app_sdk = root_plist.get("DTSDKName") or "unknown"

    root_id = spdx_id("ipa-root", f"{app_bundle_id}-{app_version}-{app_build}")
    packages = [{
        "name": app_name,
        "SPDXID": root_id,
        "versionInfo": f"{app_version} (build {app_build})",
        "filesAnalyzed": False,
        "downloadLocation": "NOASSERTION",
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": f"pkg:generic/{app_bundle_id}@{app_version}",
        }],
        "comment": (
            f"Root iOS application bundle. min_os={app_min_os} sdk={app_sdk} "
            f"source={source_label}"
        ),
    }]
    relationships = [{
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relatedSpdxElement": root_id,
        "relationshipType": "DESCRIBES",
    }]

    # Subordinate bundles
    seen = set()
    counts = {"framework": 0, "appex": 0, "bundle": 0, "app": 0, "unknown": 0}
    skipped = 0
    for plist_path in sorted(find_info_plists(app_path)):
        if os.path.dirname(plist_path) == app_path:
            continue  # already cataloged as root
        plist = read_plist(plist_path)
        bundle_id = plist.get("CFBundleIdentifier") or ""
        version = plist.get("CFBundleShortVersionString") or "unknown"
        build = plist.get("CFBundleVersion") or ""
        leaf_dir = os.path.basename(os.path.dirname(plist_path))
        name = plist.get("CFBundleName") or leaf_dir.rsplit(".", 1)[0]
        rel_path = os.path.relpath(os.path.dirname(plist_path), app_path)
        kind = kind_from_path(rel_path)

        # Dedup: same bundle id + version emitted only once
        dedup_key = (bundle_id or rel_path, version, build)
        if dedup_key in seen:
            skipped += 1
            continue
        seen.add(dedup_key)

        pid, pkg = make_package(name, version, build, bundle_id, kind, rel_path)
        packages.append(pkg)
        relationships.append({
            "spdxElementId": root_id,
            "relatedSpdxElement": pid,
            "relationshipType": "CONTAINS",
        })
        counts[kind] = counts.get(kind, 0) + 1

    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{app_name}-binary-sbom",
        # SPDX 2.3 requires a valid URI unique per document instance: slug the
        # plist-derived values (they may contain spaces) and add a random
        # suffix so reruns on the same app do not collide.
        "documentNamespace": (
            "https://tidepool.org/sbom/binary-"
            + _uri_slug(f"{app_bundle_id}-{app_version}-{app_build}")
            + f"-{uuid.uuid4().hex[:8]}"
        ),
        "creationInfo": {
            "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": [
                "Organization: Tidepool Project (security@tidepool.org)",
                f"Tool: ipa_sbom.py-v{VERSION}",
            ],
            "comment": (
                f"Binary-derived SBOM. Generated by walking Info.plist files under {source_label}. "
                f"Pair with tidepool_loop_sbom.py output for manifest-vs-binary integrity check."
            ),
        },
        "packages": packages,
        "relationships": relationships,
    }

    sbom_common.validate_spdx_23_document(doc, min_packages=1)

    out_path = os.path.join(out_dir, "tidepool-loop-binary-sbom.spdx.json")
    with open(out_path, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")

    info_path = os.path.join(out_dir, "BUILD-INFO.txt")
    with open(info_path, "w") as f:
        f.write(f"source             {source_label}\n")
        f.write(f"app_path           {app_path}\n")
        f.write(f"app_name           {app_name}\n")
        f.write(f"app_version        {app_version}\n")
        f.write(f"app_build          {app_build}\n")
        f.write(f"app_bundle_id      {app_bundle_id}\n")
        f.write(f"min_os_version     {app_min_os}\n")
        f.write(f"sdk_name           {app_sdk}\n")
        for k, v in sorted(counts.items()):
            if v:
                f.write(f"count_{k:10s} {v}\n")
        f.write(f"deduped_skipped    {skipped}\n")
        f.write(f"packages_emitted   {len(packages)}\n")
        f.write(f"generated_at       {doc['creationInfo']['created']}\n")

    print(f"Wrote {len(packages)} packages to {out_path}")
    print(f"  framework={counts['framework']} appex={counts['appex']} bundle={counts['bundle']} app={counts['app']} (deduped {skipped})")
    print(f"Build info: {info_path}")


def main():
    ap = argparse.ArgumentParser(description="Walk an unpacked iOS .app (or an .ipa archive) and emit an SPDX 2.3 JSON SBOM of bundles.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--ipa", help="Path to a .ipa file (will be unpacked into a tempdir)")
    src.add_argument("--app-path", help="Path to a pre-unpacked .app (e.g. .../Payload/Loop.app)")
    ap.add_argument("--output-dir", default="./loop_output_binary",
                    help="Output directory (default: ./loop_output_binary)")
    args = ap.parse_args()
    out_dir = os.path.abspath(args.output_dir)

    if args.ipa:
        ipa_abs = os.path.abspath(os.path.expanduser(args.ipa))
        source_label = f"ipa://{ipa_abs}"
        with tempfile.TemporaryDirectory(prefix="ipa_sbom_") as tmp:
            app_path = unpack_ipa(ipa_abs, tmp)
            write_binary_sbom(app_path, source_label, out_dir)
    else:
        app_path = os.path.abspath(os.path.expanduser(args.app_path))
        source_label = f"dir://{app_path}"
        if not os.path.isdir(app_path):
            sys.exit(f"App path not found: {app_path}")
        write_binary_sbom(app_path, source_label, out_dir)


if __name__ == "__main__":
    main()
