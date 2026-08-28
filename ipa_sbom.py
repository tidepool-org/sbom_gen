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
import shutil
import subprocess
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
    except (OSError, ValueError, TypeError) as exc:
        raise RuntimeError(f"Cannot parse Info.plist {path!r}: {exc}") from exc


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def executable_sha256(bundle_dir, plist):
    """Return the declared executable's SHA-256, or None for resource bundles."""
    executable = plist.get("CFBundleExecutable")
    if not executable:
        return None
    if not isinstance(executable, str) or os.path.basename(executable) != executable:
        raise RuntimeError(
            f"Invalid CFBundleExecutable {executable!r} in {bundle_dir!r}"
        )
    executable_path = os.path.join(bundle_dir, executable)
    if not os.path.isfile(executable_path):
        raise RuntimeError(
            f"Declared CFBundleExecutable {executable!r} is missing from {bundle_dir!r}"
        )
    return sha256_file(executable_path)


def inspect_code_signature(app_path):
    """Verify a macOS/iOS code signature and return auditable identity fields."""
    codesign = shutil.which("codesign")
    if not codesign:
        return {
            "available": False,
            "verified": False,
            "identity": None,
            "team_identifier": None,
            "cdhash": None,
            "error": "codesign executable not found",
        }
    verify = subprocess.run(
        [codesign, "--verify", "--deep", "--strict", app_path],
        capture_output=True,
        text=True,
        check=False,
    )
    if verify.returncode != 0:
        return {
            "available": True,
            "verified": False,
            "identity": None,
            "team_identifier": None,
            "cdhash": None,
            "error": (verify.stderr or verify.stdout or "codesign verification failed").strip(),
        }
    details = subprocess.run(
        [codesign, "-d", "--verbose=4", app_path],
        capture_output=True,
        text=True,
        check=False,
    )
    output = "\n".join(part for part in (details.stdout, details.stderr) if part)

    def value(prefix):
        for line in output.splitlines():
            if line.startswith(prefix):
                return line.split("=", 1)[1].strip()
        return None

    identity = value("Authority=")
    error = None
    if details.returncode != 0 or not identity:
        error = (details.stderr or details.stdout or "codesign identity unavailable").strip()
    return {
        "available": True,
        "verified": details.returncode == 0 and bool(identity),
        "identity": identity,
        "team_identifier": value("TeamIdentifier="),
        "cdhash": value("CDHash="),
        "error": error,
    }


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


def make_package(name, version, build, bundle_id, kind, rel_path, executable_hash=None):
    label = f"{kind}-{name}"
    # A binary SBOM is an inventory of physical instances. Bundle identity is
    # not sufficient: the app and Watch extension can ship distinct bytes
    # under the same identifier/version/build tuple.
    pid = spdx_id(label, f"{bundle_id}-{version}-{build}-{rel_path}")
    version_info = f"{version} (build {build})" if build and build != version else version
    purl = f"pkg:generic/{bundle_id}@{version}" if bundle_id else f"pkg:generic/{name}@{version}"
    package = {
        "name": name,
        "SPDXID": pid,
        "versionInfo": version_info,
        "filesAnalyzed": False,
        "downloadLocation": "NOASSERTION",
        "supplier": "NOASSERTION",
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": purl,
        }],
        "comment": f"{kind} parsed from {rel_path}",
    }
    if executable_hash:
        package["checksums"] = [{
            "algorithm": "SHA256",
            "checksumValue": executable_hash,
        }]
    return pid, package


def write_binary_sbom(
    app_path, source_label, out_dir, ipa_sha256=None, code_signature=None
):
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
    root_executable_hash = executable_sha256(app_path, root_plist)

    root_id = spdx_id("ipa-root", f"{app_bundle_id}-{app_version}-{app_build}")
    packages = [{
        "name": app_name,
        "SPDXID": root_id,
        "versionInfo": f"{app_version} (build {app_build})",
        "filesAnalyzed": False,
        "downloadLocation": "NOASSERTION",
        "supplier": "Organization: Tidepool",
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
    if root_executable_hash:
        packages[0]["checksums"] = [{
            "algorithm": "SHA256",
            "checksumValue": root_executable_hash,
        }]
    relationships = [{
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relatedSpdxElement": root_id,
        "relationshipType": "DESCRIBES",
    }]
    instances = [{
        "spdx_id": root_id,
        "relative_path": ".",
        "kind": "app",
        "name": app_name,
        "bundle_id": app_bundle_id,
        "version": app_version,
        "build": app_build,
        "executable_sha256": root_executable_hash,
    }]

    # Subordinate bundles
    counts = {"framework": 0, "appex": 0, "bundle": 0, "app": 0, "unknown": 0}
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
        executable_hash = executable_sha256(os.path.dirname(plist_path), plist)

        pid, pkg = make_package(
            name, version, build, bundle_id, kind, rel_path, executable_hash
        )
        packages.append(pkg)
        relationships.append({
            "spdxElementId": root_id,
            "relatedSpdxElement": pid,
            "relationshipType": "CONTAINS",
        })
        instances.append({
            "spdx_id": pid,
            "relative_path": rel_path.replace(os.sep, "/"),
            "kind": kind,
            "name": name,
            "bundle_id": bundle_id,
            "version": version,
            "build": build,
            "executable_sha256": executable_hash,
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

    binary_info = {
        "schema_version": 1,
        "generated_at": doc["creationInfo"]["created"],
        "source_label": source_label,
        "ipa_sha256": ipa_sha256,
        "application": {
            "name": app_name,
            "bundle_id": app_bundle_id,
            "version": app_version,
            "build": app_build,
            "minimum_os_version": app_min_os,
            "sdk_name": app_sdk,
        },
        "code_signature": code_signature or {
            "available": False,
            "verified": False,
            "identity": None,
            "team_identifier": None,
            "cdhash": None,
            "error": "code-signature inspection was not requested",
        },
        "binary_sbom_sha256": sha256_file(out_path),
        "instances": instances,
    }
    binary_info_path = os.path.join(out_dir, "BINARY-INFO.json")
    with open(binary_info_path, "w") as f:
        json.dump(binary_info, f, indent=2)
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
        f.write("deduped_skipped    0\n")
        f.write(f"physical_instances {len(packages)}\n")
        f.write(f"packages_emitted   {len(packages)}\n")
        f.write(f"generated_at       {doc['creationInfo']['created']}\n")

    print(f"Wrote {len(packages)} packages to {out_path}")
    print(f"  framework={counts['framework']} appex={counts['appex']} bundle={counts['bundle']} app={counts['app']} (all physical instances preserved)")
    print(f"Build info: {info_path}")
    print(f"Binary provenance: {binary_info_path}")


def main():
    ap = argparse.ArgumentParser(description="Walk an unpacked iOS .app (or an .ipa archive) and emit an SPDX 2.3 JSON SBOM of bundles.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--ipa", help="Path to a .ipa file (will be unpacked into a tempdir)")
    src.add_argument("--app-path", help="Path to a pre-unpacked .app (e.g. .../Payload/Loop.app)")
    ap.add_argument("--output-dir", default="./loop_output_binary",
                    help="Output directory (default: ./loop_output_binary)")
    args = ap.parse_args()
    out_dir = os.path.abspath(args.output_dir)

    try:
        if args.ipa:
            ipa_abs = os.path.abspath(os.path.expanduser(args.ipa))
            source_label = f"ipa://{ipa_abs}"
            ipa_hash = sha256_file(ipa_abs)
            with tempfile.TemporaryDirectory(prefix="ipa_sbom_") as tmp:
                app_path = unpack_ipa(ipa_abs, tmp)
                write_binary_sbom(
                    app_path,
                    source_label,
                    out_dir,
                    ipa_sha256=ipa_hash,
                    code_signature=inspect_code_signature(app_path),
                )
        else:
            app_path = os.path.abspath(os.path.expanduser(args.app_path))
            source_label = f"dir://{app_path}"
            if not os.path.isdir(app_path):
                raise RuntimeError(f"App path not found: {app_path}")
            write_binary_sbom(
                app_path,
                source_label,
                out_dir,
                code_signature=inspect_code_signature(app_path),
            )
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
