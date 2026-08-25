#!/usr/bin/env python3
"""Vulnerability coverage helpers for Swift/GitHub dependency inventories."""
from __future__ import annotations

import functools
import json
import re
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple


SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")
# Full SemVer 2.0.0 shape: core, optional prerelease (kept), optional build
# metadata (ignored for precedence per spec).
SEMVER_PRE_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
SHA_RE = re.compile(r"^[0-9a-f]{7,64}$", re.IGNORECASE)
VERSION_AND_SHA_RE = re.compile(r"^(.*?)\s*\(([0-9a-f]{7,64})\)\s*$", re.IGNORECASE)
PURL_RE = re.compile(r"^pkg:(?P<type>[^/]+)/(?P<name>[^@]+)(?:@(?P<version>.+))?$")
GITHUB_URL_RE = re.compile(r"^https://github\.com/([^/]+/[^/]+?)(?:\.git)?/?$", re.IGNORECASE)


class GhsaClient(Protocol):
    def fetch(self, package_key: str, ecosystem: str = "swift") -> List[Dict[str, Any]]:
        """Return GHSA advisories impacting package_key in ecosystem."""


class OsvClient(Protocol):
    def fetch(
        self,
        package_key: str,
        *,
        version: Optional[str] = None,
        commit: Optional[str] = None,
        ecosystem: str = "SwiftURL",
    ) -> List[Dict[str, Any]]:
        """Return OSV advisories impacting package_key in ecosystem."""


@dataclass(frozen=True)
class CoverageTarget:
    name: str
    component_type: str
    version: str
    source: str
    purl: Optional[str]
    download_location: str
    package_key: Optional[str]
    normalized_version: Optional[str]
    revision: Optional[str]
    coverage_state: str
    reason: str


class SubprocessGhsaClient:
    """GHSA lookup via `gh api` with graceful failure semantics."""

    def __init__(self, timeout_seconds: int = 20) -> None:
        self.timeout_seconds = timeout_seconds

    def fetch(self, package_key: str, ecosystem: str = "swift") -> List[Dict[str, Any]]:
        endpoint = f"/advisories?ecosystem={ecosystem}&affects={package_key}&per_page=100"
        proc = subprocess.run(
            ["gh", "api", endpoint],
            capture_output=True,
            text=True,
            check=False,
            timeout=self.timeout_seconds,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "gh api call failed").strip()
            raise RuntimeError(err)
        payload = json.loads(proc.stdout or "[]")
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            # Defensive fallback if API behavior changes.
            if "items" in payload and isinstance(payload["items"], list):
                return payload["items"]
            return [payload]
        return []


class HttpOsvClient:
    """OSV lookup via osv.dev API with graceful failure semantics."""

    def __init__(self, timeout_seconds: int = 20) -> None:
        self.timeout_seconds = timeout_seconds
        self.url = "https://api.osv.dev/v1/query"

    def fetch(
        self,
        package_key: str,
        *,
        version: Optional[str] = None,
        commit: Optional[str] = None,
        ecosystem: str = "SwiftURL",
    ) -> List[Dict[str, Any]]:
        # OSV's /v1/query treats `version` and `commit` as a oneof; sending both
        # yields HTTP 400. SwiftPM pins normally have both (semver tag + the
        # tag's resolved SHA), so issue one query per param and merge by id.
        queries: List[Tuple[Optional[str], Optional[str]]] = []
        if version:
            queries.append((version, None))
        if commit and commit != version:
            queries.append((None, commit))
        if not queries:
            queries.append((None, None))

        seen_ids: set = set()
        merged: List[Dict[str, Any]] = []
        errors: List[str] = []
        for q_version, q_commit in queries:
            try:
                advisories = self._query(package_key, ecosystem, q_version, q_commit)
            except RuntimeError as exc:
                errors.append(str(exc))
                continue
            for adv in advisories:
                aid = str(adv.get("id") or "")
                if aid and aid in seen_ids:
                    continue
                if aid:
                    seen_ids.add(aid)
                merged.append(adv)

        if not merged and errors:
            raise RuntimeError(errors[0])
        return merged

    def _query(
        self,
        package_key: str,
        ecosystem: str,
        version: Optional[str],
        commit: Optional[str],
    ) -> List[Dict[str, Any]]:
        body: Dict[str, Any] = {
            "package": {"name": package_key, "ecosystem": ecosystem},
        }
        if version:
            body["version"] = version
        elif commit:
            body["commit"] = commit

        req = urllib.request.Request(
            self.url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"osv query failed: HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"osv query failed: {exc.reason}") from exc

        vulns = payload.get("vulns")
        if isinstance(vulns, list):
            return [v for v in vulns if isinstance(v, dict)]
        return []


def _normalize_github_path(path: str) -> Optional[str]:
    path = (path or "").strip().strip("/")
    if not path:
        return None
    parts = [p for p in path.split("/") if p]
    if parts and parts[0].lower() == "github.com":
        parts = parts[1:]
    if len(parts) < 2:
        return None
    owner = parts[0]
    repo = parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]
    return f"github.com/{owner}/{repo}" if owner and repo else None


def _extract_from_purl(purl: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    m = PURL_RE.match((purl or "").strip())
    if not m:
        return None, None, None
    ptype = (m.group("type") or "").lower()
    pname = m.group("name") or ""
    pversion = m.group("version")
    if ptype in {"github", "swift"}:
        key = _normalize_github_path(pname)
        return key, pversion, ptype
    return None, pversion, ptype


def _extract_from_download_location(location: str) -> Optional[str]:
    m = GITHUB_URL_RE.match((location or "").strip())
    if not m:
        return None
    return _normalize_github_path(m.group(1))


def _split_version_and_revision(version: str) -> Tuple[Optional[str], Optional[str]]:
    raw = (version or "").strip()
    if not raw:
        return None, None
    vm = VERSION_AND_SHA_RE.match(raw)
    if vm:
        semver_part = vm.group(1).strip()
        sha_part = vm.group(2).strip()
        return semver_part or None, sha_part or None
    if SHA_RE.match(raw):
        return None, raw
    return raw, None


def _is_semver(version: Optional[str]) -> bool:
    return bool(version and SEMVER_RE.match(version.strip()))


def _parse_semver(version: str) -> Optional[Tuple[int, int, int]]:
    m = SEMVER_RE.match((version or "").strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _compare(a: Tuple[int, int, int], b: Tuple[int, int, int]) -> int:
    if a < b:
        return -1
    if a > b:
        return 1
    return 0


def _eval_constraint(version: Tuple[int, int, int], token: str) -> Optional[bool]:
    token = token.strip()
    m = re.match(r"^(<=|>=|<|>|=)?\s*v?(\d+\.\d+\.\d+)$", token)
    if not m:
        return None
    op = m.group(1) or "="
    target = _parse_semver(m.group(2))
    if target is None:
        return None
    cmpv = _compare(version, target)
    if op == "=":
        return cmpv == 0
    if op == "<":
        return cmpv < 0
    if op == "<=":
        return cmpv <= 0
    if op == ">":
        return cmpv > 0
    if op == ">=":
        return cmpv >= 0
    return None


def version_in_range(version: str, vulnerable_range: str) -> Optional[bool]:
    """Best-effort semver range evaluator for GHSA range strings."""
    parsed = _parse_semver(version)
    if parsed is None:
        return None
    if not (vulnerable_range or "").strip():
        return None
    or_clauses = [c.strip() for c in vulnerable_range.split("||") if c.strip()]
    if not or_clauses:
        return None
    had_unknown = False
    for clause in or_clauses:
        tokens = [t.strip() for t in clause.split(",") if t.strip()]
        if not tokens:
            continue
        clause_result = True
        for token in tokens:
            r = _eval_constraint(parsed, token)
            if r is None:
                had_unknown = True
                clause_result = False
                break
            if not r:
                clause_result = False
                break
        if clause_result:
            return True
    if had_unknown:
        return None
    return False


def _advisory_matches_package(advisory: Dict[str, Any], package_key: str) -> List[Dict[str, Any]]:
    vulns = advisory.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        return []
    out: List[Dict[str, Any]] = []
    for item in vulns:
        if not isinstance(item, dict):
            continue
        pkg = item.get("package")
        if isinstance(pkg, dict):
            name = pkg.get("name", "")
        else:
            name = item.get("name", "")
        if str(name).strip().lower() == package_key.lower():
            out.append(item)
    return out


def build_target(component: Any) -> CoverageTarget:
    name = str(getattr(component, "name", "unknown"))
    ctype = str(getattr(component, "component_type", "unknown"))
    version = str(getattr(component, "version", "unknown"))
    source = str(getattr(component, "source", "unknown"))
    purl = getattr(component, "purl", None)
    location = str(getattr(component, "download_location", "NOASSERTION"))

    package_key = None
    purl_version = None
    purl_type = None
    if isinstance(purl, str) and purl:
        package_key, purl_version, purl_type = _extract_from_purl(purl)
    if package_key is None:
        package_key = _extract_from_download_location(location)

    version_part, revision_part = _split_version_and_revision(version)
    if not version_part and purl_version and not SHA_RE.match(str(purl_version)):
        version_part = str(purl_version)
    if not revision_part and purl_version and SHA_RE.match(str(purl_version)):
        revision_part = str(purl_version)

    if package_key is None:
        state = "missing_identifier"
        reason = "No GitHub package identifier derived from purl or download location."
    elif revision_part and not _is_semver(version_part):
        state = "commit_pinned_indeterminate"
        reason = "Commit-pinned dependency without semver mapping."
    elif ctype in {"swiftpm", "carthage", "submodule", "carthage-firebase-component"} or purl_type in {"swift", "github"}:
        state = "ecosystem_blindspot"
        reason = "Likely scanner blindspot for Swift/GitHub package matching; GHSA/OSV fallback required."
    else:
        state = "matchable"
        reason = "Package/version has direct matching semantics."

    return CoverageTarget(
        name=name,
        component_type=ctype,
        version=version,
        source=source,
        purl=purl if isinstance(purl, str) else None,
        download_location=location,
        package_key=package_key,
        normalized_version=version_part,
        revision=revision_part,
        coverage_state=state,
        reason=reason,
    )


# (core-tuple, prerelease-identifiers-or-None). Sentinels use out-of-band
# core tuples so they order below/above every real version.
_SemverPre = Tuple[Tuple[Any, ...], Optional[Tuple[str, ...]]]
_SEMVER_NEG_INF: _SemverPre = ((-1,), None)
_SEMVER_INF: _SemverPre = ((float("inf"),), None)


def _parse_semver_pre(version: str) -> Optional[_SemverPre]:
    m = SEMVER_PRE_RE.match((version or "").strip())
    if not m:
        return None
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if m.group(4) is None:
        return core, None
    pre = tuple(m.group(4).split("."))
    if any(p == "" for p in pre):
        return None
    return core, pre


def _compare_semver_pre(a: _SemverPre, b: _SemverPre) -> int:
    """SemVer 2.0.0 precedence (spec §11), build metadata already dropped."""
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    pa, pb = a[1], b[1]
    if pa is None and pb is None:
        return 0
    if pa is None:
        return 1  # a release outranks any of its prereleases
    if pb is None:
        return -1
    for ia, ib in zip(pa, pb):
        na, nb = ia.isdigit(), ib.isdigit()
        if na and nb:
            va, vb = int(ia), int(ib)
            if va != vb:
                return -1 if va < vb else 1
        elif na:
            return -1  # numeric identifiers sort below alphanumeric
        elif nb:
            return 1
        elif ia != ib:
            return -1 if ia < ib else 1
    if len(pa) == len(pb):
        return 0
    return -1 if len(pa) < len(pb) else 1


def _version_in_osv_events(version: str, events: Sequence[Dict[str, Any]]) -> Optional[bool]:
    """Evaluate an OSV SEMVER event list against a version.

    Follows the OSV schema evaluation model: events are sorted BY THE
    CONSUMER (the spec only recommends producers sort), then folded into
    [introduced, fixed) / [introduced, last_affected] intervals; the version
    is affected when it falls in any interval and is before at least one
    limit (a missing limit means an implicit {"limit": "*"}). Versions and
    bounds compare with full SemVer 2.0.0 precedence including prerelease
    identifiers. Returns None when the version or any event value is not
    parseable ("0" introduced and "*" limit are the spec's special cases,
    not parse failures).
    """
    parsed = _parse_semver_pre(version)
    if parsed is None:
        return None
    if not events:
        return None

    seq: List[Tuple[_SemverPre, str]] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        for kind in ("introduced", "fixed", "last_affected", "limit"):
            if kind not in event:
                continue
            value = str(event.get(kind) or "").strip()
            if kind == "introduced" and value == "0":
                bound = _SEMVER_NEG_INF
            elif kind == "limit" and value == "*":
                bound = _SEMVER_INF
            else:
                bound = _parse_semver_pre(value)
                if bound is None:
                    return None
            seq.append((bound, kind))
    if not seq:
        return None
    if not any(kind == "introduced" for _, kind in seq):
        # The schema requires at least one introduced event; without one the
        # range is malformed and "unaffected" would be the dangerous guess.
        return None
    # Stable sort: spec-valid producer ordering is preserved at equal versions.
    seq.sort(key=functools.cmp_to_key(lambda x, y: _compare_semver_pre(x[0], y[0])))

    intervals: List[Tuple[_SemverPre, Optional[_SemverPre], bool]] = []
    limits: List[_SemverPre] = []
    open_start: Optional[_SemverPre] = None
    for bound, kind in seq:
        if kind == "introduced":
            if open_start is None:
                open_start = bound
        elif kind == "fixed":
            if open_start is not None:
                intervals.append((open_start, bound, False))
                open_start = None
        elif kind == "last_affected":
            if open_start is not None:
                intervals.append((open_start, bound, True))
                open_start = None
        else:
            limits.append(bound)
    if open_start is not None:
        intervals.append((open_start, None, False))
    # Spec semantics: within the range when before ANY limit event.
    if limits and not any(_compare_semver_pre(parsed, limit) < 0 for limit in limits):
        return False
    for start, end, end_inclusive in intervals:
        if _compare_semver_pre(parsed, start) < 0:
            continue
        if end is None:
            return True
        cmp_end = _compare_semver_pre(parsed, end)
        if cmp_end < 0 or (end_inclusive and cmp_end == 0):
            return True
    return False


def _match_osv_vuln_against_version(
    vuln: Dict[str, Any],
    version: Optional[str],
    package_key: Optional[str] = None,
) -> Optional[bool]:
    """Evaluate an OSV advisory payload against one package version.

    When *package_key* is given, `affected[]` entries naming a DIFFERENT
    package are skipped — an advisory often covers several packages with
    different fix versions, and cross-package ranges must not contaminate
    the verdict. Entries without a package name are still evaluated (the
    fetch was already package-scoped server-side). If every entry names some
    other package the result is None (leave it for triage), not a clean
    False. Per the spec, an exact hit in `affected[].versions` also matches.
    """
    if not version:
        return None
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return None
    had_unknown = False
    matched_any = False
    any_package_matched = False
    for item in affected:
        if not isinstance(item, dict):
            continue
        if package_key:
            pkg = item.get("package")
            name = str(pkg.get("name") or "").strip() if isinstance(pkg, dict) else ""
            if name and name.lower() != package_key.strip().lower():
                continue
        any_package_matched = True
        versions = item.get("versions")
        if isinstance(versions, list) and str(version) in {str(v) for v in versions}:
            matched_any = True
        ranges = item.get("ranges")
        if not isinstance(ranges, list):
            had_unknown = True
            continue
        for r in ranges:
            if not isinstance(r, dict):
                continue
            rtype = str(r.get("type") or "").upper()
            if rtype not in {"SEMVER", ""}:
                had_unknown = True
                continue
            events = r.get("events")
            if not isinstance(events, list):
                had_unknown = True
                continue
            m = _version_in_osv_events(version, events)
            if m is True:
                matched_any = True
            elif m is None:
                had_unknown = True
    if package_key and not any_package_matched:
        return None
    if matched_any:
        return True
    if had_unknown:
        return None
    return False


def analyze_components(
    components: Sequence[Any],
    *,
    enable_lookup: bool = True,
    ghsa_client: Optional[GhsaClient] = None,
    osv_client: Optional[OsvClient] = None,
    enable_ghsa: bool = True,
    enable_osv: bool = True,
    ecosystem: str = "swift",
) -> Dict[str, Any]:
    ghsa = ghsa_client or SubprocessGhsaClient()
    osv = osv_client or HttpOsvClient()
    records: List[Dict[str, Any]] = []
    ghsa_cache: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    osv_cache: Dict[Tuple[str, str, Optional[str], Optional[str]], List[Dict[str, Any]]] = {}

    for component in components:
        target = build_target(component)
        record: Dict[str, Any] = {
            "name": target.name,
            "component_type": target.component_type,
            "version": target.version,
            "source": target.source,
            "purl": target.purl,
            "download_location": target.download_location,
            "package_key": target.package_key,
            "normalized_version": target.normalized_version,
            "revision": target.revision,
            "coverage_state": target.coverage_state,
            "reason": target.reason,
            "status": "unresolved",
            "match_confidence": "indeterminate",
            "potential_matches": [],
        }

        if target.coverage_state == "missing_identifier":
            record["status"] = "unresolved_missing_identifier"
            records.append(record)
            continue

        lookup_errors: Dict[str, str] = {}
        advisories: List[Dict[str, Any]] = []
        if enable_lookup:
            if enable_ghsa:
                try:
                    ghsa_key = (target.package_key or "", ecosystem)
                    if ghsa_key in ghsa_cache:
                        ghsa_advisories = ghsa_cache[ghsa_key]
                    else:
                        ghsa_advisories = ghsa.fetch(target.package_key or "", ecosystem=ecosystem)
                        ghsa_cache[ghsa_key] = ghsa_advisories
                    advisories.extend([{"provider": "ghsa", "payload": a} for a in ghsa_advisories])
                except Exception as exc:  # pragma: no cover
                    lookup_errors["ghsa"] = str(exc)
            if enable_osv:
                try:
                    osv_key = (target.package_key or "", "SwiftURL", target.normalized_version, target.revision)
                    if osv_key in osv_cache:
                        osv_advisories = osv_cache[osv_key]
                    else:
                        osv_advisories = osv.fetch(
                            target.package_key or "",
                            version=target.normalized_version,
                            commit=target.revision,
                            ecosystem="SwiftURL",
                        )
                        osv_cache[osv_key] = osv_advisories
                    advisories.extend([{"provider": "osv", "payload": a} for a in osv_advisories])
                except Exception as exc:  # pragma: no cover
                    lookup_errors["osv"] = str(exc)

        matched_any = False
        exact_semver_matched = False
        semver_uncheckable = False
        for advisory in advisories:
            provider = str(advisory.get("provider") or "")
            payload = advisory.get("payload")
            if not isinstance(payload, dict):
                continue
            if provider == "ghsa":
                entry = {
                    "provider": "ghsa",
                    "advisory_id": payload.get("ghsa_id"),
                    "aliases": [],
                    "severity": payload.get("severity"),
                    "summary": payload.get("summary"),
                    "url": payload.get("html_url"),
                    "vulnerable_ranges": [],
                    "first_patched_versions": [],
                    "range_match": None,
                }
                package_vulns = _advisory_matches_package(payload, target.package_key or "")
                if package_vulns:
                    for pv in package_vulns:
                        vr = str(pv.get("vulnerable_version_range") or "").strip()
                        fp = str(pv.get("first_patched_version") or "").strip()
                        if vr:
                            entry["vulnerable_ranges"].append(vr)
                        if fp:
                            entry["first_patched_versions"].append(fp)
                        if target.normalized_version and vr:
                            m = version_in_range(target.normalized_version, vr)
                            if m is True:
                                matched_any = True
                                exact_semver_matched = True
                                entry["range_match"] = True
                            elif m is None:
                                semver_uncheckable = True
                                entry["range_match"] = None
                            else:
                                entry["range_match"] = False
                else:
                    semver_uncheckable = True
                record["potential_matches"].append(entry)
                continue

            if provider == "osv":
                aliases = payload.get("aliases")
                if not isinstance(aliases, list):
                    aliases = []
                osv_id = payload.get("id")
                severity = None
                sev = payload.get("severity")
                if isinstance(sev, list) and sev:
                    first = sev[0]
                    if isinstance(first, dict):
                        severity = first.get("score") or first.get("type")
                entry = {
                    "provider": "osv",
                    "advisory_id": osv_id,
                    "aliases": aliases,
                    "severity": severity,
                    "summary": payload.get("summary") or payload.get("details"),
                    "url": f"https://osv.dev/vulnerability/{osv_id}" if osv_id else None,
                    "vulnerable_ranges": [],
                    "first_patched_versions": [],
                    "range_match": None,
                }
                affected = payload.get("affected")
                if isinstance(affected, list):
                    for item in affected:
                        if not isinstance(item, dict):
                            continue
                        ranges = item.get("ranges")
                        if not isinstance(ranges, list):
                            continue
                        for r in ranges:
                            if not isinstance(r, dict):
                                continue
                            events = r.get("events")
                            if not isinstance(events, list):
                                continue
                            introduced = []
                            fixed = []
                            for ev in events:
                                if not isinstance(ev, dict):
                                    continue
                                if ev.get("introduced") is not None:
                                    introduced.append(str(ev.get("introduced")))
                                if ev.get("fixed") is not None:
                                    fixed.append(str(ev.get("fixed")))
                            if introduced:
                                entry["vulnerable_ranges"].append("introduced: " + ", ".join(introduced))
                            if fixed:
                                entry["first_patched_versions"].extend(fixed)

                m = _match_osv_vuln_against_version(
                    payload, target.normalized_version, package_key=target.package_key
                )
                entry["range_match"] = m
                if m is True:
                    matched_any = True
                    exact_semver_matched = True
                elif m is None:
                    semver_uncheckable = True
                record["potential_matches"].append(entry)

        if not enable_lookup:
            if target.coverage_state == "matchable":
                record["status"] = "lookup_skipped"
                record["match_confidence"] = "medium"
            else:
                record["status"] = "unresolved_lookup_skipped"
            records.append(record)
            continue

        if lookup_errors:
            record["lookup_errors"] = lookup_errors

        enabled_provider_count = int(enable_ghsa) + int(enable_osv)
        error_count = len(lookup_errors)
        if not advisories and error_count == enabled_provider_count and enabled_provider_count > 0:
            record["status"] = "unresolved_lookup_error"
            record["match_confidence"] = "indeterminate"
            records.append(record)
            continue

        if not advisories:
            if target.coverage_state == "commit_pinned_indeterminate":
                record["status"] = "unresolved_commit_pinned"
                record["match_confidence"] = "indeterminate"
            else:
                record["status"] = "resolved_no_advisories"
                record["match_confidence"] = "medium"
            if lookup_errors:
                record["status"] = "unresolved_partial_lookup_error"
                record["match_confidence"] = "low"
            records.append(record)
            continue

        if exact_semver_matched:
            record["status"] = "matched_advisory"
            record["match_confidence"] = "high"
        elif target.coverage_state == "commit_pinned_indeterminate":
            record["status"] = "unresolved_indeterminate_advisory_match"
            record["match_confidence"] = "indeterminate"
        elif semver_uncheckable or not target.normalized_version:
            record["status"] = "unresolved_range_uncheckable"
            record["match_confidence"] = "low"
        else:
            record["status"] = "resolved_no_matching_range"
            record["match_confidence"] = "high"
        if lookup_errors and record["status"] != "matched_advisory":
            record["status"] = "unresolved_partial_lookup_error"
            record["match_confidence"] = "low"
        records.append(record)

    return {"records": records, "summary": summarize_records(records)}


def summarize_records(records: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    total = len(records)
    unresolved = 0
    indeterminate = 0
    matched = 0
    blindspot = 0
    lookup_errors = 0
    for record in records:
        state = str(record.get("coverage_state") or "")
        status = str(record.get("status") or "")
        confidence = str(record.get("match_confidence") or "")
        if state == "ecosystem_blindspot":
            blindspot += 1
        if status.startswith("matched"):
            matched += 1
        if status.startswith("unresolved"):
            unresolved += 1
        if confidence == "indeterminate" or "indeterminate" in status:
            indeterminate += 1
        if status == "unresolved_lookup_error":
            lookup_errors += 1
    return {
        "total_analyzed": total,
        "matched_advisories": matched,
        "unresolved": unresolved,
        "indeterminate": indeterminate,
        "swift_or_github_blindspot_components": blindspot,
        "lookup_errors": lookup_errors,
        "resolved": max(total - unresolved, 0),
    }


def extract_misses(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    misses: List[Dict[str, Any]] = []
    for record in records:
        status = str(record.get("status") or "")
        if status.startswith("unresolved"):
            misses.append(record)
    return misses


def render_misses_markdown(
    misses: Sequence[Dict[str, Any]],
    *,
    title: str = "Coverage misses requiring follow-up",
    max_items: int = 50,
) -> str:
    lines = [f"# {title}", ""]
    if not misses:
        lines.append("No unresolved coverage misses.")
        lines.append("")
        return "\n".join(lines)

    lines.append(f"Unresolved coverage misses: {len(misses)}")
    lines.append("")
    lines.append("## Triage checklist")
    lines.append("- Confirm package identity and upstream location.")
    lines.append("- Determine if commit pin maps to a tagged release.")
    lines.append("- Check GHSA and OSV advisory applicability against pinned state.")
    lines.append("- Record remediation decision (upgrade, patch, accepted risk).")
    lines.append("")
    lines.append("## Misses")
    for index, miss in enumerate(misses[:max_items], start=1):
        advisory_ids = [
            str(m.get("advisory_id"))
            for m in miss.get("potential_matches", [])
            if isinstance(m, dict) and m.get("advisory_id")
        ]
        advisory_display = ", ".join(sorted(set(advisory_ids))) if advisory_ids else "none"
        lines.append(
            f"{index}. `{miss.get('name')}` ({miss.get('component_type')}) "
            f"- status: `{miss.get('status')}` - reason: {miss.get('reason')} - advisories: {advisory_display}"
        )
    if len(misses) > max_items:
        lines.append(f"... and {len(misses) - max_items} more.")
    lines.append("")
    return "\n".join(lines)
