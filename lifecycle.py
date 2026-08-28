"""Lifecycle / end-of-support enrichment for SBOM components.

Implements §V.A.4.b of FDA's Feb 2026 premarket cybersecurity guidance:
each component should carry a `support_level`
(`actively maintained` / `no longer maintained` / `abandoned`) and, when
known, an `end_of_support_date`.

Default mode is strict: only emit data-supported classifications and otherwise
report `unknown`. Pass `staleness_days` to opt into a heuristic that infers
`no longer maintained` from how long ago the upstream repo was last pushed.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple


_GITHUB_URL_RE = re.compile(r"^https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$", re.IGNORECASE)
_GITHUB_PURL_RE = re.compile(r"^pkg:(?:github|swift)/(?:github\.com/)?([^/]+)/([^/@]+?)(?:@.+)?$", re.IGNORECASE)

ACTIVE_THRESHOLD_DAYS = 365


class RepoMetadataClient(Protocol):
    def fetch(self, owner_repo: str) -> Dict[str, Any]:
        """Return repo metadata dict, or {} when lookup fails or repo unknown."""


class SubprocessGithubRepoClient:
    """Repo metadata via `gh api repos/<o>/<r>` (reuses gh auth)."""

    def __init__(self, timeout_seconds: int = 15) -> None:
        self.timeout_seconds = timeout_seconds

    def fetch(self, owner_repo: str) -> Dict[str, Any]:
        if not owner_repo or "/" not in owner_repo:
            return {}
        try:
            proc = subprocess.run(
                ["gh", "api", f"repos/{owner_repo}"],
                capture_output=True, text=True, timeout=self.timeout_seconds, check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {}
        if proc.returncode != 0:
            return {}
        try:
            payload = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            return {}
        return payload if isinstance(payload, dict) else {}


@dataclass(frozen=True)
class LifecycleException:
    """Hardcoded override for components whose lifecycle isn't derivable from GH repo signals."""
    label: str
    support_level: str
    end_of_support_date: Optional[str]
    comment: str
    match_purl_prefix: Optional[str] = None
    match_download_location_substring: Optional[str] = None
    match_name_prefix_ci: Optional[str] = None

    def matches(self, purl: Optional[str], download_location: Optional[str], name: Optional[str]) -> bool:
        if self.match_purl_prefix and purl and purl.lower().startswith(self.match_purl_prefix.lower()):
            return True
        if self.match_download_location_substring and download_location \
                and self.match_download_location_substring.lower() in download_location.lower():
            return True
        if self.match_name_prefix_ci and name \
                and name.lower().startswith(self.match_name_prefix_ci.lower()):
            return True
        return False


# Hardcoded exceptions. Order matters — first match wins.
# Maintenance: extend when a new vendor/binary channel surfaces or a previously
# active channel reaches EOL. See skill.md for the Firebase Carthage history.
#
# Firebase publishes NO formal end-of-support dates for SDK lines, and the
# Carthage binary distribution still exists (documented as experimental in
# firebase-ios-sdk Carthage.md, verified 2026-08-25). The defensible claim for
# the 8.9.x pins is that the release line is superseded and no longer receives
# fixes — not a vendor EOS date. end_of_support_date is therefore None; do not
# reintroduce a date without a citable vendor source.
LIFECYCLE_EXCEPTIONS: List[LifecycleException] = [
    LifecycleException(
        label="firebase-carthage-8.9.x",
        support_level="no longer maintained",
        end_of_support_date=None,
        comment="Firebase 8.9.x release line (Cartfile.resolved umbrella) is superseded and "
                "receives no fixes; only recent majors get updates. Firebase publishes no formal "
                "EOS date for SDK lines (Carthage channel status verified 2026-08-25).",
        match_purl_prefix="pkg:cocoapods/Firebase",
    ),
    LifecycleException(
        label="google-firebase-carthage-8.9.x",
        support_level="no longer maintained",
        end_of_support_date=None,
        comment="Google iOS dep pinned via the superseded Firebase Carthage 8.9.x line; "
                "no fixes land on this release line. No vendor EOS date published.",
        match_purl_prefix="pkg:cocoapods/Google",
    ),
    LifecycleException(
        label="nanopb-firebase-vendor-fork",
        support_level="no longer maintained",
        end_of_support_date=None,
        comment="Pinned to legacy nanopb 0.3.9.8 (vendor-numbered 2.30908.0) via the superseded "
                "Firebase 8.9.x line. Upstream nanopb is active but this fork-pin is frozen.",
        match_purl_prefix="pkg:cocoapods/nanopb",
    ),
]


def _extract_github_owner_repo(component: Any) -> Optional[str]:
    purl = getattr(component, "purl", None)
    if purl:
        m = _GITHUB_PURL_RE.match(purl)
        if m:
            return f"{m.group(1)}/{m.group(2)}"
    location = getattr(component, "download_location", None)
    if location:
        m = _GITHUB_URL_RE.match(location)
        if m:
            return f"{m.group(1)}/{m.group(2)}"
    return None


def _parse_iso(ts: str) -> Optional[dt.datetime]:
    if not ts:
        return None
    try:
        return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _date_only(ts: Optional[str]) -> Optional[str]:
    parsed = _parse_iso(ts) if ts else None
    return parsed.date().isoformat() if parsed else None


def _age_days(ts: str, *, now: Optional[dt.datetime] = None) -> Optional[int]:
    parsed = _parse_iso(ts)
    if parsed is None:
        return None
    reference = now or dt.datetime.now(dt.timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return max(0, (reference - parsed).days)


@dataclass(frozen=True)
class LifecycleRecord:
    support_level: str
    end_of_support_date: Optional[str]
    comment: Optional[str]
    source: str
    lookup_error: Optional[str] = None


def classify(
    *,
    repo_meta: Dict[str, Any],
    staleness_days: Optional[int] = None,
    now: Optional[dt.datetime] = None,
) -> LifecycleRecord:
    """Classify a component's lifecycle from gh api repos metadata.

    Strict mode (staleness_days=None): emit `actively maintained` for repos
    pushed within ACTIVE_THRESHOLD_DAYS, `abandoned` when the archived/disabled
    flags are set, and `unknown` otherwise. No inference from age alone.

    Heuristic mode (staleness_days set): also emit `no longer maintained` when
    pushed_at is older than `staleness_days`. The "active" cutoff also shifts
    to `staleness_days` so the two states are contiguous.
    """
    if not repo_meta:
        return LifecycleRecord(
            support_level="unknown",
            end_of_support_date=None,
            comment="No repo metadata available (lookup failed or not on GitHub).",
            source="lookup_unavailable",
        )

    if repo_meta.get("archived"):
        return LifecycleRecord(
            support_level="abandoned",
            # GitHub pushed_at is repository activity, not a published EOS date.
            end_of_support_date=None,
            comment="Repository is archived on GitHub (read-only).",
            source="gh_api_archived",
        )
    if repo_meta.get("disabled"):
        return LifecycleRecord(
            support_level="abandoned",
            # GitHub pushed_at is repository activity, not a published EOS date.
            end_of_support_date=None,
            comment="Repository is disabled on GitHub.",
            source="gh_api_disabled",
        )

    pushed_at = repo_meta.get("pushed_at")
    if not pushed_at:
        return LifecycleRecord(
            support_level="unknown",
            end_of_support_date=None,
            comment="gh api repos returned no pushed_at field.",
            source="gh_api_missing_pushed_at",
        )

    age = _age_days(pushed_at, now=now)
    if age is None:
        return LifecycleRecord(
            support_level="unknown",
            end_of_support_date=None,
            comment=f"gh api repos pushed_at={pushed_at} could not be parsed.",
            source="gh_api_unparseable_pushed_at",
        )

    active_cutoff = staleness_days if staleness_days is not None else ACTIVE_THRESHOLD_DAYS
    if age < active_cutoff:
        return LifecycleRecord(
            support_level="actively maintained",
            end_of_support_date=None,
            comment=f"pushed_at={_date_only(pushed_at)}, within {active_cutoff}d activity threshold.",
            source="gh_api_recent_push",
        )

    if staleness_days is not None:
        return LifecycleRecord(
            support_level="no longer maintained",
            end_of_support_date=None,
            comment=f"Heuristic: pushed_at={_date_only(pushed_at)} exceeds "
                    f"--lifecycle-staleness-days={staleness_days}.",
            source="heuristic_staleness",
        )

    return LifecycleRecord(
        support_level="unknown",
        end_of_support_date=None,
        comment=f"pushed_at={_date_only(pushed_at)}; strict mode does not infer EOL "
                "from age alone. Pass --lifecycle-staleness-days to enable a heuristic.",
        source="strict_no_inference",
    )


def _exception_for(component: Any) -> Optional[LifecycleException]:
    purl = getattr(component, "purl", None)
    location = getattr(component, "download_location", None)
    name = getattr(component, "name", None)
    for exc in LIFECYCLE_EXCEPTIONS:
        if exc.matches(purl, location, name):
            return exc
    return None


def enrich_components(
    components: Sequence[Any],
    *,
    client: Optional[RepoMetadataClient] = None,
    staleness_days: Optional[int] = None,
    now: Optional[dt.datetime] = None,
) -> List[Dict[str, Any]]:
    """Return one lifecycle record per component, in the same order.

    Each record is a dict with: name, support_level, end_of_support_date,
    comment, source, lookup_error (None when no error).

    Caller is responsible for plumbing these back onto Component objects and
    the SPDX output.
    """
    client = client or SubprocessGithubRepoClient()
    cache: Dict[str, Dict[str, Any]] = {}
    records: List[Dict[str, Any]] = []
    for component in components:
        name = getattr(component, "name", "unknown")

        exc = _exception_for(component)
        if exc is not None:
            records.append({
                "name": name,
                "support_level": exc.support_level,
                "end_of_support_date": exc.end_of_support_date,
                "comment": exc.comment,
                "source": f"exception:{exc.label}",
                "lookup_error": None,
            })
            continue

        owner_repo = _extract_github_owner_repo(component)
        if not owner_repo:
            records.append({
                "name": name,
                "support_level": "unknown",
                "end_of_support_date": None,
                "comment": "Component not on GitHub and no lifecycle exception matched.",
                "source": "no_github_origin",
                "lookup_error": None,
            })
            continue

        if owner_repo in cache:
            repo_meta = cache[owner_repo]
        else:
            try:
                repo_meta = client.fetch(owner_repo)
            except Exception as exc_:
                cache[owner_repo] = {}
                records.append({
                    "name": name,
                    "support_level": "unknown",
                    "end_of_support_date": None,
                    "comment": f"gh api repos/{owner_repo} raised {type(exc_).__name__}",
                    "source": "lookup_exception",
                    "lookup_error": str(exc_)[:200],
                })
                continue
            cache[owner_repo] = repo_meta

        rec = classify(repo_meta=repo_meta, staleness_days=staleness_days, now=now)
        records.append({
            "name": name,
            "support_level": rec.support_level,
            "end_of_support_date": rec.end_of_support_date,
            "comment": rec.comment,
            "source": rec.source,
            "lookup_error": None,
        })

    return records


def summarize(records: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {
        "actively maintained": 0,
        "no longer maintained": 0,
        "abandoned": 0,
        "unknown": 0,
    }
    for r in records:
        level = r.get("support_level", "unknown")
        counts[level] = counts.get(level, 0) + 1
    counts["total"] = len(records)
    return counts
