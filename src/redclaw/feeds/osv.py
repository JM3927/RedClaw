"""OSV.dev client: exact package+version lookups, merged into one finding per CVE.

OSV often returns the same issue several times (a GHSA entry and a Go vulndb
entry, for example) linked through `aliases`; those are merged here.
"""

from __future__ import annotations

from typing import Any

import httpx

from redclaw.models import Component, Finding, Severity
from redclaw.versions import is_newer, release_of, semver_key

QUERY_URL = "https://api.osv.dev/v1/query"
MAX_PAGES = 20
MAX_REFERENCES = 5

Vuln = dict[str, Any]


def query(client: httpx.Client, ecosystem: str, package: str, version: str) -> list[Vuln]:
    """Return every OSV entry affecting package@version, following pagination."""
    payload: dict[str, Any] = {
        "package": {"name": package, "ecosystem": ecosystem},
        "version": version,
    }
    vulns: list[Vuln] = []
    for _ in range(MAX_PAGES):
        response = client.post(QUERY_URL, json=payload, timeout=30.0)
        response.raise_for_status()
        data = response.json()
        vulns.extend(data.get("vulns") or [])
        token = data.get("next_page_token")
        if not token:
            break
        payload["page_token"] = token
    return vulns


def group(vulns: list[Vuln]) -> list[list[Vuln]]:
    """Group entries that describe the same issue (shared id or alias)."""
    parent = list(range(len(vulns)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[str, int] = {}
    for i, vuln in enumerate(vulns):
        for ident in [vuln.get("id", ""), *(vuln.get("aliases") or [])]:
            if not ident:
                continue
            if ident in owner:
                parent[find(i)] = find(owner[ident])
            else:
                owner[ident] = i

    groups: dict[int, list[Vuln]] = {}
    for i, vuln in enumerate(vulns):
        groups.setdefault(find(i), []).append(vuln)
    return list(groups.values())


def to_findings(vulns: list[Vuln], component: Component) -> list[Finding]:
    findings = [_merge(entries, component) for entries in group(vulns)]
    findings.sort(key=lambda f: (-f.severity.rank, f.id))
    return findings


def _merge(entries: list[Vuln], component: Component) -> Finding:
    ids: set[str] = set()
    for vuln in entries:
        ids.add(vuln["id"])
        ids.update(vuln.get("aliases") or [])
    primary = _primary_id(ids)

    # GitHub advisories carry the cleaner summary and a severity label.
    ghsa_first = sorted(entries, key=lambda v: not v["id"].startswith("GHSA-"))
    title = next((v["summary"] for v in ghsa_first if v.get("summary")), primary)
    severity = max(
        (Severity.parse((v.get("database_specific") or {}).get("severity")) for v in entries),
        key=lambda s: s.rank,
    )

    references: list[str] = []
    for vuln in ghsa_first:
        for ref in vuln.get("references") or []:
            url = ref.get("url")
            if url and url not in references:
                references.append(url)

    label = f"{component.name} {component.version}" if component.version else component.name
    return Finding(
        id=primary,
        title=title,
        severity=severity,
        component=label,
        source="osv",
        description=f"Known vulnerability affecting {label} (from OSV.dev).",
        aliases=sorted(ids - {primary}),
        references=references[:MAX_REFERENCES],
        remediation=_remediation(entries, component),
    )


def _primary_id(ids: set[str]) -> str:
    for prefix in ("CVE-", "GHSA-"):
        matches = sorted(i for i in ids if i.startswith(prefix))
        if matches:
            return matches[0]
    return sorted(ids)[0]


def _remediation(entries: list[Vuln], component: Component) -> str:
    fixed: set[str] = set()
    last_affected: set[str] = set()
    for vuln in entries:
        for affected in vuln.get("affected") or []:
            if component.package and affected.get("package", {}).get("name") != component.package:
                continue
            for rng in affected.get("ranges") or []:
                for event in rng.get("events") or []:
                    if "fixed" in event:
                        fixed.add(event["fixed"])
                    if "last_affected" in event:
                        last_affected.add(event["last_affected"])

    current = component.version
    candidates = [v for v in fixed if current is None or is_newer(v, current)]
    if candidates:
        target = release_of(min(candidates, key=semver_key))
        return f"Upgrade {component.name} to {target} or later."
    if last_affected:
        newest = max(last_affected, key=semver_key)
        return f"Upgrade {component.name} to a release newer than {newest}."
    return (
        "OSV lists no fixed release yet. Limit exposure (loopback only, authentication in "
        "front) and watch the advisory."
    )
