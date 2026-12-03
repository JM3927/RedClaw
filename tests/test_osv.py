import json

import httpx
from conftest import client_for

from redclaw.feeds import osv
from redclaw.models import Component, Severity

OLLAMA = Component(
    name="ollama",
    version="0.1.33",
    endpoint="http://127.0.0.1:11434",
    ecosystem="Go",
    package="github.com/ollama/ollama",
)


def test_aliases_are_merged_into_one_finding_per_cve(osv_response):
    findings = osv.to_findings(osv_response["vulns"], OLLAMA)
    assert len(osv_response["vulns"]) == 6
    assert sorted(f.id for f in findings) == ["CVE-2024-37032", "CVE-2025-0315", "CVE-2026-7482"]


def test_merged_finding_details(osv_response):
    by_id = {f.id: f for f in osv.to_findings(osv_response["vulns"], OLLAMA)}
    probllama = by_id["CVE-2024-37032"]
    assert set(probllama.aliases) == {"GHSA-8hqg-whrw-pv92", "GO-2024-2901"}
    assert probllama.remediation == "Upgrade ollama to 0.1.34 or later."
    assert not probllama.title.endswith("github.com/ollama/ollama")  # GHSA summary preferred


def test_last_affected_only_gives_newer_than_advice(osv_response):
    by_id = {f.id: f for f in osv.to_findings(osv_response["vulns"], OLLAMA)}
    assert by_id["CVE-2025-0315"].remediation == "Upgrade ollama to a release newer than 0.3.14."


def test_findings_sorted_by_severity(osv_response):
    findings = osv.to_findings(osv_response["vulns"], OLLAMA)
    ranks = [f.severity.rank for f in findings]
    assert ranks == sorted(ranks, reverse=True)
    assert findings[0].severity is not Severity.UNKNOWN


def test_query_follows_pagination():
    pages = [
        {"vulns": [{"id": "GHSA-aaaa"}], "next_page_token": "p2"},
        {"vulns": [{"id": "GHSA-bbbb"}]},
    ]
    seen_tokens = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen_tokens.append(body.get("page_token"))
        assert body["package"] == {"name": "github.com/ollama/ollama", "ecosystem": "Go"}
        assert body["version"] == "0.1.33"
        return httpx.Response(200, json=pages[len(seen_tokens) - 1])

    with client_for(handler) as client:
        vulns = osv.query(client, "Go", "github.com/ollama/ollama", "0.1.33")
    assert [v["id"] for v in vulns] == ["GHSA-aaaa", "GHSA-bbbb"]
    assert seen_tokens == [None, "p2"]


def test_no_fix_listed():
    vulns = [{"id": "GHSA-zzzz", "affected": [{"package": {"name": OLLAMA.package}}]}]
    (finding,) = osv.to_findings(vulns, OLLAMA)
    assert finding.remediation.startswith("OSV lists no fixed release yet")
    assert finding.severity is Severity.UNKNOWN


def test_prerelease_fix_is_advised_as_its_release():
    vulns = [
        {
            "id": "GHSA-pre1",
            "affected": [
                {
                    "package": {"name": OLLAMA.package},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.4.0-ci1"}]}],
                }
            ],
        }
    ]
    (finding,) = osv.to_findings(vulns, OLLAMA)
    assert finding.remediation == "Upgrade ollama to 0.4.0 or later."
