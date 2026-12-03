import json

import httpx
import pytest
from conftest import fake_ollama
from typer.testing import CliRunner

from redclaw import cli

runner = CliRunner()


@pytest.fixture
def mock_network(monkeypatch):
    """Point the CLI's HTTP client at a fake Ollama + OSV."""

    def install(handler):
        monkeypatch.setattr(
            cli, "make_client", lambda: httpx.Client(transport=httpx.MockTransport(handler))
        )

    return install


def test_scan_json_report(mock_network, osv_response):
    mock_network(fake_ollama(osv=osv_response))
    result = runner.invoke(cli.app, ["scan", "--json"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    ids = [f["id"] for f in report["findings"]]
    assert "REDCLAW-OLLAMA-NOAUTH" in ids
    assert "CVE-2024-37032" in ids
    assert report["components"][0]["version"] == "0.1.33"


def test_scan_table_output(mock_network, osv_response):
    mock_network(fake_ollama(osv=osv_response))
    result = runner.invoke(cli.app, ["scan"])
    assert result.exit_code == 0, result.output
    assert "CVE-2024-37032" in result.stdout
    assert "ollama 0.1.33" in result.stdout


def test_fail_on_sets_exit_code(mock_network, osv_response):
    mock_network(fake_ollama(osv=osv_response))
    assert runner.invoke(cli.app, ["scan", "--fail-on", "high"]).exit_code == 1
    assert runner.invoke(cli.app, ["scan", "--fail-on", "critical", "--offline"]).exit_code == 0


def test_offline_skips_cve_lookup(mock_network):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host != "api.osv.dev", "offline scan must not call OSV"
        return fake_ollama()(request)

    mock_network(handler)
    result = runner.invoke(cli.app, ["scan", "--offline", "--json"])
    assert result.exit_code == 0, result.output
    assert [f["id"] for f in json.loads(result.stdout)["findings"]] == ["REDCLAW-OLLAMA-NOAUTH"]


def test_osv_outage_keeps_local_findings(mock_network):
    mock_network(fake_ollama(osv_status=503))
    result = runner.invoke(cli.app, ["scan", "--json"])
    assert result.exit_code == 0, result.output
    assert [f["id"] for f in json.loads(result.stdout)["findings"]] == ["REDCLAW-OLLAMA-NOAUTH"]


def test_remote_host_is_refused_without_allow(mock_network):
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request may be sent to an out-of-scope host")

    mock_network(handler)
    result = runner.invoke(cli.app, ["scan", "--host", "192.168.1.50"])
    assert result.exit_code == 2


def test_nothing_running(mock_network):
    mock_network(fake_ollama())
    result = runner.invoke(cli.app, ["scan", "--ollama-port", "9999"])
    assert result.exit_code == 0
    assert "No findings" in result.stdout
