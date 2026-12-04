import httpx
from conftest import client_for, fake_ollama

from redclaw.detectors import ollama
from redclaw.models import Severity

BASE = "http://127.0.0.1:11434"


def test_detect_reads_version():
    with client_for(fake_ollama(version="0.1.33")) as client:
        component = ollama.detect(client, BASE)
    assert component is not None
    assert component.version == "0.1.33"
    assert component.package == "github.com/ollama/ollama"


def test_detect_returns_none_when_nothing_listens():
    with client_for(fake_ollama()) as client:
        assert ollama.detect(client, "http://127.0.0.1:9999") is None


def test_detect_ignores_non_ollama_json():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=["not", "ollama"])

    with client_for(handler) as client:
        assert ollama.detect(client, BASE) is None


def test_unauthenticated_api_is_flagged():
    with client_for(fake_ollama()) as client:
        component = ollama.detect(client, BASE)
        findings = ollama.check_auth(client, component)
    assert [f.id for f in findings] == ["REDCLAW-OLLAMA-NOAUTH"]
    assert findings[0].severity is Severity.MEDIUM
    assert "1 model(s)" in findings[0].description


def test_auth_protected_api_is_not_flagged():
    with client_for(fake_ollama(tags_status=401)) as client:
        component = ollama.detect(client, BASE)
        assert ollama.check_auth(client, component) == []
