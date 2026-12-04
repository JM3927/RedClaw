import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def osv_response() -> dict:
    return json.loads((FIXTURES / "osv_ollama_0.1.33.json").read_text(encoding="utf-8"))


def fake_ollama(
    version: str = "0.1.33",
    tags_status: int = 200,
    osv: dict | None = None,
    osv_status: int = 200,
) -> Callable[[httpx.Request], httpx.Response]:
    """A mock transport handler that plays Ollama on :11434 and OSV.dev."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.osv.dev":
            return httpx.Response(osv_status, json=osv if osv is not None else {})
        if request.url.port != 11434:
            raise httpx.ConnectError("connection refused", request=request)
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": version})
        if request.url.path == "/api/tags":
            return httpx.Response(tags_status, json={"models": [{"name": "llama3:8b"}]})
        return httpx.Response(404)

    return handler


def client_for(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))
