"""Ollama: detect the server, read its version, check for unauthenticated access.

Only read-only endpoints are called (GET /api/version, GET /api/tags).
"""

from __future__ import annotations

import httpx

from redclaw.models import Component, Finding, Severity

DEFAULT_PORT = 11434
ECOSYSTEM = "Go"
PACKAGE = "github.com/ollama/ollama"


def detect(client: httpx.Client, base_url: str) -> Component | None:
    """Return the Ollama component at base_url, or None if nothing answers like Ollama."""
    try:
        response = client.get(f"{base_url}/api/version", timeout=3.0)
    except httpx.HTTPError:
        return None
    if response.status_code != 200:
        return None
    try:
        data = response.json()
    except ValueError:
        return None
    if not isinstance(data, dict) or "version" not in data:
        return None
    version = data.get("version")
    return Component(
        name="ollama",
        version=version if isinstance(version, str) and version else None,
        endpoint=base_url,
        ecosystem=ECOSYSTEM,
        package=PACKAGE,
    )


def check_auth(client: httpx.Client, component: Component) -> list[Finding]:
    """Flag an Ollama API that lists models without any credentials."""
    try:
        response = client.get(f"{component.endpoint}/api/tags", timeout=5.0)
    except httpx.HTTPError:
        return []
    if response.status_code != 200:
        return []

    try:
        models = response.json().get("models") or []
    except (ValueError, AttributeError):
        models = []

    return [
        Finding(
            id="REDCLAW-OLLAMA-NOAUTH",
            title="Ollama API answers without authentication",
            severity=Severity.MEDIUM,
            component=_label(component),
            source="ollama.auth",
            description=(
                f"GET {component.endpoint}/api/tags returned 200 without credentials "
                f"({len(models)} model(s) listed). Ollama has no built-in authentication, so "
                "anything that can reach this port can list, pull, push and delete models and "
                "run inference. If the port is reachable beyond this machine, treat this as high."
            ),
            references=[
                "https://docs.ollama.com/faq",
                "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/",
            ],
            remediation=(
                "Keep Ollama on loopback (OLLAMA_HOST=127.0.0.1:11434). With podman, publish "
                "the port as 127.0.0.1:11434:11434, never 11434:11434. If remote access is "
                "needed, put an authenticating reverse proxy (Caddy or nginx with basic auth "
                "or OIDC) in front of it."
            ),
        )
    ]


def _label(component: Component) -> str:
    return f"{component.name} {component.version}" if component.version else component.name
