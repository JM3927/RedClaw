"""RedClaw command-line interface."""

from typing import Annotated

import httpx
import typer
from rich.console import Console

from redclaw import __version__, report, scope
from redclaw.detectors import ollama
from redclaw.feeds import osv
from redclaw.models import Component, Finding, Severity

app = typer.Typer(
    help="Automated red-teaming for local AI deployments.",
    no_args_is_help=True,
    add_completion=True,
)


def make_client() -> httpx.Client:
    """HTTP client used for every request; tests replace this with a mock transport."""
    return httpx.Client(headers={"User-Agent": f"redclaw/{__version__}"}, follow_redirects=False)


def _base_url(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"  # bare IPv6 literal
    return f"http://{host}:{port}"


@app.command()
def scan(
    host: Annotated[str, typer.Option(help="Host to scan. Loopback only unless --allow.")] = (
        "127.0.0.1"
    ),
    ollama_port: Annotated[int, typer.Option(help="Ollama API port.")] = ollama.DEFAULT_PORT,
    allow: Annotated[
        list[str] | None,
        typer.Option(help="Extra host you are authorized to scan. Repeatable."),
    ] = None,
    offline: Annotated[bool, typer.Option(help="Skip CVE lookups (no internet access).")] = False,
    json_output: Annotated[bool, typer.Option("--json", help="Print a JSON report.")] = False,
    fail_on: Annotated[
        Severity | None,
        typer.Option(help="Exit with code 1 if any finding is at least this severe."),
    ] = None,
) -> None:
    """Detect local AI services, check them, and look up known CVEs."""
    status = Console(stderr=True)
    out = Console()

    try:
        scope.check(host, allow or [])
    except scope.OutOfScopeError as err:
        status.print(f"[red]Refusing to scan:[/red] {err}")
        raise typer.Exit(2) from None

    components: list[Component] = []
    findings: list[Finding] = []

    with make_client() as client:
        base_url = _base_url(host, ollama_port)
        component = ollama.detect(client, base_url)
        if component is None:
            status.print(f"[dim]No Ollama server answered at {base_url}.[/dim]")
        else:
            components.append(component)
            findings.extend(ollama.check_auth(client, component))
            findings.extend(_cve_findings(client, component, offline, status))

    findings.sort(key=lambda f: (-f.severity.rank, f.id))

    if json_output:
        typer.echo(report.to_json(findings, components))
    else:
        report.render_table(findings, components, out)

    if fail_on is not None and any(f.severity.rank >= fail_on.rank for f in findings):
        raise typer.Exit(1)


def _cve_findings(
    client: httpx.Client, component: Component, offline: bool, status: Console
) -> list[Finding]:
    if offline:
        return []
    if not (component.version and component.ecosystem and component.package):
        status.print(f"[yellow]Skipping CVE lookup: no version for {component.name}.[/yellow]")
        return []
    try:
        vulns = osv.query(client, component.ecosystem, component.package, component.version)
    except (httpx.HTTPError, ValueError) as err:
        status.print(f"[yellow]CVE lookup failed ({err}); showing local checks only.[/yellow]")
        return []
    return osv.to_findings(vulns, component)


@app.command()
def version() -> None:
    """Print the RedClaw version."""
    typer.echo(__version__)


if __name__ == "__main__":
    app()
