"""Render scan results for humans (rich table) or machines (JSON)."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import UTC, datetime

from rich.console import Console
from rich.table import Table

from redclaw import __version__
from redclaw.models import Component, Finding, Severity

_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.UNKNOWN: "dim",
    Severity.INFO: "dim",
}


def render_table(findings: list[Finding], components: list[Component], console: Console) -> None:
    for component in components:
        console.print(
            f"[bold]Found[/bold] {component.name} {component.version or '(unknown version)'} "
            f"at {component.endpoint}"
        )
    if not findings:
        console.print("[green]No findings.[/green]")
        return

    table = Table(title=f"RedClaw findings ({len(findings)})", show_lines=False)
    table.add_column("Severity")
    table.add_column("ID", no_wrap=True)
    table.add_column("Title")
    table.add_column("Fix")
    for finding in findings:
        table.add_row(
            f"[{_STYLE[finding.severity]}]{finding.severity}[/]",
            finding.id,
            finding.title,
            finding.remediation,
        )
    console.print(table)
    console.print(_summary(findings))


def to_json(findings: list[Finding], components: list[Component]) -> str:
    return json.dumps(
        {
            "tool": "redclaw",
            "version": __version__,
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "components": [asdict(c) for c in components],
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
    )


def _summary(findings: list[Finding]) -> str:
    counts: dict[Severity, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    parts = [f"[{_STYLE[s]}]{counts[s]} {s}[/]" for s in sorted(counts, key=lambda s: -s.rank)]
    return "Summary: " + ", ".join(parts)
