"""Core data types shared by detectors, feeds and reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher is worse. UNKNOWN ranks between LOW and INFO."""
        return _RANK[self]

    @classmethod
    def parse(cls, value: str | None) -> Severity:
        if not value:
            return cls.UNKNOWN
        value = value.strip().lower()
        if value == "moderate":  # GitHub advisories say MODERATE
            return cls.MEDIUM
        try:
            return cls(value)
        except ValueError:
            return cls.UNKNOWN


_RANK = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.UNKNOWN: 1,
    Severity.INFO: 0,
}


@dataclass(frozen=True)
class Component:
    """A piece of software found running on a target."""

    name: str
    version: str | None
    endpoint: str
    # Where to look it up in vulnerability databases, e.g. ("Go", "github.com/ollama/ollama").
    ecosystem: str | None = None
    package: str | None = None


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    component: str
    source: str  # which check produced it, e.g. "ollama.auth" or "osv"
    description: str = ""
    aliases: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    remediation: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = str(self.severity)
        return data
