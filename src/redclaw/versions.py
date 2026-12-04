"""Minimal semver ordering, enough to compare versions found in OSV ranges.

Go and many AI tools use semver ("0.1.34", "0.4.0-ci1", "v1.2.3"), which
Python's PEP 440 parsers reject, so we keep our own small comparator.
"""

from __future__ import annotations


def semver_key(version: str) -> tuple:
    v = version.strip().lstrip("vV")
    core, _, pre = v.partition("-")
    core = core.split("+", 1)[0]
    nums: list[int] = []
    for part in core.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    while len(nums) < 3:
        nums.append(0)
    # A release sorts after its pre-releases: 0.4.0-ci1 < 0.4.0.
    pre_parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".") if pre)
    return (tuple(nums), 0 if pre else 1, pre_parts)


def release_of(version: str) -> str:
    """Drop pre-release and build tags: "0.4.0-ci1" -> "0.4.0" (the release users install)."""
    return version.strip().split("-", 1)[0].split("+", 1)[0]


def is_newer(a: str, b: str) -> bool:
    """True if version a is strictly newer than version b."""
    return semver_key(a) > semver_key(b)
