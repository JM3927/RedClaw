"""Scope guard: RedClaw only touches loopback or explicitly allow-listed hosts."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable


class OutOfScopeError(Exception):
    pass


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def check(host: str, allow: Iterable[str] = ()) -> None:
    """Raise OutOfScopeError unless `host` is loopback or listed in `allow`.

    Hostnames are compared literally and never resolved, so a DNS name that
    happens to point at 127.0.0.1 still has to be allow-listed by name.
    """
    allowed = {a.strip().lower() for a in allow}
    if _is_loopback(host) or host.lower() in allowed:
        return
    raise OutOfScopeError(
        f"{host!r} is not a loopback address. Only scan systems you own or are "
        f"authorized to test; pass --allow {host} to scan it anyway."
    )
