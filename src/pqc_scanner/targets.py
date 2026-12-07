from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from .errors import TargetError


@dataclass(frozen=True, slots=True)
class Target:
    original: str
    host: str
    port: int

    @property
    def display(self) -> str:
        return self.original


def parse_target(value: str, default_port: int) -> Target:
    raw = value.strip()
    if not raw:
        raise TargetError("target is empty")
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            raise TargetError(f"invalid IPv6 target: {value!r}")
        host = raw[1:end]
        suffix = raw[end + 1 :]
        if suffix and not suffix.startswith(":"):
            raise TargetError(f"invalid target suffix: {value!r}")
        port_text = suffix[1:] if suffix else ""
        port = _parse_port(port_text, default_port, value)
    elif raw.count(":") == 1:
        host, port_text = raw.rsplit(":", 1)
        port = _parse_port(port_text, default_port, value)
    elif raw.count(":") > 1:
        try:
            ipaddress.IPv6Address(raw)
        except ValueError as exc:
            raise TargetError(f"unbracketed IPv6 with port is ambiguous: {value!r}") from exc
        host, port = raw, default_port
    else:
        host, port = raw, default_port
    if not host:
        raise TargetError(f"target host is empty: {value!r}")
    return Target(raw, host, port)


def _parse_port(value: str, default: int, target: str) -> int:
    if not value:
        return default
    try:
        port = int(value)
    except ValueError as exc:
        raise TargetError(f"invalid port in target {target!r}") from exc
    if not 1 <= port <= 65535:
        raise TargetError(f"port out of range in target {target!r}")
    return port


def read_target_list(path: str | Path) -> list[str]:
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise TargetError(f"cannot read target list {path!s}: {exc}") from exc
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def collect_targets(
    values: Iterable[str],
    target_list: str | Path | None,
    default_port: int,
) -> list[Target]:
    raw: list[str] = list(values)
    if target_list is not None:
        raw.extend(read_target_list(target_list))
    if not raw:
        raise TargetError("at least one target or target list is required")
    seen: set[tuple[str, int]] = set()
    targets: list[Target] = []
    for value in raw:
        target = parse_target(value, default_port)
        key = (target.host.lower(), target.port)
        if key not in seen:
            seen.add(key)
            targets.append(target)
    return targets


def resolve_target(target: Target) -> list[tuple[int, str]]:
    try:
        infos = socket.getaddrinfo(target.host, target.port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetError(f"cannot resolve {target.host}: {exc}") from exc
    results: list[tuple[int, str]] = []
    for family, _, _, _, address in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            host = str(address[0])
            if family == socket.AF_INET6:
                scope = cast(tuple[str, int, int, int], address)[3]
                if scope and "%" not in host:
                    host = f"{host}%{scope}"
            item = (family, host)
            if item not in results:
                results.append(item)
    if not results:
        raise TargetError(f"{target.host} has no IPv4 or IPv6 addresses")
    return results
