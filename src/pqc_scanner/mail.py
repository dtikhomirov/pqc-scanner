from __future__ import annotations

import socket
import ssl
import time
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from functools import partial
from pathlib import Path

from .endpoint_scan import scan_endpoints
from .errors import ScanError
from .models import Scan, ScanResult, ScanType, TLSObservation
from .scanner import _tls_result
from .targets import Target
from .tls_audit import _probe_one, make_tls_inventory


class MailMode(StrEnum):
    SMTP_STARTTLS = "smtp-starttls"
    SMTP_TLS = "smtp-tls"
    IMAP_STARTTLS = "imap-starttls"
    IMAP_TLS = "imap-tls"
    POP3_STARTTLS = "pop3-starttls"
    POP3_TLS = "pop3-tls"

    @property
    def default_port(self) -> int:
        return {
            "smtp-starttls": 25,
            "smtp-tls": 465,
            "imap-starttls": 143,
            "imap-tls": 993,
            "pop3-starttls": 110,
            "pop3-tls": 995,
        }[self.value]


def audit_mail(
    targets: Iterable[str],
    *,
    mode: MailMode = MailMode.SMTP_STARTTLS,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 4,
    all_addresses: bool = False,
) -> Scan:
    """Audit the specified mail services without authenticating or sending mail."""
    return scan_endpoints(
        ScanType.MAIL,
        targets,
        partial(_probe_mail, mode=mode),
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
        default_port=mode.default_port,
    )


@dataclass(slots=True)
class _StartTLS:
    mode: MailMode
    timeout: float
    advertised: bool | None = None
    accepted: bool | None = None

    def __call__(self, sock: socket.socket) -> None:
        peer = _MailPeer(sock, time.monotonic() + self.timeout)
        if self.mode is MailMode.SMTP_STARTTLS:
            peer.smtp_reply(b"220")
            peer.send(b"EHLO scanner.invalid")
            capabilities = peer.smtp_reply(b"250")[1:]
            self.advertised = any(line.strip().upper() == b"STARTTLS" for line in capabilities)
            if self.advertised:
                peer.send(b"STARTTLS")
                peer.smtp_reply(b"220")
        elif self.mode is MailMode.IMAP_STARTTLS:
            if not peer.line().upper().startswith(b"* OK"):
                raise ScanError("IMAP server did not return an unauthenticated OK greeting")
            peer.send(b"a001 CAPABILITY")
            capabilities = peer.imap_reply(b"A001")
            cap_lines = [
                line.split()[2:] for line in capabilities if line.startswith(b"* CAPABILITY ")
            ]
            if not cap_lines:
                raise ScanError("IMAP server did not return capabilities")
            self.advertised = any(b"STARTTLS" in line for line in cap_lines)
            if self.advertised:
                peer.send(b"a002 STARTTLS")
                peer.imap_reply(b"A002")
        else:
            peer.pop3_reply()
            peer.send(b"CAPA")
            peer.pop3_reply()
            self.advertised = any(line.strip().upper() == b"STLS" for line in peer.pop3_list())
            if self.advertised:
                peer.send(b"STLS")
                peer.pop3_reply()
        if not self.advertised:
            raise ScanError(f"{self.mode} was not advertised")
        self.accepted = True
        sock.settimeout(self.timeout)


@dataclass(frozen=True, slots=True)
class _MailPeer:
    sock: socket.socket
    deadline: float

    def _time_left(self) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("mail capability exchange timed out")
        self.sock.settimeout(remaining)

    def send(self, command: bytes) -> None:
        self._time_left()
        self.sock.sendall(command + b"\r\n")

    def line(self) -> bytes:
        line = bytearray()
        for _ in range(4096):
            self._time_left()
            byte = self.sock.recv(1)
            if not byte:
                raise ScanError("mail server closed the connection before TLS")
            line.extend(byte)
            if line.endswith(b"\r\n"):
                return bytes(line[:-2])
        raise ScanError("mail response line exceeds the scan limit")

    def smtp_reply(self, code: bytes) -> list[bytes]:
        replies = []
        for _ in range(64):
            line = self.line()
            if line[:3] != code or (len(line) > 3 and line[3:4] not in (b" ", b"-")):
                raise ScanError(f"SMTP did not return expected status {code.decode()}")
            replies.append(line[4:])
            if line[3:4] != b"-":
                return replies
        raise ScanError("SMTP multiline response exceeds the scan limit")

    def imap_reply(self, tag: bytes) -> list[bytes]:
        replies: list[bytes] = []
        for _ in range(64):
            line = self.line().upper()
            if line.startswith(tag + b" "):
                if line.split()[1:2] != [b"OK"]:
                    raise ScanError("IMAP capability or STARTTLS command was rejected")
                return replies
            replies.append(line)
        raise ScanError("IMAP multiline response exceeds the scan limit")

    def pop3_reply(self) -> None:
        if self.line().split(None, 1)[:1] != [b"+OK"]:
            raise ScanError("POP3 greeting, CAPA or STLS did not return +OK")

    def pop3_list(self) -> list[bytes]:
        replies: list[bytes] = []
        for _ in range(64):
            line = self.line()
            if line == b".":
                return replies
            replies.append(line)
        raise ScanError("POP3 multiline response exceeds the scan limit")


def _probe_mail(
    target: Target,
    family: int,
    address: str,
    timeout: float,
    *,
    mode: MailMode,
) -> ScanResult:
    observations: list[TLSObservation] = []
    certificates: list[bytes] = []
    upgrades: list[dict[str, str | bool | None]] = []
    for version, label in (
        (ssl.TLSVersion.TLSv1_3, "TLS 1.3"),
        (ssl.TLSVersion.TLSv1_2, "TLS 1.2"),
    ):
        preflight = _StartTLS(mode, timeout) if mode.value.endswith("-starttls") else None
        observation, ders = _probe_one(
            address,
            target.port,
            version,
            label,
            None,
            target.host,
            family,
            timeout,
            before_tls=preflight,
            alpn=(),
        )
        observations.append(observation)
        certificates.extend(ders)
        if preflight is not None:
            upgrades.append(
                {
                    "version_offer": label,
                    "advertised": preflight.advertised,
                    "accepted": preflight.accepted,
                    "error": observation.error,
                }
            )
            if preflight.advertised is False:
                break
    inventory = make_tls_inventory(
        target.host,
        target.port,
        address,
        observations,
        certificates,
        warnings=(ssl.OPENSSL_VERSION,),
    )
    result = _tls_result(target, inventory)
    if result.inventory is not None:
        result.inventory["mode"] = mode.value
        result.inventory["upgrade_attempts"] = upgrades
    result.protocol = mode.value
    return result
