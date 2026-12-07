from __future__ import annotations

import secrets
import socket
import struct
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .endpoint_scan import record_algorithms, scan_endpoints
from .errors import ScanError
from .models import Algorithm, Scan, ScanResult, ScanType
from .targets import Target

_HEADER = struct.Struct("!8s8sBBBBII")
_SA, _KE, _NONCE, _NOTIFY = 33, 34, 40, 41
_INTERMEDIATE = 16438
_PQC = {35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}
_NOTIFICATIONS = {
    14: "NO_PROPOSAL_CHOSEN",
    17: "INVALID_KE_PAYLOAD",
    16390: "COOKIE",
    16435: "USE_PPK",
    _INTERMEDIATE: "INTERMEDIATE_EXCHANGE_SUPPORTED",
    16445: "USE_PPK_INT",
}


def audit_ikev2(
    targets: Iterable[str],
    *,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 4,
    all_addresses: bool = False,
) -> Scan:
    """Observe IKE_SA_INIT only; never send IKE_AUTH or create a tunnel."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ec  # noqa: F401
    except ImportError as exc:
        raise ValueError("IKEv2 audit requires pqc-scanner[external]") from exc

    return scan_endpoints(
        ScanType.IKEV2,
        targets,
        _probe,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
    )


@dataclass(frozen=True, slots=True)
class _Transform:
    kind: int
    identifier: int
    key_length: int | None = None


def _proposals(additional: bool) -> tuple[tuple[_Transform, ...], ...]:
    common = (_Transform(2, 5), _Transform(4, 19))
    extra = tuple(_Transform(6, item) for item in (36, 37, 35)) if additional else ()
    return (
        (_Transform(1, 20, 128), *common, *extra),
        (_Transform(1, 12, 128), *common, _Transform(3, 12), *extra),
    )


def _request(spi: bytes, public_key: bytes, nonce: bytes, additional: bool) -> bytes:
    proposals = _proposals(additional)
    entries = []
    for number, proposal in enumerate(proposals, 1):
        body = bytearray()
        for index, transform in enumerate(proposal, 1):
            attribute = (
                struct.pack("!HH", 0x800E, transform.key_length)
                if transform.key_length is not None
                else b""
            )
            body.extend(
                struct.pack(
                    "!BBHBBH",
                    3 if index < len(proposal) else 0,
                    0,
                    8 + len(attribute),
                    transform.kind,
                    0,
                    transform.identifier,
                )
            )
            body.extend(attribute)
        entries.append(
            struct.pack(
                "!BBHBBBB",
                2 if number < len(proposals) else 0,
                0,
                8 + len(body),
                number,
                1,
                0,
                len(proposal),
            )
            + body
        )
    payloads = [(_SA, b"".join(entries)), (_KE, b"\x00\x13\x00\x00" + public_key), (_NONCE, nonce)]
    if additional:
        payloads.append((_NOTIFY, struct.pack("!BBH", 0, 0, _INTERMEDIATE)))
    wire = b"".join(
        struct.pack("!BBH", payloads[i + 1][0] if i + 1 < len(payloads) else 0, 0, len(body) + 4)
        + body
        for i, (_, body) in enumerate(payloads)
    )
    return _HEADER.pack(spi, b"\x00" * 8, _SA, 0x20, 34, 0x08, 0, _HEADER.size + len(wire)) + wire


def _parse_transforms(body: bytes, additional: bool) -> list[_Transform]:
    if len(body) < 8:
        raise ScanError("truncated IKE SA proposal")
    following, _, length, number, protocol, spi_len, count = struct.unpack_from("!BBHBBBB", body)
    offered = _proposals(additional)
    if (
        following
        or length != len(body)
        or not 1 <= number <= len(offered)
        or protocol != 1
        or spi_len
    ):
        raise ScanError("invalid IKE SA proposal selection")
    result: list[_Transform] = []
    kinds: set[int] = set()
    offset = 8
    for index in range(count):
        if offset + 8 > length:
            raise ScanError("truncated IKE transform")
        next_flag, _, size, kind, _, identifier = struct.unpack_from("!BBHBBH", body, offset)
        if (
            size < 8
            or offset + size > length
            or kind in kinds
            or next_flag != (3 if index + 1 < count else 0)
        ):
            raise ScanError("invalid IKE transform")
        attributes = body[offset + 8 : offset + size]
        key_length = None
        if attributes:
            if len(attributes) != 4 or attributes[:2] != b"\x80\x0e":
                raise ScanError("unexpected IKE transform attributes")
            key_length = int.from_bytes(attributes[2:], "big")
        transform = _Transform(kind, identifier, key_length)
        if transform not in offered[number - 1]:
            raise ScanError("IKE response selected a transform that was not offered")
        result.append(transform)
        kinds.add(kind)
        offset += size
    required = {item.kind for item in offered[number - 1]}
    if kinds != required or offset != length:
        raise ScanError("incomplete IKE transform selection")
    return result


def _response(data: bytes, spi: bytes, additional: bool) -> tuple[list[_Transform], list[int]]:
    from cryptography.hazmat.primitives.asymmetric import ec

    if len(data) < _HEADER.size:
        raise ScanError("truncated IKE response header")
    initiator, responder, kind, version, exchange, flags, msg_id, length = _HEADER.unpack_from(data)
    if (
        initiator != spi
        or version >> 4 != 2
        or exchange != 34
        or not flags & 0x20
        or flags & 0x08
        or msg_id != 0
        or length != len(data)
    ):
        raise ScanError("response does not match the IKE_SA_INIT probe")
    offset = _HEADER.size
    notifications: list[int] = []
    transforms: list[_Transform] = []
    public_key = None
    nonce = False
    while kind:
        if offset + 4 > length:
            raise ScanError("truncated IKE payload")
        following, flags, size = struct.unpack_from("!BBH", data, offset)
        if size < 4 or offset + size > length:
            raise ScanError("invalid IKE payload length")
        body = data[offset + 4 : offset + size]
        if kind == _SA:
            if transforms:
                raise ScanError("duplicate IKE SA payload")
            transforms = _parse_transforms(body, additional)
        elif kind == _KE:
            if len(body) != 68 or body[:2] != b"\x00\x13" or public_key is not None:
                raise ScanError("invalid IKE key exchange payload")
            public_key = body[4:]
        elif kind == _NONCE:
            if nonce or not 16 <= len(body) <= 256:
                raise ScanError("invalid IKE nonce payload")
            nonce = True
        elif kind == _NOTIFY:
            if len(body) < 4 or 4 + body[1] > len(body):
                raise ScanError("truncated IKE notification")
            notifications.append(int.from_bytes(body[2:4], "big"))
        elif flags & 0x80:
            raise ScanError(f"unrecognized critical IKE payload {kind}")
        kind = following
        offset += size
    if offset != length:
        raise ScanError("unexpected trailing data in IKE response")
    if transforms:
        if public_key is None or not nonce or responder == bytes(8):
            raise ScanError("IKE SA response is missing a matching KE, nonce or responder SPI")
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + public_key)
        except ValueError as exc:
            raise ScanError("invalid IKE ECP256 public key") from exc
        if additional and _INTERMEDIATE not in notifications:
            raise ScanError("IKE responder selected ADDKE without agreeing to IKE_INTERMEDIATE")
    elif not notifications:
        raise ScanError("IKE response contained neither an SA selection nor a notification")
    return transforms, notifications


def _probe(target: Target, family: int, address: str, timeout: float) -> ScanResult:
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    result = ScanResult(target.original, protocol="IKEv2")
    nat_t = target.port == 4500
    marker = bytes(4) if nat_t else b""
    attempts: list[dict[str, object]] = []
    failures: list[str] = []
    for additional in (True, False):
        spi = secrets.token_bytes(8)
        key = ec.generate_private_key(ec.SECP256R1())
        public = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)[1:]
        packet = _request(spi, public, secrets.token_bytes(32), additional)
        attempt: dict[str, object] = {
            "profile": "ECP256 plus ML-KEM ADDKE" if additional else "ECP256",
        }
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.connect((address, target.port))
                sock.send(marker + packet)
                data = sock.recv(65535)
            if marker and not data.startswith(marker):
                raise ScanError("UDP/4500 response had no IKE Non-ESP marker")
            selected, notifications = _response(data[len(marker) :], spi, additional)
        except (OSError, ScanError) as exc:
            attempt["error"] = str(exc)
            failures.append(str(exc))
        else:
            names = [_NOTIFICATIONS.get(code, f"NOTIFY_{code}") for code in notifications]
            attempt["notifications"] = [
                {"code": code, "name": name}
                for code, name in zip(notifications, names, strict=True)
            ]
            attempt["transforms"] = [
                {"type": item.kind, "id": item.identifier, "key_length": item.key_length}
                for item in selected
            ]
            if selected:
                result.evidence = "selected"
                pqc = [item.identifier for item in selected if item.kind == 6]
                if pqc:
                    record_algorithms(
                        result,
                        (
                            Algorithm(
                                f"ECP256 + {_PQC[pqc[0]]}",
                                True,
                                hybrid=True,
                                codepoint=pqc[0],
                                components=("ECP256", _PQC[pqc[0]]),
                            ),
                        ),
                    )
                else:
                    record_algorithms(result, (Algorithm("ECP256", False, codepoint=19),))
            else:
                failures.extend(names)
                if result.evidence is None:
                    result.evidence = "observed"
        attempts.append(attempt)
    if result.evidence != "selected":
        result.error = "no matching IKE SA proposal selected: " + "; ".join(dict.fromkeys(failures))
    result.inventory = {
        "attempts": attempts,
        "nat_traversal_marker": nat_t,
        "ike_intermediate_attempted": False,
        "ike_auth_attempted": False,
    }
    return result
