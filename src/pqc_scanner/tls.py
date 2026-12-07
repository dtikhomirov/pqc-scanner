from __future__ import annotations

import ipaddress
import os
import socket
import struct
import time
from dataclasses import dataclass

from .errors import ScanError
from .models import Algorithm

_TLS_ALERT = 21
_TLS_HANDSHAKE = 22
_SERVER_HELLO = 2
_HELLO_RETRY_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)
_GREASE = 0x0A0A


@dataclass(frozen=True, slots=True)
class TLSResponse:
    supported: bool
    selected_group: int | None
    hello_retry_request: bool
    alert_description: int | None = None


def probe_tls(
    host: str,
    port: int,
    group: Algorithm,
    *,
    family: int = 0,
    timeout: float = 5.0,
    server_name: str | None = None,
) -> TLSResponse:
    assert group.codepoint is not None
    hello = build_client_hello(host if server_name is None else server_name, group.codepoint)
    try:
        if family:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((host, port))
                sock.sendall(hello)
                return read_server_response(sock, group.codepoint)
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(hello)
            return read_server_response(sock, group.codepoint)
    except OSError as exc:
        raise ScanError(str(exc)) from exc


def build_client_hello(server_name: str, group: int) -> bytes:
    random = os.urandom(32)
    session_id = os.urandom(32)
    cipher_suites = struct.pack("!HHH", 0x1301, 0x1302, 0x1303)
    signature_schemes = (
        0x0804,
        0x0805,
        0x0806,
        0x0807,
        0x0808,
        0x0809,
        0x080A,
        0x080B,
        0x0403,
        0x0503,
        0x0603,
        0x0401,
        0x0501,
        0x0601,
        0x0203,
        0x0201,
        0x0904,
        0x0905,
        0x0906,
    )
    extension_parts: list[bytes] = []
    if not _is_ip_literal(server_name):
        extension_parts.append(_extension(0, _server_name_extension(server_name)))
    extension_parts.extend(
        (
            _extension(10, struct.pack("!HH", 2, group)),
            _extension(
                13,
                struct.pack(
                    "!H" + "H" * len(signature_schemes),
                    len(signature_schemes) * 2,
                    *signature_schemes,
                ),
            ),
            _extension(43, struct.pack("!BH", 2, 0x0304)),
            _extension(51, struct.pack("!H", 0)),
            _extension(0x0015, struct.pack("!BH", 1, 0x0000)),
        )
    )
    extensions = b"".join(extension_parts)
    body = b"".join(
        (
            struct.pack("!H", 0x0303),
            random,
            struct.pack("!B", len(session_id)),
            session_id,
            struct.pack("!H", len(cipher_suites)),
            cipher_suites,
            b"\x01\x00",
            struct.pack("!H", len(extensions)),
            extensions,
        )
    )
    handshake = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    return _record(_TLS_HANDSHAKE, handshake)


def _server_name_extension(host: str) -> bytes:
    encoded = host.encode("idna")
    entry = b"\x00" + struct.pack("!H", len(encoded)) + encoded
    return struct.pack("!H", len(entry)) + entry


def _extension(kind: int, payload: bytes) -> bytes:
    return struct.pack("!HH", kind, len(payload)) + payload


def _record(kind: int, payload: bytes) -> bytes:
    return struct.pack("!BHH", kind, 0x0301, len(payload)) + payload


def read_server_response(sock: socket.socket, offered_group: int) -> TLSResponse:
    timeout = sock.gettimeout()
    deadline = None if timeout is None else time.monotonic() + timeout
    handshake = bytearray()
    while True:
        header = _recv_exact(sock, 5, deadline)
        content_type, _, length = struct.unpack("!BHH", header)
        if length == 0 or length > 18432:
            raise ScanError(f"invalid TLS record length {length}")
        payload = _recv_exact(sock, length, deadline)
        if content_type == _TLS_ALERT:
            if len(payload) < 2:
                raise ScanError("truncated TLS alert")
            return TLSResponse(False, None, False, alert_description=payload[1])
        if content_type != _TLS_HANDSHAKE:
            continue
        handshake.extend(payload)
        while len(handshake) >= 4:
            message_type = handshake[0]
            message_length = int.from_bytes(handshake[1:4], "big")
            if message_length > 4 * 1024 * 1024:
                raise ScanError("TLS handshake message is too large")
            end = 4 + message_length
            if end > len(handshake):
                break
            if message_type == _SERVER_HELLO:
                return _parse_server_hello(bytes(handshake[4:end]), offered_group)
            del handshake[:end]


def _parse_server_hello(body: bytes, offered_group: int) -> TLSResponse:
    if len(body) < 38:
        raise ScanError("truncated TLS ServerHello")
    offset = 34
    session_id_length = body[offset]
    offset += 1 + session_id_length
    if offset + 5 > len(body):
        raise ScanError("truncated TLS ServerHello cipher suite")
    offset += 3
    extensions_length = struct.unpack_from("!H", body, offset)[0]
    offset += 2
    end = offset + extensions_length
    if end != len(body):
        raise ScanError("invalid TLS ServerHello extensions length")
    retry = body[2:34] == _HELLO_RETRY_RANDOM
    selected_group: int | None = None
    tls_1_3 = False
    while offset + 4 <= end:
        kind, length = struct.unpack_from("!HH", body, offset)
        offset += 4
        if offset + length > end:
            raise ScanError("truncated TLS ServerHello extension")
        data = body[offset : offset + length]
        if kind == 43 and len(data) == 2:
            tls_1_3 = struct.unpack("!H", data)[0] == 0x0304
        if kind == 51:
            if retry:
                valid_key_share = len(data) == 2
            else:
                key_size = int.from_bytes(data[2:4], "big")
                valid_key_share = key_size > 0 and len(data) == key_size + 4
            if not valid_key_share:
                raise ScanError("invalid TLS ServerHello key share")
            selected_group = struct.unpack_from("!H", data)[0]
        offset += length
    if offset != end:
        raise ScanError("truncated TLS ServerHello extension header")
    return TLSResponse(
        supported=tls_1_3 and selected_group == offered_group,
        selected_group=selected_group,
        hello_retry_request=retry,
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _recv_exact(sock: socket.socket, size: int, deadline: float | None) -> bytes:
    result = bytearray()
    while len(result) < size:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ScanError("TLS response deadline exceeded")
            sock.settimeout(remaining)
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise ScanError("connection closed while reading TLS response")
        result.extend(chunk)
    return bytes(result)
