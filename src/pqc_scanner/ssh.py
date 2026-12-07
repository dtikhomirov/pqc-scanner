from __future__ import annotations

import socket
import struct

from .errors import ScanError
from .models import Algorithm, SSHInventory
from .registry import classify_ssh_algorithm

_MAX_SSH_PACKET = 256 * 1024
_SSH_KEXINIT = 20


def probe_ssh(
    host: str,
    port: int,
    *,
    family: int = 0,
    timeout: float = 5.0,
) -> tuple[str, list[Algorithm]]:
    inventory = probe_ssh_inventory(host, port, family=family, timeout=timeout)
    return inventory.banner, [classify_ssh_algorithm(name) for name in inventory.kex]


def probe_ssh_inventory(
    host: str,
    port: int,
    *,
    family: int = 0,
    timeout: float = 5.0,
) -> SSHInventory:
    address = (host, port)
    try:
        if family == 0:
            with socket.create_connection(address, timeout=timeout) as connection:
                return _probe_connection(connection)
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(address)
            return _probe_connection(sock)
    except (OSError, ScanError) as exc:
        if isinstance(exc, ScanError):
            raise
        raise ScanError(str(exc)) from exc


def _probe_connection(sock: socket.socket) -> SSHInventory:
    banner = b""
    for _ in range(50):
        line = _read_line(sock, 1024)
        if line.startswith(b"SSH-"):
            banner = line
            break
    if not banner:
        raise ScanError("peer did not return an SSH identification")
    sock.sendall(b"SSH-2.0-pqc-scanner_0.1\r\n")
    while True:
        payload = _read_packet(sock)
        if payload and payload[0] == _SSH_KEXINIT:
            return parse_kexinit_inventory(payload, banner.decode("ascii", "replace").strip())


def _read_line(sock: socket.socket, maximum: int) -> bytes:
    data = bytearray()
    while len(data) < maximum:
        chunk = sock.recv(1)
        if not chunk:
            raise ScanError("connection closed while reading the SSH banner")
        data.extend(chunk)
        if data.endswith(b"\n"):
            return bytes(data)
    raise ScanError("SSH banner exceeds the maximum length")


def _read_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ScanError("connection closed while reading an SSH packet")
        data.extend(chunk)
    return bytes(data)


def _read_packet(sock: socket.socket) -> bytes:
    packet_length = struct.unpack("!I", _read_exact(sock, 4))[0]
    if packet_length < 5 or packet_length > _MAX_SSH_PACKET:
        raise ScanError(f"invalid SSH packet length {packet_length}")
    packet = _read_exact(sock, packet_length)
    padding_length = packet[0]
    if padding_length >= packet_length - 1:
        raise ScanError("invalid SSH padding length")
    return packet[1:-padding_length]


def parse_kexinit(payload: bytes) -> list[Algorithm]:
    return [classify_ssh_algorithm(name) for name in parse_kexinit_inventory(payload, "").kex]


def parse_kexinit_inventory(payload: bytes, banner: str) -> SSHInventory:
    if len(payload) < 17 or payload[0] != _SSH_KEXINIT:
        raise ScanError("malformed SSH_MSG_KEXINIT")
    offset = 17
    lists: list[tuple[str, ...]] = []
    for position in range(10):
        if offset + 4 > len(payload):
            raise ScanError(f"truncated SSH KEXINIT name list {position + 1}")
        length = struct.unpack_from("!I", payload, offset)[0]
        offset += 4
        if length > len(payload) - offset:
            raise ScanError(f"truncated SSH KEXINIT name list {position + 1}")
        try:
            value = payload[offset : offset + length].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ScanError("SSH KEXINIT names are not ASCII") from exc
        lists.append(tuple(item for item in value.split(",") if item))
        offset += length
    if offset + 5 > len(payload):
        raise ScanError("truncated SSH KEXINIT flags")
    return SSHInventory(
        banner=banner,
        kex=lists[0],
        host_key=lists[1],
        encryption_client_to_server=lists[2],
        encryption_server_to_client=lists[3],
        mac_client_to_server=lists[4],
        mac_server_to_client=lists[5],
        compression_client_to_server=lists[6],
        compression_server_to_client=lists[7],
        languages_client_to_server=lists[8],
        languages_server_to_client=lists[9],
        first_kex_packet_follows=bool(payload[offset]),
        reserved=struct.unpack_from("!I", payload, offset + 1)[0],
    )
