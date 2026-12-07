from __future__ import annotations

import ipaddress
import struct
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import islice
from pathlib import Path
from typing import BinaryIO

from .errors import CaptureError, ScanError
from .models import Algorithm, CaptureReport, CaptureSession, ScanType
from .registry import classify_ssh_algorithm, classify_tls_group
from .ssh import parse_kexinit

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
_TCP = 6
_SYN = 0x02
_ACK = 0x10
_FIN = 0x01
_RST = 0x04
_HELLO_RETRY_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)


@dataclass(frozen=True, slots=True)
class Packet:
    timestamp: datetime
    link_type: int
    data: bytes


@dataclass(frozen=True, slots=True, order=True)
class Endpoint:
    address: str
    port: int


@dataclass(slots=True)
class Segment:
    sequence: int
    payload: bytes
    timestamp: datetime
    flags: int


@dataclass(slots=True)
class Flow:
    endpoints: tuple[Endpoint, Endpoint]
    client: Endpoint | None = None
    segments: dict[Endpoint, list[Segment]] = field(default_factory=lambda: defaultdict(list))
    packets: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    closed: bool = False


@dataclass(slots=True)
class _Interface:
    link_type: int
    timestamp_units: int = 1_000_000
    timestamp_offset: int = 0


def analyze_capture(path: str | Path, *, max_packets: int | None = None) -> CaptureReport:
    if max_packets is not None and max_packets < 1:
        raise ValueError("max_packets must be at least 1")
    source = Path(path)
    report = CaptureReport(str(source))
    flows: dict[tuple[Endpoint, Endpoint], Flow] = {}
    try:
        with source.open("rb") as stream:
            packets = islice(read_packets(stream), max_packets)
            for number, packet in enumerate(packets, 1):
                report.packets += 1
                try:
                    decoded = decode_tcp_packet(packet)
                except (ScanError, ValueError) as exc:
                    report.warnings.append(f"packet {number}: {exc}")
                    continue
                if decoded is None:
                    continue
                source_endpoint, destination_endpoint, sequence, flags, payload = decoded
                first_endpoint, second_endpoint = sorted((source_endpoint, destination_endpoint))
                key = (first_endpoint, second_endpoint)
                flow = flows.setdefault(key, Flow(key))
                _record_flow(
                    flow,
                    source_endpoint,
                    destination_endpoint,
                    sequence,
                    flags,
                    payload,
                    packet,
                )
    except OSError as exc:
        raise CaptureError(f"cannot read capture {source}: {exc}") from exc
    for flow in flows.values():
        try:
            session = analyze_flow(flow)
            if session is not None:
                report.sessions.append(session)
        except (ScanError, ValueError) as exc:
            report.parse_errors.append(f"{flow.endpoints[0]} -> {flow.endpoints[1]}: {exc}")
    report.sessions.sort(
        key=lambda item: (
            item.first_seen or datetime.min.replace(tzinfo=UTC),
            item.client_address,
        )
    )
    return report.finish()


def read_packets(stream: BinaryIO) -> Iterator[Packet]:
    magic = stream.read(4)
    stream.seek(0)
    if magic == _PCAPNG_SHB:
        yield from _read_pcapng(stream)
    elif magic in _PCAP_MAGICS:
        yield from _read_pcap(stream, magic)
    else:
        raise CaptureError("unsupported capture format (expected PCAP or PCAPNG)")


def _read_pcap(stream: BinaryIO, magic: bytes) -> Iterator[Packet]:
    endian, units = _PCAP_MAGICS[magic]
    header = stream.read(24)
    if len(header) != 24:
        raise CaptureError("truncated PCAP global header")
    _, major, minor, _, _, snaplen, link_type = struct.unpack(endian + "IHHIIII", header)
    if (major, minor) not in ((2, 4), (2, 3)):
        raise CaptureError(f"unsupported PCAP version {major}.{minor}")
    if snaplen <= 0:
        raise CaptureError("invalid PCAP snapshot length")
    while True:
        packet_header = stream.read(16)
        if not packet_header:
            return
        if len(packet_header) != 16:
            raise CaptureError("truncated PCAP packet header")
        seconds, fractional, included, _ = struct.unpack(endian + "IIII", packet_header)
        if included > snaplen or included > 64 * 1024 * 1024:
            raise CaptureError(f"invalid PCAP included length {included}")
        data = stream.read(included)
        if len(data) != included:
            raise CaptureError("truncated PCAP packet data")
        yield Packet(
            datetime.fromtimestamp(seconds + fractional / units, UTC),
            link_type & 0xFFFF,
            data,
        )


def _read_pcapng(stream: BinaryIO) -> Iterator[Packet]:
    endian: str | None = None
    interfaces: list[_Interface] = []
    while True:
        type_bytes = stream.read(4)
        if not type_bytes:
            return
        if len(type_bytes) != 4:
            raise CaptureError("truncated PCAPNG block type")
        if type_bytes == _PCAPNG_SHB:
            header = stream.read(8)
            if len(header) != 8:
                raise CaptureError("truncated PCAPNG section header")
            bom = header[4:8]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise CaptureError("invalid PCAPNG byte-order magic")
            block_length = struct.unpack(endian + "I", header[:4])[0]
            if block_length < 28 or block_length > 64 * 1024 * 1024:
                raise CaptureError("invalid PCAPNG section length")
            remainder = stream.read(block_length - 12)
            if (
                len(remainder) != block_length - 12
                or struct.unpack(endian + "I", remainder[-4:])[0] != block_length
            ):
                raise CaptureError("truncated PCAPNG section block")
            interfaces = []
            continue
        if endian is None:
            raise CaptureError("PCAPNG has no section header")
        length_bytes = stream.read(4)
        if len(length_bytes) != 4:
            raise CaptureError("truncated PCAPNG block length")
        block_length = struct.unpack(endian + "I", length_bytes)[0]
        if block_length < 12 or block_length % 4 or block_length > 64 * 1024 * 1024:
            raise CaptureError(f"invalid PCAPNG block length {block_length}")
        body = stream.read(block_length - 12)
        trailer = stream.read(4)
        if len(body) != block_length - 12 or len(trailer) != 4:
            raise CaptureError("truncated PCAPNG block")
        if struct.unpack(endian + "I", trailer)[0] != block_length:
            raise CaptureError("PCAPNG block length mismatch")
        block_type = struct.unpack(endian + "I", type_bytes)[0]
        if block_type == 1:
            if len(body) < 8:
                raise CaptureError("truncated PCAPNG interface block")
            interface = _Interface(struct.unpack_from(endian + "H", body)[0])
            for code, value in _pcapng_options(body[8:], endian):
                if code == 9 and len(value) == 1:
                    resolution = value[0]
                    interface.timestamp_units = (
                        2 ** (resolution & 0x7F) if resolution & 0x80 else 10**resolution
                    )
                elif code == 14 and len(value) == 8:
                    interface.timestamp_offset = struct.unpack(endian + "q", value)[0]
            interfaces.append(interface)
        elif block_type == 6:
            if len(body) < 20:
                raise CaptureError("truncated PCAPNG enhanced packet block")
            interface_id, high, low, included, _ = struct.unpack_from(endian + "IIIII", body)
            if interface_id >= len(interfaces):
                raise CaptureError(f"unknown PCAPNG interface {interface_id}")
            if included > len(body) - 20:
                raise CaptureError("truncated PCAPNG packet data")
            interface = interfaces[interface_id]
            ticks = (high << 32) | low
            timestamp = interface.timestamp_offset + ticks / interface.timestamp_units
            yield Packet(
                datetime.fromtimestamp(timestamp, UTC),
                interface.link_type,
                body[20 : 20 + included],
            )
        elif block_type == 3:
            if len(body) < 4 or not interfaces:
                raise CaptureError("invalid PCAPNG simple packet block")
            original = struct.unpack_from(endian + "I", body)[0]
            included = min(original, len(body) - 4)
            yield Packet(
                datetime.fromtimestamp(0, UTC),
                interfaces[0].link_type,
                body[4 : 4 + included],
            )
        elif block_type == 2:
            if len(body) < 20:
                raise CaptureError("truncated PCAPNG packet block")
            interface_id, _, high, low, included, _ = struct.unpack_from(endian + "HHIIII", body)
            if interface_id >= len(interfaces):
                raise CaptureError(f"unknown PCAPNG interface {interface_id}")
            interface = interfaces[interface_id]
            timestamp = (
                interface.timestamp_offset + ((high << 32) | low) / interface.timestamp_units
            )
            yield Packet(
                datetime.fromtimestamp(timestamp, UTC),
                interface.link_type,
                body[20 : 20 + included],
            )


def _pcapng_options(data: bytes, endian: str) -> Iterator[tuple[int, bytes]]:
    offset = 0
    while offset + 4 <= len(data):
        code, length = struct.unpack_from(endian + "HH", data, offset)
        offset += 4
        if code == 0:
            return
        padded = (length + 3) & ~3
        if offset + padded > len(data):
            raise CaptureError("truncated PCAPNG option")
        yield code, data[offset : offset + length]
        offset += padded


def decode_tcp_packet(packet: Packet) -> tuple[Endpoint, Endpoint, int, int, bytes] | None:
    network = _decode_link(packet.link_type, packet.data)
    if network is None:
        return None
    version = network[0] >> 4 if network else 0
    if version == 4:
        return _decode_ipv4(network)
    if version == 6:
        return _decode_ipv6(network)
    raise ValueError("invalid IP version")


def _decode_link(link_type: int, data: bytes) -> bytes | None:
    if link_type == 1:
        if len(data) < 14:
            raise ValueError("truncated Ethernet frame")
        protocol = struct.unpack_from("!H", data, 12)[0]
        offset = 14
        while protocol in (0x8100, 0x88A8, 0x9100):
            if len(data) < offset + 4:
                raise ValueError("truncated VLAN header")
            protocol = struct.unpack_from("!H", data, offset + 2)[0]
            offset += 4
        return data[offset:] if protocol in (0x0800, 0x86DD) else None
    if link_type == 113:
        if len(data) < 16:
            raise ValueError("truncated Linux cooked frame")
        return data[16:] if struct.unpack_from("!H", data, 14)[0] in (0x0800, 0x86DD) else None
    if link_type == 276:
        if len(data) < 20:
            raise ValueError("truncated Linux cooked v2 frame")
        return data[20:] if struct.unpack_from("!H", data)[0] in (0x0800, 0x86DD) else None
    if link_type in (101, 228, 229):
        return data
    if link_type == 0:
        if len(data) < 4:
            raise ValueError("truncated loopback frame")
        if int.from_bytes(data[:4], "little") in (2, 10, 24, 28, 30) or int.from_bytes(
            data[:4], "big"
        ) in (2, 10, 24, 28, 30):
            return data[4:]
        raise ValueError("unsupported loopback address family")
    raise ValueError(f"unsupported link type {link_type}")


def _decode_ipv4(data: bytes) -> tuple[Endpoint, Endpoint, int, int, bytes] | None:
    if len(data) < 20:
        raise ValueError("truncated IPv4 header")
    header_length = (data[0] & 0x0F) * 4
    if header_length < 20 or len(data) < header_length:
        raise ValueError("invalid IPv4 header length")
    if data[9] != _TCP:
        return None
    if struct.unpack_from("!H", data, 6)[0] & 0x3FFF:
        raise ValueError("fragmented IPv4 TCP is not complete")
    total_length = struct.unpack_from("!H", data, 2)[0]
    end = min(total_length, len(data))
    return _decode_tcp(
        str(ipaddress.IPv4Address(data[12:16])),
        str(ipaddress.IPv4Address(data[16:20])),
        data[header_length:end],
    )


def _decode_ipv6(data: bytes) -> tuple[Endpoint, Endpoint, int, int, bytes] | None:
    if len(data) < 40:
        raise ValueError("truncated IPv6 header")
    payload_length = struct.unpack_from("!H", data, 4)[0]
    next_header = data[6]
    offset = 40
    end = min(len(data), 40 + payload_length)
    while next_header in (0, 43, 44, 51, 60):
        if offset + 2 > end:
            raise ValueError("truncated IPv6 extension header")
        following = data[offset]
        if next_header == 44:
            if offset + 8 > end:
                raise ValueError("truncated IPv6 fragment header")
            if struct.unpack_from("!H", data, offset + 2)[0] & 0xFFF9:
                raise ValueError("fragmented IPv6 TCP is not complete")
            length = 8
        elif next_header == 51:
            length = (data[offset + 1] + 2) * 4
        else:
            length = (data[offset + 1] + 1) * 8
        offset += length
        next_header = following
    if next_header != _TCP:
        return None
    return _decode_tcp(
        str(ipaddress.IPv6Address(data[8:24])),
        str(ipaddress.IPv6Address(data[24:40])),
        data[offset:end],
    )


def _decode_tcp(
    source: str, destination: str, data: bytes
) -> tuple[Endpoint, Endpoint, int, int, bytes]:
    if len(data) < 20:
        raise ValueError("truncated TCP header")
    source_port, destination_port, sequence = struct.unpack_from("!HHI", data)
    header_length = (data[12] >> 4) * 4
    if header_length < 20 or header_length > len(data):
        raise ValueError("invalid TCP header length")
    return (
        Endpoint(source, source_port),
        Endpoint(destination, destination_port),
        sequence,
        data[13],
        data[header_length:],
    )


def _record_flow(
    flow: Flow,
    source: Endpoint,
    destination: Endpoint,
    sequence: int,
    flags: int,
    payload: bytes,
    packet: Packet,
) -> None:
    flow.packets += 1
    if flow.first_seen is None or packet.timestamp < flow.first_seen:
        flow.first_seen = packet.timestamp
    if flow.last_seen is None or packet.timestamp > flow.last_seen:
        flow.last_seen = packet.timestamp
    syn_without_ack = bool(flags & _SYN and not flags & _ACK)
    if flow.client is None and (syn_without_ack or payload):
        flow.client = source
    if flags & (_FIN | _RST):
        flow.closed = True
    if payload:
        flow.segments[source].append(Segment(sequence, payload, packet.timestamp, flags))


def analyze_flow(flow: Flow) -> CaptureSession | None:
    client = flow.client or flow.endpoints[0]
    server = flow.endpoints[1] if client == flow.endpoints[0] else flow.endpoints[0]
    client_stream, client_complete = _reassemble(flow.segments.get(client, []))
    server_stream, server_complete = _reassemble(flow.segments.get(server, []))
    protocol = _detect_protocol(client_stream, server_stream)
    if protocol is None:
        return None
    session = CaptureSession(
        client.address,
        client.port,
        server.address,
        server.port,
        protocol,
        packets=flow.packets,
        first_seen=flow.first_seen,
        last_seen=flow.last_seen,
        incomplete=not (client_complete and server_complete and flow.closed),
    )
    if protocol is ScanType.SSH:
        _analyze_ssh(session, client_stream, server_stream)
    else:
        _analyze_tls(session, client_stream, server_stream)
    return session


def _reassemble(segments: list[Segment]) -> tuple[bytes, bool]:
    if not segments:
        return b"", False
    ordered = sorted(segments, key=lambda item: (item.sequence, item.timestamp))
    output = bytearray(ordered[0].payload)
    expected = ordered[0].sequence + len(ordered[0].payload)
    complete = True
    for segment in ordered[1:]:
        if segment.sequence > expected:
            complete = False
            break
        elif segment.sequence + len(segment.payload) > expected:
            overlap = expected - segment.sequence
            output.extend(segment.payload[overlap:])
            expected = segment.sequence + len(segment.payload)
    return bytes(output), complete


def _detect_protocol(client: bytes, server: bytes) -> ScanType | None:
    for data in (client, server):
        if b"SSH-" in data[:1024]:
            return ScanType.SSH
        if data[:3] in (b"\x16\x03\x00", b"\x16\x03\x01", b"\x16\x03\x02", b"\x16\x03\x03"):
            return ScanType.TLS
    return None


def _analyze_ssh(session: CaptureSession, client: bytes, server: bytes) -> None:
    server_names = _ssh_kex_names(server)
    client_names = _ssh_kex_names(client)
    session.offered_algorithms = [classify_ssh_algorithm(name) for name in server_names]
    common = next((name for name in client_names if name in server_names), None)
    if common is not None:
        session.selected_algorithm = classify_ssh_algorithm(common)
        session.inference = "first client-preferred algorithm offered by both peers"
        session.incomplete = True


def _ssh_kex_names(stream: bytes) -> list[str]:
    marker = stream.find(b"SSH-")
    if marker == -1:
        return []
    marker = stream.find(b"\n", marker)
    if marker == -1:
        return []
    offset = marker + 1
    while offset + 5 <= len(stream):
        length = struct.unpack_from("!I", stream, offset)[0]
        if length < 2 or offset + 4 + length > len(stream):
            return []
        payload = stream[offset + 5 : offset + 4 + length - stream[offset + 4]]
        if payload and payload[0] == 20:
            return [item.name for item in parse_kexinit(payload)]
        offset += 4 + length
    return []


def _analyze_tls(session: CaptureSession, client: bytes, server: bytes) -> None:
    client_hellos = _tls_handshakes(client, 1)
    server_hellos = _tls_handshakes(server, 2)
    client_hello = client_hellos[0] if client_hellos else None
    groups = _tls_extension_u16_list(client_hello, 10) if client_hello else []
    session.offered_algorithms = [
        algorithm
        for codepoint in groups
        if (algorithm := classify_tls_group(codepoint) or _unknown_tls_group(codepoint))
    ]
    for server_hello in server_hellos:
        key_shares = _tls_extension_u16_list(server_hello, 51)
        selected = key_shares[0] if key_shares else None
        if selected is None:
            continue
        algorithm = classify_tls_group(selected) or _unknown_tls_group(selected)
        if server_hello[2:34] == _HELLO_RETRY_RANDOM:
            session.requested_algorithm = algorithm
            session.inference = "HelloRetryRequest requested a group; no final selection"
            continue
        session.selected_algorithm = algorithm
        session.inference = "ServerHello key share selected by peer"


def _unknown_tls_group(codepoint: int) -> Algorithm:
    return Algorithm(f"TLS_GROUP_{codepoint:#06x}", None, codepoint=codepoint)


def _tls_handshakes(stream: bytes, wanted_type: int) -> list[bytes]:
    offset = 0
    handshake = bytearray()
    messages: list[bytes] = []
    while offset + 5 <= len(stream):
        content_type, major, minor, length = struct.unpack_from("!BBBH", stream, offset)
        if major != 3 or minor > 4:
            return messages
        end = offset + 5 + length
        if end > len(stream):
            return messages
        data = stream[offset + 5 : end]
        if content_type == 22:
            handshake.extend(data)
        while len(handshake) >= 4:
            kind = handshake[0]
            message_length = int.from_bytes(handshake[1:4], "big")
            message_end = 4 + message_length
            if message_end > len(handshake):
                break
            if kind == wanted_type:
                messages.append(bytes(handshake[4:message_end]))
            del handshake[:message_end]
        offset = end
    return messages


def _tls_extension_u16_list(body: bytes, extension_type: int) -> list[int]:
    if len(body) < 34:
        return []
    offset = 34
    if offset >= len(body):
        return []
    offset += 1 + body[offset]
    if offset + 2 > len(body):
        return []
    if extension_type == 10:
        cipher_length = struct.unpack_from("!H", body, offset)[0]
        offset += 2 + cipher_length
        if offset >= len(body):
            return []
        offset += 1 + body[offset]
    else:
        offset += 3
    if offset + 2 > len(body):
        return []
    extensions_length = struct.unpack_from("!H", body, offset)[0]
    offset += 2
    end = min(len(body), offset + extensions_length)
    while offset + 4 <= end:
        kind, length = struct.unpack_from("!HH", body, offset)
        offset += 4
        if offset + length > end:
            return []
        data = body[offset : offset + length]
        if kind == extension_type:
            if len(data) < 2:
                return []
            if extension_type == 10:
                vector = int.from_bytes(data[:2], "big")
                values = data[2 : 2 + vector]
            else:
                values = data[:]
                if len(values) >= 4:
                    return [struct.unpack_from("!H", values)[0]]
            return [
                struct.unpack_from("!H", values, item)[0] for item in range(0, len(values) - 1, 2)
            ]
        offset += length
    return []
