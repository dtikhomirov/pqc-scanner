import ipaddress
import json
import struct
import unittest
from contextlib import chdir, redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from pqc_scanner.capture import analyze_capture
from pqc_scanner.cli import main, pqcdump_main
from pqc_scanner.models import ScanType
from pqc_scanner.tls import build_client_hello


def ssh_packet(names: list[str]) -> bytes:
    raw_names = ",".join(names).encode("ascii")
    payload = (
        b"\x14"
        + b"\x00" * 16
        + struct.pack("!I", len(raw_names))
        + raw_names
        + b"\x00\x00\x00\x00" * 9
        + b"\x00"
        + b"\x00\x00\x00\x00"
    )
    padding = 4
    packet_length = len(payload) + padding + 1
    return struct.pack("!I", packet_length) + bytes((padding,)) + payload + b"\x00" * padding


def tcp_frame(
    source: str,
    destination: str,
    source_port: int,
    destination_port: int,
    seq: int,
    payload: bytes,
) -> bytes:
    tcp = struct.pack(
        "!HHIIBBHHH", source_port, destination_port, seq, 0, 5 << 4, 0x18, 65535, 0, 0
    )
    ip = bytearray(20)
    ip[0] = 0x45
    struct.pack_into("!H", ip, 2, 20 + len(tcp) + len(payload))
    ip[8] = 64
    ip[9] = 6
    ip[12:16] = ipaddress.IPv4Address(source).packed
    ip[16:20] = ipaddress.IPv4Address(destination).packed
    return bytes.fromhex("00112233445566778899aabb0800") + bytes(ip) + tcp + payload


def write_pcap(path: Path, packets: list[bytes]) -> None:
    with path.open("wb") as stream:
        stream.write(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
        for index, packet in enumerate(packets):
            stream.write(struct.pack("<IIII", 1_700_000_000 + index, 0, len(packet), len(packet)))
            stream.write(packet)


class CaptureTests(unittest.TestCase):
    def test_cli_writes_capture_pair_and_does_not_replace_either_file(self) -> None:
        with TemporaryDirectory() as directory, chdir(directory), redirect_stderr(StringIO()):
            write_pcap(Path("empty.pcap"), [])
            reports = Path("reports")
            reports.mkdir()
            (reports / "results.json").write_text("existing", encoding="utf-8")
            self.assertEqual(main(["analyze-capture", "empty.pcap"]), 0)
            self.assertEqual((reports / "results.json").read_text(), "existing")
            self.assertFalse((reports / "results.html").exists())
            self.assertEqual(json.loads((reports / "results-01.json").read_text())["sessions"], [])
            self.assertIn("No results.", (reports / "results-01.html").read_text())
            with self.assertRaises(SystemExit) as exited:
                pqcdump_main(["empty.pcap", "--overwrite"])
            self.assertEqual(exited.exception.code, 0)
            self.assertTrue((reports / "results.html").is_file())
            self.assertEqual(json.loads((reports / "results.json").read_text())["packets"], 0)

    def test_packet_limit_does_not_read_past_requested_packet(self) -> None:
        packet = tcp_frame(
            "192.0.2.10",
            "192.0.2.20",
            50000,
            443,
            100,
            build_client_hello("tls.example", 4588),
        )
        with TemporaryDirectory() as directory:
            path = Path(directory) / "partial.pcap"
            write_pcap(path, [packet])
            with path.open("ab") as stream:
                stream.write(b"\x00")
            report = analyze_capture(path, max_packets=1)

        self.assertEqual(report.packets, 1)
        self.assertEqual(len(report.sessions), 1)

    def test_pcap_preserves_unknown_tls_group_classification(self) -> None:
        packets = [
            tcp_frame(
                "192.0.2.10",
                "192.0.2.20",
                50000,
                443,
                100,
                build_client_hello("tls.example", 0xFE00),
            )
        ]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "unknown-group.pcap"
            write_pcap(path, packets)
            report = analyze_capture(path)

        (group,) = report.sessions[0].offered_algorithms
        self.assertEqual(group.codepoint, 0xFE00)
        self.assertIsNone(group.pqc)

    def test_pcap_finds_ssh_capability_and_infers_selection(self) -> None:
        client = b"SSH-2.0-client\r\n" + ssh_packet(["mlkem768x25519-sha256", "curve25519-sha256"])
        server = b"SSH-2.0-server\r\n" + ssh_packet(["mlkem768x25519-sha256", "curve25519-sha256"])
        packets = [
            tcp_frame("192.0.2.10", "192.0.2.20", 50000, 22, 100, client),
            tcp_frame("192.0.2.20", "192.0.2.10", 22, 50000, 200, server),
        ]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "ssh.pcap"
            write_pcap(path, packets)
            report = analyze_capture(path)
        self.assertEqual(report.packets, 2)
        self.assertEqual(len(report.sessions), 1)
        session = report.sessions[0]
        self.assertIs(session.protocol, ScanType.SSH)
        self.assertTrue(any(item.pqc for item in session.offered_algorithms))
        self.assertEqual(session.selected_algorithm.name, "mlkem768x25519-sha256")

    def test_pcapng_finds_tls_group_offer_and_selection(self) -> None:
        client_hello = build_client_hello("tls.example", 4588)
        random = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
        extensions = struct.pack("!HHH", 51, 2, 4588)
        body = (
            b"\x03\x03"
            + random
            + b"\x00\x13\x01\x00"
            + struct.pack("!H", len(extensions))
            + extensions
        )
        handshake = b"\x02" + len(body).to_bytes(3, "big") + body
        server_hello = b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
        packets = [
            tcp_frame("192.0.2.10", "192.0.2.20", 50000, 443, 100, client_hello),
            tcp_frame("192.0.2.20", "192.0.2.10", 443, 50000, 200, server_hello),
        ]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "tls.pcapng"
            write_pcapng(path, packets)
            report = analyze_capture(path)
        self.assertEqual(report.packets, 2)
        session = report.sessions[0]
        self.assertIs(session.protocol, ScanType.TLS)
        self.assertEqual(session.offered_algorithms[0].codepoint, 4588)
        self.assertEqual(session.requested_algorithm.codepoint, 4588)
        self.assertIsNone(session.selected_algorithm)
        self.assertTrue(session.incomplete)


def pcapng_block(block_type: int, body: bytes) -> bytes:
    length = 12 + len(body)
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def write_pcapng(path: Path, packets: list[bytes]) -> None:
    section = pcapng_block(
        0x0A0D0D0A,
        struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1),
    )
    interface = pcapng_block(1, struct.pack("<HHI", 1, 0, 65535))
    enhanced = bytearray(section + interface)
    for index, packet in enumerate(packets):
        body = struct.pack("<IIIII", 0, 1, index, len(packet), len(packet)) + packet
        body += b"\x00" * (-len(packet) % 4)
        enhanced.extend(pcapng_block(6, body))
    path.write_bytes(enhanced)


if __name__ == "__main__":
    unittest.main()
