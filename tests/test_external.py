import asyncio
import os
import socket
import ssl
import struct
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from pqc_scanner import (
    MailMode,
    audit_ikev2,
    audit_mail,
    audit_quic,
    complete_ssh_handshake,
    complete_tls_handshake,
)
from pqc_scanner.reports import load_scans, render_scan_report

_HAS_CRYPTOGRAPHY = find_spec("cryptography") is not None
_LOOPBACK = "127.0.0.1"


def certificate():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert, key


def server_ssl(directory):
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    cert, key = certificate()
    cert_path = directory / "cert.pem"
    key_path = directory / "server.key"
    cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
    key_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.num_tickets = 0
    context.load_cert_chain(cert_path, key_path)
    return context


@unittest.skipUnless(_HAS_CRYPTOGRAPHY, "install the external extra for TLS fixtures")
class TLSAndMailIntegrationTests(unittest.TestCase):
    def test_completed_tls_records_linked_group_signature_and_certificate(self):
        with (
            TemporaryDirectory() as directory,
            socket.socket() as listener,
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            context = server_ssl(Path(directory))
            listener.bind((_LOOPBACK, 0))
            listener.listen()
            listener.settimeout(4)
            port = listener.getsockname()[1]

            def serve():
                raw, _ = listener.accept()
                with raw:
                    raw.settimeout(3)
                    with context.wrap_socket(raw, server_side=True):
                        pass

            server = pool.submit(serve)
            (result,) = complete_tls_handshake([f"{_LOOPBACK}:{port}"], timeout=3).results
            server.result()

        self.assertIsNone(result.error)
        (observation,) = result.inventory["observations"]
        (cert,) = result.inventory["certificates"]
        self.assertEqual(observation["evidence"], "completed")
        self.assertEqual(observation["signature_scheme"], 0x0403)
        self.assertEqual(observation["certificate_fingerprints"], (cert["sha256_fingerprint"],))
        self.assertEqual(observation["group"]["name"], result.algorithms[0].name)
        if ssl.OPENSSL_VERSION_INFO >= (3, 5):
            self.assertTrue(result.pqc, observation)

    def test_mail_upgrades_smtp_imap_pop3_without_authenticating(self):
        exchanges = {
            MailMode.SMTP_STARTTLS: (
                b"220 localhost fixture\r\n",
                b"EHLO scanner.invalid\r\n",
                b"250-localhost\r\n250 STARTTLS\r\n",
                b"STARTTLS\r\n",
                b"220 Ready\r\n",
            ),
            MailMode.IMAP_STARTTLS: (
                b"* OK fixture\r\n",
                b"a001 CAPABILITY\r\n",
                b"* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK done\r\n",
                b"a002 STARTTLS\r\n",
                b"a002 OK Ready\r\n",
            ),
            MailMode.POP3_STARTTLS: (
                b"+OK fixture\r\n",
                b"CAPA\r\n",
                b"+OK\r\nSTLS\r\n.\r\n",
                b"STLS\r\n",
                b"+OK Ready\r\n",
            ),
        }
        for mode in MailMode:
            with (
                self.subTest(mode=mode),
                TemporaryDirectory() as directory,
                socket.socket() as listener,
                ThreadPoolExecutor(max_workers=1) as pool,
            ):
                context = server_ssl(Path(directory))
                listener.bind((_LOOPBACK, 0))
                listener.listen()
                listener.settimeout(4)
                port = listener.getsockname()[1]

                def serve(mode=mode, context=context):
                    for _ in range(2):
                        raw, _ = listener.accept()
                        with raw:
                            raw.settimeout(3)
                            if mode in exchanges:
                                greeting, command, caps, upgrade, reply = exchanges[mode]
                                raw.sendall(greeting)
                                with raw.makefile("rb", buffering=0) as stream:
                                    self.assertEqual(stream.readline(), command)
                                    raw.sendall(caps)
                                    self.assertEqual(stream.readline(), upgrade)
                                raw.sendall(reply)
                            with context.wrap_socket(raw, server_side=True) as secure:
                                self.assertEqual(secure.recv(1024), b"")

                server = pool.submit(serve)
                (result,) = audit_mail([f"{_LOOPBACK}:{port}"], mode=mode, timeout=3).results
                server.result()
            self.assertIsNone(result.error)
            self.assertEqual(result.port, port)
            inventory = result.inventory
            self.assertEqual(inventory["mode"], mode.value)
            self.assertEqual(
                {item["selected_version"] for item in inventory["observations"]},
                {"TLSv1.3", "TLSv1.2"},
            )
            upgrades = inventory["upgrade_attempts"]
            if mode in exchanges:
                self.assertEqual(len(upgrades), 2)
                self.assertTrue(all(item["advertised"] and item["accepted"] for item in upgrades))
            else:
                self.assertEqual(upgrades, [])

    def test_smtp_does_not_send_starttls_without_an_advertisement(self):
        with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
            listener.bind((_LOOPBACK, 0))
            listener.listen()
            listener.settimeout(4)
            port = listener.getsockname()[1]

            def serve():
                raw, _ = listener.accept()
                with raw, raw.makefile("rb", buffering=0) as stream:
                    raw.settimeout(3)
                    raw.sendall(b"220 localhost fixture\r\n")
                    self.assertEqual(stream.readline(), b"EHLO scanner.invalid\r\n")
                    raw.sendall(b"250 localhost\r\n")
                    self.assertEqual(stream.readline(), b"")

            server = pool.submit(serve)
            (result,) = audit_mail([f"{_LOOPBACK}:{port}"], timeout=2).results
            server.result()

        self.assertIn("not advertised", result.error)
        (upgrade,) = result.inventory["upgrade_attempts"]
        self.assertFalse(upgrade["advertised"])
        self.assertIsNone(upgrade["accepted"])


class QUICAndSSHIntegrationTests(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(find_spec("aioquic"), "install the external extra for QUIC")
    async def test_quic_negotiates_h3_and_hybrid_pqc_after_retry(self):
        from aioquic.asyncio import serve
        from aioquic.quic.configuration import QuicConfiguration

        cert, key = certificate()
        configuration = QuicConfiguration(
            is_client=False,
            alpn_protocols=["h3"],
            certificate=cert,
            private_key=key,
        )
        server = await serve(_LOOPBACK, 0, configuration=configuration, retry=True)
        port = server._transport.get_extra_info("sockname")[1]
        try:
            (result,) = (
                await asyncio.to_thread(audit_quic, [f"{_LOOPBACK}:{port}"], timeout=4)
            ).results
        finally:
            server.close()

        self.assertIsNone(result.error)
        (observation,) = result.inventory["observations"]
        self.assertTrue(result.inventory["http3_negotiated"])
        self.assertIsInstance(result.inventory["quic_version"], int)
        self.assertEqual(observation["group"]["name"], "X25519MLKEM768")
        self.assertEqual(observation["signature_scheme"], 0x0403)
        self.assertTrue(result.pqc)

    @unittest.skipUnless(find_spec("asyncssh"), "install the external extra for SSH handshake")
    async def test_ssh_observes_verified_host_key_without_user_auth(self):
        import asyncssh

        authentication = []

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                authentication.append(username)
                return True

        key = asyncssh.generate_private_key("ssh-ed25519")
        server = await asyncssh.create_server(
            Server,
            _LOOPBACK,
            0,
            server_host_keys=[key],
            kex_algs=["mlkem768x25519-sha256"],
            config=None,
        )
        try:
            with mock.patch.dict(os.environ, {"LOGNAME": "fixture"}):
                (result,) = (
                    await asyncio.to_thread(
                        complete_ssh_handshake, [f"{_LOOPBACK}:{server.get_port()}"], timeout=3
                    )
                ).results
        finally:
            server.close()
            await server.wait_closed()

        self.assertEqual(authentication, [])
        self.assertIsNone(result.error)
        self.assertTrue(result.pqc)
        self.assertEqual(result.evidence, "completed")
        self.assertEqual(result.inventory["negotiated_kex"], "mlkem768x25519-sha256")
        self.assertEqual(result.inventory["host_key_fingerprint"], key.get_fingerprint())
        self.assertEqual(result.inventory["host_key_signature_scheme"], "ssh-ed25519")


@unittest.skipUnless(find_spec("dns"), "install the external extra for DNSSEC")
class DNSSECIntegrationTests(unittest.TestCase):
    def test_dnssec_records_and_cli_report_round_trip(self):
        import dns.flags
        import dns.message
        import dns.rrset

        zone = "example.test."
        records = {
            "DNSKEY": "256 3 18 AQID",
            "DS": "12345 18 2 " + "aa" * 32,
            "RRSIG": "DNSKEY 18 2 300 20301231000000 20260101000000 12345 example.test. AQID",
        }

        with (
            TemporaryDirectory() as directory,
            socket.socket(type=socket.SOCK_DGRAM) as listener,
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            listener.bind((_LOOPBACK, 0))
            listener.settimeout(5)
            port = listener.getsockname()[1]

            def serve():
                for _ in range(4):
                    wire, address = listener.recvfrom(4096)
                    query = dns.message.from_wire(wire)
                    self.assertTrue(query.ednsflags & dns.flags.DO)
                    response = dns.message.make_response(query)
                    (question,) = query.question
                    kind = dns.rdatatype.to_text(question.rdtype)
                    if kind in records:
                        response.answer.append(
                            dns.rrset.from_text(zone, 300, "IN", kind, records[kind])
                        )
                    listener.sendto(response.to_wire(), address)

            server = pool.submit(serve)
            output = Path(directory) / "reports" / "dns.json"
            command = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pqc_scanner",
                    "dnssec-audit",
                    "-t",
                    zone,
                    "--resolver",
                    _LOOPBACK,
                    "--resolver-port",
                    str(port),
                    "--timeout",
                    "2",
                    "-o",
                    "dns.json",
                ],
                cwd=directory,
                check=True,
                capture_output=True,
                timeout=10,
            )
            server.result()
            collection = load_scans([output])
            self.assertIn("DNSSEC records observed", output.with_suffix(".html").read_text())
        self.assertIn(b"PQC observed", command.stdout)
        (result,) = collection.rows()
        self.assertEqual(result.evidence, "observed")
        self.assertFalse(result.inventory["validation_performed"])
        self.assertEqual(
            {item["type"] for item in result.inventory["records"]}, {"DNSKEY", "DS", "RRSIG"}
        )
        for output_type in ("html", "json", "csv", "xml"):
            self.assertIn("ML-DSA-44", render_scan_report(collection, output_type))


@unittest.skipUnless(_HAS_CRYPTOGRAPHY, "install the external extra for IKEv2")
class IKEIntegrationTests(unittest.TestCase):
    def test_ike_stops_after_initial_proposal_and_distinguishes_addke_selection(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        key = ec.generate_private_key(ec.SECP256R1())
        public = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)[1:]

        def response(spi, additional):
            components = [(1, 20, b"\x80\x0e\x00\x80"), (2, 5, b""), (4, 19, b"")]
            if additional:
                components.append((6, 36, b""))
            transforms = b"".join(
                struct.pack(
                    "!BBHBBH",
                    3 if index + 1 < len(components) else 0,
                    0,
                    8 + len(attributes),
                    kind,
                    0,
                    identifier,
                )
                + attributes
                for index, (kind, identifier, attributes) in enumerate(components)
            )
            proposal = (
                struct.pack("!BBHBBBB", 0, 0, 8 + len(transforms), 1, 1, 0, len(components))
                + transforms
            )
            payload = (
                struct.pack("!BBH", 34, 0, 4 + len(proposal))
                + proposal
                + struct.pack("!BBHHH", 40, 0, 72, 19, 0)
                + public
                + struct.pack("!BBH", 41 if additional else 0, 0, 36)
                + b"\x03" * 32
            )
            if additional:
                payload += struct.pack("!BBHBBH", 0, 0, 8, 0, 0, 16438)
            return (
                struct.pack(
                    "!8s8sBBBBII", spi, b"responde", 33, 0x20, 34, 0x20, 0, 28 + len(payload)
                )
                + payload
            )

        with socket.socket(type=socket.SOCK_DGRAM) as listener, ThreadPoolExecutor(1) as pool:
            listener.bind((_LOOPBACK, 0))
            listener.settimeout(4)
            port = listener.getsockname()[1]

            def serve():
                for additional in (True, False):
                    wire, address = listener.recvfrom(4096)
                    self.assertEqual(wire[16:20], b"\x21\x20\x22\x08")
                    self.assertEqual(wire.endswith(b"\x00\x00\x00\x08\x00\x00\x40\x36"), additional)
                    listener.sendto(response(wire[:8], additional), address)

            server = pool.submit(serve)
            (result,) = audit_ikev2([f"{_LOOPBACK}:{port}"], timeout=2).results
            server.result()

        self.assertIsNone(result.error)
        self.assertEqual(result.evidence, "selected")
        self.assertFalse(result.inventory["ike_intermediate_attempted"])
        self.assertFalse(result.inventory["ike_auth_attempted"])
        self.assertEqual(result.hybrid_algorithms[0].name, "ECP256 + ML-KEM-768")
        self.assertEqual(result.non_pqc_algorithms[0].name, "ECP256")


if __name__ == "__main__":
    unittest.main()
