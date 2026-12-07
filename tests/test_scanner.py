import socket
import struct
import threading
import unittest
from unittest import mock

from pqc_scanner.errors import ScanError
from pqc_scanner.models import TLSInventory, TLSObservation
from pqc_scanner.scanner import scan_external_tls, scan_ssh, scan_tls
from pqc_scanner.tls import TLSResponse


def listening_socket() -> tuple[socket.socket, int]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    return listener, listener.getsockname()[1]


class ScannerIntegrationTests(unittest.TestCase):
    def test_combined_tls_inventory_stays_on_the_address_with_group_evidence(self) -> None:
        first, second = "192.0.2.1", "192.0.2.2"

        def probe(address, port, group, **kwargs):
            if address == first:
                raise ScanError("connection refused")
            return TLSResponse(group.codepoint == 4588, group.codepoint, True)

        def inventory(host, port, address, **kwargs):
            if address == first:
                return TLSInventory(host, address, (), certificate_error="connection refused")
            return TLSInventory(
                host,
                address,
                (TLSObservation("TLS 1.3", "default", "TLS_AES_256_GCM_SHA384", "TLSv1.3"),),
            )

        with (
            mock.patch(
                "pqc_scanner.endpoint_scan.resolve_target",
                return_value=[(socket.AF_INET, first), (socket.AF_INET, second)],
            ) as resolve,
            mock.patch("pqc_scanner.scanner.probe_tls", side_effect=probe),
            mock.patch("pqc_scanner.scanner.audit_tls_address", side_effect=inventory),
        ):
            (result,) = scan_external_tls(["tls.example"], workers=1).results

        resolve.assert_called_once()
        self.assertIsNone(result.error)
        self.assertTrue(result.pqc)
        self.assertEqual(result.resolved_address, second)
        self.assertEqual(result.inventory["address"], second)

    def test_all_addresses_retains_failed_and_successful_rows_with_original_sni(self) -> None:
        addresses = [(socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")]

        def probe(address, port, group, *, family, timeout, server_name):
            self.assertEqual(server_name, "tls.example")
            if family == socket.AF_INET:
                raise ScanError("connection refused")
            return TLSResponse(group.codepoint == 4588, group.codepoint, True)

        with (
            mock.patch("pqc_scanner.endpoint_scan.resolve_target", return_value=addresses),
            mock.patch("pqc_scanner.scanner.probe_tls", side_effect=probe),
        ):
            result = scan_tls(["tls.example"], all_addresses=True, hybrids_only=True, workers=1)

        self.assertEqual(
            {row.resolved_address for row in result.results}, {a[1] for a in addresses}
        )
        failed, successful = result.results
        self.assertIn("connection refused", failed.error)
        self.assertIsNone(successful.error)
        self.assertTrue(successful.pqc)

    def test_active_ssh_scan_reads_advertised_pqc_algorithm(self) -> None:
        listener, port = listening_socket()
        errors: list[Exception] = []

        def serve() -> None:
            try:
                with listener:
                    connection, _ = listener.accept()
                    with connection:
                        connection.sendall(
                            b"Server greeting before identification\r\nSSH-2.0-test-server\r\n"
                        )
                        while b"\r\n" not in connection.recv(1024):
                            pass
                        kex_names = b"mlkem768x25519-sha256,curve25519-sha256"
                        payload = (
                            b"\x14"
                            + b"\x00" * 16
                            + struct.pack("!I", len(kex_names))
                            + kex_names
                            + b"\x00\x00\x00\x00" * 9
                            + b"\x00\x00\x00\x00\x00"
                        )
                        padding = 4
                        packet = (
                            struct.pack("!I", len(payload) + padding + 1)
                            + bytes((padding,))
                            + payload
                            + b"\x00" * padding
                        )
                        connection.sendall(packet)
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=serve)
        thread.start()
        result = scan_ssh([f"127.0.0.1:{port}"], timeout=2, workers=1)
        thread.join(timeout=2)
        self.assertFalse(errors)
        self.assertFalse(thread.is_alive())
        self.assertTrue(result.results[0].pqc)
        self.assertEqual(result.results[0].hybrid_algorithms[0].name, "mlkem768x25519-sha256")

    def test_active_tls_scan_distinguishes_support_from_alerts(self) -> None:
        listener, port = listening_socket()
        errors: list[Exception] = []

        def serve() -> None:
            try:
                with listener:
                    for attempt in range(3):
                        connection, _ = listener.accept()
                        with connection:
                            connection.recv(4096)
                            if attempt == 0:
                                random = bytes.fromhex(
                                    "cf21ad74e59a6111be1d8c021e65b891"
                                    "c2a211167abb8c5e079e09e2c8a8339c"
                                )
                                extensions = struct.pack(
                                    "!HHHHH", 43, 2, 0x0304, 51, 2
                                ) + struct.pack("!H", 4588)
                                body = (
                                    b"\x03\x03"
                                    + random
                                    + b"\x00\x13\x01\x00"
                                    + struct.pack("!H", len(extensions))
                                    + extensions
                                )
                                handshake = b"\x02" + len(body).to_bytes(3, "big") + body
                                connection.sendall(
                                    b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake
                                )
                            else:
                                connection.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=serve)
        thread.start()
        result = scan_tls(
            [f"127.0.0.1:{port}"],
            timeout=2,
            workers=1,
            hybrids_only=True,
        )
        thread.join(timeout=2)
        self.assertFalse(errors)
        self.assertFalse(thread.is_alive())
        self.assertIsNone(result.results[0].error)
        self.assertTrue(result.results[0].pqc)
        self.assertEqual(
            [item.name for item in result.results[0].hybrid_algorithms],
            ["X25519MLKEM768"],
        )
        self.assertEqual(
            [probe.outcome for probe in result.results[0].group_probes],
            ["requested", "alert", "alert"],
        )
        self.assertEqual(result.results[0].group_probes[1].alert_description, 40)


if __name__ == "__main__":
    unittest.main()
