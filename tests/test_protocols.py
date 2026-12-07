import socket
import struct
import threading
import unittest
from unittest import mock

from pqc_scanner.models import Algorithm
from pqc_scanner.ssh import parse_kexinit, parse_kexinit_inventory
from pqc_scanner.tls import build_client_hello, probe_tls


def ssh_kexinit(names: list[str]) -> bytes:
    name_list = ",".join(names).encode("ascii")
    return (
        b"\x14"
        + b"\x00" * 16
        + struct.pack("!I", len(name_list))
        + name_list
        + b"\x00\x00\x00\x00" * 9
        + b"\x00"
        + b"\x00\x00\x00\x00"
    )


class ProtocolTests(unittest.TestCase):
    def test_ssh_kexinit_preserves_unknown_names(self) -> None:
        algorithms = parse_kexinit(ssh_kexinit(["mlkem768x25519-sha256", "future-kex@example"]))
        self.assertTrue(algorithms[0].pqc)
        self.assertTrue(algorithms[0].hybrid)
        self.assertEqual(algorithms[1].name, "future-kex@example")
        self.assertIsNone(algorithms[1].pqc)
        misleading = parse_kexinit(ssh_kexinit(["not-ml-kem-enabled@example"]))[0]
        self.assertIsNone(misleading.pqc)

    def test_ssh_kexinit_exposes_all_algorithm_categories(self) -> None:
        fields = [
            b"mlkem768x25519-sha256",
            b"ssh-ed25519,rsa-sha2-512",
            b"aes256-gcm@openssh.com",
            b"aes128-ctr",
            b"hmac-sha2-512-etm@openssh.com",
            b"hmac-sha2-256",
            b"zlib@openssh.com",
            b"none",
            b"",
            b"en-US",
        ]
        payload = b"\x14" + b"\x00" * 16
        payload += b"".join(struct.pack("!I", len(value)) + value for value in fields)
        payload += b"\x01\x00\x00\x00\x07"
        inventory = parse_kexinit_inventory(payload, "SSH-2.0-test")
        self.assertEqual(inventory.host_key, ("ssh-ed25519", "rsa-sha2-512"))
        self.assertEqual(inventory.encryption_client_to_server, ("aes256-gcm@openssh.com",))
        self.assertEqual(inventory.languages_server_to_client, ("en-US",))
        self.assertTrue(inventory.first_kex_packet_follows)
        self.assertEqual(inventory.reserved, 7)

    def test_client_hello_offers_exactly_one_group_and_empty_key_share(self) -> None:
        record = build_client_hello("example.test", 4588)
        self.assertEqual(record[:3], b"\x16\x03\x01")
        body = record[9:]
        offset = 35 + body[34]
        offset += 2 + struct.unpack_from("!H", body, offset)[0]
        offset += 1 + body[offset]
        end = offset + 2 + struct.unpack_from("!H", body, offset)[0]
        offset += 2
        extensions = {}
        while offset < end:
            code, length = struct.unpack_from("!HH", body, offset)
            offset += 4
            extensions[code] = body[offset : offset + length]
            offset += length
        self.assertEqual(extensions[10], b"\x00\x02\x11\xec")
        self.assertEqual(extensions[51], b"\x00\x00")
        signatures = extensions[13]
        self.assertEqual(int.from_bytes(signatures[:2], "big"), len(signatures) - 2)
        schemes = {scheme for (scheme,) in struct.iter_unpack("!H", signatures[2:])}
        self.assertTrue({0x0403, 0x0807, 0x0808, 0x0904, 0x0905, 0x0906} <= schemes)

    def test_client_hello_omits_sni_for_ip_literals(self) -> None:
        record = build_client_hello("192.0.2.1", 4588)
        self.assertNotIn(b"\x00\x00\x00\x08\x00\x06\x00\x00", record)
        self.assertNotIn(b"192.0.2.1", record)

    def test_tls_probe_checks_selected_group_in_hrr(self) -> None:
        server, client = socket.socketpair()
        group = Algorithm("X25519MLKEM768", True, True, "ML-KEM", 4588)
        accepted: list[bool] = []

        def serve() -> None:
            with server:
                server.recv(2048)
                random = bytes.fromhex(
                    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
                )
                extensions = struct.pack("!HHHHH", 51, 2, 4588, 43, 2) + b"\x03\x04"
                body = (
                    b"\x03\x03"
                    + random
                    + b"\x00\x13\x01\x00"
                    + struct.pack("!H", len(extensions))
                    + extensions
                )
                handshake = b"\x02" + len(body).to_bytes(3, "big") + body
                server.sendall(b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake)

        thread = threading.Thread(target=serve)
        thread.start()
        with mock.patch("pqc_scanner.tls.socket.create_connection", return_value=client):
            accepted.append(probe_tls("example.test", 443, group).supported)
        thread.join()
        self.assertEqual(accepted, [True])


if __name__ == "__main__":
    unittest.main()
