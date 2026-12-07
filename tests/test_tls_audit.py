import unittest
from unittest import mock

from pqc_scanner.models import Algorithm, ScanResult
from pqc_scanner.reports import assess_tls_exposure
from pqc_scanner.tls_audit import _cipher_applies, _peer_certificates, parse_certificate


def der(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < 128:
        encoded = bytes((size,))
    else:
        raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
        encoded = bytes((0x80 | len(raw),)) + raw
    return bytes((tag,)) + encoded + content


def integer(value: int) -> bytes:
    content = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if content[0] & 0x80:
        content = b"\x00" + content
    return der(0x02, content)


def sequence(*values: bytes) -> bytes:
    return der(0x30, b"".join(values))


def oid(content: bytes) -> bytes:
    return der(0x06, content)


class TLSAuditTests(unittest.TestCase):
    def test_public_chain_api_returns_der_bytes(self) -> None:
        secure = mock.Mock()
        secure.get_unverified_chain.return_value = [b"leaf DER", b"intermediate DER"]
        self.assertEqual(_peer_certificates(secure), (b"leaf DER", b"intermediate DER"))
        secure.getpeercert.assert_not_called()

    def test_certificate_parser_extracts_rsa_signature_and_key_size(self) -> None:
        sha256_rsa = oid(bytes.fromhex("2a864886f70d01010b"))
        rsa = oid(bytes.fromhex("2a864886f70d010101"))
        signature_algorithm = sequence(sha256_rsa, der(0x05, b""))
        rsa_public_key = sequence(integer((1 << 2047) | 0x1234), integer(65537))
        spki = sequence(
            sequence(rsa, der(0x05, b"")),
            der(0x03, b"\x00" + rsa_public_key),
        )
        tbs = sequence(
            integer(1),
            signature_algorithm,
            sequence(),
            sequence(),
            sequence(),
            spki,
        )
        certificate = sequence(tbs, signature_algorithm, der(0x03, b"\x00sig"))
        decoded = {
            "subject": ((("commonName", "example.test"),),),
            "issuer": ((("commonName", "Test CA"),),),
            "serialNumber": "01",
            "notBefore": "Jan 1 00:00:00 2026 GMT",
            "notAfter": "Jan 1 00:00:00 2027 GMT",
            "subjectAltName": (("DNS", "example.test"),),
        }
        with mock.patch("pqc_scanner.tls_audit._decode_certificate_fields", return_value=decoded):
            parsed = parse_certificate(certificate)
        self.assertEqual(parsed.signature_algorithm, "sha256WithRSAEncryption")
        self.assertEqual(parsed.public_key_algorithm, "RSA")
        self.assertEqual(parsed.public_key_bits, 2048)
        self.assertEqual(parsed.subject, "commonName=example.test")
        self.assertEqual(parsed.subject_alt_names, ("example.test",))

    def test_full_inventory_changes_pqc_risk_for_classical_authentication(self) -> None:
        result = ScanResult(
            "example.test:443",
            pqc=True,
            hybrid_algorithms=[Algorithm("X25519MLKEM768", True, True)],
            inventory={
                "certificates": [
                    {
                        "signature_algorithm": "ecdsa-with-SHA256",
                        "public_key_algorithm": "EC",
                    }
                ]
            },
        )
        assessment = assess_tls_exposure(result)
        self.assertEqual(assessment.score, 4)
        self.assertEqual(assessment.status, "transitioning")

    def test_deprecated_tls_acceptance_is_high_exposure(self) -> None:
        result = ScanResult(
            "legacy.example:443",
            error="TLS 1.3 probe did not complete",
            inventory={
                "observations": [
                    {
                        "selected_version": "TLSv1.1",
                        "selected_cipher": "AES256-SHA",
                    }
                ]
            },
        )
        assessment = assess_tls_exposure(result)
        self.assertEqual(assessment.score, 1)
        self.assertEqual(assessment.status, "critical")

    def test_sslv3_labelled_suites_remain_tls12_candidates(self) -> None:
        self.assertTrue(_cipher_applies("SSLv3", "TLS 1.2"))

    def test_pqc_certificate_signature_does_not_hide_classical_key(self) -> None:
        result = ScanResult(
            "example.test:443",
            pqc=True,
            hybrid_algorithms=[Algorithm("X25519MLKEM768", True, True)],
            inventory={
                "certificates": [
                    {
                        "signature_algorithm": "ML-DSA-65",
                        "public_key_algorithm": "EC",
                    }
                ]
            },
        )
        self.assertEqual(assess_tls_exposure(result).score, 4)

    def test_pure_pqc_kex_and_authentication_is_ready(self) -> None:
        result = ScanResult(
            "ready.example:443",
            resolved_address="192.0.2.1",
            pqc=True,
            pure_pqc_algorithms=[Algorithm("MLKEM768", True)],
            inventory={
                "address": "192.0.2.1",
                "observations": [
                    {
                        "selected_version": "TLSv1.3",
                        "selected_cipher": "TLS_AES_256_GCM_SHA384",
                        "evidence": "completed",
                        "group": {"name": "MLKEM768", "pqc": True, "hybrid": False},
                        "signature_scheme": 0x0905,
                        "certificate_fingerprints": ["leaf"],
                    }
                ],
                "certificates": [
                    {
                        "signature_algorithm": "ML-DSA-65",
                        "public_key_algorithm": "ML-DSA-65",
                        "sha256_fingerprint": "leaf",
                    }
                ],
            },
        )
        assessment = assess_tls_exposure(result)
        self.assertEqual(assessment.score, 5)
        self.assertEqual(assessment.status, "ready")
        for field, value in (
            ("address", "192.0.2.2"),
            ("certificate_error", "unparseable intermediate"),
            ("observations", []),
            (
                "observations",
                [{"selected_version": "TLSv1.3", "selected_cipher": "TLS_AES_256_GCM_SHA384"}],
            ),
        ):
            with self.subTest(field=field), mock.patch.dict(result.inventory, {field: value}):
                self.assertEqual(assess_tls_exposure(result).score, 3)

    def test_probe_errors_are_unscored(self) -> None:
        result = ScanResult("unreachable.example:443", error="connection refused")
        assessment = assess_tls_exposure(result)
        self.assertIsNone(assessment.score)
        self.assertEqual(assessment.status, "indeterminate")


if __name__ == "__main__":
    unittest.main()
