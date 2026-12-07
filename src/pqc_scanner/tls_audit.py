from __future__ import annotations

import hashlib
import ipaddress
import os
import socket
import ssl
import sys
import tempfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, cast

from .errors import ScanError
from .models import Algorithm, TLSCertificate, TLSInventory, TLSObservation
from .registry import classify_tls_group
from .tls import _parse_server_hello

TLS_VERSION_PINS: tuple[tuple[ssl.TLSVersion, str], ...] = (
    (ssl.TLSVersion.TLSv1, "TLS 1.0"),
    (ssl.TLSVersion.TLSv1_1, "TLS 1.1"),
    (ssl.TLSVersion.TLSv1_2, "TLS 1.2"),
    (ssl.TLSVersion.TLSv1_3, "TLS 1.3"),
)

OID_NAMES = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.10045.3.1.1": "prime192v1",
    "1.2.840.10045.3.1.7": "prime256v1",
    "1.3.132.0.10": "secp256k1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

CURVE_BITS = {
    "prime192v1": 192,
    "prime256v1": 256,
    "secp256k1": 256,
    "secp384r1": 384,
    "secp521r1": 521,
    "X25519": 255,
    "X448": 448,
}


def audit_tls(
    host: str,
    port: int,
    address: str | None = None,
    *,
    family: int = 0,
    timeout: float = 5.0,
    server_name: str | None = None,
) -> TLSInventory:
    target_address = address or host
    identity = host if server_name is None else server_name
    candidates = _local_cipher_inventory()
    observations: list[TLSObservation] = []
    certificate_ders: list[bytes] = []
    warnings: list[str] = [
        f"Python {sys.version_info.major}.{sys.version_info.minor}; {ssl.OPENSSL_VERSION}"
    ]
    for tls_version, label in TLS_VERSION_PINS:
        compatible = tuple(
            cipher for cipher in candidates if _cipher_applies(cipher["protocol"], label)
        )
        if not compatible:
            warnings.append(f"OpenSSL backend has no locally available {label} cipher suites")
            continue
        cipher_names: tuple[str | None, ...] = tuple(str(cipher["name"]) for cipher in compatible)
        if tls_version is ssl.TLSVersion.TLSv1_3 and not hasattr(
            ssl.SSLContext, "set_ciphersuites"
        ):
            cipher_names = (None,)
            warnings.append(
                "TLS 1.3 cipher pinning is unavailable in this Python/OpenSSL binding; "
                "the backend default suite set is tested instead"
            )
        for cipher in cipher_names:
            observation, ders = _probe_one(
                target_address,
                port,
                tls_version,
                label,
                cipher,
                identity,
                family,
                timeout,
            )
            observations.append(observation)
            certificate_ders.extend(ders)

    return make_tls_inventory(
        host, port, target_address, observations, certificate_ders, warnings=warnings
    )


def make_tls_inventory(
    host: str,
    port: int,
    address: str,
    observations: Iterable[TLSObservation],
    ders: Iterable[bytes],
    *,
    warnings: Iterable[str] = (),
) -> TLSInventory:
    certificate_ders = {hashlib.sha256(der).hexdigest(): der for der in ders}
    certs: tuple[TLSCertificate, ...] = ()
    certificate_error: str | None = None
    if not certificate_ders:
        certificate_error = "no completed handshake returned a peer certificate"
    else:
        parsed: list[TLSCertificate] = []
        errors: list[str] = []
        for fingerprint, certificate_der in certificate_ders.items():
            try:
                parsed.append(parse_certificate(certificate_der))
            except (OSError, ValueError, ssl.SSLError) as exc:
                errors.append(f"{fingerprint[:12]}: {exc}")
        certs = tuple(parsed)
        certificate_error = "; ".join(errors) or None
    return TLSInventory(
        target=f"{host}:{port}",
        address=address,
        observations=tuple(observations),
        certificates=certs,
        certificate_error=certificate_error,
        warnings=tuple(warnings),
    )


@dataclass(slots=True)
class _TLS13Trace:
    group: Algorithm | None = None
    signature_scheme: int | None = None
    client_certificate_requested: bool = False
    warning: str | None = None

    def observe(
        self,
        _conn: object,
        direction: str,
        _version: int,
        content_type: int,
        message_type: int,
        data: bytes,
    ) -> None:
        if direction != "read" or content_type != 22 or len(data) < 4:
            return
        body = data[4:]
        if len(body) != int.from_bytes(data[1:4], "big"):
            return
        if message_type == 2:
            try:
                response = _parse_server_hello(body, -1)
            except ScanError as exc:
                self.warning = f"ServerHello telemetry unavailable: {exc}"
                return
            codepoint = response.selected_group
            if codepoint is not None and not response.hello_retry_request:
                self.group = classify_tls_group(codepoint) or Algorithm(
                    f"TLS_GROUP_{codepoint:#06x}", None, codepoint=codepoint
                )
        elif message_type == 15 and len(body) >= 4:
            self.signature_scheme = int.from_bytes(body[:2], "big")
        elif message_type == 13:
            self.client_certificate_requested = True


def _local_cipher_inventory() -> tuple[dict[str, Any], ...]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.set_ciphers("ALL:@SECLEVEL=0")
    return tuple(cast(dict[str, Any], cipher) for cipher in context.get_ciphers())


def _cipher_applies(protocol: str, version: str) -> bool:
    if version == "TLS 1.3":
        return protocol == "TLSv1.3"
    if version == "TLS 1.2":
        return protocol in ("TLSv1.2", "TLSv1.0", "SSLv3")
    if version == "TLS 1.1":
        return protocol in ("TLSv1.0", "SSLv3")
    return protocol in ("TLSv1.0", "SSLv3")


def _probe_one(
    host: str,
    port: int,
    tls_version: ssl.TLSVersion,
    version_name: str,
    cipher: str | None,
    server_name: str,
    family: int,
    timeout: float,
    *,
    before_tls: Callable[[socket.socket], None] | None = None,
    alpn: Sequence[str] = ("http/1.1",),
) -> tuple[TLSObservation, tuple[bytes, ...]]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = tls_version
    context.maximum_version = tls_version
    raw: socket.socket | None = None
    trace = _TLS13Trace()
    tracing = False
    if tls_version == ssl.TLSVersion.TLSv1_3 and hasattr(context, "_msg_callback"):
        context._msg_callback = trace.observe
        tracing = True
    try:
        if cipher is not None:
            if tls_version is ssl.TLSVersion.TLSv1_3:
                cast(Any, context).set_ciphersuites(cipher)
            else:
                context.set_ciphers(f"{cipher}:@SECLEVEL=0")
        if alpn:
            context.set_alpn_protocols(list(alpn))
        if family:
            raw = socket.socket(family, socket.SOCK_STREAM)
            raw.settimeout(timeout)
            raw.connect((host, port))
        else:
            raw = socket.create_connection((host, port), timeout=timeout)
        if before_tls is not None:
            before_tls(raw)
        sni = None if _is_ip_literal(server_name) else server_name
        with context.wrap_socket(raw, server_hostname=sni) as secure:
            ders = _peer_certificates(secure)
            selected = secure.cipher()
            warnings = []
            if tls_version == ssl.TLSVersion.TLSv1_3 and not tracing:
                warnings.append("TLS handshake telemetry is unavailable with this backend")
            elif trace.warning:
                warnings.append(trace.warning)
            elif tracing and (trace.group is None or trace.signature_scheme is None):
                warnings.append(
                    "TLS handshake completed without complete group/signature telemetry"
                )
            return (
                TLSObservation(
                    protocol_version=version_name,
                    offered_cipher=cipher or "backend-default suites",
                    selected_cipher=selected[0] if selected else None,
                    selected_version=secure.version(),
                    alpn=secure.selected_alpn_protocol(),
                    evidence="completed",
                    group=trace.group,
                    signature_scheme=trace.signature_scheme,
                    certificate_fingerprints=tuple(hashlib.sha256(der).hexdigest() for der in ders),
                    warnings=tuple(warnings),
                    client_certificate_requested=trace.client_certificate_requested
                    if tracing
                    else None,
                ),
                ders,
            )
    except (OSError, ScanError, ValueError) as exc:
        return TLSObservation(
            version_name,
            cipher or "backend-default suites",
            None,
            None,
            error=str(exc),
            client_certificate_requested=trace.client_certificate_requested if tracing else None,
        ), ()
    finally:
        if raw is not None:
            raw.close()


def _peer_certificates(secure: ssl.SSLSocket) -> tuple[bytes, ...]:
    if hasattr(secure, "get_unverified_chain"):
        chain = secure.get_unverified_chain()
        if chain:
            return tuple(chain)
    leaf = secure.getpeercert(binary_form=True)
    return (bytes(leaf),) if leaf else ()


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class _DERValue:
    tag: int
    content: bytes
    end: int


def parse_certificate(der: bytes) -> TLSCertificate:
    outer = _read_der(der, 0)
    if outer.tag != 0x30 or outer.end != len(der):
        raise ValueError("certificate is not a complete DER SEQUENCE")
    parts = _der_children(outer.content)
    if len(parts) < 3:
        raise ValueError("truncated X.509 certificate")
    tbs = _der_children(parts[0].content)
    if not tbs:
        raise ValueError("truncated TBSCertificate")
    signature_algorithm, signature_oid = _algorithm_identifier(parts[1].content)
    index = 0 if tbs[0].tag != 0xA0 else 1
    if len(tbs) <= index + 5:
        raise ValueError("truncated TBSCertificate fields")
    public_key_info = _der_children(tbs[index + 5].content)
    if len(public_key_info) < 2:
        raise ValueError("truncated SubjectPublicKeyInfo")
    public_key_algorithm, public_key_oid = _algorithm_identifier(public_key_info[0].content)
    curve, bits = _public_key_details(
        public_key_oid, public_key_info[0].content, public_key_info[1].content
    )
    decoded = _decode_certificate_fields(der)
    subject = _distinguished_name(decoded.get("subject", ()))
    issuer = _distinguished_name(decoded.get("issuer", ()))
    return TLSCertificate(
        subject=subject,
        issuer=issuer,
        serial_number=str(decoded.get("serialNumber", "")),
        not_before=str(decoded.get("notBefore", "")),
        not_after=str(decoded.get("notAfter", "")),
        subject_alt_names=tuple(str(item[1]) for item in decoded.get("subjectAltName", ())),
        signature_algorithm=signature_algorithm,
        signature_oid=signature_oid,
        public_key_algorithm=public_key_algorithm,
        public_key_oid=public_key_oid,
        public_key_bits=bits,
        named_curve=curve,
        sha256_fingerprint=hashlib.sha256(der).hexdigest(),
    )


def _algorithm_identifier(data: bytes) -> tuple[str, str]:
    values = _der_children(data)
    if not values or values[0].tag != 0x06:
        return "unknown", ""
    oid = _decode_oid(values[0].content)
    return OID_NAMES.get(oid, f"unknown-{oid}"), oid


def _public_key_details(
    oid: str, algorithm_identifier: bytes, bit_string: bytes
) -> tuple[str | None, int | None]:
    algorithm_values = _der_children(algorithm_identifier)
    if len(bit_string) < 2:
        return None, None
    payload = bit_string[1:]
    if oid == "1.2.840.113549.1.1.1":
        sequence = _read_der(payload, 0)
        integers = _der_children(sequence.content)
        bits = int.from_bytes(integers[0].content, "big").bit_length() if integers else None
        return None, bits
    if len(algorithm_values) > 1 and algorithm_values[1].tag == 0x06:
        curve_oid = _decode_oid(algorithm_values[1].content)
        curve = OID_NAMES.get(curve_oid, curve_oid)
        return curve, CURVE_BITS.get(curve)
    name = OID_NAMES.get(oid, "")
    if name in ("Ed25519", "X25519"):
        return None, 256
    if name in ("Ed448", "X448"):
        return None, 448
    if name.startswith(("ML-DSA-", "SLH-DSA-")):
        return None, None
    return None, None


def _decode_certificate_fields(der: bytes) -> dict[str, Any]:
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w+", suffix=".pem", delete=False) as certificate:
        certificate.write(pem)
        path = certificate.name
    decoder = ssl._ssl._test_decode_cert  # type: ignore[attr-defined]
    try:
        return dict(decoder(path))
    finally:
        os.unlink(path)


def _distinguished_name(value: Iterable[Iterable[tuple[str, str]]]) -> str:
    return ", ".join(f"{key}={item}" for rdn in value for key, item in rdn)


def _der_children(data: bytes) -> list[_DERValue]:
    values: list[_DERValue] = []
    offset = 0
    while offset < len(data):
        value = _read_der(data, offset)
        values.append(value)
        offset = value.end
    return values


def _read_der(data: bytes, offset: int) -> _DERValue:
    if offset + 2 > len(data):
        raise ValueError("truncated DER header")
    tag = data[offset]
    first = data[offset + 1]
    header = 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + 2 + count > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset + 2 : offset + 2 + count], "big")
        header += count
    content_start = offset + header
    end = content_start + length
    if end > len(data):
        raise ValueError("truncated DER value")
    return _DERValue(tag, data[content_start:end], end)


def _decode_oid(value: bytes) -> str:
    if not value:
        return ""
    first = value[0]
    arcs = [min(first // 40, 2), first - min(first // 40, 2) * 40]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(current)
            current = 0
    if current:
        return ""
    return ".".join(str(arc) for arc in arcs)
