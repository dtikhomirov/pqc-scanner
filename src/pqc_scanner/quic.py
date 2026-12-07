from __future__ import annotations

import asyncio
import hashlib
import ssl
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from .endpoint_scan import scan_endpoints
from .errors import ScanError
from .models import Scan, ScanResult, ScanType, TLSObservation
from .scanner import _tls_result
from .targets import Target
from .tls_audit import _TLS13Trace, make_tls_inventory

if TYPE_CHECKING:
    from aioquic.buffer import Buffer  # type: ignore[attr-defined]
    from aioquic.tls import Epoch


def audit_quic(
    targets: Iterable[str],
    *,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 4,
    all_addresses: bool = False,
) -> Scan:
    """Complete a QUIC TLS handshake offering h3, without sending HTTP requests."""
    try:
        import aioquic.asyncio  # noqa: F401
    except ImportError as exc:
        raise ValueError("QUIC audit requires pqc-scanner[external]") from exc

    return scan_endpoints(
        ScanType.QUIC,
        targets,
        _probe,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
    )


def _probe(target: Target, _family: int, address: str, timeout: float) -> ScanResult:
    try:
        return asyncio.run(_handshake(target, address, timeout))
    except TimeoutError as exc:
        raise ScanError("QUIC handshake timed out; UDP may be filtered") from exc


async def _handshake(target: Target, address: str, timeout: float) -> ScanResult:
    from aioquic.asyncio.client import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, QuicEvent
    from cryptography.hazmat.primitives.serialization import Encoding

    trace = _TLS13Trace()
    completed: HandshakeCompleted | None = None
    terminated: ConnectionTerminated | None = None
    version: int | None = None

    class Observer(QuicConnectionProtocol):
        context: object | None = None

        def datagram_received(self, data: bytes | str, addr: tuple[str, int]) -> None:
            context = self._quic.tls
            if self.context is not context:
                self.context = context
                handle = context._handle_reassembled_message

                def observe(
                    message_type: int,
                    input_buf: Buffer,
                    output_buf: dict[Epoch, Buffer],
                ) -> None:
                    original = (
                        input_buf.data_slice(0, input_buf.capacity)
                        if message_type in (2, 13, 15)
                        else b""
                    )
                    handle(message_type, input_buf, output_buf)
                    if original:
                        trace.observe(context, "read", 0x0304, 22, message_type, original)

                context._handle_reassembled_message = observe  # type: ignore[method-assign]
            super().datagram_received(data, addr)

        def quic_event_received(self, event: QuicEvent) -> None:
            nonlocal completed, terminated, version
            if isinstance(event, HandshakeCompleted):
                completed = event
                version = self._quic._version
            elif isinstance(event, ConnectionTerminated):
                terminated = event

    configuration = QuicConfiguration(
        alpn_protocols=H3_ALPN,
        server_name=target.host,
        verify_mode=ssl.CERT_NONE,
        idle_timeout=timeout,
    )
    try:
        async with (
            asyncio.timeout(timeout),
            connect(address, target.port, configuration=configuration, create_protocol=Observer),
        ):
            pass
    except ConnectionError as exc:
        if terminated is not None:
            reason = terminated.reason_phrase
            code = terminated.error_code
            raise ScanError(f"QUIC handshake terminated ({code:#x}): {reason}") from exc
        raise ScanError("QUIC handshake did not complete") from exc
    if completed is None:
        raise ScanError("QUIC backend did not emit a completed handshake")

    warnings = []
    if trace.warning:
        warnings.append(trace.warning)
    elif trace.group is None or trace.signature_scheme is None:
        warnings.append("QUIC handshake completed without complete group/signature telemetry")
    ders = tuple(cert.public_bytes(Encoding.DER) for cert in completed.peer_certificates)
    observation = TLSObservation(
        "TLS 1.3",
        "aioquic default suites",
        completed.cipher_suite.name,
        "TLSv1.3",
        alpn=completed.alpn_protocol,
        evidence="completed",
        group=trace.group,
        signature_scheme=trace.signature_scheme,
        certificate_fingerprints=tuple(hashlib.sha256(der).hexdigest() for der in ders),
        warnings=tuple(warnings),
        client_certificate_requested=trace.client_certificate_requested,
    )
    result = _tls_result(
        target,
        make_tls_inventory(
            target.host,
            target.port,
            address,
            (observation,),
            ders,
            warnings=("aioquic default client group offer; no trust validation.",),
        ),
    )
    result.protocol = "QUIC"
    if result.inventory is not None:
        result.inventory["quic_version"] = version
        result.inventory["http3_negotiated"] = completed.alpn_protocol in H3_ALPN
    return result
