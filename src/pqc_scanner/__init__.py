"""Libraries for active and passive post-quantum cryptography discovery."""

from .dnssec import audit_dnssec
from .errors import ScanError, TargetError
from .ikev2 import audit_ikev2
from .mail import MailMode, audit_mail
from .models import (
    Algorithm,
    CaptureReport,
    CaptureSession,
    Scan,
    ScanResult,
    ScanType,
    TLSGroupProbe,
)
from .quic import audit_quic
from .scanner import (
    audit_ssh,
    audit_tls,
    capture,
    complete_tls_handshake,
    scan_external_tls,
    scan_ssh,
    scan_tls,
)
from .ssh_handshake import complete_ssh_handshake

__all__ = [
    "Algorithm",
    "CaptureReport",
    "CaptureSession",
    "MailMode",
    "Scan",
    "ScanError",
    "ScanResult",
    "ScanType",
    "TLSGroupProbe",
    "TargetError",
    "audit_dnssec",
    "audit_ikev2",
    "audit_mail",
    "audit_quic",
    "audit_ssh",
    "audit_tls",
    "capture",
    "complete_ssh_handshake",
    "complete_tls_handshake",
    "scan_external_tls",
    "scan_ssh",
    "scan_tls",
]

__version__ = "0.1.0"
