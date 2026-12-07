from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal


def utc_now() -> datetime:
    return datetime.now(UTC)


class ScanType(StrEnum):
    SSH = "ssh"
    TLS = "tls"
    QUIC = "quic"
    MAIL = "mail"
    DNSSEC = "dnssec"
    IKEV2 = "ikev2"

    @property
    def default_port(self) -> int:
        return {"ssh": 22, "tls": 443, "quic": 443, "mail": 25, "dnssec": 53, "ikev2": 500}[
            self.value
        ]


@dataclass(frozen=True, slots=True)
class Algorithm:
    """A cryptographic algorithm advertised, selected or observed by a probe."""

    name: str
    pqc: bool | None
    hybrid: bool = False
    family: str | None = None
    codepoint: int | None = None
    standardized: bool | None = None
    experimental: bool = False
    components: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Algorithm:
        components = value.get("components", ())
        return cls(
            name=str(value["name"]),
            pqc=bool(value["pqc"]) if value.get("pqc") is not None else None,
            hybrid=bool(value.get("hybrid", False)),
            family=str(value["family"]) if value.get("family") is not None else None,
            codepoint=int(value["codepoint"]) if value.get("codepoint") is not None else None,
            standardized=(
                bool(value["standardized"]) if value.get("standardized") is not None else None
            ),
            experimental=bool(value.get("experimental", False)),
            components=tuple(str(item) for item in components),
        )


@dataclass(slots=True)
class ScanResult:
    target: str
    resolved_address: str | None = None
    pqc: bool = False
    algorithms: list[Algorithm] = field(default_factory=list)
    pure_pqc_algorithms: list[Algorithm] = field(default_factory=list)
    hybrid_algorithms: list[Algorithm] = field(default_factory=list)
    non_pqc_algorithms: list[Algorithm] = field(default_factory=list)
    unknown_algorithms: list[Algorithm] = field(default_factory=list)
    error: str | None = None
    evidence: (
        Literal["advertised", "probed", "inferred", "selected", "completed", "observed"] | None
    ) = None
    protocol: str | None = None
    inventory: dict[str, Any] | None = None
    port: int | None = None
    group_probes: list[TLSGroupProbe] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class TLSGroupProbe:
    offered: Algorithm
    outcome: Literal["requested", "selected", "alert", "not confirmed", "error"]
    response_group: int | None = None
    alert_description: int | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> TLSGroupProbe:
        outcome = value["outcome"]
        if outcome not in ("requested", "selected", "alert", "not confirmed", "error"):
            raise ValueError(f"invalid TLS group probe outcome: {outcome!r}")
        return cls(
            Algorithm.from_dict(value["offered"]),
            outcome,
            value.get("response_group"),
            value.get("alert_description"),
            value.get("error"),
        )


@dataclass(slots=True)
class Scan:
    scan_type: ScanType
    results: list[ScanResult] = field(default_factory=list)
    started_at: datetime = field(default_factory=utc_now)
    ended_at: datetime | None = None
    version: str = "0.1.0"
    errors: list[str] = field(default_factory=list)

    def finish(self) -> Scan:
        self.ended_at = utc_now()
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_type": str(self.scan_type),
            "version": self.version,
            "started_at": self.started_at.isoformat(),
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "results": [result_to_dict(result) for result in self.results],
            "errors": list(self.errors),
        }


def result_to_dict(result: ScanResult) -> dict[str, Any]:
    return {
        "target": result.target,
        "resolved_address": result.resolved_address,
        "pqc": result.pqc,
        "algorithms": [algorithm_dict(item) for item in result.algorithms],
        "pure_pqc_algorithms": [algorithm_dict(item) for item in result.pure_pqc_algorithms],
        "hybrid_algorithms": [algorithm_dict(item) for item in result.hybrid_algorithms],
        "non_pqc_algorithms": [algorithm_dict(item) for item in result.non_pqc_algorithms],
        "unknown_algorithms": [algorithm_dict(item) for item in result.unknown_algorithms],
        "error": result.error,
        "evidence": result.evidence,
        "protocol": result.protocol,
        "inventory": result.inventory,
        "port": result.port,
        "group_probes": [probe.to_dict() for probe in result.group_probes],
    }


@dataclass(frozen=True, slots=True)
class TLSCertificate:
    subject: str
    issuer: str
    serial_number: str
    not_before: str
    not_after: str
    signature_algorithm: str
    signature_oid: str
    public_key_algorithm: str
    public_key_oid: str
    subject_alt_names: tuple[str, ...] = ()
    public_key_bits: int | None = None
    named_curve: str | None = None
    sha256_fingerprint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class TLSObservation:
    protocol_version: str
    offered_cipher: str
    selected_cipher: str | None
    selected_version: str | None
    alpn: str | None = None
    error: str | None = None
    evidence: str = "selected"
    group: Algorithm | None = None
    signature_scheme: int | None = None
    certificate_fingerprints: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    client_certificate_requested: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class TLSInventory:
    target: str
    address: str
    observations: tuple[TLSObservation, ...]
    certificates: tuple[TLSCertificate, ...] = ()
    certificate_error: str | None = None
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "address": self.address,
            "observations": [item.to_dict() for item in self.observations],
            "certificates": [item.to_dict() for item in self.certificates],
            "certificate_error": self.certificate_error,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class SSHInventory:
    banner: str
    kex: tuple[str, ...]
    host_key: tuple[str, ...]
    encryption_client_to_server: tuple[str, ...]
    encryption_server_to_client: tuple[str, ...]
    mac_client_to_server: tuple[str, ...]
    mac_server_to_client: tuple[str, ...]
    compression_client_to_server: tuple[str, ...]
    compression_server_to_client: tuple[str, ...]
    languages_client_to_server: tuple[str, ...]
    languages_server_to_client: tuple[str, ...]
    first_kex_packet_follows: bool
    reserved: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def algorithm_dict(algorithm: Algorithm) -> dict[str, Any]:
    return {
        "name": algorithm.name,
        "pqc": algorithm.pqc,
        "hybrid": algorithm.hybrid,
        "family": algorithm.family,
        "codepoint": algorithm.codepoint,
        "standardized": algorithm.standardized,
        "experimental": algorithm.experimental,
        "components": list(algorithm.components),
    }


@dataclass(slots=True)
class CaptureSession:
    client_address: str
    client_port: int
    server_address: str
    server_port: int
    protocol: ScanType
    offered_algorithms: list[Algorithm] = field(default_factory=list)
    requested_algorithm: Algorithm | None = None
    selected_algorithm: Algorithm | None = None
    inference: str | None = None
    packets: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    incomplete: bool = True

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["protocol"] = str(self.protocol)
        data["offered_algorithms"] = [algorithm_dict(item) for item in self.offered_algorithms]
        data["requested_algorithm"] = (
            algorithm_dict(self.requested_algorithm) if self.requested_algorithm else None
        )
        data["selected_algorithm"] = (
            algorithm_dict(self.selected_algorithm) if self.selected_algorithm else None
        )
        data["first_seen"] = self.first_seen.isoformat() if self.first_seen else None
        data["last_seen"] = self.last_seen.isoformat() if self.last_seen else None
        return data


@dataclass(slots=True)
class CaptureReport:
    source: str
    sessions: list[CaptureSession] = field(default_factory=list)
    started_at: datetime = field(default_factory=utc_now)
    ended_at: datetime | None = None
    packets: int = 0
    parse_errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    version: str = "0.1.0"

    def finish(self) -> CaptureReport:
        self.ended_at = utc_now()
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "version": self.version,
            "started_at": self.started_at.isoformat(),
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "packets": self.packets,
            "sessions": [session.to_dict() for session in self.sessions],
            "warnings": list(self.warnings),
            "parse_errors": list(self.parse_errors),
        }
