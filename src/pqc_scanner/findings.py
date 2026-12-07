from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .errors import TargetError
from .guidance import load_protocol_guidance
from .models import CaptureSession, Scan, ScanResult, ScanType
from .targets import parse_target


@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    evidence: str = ""

    def to_dict(self) -> dict[str, str]:
        text = load_protocol_guidance()["findings"][self.id]
        return {
            "id": self.id,
            "title": text["title"],
            "comment": text["comment"],
            "evidence": self.evidence,
        }


def inventory_for(result: ScanResult) -> dict[str, Any]:
    inventory = result.inventory or {}
    if inventory.get("address") and inventory["address"] != result.resolved_address:
        return {}
    return inventory


def legacy_tls_evidence(inventory: dict[str, Any]) -> str | None:
    observations = [item for item in inventory.get("observations", ()) if not item.get("error")]
    versions = {
        str(item["selected_version"])
        for item in observations
        if item.get("selected_version") in ("TLSv1.0", "TLSv1.1")
    }
    if versions:
        return f"Deprecated TLS accepted: {', '.join(sorted(versions))}"
    weak = {
        str(item["selected_cipher"])
        for item in observations
        if item.get("selected_cipher")
        and any(
            marker in str(item["selected_cipher"]).upper()
            for marker in ("3DES", "RC4", "NULL", "EXPORT", "IDEA", "-CBC")
        )
    }
    return f"Weak cipher accepted: {', '.join(sorted(weak))}" if weak else None


def is_pqc_signature_scheme(value: int | None) -> bool:
    return value in (0x0904, 0x0905, 0x0906) or value in range(0x0911, 0x091D)


def scan_findings(
    kind: ScanType, result: ScanResult, observed_at: datetime | None = None
) -> list[Finding]:
    inventory = inventory_for(result)
    findings: list[Finding] = []
    if kind in (ScanType.TLS, ScanType.QUIC, ScanType.MAIL):
        if kind == ScanType.MAIL:
            findings.extend(_mail_findings(inventory))
        if legacy := legacy_tls_evidence(inventory):
            findings.append(Finding("tls-legacy", legacy))
        findings.extend(_handshake_findings(inventory))
        if kind == ScanType.QUIC and inventory.get("http3_negotiated") is True:
            version = inventory.get("quic_version")
            findings.append(Finding("quic-h3", f"QUIC version: {version}" if version else ""))
        confirmed = [
            f"{probe.offered.name} ({probe.outcome})"
            for probe in result.group_probes
            if probe.offered.pqc and probe.outcome in ("requested", "selected")
        ]
        if confirmed:
            findings.append(Finding("tls-group-probed", ", ".join(confirmed)))
        failed = [
            probe.offered.name
            for probe in result.group_probes
            if probe.offered.pqc and probe.outcome == "error"
        ]
        if failed:
            findings.append(Finding("tls-missed-offers", ", ".join(failed)))
        if kind == ScanType.TLS and (versions := _successful_versions(inventory)):
            findings.append(Finding("tls-versions-observed", ", ".join(versions)))
    elif kind == ScanType.SSH:
        if result.evidence == "completed" and inventory.get("negotiated_kex"):
            finding = "ssh-pqc-completed" if result.pqc else "ssh-completed"
            findings.append(
                Finding(
                    finding,
                    f"{inventory['negotiated_kex']}; exchange signature: "
                    f"{inventory.get('host_key_signature_scheme') or 'not recorded'}",
                )
            )
        elif result.evidence == "advertised" and result.pqc:
            findings.append(
                Finding(
                    "ssh-pqc-advertised",
                    ", ".join(
                        item.name for item in result.hybrid_algorithms + result.pure_pqc_algorithms
                    ),
                )
            )
        elif result.evidence == "advertised":
            findings.append(Finding("ssh-no-known-pqc"))
    elif kind == ScanType.DNSSEC:
        queries = inventory.get("queries", {})
        records = inventory.get("records", ())
        if records:
            signatures = {
                record["key_tag"] for record in records if _rrsig_expired(record, observed_at)
            }
            if signatures:
                tags = ", ".join(map(str, sorted(signatures)))
                findings.append(Finding("dns-expired-signatures", f"Key tags: {tags}"))
            names = ", ".join(item.name for item in result.algorithms)
            kinds = ", ".join(sorted({record["type"] for record in records}))
            findings.append(
                Finding("dns-records", f"{kinds}; algorithms: {names}" if names else kinds)
            )
        elif queries and not any("error" in query for query in queries.values()):
            findings.append(Finding("dns-no-data"))
        failed_queries = [key for key, query in queries.items() if "error" in query]
        if failed_queries:
            findings.append(Finding("dns-query-errors", ", ".join(failed_queries)))
    elif kind == ScanType.IKEV2:
        findings.extend(_ike_findings(inventory))

    if result.error:
        findings.append(Finding("probe-inconclusive", result.error))
    if not findings:
        findings.append(Finding("no-confirmed-pqc"))
    return findings


def _handshake_findings(inventory: dict[str, Any]) -> list[Finding]:
    completed = [
        item
        for item in inventory.get("observations", ())
        if item.get("evidence") == "completed" and not item.get("error")
    ]
    findings: list[Finding] = []
    for item in completed:
        group = item.get("group")
        signature = item.get("signature_scheme")
        if group and group.get("pqc") is True:
            evidence = group["name"]
            if isinstance(signature, int):
                evidence += f"; CertificateVerify: {signature:#06x}"
            if is_pqc_signature_scheme(signature):
                key = "pqc-handshake-pqc-signature"
            elif signature in _CLASSICAL_SIGNATURES:
                key = "pqc-handshake-classical-signature"
            else:
                key = "pqc-handshake"
            findings.append(Finding(key, evidence))
        elif item.get("selected_version") == "TLSv1.3" and (
            group is None or group.get("pqc") is None
        ):
            findings.append(Finding("group-unknown"))
        elif item.get("selected_version") == "TLSv1.3":
            findings.append(Finding("classical-handshake", group["name"]))
    if any(item.get("client_certificate_requested") is True for item in completed):
        findings.append(Finding("client-certificate-requested"))
    return list(dict.fromkeys(findings))


def transport_findings(scans: list[Scan]) -> list[Finding]:
    groups: dict[tuple[str, str, int], dict[ScanType, set[str]]] = {}
    for scan in scans:
        if scan.scan_type not in (ScanType.TLS, ScanType.QUIC):
            continue
        for result in scan.results:
            inventory = inventory_for(result)
            if not inventory or not result.resolved_address:
                continue
            known = {
                group["name"]
                for item in inventory.get("observations", ())
                if item.get("evidence") == "completed"
                and not item.get("error")
                and (group := item.get("group"))
                and group.get("pqc") is not None
            }
            if not known:
                continue
            try:
                target = parse_target(result.target, scan.scan_type.default_port)
            except TargetError:
                continue
            peer = (target.host.lower(), result.resolved_address, result.port or target.port)
            groups.setdefault(peer, {}).setdefault(scan.scan_type, set()).update(known)
    findings = []
    for (host, address, port), transports in sorted(groups.items()):
        tcp, quic = transports.get(ScanType.TLS), transports.get(ScanType.QUIC)
        if tcp and quic and tcp != quic:
            label = f"{host} ({address}, port {port})"
            outcomes = f"TCP TLS: {', '.join(sorted(tcp))}; QUIC: {', '.join(sorted(quic))}"
            findings.append(Finding("transport-groups-differ", f"{label} — {outcomes}"))
    return findings


_CLASSICAL_SIGNATURES = frozenset(
    (0x0201, 0x0203, 0x0401, 0x0403, 0x0501, 0x0503, 0x0601, 0x0603, *range(0x0804, 0x080C))
)


def _mail_findings(inventory: dict[str, Any]) -> list[Finding]:
    upgrades = inventory.get("upgrade_attempts", ())
    versions = _successful_versions(inventory)
    findings: list[Finding] = []
    if any(item.get("advertised") is False for item in upgrades):
        findings.append(Finding("mail-upgrade-not-advertised"))
    if any(item.get("advertised") is True and item.get("accepted") is False for item in upgrades):
        findings.append(Finding("mail-upgrade-not-accepted"))
    failed_tls = [
        item["version_offer"]
        for item in upgrades
        if item.get("accepted") is True and item.get("error")
    ]
    if failed_tls:
        findings.append(Finding("mail-upgrade-tls-failed", ", ".join(failed_tls)))
    if versions:
        findings.append(Finding("mail-tls-completed", ", ".join(versions)))
    return findings


def _successful_versions(inventory: dict[str, Any]) -> list[str]:
    observations = inventory.get("observations", ())
    return sorted(
        {
            item["selected_version"]
            for item in observations
            if not item.get("error")
            and item.get("selected_version")
            and item.get("selected_cipher")
        }
    )


def _rrsig_expired(record: dict[str, Any], observed_at: datetime | None) -> bool:
    expiration = record.get("expiration")
    if record.get("type") != "RRSIG" or not isinstance(expiration, int) or observed_at is None:
        return False
    # DNSSEC signature timestamps wrap in unsigned 32-bit serial time.
    elapsed = (int(observed_at.timestamp()) - expiration) % (1 << 32)
    return 0 < elapsed < (1 << 31)


def _ike_findings(inventory: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for item in inventory.get("attempts", ()):
        if any(transform["type"] == 6 for transform in item.get("transforms", ())):
            findings.append(Finding("ike-addke-selected", item["profile"]))
        elif item.get("transforms"):
            findings.append(Finding("ike-classical-selected", item["profile"]))
        elif notices := item.get("notifications"):
            evidence = f"{item['profile']}: " + ", ".join(notice["name"] for notice in notices)
            findings.append(Finding("ike-notification", evidence))
        elif item.get("error"):
            findings.append(Finding("ike-attempt-inconclusive", item["profile"]))
    return findings


def capture_findings(session: CaptureSession) -> list[Finding]:
    findings: list[Finding] = []
    if selected := session.selected_algorithm:
        key = "capture-inferred" if session.protocol == ScanType.SSH else "capture-selected"
        findings.append(Finding(key, selected.name))
    if requested := session.requested_algorithm:
        findings.append(Finding("capture-requested", requested.name))
    if session.incomplete:
        findings.append(Finding("capture-incomplete"))
    if not findings:
        findings.append(Finding("capture-no-selection"))
    return findings
