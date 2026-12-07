from __future__ import annotations

import ssl
from collections.abc import Iterable
from functools import partial
from pathlib import Path

from .endpoint_scan import record_algorithms, scan_endpoints
from .errors import ScanError
from .models import CaptureReport, Scan, ScanResult, ScanType, TLSGroupProbe, TLSInventory
from .registry import classify_ssh_algorithm, tls_probe_groups
from .ssh import probe_ssh_inventory
from .targets import Target
from .tls import probe_tls
from .tls_audit import _probe_one, make_tls_inventory
from .tls_audit import audit_tls as audit_tls_address


def scan_ssh(
    targets: Iterable[str],
    *,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 8,
    all_addresses: bool = False,
) -> Scan:
    probe = partial(_scan_ssh_address, include_inventory=False)
    return scan_endpoints(
        ScanType.SSH,
        targets,
        probe,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
    )


def scan_tls(
    targets: Iterable[str],
    *,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 8,
    hybrids_only: bool = False,
    test_classical: bool = False,
    all_addresses: bool = False,
) -> Scan:
    probe = partial(_scan_tls_address, hybrids_only=hybrids_only, test_classical=test_classical)
    return scan_endpoints(
        ScanType.TLS,
        targets,
        probe,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
    )


def audit_tls(
    targets: Iterable[str],
    *,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 4,
    all_addresses: bool = False,
) -> Scan:
    return scan_endpoints(
        ScanType.TLS,
        targets,
        _audit_tls_address,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
    )


def audit_ssh(
    targets: Iterable[str],
    *,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 4,
    all_addresses: bool = False,
) -> Scan:
    probe = partial(_scan_ssh_address, include_inventory=True)
    return scan_endpoints(
        ScanType.SSH,
        targets,
        probe,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
    )


def scan_external_tls(
    targets: Iterable[str],
    *,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 4,
    all_addresses: bool = False,
) -> Scan:
    return scan_endpoints(
        ScanType.TLS,
        targets,
        _external_tls_address,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
    )


def complete_tls_handshake(
    targets: Iterable[str],
    *,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 4,
    all_addresses: bool = False,
) -> Scan:
    """Observe a completed TLS 1.3 handshake with the backend default group offer."""
    return scan_endpoints(
        ScanType.TLS,
        targets,
        _complete_tls_address,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
    )


def _scan_ssh_address(
    target: Target,
    family: int,
    address: str,
    timeout: float,
    *,
    include_inventory: bool,
) -> ScanResult:
    inventory = probe_ssh_inventory(address, target.port, family=family, timeout=timeout)
    result = ScanResult(
        target.original,
        evidence="advertised",
        protocol=inventory.banner,
        inventory=inventory.to_dict() if include_inventory else None,
    )
    record_algorithms(result, (classify_ssh_algorithm(name) for name in inventory.kex))
    return result


def _tls_result(target: Target, inventory: TLSInventory) -> ScanResult:
    completed = [
        item
        for item in inventory.observations
        if item.selected_version and item.selected_cipher and item.error is None
    ]
    versions = sorted({item.selected_version for item in completed if item.selected_version})
    errors = list(dict.fromkeys(item.error for item in inventory.observations if item.error))
    result = ScanResult(
        target.original,
        evidence="completed" if completed else None,
        protocol=", ".join(versions) or None,
        error=None if completed else "; ".join(errors[:3]) or "no completed TLS handshake",
        inventory=inventory.to_dict(),
    )
    record_algorithms(result, (item.group for item in completed if item.group is not None))
    return result


def _audit_tls_address(target: Target, family: int, address: str, timeout: float) -> ScanResult:
    return _tls_result(
        target, audit_tls_address(target.host, target.port, address, family=family, timeout=timeout)
    )


def _complete_tls_address(target: Target, family: int, address: str, timeout: float) -> ScanResult:
    observation, ders = _probe_one(
        address,
        target.port,
        ssl.TLSVersion.TLSv1_3,
        "TLS 1.3",
        None,
        target.host,
        family,
        timeout,
        alpn=("h2", "http/1.1"),
    )
    return _tls_result(
        target,
        make_tls_inventory(
            target.host,
            target.port,
            address,
            (observation,),
            ders,
            warnings=(ssl.OPENSSL_VERSION, "Default client group offer; no trust validation."),
        ),
    )


def _external_tls_address(target: Target, family: int, address: str, timeout: float) -> ScanResult:
    result = _scan_tls_address(
        target, family, address, timeout, hybrids_only=False, test_classical=True
    )
    audit = _audit_tls_address(target, family, address, timeout)
    if audit.inventory is not None and result.error:
        audit.inventory["group_probe_error"] = result.error
    result.inventory = audit.inventory
    result.error = "; ".join(error for error in (result.error, audit.error) if error) or None
    if audit.algorithms:
        record_algorithms(result, audit.algorithms)
        if audit.error is None:
            result.error = None
    return result


def _scan_tls_address(
    target: Target,
    family: int,
    address: str,
    timeout: float,
    *,
    hybrids_only: bool,
    test_classical: bool,
) -> ScanResult:
    groups = tls_probe_groups(hybrids_only=hybrids_only, test_classical=test_classical)
    result = ScanResult(target.original, evidence="probed", protocol="TLS 1.3")
    errors: list[str] = []
    for group in groups:
        try:
            response = probe_tls(
                address, target.port, group, family=family, timeout=timeout, server_name=target.host
            )
            if response.supported:
                record_algorithms(result, (group,))
                result.group_probes.append(
                    TLSGroupProbe(
                        group,
                        "requested" if response.hello_retry_request else "selected",
                        response_group=response.selected_group,
                    )
                )
            elif response.alert_description is not None:
                result.group_probes.append(
                    TLSGroupProbe(group, "alert", alert_description=response.alert_description)
                )
            else:
                result.group_probes.append(
                    TLSGroupProbe(group, "not confirmed", response_group=response.selected_group)
                )
        except ScanError as exc:
            errors.append(f"{group.name}: {exc}")
            result.group_probes.append(TLSGroupProbe(group, "error", error=str(exc)))
    if errors and not result.algorithms:
        result.error = "; ".join(errors)
    return result


def capture(path: str | Path, *, max_packets: int | None = None) -> CaptureReport:
    from .capture import analyze_capture

    return analyze_capture(path, max_packets=max_packets)
