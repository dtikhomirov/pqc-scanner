from __future__ import annotations

import math
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .errors import ScanError, TargetError
from .models import Algorithm, Scan, ScanResult, ScanType
from .targets import Target, collect_targets, resolve_target

EndpointProbe = Callable[[Target, int, str, float], ScanResult]


def scan_endpoints(
    scan_type: ScanType,
    targets: Iterable[str],
    probe: EndpointProbe,
    *,
    target_list: str | Path | None,
    timeout: float,
    workers: int,
    all_addresses: bool,
    default_port: int | None = None,
) -> Scan:
    return scan_targets(
        scan_type,
        targets,
        lambda target: _scan_target(target, probe, timeout, all_addresses),
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        default_port=default_port,
    )


def scan_targets(
    scan_type: ScanType,
    targets: Iterable[str],
    probe: Callable[[Target], list[ScanResult]],
    *,
    target_list: str | Path | None,
    timeout: float,
    workers: int,
    default_port: int | None = None,
) -> Scan:
    if workers < 1:
        raise ValueError("workers must be at least 1")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be finite and greater than zero")
    parsed = collect_targets(targets, target_list, default_port or scan_type.default_port)
    scan = Scan(scan_type)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        jobs = [executor.submit(probe, target) for target in parsed]
        for job in as_completed(jobs):
            scan.results.extend(job.result())
    scan.results.sort(key=lambda result: (result.target, result.resolved_address or ""))
    return scan.finish()


def _scan_target(
    target: Target, probe: EndpointProbe, timeout: float, all_addresses: bool
) -> list[ScanResult]:
    try:
        addresses = resolve_target(target)
    except TargetError as exc:
        return [ScanResult(target.original, error=str(exc), port=target.port)]
    results: list[ScanResult] = []
    for family, address in addresses:
        try:
            result = probe(target, family, address, timeout)
        except (OSError, ScanError, ValueError) as exc:
            result = ScanResult(target.original, error=str(exc))
        result.resolved_address = address
        result.port = target.port
        if not all_addresses and result.error is None:
            return [result]
        results.append(result)
    if all_addresses or len(results) == 1:
        return results
    result = next((item for item in results if item.inventory or item.algorithms), results[0])
    result.error = "; ".join(f"{item.resolved_address}: {item.error}" for item in results)
    return [result]


def record_algorithms(result: ScanResult, algorithms: Iterable[Algorithm]) -> None:
    for algorithm in algorithms:
        if algorithm in result.algorithms:
            continue
        result.algorithms.append(algorithm)
        if algorithm.pqc is None:
            result.unknown_algorithms.append(algorithm)
        elif not algorithm.pqc:
            result.non_pqc_algorithms.append(algorithm)
        else:
            result.pqc = True
            destination = (
                result.hybrid_algorithms if algorithm.hybrid else result.pure_pqc_algorithms
            )
            destination.append(algorithm)
