from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .endpoint_scan import record_algorithms, scan_targets
from .models import Algorithm, Scan, ScanResult, ScanType
from .targets import Target

if TYPE_CHECKING:
    import dns.resolver

_CLASSICAL = {
    1: "RSAMD5",
    3: "DSA",
    5: "RSASHA1",
    6: "DSA-NSEC3-SHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    12: "ECC-GOST",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
    17: "SM2SM3",
    23: "ECC-GOST12",
}
_PQC = {18: "ML-DSA-44", 19: "MTL-ML-DSA-44"}


def audit_dnssec(
    zones: Iterable[str],
    *,
    resolver_address: str | None = None,
    resolver_port: int = 53,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 4,
) -> Scan:
    """Observe public DNSSEC records using a recursive resolver; do not validate them."""
    try:
        import dns.flags
        import dns.nameserver
        import dns.resolver
    except ImportError as exc:
        raise ValueError("DNSSEC audit requires pqc-scanner[external]") from exc

    if resolver_address is not None:
        ipaddress.ip_address(resolver_address)
    if not 1 <= resolver_port <= 65535:
        raise ValueError("resolver port must be between 1 and 65535")
    if resolver_address is None and resolver_port != 53:
        raise ValueError("a custom resolver port requires an explicit resolver address")

    def probe(target: Target) -> list[ScanResult]:
        try:
            resolver = dns.resolver.Resolver(configure=resolver_address is None)
            if resolver_address is not None:
                resolver.nameservers = [
                    dns.nameserver.Do53Nameserver(resolver_address, resolver_port)
                ]
            resolver.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)
            return [_query_zone(target, resolver, timeout)]
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            return [ScanResult(target.original, protocol="DNSSEC", error=str(exc))]

    return scan_targets(
        ScanType.DNSSEC,
        zones,
        probe,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
    )


def _query_zone(target: Target, resolver: dns.resolver.Resolver, timeout: float) -> ScanResult:
    import dns.flags
    import dns.message
    import dns.rdatatype

    if target.original.startswith("[") or ":" in target.original:
        raise ValueError("DNSSEC targets are zone names, not HOST:PORT endpoints")
    zone = dns.name.from_text(target.host)
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    queries: dict[str, dict[str, str | bool]] = {}
    algorithms: list[Algorithm] = []
    for query_type in ("DNSKEY", "DS", "RRSIG", "SOA"):
        try:
            answer = resolver.resolve(
                zone, query_type, lifetime=timeout, search=False, raise_on_no_answer=False
            )
        except dns.exception.DNSException as exc:
            queries[query_type] = {"error": str(exc)}
            continue
        queries[query_type] = {
            "status": "answer" if answer.rrset is not None else "no data",
            "resolver_ad_flag": bool(answer.response.flags & dns.flags.AD),
        }
        for rrset in answer.response.answer:
            if rrset.name != zone:
                continue
            for record in rrset:
                fields = _record_fields(record)
                if fields is None:
                    continue
                owner = rrset.name.to_text()
                key = (owner, fields["type"], record.to_text())
                if key in seen:
                    continue
                seen.add(key)
                fields["owner"] = owner
                records.append(fields)
                if fields["type"] != "DS":
                    algorithms.append(_signing_algorithm(fields["algorithm"]))
    result = ScanResult(
        target.original,
        evidence="observed" if records else None,
        protocol="DNSSEC",
        error=(
            "; ".join(f"{kind}: {item['error']}" for kind, item in queries.items())
            if all("error" in item for item in queries.values())
            else None
        ),
        inventory={"records": records, "queries": queries, "validation_performed": False},
    )
    record_algorithms(result, algorithms)
    return result


def _record_fields(record: Any) -> dict[str, Any] | None:
    from dns.dnssec import key_id
    from dns.rdatatype import DNSKEY, DS, RRSIG, to_text

    if record.rdtype == DNSKEY:
        return {
            "type": "DNSKEY",
            "algorithm": int(record.algorithm),
            "key_tag": key_id(record),
            "flags": record.flags,
            "protocol": record.protocol,
        }
    if record.rdtype == DS:
        return {
            "type": "DS",
            "algorithm": int(record.algorithm),
            "key_tag": record.key_tag,
            "digest_type": int(record.digest_type),
        }
    if record.rdtype == RRSIG:
        return {
            "type": "RRSIG",
            "algorithm": int(record.algorithm),
            "key_tag": record.key_tag,
            "covers": to_text(record.type_covered),
            "signer": record.signer.to_text(),
            "inception": record.inception,
            "expiration": record.expiration,
        }
    return None


def _signing_algorithm(number: int) -> Algorithm:
    if number in _PQC:
        return Algorithm(_PQC[number], True, family="DNSSEC signature", codepoint=number)
    if number in _CLASSICAL:
        return Algorithm(_CLASSICAL[number], False, family="DNSSEC signature", codepoint=number)
    return Algorithm(f"DNSSEC_ALGORITHM_{number}", None, codepoint=number)
