from __future__ import annotations

# ruff: noqa: E501
import csv
import html
import io
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal
from xml.etree import ElementTree

from . import __version__
from .findings import (
    Finding,
    capture_findings,
    inventory_for,
    is_pqc_signature_scheme,
    legacy_tls_evidence,
    scan_findings,
    transport_findings,
)
from .guidance import ProtocolGuidance, load_protocol_guidance
from .models import (
    Algorithm,
    CaptureReport,
    Scan,
    ScanResult,
    ScanType,
    TLSGroupProbe,
    result_to_dict,
)
from .targets import collect_targets

ReportFormat = Literal["html", "csv", "json", "xml"]
RiskStatus = Literal["critical", "exposed", "partial", "transitioning", "ready", "indeterminate"]


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: int | None
    status: RiskStatus
    exposure: str
    recommendation: str


def assess_tls_exposure(result: ScanResult) -> RiskAssessment:
    """Estimate PQC readiness from observable probe evidence; not a compliance score."""
    inventory = inventory_for(result)
    legacy = legacy_tls_evidence(inventory)
    if legacy:
        return RiskAssessment(
            1,
            "critical",
            legacy,
            _comment("tls-legacy"),
        )
    if result.error is not None:
        return RiskAssessment(
            None,
            "indeterminate",
            "Probe inconclusive",
            _comment("probe-inconclusive"),
        )
    classical_authentication = _classical_certificate_evidence(inventory)
    if (
        result.pure_pqc_algorithms
        and inventory
        and result.resolved_address
        and inventory.get("address") == result.resolved_address
        and _pqc_certificate_evidence(inventory)
    ):
        return RiskAssessment(
            5,
            "ready",
            "Completed pure PQC key exchange and PQC server signature",
            _comment("tls-score-ready"),
        )
    if result.hybrid_algorithms or result.pure_pqc_algorithms:
        if classical_authentication:
            return RiskAssessment(
                4,
                "transitioning",
                "PQC KEX with classical certificate/signature",
                _comment("tls-score-transitioning"),
            )
        return RiskAssessment(
            3,
            "partial",
            "PQC KEX; authentication readiness unconfirmed",
            _comment("tls-score-partial"),
        )
    if result.non_pqc_algorithms:
        if any(probe.offered.pqc and probe.outcome == "error" for probe in result.group_probes):
            return RiskAssessment(
                None,
                "indeterminate",
                "Classical key exchange observed; PQC probe coverage incomplete",
                _comment("tls-missed-offers"),
            )
        return RiskAssessment(
            2,
            "exposed",
            "Only classical key exchange observed",
            _comment("tls-score-classical"),
        )
    return RiskAssessment(
        None,
        "indeterminate",
        "No supported tested group",
        _comment("no-confirmed-pqc"),
    )


def _comment(key: str) -> str:
    return load_protocol_guidance()["findings"][key]["comment"]


def _classical_certificate_evidence(inventory: dict[str, Any] | None) -> bool:
    if not inventory:
        return False
    for certificate in inventory.get("certificates", ()):
        signature = str(certificate.get("signature_algorithm", "")).lower()
        key = str(certificate.get("public_key_algorithm", "")).lower()
        pqc_signature = "ml-dsa" in signature or "slh-dsa" in signature
        if not pqc_signature and any(
            marker in signature for marker in ("rsa", "ecdsa", "dsa", "sha")
        ):
            return True
        if key in ("rsa", "ec", "dsa", "ed25519", "ed448"):
            return True
    return False


def _pqc_certificate_evidence(inventory: dict[str, Any]) -> bool:
    if inventory.get("certificate_error"):
        return False
    certificates = inventory.get("certificates", ())
    if not certificates:
        return False
    fingerprints = set()
    for certificate in certificates:
        signature = str(certificate.get("signature_algorithm", "")).lower()
        key = str(certificate.get("public_key_algorithm", "")).lower()
        pqc_signature = "ml-dsa" in signature or "slh-dsa" in signature
        pqc_key = "ml-dsa" in key or "slh-dsa" in key
        if not (pqc_signature and pqc_key):
            return False
        if certificate.get("sha256_fingerprint"):
            fingerprints.add(certificate["sha256_fingerprint"])
    return any(
        item.get("evidence") == "completed"
        and item.get("selected_version") == "TLSv1.3"
        and not item.get("error")
        and (group := item.get("group"))
        and group.get("pqc") is True
        and group.get("hybrid") is False
        and is_pqc_signature_scheme(item.get("signature_scheme"))
        and (chain := item.get("certificate_fingerprints"))
        and fingerprints.issuperset(chain)
        for item in inventory.get("observations", ())
    )


@dataclass(slots=True)
class ReportCollection:
    scans: list[Scan]

    def rows(self) -> list[ScanResult]:
        return [result for scan in self.scans for result in scan.results]

    def to_dict(self) -> dict[str, Any]:
        types = [
            kind
            for kind in ScanType
            if kind in (ScanType.SSH, ScanType.TLS)
            or any(scan.scan_type == kind for scan in self.scans)
        ]
        grouped: dict[ScanType, dict[str, list[dict[str, Any]]]] = {
            kind: defaultdict(list) for kind in types
        }
        scans_by_type: dict[ScanType, list[Scan]] = {kind: [] for kind in types}
        for scan in self.scans:
            scans_by_type[scan.scan_type].append(scan)
            for scan_result in scan.results:
                grouped[scan.scan_type][scan_result.target].append(
                    _compat_result(scan.scan_type, scan_result, scan.ended_at or scan.started_at)
                )
        report: dict[str, Any] = {"version": __version__}
        for scan_type in types:
            scans = scans_by_type[scan_type]
            typed = grouped[scan_type]
            rows = [item for scan in scans for item in scan.results]
            report[f"{scan_type}_results"] = dict(typed)
            report[f"{scan_type}_sorted_hosts"] = sorted(typed)
            report[f"{scan_type}_success_count"] = sum(item.error is None for item in rows)
            report[f"{scan_type}_fail_count"] = sum(item.error is not None for item in rows)
            report[f"{scan_type}_pqc_supported_count"] = sum(item.pqc for item in rows)
            report[f"{scan_type}_total_count"] = len(rows)
        report["scan_windows"] = [
            {
                "start_time": scan.started_at.isoformat(),
                "end_time": scan.ended_at.isoformat() if scan.ended_at else None,
                "scan_type": str(scan.scan_type),
            }
            for scan in self.scans
        ]
        if comparisons := transport_findings(self.scans):
            report["transport_findings"] = _finding_payload(comparisons)
        return report


def load_scans(paths: list[str | Path]) -> ReportCollection:
    scans: list[Scan] = []
    for path in paths:
        try:
            payload = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read scan JSON {path!s}: {exc}") from exc
        scan = _scan_from_dict(payload, str(path))
        scans.append(scan)
    return ReportCollection(scans)


def _scan_from_dict(payload: dict[str, Any], source: str) -> Scan:
    try:
        version = str(payload["version"])
        scan_type = str(payload["scan_type"]).lower()
    except KeyError as exc:
        raise ValueError(f"{source}: invalid scan object, missing {exc.args[0]}") from exc
    if version != __version__:
        raise ValueError(f"{source}: scan version {version!r} does not match {__version__!r}")
    if scan_type not in ScanType:
        raise ValueError(f"{source}: invalid scan_type {scan_type!r}")
    results: list[ScanResult] = []
    try:
        for item in payload["results"]:
            algorithms = [Algorithm.from_dict(value) for value in item.get("algorithms", ())]
            results.append(
                ScanResult(
                    target=str(item["target"]),
                    resolved_address=item.get("resolved_address"),
                    pqc=bool(item.get("pqc", False)),
                    algorithms=algorithms,
                    pure_pqc_algorithms=[
                        Algorithm.from_dict(value) for value in item.get("pure_pqc_algorithms", ())
                    ],
                    hybrid_algorithms=[
                        Algorithm.from_dict(value) for value in item.get("hybrid_algorithms", ())
                    ],
                    non_pqc_algorithms=[
                        Algorithm.from_dict(value) for value in item.get("non_pqc_algorithms", ())
                    ],
                    unknown_algorithms=[
                        Algorithm.from_dict(value) for value in item.get("unknown_algorithms", ())
                    ],
                    error=item.get("error"),
                    evidence=item.get("evidence"),
                    protocol=item.get("protocol"),
                    inventory=item.get("inventory"),
                    port=item.get("port"),
                    group_probes=[
                        TLSGroupProbe.from_dict(value) for value in item.get("group_probes", ())
                    ],
                )
            )
        return Scan(
            ScanType(scan_type),
            results,
            datetime.fromisoformat(str(payload["started_at"])),
            datetime.fromisoformat(str(payload["ended_at"])),
            version,
            list(payload.get("errors", ())),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{source}: invalid scan data: {exc}") from exc


def scan_report_payload(scan: Scan) -> dict[str, Any]:
    payload = scan.to_dict()
    for row, result in zip(payload["results"], scan.results, strict=True):
        row["findings"] = _finding_payload(
            scan_findings(scan.scan_type, result, scan.ended_at or scan.started_at)
        )
    return payload


def capture_report_payload(report: CaptureReport) -> dict[str, Any]:
    payload = report.to_dict()
    for row, session in zip(payload["sessions"], report.sessions, strict=True):
        row["findings"] = _finding_payload(capture_findings(session))
    return payload


def _finding_payload(findings: list[Finding]) -> list[dict[str, str]]:
    return [finding.to_dict() for finding in findings]


def _compat_result(kind: ScanType, result: ScanResult, observed_at: datetime) -> dict[str, Any]:
    return {
        "target": result.target,
        "address": result.resolved_address,
        "port": result.port,
        "evidence": result.evidence,
        "protocol": result.protocol,
        "group_probes": [probe.to_dict() for probe in result.group_probes],
        "error": result.error,
        "pqc_supported": result.pqc,
        "pqc_algorithms": [item.name for item in result.pure_pqc_algorithms],
        "hybrid_algorithms": [item.name for item in result.hybrid_algorithms],
        "non_pqc_algorithms": [item.name for item in result.non_pqc_algorithms],
        "unknown_algorithms": [item.name for item in result.unknown_algorithms],
        "inventory": result.inventory,
        "findings": _finding_payload(scan_findings(kind, result, observed_at)),
    }


def render_scan_report(collection: ReportCollection, output_format: ReportFormat) -> str:
    if output_format == "json":
        return json.dumps(collection.to_dict(), indent=2, sort_keys=True) + "\n"
    if output_format == "csv":
        return _render_csv(collection)
    if output_format == "xml":
        return _render_xml(collection)
    if len(collection.scans) == 1 and collection.scans[0].scan_type is ScanType.TLS:
        if any(
            result.inventory
            and (
                result.evidence == "probed"
                or (
                    result.evidence is None
                    and (
                        result.algorithms
                        or result.pure_pqc_algorithms
                        or result.hybrid_algorithms
                        or result.non_pqc_algorithms
                    )
                )
            )
            for result in collection.scans[0].results
        ):
            return render_tls_exposure_report(collection.scans[0])
        if any(result.inventory for result in collection.scans[0].results):
            return _render_tls_inventory_report(collection.scans[0])
    return _render_html(collection)


def render_capture_report(report: CaptureReport) -> str:
    title = "PQC Capture Report"
    rows = []
    details = []
    for session in report.sessions:
        findings = capture_findings(session)
        client = _socket_label(session.client_address, session.client_port)
        server = _socket_label(session.server_address, session.server_port)
        peer = f"{client} → {server}"
        rows.append(
            f"<tr><td>{html.escape(peer)}</td><td>{session.protocol.upper()}</td>"
            f"<td>{'Incomplete' if session.incomplete else 'See evidence'}</td>"
            f"<td>{_finding_summary(findings[0])}</td></tr>"
        )
        details.append(_evidence_details(peer, findings, session.to_dict()))
    metrics = (
        _metric_card("Packets read", str(report.packets), "neutral")
        + _metric_card("Sessions", str(len(report.sessions)), "neutral")
        + _metric_card(
            "Incomplete sessions", str(sum(row.incomplete for row in report.sessions)), "neutral"
        )
    )
    notices = {"warnings": report.warnings, "parse_errors": report.parse_errors}
    if report.warnings or report.parse_errors:
        details.insert(0, _evidence_details("Capture diagnostics", [], notices))
    return _exposure_html_document(
        _report_heading(title, f"Observed or inferred negotiation in {report.source}.")
        + f'<section class="metrics">{metrics}</section>'
        + _result_table(
            "Observed sessions", ("Peers", "Protocol", "Evidence status", "Key finding"), rows
        )
        + _technical_appendix(details)
        + _render_protocol_guidance({"pcap"}),
        title,
    )


def render_tls_exposure_report(scan: Scan, *, generated_at: str | None = None) -> str:
    if scan.scan_type is not ScanType.TLS:
        raise ValueError("TLS exposure reports require a TLS scan")
    assessments = [(result, assess_tls_exposure(result)) for result in scan.results]
    statuses = ("critical", "exposed", "partial", "transitioning", "ready", "indeterminate")
    total = len(assessments)
    successful = sum(result.error is None for result, _ in assessments)
    pqc = sum(result.pqc for result, _ in assessments)
    critical = sum(risk.status == "critical" for _, risk in assessments)
    scored = [risk.score for _, risk in assessments if risk.score is not None]
    average = round(sum(scored) / len(scored), 1) if scored else None
    generated = html.escape(generated_at or datetime.now().astimezone().isoformat())

    cards = (
        _metric_card("Endpoints tested", str(total), "neutral")
        + _metric_card("PQC evidence", f"{pqc}/{total}", "good")
        + _metric_card("Critical exposure", str(critical), "danger")
        + _metric_card(
            "Average readiness",
            f"{average:.1f}/5" if average is not None else "not scored",
            _score_class(average),
        )
        + _metric_card("Successful probes", f"{successful}/{total}", "neutral")
    )
    filters = "".join(
        f'<button type="button" data-filter="{status}" class="filter">{status.title()}</button>'
        for status in statuses
    )
    findings = [(result, risk, scan_findings(ScanType.TLS, result)) for result, risk in assessments]
    rows = "".join(_tls_exposure_row(result, risk, items) for result, risk, items in findings)
    details = _technical_appendix(
        [
            _evidence_details(_result_label(result), items, result_to_dict(result))
            for result, _, items in findings
        ]
    )
    body = f"""
<header class="hero">
  <div><p class="eyebrow">PQC readiness assessment</p>
  <h1>TLS Post-Quantum Readiness Report</h1>
  <p class="lede">Endpoint capability evidence for harvest-now/decrypt-later migration planning.</p></div>
  <div class="report-meta"><strong>Generated</strong><span>{generated}</span>
  <strong>Probe evidence</strong><span>TLS 1.3 named groups</span></div>
</header>
<section class="metrics">{cards}</section>
<section class="panel">
  <div class="toolbar">
    <div><h2>Endpoint assessment</h2><p>Filter by readiness status or search a hostname.</p></div>
    <div class="controls">
      <input id="search" type="search" placeholder="Search endpoints…" aria-label="Search endpoints">
      <div class="filters"><button type="button" data-filter="all" class="filter active">All</button>{filters}</div>
    </div>
  </div>
  <div class="table-wrap"><table id="endpoints">
    <thead><tr><th>Endpoint</th><th>Readiness</th><th>Score</th><th>Key finding</th></tr></thead>
    <tbody>{rows}</tbody>
  </table></div>
</section>
<section class="notice">
  <strong>How to read this report</strong>
  <p>The readiness score summarizes migration posture from the groups and authentication evidence this scanner could probe.
  It is not a compliance, vulnerability, certificate, origin, or normal-connection verdict.
  Hybrid support proves endpoint capability, not that every client negotiates PQC.</p>
</section>
{details}
<details class="panel appendix">
  <summary>Scoring method</summary>
  <div class="method-grid">
    <article><strong>1</strong><span>Deprecated TLS or weak cipher accepted — critical exposure</span></article>
    <article><strong>2</strong><span>Modern TLS but only classical KEX confirmed</span></article>
    <article><strong>3</strong><span>PQC KEX available; authentication readiness unconfirmed</span></article>
    <article><strong>4</strong><span>PQC KEX with classical certificate authentication</span></article>
    <article><strong>5</strong><span>Completed pure PQC KEX and PQC server signature with linked PQC certificate evidence</span></article>
  </div>
  <p>Higher is better. Indeterminate results are excluded from the average.
  Confirmed legacy exposure can still score 1 when another probe failed.</p>
</details>
{_render_protocol_guidance(_GUIDANCE_IDS[ScanType.TLS], scoring=True)}
"""
    return _exposure_html_document(body)


def _render_tls_inventory_report(scan: Scan) -> str:
    return _render_html(
        ReportCollection([scan]),
        title="TLS Inventory Report",
        description="This report records externally observed handshakes. It does not calculate a PQC exposure score.",
    )


def _tls_exposure_row(result: ScanResult, risk: RiskAssessment, findings: list[Finding]) -> str:
    endpoint = html.escape(result.target)
    address = html.escape(result.resolved_address or "not resolved")
    primary = (
        _finding_summary(findings[0])
        if findings[0].id not in ("no-confirmed-pqc", "probe-inconclusive")
        and risk.status != "critical"
        else f"<strong>{html.escape(risk.exposure)}</strong><small>{html.escape(risk.recommendation)}</small>"
    )
    return f"""
<tr data-status="{risk.status}" data-search="{html.escape(result.target.lower(), quote=True)}">
  <td><strong>{endpoint}</strong><small>{address}</small></td>
  <td><span class="badge {risk.status}">{risk.status.replace("-", " ").title()}</span></td>
  <td><div class="score {risk.status}"><strong>{risk.score if risk.score is not None else "—"}</strong><span>/5</span></div></td>
  <td>{primary}</td>
</tr>"""


def _finding_summary(finding: Finding, *, show_evidence: bool = True) -> str:
    text = finding.to_dict()
    preview = ""
    if show_evidence and finding.evidence and finding.id != "probe-inconclusive":
        shortened = finding.evidence
        if len(shortened) > 96:
            shortened = shortened[:93].rstrip() + "..."
        preview = f"<small>{html.escape(shortened)}</small>"
    return (
        f"<strong>{html.escape(text['title'])}</strong>{preview}"
        f"<small>{html.escape(text['comment'])}</small>"
    )


def _evidence_details(label: str, findings: list[Finding], payload: dict[str, Any]) -> str:
    items = "".join(
        f"<li>{_finding_summary(finding, show_evidence=False)}"
        + (f"<small>Evidence: {html.escape(finding.evidence)}</small>" if finding.evidence else "")
        + "</li>"
        for finding in findings
    )
    finding_list = f"<ul>{items}</ul>" if items else ""
    raw = (
        f"<pre>{html.escape(json.dumps(payload, indent=2, sort_keys=True))}</pre>"
        if payload
        else ""
    )
    return f"<details><summary>{html.escape(label)}</summary>{finding_list}{raw}</details>"


def _technical_appendix(details: list[str]) -> str:
    if not details:
        return ""
    return f'<details class="panel appendix"><summary>Technical evidence</summary>{"".join(details)}</details>'


_GUIDANCE_IDS = {
    ScanType.TLS: {"tls13-kex", "tls-versions-ciphers", "tls-authentication"},
    ScanType.SSH: {"ssh"},
    ScanType.QUIC: {"quic"},
    ScanType.MAIL: {"mail-tls"},
    ScanType.DNSSEC: {"dnssec"},
    ScanType.IKEV2: {"ipsec-vpn"},
}


def _render_protocol_guidance(ids: set[str], *, scoring: bool = False) -> str:
    content = load_protocol_guidance()
    overview = content["overview"]
    protocols = "".join(
        _render_protocol_card(item) for item in content["protocols"] if item["id"] in ids
    )
    if not protocols:
        return ""
    score_note = f"<p>{html.escape(overview['score_note'])}</p>" if scoring else ""
    return f"""
<details class="panel appendix guidance">
  <summary>General guidance</summary>
  <div class="section-heading">
    <h2>{html.escape(overview["title"])}</h2>
    <p>{html.escape(overview["description"])}</p>{score_note}
  </div>
  <div class="protocol-grid">{protocols}</div>
</details>
"""


def _render_protocol_card(protocol: ProtocolGuidance) -> str:
    coverage_class = {
        "Active": "covered",
        "Active presentation evidence": "covered",
        "Active advertisement": "covered",
        "Offline analysis": "partial",
        "Not yet implemented": "future",
    }[protocol["coverage"]]
    actions = "".join(f"<li>{html.escape(item)}</li>" for item in protocol["actions"])
    return f"""
<article class="protocol-card {coverage_class}" id="protocol-{html.escape(protocol["id"], quote=True)}">
  <div class="protocol-head">
    <h3>{html.escape(protocol["name"])}</h3>
    <span class="coverage {coverage_class}">{html.escape(protocol["coverage"])}</span>
  </div>
  <strong class="readiness">{html.escape(protocol["readiness"])}</strong>
  <h4>Current capability</h4><p>{html.escape(protocol["capability"])}</p>
  <h4>What the result means</h4><p>{html.escape(protocol["what_it_means"])}</p>
  <h4>General next steps</h4><ul>{actions}</ul>
</article>
"""


def _metric_card(label: str, value: str, style: str) -> str:
    return f'<article class="metric {style}"><span>{html.escape(label)}</span><strong>{html.escape(value)}</strong></article>'


def _score_class(score: float | None) -> str:
    if score is None:
        return "neutral"
    if score < 2.5:
        return "danger"
    if score < 4:
        return "neutral"
    return "good"


def _render_csv(collection: ReportCollection) -> str:
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(
        (
            "scan_type",
            "host",
            "port",
            "address",
            "status",
            "pqc_supported",
            "pqc_algorithms",
            "hybrid_algorithms",
            "non_pqc_algorithms",
            "unknown_algorithms",
            "error",
            "evidence",
            "protocol",
        )
    )
    for scan in collection.scans:
        for result in scan.results:
            target = collect_targets([result.target], None, scan.scan_type.default_port)[0]
            values = (
                str(scan.scan_type),
                target.host,
                "" if scan.scan_type is ScanType.DNSSEC else result.port or target.port,
                result.resolved_address,
                "ok" if result.error is None else "error",
                result.pqc,
                ";".join(item.name for item in result.pure_pqc_algorithms),
                ";".join(item.name for item in result.hybrid_algorithms),
                ";".join(item.name for item in result.non_pqc_algorithms),
                ";".join(item.name for item in result.unknown_algorithms),
                result.error or "",
                result.evidence or "",
                result.protocol or "",
            )
            writer.writerow(
                _csv_safe(value) if isinstance(value, str) else value for value in values
            )
    return output.getvalue()


def _render_xml(collection: ReportCollection) -> str:
    root = ElementTree.Element("pqc-report", version=__version__)
    for key, value in collection.to_dict().items():
        child = ElementTree.SubElement(root, _xml_tag(key))
        child.text = json.dumps(value, sort_keys=True)
    ElementTree.indent(root)
    return ElementTree.tostring(root, encoding="unicode") + "\n"


def _xml_tag(value: str) -> str:
    return value.replace("_", "-")


def _csv_safe(value: str) -> str:
    if value.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _render_html(
    collection: ReportCollection,
    *,
    title: str = "Post-Quantum Cryptography Scan Report",
    description: str = "Externally observed cryptographic evidence, not a trust or compliance verdict.",
) -> str:
    metrics = collection.rows()
    cards = (
        _metric_card("Results", str(len(metrics)), "neutral")
        + _metric_card("PQC evidence", str(sum(row.pqc for row in metrics)), "good")
        + _metric_card(
            "Results with errors", str(sum(bool(row.error) for row in metrics)), "neutral"
        )
    )
    rows = []
    details = []
    guidance: set[str] = set()
    for scan in collection.scans:
        guidance.update(_GUIDANCE_IDS[scan.scan_type])
        for result in scan.results:
            findings = scan_findings(scan.scan_type, result, scan.ended_at or scan.started_at)
            scope = html.escape(result.protocol or scan.scan_type.upper())
            status = (
                "Probe issue" if result.error else (result.evidence or "not confirmed").capitalize()
            )
            rows.append(
                f"<tr><td><strong>{html.escape(result.target)}</strong>"
                f"<small>{html.escape(result.resolved_address or '')}</small></td>"
                f"<td>{scope}</td><td>{html.escape(status)}</td>"
                f"<td>{_finding_summary(findings[0])}</td></tr>"
            )
            details.append(
                _evidence_details(
                    f"{scan.scan_type.upper()} — {_result_label(result)}",
                    findings,
                    result_to_dict(result),
                )
            )
    if comparisons := transport_findings(collection.scans):
        details.insert(0, _evidence_details("TCP TLS and QUIC comparison", comparisons, {}))
    return _exposure_html_document(
        _report_heading(title, description)
        + f'<section class="metrics">{cards}</section>'
        + _result_table(
            "Endpoint findings", ("Target", "Protocol", "Evidence status", "Key finding"), rows
        )
        + _technical_appendix(details)
        + _render_protocol_guidance(guidance),
        title,
    )


def _result_label(result: ScanResult) -> str:
    if not result.resolved_address:
        return result.target
    address = (
        _socket_label(result.resolved_address, result.port)
        if result.port
        else result.resolved_address
    )
    return f"{result.target} ({address})"


def _socket_label(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _report_heading(title: str, description: str) -> str:
    return (
        f'<header class="hero"><div><p class="eyebrow">PQC inventory</p><h1>{html.escape(title)}</h1>'
        f'<p class="lede">{html.escape(description)}</p></div></header>'
    )


def _result_table(title: str, columns: tuple[str, ...], rows: list[str]) -> str:
    count = len(columns)
    headers = "".join(f'<th scope="col">{html.escape(column)}</th>' for column in columns)
    body = "".join(rows) or f'<tr><td colspan="{count}">No results.</td></tr>'
    return (
        f'<section class="panel"><h2>{html.escape(title)}</h2><div class="table-wrap">'
        f"<table><thead><tr>{headers}</tr></thead><tbody>{body}</tbody></table></div></section>"
    )


def _exposure_html_document(body: str, title: str = "TLS Post-Quantum Readiness Report") -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<style>
:root{{--bg:#eef3f6;--ink:#10212b;--muted:#58707c;--panel:#fff;--line:#d7e1e5;--navy:#12384a;
--critical:#b93838;--exposed:#d35f22;--partial:#b97800;--transitioning:#24728e;--ready:#16835c;--unknown:#667680}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}}
.hero,.metrics,.notice,.legend,.panel,.method{{max-width:1440px;margin:1.25rem auto;padding-left:1.25rem;padding-right:1.25rem}}
.hero{{display:flex;justify-content:space-between;gap:2rem;align-items:end;padding-top:2rem}}
h1{{font-size:clamp(2rem,4vw,4rem);line-height:1.05;margin:.2rem 0 1rem;letter-spacing:-.04em}}
h2{{margin:0;font-size:1.35rem}} p{{margin:.3rem 0}} .eyebrow{{color:#24728e;font-weight:750;text-transform:uppercase;letter-spacing:.12em}}
.lede{{color:var(--muted);font-size:1.1rem;max-width:55rem}} .report-meta{{display:grid;grid-template-columns:auto auto;gap:.3rem 1rem;min-width:320px;background:#dfe9ed;padding:1rem;border-radius:.7rem}}
.report-meta strong{{color:var(--muted)}} .metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.8rem}}
.metric{{background:var(--panel);border:1px solid var(--line);border-top:4px solid #879ca5;border-radius:.65rem;padding:1rem;box-shadow:0 5px 18px #1837460c}}
.metric span{{display:block;color:var(--muted)}} .metric strong{{font-size:1.8rem}} .metric.good{{border-top-color:var(--ready)}} .metric.danger{{border-top-color:var(--critical)}}
.notice{{background:#fff8de;border:1px solid #e8d28a;border-radius:.65rem;padding-top:1rem;padding-bottom:1rem}}
.notice p{{color:#5d5122}} .legend{{display:flex;gap:1.5rem;align-items:center;color:var(--muted);font-size:.9rem}}
.dot{{display:inline-block;width:.7rem;height:.7rem;border-radius:50%;margin-right:.35rem}} .dot.critical,.critical{{color:var(--critical)}} .dot.exposed,.exposed{{color:var(--exposed)}} .dot.partial,.partial{{color:var(--partial)}} .dot.transitioning,.transitioning{{color:var(--transitioning)}} .dot.ready,.ready{{color:var(--ready)}} .dot.indeterminate,.indeterminate{{color:var(--unknown)}}
.panel{{background:var(--panel);border:1px solid var(--line);border-radius:.8rem;padding:1.25rem;box-shadow:0 8px 28px #18374612}}
.toolbar{{display:flex;justify-content:space-between;gap:1rem;align-items:end;margin-bottom:1rem}} .controls{{display:flex;gap:.75rem;align-items:center;flex-wrap:wrap;justify-content:end}}
input{{font:inherit;border:1px solid #b9c8ce;border-radius:.45rem;padding:.55rem .7rem;min-width:230px}} .filters{{display:flex;gap:.35rem;flex-wrap:wrap}}
.filter{{border:1px solid #b9c8ce;background:#fff;border-radius:2rem;padding:.4rem .7rem;cursor:pointer}} .filter.active{{background:var(--navy);color:#fff;border-color:var(--navy)}}
.table-wrap{{overflow:auto;margin-top:.7rem}} table{{border-collapse:collapse;width:100%;min-width:590px}} th{{background:#f2f6f7;color:#536a74;text-align:left;font-size:.78rem;letter-spacing:.04em;text-transform:uppercase}}
th,td{{padding:.8rem;border-bottom:1px solid var(--line);vertical-align:top}} td:first-child{{min-width:160px}} td:last-child{{min-width:280px}} small{{display:block;color:var(--muted);margin-top:.25rem}}
.badge{{display:inline-block;border-radius:1rem;padding:.18rem .55rem;font-size:.78rem;font-weight:700;background:#eef2f3}} .badge.critical{{background:#fde8e8}}
.badge.exposed{{background:#ffede3}} .badge.partial{{background:#fff3d7}} .badge.transitioning{{background:#e4f1f6}} .badge.ready{{background:#e5f5ee}}
.badge.indeterminate,.badge.not-detected{{background:#edf1f2;color:var(--unknown)}}
.score strong{{font-size:1.65rem}} .score span{{color:var(--muted)}} .method{{padding-top:1.2rem;padding-bottom:3rem}}
.method-grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:.7rem;margin:.8rem 0}} .method-grid article{{background:#fff;border:1px solid var(--line);border-radius:.55rem;padding:.8rem}}
.method-grid strong{{display:block;font-size:1.4rem;color:#24566a}} .method-grid span{{color:var(--muted)}} .method>p{{color:var(--muted);max-width:1000px}}
.appendix summary{{cursor:pointer;font-weight:700}} .appendix>summary{{font-size:1.15rem}}
.appendix[open]>summary{{margin-bottom:1rem}} .appendix details{{padding:.5rem 0;border-top:1px solid var(--line)}}
.appendix li+li{{margin-top:.65rem}} pre{{overflow:auto;max-height:30rem;padding:1rem;background:#f2f6f7}}
.section-heading{{max-width:1000px;margin-bottom:1rem}}
.protocol-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.9rem}}
.protocol-card{{background:var(--panel);border:1px solid var(--line);border-top:4px solid #879ca5;border-radius:.7rem;padding:1.15rem}}
.protocol-card.covered{{border-top-color:var(--ready)}} .protocol-card.partial{{border-top-color:var(--partial)}} .protocol-card.future{{border-top-color:var(--unknown)}}
.protocol-head{{display:flex;justify-content:space-between;gap:.7rem;align-items:start}} .protocol-head h3{{margin:0}}
.coverage{{font-size:.72rem;font-weight:750;text-transform:uppercase;letter-spacing:.04em;border-radius:1rem;background:#edf3f5;padding:.2rem .5rem;white-space:nowrap}}
.coverage.covered{{background:#e5f5ee;color:var(--ready)}} .coverage.partial{{background:#fff3d7;color:var(--partial)}} .coverage.future{{background:#edf1f2;color:var(--unknown)}}
.readiness{{display:block;color:#24566a;margin:.65rem 0}} .protocol-card h4{{margin:1rem 0 .2rem;font-size:.85rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}}
.protocol-card p{{color:#314b57}} .protocol-card ul{{margin:.3rem 0 0;padding-left:1.25rem}} .protocol-card li{{margin:.25rem 0}}
@media(max-width:900px){{.hero,.toolbar{{display:block}}.report-meta{{margin-top:1rem;min-width:0}}.metrics{{grid-template-columns:repeat(2,1fr)}}.method-grid{{grid-template-columns:1fr 1fr}}.controls{{justify-content:start;margin-top:1rem}}}}
@media(max-width:900px){{.protocol-grid{{grid-template-columns:1fr}}}}
@media print{{body{{background:#fff}}.filters,input{{display:none}}.panel,.notice,.metric,.method-grid article{{box-shadow:none}}.hero{{padding-top:0}}}}
</style>
</head>
<body>{body}
<script>
const rows=[...document.querySelectorAll("#endpoints tbody tr")];
let active="all";
function applyFilter() {{
  const query=document.querySelector("#search").value.trim().toLowerCase();
  rows.forEach(row=>row.hidden=(active!=="all"&&row.dataset.status!==active)||!row.dataset.search.includes(query));
}}
document.querySelectorAll("[data-filter]").forEach(button=>button.addEventListener("click",()=>{{
  active=button.dataset.filter;
  document.querySelectorAll("[data-filter]").forEach(item=>item.classList.toggle("active",item===button));
  applyFilter();
}}));
document.querySelector("#search")?.addEventListener("input",applyFilter);
</script>
</body>
</html>
"""


def write_report(path: str | Path, content: str) -> None:
    destination = Path(path)
    try:
        destination.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot write report {destination}: {exc}") from exc


def available_output_path(path: str | Path) -> Path:
    destination = Path(path)
    if not destination.exists():
        return destination
    for suffix in range(1, 100):
        candidate = destination.with_name(f"{destination.name}-{suffix:02d}")
        if not candidate.exists():
            return candidate
    raise ValueError(f"cannot allocate non-destructive output name for {destination}")
