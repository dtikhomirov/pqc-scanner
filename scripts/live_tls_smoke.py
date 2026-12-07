#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from pqc_scanner.report_files import report_path, write_cli_report
from pqc_scanner.reports import render_tls_exposure_report, scan_report_payload
from pqc_scanner.scanner import scan_external_tls, scan_tls
from pqc_scanner.targets import read_target_list


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the real-network PQC TLS smoke target matrix."
    )
    parser.add_argument(
        "targets",
        help="explicit target-list path; review and authorize every listed endpoint",
    )
    parser.add_argument(
        "--output",
        default="reports/live-tls-results.json",
        help="JSON file under reports/ (default: %(default)s)",
    )
    parser.add_argument(
        "--html-output",
        default="reports/live-tls-report.html",
        help="HTML file under reports/ (default: %(default)s)",
    )
    parser.add_argument(
        "--timeout", type=float, default=6.0, help="timeout per operation (default: %(default)s)"
    )
    parser.add_argument(
        "--workers", type=int, default=4, help="concurrent targets (default: %(default)s)"
    )
    parser.add_argument(
        "--full-audit",
        action="store_true",
        help="add TLS version/cipher inventory and completed-handshake evidence",
    )
    args = parser.parse_args()

    try:
        output = report_path(args.output)
        html_output = report_path(args.html_output)
        if len({output, html_output, Path(args.targets).resolve()}) != 3:
            raise ValueError("the JSON, HTML, and target-list paths must be different")
    except ValueError as exc:
        parser.error(str(exc))

    targets = read_target_list(args.targets)
    if not targets:
        parser.error("the target list contains no scan targets")
    if args.full_audit:
        scan = scan_external_tls(targets, timeout=args.timeout, workers=args.workers)
    else:
        scan = scan_tls(
            targets,
            timeout=args.timeout,
            workers=args.workers,
            test_classical=True,
        )
    payload = scan_report_payload(scan)
    payload["test_context"] = {
        "kind": "live-network-smoke-test",
        "target_file": str(Path(args.targets)),
        "generated_at": datetime.now(UTC).isoformat(),
        "interpretation": (
            "PQC fields indicate endpoint group capability. They do not prove that "
            "every handshake or certificate authentication uses post-quantum cryptography."
        ),
    }
    try:
        html_report = render_tls_exposure_report(
            scan, generated_at=payload["test_context"]["generated_at"]
        )
        write_cli_report(output, json.dumps(payload, indent=2, sort_keys=True) + "\n")
        write_cli_report(html_output, html_report)
    except ValueError as exc:
        parser.error(str(exc))

    print("target\taddress\tpqc\thybrid\tpure\tclassical\terror")
    for result in scan.results:
        print(
            "\t".join(
                (
                    result.target,
                    result.resolved_address or "",
                    str(result.pqc).lower(),
                    ",".join(item.name for item in result.hybrid_algorithms),
                    ",".join(item.name for item in result.pure_pqc_algorithms),
                    ",".join(item.name for item in result.non_pqc_algorithms),
                    result.error or "",
                )
            )
        )
    print(f"\nJSON: {output.relative_to(Path.cwd())}")
    print(f"HTML: {html_output.relative_to(Path.cwd())}")
    return 1 if not scan.results or all(result.error for result in scan.results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
