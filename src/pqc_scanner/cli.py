from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn

from . import (
    MailMode,
    __version__,
    audit_dnssec,
    audit_ikev2,
    audit_mail,
    audit_quic,
    audit_ssh,
    audit_tls,
    complete_ssh_handshake,
    complete_tls_handshake,
    scan_external_tls,
    scan_ssh,
    scan_tls,
)
from .errors import PQCScannerError
from .models import Scan
from .report_files import report_paths, write_cli_report
from .reports import (
    ReportCollection,
    capture_report_payload,
    load_scans,
    render_capture_report,
    render_scan_report,
    scan_report_payload,
)
from .scanner import capture


def build_parser(*, prog: str = "pqc-scanner") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description=(
            "Inventory post-quantum evidence in TLS, SSH, QUIC, mail, DNSSEC, and IKEv2; "
            "analyze packet captures and generate reports."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    ssh = commands.add_parser("ssh-scan", help="actively probe SSH key-exchange offers")
    _add_active_arguments(ssh, 22)
    tls = commands.add_parser("tls-scan", help="actively probe TLS 1.3 named groups")
    _add_active_arguments(tls, 443)
    tls.add_argument(
        "--only-hybrid-algos",
        action="store_true",
        help="limit PQC group probes to hybrids",
    )
    tls.add_argument(
        "--test-nonpqc-algos",
        action="store_true",
        help="also probe the classical X25519 and NIST curve groups",
    )
    tls_audit_parser = commands.add_parser(
        "tls-audit", help="inventory TLS versions, cipher selections, and certificate metadata"
    )
    _add_active_arguments(tls_audit_parser, 443)
    ssh_audit_parser = commands.add_parser(
        "ssh-audit", help="inventory all SSH KEXINIT algorithm categories"
    )
    _add_active_arguments(ssh_audit_parser, 22)
    external_tls = commands.add_parser(
        "tls-external-audit",
        help="combine TLS group probes, version/cipher inventory, and handshake evidence",
    )
    _add_active_arguments(external_tls, 443)
    for name, function, port, description in (
        ("tls-handshake", complete_tls_handshake, 443, "complete a TLS 1.3 handshake"),
        ("ssh-handshake", complete_ssh_handshake, 22, "verify SSH server KEX without login"),
        ("quic-audit", audit_quic, 443, "negotiate QUIC with HTTP/3 ALPN"),
        ("ikev2-audit", audit_ikev2, 500, "probe initial IKEv2 transforms without IKE_AUTH"),
    ):
        active = commands.add_parser(name, help=description)
        _add_active_arguments(active, port)
        active.set_defaults(endpoint_probe=function)
    mail = commands.add_parser(
        "mail-audit",
        aliases=["smtp-starttls-audit"],
        help="audit SMTP, IMAP, and POP3 TLS without login",
    )
    _add_active_arguments(
        mail, 25, target_help="mail server HOST[:PORT]; repeatable; default port depends on mode"
    )
    mail.add_argument(
        "--mode",
        choices=list(MailMode),
        type=MailMode,
        default=MailMode.SMTP_STARTTLS,
        help="mail protocol and TLS mode (default: smtp-starttls on port 25)",
    )
    dnssec = commands.add_parser("dnssec-audit", help="inventory public DNSSEC signing records")
    _add_active_arguments(
        dnssec, 53, target_help="DNS zone name; repeatable", address_options=False
    )
    dnssec.add_argument("--resolver", metavar="IP", help="recursive resolver (default: system DNS)")
    dnssec.add_argument(
        "--resolver-port",
        type=int,
        default=53,
        metavar="PORT",
        help="resolver port (default: 53; custom ports require --resolver)",
    )
    report = commands.add_parser("create-report", help="merge scan JSON files into a report")
    report.add_argument(
        "-i", "--input", nargs="+", required=True, metavar="FILE", help="raw scan JSON files"
    )
    report.add_argument(
        "-o", "--output", required=True, metavar="FILE", help="primary destination under reports/"
    )
    report.add_argument(
        "--format",
        choices=("html", "csv", "json", "xml"),
        default="html",
        dest="report_format",
        help="report format, regardless of filename extension (default: html)",
    )
    packet_dump = commands.add_parser(
        "dump",
        aliases=["analyze-capture"],
        help="analyze PCAP or PCAPNG for SSH/TLS key establishment",
    )
    _add_capture_arguments(packet_dump)
    return parser


def _add_active_arguments(
    parser: argparse.ArgumentParser,
    port: int,
    *,
    target_help: str | None = None,
    address_options: bool = True,
) -> None:
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument(
        "-t",
        "--target",
        action="append",
        default=[],
        help=target_help or f"target HOST[:PORT] (default port {port}); repeatable",
    )
    targets.add_argument(
        "-T",
        "--target-list",
        metavar="FILE",
        help="one target per line; ignores blank lines and # comments",
    )
    parser.add_argument(
        "--num-threads",
        type=int,
        default=8,
        metavar="N",
        help="maximum concurrent targets (default: 8)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        metavar="SECONDS",
        help="timeout in seconds per operation, handshake, or DNS query (default: 5)",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="name JSON and HTML reports under reports/ (default: timestamped, non-overwriting)",
    )
    if address_options:
        parser.add_argument(
            "--all-addresses",
            action="store_true",
            help="probe all resolved IPv4/IPv6 addresses, retaining a row per address",
        )


def _add_capture_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("capture", metavar="CAPTURE", help="input PCAP or PCAPNG file")
    parser.add_argument(
        "capture_output",
        nargs="?",
        default="results.html",
        metavar="OUTPUT",
        help="HTML destination under reports/, paired with JSON (default: reports/results.html)",
    )
    parser.add_argument(
        "--max-packets", type=int, metavar="N", help="maximum packets to read (default: unlimited)"
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="replace the existing report pair instead of allocating a numbered name",
    )


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        if args.command == "create-report":
            paths = report_paths(args.output, args.report_format)
            _protect_inputs(paths, args.input)
            report = load_scans(args.input)
            primary = args.report_format
            contents = {
                "html": render_scan_report(report, "html"),
                "json": render_scan_report(report, "json"),
            }
            if primary not in contents:
                contents[primary] = render_scan_report(report, primary)
            _write_reports(paths, contents)
            return 0
        if args.command in ("dump", "analyze-capture"):
            return _capture_dump(args)
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        paths = report_paths(
            args.output or f"{args.command}-{timestamp}.json",
            "json",
            overwrite=args.output is not None,
        )
        if args.target_list:
            _protect_inputs(paths, [args.target_list])
        return _run_active_command(args, paths)
    except (PQCScannerError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _run_active_command(args: argparse.Namespace, paths: dict[str, Path]) -> int:
    def finish(scan: Scan) -> int:
        return _active_scan(paths, scan, overwrite=args.output is not None)

    options = {
        "target_list": args.target_list,
        "timeout": args.timeout,
        "workers": args.num_threads,
    }
    if args.command == "dnssec-audit":
        return finish(
            audit_dnssec(
                args.target,
                resolver_address=args.resolver,
                resolver_port=args.resolver_port,
                **options,
            )
        )
    if args.command in ("mail-audit", "smtp-starttls-audit"):
        return finish(
            audit_mail(args.target, mode=args.mode, all_addresses=args.all_addresses, **options)
        )
    if args.command == "tls-scan":
        return finish(
            scan_tls(
                args.target,
                hybrids_only=args.only_hybrid_algos,
                test_classical=args.test_nonpqc_algos,
                all_addresses=args.all_addresses,
                **options,
            )
        )
    probe = {
        "ssh-scan": scan_ssh,
        "tls-audit": audit_tls,
        "ssh-audit": audit_ssh,
        "tls-external-audit": scan_external_tls,
    }.get(args.command, getattr(args, "endpoint_probe", None))
    if probe is None:
        raise AssertionError(f"unhandled command {args.command}")
    return finish(probe(args.target, all_addresses=args.all_addresses, **options))


def _active_scan(paths: dict[str, Path], scan: Scan, *, overwrite: bool) -> int:
    _write_reports(
        paths,
        {
            "json": _json_text(scan_report_payload(scan)),
            "html": render_scan_report(ReportCollection([scan]), "html"),
        },
        overwrite=overwrite,
    )
    for result in scan.results:
        state = "PQC observed" if result.pqc else "PQC not observed"
        address = result.resolved_address or ""
        if result.error:
            print(f"{result.target}\t{address}\tERROR\t{result.error}")
            continue
        if result.inventory:
            if "observations" in result.inventory:
                selected = sum(
                    item.get("selected_cipher") is not None
                    for item in result.inventory["observations"]
                )
                versions = ", ".join(
                    sorted(
                        {
                            item["selected_version"]
                            for item in result.inventory["observations"]
                            if item.get("selected_version")
                        }
                    )
                )
                print(
                    f"{result.target}\t{result.protocol or 'TLS'}\t{address}\t"
                    f"{versions or 'none'}\t{selected} accepted offers\t{state}"
                )
                continue
            if "kex" in result.inventory:
                inventory = result.inventory
                print(
                    f"{result.target}\tSSH AUDIT\t{address}\t"
                    f"KEX={len(inventory.get('kex', ()))}, "
                    f"host-key={len(inventory.get('host_key', ()))}, "
                    f"ciphers={len(inventory.get('encryption_client_to_server', ()))}"
                )
                continue
        names = ", ".join(item.name for item in result.algorithms) or "none detected"
        print(f"{result.target}\t{state}\t{address}\t{result.evidence or 'no evidence'}\t{names}")
    return 1 if all(result.error for result in scan.results) else 0


def _json_text(payload: dict[str, object]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _write_reports(
    paths: dict[str, Path], contents: dict[str, str], *, overwrite: bool = True
) -> None:
    for kind, path in paths.items():
        write_cli_report(path, contents[kind], overwrite=overwrite)
    print(
        "Wrote " + ", ".join(str(path.relative_to(Path.cwd())) for path in paths.values()),
        file=sys.stderr,
    )


def _protect_inputs(paths: dict[str, Path], inputs: Sequence[str]) -> None:
    if set(paths.values()).intersection(Path(path).resolve() for path in inputs):
        raise ValueError("report output would overwrite an input; choose a different name")


def _capture_dump(args: argparse.Namespace) -> int:
    if args.max_packets is not None and args.max_packets < 1:
        raise ValueError("--max-packets must be at least 1")
    paths = report_paths(args.capture_output, "html", overwrite=args.overwrite)
    _protect_inputs(paths, [args.capture])
    report = capture(args.capture, max_packets=args.max_packets)
    _write_reports(
        paths,
        {
            "html": render_capture_report(report),
            "json": _json_text(capture_report_payload(report)),
        },
        overwrite=args.overwrite,
    )
    print(
        f"{report.packets} packets, {len(report.sessions)} sessions",
        file=sys.stderr,
    )
    return 0


def pqcscan_main(argv: Sequence[str] | None = None) -> int:
    return main(argv)


def pqcdump_main(argv: Sequence[str] | None = None) -> NoReturn:
    parser = argparse.ArgumentParser(
        prog="pqcdump",
        description="Analyze PCAP/PCAPNG traffic for SSH and TLS PQC key establishment.",
    )
    _add_capture_arguments(parser)
    args = parser.parse_args(argv)
    try:
        status = _capture_dump(args)
    except (PQCScannerError, ValueError) as exc:
        parser.error(str(exc))
    raise SystemExit(status)


if __name__ == "__main__":
    raise SystemExit(main())
