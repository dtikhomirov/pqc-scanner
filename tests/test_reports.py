import json
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from pqc_scanner.cli import main
from pqc_scanner.findings import capture_findings, scan_findings
from pqc_scanner.guidance import load_protocol_guidance
from pqc_scanner.models import Algorithm, CaptureSession, Scan, ScanResult, ScanType, TLSGroupProbe
from pqc_scanner.reports import (
    ReportCollection,
    assess_tls_exposure,
    load_scans,
    render_scan_report,
    render_tls_exposure_report,
    scan_report_payload,
)


class ReportTests(unittest.TestCase):
    def test_failed_pqc_offer_does_not_score_classical_only(self) -> None:
        result = ScanResult(
            "tls.example",
            non_pqc_algorithms=[Algorithm("X25519", False)],
            group_probes=[
                TLSGroupProbe(Algorithm("X25519MLKEM768", True, True), "error", error="timeout")
            ],
        )
        self.assertIsNone(assess_tls_exposure(result).score)

    def test_scan_json_round_trip_and_formats_escape_content(self) -> None:
        scan = Scan(
            ScanType.TLS,
            [
                ScanResult(
                    "<script>:443",
                    pqc=True,
                    pure_pqc_algorithms=[Algorithm("MLKEM768", True)],
                )
            ],
        ).finish()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "scan.json"
            path.write_text(json.dumps(scan.to_dict()), encoding="utf-8")
            collection = load_scans([path])
        self.assertIn("&lt;script&gt;", render_scan_report(collection, "html"))
        self.assertIn("pqc_supported", render_scan_report(collection, "csv"))
        self.assertIn("<pqc-report", render_scan_report(collection, "xml"))
        self.assertEqual(json.loads(render_scan_report(collection, "json"))["tls_total_count"], 1)

    def test_csv_neutralizes_formula_cells_and_keeps_ssh_hybrids(self) -> None:
        scan = Scan(
            ScanType.SSH,
            [
                ScanResult(
                    "=1+1:22",
                    pqc=True,
                    hybrid_algorithms=[Algorithm("mlkem768x25519-sha256", True, True)],
                )
            ],
        ).finish()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "scan.json"
            path.write_text(json.dumps(scan.to_dict()), encoding="utf-8")
            collection = load_scans([path])
        csv_report = render_scan_report(collection, "csv")
        json_report = render_scan_report(collection, "json")
        self.assertIn("'=1+1", csv_report)
        self.assertIn("mlkem768x25519-sha256", json_report)

    def test_tls_exposure_report_scores_and_escapes_results(self) -> None:
        hybrid = Algorithm("X25519MLKEM768", True, True)
        classical = Algorithm("X25519", False)
        ready = ScanResult("<script>:443", pqc=True, hybrid_algorithms=[hybrid])
        exposed = ScanResult("classical.example:443", non_pqc_algorithms=[classical])
        failed = ScanResult("failed.example:443", error="probe <failed>")
        report = render_tls_exposure_report(Scan(ScanType.TLS, [ready, exposed, failed]))

        self.assertIn("&lt;script&gt;", report)
        self.assertIn("TLS Post-Quantum Readiness Report", report)
        self.assertIn('data-status="exposed"', report)
        self.assertIn('data-status="indeterminate"', report)
        self.assertNotIn("<script>:443", report)
        self.assertEqual(assess_tls_exposure(ready).score, 3)
        self.assertEqual(assess_tls_exposure(exposed).status, "exposed")
        self.assertEqual(assess_tls_exposure(failed).status, "indeterminate")
        with TemporaryDirectory() as directory:
            path = Path(directory) / "external.json"
            ready.inventory = {"observations": [], "certificates": []}
            path.write_text(
                json.dumps(Scan(ScanType.TLS, [ready]).finish().to_dict()),
                encoding="utf-8",
            )
            external = load_scans([path])
        self.assertIn("TLS Post-Quantum Readiness Report", render_scan_report(external, "html"))
        self.assertLess(
            report.index('<table id="endpoints">'),
            report.index("What this scanner can determine"),
        )

    def test_inventory_only_report_does_not_claim_pqc_score(self) -> None:
        inventory = {
            "observations": [
                {
                    "selected_version": "TLSv1.3",
                    "selected_cipher": "TLS_AES_256_GCM_SHA384",
                }
            ],
            "certificates": [],
            "warnings": [],
        }
        scan = Scan(
            ScanType.TLS,
            [ScanResult("inventory.example:443", inventory=inventory)],
        )
        report = render_scan_report_from_scan(scan)
        self.assertIn("does not calculate a PQC exposure score", report)
        self.assertNotIn("PQC capable", report)
        self.assertIn("What this scanner can determine", report)
        self.assertIn('id="protocol-tls13-kex"', report)
        self.assertNotIn('id="protocol-quic"', report)
        self.assertNotIn("Corrective-action priority", report)
        self.assertLess(report.index("Endpoint findings"), report.index("Technical evidence"))
        self.assertLess(report.index("Technical evidence"), report.index("General guidance"))

    def test_combined_report_with_no_supported_group_still_scores_legacy_tls(self) -> None:
        scan = Scan(
            ScanType.TLS,
            [
                ScanResult(
                    "legacy.example:443",
                    evidence="probed",
                    inventory={
                        "observations": [
                            {"selected_version": "TLSv1.1", "selected_cipher": "AES256-SHA"}
                        ]
                    },
                )
            ],
        )
        self.assertIn('data-status="critical"', render_scan_report_from_scan(scan))

    def test_protocol_guidance_is_version_controlled_and_complete(self) -> None:
        guidance = load_protocol_guidance()
        ids = {item["id"] for item in guidance["protocols"]}
        self.assertEqual(guidance["schema_version"], 2)
        self.assertEqual(
            ids,
            {
                "tls13-kex",
                "tls-versions-ciphers",
                "tls-authentication",
                "ssh",
                "pcap",
                "quic",
                "mail-tls",
                "dnssec",
                "ipsec-vpn",
            },
        )
        self.assertTrue(all(item["actions"] for item in guidance["protocols"]))

    def test_tls_findings_distinguish_probe_from_same_address_completion(self) -> None:
        group = Algorithm("X25519MLKEM768", True, True)
        result = ScanResult(
            "tls.example",
            resolved_address="192.0.2.1",
            group_probes=[TLSGroupProbe(group, "requested")],
            inventory={
                "address": "192.0.2.2",
                "observations": [
                    {
                        "evidence": "completed",
                        "group": {"name": group.name, "pqc": True, "hybrid": True},
                        "signature_scheme": 0x0403,
                    }
                ],
            },
        )
        self.assertEqual(
            [item.id for item in scan_findings(ScanType.TLS, result)], ["tls-group-probed"]
        )
        result.resolved_address = "192.0.2.2"
        findings = scan_report_payload(Scan(ScanType.TLS, [result]))["results"][0]["findings"]
        self.assertEqual(findings[0]["id"], "pqc-handshake-classical-signature")
        self.assertIn("0x0403", findings[0]["evidence"])
        self.assertIn("tls-group-probed", [finding["id"] for finding in findings])

    def test_transport_comparison_requires_same_peer_and_completed_groups(self) -> None:
        def result(group: str, pqc: bool, address: str) -> ScanResult:
            return ScanResult(
                "edge.example:443",
                resolved_address=address,
                inventory={
                    "address": address,
                    "observations": [
                        {
                            "evidence": "completed",
                            "group": {"name": group, "pqc": pqc},
                        }
                    ],
                },
            )

        tcp = result("X25519", False, "192.0.2.1")
        quic = result("X25519MLKEM768", True, "192.0.2.1")
        other = result("SecP256r1MLKEM768", True, "192.0.2.2")
        collection = ReportCollection(
            [Scan(ScanType.TLS, [tcp]), Scan(ScanType.QUIC, [quic, other])]
        )
        report = json.loads(render_scan_report(collection, "json"))
        (comparison,) = report["transport_findings"]
        self.assertIn("TCP TLS: X25519; QUIC: X25519MLKEM768", comparison["evidence"])
        self.assertNotIn("192.0.2.2", comparison["evidence"])
        html = render_scan_report(collection, "html")
        self.assertGreater(
            html.index("TCP TLS and QUIC comparison"), html.index("Technical evidence")
        )
        quic.inventory["observations"][0]["evidence"] = "selected"
        self.assertNotIn("transport_findings", json.loads(render_scan_report(collection, "json")))

    def test_mail_accepted_upgrade_with_failed_tls_is_not_rejection_or_completion(self) -> None:
        result = ScanResult(
            "mail.example",
            inventory={
                "upgrade_attempts": [
                    {
                        "advertised": True,
                        "accepted": True,
                        "error": "<failed>",
                        "version_offer": "TLS 1.3",
                    },
                ]
            },
            error="<failed>",
        )
        html = render_scan_report_from_scan(Scan(ScanType.MAIL, [result]))
        self.assertIn("STARTTLS accepted but TLS did not complete", html)
        self.assertNotIn("STARTTLS advertised but not accepted", html)
        self.assertIn("&lt;failed&gt;", html)
        self.assertNotIn("<failed>", html)

    def test_classical_ike_selection_does_not_hide_unanswered_pqc_offer(self) -> None:
        result = ScanResult(
            "vpn.example",
            evidence="selected",
            inventory={
                "attempts": [
                    {"profile": "ECP256 plus ML-KEM ADDKE", "error": "timeout"},
                    {"profile": "ECP256", "transforms": [{"type": 4, "id": 19}]},
                ]
            },
        )
        findings = scan_findings(ScanType.IKEV2, result)
        self.assertEqual(
            {item.id for item in findings}, {"ike-attempt-inconclusive", "ike-classical-selected"}
        )

    def test_dns_signature_time_check_distinguishes_expired_from_future(self) -> None:
        timestamp = 2**32 + 3
        result = ScanResult(
            "example.test",
            inventory={
                "records": [
                    {"type": "RRSIG", "key_tag": 1, "expiration": 2**32 - 1},
                    {"type": "RRSIG", "key_tag": 2, "expiration": 6},
                ]
            },
        )
        scan = Scan(ScanType.DNSSEC, [result], started_at=datetime.fromtimestamp(timestamp, UTC))
        findings = scan_report_payload(scan)["results"][0]["findings"]
        expired = next(item for item in findings if item["id"] == "dns-expired-signatures")
        self.assertEqual(expired["evidence"], "Key tags: 1")
        self.assertIn("not chain validation", expired["comment"])

    def test_capture_distinguishes_observed_tls_from_inferred_ssh(self) -> None:
        for protocol, finding in (
            (ScanType.TLS, "capture-selected"),
            (ScanType.SSH, "capture-inferred"),
        ):
            with self.subTest(protocol=protocol):
                session = CaptureSession(
                    "192.0.2.1",
                    50000,
                    "192.0.2.2",
                    443,
                    protocol,
                    selected_algorithm=Algorithm("test-group", None),
                    inference="description of the selection",
                )
                self.assertEqual(
                    {item.id for item in capture_findings(session)}, {finding, "capture-incomplete"}
                )

    def test_active_commands_write_pairs_even_with_no_successful_result(self) -> None:
        commands = {
            "tls-scan": ("scan_tls", ScanType.TLS),
            "tls-audit": ("audit_tls", ScanType.TLS),
            "tls-external-audit": ("scan_external_tls", ScanType.TLS),
            "tls-handshake": ("complete_tls_handshake", ScanType.TLS),
            "ssh-scan": ("scan_ssh", ScanType.SSH),
            "ssh-audit": ("audit_ssh", ScanType.SSH),
            "ssh-handshake": ("complete_ssh_handshake", ScanType.SSH),
            "quic-audit": ("audit_quic", ScanType.QUIC),
            "mail-audit": ("audit_mail", ScanType.MAIL),
            "smtp-starttls-audit": ("audit_mail", ScanType.MAIL),
            "dnssec-audit": ("audit_dnssec", ScanType.DNSSEC),
            "ikev2-audit": ("audit_ikev2", ScanType.IKEV2),
        }
        with (
            TemporaryDirectory() as directory,
            chdir(directory),
            redirect_stderr(StringIO()),
            redirect_stdout(StringIO()),
        ):
            for command, (function, protocol) in commands.items():
                with self.subTest(command=command):
                    scan = Scan(protocol, [ScanResult("example.test", error="timeout")]).finish()
                    with patch(f"pqc_scanner.cli.{function}", return_value=scan):
                        self.assertEqual(main([command, "-t", "example.test"]), 1)
                    (json_path,) = Path("reports").glob(f"{command}-[0-9]*.json")
                    payload = json.loads(json_path.read_text())
                    self.assertEqual(
                        payload["results"][0]["findings"][0]["id"], "probe-inconclusive"
                    )
                    self.assertIn("Probe inconclusive", json_path.with_suffix(".html").read_text())

    def test_cli_rejects_output_escape_and_input_collisions_before_writing(self) -> None:
        with (
            TemporaryDirectory() as directory,
            chdir(directory),
            redirect_stderr(StringIO()),
            redirect_stdout(StringIO()),
        ):
            outside = Path.cwd() / "outside.json"
            outside.write_text("unchanged", encoding="utf-8")
            Path("reports").mkdir()
            (Path("reports") / "linked.html").symlink_to(outside)
            with patch("pqc_scanner.cli.scan_ssh") as scan:
                for bad in (
                    str(outside),
                    "../outside.json",
                    "reports/../outside.json",
                    "linked.json",
                ):
                    self.assertEqual(main(["ssh-scan", "-t", "example.test", "-o", bad]), 2)
                scan.assert_not_called()
            self.assertEqual(outside.read_text(), "unchanged")
            source = Path("reports") / "input.json"
            source.write_text(json.dumps(Scan(ScanType.SSH, []).finish().to_dict()))
            self.assertEqual(main(["create-report", "-i", str(source), "-o", "input.html"]), 2)
            self.assertFalse(source.with_suffix(".html").exists())
            self.assertEqual(
                main(["create-report", "-i", str(source), "-o", "combined.csv", "--format", "csv"]),
                0,
            )
            for kind in ("csv", "html", "json"):
                self.assertTrue((Path("reports") / f"combined.{kind}").is_file())


def render_scan_report_from_scan(scan: Scan) -> str:
    return render_scan_report(ReportCollection([scan]), "html")


if __name__ == "__main__":
    unittest.main()
