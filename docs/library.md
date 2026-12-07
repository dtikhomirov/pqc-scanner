# Python library

The public API mirrors the CLI and is suitable for integrations, automation,
and policy engines.

## High-level scans

```python
from pathlib import Path

from pqc_scanner import (
    MailMode,
    audit_dnssec,
    audit_ikev2,
    audit_mail,
    audit_quic,
    audit_ssh,
    audit_tls,
    capture,
    complete_ssh_handshake,
    complete_tls_handshake,
    scan_external_tls,
    scan_ssh,
    scan_tls,
)

ssh = scan_ssh(["ssh.example:22"], timeout=3, workers=4)
tls = scan_tls(["tls.example:443"], hybrids_only=True, test_classical=True)
external = scan_external_tls(["tls.example"], timeout=5, workers=2, all_addresses=True)
ssh_inventory = audit_ssh(["ssh.example"], timeout=3)
tls_inventory = audit_tls(["tls.example"], timeout=5)
complete_tls = complete_tls_handshake(["tls.example"])
quic = audit_quic(["www.example"])
mail = audit_mail(["mx.example"], mode=MailMode.SMTP_STARTTLS)
ssh_key_exchange = complete_ssh_handshake(["ssh.example"])
dnssec = audit_dnssec(["example.com"])
ike = audit_ikev2(["vpn.example:500"])
packets = capture(Path("traffic.pcapng"), max_packets=100_000)
```

Install `[external]` for QUIC, completed SSH exchange, DNSSEC, and IKEv2.
`all_addresses=True` keeps distinct results for each resolved endpoint
address. It does not apply to DNS zone queries. See [External scanning](external.md)
for constraints and evidence semantics.

## Result serialization

All main results are typed dataclasses with a `to_dict()` method where
appropriate:

```python
scan = scan_external_tls(["example.com"], timeout=5)
payload = scan.to_dict()

for result in scan.results:
    print(result.target, result.pqc, result.error)
    if result.inventory:
        print(result.inventory["observations"])
        print(result.inventory["certificates"])
```

## Lower-level adapters

```python
from pqc_scanner.capture import decode_tcp_packet
from pqc_scanner.ssh import parse_kexinit, parse_kexinit_inventory
from pqc_scanner.tls import build_client_hello, read_server_response
from pqc_scanner.tls_audit import parse_certificate
```

These APIs are useful for controlled fixtures and specialized integrations.
They return explicit parse/scan exceptions instead of silently substituting
default values.

## Library lifecycle

```mermaid
flowchart TD
    Inputs[Targets / capture path] --> Public[Public scan function]
    Public --> Parse[Target and option validation]
    Parse --> Internal[Protocol adapter]
    Internal --> Model[Typed model]
    Model --> Serialize[to_dict]
    Model --> Assess[assess_tls_exposure]
    Serialize --> Integration[Your automation]
    Assess --> UI[Your policy/reporting layer]
```

## Error handling

| Exception | Use |
|---|---|
| `TargetError` | Invalid or unresolvable target |
| `ScanError` | Network or protocol operation failure |
| `CaptureError` | Unsupported or malformed capture |
| `PQCScannerError` | Base project exception |
| `ValueError` | Invalid scanner/report option or schema |

Scan results also retain per-endpoint `error` strings so one failed target does
not discard successful peers in the same batch.

