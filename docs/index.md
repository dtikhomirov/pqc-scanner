# pqc-scanner

`pqc-scanner` is a Python 3.14 library and command-line toolkit for discovering
post-quantum-capable key establishment and related cryptographic configuration
on authorized external endpoints.

It supports active probing, full external TLS inventory, passive PCAP/PCAPNG
analysis, structured output, and an executive HTML readiness report.

!!! warning "Evidence, not certification"
    A scan proves only what the tested endpoint presented to this scanner at a
    particular time, address, virtual host, and network location. It is not a
    compliance certification, proof of implementation security, or guarantee
    that an ordinary client selected post-quantum cryptography.

## What the scanner covers

```mermaid
flowchart LR
    U[User or automation] --> CLI[CLI entry points]
    U --> API[Python library]

    CLI --> T[Target parser and resolver]
    API --> T

    T --> SSH[SSH active scan]
    T --> TLS[TLS KEX scan]
    T --> AUDIT[Completed TLS and SSH]
    T --> Other[QUIC, mail, DNSSEC, IKEv2]
    T --> PCAP[PCAP / PCAPNG analysis]

    SSH --> M[Typed result models]
    TLS --> M
    AUDIT --> M
    Other --> M
    PCAP --> M

    M --> JSON[JSON]
    M --> HTML[Interactive HTML]
    M --> CSV[CSV]
    M --> XML[XML]
```

| Capability | Evidence | Current coverage |
|---|---|---|
| TLS 1.3 named groups | Active probe | ML-KEM hybrids, pure ML-KEM, selected classical groups |
| TLS versions and ciphers | Completed handshakes | TLS 1.0–1.3 using locally available OpenSSL suites |
| Certificates | Presented chain evidence | Signature, key type, size, curve, validity, SANs, fingerprints |
| SSH KEXINIT | Advertised server lists | All ten algorithm lists and KEX flags |
| Packet captures | Observed or inferred traffic | Ethernet, SLL, SLL2, loopback, raw IP, IPv4/IPv6 TCP |
| QUIC / HTTP/3 | Completed handshake | QUIC version and TLS evidence with h3 ALPN |
| Mail TLS | Advertisement and completed handshakes | SMTP, IMAP and POP3 TLS |
| DNSSEC | Public record observation | DNSKEY, DS, RRSIG metadata through a resolver |
| IKEv2 / IPsec | Initial selection | ECP256 and ML-KEM ADDKE proposals, without VPN authentication |

## Start here

=== "Fast scan"

    ```bash
    pqc-scanner tls-scan -t example.com:443 \
      --test-nonpqc-algos \
      -o tls-kex.json
    ```

=== "Full external audit"

    ```bash
    pqc-scanner tls-external-audit -t example.com:443 \
      --timeout 5 \
      -o tls-external.json
    ```

=== "HTML report"

    ```bash
    pqc-scanner create-report \
      -i tls-external.json \
      -o tls-report.html
    ```

The [getting started guide](getting-started.md) covers installation and first
scans. See the [CLI guide](cli.md) and [external scanning guide](external.md)
for command examples and protocol-specific evidence limits.

