# Unauthenticated external scanning

Scan only endpoints and addresses you are authorized to test. These commands
do not use account credentials, deliver mail, make HTTP requests, or establish
a VPN tunnel. They still generate network traffic, which can be logged by
the target.

See the [CLI guide](cli.md) for examples for each command and mail mode,
the [protocol sequence diagrams](protocols.md) for what each scanner sends
and observes, and [Getting started](getting-started.md) for optional backend
installation.

Use `--timeout` and `--num-threads` to limit operations and concurrent target
workers. By default an endpoint command stops at the first successful
resolved address. `--all-addresses` retains successes and failures for each
resolved address, without sweeping a subnet or discovering additional hostnames.
A hostname can resolve to private addresses: confirm scope before scanning.
IPv6 literals with ports use `[address]:port`.

## How to read evidence

```mermaid
flowchart LR
    Peer[Scoped endpoint or DNS zone] --> Attempt[Protocol-specific observation]
    Attempt --> Offer[Advertised or requested capability]
    Attempt --> Select[Selected transform or observed DNS record]
    Attempt --> Complete[Completed handshake from the client perspective]
    Attempt --> Unknown[No conclusive evidence]
    Complete --> Link[Link group, server signature and certificate or host key]
    Link --> Limits[Trust, client coverage and production policy are separate]
```

| Surface | Externally observable | Not established by this scan |
|---|---|---|
| TCP TLS | Final TLS 1.3 group and CertificateVerify scheme when backend telemetry is available; leaf/chain fingerprints on that connection. | Trust, that every client uses PQC, or that a group not negotiated by the default client is unsupported. |
| QUIC | Negotiated QUIC version, `h3` ALPN, TLS group/cipher/signature, and certificates. The aioquic default offer includes `X25519MLKEM768`. | TCP/443 behavior, HTTP application behavior, or support for other ALPNs/groups not tested. |
| Mail | STARTTLS advertisement and whether the server confirmed the upgrade; two separate attempts pin TLS 1.3 and 1.2. Implicit modes test TLS on the selected port without authenticating or confirming the application greeting. | Mail delivery, relay rules, authentication policy, or support for versions older than TLS 1.2. |
| SSH | A library completes client key derivation and verifies the exchange signature against the presented key. Reports retain the negotiated KEX, signature scheme, and public-key fingerprint. | Host-key trust, user authentication methods or policy, or every KEX the server supports. |
| DNSSEC | DNSKEY, delegation DS, and available RRSIG metadata from the configured recursive resolver, including classical, known PQC, and unknown identifiers. | Local chain validation, rollout coverage across resolvers, or an end-to-end DNS transport assessment. |
| IKEv2 | Two bounded `IKE_SA_INIT` profiles on UDP (ECP256 and ECP256 with proposed ML-KEM ADDKE). Port 4500 uses the Non-ESP marker. | Completion of extra KEX, PPK use, identity, VPN establishment, or Child-SA policy. Cookie/alternate-KE notifications are reported without follow-up. |

`dnssec-audit` takes zone names, not `HOST:PORT`. It uses the system resolver
unless `--resolver IP` is specified; a non-default `--resolver-port` requires
an explicit resolver. Queries set the DNSSEC OK bit. The reported AD bit is
the resolver's assertion, not independent validation by the scanner.

The scanner does not load SSH client configuration, private identities, or an
SSH agent for `ssh-handshake`. In minimal containers, AsyncSSH requires a local
username to initialize; set `LOGNAME` or `USER` if unset and the account has no
passwd entry. The scanner stops before sending any login username or request.

## Scoring and backend limits

The **combined TCP TLS audit** uses the [1–5 readiness model](scoring.md).
Other external audit results expose their evidence without applying the TLS
score to unrelated protocols. A level 5 requires pure PQC key establishment
and a PQC server signature witnessed together in a completed handshake with
linked PQC certificate metadata. Missing telemetry is not a negative result.

`tls-handshake`, mail TLS, and the TLS inventory use the Python runtime's
OpenSSL. The default TLS offer may be classical on older OpenSSL versions;
the Python binding does not guarantee per-group PQC pinning. Where group or
signature telemetry is unavailable, inspect the reported warnings. No TLS
trust store or SSH known-hosts validation is applied for this inventory.

Keep raw output in the ignored `reports/` directory; it may contain private
addresses and certificate or host-key metadata.

Protocol references: [QUIC TLS (RFC 9001)](https://www.rfc-editor.org/rfc/rfc9001),
[SMTP STARTTLS (RFC 3207)](https://www.rfc-editor.org/rfc/rfc3207),
[mail submission and access TLS (RFC 8314)](https://www.rfc-editor.org/rfc/rfc8314),
[SSH transport (RFC 4253)](https://www.rfc-editor.org/rfc/rfc4253),
[DNSSEC records (RFC 4034)](https://www.rfc-editor.org/rfc/rfc4034), and
[IKEv2 multiple key exchanges (RFC 9370)](https://www.rfc-editor.org/rfc/rfc9370).
