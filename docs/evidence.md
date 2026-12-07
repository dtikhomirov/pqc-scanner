# Evidence and interpretation

Every result must be interpreted according to its evidence stage.

## Evidence stages

```mermaid
stateDiagram-v2
    [*] --> Advertised: SSH KEXINIT
    [*] --> Probed: Controlled TLS group request
    Probed --> Requested: Parsed matching HelloRetryRequest
    Probed --> Selected: Parsed matching final ServerHello group
    Advertised --> Inferred: Client/server preference intersection
    Selected --> Completed: Full handshake completed
    Completed --> Validated: Certificate or chain policy checked

    Probed --> Inconclusive: timeout or malformed alert
    Advertised --> Inconclusive: truncated or midstream data
    Inferred --> Incomplete: not proof of handshake completion
```

| Stage | Meaning | What it does not prove |
|---|---|---|
| Advertised | Peer included an identifier in a pre-encryption list | Negotiation or completion |
| Probed | A controlled request received valid protocol evidence | Ordinary client preference |
| Requested | A TLS HelloRetryRequest asked for a group | Completion or final negotiated group |
| Inferred | A deterministic rule identified likely common selection | Completed exchange |
| Selected | Peer selected a group/cipher under the controlled offer | Authentication or application use |
| Completed | The client finished TLS/QUIC negotiation or verified SSH KEX | Trust policy, other client offers, or application behavior |
| Observed | A DNS record or initial protocol notification was returned | Validation or completed key exchange |
| Validated | An explicit validation policy passed | Universal compliance |

## Positive and negative evidence

```mermaid
flowchart TD
    A[Probe result] --> B{Valid positive signal?}
    B -->|Yes| C[Supported under these conditions]
    B -->|No| D{Complete negative signal?}
    D -->|TLS alert or rejected controlled offer| E[Not accepted under this offer]
    D -->|Timeout, malformed, local backend gap| F[Indeterminate]
    D -->|No scan evidence| F

    C --> G[Retain offer, address, SNI, timestamp, backend]
    E --> G
    F --> G
```

Do not rewrite `Indeterminate` as `Unsupported`. A middlebox, CDN policy,
backend limitation, rate limit, DNS split horizon, or transient network failure
can prevent a valid test.

Raw TLS scans retain per-offer `group_probes` and numeric alerts. Completed
TLS and QUIC observations retain a final group, CertificateVerify scheme and
certificate fingerprints when the backend exposes them. These identify linked
evidence from one connection, not proof of certificate trust.

## Address and virtual-host context

Results are scoped to a resolved address and SNI hostname. A DNS name can:

- resolve differently by location or resolver;
- map to multiple addresses with different configurations;
- route to CDN edges, origin proxies, or private split-horizon addresses;
- select different TLS configuration by SNI or ALPN.

For critical decisions, scan representative addresses, regions, and client
profiles rather than relying on one result.

## Unknown values

Unknown SSH identifiers, TLS code points, and certificate OIDs are retained for
diagnosis. Unknown does not mean classical, insecure, or PQC. It means the
versioned registry cannot classify that exact identifier.

