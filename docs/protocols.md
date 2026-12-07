# Protocol coverage

The scanner deliberately separates protocol capabilities. A positive result in
one protocol or cryptographic layer does not imply readiness in another.
The sequence diagrams below show a successful or representative interaction
and where each scanner stops. They are not exhaustive protocol traces.

## Coverage matrix

| Protocol or layer | Externally testable | Scanner mode | Main evidence |
|---|---:|---|---|
| TLS 1.3 KEX groups | Yes | `tls-scan` / `tls-external-audit` | ServerHello or HRR named-group response |
| Completed TLS 1.3 negotiation | Yes, backend-limited | `tls-handshake` / `tls-external-audit` | Final ServerHello group, CertificateVerify and linked presented chain |
| TLS 1.0–1.3 versions | Yes | `tls-audit` | Completed pinned handshake |
| TLS cipher suites | Yes, backend-limited | `tls-audit` | Selected cipher for a controlled offer |
| TLS certificates | Yes, presentation-limited | `tls-audit` | Presented chain and parsed metadata |
| SSH KEX and algorithms | Yes | `ssh-scan` / `ssh-audit` | SSH banner and `SSH_MSG_KEXINIT` |
| SSH host public key and signature | Yes, backend-limited | `ssh-handshake` | Verified KEX signature and host-key fingerprint, without identity validation |
| SSH authentication | Not attempted | No | Requires later negotiation/authentication |
| PCAP/PCAPNG SSH/TLS | With an authorized capture | `dump` | Observed or inferred wire behavior |
| QUIC / HTTP/3 negotiation | Yes | `quic-audit` | QUIC version and TLS 1.3 negotiation with `h3` ALPN |
| Mail TLS | Yes | `mail-audit` | SMTP, IMAP and POP3 TLS upgrade or implicit TLS |
| DNSSEC | Yes | `dnssec-audit` | Recursively observed DNSKEY, DS, RRSIG; no validation |
| IKEv2/IPsec | Initial negotiation only | `ikev2-audit` | `IKE_SA_INIT` selected transforms and notifications |
| VPN applications | Usually requires authorization/credentials | Not implemented | Vendor-specific protocol/policy |

## TLS 1.3 probe

The raw KEX probe opens a fresh connection for each configured group. It offers
one group and an empty key-share vector to elicit a `HelloRetryRequest` or other
server response.

```mermaid
sequenceDiagram
    participant Scanner
    participant Endpoint

    loop each named group
        Scanner->>Endpoint: ClientHello<br/>one supported_group<br/>empty key_share<br/>TLS 1.3 signature/cipher offers
        alt Group requested in valid HRR
            Endpoint-->>Scanner: HelloRetryRequest + key_share
            Scanner->>Scanner: Record probed capability
        else Group selected in ServerHello
            Endpoint-->>Scanner: ServerHello + supported_versions + key_share
            Scanner->>Scanner: Validate selected group
        else Alert, timeout, malformed response
            Endpoint-->>Scanner: Alert or no usable response
            Scanner->>Scanner: Record the alert or inconclusive result
        end
        Note over Scanner,Endpoint: Stop after the response, without completing the handshake
    end
```

Tested PQC groups:

| Name | Code point | Construction |
|---|---:|---|
| X25519MLKEM768 | 4588 | Hybrid X25519 + ML-KEM-768 |
| SecP256r1MLKEM768 | 4587 | Hybrid P-256 + ML-KEM-768 |
| SecP384r1MLKEM1024 | 4589 | Hybrid P-384 + ML-KEM-1024 |
| MLKEM512 | 512 | Pure ML-KEM-512 |
| MLKEM768 | 513 | Pure ML-KEM-768 |
| MLKEM1024 | 514 | Pure ML-KEM-1024 |

!!! note
    Registry membership and a probe response do not imply universal standards
    approval or secure deployment. Underlying ML-KEM standardization and a
    specific TLS hybrid wire construction are separate statements.

## Completed TLS handshake and version audit

`tls-handshake` completes a fresh TLS 1.3 connection using the backend's
default group offer. The trace below shows a certificate-authenticated
handshake without a retry or client certificate request.

```mermaid
sequenceDiagram
    participant Scanner
    participant Server as TLS server

    Scanner->>Server: Open TCP connection
    Scanner->>Server: ClientHello with TLS 1.3, SNI, groups and key shares
    Server-->>Scanner: ServerHello with final group and cipher
    Server-->>Scanner: EncryptedExtensions, including ALPN when selected
    Server-->>Scanner: Certificate, CertificateVerify, Finished
    Scanner->>Server: Finished
    Scanner->>Scanner: Record negotiated parameters and linked certificate fingerprints
    Note over Scanner,Server: No application request or certificate trust validation
```

`tls-audit` runs separate connections with a pinned version, rather than
trying an older version only if a newer one fails. `tls-external-audit`
combines this inventory with the separate group probes above.

```mermaid
flowchart TD
    Start([Target]) --> Versions{For each TLS version}
    Versions --> V10[TLS 1.0]
    Versions --> V11[TLS 1.1]
    Versions --> V12[TLS 1.2]
    Versions --> V13[TLS 1.3]

    V10 --> Suites1[Each locally available compatible suite]
    V11 --> Suites1
    V12 --> Suites1
    V13 --> Suites13[Each suite, or backend default if pinning unavailable]

    Suites1 --> HS[Complete TLS handshake with pinned offer]
    Suites13 --> HS
    HS --> Accepted{Handshake completed?}
    Accepted -->|Yes| Record[Record selected version, cipher, ALPN, certificates]
    Accepted -->|No| Error[Record explicit backend/network/TLS error]
    Record --> Aggregate[Deduplicate accepted versions, ciphers, certificates]
    Error --> Aggregate
```

Python and OpenSSL determine local suite coverage. The resulting JSON records
that backend limitation rather than claiming global protocol absence. A peer's
`protocol_version` alert rejects the offered version on that connection.
A local failure to build the offer, a timeout, or an untested version does
not show that the peer refused it. SSL 2.0 and 3.0 are not tested.

## SSH advertisement and key exchange

```mermaid
sequenceDiagram
    participant Scanner
    participant Server as SSH server

    Scanner->>Server: Open TCP connection
    Server-->>Scanner: SSH identification banner
    Scanner->>Server: SSH 2.0 identification
    Server-->>Scanner: SSH_MSG_KEXINIT with advertised algorithm lists
    alt ssh-scan or ssh-audit
        Scanner->>Scanner: Classify KEX or inventory all ten lists
        Note over Scanner,Server: Stop at the server advertisement
    else ssh-handshake
        Scanner->>Server: Client SSH_MSG_KEXINIT
        Scanner->>Server: Client key exchange message
        Server-->>Scanner: Key exchange reply with host key and signature
        Scanner->>Scanner: Verify signature against the presented host key
        Scanner->>Server: SSH_MSG_NEWKEYS
        Note over Scanner,Server: Record pre-login key exchange, without a user-authentication request
    end
```

The completed exchange is representative: the selected KEX determines the
specific key exchange messages, and the two KEXINIT messages may cross in
flight. `ext-info-*` and `kex-strict-*` are protocol indicators rather than
cryptographic algorithm success. Verifying a signature under the presented
key does not validate the host's identity. SSH 1.x is not probed.

## QUIC and HTTP/3 negotiation

```mermaid
sequenceDiagram
    participant Scanner
    participant Server as QUIC server

    Scanner->>Server: UDP QUIC Initial with TLS 1.3 ClientHello and h3 ALPN offer
    opt Server requires address validation
        Server-->>Scanner: QUIC Retry
        Scanner->>Server: New Initial with the retry token
    end
    Server-->>Scanner: Initial with TLS ServerHello
    Server-->>Scanner: Handshake packets with TLS extensions, certificates and Finished
    Scanner->>Server: Handshake packet with TLS Finished
    Scanner->>Scanner: Record QUIC version, selected ALPN and TLS evidence
    Note over Scanner,Server: No HTTP request
```

`quic-audit` uses the backend's default version and group offers. It records
the version that negotiated, not a complete list of accepted QUIC versions.
Its result is separate from TCP TLS, even on the same host and port number.

## Mail TLS

`mail-audit` runs separate attempts for TLS 1.3 and 1.2 in the selected mode.
Each STARTTLS attempt checks the service's capability advertisement before
sending the upgrade command. Implicit TLS starts with a TLS handshake
instead of a cleartext mail greeting.

| Selected service | Capability command | Upgrade command |
|---|---|---|
| SMTP | `EHLO` | `STARTTLS` |
| IMAP | `CAPABILITY` | `STARTTLS` |
| POP3 | `CAPA` | `STLS` |

```mermaid
sequenceDiagram
    participant Scanner
    participant Server as Mail server

    loop Fresh connection per attempted TLS version
        Scanner->>Server: Open TCP connection to selected mail port
        alt Explicit TLS upgrade
            Server-->>Scanner: Cleartext greeting
            Scanner->>Server: Capability command for the selected service
            Server-->>Scanner: Capability list
            opt Upgrade advertised
                Scanner->>Server: STARTTLS or STLS
                Server-->>Scanner: Upgrade accepted or refused
            end
        else Implicit TLS
            Note over Scanner,Server: Skip the cleartext exchange
        end
        alt Implicit TLS or accepted upgrade
            Scanner->>Server: ClientHello pinned to the attempted TLS version
            Server-->>Scanner: TLS handshake response or failure
            Scanner->>Scanner: Record the TLS outcome separately from the upgrade
        else No usable upgrade
            Scanner->>Scanner: Record advertisement or upgrade failure
        end
    end
    Note over Scanner,Server: No login or message delivery
```

The scanner stops trying versions when a valid capability response lacks
the upgrade advertisement. Acceptance of an upgrade command is not proof
that the TLS handshake succeeded. Versions older than TLS 1.2 are not tested.

## DNSSEC record queries

DNSSEC is a set of DNS queries here, not a connection handshake or a chain
validation procedure.

```mermaid
sequenceDiagram
    participant Scanner
    participant Resolver as Recursive DNS resolver

    loop DNSKEY, DS, RRSIG, and SOA
        Scanner->>Resolver: Query the zone with DNSSEC OK (DO)
        alt DNS reply
            Resolver-->>Scanner: Answer or no data, with resolver flags
            Scanner->>Scanner: Record status, AD flag and available DNSSEC records
        else No usable answer
            Scanner->>Scanner: Record query error
        end
    end
    Note over Scanner,Resolver: No independent DNSSEC chain validation
```

The SOA query can return covering signatures even when a direct RRSIG query
does not. Answers may come from the resolver's cache. An empty answer is not
proof that the zone is unsigned, and AD is the resolver's assertion.

## IKEv2 initial negotiation

```mermaid
sequenceDiagram
    participant Scanner
    participant Gateway as IKEv2 gateway

    loop Separate ADDKE and classical baseline attempts
        Scanner->>Gateway: UDP IKE_SA_INIT with ECP256 and the selected proposal
        alt Proposal selected
            Gateway-->>Scanner: IKE_SA_INIT response with selected transforms
            Scanner->>Scanner: Record classical or ADDKE selection
        else Notification only
            Gateway-->>Scanner: IKEv2 notification
            Scanner->>Scanner: Record notification without a follow-up exchange
        else Timeout or invalid response
            Scanner->>Scanner: Record inconclusive attempt
        end
    end
    Note over Scanner,Gateway: Stop before IKE_INTERMEDIATE, IKE_AUTH, and Child-SA
```

One proposal includes an ML-KEM additional key exchange (ADDKE) transform;
the other is the ECP256 baseline. On UDP/4500 the scanner uses the Non-ESP
marker. ADDKE selection does not mean the extra exchange completed or a
VPN tunnel exists. IKEv1 is not probed.

See [External scanning](external.md) for mode defaults, example commands,
and what each backend can establish.

## Authentication is a separate migration path

```mermaid
flowchart LR
    Session[TLS session] --> KEX[Key establishment]
    Session --> Auth[Certificate authentication]
    Session --> Symmetric[Record protection]

    KEX --> KEXClassical[Classical ECDH / DH]
    KEX --> KEXHybrid[Hybrid ML-KEM]
    KEX --> KEXPure[Pure ML-KEM]

    Auth --> AuthClassical[RSA / ECDSA / EdDSA]
    Auth --> AuthPQC[ML-DSA / SLH-DSA]

    Symmetric --> AEAD[AES-GCM / ChaCha20-Poly1305]

    KEXHybrid --> Note[Can reduce future confidentiality exposure]
    AuthClassical --> Note2[Does not become PQC authentication]
```

