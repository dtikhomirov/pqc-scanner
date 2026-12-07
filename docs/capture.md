# Passive capture analysis

The passive analyzer reads PCAP and PCAPNG files without sending traffic. It
decodes link-layer frames, IPv4/IPv6 packets, TCP segments, SSH KEXINIT, and TLS
handshake evidence.

The analyzer is not a participant in the connection. For comparison with the
messages it can observe, see the [TLS probe](protocols.md#tls-13-probe) and
[SSH exchange](protocols.md#ssh-advertisement-and-key-exchange) diagrams.

The CLI writes a JSON/HTML pair under `reports/`. The HTML leads with session
and completeness counts; expand **Technical evidence** to see diagnostic
warnings, parse errors, and per-session negotiation details. Capture JSON is
standalone and is not an input to `create-report`.

## Pipeline

```mermaid
flowchart LR
    File[PCAP / PCAPNG] --> Format{Capture format}
    Format --> Pcap[PCAP packet records]
    Format --> Pcapng[PCAPNG interfaces and blocks]
    Pcap --> Link[Ethernet / SLL / SLL2 / loopback / raw IP]
    Pcapng --> Link
    Link --> IP[IPv4 / IPv6 and extensions]
    IP --> TCP[TCP endpoint, sequence, flags, payload]
    TCP --> Flow[Bidirectional flow]
    Flow --> Reassembly[Sequence-aware reassembly]
    Reassembly --> Detect{Protocol}
    Detect -->|SSH| SSH[Parse KEXINIT lists]
    Detect -->|TLS| TLS[Parse ClientHello / ServerHello / HRR]
    SSH --> Session[CaptureSession]
    TLS --> Session
```

## Reassembly semantics

- Segments are ordered by sequence number and timestamp.
- Exact retransmissions and overlapping bytes are collapsed.
- A known sequence gap stops parsing rather than joining non-contiguous bytes.
- Missing, truncated, or unsupported packets become warnings or parse errors.
- A midstream capture may identify protocol traffic but remains incomplete.

```mermaid
flowchart TD
    Segments[Observed segments] --> Order[Order and deduplicate]
    Order --> Gap{Sequence gap?}
    Gap -->|No| Contiguous[Contiguous run]
    Gap -->|Yes| Boundary[End current run; mark incomplete]
    Contiguous --> Frames[Parse protocol frames]
    Boundary --> Frames
    Frames --> Evidence[Observed or inferred evidence]
```

## TLS capture conclusions

The analyzer separates:

- ClientHello offered groups;
- server HelloRetryRequest group requests;
- normal ServerHello selected key shares.

An HRR does not prove a completed TLS connection. A normal selected group is
stronger evidence, but encrypted application traffic and certificate
validation still require separate handling.

## SSH capture conclusions

For two-sided KEXINIT, the inferred SSH KEX is the first client-preferred name
also offered by the server. This is negotiation evidence, not proof that the
later KEX packet or authenticated session completed.

## Supported capture formats

| Area | Support |
|---|---|
| PCAP byte order | Little-endian and big-endian |
| PCAP timestamps | Microsecond and nanosecond encodings |
| PCAPNG | Interface, simple packet, packet, and enhanced packet blocks |
| Link types | Ethernet/VLAN, Linux SLL/SLL2, loopback, raw IP |
| Networks | IPv4, IPv6 extension headers |
| Fragmented IP | Reported as incomplete; not reassembled |

