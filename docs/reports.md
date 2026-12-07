# Reports and readiness

The scanner supports machine-readable and human-readable outputs. Choose the
format based on the audience and downstream workflow.

Every active CLI scan and offline capture analysis writes JSON and HTML to
`reports/` in the working directory. The CLI creates that directory and
rejects output paths outside it. JSON preserves underlying evidence and
includes finding IDs, titles, short expert comments, and supporting evidence.

## Combining scans into one report

There is no run-all scan command. Run the [relevant scans](cli.md#choosing-a-tool)
against their protocol-specific targets, then [pass their raw JSON
files](cli.md#reports) to `create-report`. It can combine every active protocol
into one HTML/JSON pair without probing again. CSV or XML can be added as an
extra output. Use raw scan JSON as input, not a previously aggregated JSON
report. Offline PCAP/PCAPNG output remains separate and cannot be merged.

Aggregated reports retain protocol-specific findings but do not assign a
cross-protocol readiness score. Keep the dedicated TLS readiness report if
you need the 1–5 TLS score.

## Output formats

| Format | Best for |
|---|---|
| HTML | Security, engineering, architecture, and executive review |
| JSON | APIs, pipelines, policy engines, baselining |
| CSV | Spreadsheet filtering and ticket generation |
| XML | Legacy integrations |

## HTML report structure

```mermaid
flowchart TB
    Header[Report metadata] --> Metrics[Summary cards]
    Metrics --> Results[Short endpoint or session findings]
    Results --> Evidence[Expandable technical evidence and expert comments]
    Evidence --> Guidance[Expandable general guidance for scanned protocols]
```

Scan results intentionally appear before detailed explanations. Findings
distinguish what was advertised, requested, selected, completed, inferred,
or left inconclusive. Keep **Technical evidence** collapsed for an executive
view, or expand it to see all findings and inspect the underlying inventory.
**General guidance** is not a finding and is scoped to the report's protocols.
Combined reports also flag differing TCP TLS and QUIC groups when completed
handshakes were observed for the same host, address, and port. Different
client offers or scan timing can explain the difference.

## TCP TLS readiness report

`tls-external-audit` combines TLS group probes and TLS inventory for each
endpoint. It does not run SSH, QUIC, mail, DNSSEC, or IKEv2. Its dedicated HTML
report shows each endpoint, resolved address, readiness score, status, and a
short evidence-based comment. In **Technical evidence**, look for:

- PQC hybrid and pure capability;
- classical fallback groups;
- negotiated TLS versions and ciphers;
- presented certificate algorithm evidence;
- probe and backend warnings.

## Readiness score

See the complete [scoring model](scoring.md). The short interpretation is:

| Score | Meaning |
|---:|---|
| 1 | Critical legacy or weak exposure |
| 2 | Classical-only KEX |
| 3 | PQC KEX, authentication readiness unknown |
| 4 | PQC KEX, classical authentication remains |
| 5 | Completed pure PQC KEX and PQC handshake signature with linked PQC certificate metadata |

Indeterminate probes are not assigned a number.

## Report safety

- HTML escapes endpoint, certificate, protocol, and error text.
- CSV protects cells that begin with spreadsheet formula characters.
- JSON preserves unknown algorithm metadata.
- Existing `pqcdump` pairs are not overwritten unless requested.
- Aggregation refuses to overwrite an input with the primary or companion
  report.
- Scan versions are checked before report aggregation.

## Version-controlled guidance

General protocol descriptions and finding titles and comments live in:

`src/pqc_scanner/data/protocol_guidance.json`

The file is packaged as part of the Python wheel and rendered automatically in
HTML reports. Update the schema with care and keep user-generated evidence
separate from shared guidance.

