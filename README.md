# pqc-scanner

Python 3.14 libraries and CLI tools for discovering post-quantum-capable key
establishment in SSH, TLS, QUIC, and mail, plus DNSSEC signing and initial
IKEv2 negotiation. The toolkit includes live probes, concurrent target lists,
offline PCAP/PCAPNG analysis, scan aggregation, and HTML, CSV, JSON, and XML
reporting.

The scanner distinguishes advertised, selected, completed, and passively
observed or inferred evidence. A PQC key exchange does not establish that
certificate authentication, signatures, or other cryptographic dependencies
are post-quantum, and the scanner does not certify policy compliance.

Start with [Choosing a tool](#choosing-a-tool) to find the right command for
a quick probe, a completed handshake, a full audit, offline analysis, or
report generation.

## Documentation

The full documentation includes installation, CLI/library usage, architecture
diagrams, protocol evidence rules, passive analysis, report interpretation, the
1–5 readiness model, authorization guidance, and Mermaid diagrams:

- [Documentation home](docs/index.md)
- [Architecture](docs/architecture.md)
- [CLI guide](docs/cli.md)
- [Protocol coverage and sequence diagrams](docs/protocols.md)
- [External scanning and evidence](docs/external.md)
- [Reports and scoring](docs/reports.md)
- [Limitations](docs/limitations.md)
- [Contributor and agent guidance](AGENTS.md)

### Install documentation tooling

Use the project-local environment:

```bash
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[docs]'
```

For code and documentation development together:

```bash
python -m pip install -e '.[dev,docs,external]'
```

### Serve documentation

Start MkDocs' local development server:

```bash
mkdocs serve
```

Open <http://127.0.0.1:8000/>. The server watches `docs/`, `mkdocs.yml`, and
`README.md` and rebuilds pages after changes. To bind another interface or port:

```bash
mkdocs serve --dev-addr 127.0.0.1:8001
```

### Build static documentation

Build a validated production-style site:

```bash
mkdocs build --strict
```

The generated HTML is written to `site/`, which is intentionally ignored by
Git. Run the build from the repository root.

> Serve `site/` over HTTP or browse through `mkdocs serve`. Opening
> `site/index.html` with `file://` can make directory-style links open a
> folder-selection dialog because MkDocs uses directory URLs by default.

To validate generated Mermaid rendering without the MkDocs live server, inspect
the HTML in an HTTP-served `site/` directory:

```bash
python -m http.server 8000 --bind 127.0.0.1 --directory site
```

Then open <http://127.0.0.1:8000/>.

### Clean generated documentation

```bash
rm -rf site
```

## Requirements and installation

Install Python 3.14 and use a project-local virtual environment:

```bash
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

The base package has no third-party runtime dependencies. TCP TLS, mail TLS,
SSH advertisements, capture analysis, and reports are available with the base
install. For QUIC, completed SSH exchange, DNSSEC, and IKEv2, install the
optional backends:

```bash
python -m pip install '.[external]'
```

For development:

```bash
python -m pip install -e '.[dev,docs,external]'
ruff format --check src tests scripts
ruff check src tests scripts
mypy src
python -m unittest discover -s tests -v
mkdocs build --strict
```

### Build the Python package

Build a wheel without installing build artifacts into the system Python:

```bash
python -m pip wheel --no-deps --wheel-dir dist .
```

The wheel is written under `dist/`, while temporary packaging output uses
`build/`; both are generated and ignored. Remove generated output with:

```bash
rm -rf build dist site
```

<!-- --8<-- [start:cli-reference] -->
## CLI reference

### Choosing a tool

`pqc-scanner` exposes 11 active scan commands and one offline capture analyzer.
There is **no run-all command**. Run the scans you need against their
protocol-specific targets, then combine the active results with `create-report`.
`tls-external-audit` runs the full TCP TLS audit, not the other protocols.

| How to use the toolkit | What it provides |
|---|---|
| `pqc-scanner` or `pqcscan` | The same CLI, with subcommands for active probes, offline captures, and report generation. Use either name in any CLI example. |
| `pqcdump` | Standalone capture entry point, equivalent to `pqc-scanner dump`; it sends no network traffic. |
| `import pqc_scanner` | Python APIs for running individual scans or analyzing captures and getting typed results in your own program. |
| `python scripts/live_tls_smoke.py` | Opt-in repository script for repeating TLS checks over a target list. `--full-audit` selects the combined audit; use the main CLI for per-address control. |

| What you want to learn or do | Command |
|---|---|
| Which TLS 1.3 groups a peer responds to, without completing the handshake | `tls-scan` |
| What a single TLS 1.3 handshake actually negotiates | `tls-handshake` |
| Which TLS versions and cipher offers work on this backend, and which certificates are presented | `tls-audit` |
| **The broadest TCP TLS check**, combining PQC group probes with the TLS inventory and readiness report | `tls-external-audit`; add `--all-addresses` only when every resolved address is in scope |
| What SSH advertises, or what a pre-login exchange actually negotiates | `ssh-scan` for KEX, `ssh-audit` for all advertised categories, or `ssh-handshake` to complete the exchange |
| What QUIC and HTTP/3 negotiate | `quic-audit` |
| Whether SMTP, IMAP, or POP3 can establish TLS | `mail-audit`; `smtp-starttls-audit` is an alias |
| Which signing algorithms a DNS zone publishes | `dnssec-audit` |
| Which transforms a VPN peer selects in initial IKEv2 negotiation | `ikev2-audit` |
| What SSH or TLS negotiation evidence is in a packet capture | `dump`; `analyze-capture` and `pqcdump` are equivalent |
| Combine saved active scans without probing again | `create-report`; this is a report generator, not a scanner |

`-h` / `--help` shows help for an entry point or subcommand. `--version`
prints the installed version on `pqc-scanner` and `pqcscan`; `pqcdump` has
no version flag.

```bash
pqc-scanner --version
pqcscan tls-scan --help
pqcdump -h
```

Replace example hosts, zones, and resolver addresses with systems you are
authorized to test. Prefer conservative concurrency and check the scope
before enabling all-address scanning. Every completed CLI scan, including
offline capture analysis, writes both JSON and HTML under `reports/` in the
working directory. The CLI creates it automatically. Bare filenames go in
`reports/`; explicit paths must stay inside that directory, without symlink
redirection. The directory is ignored by Git. Review scan results and captures
before sharing: they can contain private hostnames, addresses, certificates,
and traffic.

### Options shared by active scans

| Option | Meaning |
|---|---|
| `-t`, `--target HOST[:PORT]` | Specify one target; repeat to scan several. For DNSSEC use a zone name without a port. Use `[address]:port` for IPv6 literals with a port. |
| `-T`, `--target-list FILE` | Read one target per line; blank lines and lines starting with `#` after whitespace are ignored. Use exactly one of `--target` and `--target-list`. |
| `--num-threads N` | Maximum concurrent targets (positive integer, default `8`), not the number of probes per target. |
| `--timeout SECONDS` | Finite positive timeout (default `5`) per operation, handshake, or DNS query, depending on protocol; not a whole-batch deadline. |
| `-o`, `--output FILE` | Name the raw scan JSON and its same-stem HTML companion (for example `-o reports/ssh.json`). Replaces both if present. If omitted, the CLI creates a timestamped pair and prints its paths. |
| `--all-addresses` | Record a result per resolved IPv4/IPv6 address, retaining the hostname for SNI where applicable. Without it, endpoint scans stop at the first result without an error, or report the combined failures. Not supported for DNSSEC. |

An active scan exits `0` if at least one result has no error, `1` if all
results are errors, or `2` for usage, configuration, or handled I/O errors.
Exit `0` does not mean PQC was observed. A scan that produces results with
errors still writes the reports, including when every result is an error.

### TLS and SSH scans

| Command | Default port | Evidence |
|---|---:|---|
| `tls-scan` | TCP 443 | Probes TLS 1.3 named groups independently; distinguishes a HelloRetryRequest from a ServerHello group selection. Does not complete a handshake. |
| `tls-audit` | TCP 443 | Attempts TLS 1.0 through 1.3 where the local backend permits, inventories accepted cipher offers and presented certificates; no separate named-group probes or readiness score. |
| `tls-external-audit` | TCP 443 | Combines named-group probes, including classical context, with the TLS 1.0–1.3 inventory, same-address completed-handshake evidence, and a readiness report. Can make hundreds of connections per address. |
| `tls-handshake` | TCP 443 | Completes one TLS 1.3 handshake with the default group offer; records the final group, signature scheme, cipher, ALPN, and presented certificates from that connection when available. |
| `ssh-scan` | TCP 22 | Classifies the server's advertised KEX algorithms, retaining unknown names. |
| `ssh-audit` | TCP 22 | Inventories all ten server SSH KEXINIT name lists. |
| `ssh-handshake` | TCP 22 | Completes server key exchange and verifies the exchange signature against the presented host key; records the negotiated KEX, signature scheme, and fingerprint. No user-authentication request. Requires `[external]`. |

```bash
pqc-scanner tls-scan -t tls.example:443 --only-hybrid-algos -o reports/tls-kex.json
pqc-scanner tls-scan -T authorized-tls-targets.txt --test-nonpqc-algos
pqc-scanner tls-audit -t tls.example -o reports/tls-inventory.json
pqc-scanner tls-external-audit -t tls.example --timeout 5 --num-threads 2 -o reports/tls-external.json
pqc-scanner tls-handshake -t tls.example --all-addresses -o reports/tls-handshake.json
pqcscan ssh-scan -t ssh.example:22 -t ssh-alt.example -o reports/ssh-kex.json
pqc-scanner ssh-audit -t ssh.example -o reports/ssh-inventory.json
pqc-scanner ssh-handshake -t ssh.example -o reports/ssh-handshake.json
```

For the broadest TCP TLS inventory, use the combined audit. The example below
keeps IPv4 and IPv6 results separate and uses one target worker. It is not a
test of every regional edge, nor does it complete a separate handshake for
every PQC group.

```bash
pqc-scanner tls-external-audit -t tls.example:443 --all-addresses \
  --num-threads 1 --timeout 5 -o reports/tls-full.json
```

`tls-scan` defaults to X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024,
MLKEM512, MLKEM768, and MLKEM1024. It has two additional options:

| Option | Meaning |
|---|---|
| `--only-hybrid-algos` | Exclude pure ML-KEM groups from the PQC probes. |
| `--test-nonpqc-algos` | Also probe X25519, secp256r1, and secp384r1 for classical context. Can be combined with `--only-hybrid-algos`. |

The TLS backend determines which algorithms can be offered or pinned. OpenSSL
3.5+ can negotiate hybrid ML-KEM with a supporting endpoint. Certificate and
host-key inventory does not validate trust or endpoint identity.

### QUIC, mail, DNSSEC, and IKEv2

| Command | Default port | Evidence |
|---|---:|---|
| `quic-audit` | UDP 443 | Negotiates QUIC offering `h3` and records version and TLS evidence; sends no HTTP request. |
| `mail-audit` / `smtp-starttls-audit` | Mode-specific TCP | Observes STARTTLS advertisement and upgrade where applicable, and attempts TLS 1.2 and 1.3. No login or mail delivery. |
| `dnssec-audit` | Resolver port 53 | Reads DNSKEY, DS, and available RRSIG metadata via a recursive resolver. Does not validate the chain or treat an empty answer as proof that a zone is unsigned. |
| `ikev2-audit` | UDP 500 | Observes initial `IKE_SA_INIT` transform selection, including an ML-KEM ADDKE proposal. No additional key exchange, `IKE_AUTH`, or Child-SA. An explicit port `4500` uses the Non-ESP marker. |

QUIC, DNSSEC, and IKEv2 require `[external]`. DNSSEC accepts
`--resolver IP` to override the system recursive resolver and
`--resolver-port PORT` (default `53`); a non-default port requires `--resolver`.
Mail requires the explicit host, not a zone or automatic MX discovery.
`smtp-starttls-audit` is an alias of `mail-audit` and accepts the same
`--mode` values:

| `--mode` | Default port |
|---|---:|
| `smtp-starttls` (default) | 25 (use explicit `:587` for submission) |
| `smtp-tls` | 465 |
| `imap-starttls` | 143 |
| `imap-tls` | 993 |
| `pop3-starttls` | 110 |
| `pop3-tls` | 995 |

```bash
pqc-scanner quic-audit -t tls.example -o reports/quic.json
pqc-scanner smtp-starttls-audit -t mx.example -o reports/mx.json
pqc-scanner mail-audit --mode smtp-starttls -t submission.example:587 -o reports/submission.json
pqc-scanner mail-audit --mode smtp-tls -t submission.example -o reports/smtp-tls.json
pqc-scanner mail-audit --mode imap-starttls -t imap.example -o reports/imap-starttls.json
pqc-scanner mail-audit --mode imap-tls -t imap.example -o reports/imap-tls.json
pqc-scanner mail-audit --mode pop3-starttls -t pop.example -o reports/pop3-starttls.json
pqc-scanner mail-audit --mode pop3-tls -t pop.example -o reports/pop3-tls.json
pqc-scanner dnssec-audit -t example.com -o reports/dnssec.json
pqc-scanner dnssec-audit -t example.com --resolver 192.0.2.53 --resolver-port 5353
pqc-scanner ikev2-audit -t vpn.example -o reports/ikev2.json
pqc-scanner ikev2-audit -t vpn.example:4500
```

### Capture analysis

Use `dump` (alias `analyze-capture`) or the standalone `pqcdump` command.

```bash
pqc-scanner dump traffic.pcapng reports/capture.html
pqc-scanner analyze-capture traffic.pcap reports/sample.html --max-packets 100000
pqcdump traffic.pcapng reports/capture.html --overwrite
pqcdump traffic.pcap
```

| Argument or option | Meaning |
|---|---|
| `CAPTURE` | Required positional path to a PCAP or PCAPNG file. Analysis is offline. |
| `OUTPUT` | Optional positional HTML output path under `reports/`, default `reports/results.html`. JSON uses the same stem. There is no `-o` flag. |
| `--max-packets N` | Stop after reading this many packets (positive integer); default unlimited. |
| `--overwrite` | Replace the existing pair. Otherwise, if either file exists, add a shared numbered suffix before the extensions (`results-01.html` and `results-01.json`, through `-99`). |

The analyzer reassembles IPv4/IPv6 TCP for supported Ethernet, VLAN, Linux
cooked (SLL/SLL2), loopback, and raw-IP captures. A parsed TLS ServerHello
key share indicates selection, and a two-sided SSH KEXINIT allows an
inference from client preference. Neither proves a completed handshake.

### Reports

Run the relevant active scans first, then pass their raw JSON files to
`create-report`. One invocation can combine TLS, SSH, QUIC, mail, DNSSEC,
and IKEv2 into a single HTML report and companion JSON file. It does not
send network traffic or run any of the scans again.

```bash
pqc-scanner create-report -i reports/tls-external.json -o reports/readiness.html
pqc-scanner create-report \
  -i reports/tls-external.json reports/ssh-kex.json reports/quic.json \
     reports/mx.json reports/dnssec.json reports/ikev2.json \
  -o reports/combined.html
pqc-scanner create-report -i reports/tls-external.json -o reports/tls-summary.csv --format csv
pqc-scanner create-report -i reports/tls-external.json -o reports/tls-summary.json --format json
pqc-scanner create-report -i reports/ssh-kex.json -o reports/ssh-summary.xml --format xml
```

| Option | Meaning |
|---|---|
| `-i`, `--input FILE [FILE ...]` | Required raw active-scan JSON files. Inputs may be anywhere, must match the installed scanner version, and cannot be overwritten by the output. Capture JSON is standalone, not an aggregation input. |
| `-o`, `--output FILE` | Name the primary report inside `reports/`. Existing output files are replaced; use a different stem from any input. |
| `--format {html,csv,json,xml}` | Primary format, default `html`, not inferred from the filename. HTML and aggregate JSON are always produced; selecting `csv` or `xml` adds that format. |

A single combined TLS scan with inventory uses the HTML readiness scorecard.
TLS inventory and handshake inputs alone are unscored. Reports built from
multiple scans preserve protocol-specific findings but do not show a combined
readiness score. Keep the dedicated TLS report if you need the 1–5 score.
Offline capture analysis produces a separate HTML/JSON pair and cannot be
merged into the active-scan report.

HTML leads with summary metrics and concise findings. Expand **Technical
evidence** or **General guidance** at the bottom for more detail. JSON includes
structured findings alongside the underlying evidence; CSV has one row per
result.

### Opt-in live TLS smoke runner

Run from the repository root with the package installed. Results from the
curated public target list can vary by time, network, and address.

```bash
python scripts/live_tls_smoke.py \
  authorized-live-targets.txt \
  --output reports/live-tls-results.json \
  --html-output reports/live-tls-report.html
```

| Argument or option | Meaning |
|---|---|
| `targets` | Required positional target-list path. Review and explicitly authorize every listed endpoint; the runner intentionally has no public target-list default. |
| `--output FILE` | Raw JSON destination under `reports/`, default `reports/live-tls-results.json`. Replaces an existing file. |
| `--html-output FILE` | HTML scorecard destination under `reports/`, default `reports/live-tls-report.html`. Replaces an existing file. |
| `--timeout SECONDS` | Timeout per operation, default `6`. |
| `--workers N` | Concurrent targets, default `4`. |
| `--full-audit` | Run the combined TLS external audit instead of PQC and classical named-group probes alone. |
| `-h`, `--help` | Show runner help. |

The default smoke scorecard has only named-group evidence. Use `--full-audit`
for TLS version, cipher, certificate, and completed-handshake evidence.
Neither mode is a compliance, origin-server, or application assessment.
<!-- --8<-- [end:cli-reference] -->

## Readiness scoring

The [1–5 TLS readiness model](docs/scoring.md) ranks evidence for migration
prioritization. Confirmed deprecated TLS or a weak cipher takes precedence
(level 1). Level 2 requires classical-only evidence without an inconclusive
PQC probe. PQC KEX without conclusive authentication evidence scores 3;
classical authentication evidence alongside PQC KEX scores 4. Level 5
requires a completed pure-PQC exchange, PQC server handshake signature, and
linked PQC certificate evidence on the scored address, with no detected
legacy exposure. Indeterminate endpoints are excluded from the average.

Finding titles, expert comments, and general protocol guidance are packaged in
`src/pqc_scanner/data/protocol_guidance.json`. General guidance is scoped to
the protocols in the report and is not a finding or an instruction to change
configuration.

## Library usage

```python
from pathlib import Path

from pqc_scanner import capture, scan_ssh, scan_tls

ssh = scan_ssh(["ssh.example"], timeout=3, workers=4)
tls = scan_tls(
    ["tls.example:443"],
    hybrids_only=True,
    test_classical=False,
)
passive = capture(Path("traffic.pcapng"), max_packets=100_000)
```

`Scan` and `CaptureReport` objects expose typed results and `to_dict()` for
serialization. See the [Python library guide](docs/library.md) for all scan
functions. Lower-level `pqc_scanner.ssh.parse_kexinit`,
`pqc_scanner.tls.build_client_hello`, and `pqc_scanner.capture.decode_tcp_packet`
are available for integrations and testing.

## Migration and interpretation

This project uses the requested migration sources as policy context, not as a
built-in universal compliance verdict:

- [NIST IR 8547 (final)](https://csrc.nist.gov/pubs/ir/8547/final) provides
  transition and deprecation context for quantum-vulnerable public-key
  cryptography and supersedes the
  [initial public draft](https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf).
- The [EU coordinated implementation roadmap](https://digital-strategy.ec.europa.eu/en/library/recommendation-coordinated-implementation-roadmap-transition-post-quantum-cryptography)
  calls for national strategies and prioritised migration, with higher-risk
  use cases targeted first.
- The [UK NCSC PQC migration roadmap](https://www.ncsc.gov.uk/news/pqc-migration-roadmap-unveiled)
  identifies 2028 discovery/planning, 2031 priority-migration, and 2035
  completion milestones as migration guidance.
- The [IETF PQC engineers draft](https://www.ietf.org/archive/id/draft-ietf-pquip-pqc-engineers-12.html)
  explains harvest-now/decrypt-later risk, authentication lifetime, hybrid
  deployment, implementation-size, and KEM-API engineering concerns. Draft
  content is informational and not a final wire-protocol specification.

Registry membership means an identifier can be recognised, not that the
algorithm is standardised, approved for every deployment, or implemented
securely. Pure, hybrid, experimental, and unknown evidence remain separate.
Roadmap deadlines must be interpreted for the relevant jurisdiction, system
risk, data lifetime, and policy owner.

## Limitations

- A group-only TLS probe and SSH KEXINIT do not complete a handshake. The
  separate handshake commands do not validate certificate trust or host identity.
- Encrypted TLS 1.3, missing packets, unsupported capture link types,
  fragmentation, and mid-stream capture starts can make passive conclusions
  incomplete. Parse warnings are retained in `CaptureReport`.
- Authenticated VPN/Child-SA, application-level KEM APIs, signing workflows,
  and stateful-key management require separate authorized evidence.

## TODO

These are future ideas, not current scanner capabilities. Start with stronger
evidence before expanding coverage.

- [ ] **Controlled handshakes.** Complete TLS 1.3 handshakes with selected
  key-exchange groups and server signature offers where the backend permits.
  Extend the approach to QUIC and SSH. Distinguish an unavailable local
  capability from a peer declining a valid offer.
- [ ] **Opt-in trust checks.** Validate TLS chains and hostnames against an
  explicit trust store, SSH keys against known hosts, and DNSSEC chains
  locally. Report trust separately from PQC capability.
- [ ] **Scan budgets.** Add per-endpoint rate limits, a whole-scan deadline,
  and clear indicators for results that are partial or were not attempted.
- [ ] **Baseline comparisons.** Compare saved results by protocol, host,
  port, and resolved address. Show changes in algorithm, certificate, or
  host-key evidence, without treating failed probes as regressions.
- [ ] **Broader offline analysis.** Start with observable QUIC Initial
  metadata and IKEv2 proposals. Add bounded IP-fragment reassembly and report
  when encryption or missing packets prevent a conclusion.
- [ ] **More explicit TLS upgrade adapters.** Consider LDAP and XMPP STARTTLS
  when users need them. Keep these probes unauthenticated and validate them
  with local peers first.

Keep credentialed assessments and internal cryptographic inventories
separate from the unauthenticated scanner.
