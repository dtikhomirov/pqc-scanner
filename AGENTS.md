# Working on pqc-scanner

This repository provides a Python 3.14 library and CLI for unauthenticated
external cryptographic inventory and offline packet analysis. Report what the
scanner observed, not whether an organization is secure or compliant.

## Environment and validation

- Verify `python --version` before running checks. Work in a repository-local
  `.venv`; never install packages into the system Python.
- The base package has no third-party runtime dependencies. Keep optional
  backend imports lazy so base installs can still import the package and
  display CLI help without `[external]`.
- Use `python -m pip install -e '.[dev,docs,external]'` in the local environment
  for development. Run the smallest relevant test during iteration. For
  cross-cutting changes, run the full checks from the repository root:

  ```bash
  ruff format --check src tests scripts
  ruff check src tests scripts
  mypy src
  python -m unittest discover -s tests -v
  mkdocs build --strict
  git diff --check
  ```

- Use local peers or synthetic fixtures for protocol tests. Public smoke
  scans are opt-in, not CI tests. Base-only test runs may skip cases requiring
  optional backends; do not report those cases as having passed.

## Where changes belong

- Keep the public library API in `src/pqc_scanner/__init__.py` and the CLI
  wrapper in `src/pqc_scanner/cli.py`. Reuse `targets.py` and
  `endpoint_scan.py` for target parsing, resolution, concurrency, and
  per-address results. `--num-threads` limits concurrent targets;
  `--timeout` is not a batch deadline.
- Keep protocol probing, algorithm classification (`registry.py`), result
  models (`models.py`), and interpretation (`reports.py`) separate. If
  evidence changes, check the raw JSON round trip and affected report formats.
  Preserve unknown identifiers, explicit failures, and output escaping.
- Keep finding rules in `findings.py` and expert wording in the guidance
  catalog. Keep raw evidence and scoped reference text in collapsed HTML
  appendices. Route CLI report output through `report_files.py` so all report
  pairs stay inside `reports/`.
- `README.md` is the canonical CLI reference. Edit its marked `cli-reference`
  section rather than duplicating it in `docs/cli.md`, which includes it.
  When flags change, verify the documented examples against the parser
  without running network probes. Update protocol limits in `docs/` and
  packaged report guidance in `src/pqc_scanner/data/protocol_guidance.json`
  when evidence semantics change.
- Serve generated MkDocs pages over HTTP (`mkdocs serve` or the README's
  static-site command); directory-style navigation can fail under `file://`.
  A strict build checks generated pages, not browser-side Mermaid rendering.

## Evidence rules and lessons learned

- Distinguish advertised, requested, selected, completed, and inferred
  evidence. TLS HelloRetryRequest and SSH KEXINIT do not prove completion.
  A timeout, parser failure, unavailable backend feature, or incomplete capture
  is not proof that the peer lacks PQC.
- Preserve the original hostname for SNI while pinning probes to the resolved
  address. Never combine group capability from one address with inventory from
  another. Attribute a completed TLS handshake's group, CertificateVerify
  scheme, and certificate fingerprints to that connection.
- CPython 3.14 `SSLSocket.get_unverified_chain()` returns DER bytes. Hash
  and parse those bytes directly. TLS message tracing via `_msg_callback`
  is private and optional: guard it, expose missing telemetry, and do not
  assume the installed OpenSSL can pin every group or cipher.
- Keep cryptographic capability separate from identity validation. Verifying
  an SSH exchange signature against a presented key is not known-hosts trust;
  the DNS resolver's AD bit is not independent DNSSEC validation. QUIC
  negotiation is not an HTTP transaction, and an IKEv2 ADDKE selection is
  not a completed exchange.
- The TLS readiness score is not a vulnerability rating. Level 5 requires
  completed pure PQC key exchange, a PQC server handshake signature, and
  linked PQC certificate evidence on the scored address, with no detected
  legacy exposure. Keep indeterminate results out of the average and do not
  reuse the TLS score for other protocols.

## Authorization and artifacts

- Keep external scans unauthenticated and limited to explicitly authorized
  targets, including resolved addresses. Do not start a live scan as part of
  routine validation. Keep probes bounded and respect protocol stopping points.
- Use synthetic hostnames, addresses, and fixtures in tests and docs. Store
  generated scan results in ignored `reports/`. Do not commit raw captures,
  credentials, private keys, live endpoint data, or generated `site/`,
  `build/`, `dist/`, and `*.egg-info/` output. Review staged content for
  sensitive data before committing.
