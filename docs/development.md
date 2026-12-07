# Development

## Environment

Use the project-local virtual environment:

```bash
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev,docs,external]'
```

## Validation

```bash
ruff format --check src tests scripts
ruff check src tests scripts
mypy src
python -m unittest discover -s tests -v
mkdocs build --strict
```

## Test layers

```mermaid
flowchart LR
    Unit[Unit tests<br/>parsers, registry, reports] --> Integration[Local protocol peers<br/>TLS, SSH, QUIC, mail, DNSSEC and IKEv2]
    Integration --> Live[Opt-in live smoke tests<br/>real public endpoints]
    Unit --> Static[ruff and mypy]
    Static --> Package[Wheel and installed CLI]
    Package --> Docs[MkDocs strict build]
```

Do not make deterministic CI depend on the internet. Live scans are separate
operator checks because DNS, CDN policy, and public endpoint behavior change.

## Adding a protocol adapter

```mermaid
flowchart TD
    Scope[Define externally observable claim] --> Registry[Add versioned identifiers]
    Registry --> Parser[Implement bounded parser / handshake]
    Parser --> Model[Model advertised, selected, completed, and error states]
    Model --> Tests[Add malformed, positive, negative, and local integration tests]
    Tests --> Guidance[Update protocol guidance]
    Guidance --> Reports[Add serializer and HTML presentation]
    Reports --> Limits[Document unsupported or credentialed surfaces]
```

Keep detection, classification, policy, and reporting separate. Recognizing a
code point should not automatically declare standards approval.

## Error principles

- Fail malformed frame parsing explicitly.
- Preserve unknown identifiers.
- Record local-backend limitations.
- Never convert a timeout or alert into false absence.
- Bound packet, stream, and list sizes.
- Close sockets in all code paths.
- Escape untrusted report fields.

## Documentation

Run a local preview:

```bash
mkdocs serve
```

Mermaid diagrams use GitHub-compatible fenced blocks. MkDocs Material loads
Mermaid in the browser, so JavaScript must be allowed for diagram rendering.

