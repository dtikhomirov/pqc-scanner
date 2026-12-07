# Getting started

## Requirements

- CPython 3.14
- A network path to the targets being scanned
- Authorization to scan non-public or organizationally controlled systems
- A project-local virtual environment

The base package uses only the standard library. Install the `[external]`
extra for QUIC, completed SSH exchange, DNSSEC, and IKEv2. Documentation
development uses MkDocs Material.

## Installation

```bash
git clone https://github.com/dtikhomirov/pqc-scanner.git
cd pqc-scanner
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

For the optional scan backends, use `python -m pip install '.[external]'`.

Verify the installation:

```bash
pqc-scanner --version
pqcscan --help
pqcdump --help
```

## First PQC group scan

```bash
pqc-scanner tls-scan \
  -t tls.example:443 \
  --test-nonpqc-algos \
  --timeout 5 \
  -o reports/example-kex.json
```

The command tests each configured TLS 1.3 named group independently and prints
one summary line per result. The CLI creates `reports/` and writes paired
JSON and HTML files. JSON retains timestamps, addresses, errors, and the
individual algorithm objects.

## First full external audit

```bash
pqc-scanner tls-external-audit \
  -t tls.example:443 \
  --timeout 5 \
  --num-threads 4 \
  -o reports/example-external.json
```

A full audit performs repeated, pinned handshakes. It may create hundreds of
connections for one endpoint because the scanner tests each locally available
cipher and TLS version independently.

!!! important "Connection volume"
    Use conservative worker counts and timeouts. Scan only systems you own,
    administer, or are explicitly authorized to test. Start with one target
    before expanding to a target list.

## Generate reports

```bash
pqc-scanner create-report \
  -i reports/example-external.json \
  -o reports/example-report.html

pqc-scanner create-report \
  -i reports/example-external.json \
  -o reports/example-report.json \
  --format json
```

A combined external audit uses the executive readiness view automatically.
An inventory-only TLS audit uses a protocol/cipher/certificate view without a
PQC readiness score.

## Target lists

Use one target per line:

```text
# Public HTTPS properties
example.com
www.example.com:8443
[2001:db8::10]:443
```

Blank lines and lines whose first non-whitespace character is `#` are
ignored. Duplicate host/port pairs are removed while preserving the input's
first spelling.

## Development installation

```bash
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev,docs,external]'
ruff format --check src tests scripts
ruff check src tests scripts
mypy src
python -m unittest discover -s tests -v
mkdocs build --strict
```

