# PQC readiness score

The readiness score is a simple 1–5 model. Higher is better. It is intended for
prioritization, not as a CVSS score, compliance verdict, vulnerability severity,
or proof of secure implementation.

## Decision tree

```mermaid
flowchart TD
    Start([Scan result]) --> Legacy{Deprecated TLS or weak cipher accepted?}
    Legacy -->|Yes| One[1 - Critical]
    Legacy -->|No| Probe{Probe error or no tested group confirmed?}
    Probe -->|Yes| Indeterminate[Indeterminate<br/>not scored]
    Probe -->|No| PQC{Any known PQC KEX?}
    PQC -->|No, classical confirmed| Two[2 - Exposed]
    PQC -->|No, unknown groups only| Indeterminate
    PQC -->|Yes| Ready{Completed pure PQC KEX and PQC server signature with linked chain?}
    Ready -->|Yes| Five[5 - Ready]
    Ready -->|No| Auth{Classical certificate evidence?}
    Auth -->|Yes| Four[4 - Transitioning]
    Auth -->|No| Three[3 - Partial]
```

## Scorecard

| Score | Status | Evidence rule | Corrective action |
|---:|---|---|---|
| 1 | Critical | Accepted deprecated TLS or a weak cipher | Remove obsolete protocol/cipher exposure first, then retest |
| 2 | Exposed | Modern connection but only classical KEX confirmed | Enable and validate a hybrid ML-KEM path |
| 3 | Partial | PQC KEX confirmed; evidence does not meet level 4 or 5 | Collect certificate, client, trust-store, and signature evidence |
| 4 | Transitioning | PQC KEX plus classical certificate/signature evidence | Migrate authentication, signing services, clients, and trust stores |
| 5 | Ready | Completed pure PQC KEX and PQC server handshake signature, with linked PQC certificate evidence and no detected legacy exposure | Validate trust and representative client coverage under deployment policy |
| — | Indeterminate | Probe error or no known tested group confirmed, absent confirmed legacy exposure | Resolve network/backend/test issue and repeat |

## Aggregate score

For a batch with scored endpoints:

1. Exclude indeterminate results.
2. Sum the remaining endpoint scores.
3. Divide by the number of scored endpoints.
4. Round to one decimal place.

```mermaid
flowchart LR
    Results[Endpoint scores] --> Split{Scored?}
    Split -->|No| Exclude[Exclude from average<br/>retain in totals]
    Split -->|Yes| Mean[Arithmetic mean]
    Mean --> Round[Round to one decimal]
    Round --> Display[Display readiness / 5]
```

## Why hybrid KEX with classical authentication scores 4

Hybrid KEX can protect confidentiality against a future quantum attacker even
while certificate signatures remain classical. Authentication, however, is
still a separate migration concern. Level 4 communicates meaningful progress
without overstating full PQC readiness.

## Why level 5 is strict

Level 5 requires:

- a completed TLS 1.3 inventory handshake using a pure PQC group and a
  PQC CertificateVerify signature scheme;
- the chain linked to that handshake by certificate fingerprints, with PQC
  keys and signatures across the observed certificates and no parsing errors;
- that evidence collected on the scored address;
- no detected deprecated TLS or weak cipher acceptance;
- no critical scan error for the scored endpoint.

A capability-only probe does not qualify, even if a separate handshake
presented a PQC certificate. The scanner does not validate trust or infer
client coverage, application cryptography, HSM policy, signing workflows,
or implementation correctness. The standard HTML report uses this scorecard
for a single combined TCP TLS audit with inventory. The opt-in TLS smoke
runner uses it even with group-only evidence, which cannot establish
authentication readiness or legacy exposure. Other protocols are not scored.

