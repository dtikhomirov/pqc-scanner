# Standards and references

This project treats standards, drafts, and policy roadmaps as distinct sources.
A draft does not become a normative protocol requirement merely because it
appears in the project.

## Migration guidance

- [NIST IR 8547 (final)](https://csrc.nist.gov/pubs/ir/8547/final) supersedes
  the [initial public draft](https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf).
- [EU coordinated implementation roadmap](https://digital-strategy.ec.europa.eu/en/library/recommendation-coordinated-implementation-roadmap-transition-post-quantum-cryptography).
- [UK NCSC PQC migration roadmap](https://www.ncsc.gov.uk/news/pqc-migration-roadmap-unveiled).
- [IETF PQC engineers draft](https://www.ietf.org/archive/id/draft-ietf-pquip-pqc-engineers-12.html).

## Protocol references

- [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)
- [RFC 10024: hybrid ECDHE-MLKEM key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [RFC 8996: deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996.html)
- [RFC 4253: SSH transport](https://www.rfc-editor.org/rfc/rfc4253.html)
- [RFC 8308: SSH extension negotiation](https://www.rfc-editor.org/rfc/rfc8308.html)
- [RFC 8332: RSA SHA-2 SSH signatures](https://www.rfc-editor.org/rfc/rfc8332.html)
- [RFC 5280: X.509 certificate/profile](https://www.rfc-editor.org/rfc/rfc5280.html)
- [RFC 9001: using TLS to secure QUIC](https://www.rfc-editor.org/rfc/rfc9001.html)
- [RFC 4034: DNSSEC resource records](https://www.rfc-editor.org/rfc/rfc4034.html)
- [RFC 7296: IKEv2](https://www.rfc-editor.org/rfc/rfc7296.html)
- [RFC 9370: multiple key exchanges in IKEv2](https://www.rfc-editor.org/rfc/rfc9370.html)
- [IANA TLS parameters](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)
- [IANA SSH parameters](https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml)

## Interpretation rule

Protocol identifiers, standards, migration deadlines, and scanner evidence
answer different questions:

| Source type | Answers |
|---|---|
| Protocol identifier registry | What name/code point is recognized? |
| Standards body | Is an algorithm/construction standardized for a use? |
| Policy roadmap | When should a particular class of system migrate? |
| Scanner evidence | What capability was externally observed in this run? |
| Organization policy | What is required for this asset and risk profile? |

