# Limitations and authorization

## Scope

The [external adapters](external.md) cover TCP TLS, QUIC/HTTP/3 negotiation,
mail TLS, SSH, public DNSSEC records, and IKEv2 initial negotiation. Passive
capture analysis covers SSH and TLS over TCP. These are not a complete
organizational cryptography inventory.

Not yet implemented:

- IKEv2 intermediate exchanges, IKE authentication, and Child-SA negotiation;
- proprietary VPN protocols;
- SSH user authentication and session negotiation;
- application-layer encryption and signatures;
- code-signing, document signing, PKI issuance policy, and HSM inventory;
- side-channel, implementation, and formal cryptographic correctness testing.

## Authorization and rate control

Even unauthenticated probes create network connections. Obtain authorization
before scanning internal or third-party systems outside normal public-site
review. Use:

- the smallest target set needed;
- conservative `--num-threads`;
- bounded `--timeout`;
- target lists with known scope;
- logs of who initiated a scan and what addresses were tested.

## Active TLS limits

- A named-group probe is not a completed handshake. Use `tls-handshake` for
  the group and signature on a connection that actually completed.
- A full audit tests the locally installed Python/OpenSSL backend's capabilities.
- TLS 1.3 cipher pinning is unavailable on some bindings; the scanner records a
  backend-default fallback.
- CDN load balancing and SNI can change results by address or location.
- The presented certificate chain may omit the root.
- Certificate parsing does not replace path validation under your policy.
- A completed handshake reflects the scanner's offer, not every supported group.

## SSH limits

- `ssh-audit` reports advertisements; `ssh-handshake` verifies the KEX signature
  with the presented host key and reports its fingerprint.
- Neither command validates known-hosts trust or performs user authentication.
- `server-sig-algs` concerns client authentication algorithms and must not be
  treated as server host-key proof.

## Capture limits

- Encrypted TLS 1.3 hides later handshake/application details.
- Midstream, truncated, fragmented, and incomplete captures reduce confidence.
- Unsupported or malformed frames are reported rather than silently parsed.
- IP-fragment reassembly is not implemented.
- Capture selection is evidence of observed traffic, not endpoint-wide support.

## Operational limits

- DNS split horizon can return private or unreachable addresses.
- WAF/CDN rate limiting can make repeated cipher probes inconclusive.
- Backend and server support changes over time.
- One endpoint result does not represent an entire organization. Multiple
  backends can even share an IP address. `--all-addresses` covers only known
  resolved addresses at scan time, not each backend or geographic region.

