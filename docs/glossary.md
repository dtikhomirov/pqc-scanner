# Glossary

**AEAD**
: Authenticated encryption with associated data, such as AES-GCM or
  ChaCha20-Poly1305.

**Classical authentication**
: Certificate or handshake signatures based on RSA, finite-field Diffie-Hellman,
  ECC/ECDSA, EdDSA, or other quantum-vulnerable public-key methods.

**HNDL**
: Harvest now, decrypt later. Traffic is captured now with the intent to decrypt
  it when quantum capability makes that feasible.

**Hybrid KEM**
: A key-establishment construction combining a classical component and a
  post-quantum KEM.

**KEM**
: Key-encapsulation mechanism, such as ML-KEM.

**KEX**
: Key exchange or key establishment.

**KEXINIT**
: SSH pre-authentication message advertising ordered algorithm lists.

**ML-DSA**
: Module-lattice digital signature algorithm standardized for post-quantum
  signatures.

**ML-KEM**
: Module-lattice key-encapsulation mechanism standardized for post-quantum key
  establishment.

**Named group**
: A TLS identifier representing an elliptic-curve, finite-field, or PQC/hybrid
  key-establishment group.

**PQC**
: Post-quantum cryptography.

**Presented chain**
: Certificates sent by the TLS peer during the handshake; the root may be
  omitted and trust remains a separate policy decision.

**Pure PQC**
: A post-quantum primitive without a classical hybrid component.

**SLH-DSA**
: Stateless hash-based digital signature algorithm.

**SNI**
: TLS Server Name Indication, used to select a virtual host.

**Supported under offer**
: The endpoint accepted or validly responded to the scanner's exact controlled
  request. It is not a claim about every client or configuration.

**ADDKE**
: An additional key-exchange transform negotiated in IKEv2. Selection during
  IKE_SA_INIT does not mean the extra exchange completed.

**CertificateVerify**
: The TLS handshake signature, distinct from the signatures on the presented
  certificates themselves.
