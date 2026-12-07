from __future__ import annotations

from collections.abc import Iterable

from .models import Algorithm

TLS_GROUPS: tuple[Algorithm, ...] = (
    Algorithm(
        "X25519MLKEM768",
        True,
        True,
        "ML-KEM",
        4588,
        True,
        components=("X25519", "ML-KEM-768"),
    ),
    Algorithm(
        "SecP256r1MLKEM768",
        True,
        True,
        "ML-KEM",
        4587,
        True,
        components=("secp256r1", "ML-KEM-768"),
    ),
    Algorithm(
        "SecP384r1MLKEM1024",
        True,
        True,
        "ML-KEM",
        4589,
        True,
        components=("secp384r1", "ML-KEM-1024"),
    ),
    Algorithm("MLKEM512", True, False, "ML-KEM", 512, False, True, ("ML-KEM-512",)),
    Algorithm("MLKEM768", True, False, "ML-KEM", 513, False, True, ("ML-KEM-768",)),
    Algorithm("MLKEM1024", True, False, "ML-KEM", 514, False, True, ("ML-KEM-1024",)),
)

CLASSICAL_TLS_GROUPS: tuple[Algorithm, ...] = (
    Algorithm("X25519", False, False, "ECDH", 29, True, components=("X25519",)),
    Algorithm("SecP256r1", False, False, "ECDH", 23, True, components=("secp256r1",)),
    Algorithm("SecP384r1", False, False, "ECDH", 24, True, components=("secp384r1",)),
)

KNOWN_SSH_ALGORITHMS: dict[str, Algorithm] = {}

SSH_REFERENCE_NAMES = (
    "bike-l1-sha512",
    "bike-l3-sha512",
    "bike-l5-sha512",
    "classic-mceliece-348864-sha256",
    "classic-mceliece-348864f-sha256",
    "classic-mceliece-460896-sha512",
    "classic-mceliece-460896f-sha512",
    "classic-mceliece-6688128-sha512",
    "classic-mceliece-6688128f-sha512",
    "classic-mceliece-6960119-sha512",
    "classic-mceliece-6960119f-sha512",
    "classic-mceliece-8192128-sha512",
    "classic-mceliece-8192128f-sha512",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "ecdh-nistp256-bike-l1r4-sha512@openquantumsafe.org",
    "ecdh-nistp256-classic-mceliece-348864fr4-sha256@openquantumsafe.org",
    "ecdh-nistp256-classic-mceliece-348864r4-sha256@openquantumsafe.org",
    "ecdh-nistp256-frodokem-640-aesr2-sha256@openquantumsafe.org",
    "ecdh-nistp256-frodokem-640-shaker2-sha256@openquantumsafe.org",
    "ecdh-nistp256-hqc-128r3-sha256@openquantumsafe.org",
    "ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org",
    "ecdh-nistp256-ml-kem-512-sha256@openquantumsafe.org",
    "ecdh-nistp384-bike-l3r4-sha512@openquantumsafe.org",
    "ecdh-nistp384-classic-mceliece-460896fr4-sha512@openquantumsafe.org",
    "ecdh-nistp384-classic-mceliece-460896r4-sha512@openquantumsafe.org",
    "ecdh-nistp384-frodokem-976-aesr2-sha384@openquantumsafe.org",
    "ecdh-nistp384-frodokem-976-shaker2-sha384@openquantumsafe.org",
    "ecdh-nistp384-hqc-192r3-sha384@openquantumsafe.org",
    "ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org",
    "ecdh-nistp521-bike-l5r4-sha512@openquantumsafe.org",
    "ecdh-nistp521-classic-mceliece-6688128fr4-sha512@openquantumsafe.org",
    "ecdh-nistp521-classic-mceliece-6688128r4-sha512@openquantumsafe.org",
    "ecdh-nistp521-classic-mceliece-6960119fr4-sha512@openquantumsafe.org",
    "ecdh-nistp521-classic-mceliece-6960119r4-sha512@openquantumsafe.org",
    "ecdh-nistp521-classic-mceliece-8192128fr4-sha512@openquantumsafe.org",
    "ecdh-nistp521-classic-mceliece-8192128r4-sha512@openquantumsafe.org",
    "ecdh-nistp521-frodokem-1344-aesr2-sha512@openquantumsafe.org",
    "ecdh-nistp521-frodokem-1344-shaker2-sha512@openquantumsafe.org",
    "ecdh-nistp521-hqc-256r3-sha512@openquantumsafe.org",
    "ecdh-nistp521-kyber-1024r3-sha512-d00@openquantumsafe.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "ext-info-s",
    "frodokem-1344-aes-sha512",
    "frodokem-1344-shake-sha512",
    "frodokem-640-aes-sha256",
    "frodokem-640-shake-sha256",
    "frodokem-976-aes-sha384",
    "frodokem-976-shake-sha384",
    "hqc-128-sha256",
    "hqc-192-sha384",
    "hqc-256-sha512",
    "kex-strict-s-v00@openssh.com",
    "kyber-1024-sha512",
    "kyber-512-sha256",
    "kyber-768-sha384",
    "ml-kem-1024-sha384",
    "ml-kem-512-sha256",
    "ml-kem-768-sha256",
    "mlkem1024nistp384-sha384",
    "mlkem768nistp256-sha256",
    "mlkem768x25519-sha256",
    "sntrup761-sha512",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "x25519-bike-l1r4-sha512@openquantumsafe.org",
    "x25519-classic-mceliece-348864fr4-sha256@openquantumsafe.org",
    "x25519-classic-mceliece-348864r4-sha256@openquantumsafe.org",
    "x25519-frodokem-640-aesr2-sha256@openquantumsafe.org",
    "x25519-frodokem-640-shaker2-sha256@openquantumsafe.org",
    "x25519-hqc-128r3-sha256@openquantumsafe.org",
    "x25519-kyber-512r3-sha256-d00@amazon.com",
    "x25519-ml-kem-512-sha256@openquantumsafe.org",
)


_PQC_FAMILY_MARKERS = (
    ("classic-mceliece", "Classic McEliece"),
    ("frodokem", "FrodoKEM"),
    ("ml-kem", "ML-KEM"),
    ("mlkem", "ML-KEM"),
    ("kyber", "Kyber"),
    ("sntrup", "NTRU Prime"),
    ("bike", "BIKE"),
    ("hqc", "HQC"),
)


def _build_ssh_catalogue() -> dict[str, Algorithm]:
    catalogue: dict[str, Algorithm] = {}
    for name in SSH_REFERENCE_NAMES:
        lower = name.lower()
        family = next((family for marker, family in _PQC_FAMILY_MARKERS if marker in lower), None)
        hybrid = family is not None and any(
            marker in lower for marker in ("x25519", "nistp", "ecdh-", "curve25519")
        )
        standardized = name == "mlkem768x25519-sha256" and family == "ML-KEM"
        catalogue[name] = Algorithm(
            name=name,
            pqc=family is not None,
            hybrid=hybrid,
            family=family,
            standardized=standardized,
            experimental=family is not None
            and ("openquantumsafe.org" in name or "amazon.com" in name),
            components=(family,) if family else (),
        )
    return catalogue


KNOWN_SSH_ALGORITHMS.update(_build_ssh_catalogue())


# This fallback deliberately preserves unknown identifiers instead of dropping evidence.
def classify_ssh_algorithm(name: str) -> Algorithm:
    known = KNOWN_SSH_ALGORITHMS.get(name)
    if known is not None:
        return known
    lower = name.lower()
    family = next((family for marker, family in _PQC_FAMILY_MARKERS if marker in lower), None)
    if family is None:
        return Algorithm(name, None)
    return Algorithm(
        name,
        None,
        False,
        family,
        standardized=None,
        experimental="openquantumsafe.org" in name or "oqs" in lower,
        components=(name,),
    )


TLS_GROUP_BY_CODEPOINT = {
    item.codepoint: item
    for item in (
        *TLS_GROUPS,
        *CLASSICAL_TLS_GROUPS,
        Algorithm("SecP521r1", False, family="ECDH", codepoint=25, standardized=True),
        Algorithm("X448", False, family="ECDH", codepoint=30, standardized=True),
        *(
            Algorithm(f"ffdhe{size}", False, family="FFDHE", codepoint=code, standardized=True)
            for code, size in enumerate((2048, 3072, 4096, 6144, 8192), 256)
        ),
    )
}


def tls_probe_groups(*, hybrids_only: bool, test_classical: bool) -> tuple[Algorithm, ...]:
    groups: Iterable[Algorithm] = TLS_GROUPS
    if hybrids_only:
        groups = (item for item in groups if item.hybrid)
    result = tuple(groups)
    if test_classical:
        result += CLASSICAL_TLS_GROUPS
    return result


def classify_tls_group(codepoint: int) -> Algorithm | None:
    return TLS_GROUP_BY_CODEPOINT.get(codepoint)
