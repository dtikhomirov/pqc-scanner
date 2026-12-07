from __future__ import annotations

import asyncio
import getpass
from collections.abc import Iterable
from pathlib import Path

from .endpoint_scan import record_algorithms, scan_endpoints
from .errors import ScanError
from .models import Scan, ScanResult, ScanType
from .registry import classify_ssh_algorithm
from .targets import Target


def complete_ssh_handshake(
    targets: Iterable[str],
    *,
    target_list: str | Path | None = None,
    timeout: float = 5.0,
    workers: int = 4,
    all_addresses: bool = False,
) -> Scan:
    """Verify the key exchange signature against the presented key, without login."""
    try:
        import asyncssh
    except ImportError as exc:
        raise ValueError("SSH handshake requires pqc-scanner[external]") from exc
    try:
        getpass.getuser()
    except OSError as exc:
        raise ValueError(
            "AsyncSSH needs a local user name to initialize; set LOGNAME or USER "
            "(the scanner does not send it)"
        ) from exc

    def probe(target: Target, family: int, address: str, deadline: float) -> ScanResult:
        try:
            return asyncio.run(_handshake(target, family, address, deadline))
        except TimeoutError as exc:
            raise ScanError("SSH key exchange timed out") from exc
        except asyncssh.Error as exc:
            raise ScanError(f"SSH key exchange failed: {exc}") from exc

    return scan_endpoints(
        ScanType.SSH,
        targets,
        probe,
        target_list=target_list,
        timeout=timeout,
        workers=workers,
        all_addresses=all_addresses,
    )


async def _handshake(target: Target, family: int, address: str, timeout: float) -> ScanResult:
    import asyncssh
    from asyncssh.packet import SSHPacket

    kex_name: str | None = None
    signature_scheme: str | None = None
    selected: dict[str, str] = {}

    class Observer(asyncssh.SSHClient):
        def connection_made(self, conn: asyncssh.SSHClientConnection) -> None:
            validate = conn.validate_server_host_key
            send_newkeys = conn.send_newkeys

            def observe_key(key_data: bytes) -> asyncssh.SSHKey:
                key = validate(key_data)
                verify = key.verify

                def observe_signature(data: bytes, signature: bytes) -> bool:
                    nonlocal signature_scheme
                    if not verify(data, signature):
                        return False
                    signature_scheme = SSHPacket(signature).get_string().decode("ascii")
                    return True

                key.verify = observe_signature  # type: ignore[method-assign, assignment]
                return key

            def observe_newkeys(secret: bytes, exchange_hash: bytes) -> None:
                nonlocal kex_name
                kex = conn._kex
                send_newkeys(secret, exchange_hash)
                if kex is not None:
                    kex_name = kex.algorithm.decode("ascii")
                for field in (
                    "server_version",
                    "send_cipher",
                    "recv_cipher",
                    "send_mac",
                    "recv_mac",
                ):
                    value = conn.get_extra_info(field)
                    if isinstance(value, str):
                        selected[field] = value

            # Hook only this client connection; AsyncSSH still performs signature verification.
            conn.validate_server_host_key = observe_key  # type: ignore[method-assign]
            conn.send_newkeys = observe_newkeys  # type: ignore[method-assign, assignment]

    options = asyncssh.SSHClientConnectionOptions(
        config=None,
        username="pqc-scanner",
        client_factory=Observer,
        client_keys=None,
        agent_path=None,
        agent_identities=None,
        known_hosts=None,
        x509_trusted_certs=None,
        x509_trusted_cert_paths=(),
        gss_kex=False,
        gss_auth=False,
        connect_timeout=timeout,
        login_timeout=timeout,
    )
    async with asyncio.timeout(timeout):
        key = await asyncssh.get_server_host_key(
            address, target.port, family=family, config=None, options=options
        )
    if key is None:
        raise ScanError("SSH key exchange returned no server host key")
    if kex_name is None or signature_scheme is None:
        raise ScanError("AsyncSSH did not expose negotiated KEX and verified signature telemetry")
    result = ScanResult(
        target.original,
        evidence="completed",
        protocol=selected.get("server_version", "SSH"),
        inventory={
            "negotiated_kex": kex_name,
            "host_key_algorithm": key.get_algorithm(),
            "host_key_fingerprint": key.get_fingerprint(),
            "host_key_signature_scheme": signature_scheme,
            "host_identity_validated": False,
            "user_authentication_attempted": False,
            **selected,
        },
    )
    record_algorithms(result, (classify_ssh_algorithm(kex_name),))
    return result
