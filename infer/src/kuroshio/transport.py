# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""UNIX-domain-socket transport primitives (Stage C.4, decided 2026-12-18).

Two hops, two different trust shapes:

* INBOUND (Caddy front -> Kuroshio shim): mTLS over a UDS. The shim terminates
  TLS, requires a client certificate chained to the internal CA, and TLS 1.3
  minimum. The cert IS the identity; the socket permissions are defence in depth.
* INNER (shim -> llama-server): a plain UDS in the same trust domain. NO TLS —
  llama-server cannot verify client certs. Protection is a 0700 parent
  directory owned by the engine UID plus a 0600 socket.

One codebase, NO platform branching (D24): the socket path is configuration.
Certificate rotation is restart-based; hot reload through a custom SSLContext is
a later refinement and is deliberately not built here.

Nothing here weakens D16: this is INBOUND transport only; outbound egress
mediation is untouched.
"""

from __future__ import annotations

import os
import socket
import ssl
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

UDS_PATH_ENV = "YSG_KUROSHIO_UDS_PATH"
TLS_CERT_ENV = "YSG_KUROSHIO_TLS_CERT"
TLS_KEY_ENV = "YSG_KUROSHIO_TLS_KEY"
TLS_CA_ENV = "YSG_KUROSHIO_TLS_CA"
INNER_SOCKET_DIR_ENV = "YSG_KUROSHIO_INNER_SOCKET_DIR"


class UdsSetupError(RuntimeError):
    """Raised (uncaught, fail-closed) when a UDS listener cannot be made safe."""


def ensure_private_dir(path: Path) -> None:
    """Create `path` as a 0700 directory owned by us, or verify an existing one.

    An existing directory that is not ours, or is accessible to group/other, is
    REFUSED rather than silently chmod-ed: tightening someone else's directory
    would hide a squat, and we cannot know what else they placed in it.
    """
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = os.lstat(path)
    except OSError as exc:
        raise UdsSetupError(f"cannot prepare socket directory {path}: {exc}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise UdsSetupError(f"socket directory {path} is not a directory (symlink or file)")
    if st.st_uid != os.geteuid():
        raise UdsSetupError(f"socket directory {path} is owned by uid {st.st_uid}, not {os.geteuid()}")
    if st.st_mode & 0o077:
        # mkdir(mode=) is subject to umask, so a directory WE just created with a
        # loose umask lands here too; it is ours, so tighten it, but only when we
        # own it (checked above).
        try:
            os.chmod(path, 0o700)
        except OSError as exc:
            raise UdsSetupError(f"cannot restrict socket directory {path}: {exc}") from exc
        if os.lstat(path).st_mode & 0o077:
            raise UdsSetupError(f"socket directory {path} is still group/other accessible")


def remove_stale_socket(path: Path) -> None:
    """Unlink a leftover socket at `path`; refuse anything that is not a dead socket.

    - missing: nothing to do
    - not a socket (regular file, symlink, dir): REFUSE — never unlink arbitrary files
    - socket with a live listener: REFUSE — another engine owns it
    - socket nobody answers on: unlink
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise UdsSetupError(f"cannot stat {path}: {exc}") from exc
    if not stat.S_ISSOCK(st.st_mode):
        raise UdsSetupError(f"{path} exists and is not a socket; refusing to remove it")
    if st.st_uid != os.geteuid():
        raise UdsSetupError(f"{path} is a socket owned by uid {st.st_uid}; refusing to remove it")
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(1.0)
        probe.connect(str(path))
    except (ConnectionRefusedError, FileNotFoundError):
        pass  # dead socket: safe to remove
    except OSError as exc:
        raise UdsSetupError(f"cannot determine whether {path} is live: {exc}") from exc
    else:
        raise UdsSetupError(f"{path} has a live listener; refusing to take it over")
    finally:
        probe.close()
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise UdsSetupError(f"cannot remove stale socket {path}: {exc}") from exc


def bind_private_socket(path: Path, *, backlog: int = 128) -> socket.socket:
    """Bind a listening AF_UNIX socket at `path` that only this UID can reach.

    uvicorn's own `--uds` chmods the socket 0666 (measured on 0.51.0), so we bind
    it ourselves — under a 0o177 umask, then an explicit chmod 0600 — and hand the
    listening socket to uvicorn. The parent directory is forced to 0700 first.
    """
    if not path.is_absolute():
        raise UdsSetupError(f"socket path must be absolute: {path}")
    ensure_private_dir(path.parent)
    remove_stale_socket(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        try:
            sock.bind(str(path))
        finally:
            os.umask(old_umask)
        os.chmod(path, 0o600)
        sock.listen(backlog)
    except OSError as exc:
        sock.close()
        raise UdsSetupError(f"cannot bind {path}: {exc}") from exc
    except BaseException:
        sock.close()
        raise
    return sock


def build_server_ssl_context(cert: Path, key: Path, ca: Path) -> ssl.SSLContext:
    """Server-side mTLS context: TLS 1.3 minimum, client certificate REQUIRED.

    System roots are never loaded — the internal CA is the only trust anchor.
    """
    for label, p in (("cert", cert), ("key", key), ("ca", ca)):
        if not p.is_file():
            raise UdsSetupError(f"TLS {label} file missing: {p}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        ctx.load_verify_locations(cafile=str(ca))
    except (ssl.SSLError, OSError) as exc:
        raise UdsSetupError(f"cannot load TLS material: {exc}") from exc
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


@dataclass(frozen=True)
class UdsServeConfig:
    socket_path: Path
    tls_cert: Path
    tls_key: Path
    tls_ca: Path

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "UdsServeConfig | None":
        """None when UDS serving is not configured; raises on partial config.

        TLS material without a socket path, or a socket path without the full
        cert/key/CA set, is a misconfiguration — never a silent fallback to a
        plaintext or TCP listener.
        """
        path = env.get(UDS_PATH_ENV, "").strip()
        tls = {n: env.get(n, "").strip() for n in (TLS_CERT_ENV, TLS_KEY_ENV, TLS_CA_ENV)}
        if not path:
            if any(tls.values()):
                raise UdsSetupError(f"{', '.join(n for n, v in tls.items() if v)} set but {UDS_PATH_ENV} is not")
            return None
        missing = [n for n, v in tls.items() if not v]
        if missing:
            raise UdsSetupError(f"{UDS_PATH_ENV} set; mTLS is mandatory but {', '.join(missing)} unset")
        return cls(Path(path), Path(tls[TLS_CERT_ENV]), Path(tls[TLS_KEY_ENV]), Path(tls[TLS_CA_ENV]))


def inner_socket_dir_from_env(env: Mapping[str, str]) -> Path | None:
    raw = env.get(INNER_SOCKET_DIR_ENV, "").strip()
    if not raw:
        return None
    p = Path(raw)
    if not p.is_absolute():
        raise UdsSetupError(f"{INNER_SOCKET_DIR_ENV} must be absolute: {raw}")
    return p


__all__ = [
    "INNER_SOCKET_DIR_ENV", "TLS_CA_ENV", "TLS_CERT_ENV", "TLS_KEY_ENV", "UDS_PATH_ENV",
    "UdsServeConfig", "UdsSetupError", "bind_private_socket", "build_server_ssl_context",
    "ensure_private_dir", "inner_socket_dir_from_env", "remove_stale_socket",
]
