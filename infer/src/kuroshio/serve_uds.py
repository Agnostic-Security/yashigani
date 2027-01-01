# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""`python -m kuroshio.serve_uds` — serve the shim over mTLS on a UNIX socket.

Config is YSG_KUROSHIO_UDS_PATH + YSG_KUROSHIO_TLS_{CERT,KEY,CA} (see
`kuroshio.transport`). Fails closed: any setup problem raises and the process
exits non-zero; there is no fallback to TCP or plaintext.
"""

from __future__ import annotations

import os
import socket
from typing import TYPE_CHECKING, Mapping

if TYPE_CHECKING:
    import uvicorn

from kuroshio.transport import UdsServeConfig, UdsSetupError, bind_private_socket, build_server_ssl_context


def build_server(env: Mapping[str, str] | None = None) -> "tuple[uvicorn.Server, socket.socket, UdsServeConfig]":
    """Build (but do not run) the mTLS-over-UDS uvicorn server. Fail-closed."""
    import uvicorn

    from kuroshio.entrypoint import create_asgi_app

    active_env: Mapping[str, str] = os.environ if env is None else env
    cfg = UdsServeConfig.from_env(active_env)
    if cfg is None:
        raise UdsSetupError("YSG_KUROSHIO_UDS_PATH is not set; nothing to serve")
    ctx = build_server_ssl_context(cfg.tls_cert, cfg.tls_key, cfg.tls_ca)
    app = create_asgi_app(active_env)
    sock = bind_private_socket(cfg.socket_path)
    # ssl_certfile/keyfile make uvicorn treat the listener as TLS; the context it
    # builds is then REPLACED by ours so TLS 1.3 + CERT_REQUIRED are guaranteed.
    config = uvicorn.Config(
        app, ssl_certfile=str(cfg.tls_cert), ssl_keyfile=str(cfg.tls_key),
        ssl_ca_certs=str(cfg.tls_ca), ssl_cert_reqs=int(ctx.verify_mode),
    )
    config.load()
    config.ssl = ctx
    return uvicorn.Server(config), sock, cfg


def main(env: Mapping[str, str] | None = None) -> None:
    server, sock, cfg = build_server(env)
    try:
        server.run(sockets=[sock])
    finally:
        sock.close()
        try:
            os.unlink(cfg.socket_path)
        except FileNotFoundError:
            pass


if __name__ == "__main__":  # pragma: no cover
    main()
