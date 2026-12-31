"""
httpx client factories pre-wired with internal-CA trust and client cert.

Every outbound call from one Yashigani service to another internal service
should go through :func:`internal_httpx_client` (async) or
:func:`internal_httpx_sync_client` (sync for init-time paths).

These wrappers provide mutual TLS identity without the caller needing to
know about cert paths — identity comes from ``YASHIGANI_SERVICE_NAME`` +
the secrets directory bind-mount.

The separate :mod:`yashigani.net.http_client` (SSRF-guarded httpx wrapper)
is used for OUTBOUND-TO-INTERNET calls. Internal mesh calls use this
module. The two are orthogonal: SSRF guards prevent leaking to the
internet; internal mTLS prevents rogue services from pretending to be in
the mesh.
"""

from __future__ import annotations

import logging
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx

from yashigani.pki.identity import ServiceIdentity
from yashigani.pki.ssl_context import client_ssl_context, client_ssl_context_verify_spiffe

logger = logging.getLogger(__name__)


def internal_httpx_client(
    *,
    identity: Optional[ServiceIdentity] = None,
    timeout: float = 10.0,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """Return an ``httpx.AsyncClient`` that uses the internal CA + client cert.

    Extra ``kwargs`` are forwarded to :class:`httpx.AsyncClient`. The
    ``verify`` and ``cert`` parameters cannot be overridden — they are
    fixed by the internal PKI policy.
    """
    if "verify" in kwargs or "cert" in kwargs:
        raise TypeError(
            "internal_httpx_client: verify/cert are controlled by internal PKI "
            "policy and cannot be overridden. Use httpx.AsyncClient directly "
            "if you need custom TLS config."
        )
    ctx = client_ssl_context(identity)
    return httpx.AsyncClient(verify=ctx, timeout=timeout, **kwargs)


def internal_httpx_client_verify_spiffe(
    expected_spiffe_id: str,
    *,
    identity: Optional[ServiceIdentity] = None,
    timeout: float = 10.0,
    **kwargs: Any,
) -> httpx.AsyncClient:
    """Return an ``httpx.AsyncClient`` for a ring-fenced-agent peer verified
    by SPIFFE URI SAN instead of DNS hostname (FINDING C, v4.1.2 final
    onboarding e2e).

    Use this — never a bare ``internal_httpx_client()`` — when dialling a
    per-instance MCP agent Caddy front (``https://caddy:<mesh_port>/mcp/...``):
    those leaves carry a SPIFFE URI SAN only (no DNS SAN), so the default
    hostname check in :func:`internal_httpx_client` always fails against
    them. Chain verification against the internal CA is unchanged; only the
    identity-matching strategy differs. See
    :func:`yashigani.pki.ssl_context.client_ssl_context_verify_spiffe` for
    the full rationale and threat-model note.

    ``verify``/``cert`` cannot be overridden, same contract as
    :func:`internal_httpx_client`.
    """
    if "verify" in kwargs or "cert" in kwargs:
        raise TypeError(
            "internal_httpx_client_verify_spiffe: verify/cert are controlled "
            "by internal PKI policy and cannot be overridden. Use "
            "httpx.AsyncClient directly if you need custom TLS config."
        )
    ctx = client_ssl_context_verify_spiffe(expected_spiffe_id, identity)
    return httpx.AsyncClient(verify=ctx, timeout=timeout, **kwargs)


def internal_httpx_sync_client(
    *,
    identity: Optional[ServiceIdentity] = None,
    timeout: float = 10.0,
    **kwargs: Any,
) -> httpx.Client:
    """Synchronous variant of :func:`internal_httpx_client` for init paths."""
    if "verify" in kwargs or "cert" in kwargs:
        raise TypeError(
            "internal_httpx_sync_client: verify/cert are controlled by "
            "internal PKI policy and cannot be overridden."
        )
    ctx = client_ssl_context(identity)
    return httpx.Client(verify=ctx, timeout=timeout, **kwargs)


# --- mTLS over a UNIX domain socket (Stage C.4) ------------------------------
#
# Same internal-CA trust + same mesh client leaf as the TCP factories above: the
# TRANSPORT diverges (socket vs TCP), the mTLS auth contract does not (D24).
# The engine's server leaf carries this DNS SAN, so hostname verification stays
# ON even though there is no network name to resolve.
ENGINE_UDS_TLS_SERVER_NAME = "kuroshio-engine"

#: ``unix:///abs/path/engine.sock/<route>`` — the socket path ends at ``.sock``.
UNIX_URL_SCHEME = "unix"


def split_unix_url(url: str) -> tuple[str, str]:
    """``unix:///run/k/engine.sock/api/tags`` -> (``/run/k/engine.sock``, ``/api/tags``).

    The socket path is everything up to and including the first ``.sock``
    path component; the remainder is the HTTP route. Raises ``ValueError`` for
    anything that is not an absolute ``.sock`` path (fail closed).
    """
    parts = urlsplit(url)
    if parts.scheme != UNIX_URL_SCHEME or parts.netloc:
        raise ValueError(f"not a unix:///absolute/path.sock URL: {url!r}")
    path = parts.path
    marker = ".sock"
    idx = path.find(marker)
    while idx != -1:
        end = idx + len(marker)
        if end == len(path) or path[end] == "/":
            sock_path, route = path[:end], path[end:]
            if not sock_path.startswith("/") or "\x00" in sock_path or ".." in sock_path.split("/"):
                break
            return sock_path, route or "/"
        idx = path.find(marker, end)
    raise ValueError(f"unix URL must name an absolute path ending in .sock: {url!r}")


def _uds_hostname_url(url: Any, expected_sock: str) -> httpx.URL:
    """Normalise a request URL for the UDS transport.

    httpx treats a host-less ``unix:///...`` URL as RELATIVE and merges it onto
    the client's base_url, so by the time it reaches the transport the socket
    path is the leading part of the URL *path*. Both shapes are handled; a
    socket path that is not ours is refused (never silently dial another one).
    """
    parsed = httpx.URL(str(url))
    raw = str(url)
    if raw.startswith(UNIX_URL_SCHEME + ":"):
        got, route = split_unix_url(raw)
    else:
        try:
            got, route = split_unix_url(UNIX_URL_SCHEME + "://" + parsed.path)
        except ValueError:
            return parsed  # an ordinary route (/api/tags, ...)
    if got != expected_sock:
        raise ValueError(f"unix URL targets {got!r}, client is bound to {expected_sock!r}")
    query = f"?{parsed.query.decode()}" if parsed.query else ""
    return httpx.URL(f"https://{ENGINE_UDS_TLS_SERVER_NAME}{route}{query}")


class _UdsRewriteTransport(httpx.BaseTransport):
    def __init__(self, inner: httpx.HTTPTransport, sock_path: str) -> None:
        self._inner, self._sock = inner, sock_path

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        _rewrite(request, self._sock)
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()


class _AsyncUdsRewriteTransport(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncHTTPTransport, sock_path: str) -> None:
        self._inner, self._sock = inner, sock_path

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        _rewrite(request, self._sock)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def _rewrite(request: httpx.Request, sock_path: str) -> None:
    request.url = _uds_hostname_url(request.url, sock_path)
    request.headers["Host"] = ENGINE_UDS_TLS_SERVER_NAME


def internal_httpx_uds_sync_client(
    uds_path: str,
    *,
    identity: Optional[ServiceIdentity] = None,
    timeout: float = 10.0,
) -> httpx.Client:
    """Sync ``httpx.Client`` dialling ``uds_path`` with mTLS (mesh leaf + internal CA).

    Accepts ``https://kuroshio-engine/<route>`` or ``unix://<uds_path>/<route>``
    URLs; a ``unix://`` URL naming any OTHER socket is refused.
    """
    ctx = client_ssl_context(identity)
    inner = httpx.HTTPTransport(uds=uds_path, verify=ctx)
    return httpx.Client(
        transport=_UdsRewriteTransport(inner, uds_path), timeout=timeout,
        base_url=f"https://{ENGINE_UDS_TLS_SERVER_NAME}",
    )


def internal_httpx_uds_client(
    uds_path: str,
    *,
    identity: Optional[ServiceIdentity] = None,
    timeout: float = 10.0,
) -> httpx.AsyncClient:
    """Async variant of :func:`internal_httpx_uds_sync_client`."""
    ctx = client_ssl_context(identity)
    inner = httpx.AsyncHTTPTransport(uds=uds_path, verify=ctx)
    return httpx.AsyncClient(
        transport=_AsyncUdsRewriteTransport(inner, uds_path), timeout=timeout,
        base_url=f"https://{ENGINE_UDS_TLS_SERVER_NAME}",
    )
