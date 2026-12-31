# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Injectable HTTP client for talking to a loaded llama-server instance.

Same discipline as `ProcessRunner`/`Downloader`: the HTTP app never calls
`httpx` directly — every upstream call goes through this ABC, so route
handlers are unit-testable with a fake client that returns canned
responses/SSE lines, with no real `llama-server` process listening on any
port.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, AsyncIterator
from urllib.parse import quote, unquote

#: Pseudo-scheme carrying a UNIX socket path in the URL authority. The app builds
#: URLs with `uds_base_url()`; `HttpxUpstreamClient` maps them to a UDS transport.
UDS_SCHEME = "http+unix://"


def uds_base_url(socket_path: str) -> str:
    """Base URL for an inner-hop llama-server listening on `socket_path`."""
    return UDS_SCHEME + quote(socket_path, safe="")


def _split_uds_url(url: str) -> tuple[str, str]:
    """`http+unix://<quoted path>/route` -> (socket path, `http://llama-uds/route`)."""
    rest = url[len(UDS_SCHEME):]
    authority, slash, route = rest.partition("/")
    return unquote(authority), "http://llama-uds" + slash + route


class UpstreamError(Exception):
    """Raised when a request to the upstream llama-server instance fails."""


class UpstreamClient(ABC):
    @abstractmethod
    async def request_json(self, url: str, json_body: dict[str, Any]) -> dict[str, Any]:
        """POST `json_body` to `url`, return the decoded JSON response body."""
        raise NotImplementedError

    @abstractmethod
    def stream_lines(self, url: str, json_body: dict[str, Any]) -> AsyncIterator[str]:
        """POST `json_body` to `url`, yield the response body as text lines
        (SSE framing: `data: {...}` lines, blank-line separators, terminal
        `data: [DONE]`)."""
        raise NotImplementedError


class HttpxUpstreamClient(UpstreamClient):
    """Real implementation — not exercised by the unit-test suite.

    YSG-RISK-296: this used to open a fresh `httpx.AsyncClient` per call, so
    every `/api/chat`, `/api/generate`, `/api/embeddings` and `/v1/*` request
    cost a new TCP connection and a new ephemeral port, each landing in
    TIME_WAIT on close. A container replaced every few hours absorbed that; a
    macOS LaunchAgent running for weeks under sustained traffic does not — it
    is steady fd and ephemeral-port churn against a fixed local range.

    One client is now built lazily and reused for the process lifetime, which
    also gives connection pooling and keep-alive to loopback. `aclose()` is
    driven from the app's lifespan shutdown.
    """

    def __init__(self, *, timeout_seconds: float = 120.0) -> None:
        self._timeout_seconds = timeout_seconds
        self._client: Any | None = None
        self._uds_clients: dict[str, Any] = {}

    def _get_client(self, url: str = "") -> tuple[Any, str]:
        """Return (pooled client, effective URL). A `http+unix://` URL gets a
        per-socket pooled client over a UDS transport (inner hop, no TLS)."""
        import httpx

        if url.startswith(UDS_SCHEME):
            path, real_url = _split_uds_url(url)
            client = self._uds_clients.get(path)
            if client is None:
                client = httpx.AsyncClient(
                    transport=httpx.AsyncHTTPTransport(uds=path), timeout=self._timeout_seconds
                )
                self._uds_clients[path] = client
            return client, real_url
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._timeout_seconds)
        return self._client, url

    async def aclose(self) -> None:
        """Close the pooled clients. Idempotent — safe on a double shutdown."""
        client, self._client = self._client, None
        uds, self._uds_clients = self._uds_clients, {}
        if client is not None:
            await client.aclose()
        for c in uds.values():
            await c.aclose()

    async def request_json(self, url: str, json_body: dict[str, Any]) -> dict[str, Any]:
        import httpx

        try:
            client, real_url = self._get_client(url)
            resp = await client.post(real_url, json=json_body)
            resp.raise_for_status()
            result: dict[str, Any] = resp.json()
            return result
        except httpx.HTTPError as exc:
            raise UpstreamError(f"upstream request to {url} failed: {exc}") from exc

    async def stream_lines(self, url: str, json_body: dict[str, Any]) -> AsyncIterator[str]:
        import httpx

        try:
            client, real_url = self._get_client(url)
            async with client.stream("POST", real_url, json=json_body) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    yield line
        except httpx.HTTPError as exc:
            raise UpstreamError(f"upstream stream to {url} failed: {exc}") from exc


__all__ = ["UDS_SCHEME", "UpstreamClient", "UpstreamError", "HttpxUpstreamClient", "uds_base_url"]
