# Last updated: 2026-07-06T00:00:00+00:00 (v4.1 Phase 1c — Ollama mesh seam)
"""
Ollama HTTP transport — mesh-mTLS aware (v4.1 Phase 1c, LAURA-I1-01 seam).

Since v4.1 Phase 1b-ii (Su, ffe660b2) Ollama is reachable ONLY via the Caddy
mesh front ``https://caddy:11435/ollama`` (``require_and_verify`` against the
internal intermediate CA).  Every in-process Ollama client must therefore
present this service's mesh leaf (gateway_client / backoffice_client) on the
TLS handshake — a plain ``urllib``/``httpx`` call fails CLOSED at the
handshake (correct posture, but a dead classifier).

This module is the SINGLE transport used by every OLLAMA_BASE_URL consumer:

  * ``yashigani.inspection.classifier.PromptInjectionClassifier``
  * ``yashigani.inspection.backends.ollama.OllamaBackend``
    (the backoffice semantic-intent sidecar backend)
  * ``yashigani.optimization.sensitivity_classifier.SensitivityClassifier``
  * ``yashigani.backoffice.routes.models`` (admin model list / pull)

Scheme rule (keeps dev/test behaviour byte-compatible):

  * ``https://...`` → :func:`yashigani.pki.client.internal_httpx_sync_client`
    (mesh leaf + internal-CA verify; ``client_ssl_context`` policy — verify
    REQUIRED, TLS 1.3, hostname check).  The :11435 front presents the caddy
    service cert whose DNS SANs include ``caddy``, so hostname verification
    holds.  (Per-MCP instance-leaf fronts are different: their SANs are
    loopback-only and are verified by SPIFFE URI/trust — see SYNTHESIS.md
    Issue-2 caveat.  Those fronts are NOT dialled through this module.)
  * ``unix:///abs/path.sock[/route]`` → :func:`yashigani.pki.client.internal_httpx_uds_sync_client`
    (Stage C.4: the same mesh leaf + internal CA, mTLS over a UNIX socket).
  * ``http://...``  → plain ``httpx`` client (legacy single-bridge / unit-test
    path — no mesh certs exist there).

Fail-closed: no ``verify=False`` path exists here and none may be added.
:func:`resolve_engine_url` additionally REFUSES any engine URL that is not the
Caddy front or a ``unix://`` socket URL (V-6 guard, :func:`validate_engine_url`).
"""
from __future__ import annotations

import logging
import os
from typing import Any, Optional

import httpx

# --- single pivot for the engine URL -----------------------------------------
# Kuroshio replaces Ollama as the engine, so the variables are renamed to match
# what they point AT (D25/D40). The protocol stays Ollama-compatible by design
# (D15 byte-compat shim), which is why this module keeps its protocol-derived
# name while the destination variables change.
#
# WHY A RESOLVER AND NOT A sed: YSG-RISK-274 is precisely this rename done
# carelessly — KUROSHIO_BASE_URL was put into compose while `src/` had no reader
# for it, so the gateway's suspicion-escalated inspection leg fail-closed with
# CLASSIFIER_ERROR on every escalated prompt. The new name is preferred AND the
# old names keep working, so no deployment breaks on upgrade and no config can
# point at a name nothing reads.
#
# It also collapses a real drift: eight call sites each resolved this URL with a
# slightly different fallback chain, and two of them read only OLLAMA_BASE_URL
# while six read YASHIGANI_OLLAMA_URL first. Repointing one and not the other
# left live paths aimed at the old service.
_ENGINE_URL_ENV_PRECEDENCE = (
    "YASHIGANI_KUROSHIO_URL",   # preferred
    "KUROSHIO_BASE_URL",        # preferred
    "YASHIGANI_OLLAMA_URL",     # deprecated, still honoured
    "OLLAMA_BASE_URL",          # deprecated, still honoured
)
_DEPRECATED_ENGINE_URL_ENVS = frozenset({"YASHIGANI_OLLAMA_URL", "OLLAMA_BASE_URL"})

# Unset-default: the Caddy mesh front. It used to be the raw
# ``http://ollama:11434`` — a URL that reaches the engine PAST the Caddy auth
# perimeter (V-6). That host no longer exists on the mesh anyway (the engine is
# reachable only through the front), so the old default was dead AND a bypass.
DEFAULT_ENGINE_URL = "https://caddy:11435/ollama"

# --- V-6 guard (Stage C.4, Tiago 2026-12-18) ----------------------------------
# The engine is reachable ONLY through the Caddy front (the auth perimeter) or a
# mTLS UNIX socket. A raw engine URL (http://, a bare engine host, a loopback
# port) skips Caddy/OPA entirely, so the resolver REFUSES it. Fail-closed; there
# is deliberately NO opt-out flag.
_CADDY_FRONT_HOSTS = frozenset({"caddy", "yashigani-caddy-mesh"})  # compose / helm service names
_CADDY_FRONT_PORTS = frozenset({11435, 11436})  # ollama-front / kuroshio-front mesh listeners
_CADDY_FRONT_PREFIXES = ("/ollama", "/kuroshio")


class EngineUrlError(RuntimeError):
    """The configured engine URL would reach the engine without Caddy's auth front."""


def validate_engine_url(url: str) -> str:
    """Return *url* unchanged if it is a sanctioned engine URL, else raise.

    Sanctioned: ``unix:///abs/path.sock[/route]`` (mTLS over UDS), or
    ``https://<caddy-front-host>:<11435|11436>/<ollama|kuroshio>[/...]``.
    """
    from urllib.parse import urlsplit  # noqa: PLC0415

    cleaned = url.strip()
    if cleaned.lower().startswith("unix:"):
        from yashigani.pki.client import split_unix_url  # noqa: PLC0415
        try:
            split_unix_url(cleaned)
        except ValueError as exc:
            raise EngineUrlError(f"engine URL rejected: {exc}") from exc
        return cleaned
    try:
        parts = urlsplit(cleaned)
        port = parts.port
    except ValueError as exc:
        raise EngineUrlError(f"engine URL rejected: unparseable {cleaned!r}") from exc
    path = parts.path.rstrip("/")
    ok = (
        parts.scheme == "https"
        and (parts.hostname or "").lower() in _CADDY_FRONT_HOSTS
        and port in _CADDY_FRONT_PORTS
        and not parts.username
        and any(path == p or path.startswith(p + "/") for p in _CADDY_FRONT_PREFIXES)
    )
    if not ok:
        raise EngineUrlError(
            f"engine URL rejected (V-6): {cleaned!r} does not go through the Caddy front "
            f"(https://<caddy>:{sorted(_CADDY_FRONT_PORTS)}/<ollama|kuroshio>) and is not a unix:// socket URL. "
            "A raw engine URL would bypass Caddy's auth perimeter; there is no override."
        )
    return cleaned


# --- single pivot for the engine MODEL ---------------------------------------
# Same problem, same shape. Four call sites each did
# `os.getenv("OLLAMA_MODEL", "qwen2.5:3b")` and a fifth defaulted to
# "gemma3:4b" — so the shipped default model was hardcoded in five places, and
# BOTH hardcoded values are licence-ineligible (YSG-RISK-312: qwen2.5:3b is
# `qwen-research`, research-only; D36: gemma3:4b carries the Gemma
# pass-through obligation).
#
# Centralising matters beyond tidiness: it makes the 5.0 -> 6.0 stitch ONE
# edit instead of five, which is the difference between a clean cutover and
# five chances to miss one. A missed site does not fail loudly — it quietly
# keeps serving the old model.
_ENGINE_MODEL_ENV_PRECEDENCE = (
    "YASHIGANI_KUROSHIO_MODEL",  # preferred
    "KUROSHIO_MODEL",            # preferred
    "OLLAMA_MODEL",              # deprecated, still honoured
)
_DEPRECATED_ENGINE_MODEL_ENVS = frozenset({"OLLAMA_MODEL"})

# UNCHANGED for now, deliberately. This is licence-ineligible (YSG-RISK-312)
# and must move before commercial ship, but moving it here would bundle a
# behaviour change into a rename. One edit, when the D37 decision is
# implemented — and now there IS only one edit.
DEFAULT_ENGINE_MODEL = "qwen2.5:3b"


def resolve_engine_model(default: str = DEFAULT_ENGINE_MODEL) -> str:
    """Resolve the engine model name. Single source of truth for every consumer."""
    for name in _ENGINE_MODEL_ENV_PRECEDENCE:
        value = os.getenv(name)
        if value and value.strip():
            if name in _DEPRECATED_ENGINE_MODEL_ENVS:
                logging.getLogger(__name__).warning(
                    "%s is deprecated; use YASHIGANI_KUROSHIO_MODEL or KUROSHIO_MODEL. "
                    "The old name still works and will continue to.",
                    name,
                )
            return value.strip()
    return default


def resolve_engine_url(default: str = DEFAULT_ENGINE_URL) -> str:
    """Resolve the inference-engine base URL from the environment.

    Single source of truth for every consumer. Prefers the KUROSHIO names,
    falls back to the OLLAMA ones, warns once per deprecated name so an
    operator learns the rename exists without anything breaking.
    """
    for name in _ENGINE_URL_ENV_PRECEDENCE:
        value = os.getenv(name)
        if value and value.strip():
            if name in _DEPRECATED_ENGINE_URL_ENVS:
                logging.getLogger(__name__).warning(
                    "%s is deprecated; use YASHIGANI_KUROSHIO_URL or KUROSHIO_BASE_URL. "
                    "The old name still works and will continue to.",
                    name,
                )
            return validate_engine_url(value.strip()).rstrip("/")
    return validate_engine_url(default).rstrip("/")

logger = logging.getLogger(__name__)

# Default request timeout mirrors the classifier's historical default.
_DEFAULT_TIMEOUT = 30.0

# YSG-RISK-257: hard ceiling on the CONNECT phase, decoupled from the (often
# much longer) read timeout that a caller passes for model-generation latency.
# A backend that is completely unreachable (TCP refused / host down / no
# listener) must fail in seconds, not wait out the full read timeout meant
# for a slow-but-alive model. Never raised above the caller's own timeout.
_CONNECT_TIMEOUT_CEILING = 5.0


def _is_mesh_url(base_url: str) -> bool:
    """True when *base_url* requires the internal-mesh mTLS client."""
    return base_url.strip().lower().startswith("https://")


def _is_unix_url(base_url: str) -> bool:
    return base_url.strip().lower().startswith("unix:")


def _build_timeout(timeout: float | httpx.Timeout) -> httpx.Timeout:
    """Normalize *timeout* into an explicit httpx.Timeout with a fast-failing
    connect phase (YSG-RISK-257 fail-fast hardening).

    A bare float applies the SAME duration to connect/read/write/pool, which
    means a fully dead backend (nothing listening) waits just as long as a
    slow-but-alive one before failing. Splitting connect off to a short,
    fixed ceiling makes "backend unreachable" fail fast while preserving the
    caller's intended read timeout for "backend alive but slow to respond".
    """
    if isinstance(timeout, httpx.Timeout):
        return timeout
    connect = min(float(timeout), _CONNECT_TIMEOUT_CEILING)
    return httpx.Timeout(float(timeout), connect=connect)


def ollama_sync_client(
    base_url: str, *, timeout: "float | httpx.Timeout" = _DEFAULT_TIMEOUT,
) -> httpx.Client:
    """Return a sync httpx client appropriate for *base_url*.

    https → internal mesh mTLS client (presents this service's leaf).
    http  → plain client (legacy/dev path, unchanged behaviour).

    ``timeout`` accepts a plain float or an ``httpx.Timeout`` (needed by the
    long-running model-pull stream). A bare float is normalized via
    :func:`_build_timeout` so the connect phase fails fast even when the
    read timeout is long (YSG-RISK-257).
    """
    timeout = _build_timeout(timeout)
    if _is_unix_url(base_url):
        from yashigani.pki.client import internal_httpx_uds_sync_client, split_unix_url  # noqa: PLC0415
        client = internal_httpx_uds_sync_client(split_unix_url(base_url.strip())[0])
        client.timeout = timeout
        return client
    if _is_mesh_url(base_url):
        # Lazy import: pki.client pulls in ssl-context machinery that must not
        # be a hard import cost for test environments using http:// URLs.
        from yashigani.pki.client import internal_httpx_sync_client  # noqa: PLC0415
        client = internal_httpx_sync_client()
        client.timeout = timeout  # httpx TimeoutTypes — float or Timeout
        return client
    return httpx.Client(timeout=timeout)


def ollama_async_client(
    base_url: str, *, timeout: "float | httpx.Timeout" = _DEFAULT_TIMEOUT,
) -> httpx.AsyncClient:
    """Async variant of :func:`ollama_sync_client` (same scheme rule)."""
    timeout = _build_timeout(timeout)
    if _is_unix_url(base_url):
        from yashigani.pki.client import internal_httpx_uds_client, split_unix_url  # noqa: PLC0415
        aclient = internal_httpx_uds_client(split_unix_url(base_url.strip())[0])
        aclient.timeout = timeout
        return aclient
    if _is_mesh_url(base_url):
        from yashigani.pki.client import internal_httpx_client  # noqa: PLC0415
        client = internal_httpx_client()
        client.timeout = timeout  # httpx TimeoutTypes — float or Timeout
        return client
    return httpx.AsyncClient(timeout=timeout)


def ollama_post_json(
    base_url: str,
    path: str,
    payload: dict,
    *,
    timeout: float = _DEFAULT_TIMEOUT,
) -> dict:
    """POST *payload* as JSON to ``<base_url><path>`` and return the JSON body.

    Raises ``httpx.HTTPError`` (connect/timeout/status) on failure — callers
    keep their existing fail-closed handling.
    """
    url = f"{base_url.rstrip('/')}{path}"
    with ollama_sync_client(base_url, timeout=timeout) as client:
        resp = client.post(url, json=payload)
        resp.raise_for_status()
        result: dict = resp.json()
        return result


def ollama_get_json(
    base_url: str,
    path: str,
    *,
    timeout: float = 5.0,
) -> Optional[dict]:
    """GET ``<base_url><path>`` and return the JSON body, or None on any error.

    Mirrors the historical best-effort semantics of ``available_models`` /
    ``health_check`` (errors → None, never raises).
    """
    url = f"{base_url.rstrip('/')}{path}"
    try:
        with ollama_sync_client(base_url, timeout=timeout) as client:
            resp = client.get(url)
            if resp.status_code != 200:
                return None
            result: dict = resp.json()
            return result
    except Exception as exc:  # noqa: BLE001 — best-effort probe by contract
        logger.debug("ollama_get_json: %s unreachable: %s", url, exc)
        return None


__all__ = [
    "EngineUrlError",
    "validate_engine_url",
    "ollama_async_client",
    "ollama_get_json",
    "ollama_post_json",
    "ollama_sync_client",
]
