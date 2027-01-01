# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Stage C.4 — V-6 resolver guard + mTLS-over-UDS client factory.

V-6: a raw engine URL (http://, bare host, loopback port) reaches the engine
PAST the Caddy auth front. The resolver accepts ONLY the Caddy front or a
``unix://`` socket URL, with no opt-out. The factory half is proven against a
throwaway CA and a real uvicorn listener on a throwaway UNIX socket (no engine).
"""

from __future__ import annotations

import asyncio
import datetime
import shutil
import socket
import ssl
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from yashigani.inspection._ollama_transport import (
    EngineUrlError,
    ollama_async_client,
    ollama_post_json,
    ollama_sync_client,
    resolve_engine_url,
    validate_engine_url,
)
from yashigani.pki.client import (
    ENGINE_UDS_TLS_SERVER_NAME,
    internal_httpx_uds_client,
    internal_httpx_uds_sync_client,
    split_unix_url,
)
from yashigani.pki.identity import ServiceIdentity

_ENV = ("YASHIGANI_KUROSHIO_URL", "KUROSHIO_BASE_URL", "YASHIGANI_OLLAMA_URL", "OLLAMA_BASE_URL")


@pytest.fixture(autouse=True)
def _clear(monkeypatch: pytest.MonkeyPatch) -> None:
    for n in _ENV:
        monkeypatch.delenv(n, raising=False)


# ---- the guard ---------------------------------------------------------------------


@pytest.mark.parametrize("url", [
    "https://caddy:11435/ollama",
    "https://caddy:11435/ollama/",
    "https://caddy:11436/kuroshio",
    "https://caddy:11436/kuroshio/api",
    "https://yashigani-caddy-mesh:11435/ollama",
    "unix:///run/kuroshio/engine.sock",
    "unix:///run/kuroshio/engine.sock/api/tags",
])
def test_sanctioned_urls_pass(url: str) -> None:
    assert validate_engine_url(url) == url


@pytest.mark.parametrize("url", [
    "http://ollama:11434",                      # the old default: raw engine
    "http://127.0.0.1:11434",                   # loopback repoint
    "http://localhost:39001",                   # a llama-server port
    "http://caddy:11435/ollama",                # right host, no TLS
    "https://caddy:11434/ollama",               # wrong port
    "https://caddy:80/ollama",
    "https://caddy/ollama",                     # no port
    "https://evil:11435/ollama",                # not the Caddy front
    "https://caddy.evil.example:11435/ollama",  # suffix trick
    "https://caddy:11435/ollamax",              # prefix trick
    "https://caddy:11435/",                     # not an engine route
    "https://caddy:11435/other",
    "https://user@caddy:11435/ollama",          # userinfo
    "https://evil@caddy:11435@evil/ollama",
    "unix://host/run/e.sock",                   # netloc
    "unix:relative.sock",
    "unix:///run/kuroshio/engine.txt",          # not a .sock
    "unix:///run/../etc/engine.sock",           # traversal
    "ftp://caddy:11435/ollama",
    "",
    "   ",
])
def test_raw_or_malformed_urls_are_rejected(url: str) -> None:
    with pytest.raises(EngineUrlError):
        validate_engine_url(url)


@pytest.mark.parametrize("name", _ENV)
def test_resolver_rejects_raw_url_from_every_env_name(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv(name, "http://127.0.0.1:11434")
    with pytest.raises(EngineUrlError, match="V-6"):
        resolve_engine_url()


def test_resolver_rejects_a_raw_default_argument() -> None:
    with pytest.raises(EngineUrlError):
        resolve_engine_url(default="http://ollama:11434")


def test_resolver_has_no_opt_out(monkeypatch: pytest.MonkeyPatch) -> None:
    import inspect

    assert list(inspect.signature(resolve_engine_url).parameters) == ["default"]
    for flag in ("YASHIGANI_ALLOW_RAW_ENGINE_URL", "YSG_ALLOW_RAW_ENGINE_URL", "YASHIGANI_ENGINE_URL_UNSAFE"):
        monkeypatch.setenv(flag, "1")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://ollama:11434")
    with pytest.raises(EngineUrlError):
        resolve_engine_url()


def test_resolver_accepts_unix_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUROSHIO_BASE_URL", "unix:///run/kuroshio/engine.sock")
    assert resolve_engine_url() == "unix:///run/kuroshio/engine.sock"


def test_split_unix_url() -> None:
    assert split_unix_url("unix:///run/k/e.sock") == ("/run/k/e.sock", "/")
    assert split_unix_url("unix:///run/k/e.sock/api/tags") == ("/run/k/e.sock", "/api/tags")
    assert split_unix_url("unix:///run/a.sock.d/e.sock/x") == ("/run/a.sock.d/e.sock", "/x")


# ---- the mTLS-over-UDS client factory -------------------------------------------------


def _mk_ca(cn: str):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _mk_leaf(ca_key, ca_cert, cn: str, dns: str | None, d: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (
        x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(hours=1))
    )
    if dns:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
    cert = b.sign(ca_key, hashes.SHA256())
    cp, kp = d / f"{cn}.crt", d / f"{cn}.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return cp, kp


def _identity(d: Path, ca: Path, leaf: tuple[Path, Path]) -> ServiceIdentity:
    return ServiceIdentity(
        name="gateway", dns_sans=("gateway",), purpose="t", mtls_capable=True, bootstrap_token_sha256="",
        revoked=False, spiffe_id="spiffe://yashigani.internal/gateway",
        cert_path=leaf[0], key_path=leaf[1], ca_root_path=ca,
    )


async def _app(scope, receive, send):  # type: ignore[no-untyped-def]
    if scope["type"] != "http":
        return
    body = b'{"path": "' + scope["path"].encode() + b'"}'
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})


@pytest.fixture()
def uds_server():
    import uvicorn

    d = Path(tempfile.mkdtemp(prefix="yc4-"))
    ca_key, ca_cert = _mk_ca("good")
    ca = d / "ca.crt"
    ca.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv = _mk_leaf(ca_key, ca_cert, "srv", ENGINE_UDS_TLS_SERVER_NAME, d)
    bad_srv = _mk_leaf(ca_key, ca_cert, "badsrv", "some-other-name", d)
    cli = _mk_leaf(ca_key, ca_cert, "cli", None, d)
    r_key, r_cert = _mk_ca("rogue")
    rogue = _mk_leaf(r_key, r_cert, "rogue", None, d)

    servers: list[tuple[Any, threading.Thread, socket.socket]] = []

    def start(srv_leaf: tuple[Path, Path], name: str) -> str:
        path = d / f"{name}.sock"
        s = socket.socket(socket.AF_UNIX)
        s.bind(str(path))
        s.listen(16)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(srv_leaf[0]), str(srv_leaf[1]))
        ctx.load_verify_locations(cafile=str(ca))
        ctx.verify_mode = ssl.CERT_REQUIRED
        cfg = uvicorn.Config(_app, ssl_certfile=str(srv_leaf[0]), ssl_keyfile=str(srv_leaf[1]), log_level="error")
        cfg.load()
        cfg.ssl = ctx
        server = uvicorn.Server(cfg)
        t = threading.Thread(target=server.run, kwargs={"sockets": [s]}, daemon=True)
        t.start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        assert server.started
        servers.append((server, t, s))
        return str(path)

    yield {"d": d, "ca": ca, "cli": cli, "rogue": rogue, "good": start(srv, "good"), "bad": start(bad_srv, "bad")}
    for server, t, s in servers:
        server.should_exit = True
        t.join(5)
        s.close()
    shutil.rmtree(d, ignore_errors=True)


def test_uds_sync_client_speaks_mtls_and_accepts_both_url_forms(uds_server: dict[str, Any]) -> None:
    ident = _identity(uds_server["d"], uds_server["ca"], uds_server["cli"])
    sock = uds_server["good"]
    with internal_httpx_uds_sync_client(sock, identity=ident) as c:
        assert c.get("/a").json() == {"path": "/a"}
        assert c.get(f"https://{ENGINE_UDS_TLS_SERVER_NAME}/b").json() == {"path": "/b"}
        assert c.get(f"unix://{sock}/api/tags").json() == {"path": "/api/tags"}
        # a unix URL naming a DIFFERENT socket is refused, never silently dialled
        with pytest.raises(ValueError, match="bound to"):
            c.get(f"unix://{uds_server['bad']}/x")


def test_uds_async_client_speaks_mtls(uds_server: dict[str, Any]) -> None:
    ident = _identity(uds_server["d"], uds_server["ca"], uds_server["cli"])
    sock = uds_server["good"]

    async def go() -> Any:
        async with internal_httpx_uds_client(sock, identity=ident) as c:
            return (await c.get(f"unix://{sock}/api/tags")).json()

    assert asyncio.run(go()) == {"path": "/api/tags"}


def test_uds_client_rejects_a_server_whose_cert_san_does_not_match(uds_server: dict[str, Any]) -> None:
    ident = _identity(uds_server["d"], uds_server["ca"], uds_server["cli"])
    with internal_httpx_uds_sync_client(uds_server["bad"], identity=ident) as c:
        with pytest.raises(httpx.HTTPError):
            c.get("/x")


def test_server_refuses_a_client_with_a_rogue_ca_cert(uds_server: dict[str, Any]) -> None:
    ident = _identity(uds_server["d"], uds_server["ca"], uds_server["rogue"])
    with internal_httpx_uds_sync_client(uds_server["good"], identity=ident) as c:
        with pytest.raises(httpx.HTTPError):
            c.get("/x")


def test_ollama_transport_routes_unix_urls_through_the_uds_factory(
    uds_server: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from yashigani.pki import client as pki_client

    ident = _identity(uds_server["d"], uds_server["ca"], uds_server["cli"])
    real_ctx = pki_client.client_ssl_context
    monkeypatch.setattr(pki_client, "client_ssl_context", lambda identity=None: real_ctx(ident))
    base = f"unix://{uds_server['good']}"
    assert ollama_post_json(base, "/api/chat", {"a": 1}) == {"path": "/api/chat"}
    with ollama_sync_client(base) as c:
        assert c.get(f"{base}/api/tags").json() == {"path": "/api/tags"}

    async def go() -> Any:
        async with ollama_async_client(base) as ac:
            return (await ac.get(f"{base}/api/ps")).json()

    assert asyncio.run(go()) == {"path": "/api/ps"}
