# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Stage C.4 — UNIX-socket transport: permissions, stale-socket handling, mTLS,
inner-hop wiring. Throwaway sockets and a throwaway CA only; no llama-server."""

from __future__ import annotations

import datetime
import os
import socket
import ssl
import stat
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

from kuroshio.transport import (
    INNER_SOCKET_DIR_ENV,
    TLS_CA_ENV,
    TLS_CERT_ENV,
    TLS_KEY_ENV,
    UDS_PATH_ENV,
    UdsServeConfig,
    UdsSetupError,
    bind_private_socket,
    build_server_ssl_context,
    ensure_private_dir,
    inner_socket_dir_from_env,
    remove_stale_socket,
)


def _short_dir(tmp_path: Path) -> Path:
    # AF_UNIX paths are limited (~104 bytes on macOS); pytest tmp_path can exceed it,
    # so use the OS temp root ($TMPDIR) directly.
    import tempfile

    return Path(tempfile.mkdtemp(prefix="kc4-"))


@pytest.fixture()
def sockdir(tmp_path: Path):
    import shutil

    d = _short_dir(tmp_path)
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


# ---- directory / stale-socket / bind ------------------------------------------------


def test_ensure_private_dir_is_0700_even_under_permissive_umask(sockdir: Path) -> None:
    old = os.umask(0)
    try:
        ensure_private_dir(sockdir / "a" / "b")
    finally:
        os.umask(old)
    assert _mode(sockdir / "a" / "b") == 0o700


def test_ensure_private_dir_tightens_a_loose_dir_we_own(sockdir: Path) -> None:
    d = sockdir / "loose"
    d.mkdir()
    os.chmod(d, 0o777)
    ensure_private_dir(d)
    assert _mode(d) == 0o700


def test_ensure_private_dir_refuses_a_symlink(sockdir: Path) -> None:
    real = sockdir / "real"
    real.mkdir()
    (sockdir / "link").symlink_to(real)
    with pytest.raises(UdsSetupError, match="not a directory"):
        ensure_private_dir(sockdir / "link")


def test_bind_private_socket_is_0600_in_a_0700_dir_under_loose_umask(sockdir: Path) -> None:
    old = os.umask(0)
    try:
        s = bind_private_socket(sockdir / "d" / "e.sock")
    finally:
        os.umask(old)
    try:
        assert _mode(sockdir / "d" / "e.sock") == 0o600
        assert _mode(sockdir / "d") == 0o700
    finally:
        s.close()


def test_bind_restores_the_process_umask(sockdir: Path) -> None:
    old = os.umask(0o022)
    try:
        bind_private_socket(sockdir / "e.sock").close()
        assert os.umask(0o022) == 0o022
    finally:
        os.umask(old)


def test_bind_removes_a_stale_socket_left_by_a_dead_listener(sockdir: Path) -> None:
    path = sockdir / "e.sock"
    first = bind_private_socket(path)
    first.close()  # listener gone, file left behind (what a SIGKILL leaves)
    assert path.exists()
    second = bind_private_socket(path)
    try:
        c = socket.socket(socket.AF_UNIX)
        c.connect(str(path))  # the NEW listener is reachable
        c.close()
    finally:
        second.close()


def test_bind_refuses_to_take_over_a_live_listener(sockdir: Path) -> None:
    path = sockdir / "e.sock"
    live = bind_private_socket(path)
    try:
        with pytest.raises(UdsSetupError, match="live listener"):
            bind_private_socket(path)
    finally:
        live.close()


def test_stale_cleanup_never_unlinks_a_regular_file(sockdir: Path) -> None:
    f = sockdir / "e.sock"
    f.write_text("precious")
    with pytest.raises(UdsSetupError, match="not a socket"):
        bind_private_socket(f)
    assert f.read_text() == "precious"


def test_bind_requires_an_absolute_path() -> None:
    with pytest.raises(UdsSetupError, match="absolute"):
        bind_private_socket(Path("relative.sock"))


def test_bind_wraps_an_overlong_path_as_setup_error(sockdir: Path) -> None:
    with pytest.raises(UdsSetupError):
        bind_private_socket(sockdir / ("x" * 300 + ".sock"))


def test_remove_stale_socket_missing_is_noop(sockdir: Path) -> None:
    remove_stale_socket(sockdir / "nope.sock")


# ---- config -----------------------------------------------------------------------


def test_config_unset_is_none() -> None:
    assert UdsServeConfig.from_env({}) is None


def test_config_path_without_tls_material_fails_closed() -> None:
    with pytest.raises(UdsSetupError, match="mTLS is mandatory"):
        UdsServeConfig.from_env({UDS_PATH_ENV: "/x/e.sock"})
    with pytest.raises(UdsSetupError, match=TLS_CA_ENV):
        UdsServeConfig.from_env({UDS_PATH_ENV: "/x/e.sock", TLS_CERT_ENV: "c", TLS_KEY_ENV: "k"})


def test_config_tls_material_without_path_fails_closed() -> None:
    with pytest.raises(UdsSetupError, match=UDS_PATH_ENV):
        UdsServeConfig.from_env({TLS_CERT_ENV: "c"})


def test_config_complete() -> None:
    cfg = UdsServeConfig.from_env({UDS_PATH_ENV: "/x/e.sock", TLS_CERT_ENV: "c", TLS_KEY_ENV: "k", TLS_CA_ENV: "a"})
    assert cfg == UdsServeConfig(Path("/x/e.sock"), Path("c"), Path("k"), Path("a"))


def test_inner_socket_dir_env() -> None:
    assert inner_socket_dir_from_env({}) is None
    assert inner_socket_dir_from_env({INNER_SOCKET_DIR_ENV: "/a/b"}) == Path("/a/b")
    with pytest.raises(UdsSetupError, match="absolute"):
        inner_socket_dir_from_env({INNER_SOCKET_DIR_ENV: "rel"})


# ---- throwaway PKI + real mTLS over a UDS -----------------------------------------------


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


def _mk_leaf(ca_key, ca_cert, cn: str, dns: str | None, path: Path) -> tuple[Path, Path]:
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
    cp, kp = path / f"{cn}.crt", path / f"{cn}.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return cp, kp


@pytest.fixture()
def pki(sockdir: Path) -> dict[str, Any]:
    ca_key, ca_cert = _mk_ca("good-ca")
    other_key, other_cert = _mk_ca("rogue-ca")
    ca_path = sockdir / "ca.crt"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv = _mk_leaf(ca_key, ca_cert, "srv", "kuroshio-engine", sockdir)
    cli = _mk_leaf(ca_key, ca_cert, "cli", None, sockdir)
    rogue = _mk_leaf(other_key, other_cert, "rogue", None, sockdir)
    return {"ca": ca_path, "srv": srv, "cli": cli, "rogue": rogue}


def test_server_context_is_tls13_and_requires_client_cert(pki: dict[str, Any]) -> None:
    ctx = build_server_ssl_context(pki["srv"][0], pki["srv"][1], pki["ca"])
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_server_context_missing_material_fails_closed(pki: dict[str, Any], sockdir: Path) -> None:
    with pytest.raises(UdsSetupError, match="missing"):
        build_server_ssl_context(sockdir / "nope.crt", pki["srv"][1], pki["ca"])


def _serve_in_thread(sockdir: Path, pki: dict[str, Any], app: Any):
    import uvicorn

    path = sockdir / "front.sock"
    sock = bind_private_socket(path)
    ctx = build_server_ssl_context(pki["srv"][0], pki["srv"][1], pki["ca"])
    cfg = uvicorn.Config(
        app, ssl_certfile=str(pki["srv"][0]), ssl_keyfile=str(pki["srv"][1]), log_level="error",
    )
    cfg.load()
    cfg.ssl = ctx
    server = uvicorn.Server(cfg)
    t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started
    return path, server, t, sock


async def _ok_app(scope, receive, send):  # type: ignore[no-untyped-def]
    if scope["type"] != "http":
        return
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


def _client_ctx(ca: Path, leaf: tuple[Path, Path] | None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(ca))
    if leaf is not None:
        ctx.load_cert_chain(str(leaf[0]), str(leaf[1]))
    return ctx


def test_mtls_over_uds_accepts_trusted_client_and_rejects_the_rest(sockdir: Path, pki: dict[str, Any]) -> None:
    path, server, t, sock = _serve_in_thread(sockdir, pki, _ok_app)
    try:
        def get(ctx: ssl.SSLContext) -> httpx.Response:
            with httpx.Client(transport=httpx.HTTPTransport(uds=str(path), verify=ctx)) as c:
                return c.get("https://kuroshio-engine/x")

        # trusted client cert -> served
        r = get(_client_ctx(pki["ca"], pki["cli"]))
        assert (r.status_code, r.text) == (200, "ok")
        # no client cert -> handshake refused (the cert IS the identity)
        with pytest.raises(httpx.HTTPError):
            get(_client_ctx(pki["ca"], None))
        # client cert from a different CA -> refused
        with pytest.raises(httpx.HTTPError):
            get(_client_ctx(pki["ca"], pki["rogue"]))
        # plaintext HTTP on the same socket -> never served
        with pytest.raises(httpx.HTTPError):
            with httpx.Client(transport=httpx.HTTPTransport(uds=str(path))) as c:
                c.get("http://kuroshio-engine/x")
        # the socket itself is owner-only
        assert _mode(path) == 0o600
    finally:
        server.should_exit = True
        t.join(5)
        sock.close()


# ---- serve_uds.build_server: end-to-end through the real entrypoint -----------------


def test_build_server_serves_the_real_app_over_mtls_uds(sockdir: Path, pki: dict[str, Any]) -> None:
    from kuroshio.serve_uds import build_server

    env = {
        "YSG_KUROSHIO_ROLE": "classifier",
        "YSG_KUROSHIO_BLOB_STORE_ROOT": str(sockdir / "blobs"),
        "YSG_KUROSHIO_LLAMA_SERVER_SHA256": "a85c95ca6f5aa38c32f8ad470dba2b660e861f05a30d681b77e2bbe3bb2f5dab",
        UDS_PATH_ENV: str(sockdir / "run" / "engine.sock"),
        TLS_CERT_ENV: str(pki["srv"][0]), TLS_KEY_ENV: str(pki["srv"][1]), TLS_CA_ENV: str(pki["ca"]),
    }
    server, sock, cfg = build_server(env)
    server.config.log_level = "error"
    t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    t.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        assert server.started
        assert _mode(cfg.socket_path) == 0o600 and _mode(cfg.socket_path.parent) == 0o700
        with httpx.Client(
            transport=httpx.HTTPTransport(uds=str(cfg.socket_path), verify=_client_ctx(pki["ca"], pki["cli"]))
        ) as c:
            assert c.get("https://kuroshio-engine/healthz").status_code == 200
        with pytest.raises(httpx.HTTPError):
            with httpx.Client(
                transport=httpx.HTTPTransport(uds=str(cfg.socket_path), verify=_client_ctx(pki["ca"], None))
            ) as c:
                c.get("https://kuroshio-engine/healthz")
        # TLS 1.2 is refused: build_server must install OUR context (TLS 1.3 floor),
        # not uvicorn's permissive default.
        old = _client_ctx(pki["ca"], pki["cli"])
        old.minimum_version = ssl.TLSVersion.TLSv1_2
        old.maximum_version = ssl.TLSVersion.TLSv1_2
        with pytest.raises(httpx.HTTPError):
            with httpx.Client(transport=httpx.HTTPTransport(uds=str(cfg.socket_path), verify=old)) as c:
                c.get("https://kuroshio-engine/healthz")
    finally:
        server.should_exit = True
        t.join(5)
        sock.close()


def test_build_server_without_uds_config_fails_closed() -> None:
    from kuroshio.serve_uds import build_server

    with pytest.raises(UdsSetupError, match="nothing to serve"):
        build_server({"YSG_KUROSHIO_ROLE": "classifier"})


# ---- inner hop: shim -> llama-server over a plain UDS -----------------------------------


def test_uds_base_url_roundtrips_and_routes_over_the_socket(sockdir: Path) -> None:
    import asyncio

    import uvicorn

    from kuroshio.upstream import HttpxUpstreamClient, uds_base_url

    async def app(scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] != "http":
            return
        if scope["path"] == "/completion":
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"text/event-stream")]})
            await send({"type": "http.response.body", "body": b"data: {\"a\": 1}\n\ndata: [DONE]\n\n"})
        else:
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"path": "' + scope["path"].encode() + b'"}'})

    sock = bind_private_socket(sockdir / "in" / "llama.sock")
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)

    async def go() -> tuple[Any, list[str]]:
        client = HttpxUpstreamClient()
        base = uds_base_url(str(sockdir / "in" / "llama.sock"))
        try:
            j = await client.request_json(f"{base}/embedding", {"x": 1})
            lines = [ln async for ln in client.stream_lines(f"{base}/completion", {"x": 1})]
            return j, lines
        finally:
            await client.aclose()

    try:
        j, lines = asyncio.run(go())
    finally:
        server.should_exit = True
        t.join(5)
        sock.close()
    assert j == {"path": "/embedding"}
    assert lines[0] == 'data: {"a": 1}' and "data: [DONE]" in lines


def test_http_readiness_probe_polls_over_the_socket(sockdir: Path) -> None:
    import uvicorn

    from kuroshio.supervisor.readiness import HttpReadinessProbe

    async def app(scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] != "http":
            return
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    sock = bind_private_socket(sockdir / "p" / "llama.sock")
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    try:
        HttpReadinessProbe(timeout_seconds=3).wait_until_ready(0, socket_path=str(sockdir / "p" / "llama.sock"))
    finally:
        server.should_exit = True
        t.join(5)
        sock.close()


def test_http_readiness_probe_fails_closed_when_no_listener(sockdir: Path) -> None:
    from kuroshio.supervisor.readiness import HttpReadinessProbe
    from kuroshio.supervisor.supervisor import BackendNotReadyError

    with pytest.raises(BackendNotReadyError, match="did not report ready"):
        HttpReadinessProbe(timeout_seconds=0.5, poll_interval_seconds=0.1).wait_until_ready(
            0, socket_path=str(sockdir / "none.sock")
        )
