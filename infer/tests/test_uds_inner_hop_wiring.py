# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Stage C.4 inner hop wiring: supervisor -> llama-server over a UNIX socket.
Fakes only (no llama-server); the fake probe creates the socket file the real
child would, so the supervisor's permission hardening is observable."""

from __future__ import annotations

import os
import shutil
import socket
import stat
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.conftest import FakeProcessRunner, FakeUpstreamClient
from tests.fixtures.gguf_builder import DEFAULT_CHAT_TEMPLATE
from kuroshio.app import create_app
from kuroshio.models import Provenance, ProvenanceKind, ResolvedModel
from kuroshio.supervisor.supervisor import BackendNotReadyError, LoadConfig, Supervisor
from kuroshio.upstream import UDS_SCHEME, uds_base_url


class _SocketCreatingProbe:
    """Stands in for the real child: creates a 0666 socket at the requested path."""

    def __init__(self, *, never_ready: bool = False) -> None:
        self.calls: list[tuple[int, str | None]] = []
        self._never_ready = never_ready
        self._socks: list[socket.socket] = []

    def wait_until_ready(self, port: int, *, socket_path: str | None = None) -> None:
        self.calls.append((port, socket_path))
        if socket_path is not None:
            s = socket.socket(socket.AF_UNIX)
            s.bind(socket_path)
            os.chmod(socket_path, 0o666)  # what an unrestricted child would leave
            self._socks.append(s)
        if self._never_ready:
            raise BackendNotReadyError("never ready")

    def close(self) -> None:
        for s in self._socks:
            s.close()


@pytest.fixture()
def sdir():
    d = Path(tempfile.mkdtemp(prefix="kc4s-"))
    yield d / "inner"
    shutil.rmtree(d, ignore_errors=True)


def _model(sha: str = "a" * 64) -> ResolvedModel:
    return ResolvedModel(
        sha256=sha, blob_path=Path("/blobs/x.gguf"),
        metadata={"name": "m:1", "chat_template": DEFAULT_CHAT_TEMPLATE},
        provenance=Provenance(kind=ProvenanceKind.LOCAL_FILE, origin="x", sha256=sha),
    )


def _mode(p: Path | str) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def test_build_args_uds_binds_the_socket_and_has_no_tcp_listener() -> None:
    sup = Supervisor(process_runner=FakeProcessRunner())
    args = sup.build_args(_model(), LoadConfig(), 0, "/run/k/llama.sock")
    assert args[args.index("--host") + 1] == "/run/k/llama.sock"
    assert "--port" not in args
    assert "127.0.0.1" not in args


def test_build_args_default_tcp_is_unchanged() -> None:
    args = Supervisor(process_runner=FakeProcessRunner()).build_args(_model(), LoadConfig(), 4242)
    assert args[args.index("--host") + 1] == "127.0.0.1"
    assert args[args.index("--port") + 1] == "4242"


def test_load_in_uds_mode_uses_a_private_dir_and_restricts_the_socket(sdir: Path) -> None:
    probe = _SocketCreatingProbe()
    runner = FakeProcessRunner()
    sup = Supervisor(process_runner=runner, readiness_probe=probe, socket_dir=sdir)
    try:
        inst = sup.load(_model(), LoadConfig())
        assert inst.socket_path is not None and inst.socket_path.startswith(str(sdir))
        assert probe.calls == [(0, inst.socket_path)]
        assert _mode(sdir) == 0o700
        assert _mode(inst.socket_path) == 0o600  # child left 0666; supervisor tightened it
        spawn_args = runner.spawned[0]["args"]
        assert spawn_args[spawn_args.index("--host") + 1] == inst.socket_path
        assert "--port" not in spawn_args
        # unload removes the socket file
        assert sup.unload(inst.sha256) is True
        assert not os.path.exists(inst.socket_path)
    finally:
        probe.close()


def test_two_loads_get_distinct_sockets(sdir: Path) -> None:
    probe = _SocketCreatingProbe()
    sup = Supervisor(process_runner=FakeProcessRunner(), readiness_probe=probe, socket_dir=sdir)
    try:
        a = sup.load(_model("a" * 64), LoadConfig())
        b = sup.load(_model("b" * 64), LoadConfig())
        assert a.socket_path != b.socket_path
    finally:
        probe.close()


def test_failed_readiness_terminates_child_and_removes_socket(sdir: Path) -> None:
    probe = _SocketCreatingProbe(never_ready=True)
    runner = FakeProcessRunner()
    sup = Supervisor(process_runner=runner, readiness_probe=probe, socket_dir=sdir)
    try:
        with pytest.raises(BackendNotReadyError):
            sup.load(_model(), LoadConfig())
        assert runner.handles[0].terminate_calls == 1
        assert list(sdir.glob("*.sock")) == []
        assert sup.resident_shas == []
    finally:
        probe.close()


def test_missing_socket_after_ready_fails_closed(sdir: Path) -> None:
    class _ReadyButNoSocket:
        def wait_until_ready(self, port: int, *, socket_path: str | None = None) -> None:
            return

    runner = FakeProcessRunner()
    sup = Supervisor(process_runner=runner, readiness_probe=_ReadyButNoSocket(), socket_dir=sdir)
    with pytest.raises(BackendNotReadyError, match="cannot restrict"):
        sup.load(_model(), LoadConfig())
    assert runner.handles[0].terminate_calls == 1
    assert sup.resident_shas == []


def test_loose_preexisting_socket_dir_is_tightened(sdir: Path) -> None:
    sdir.mkdir(parents=True)
    os.chmod(sdir, 0o777)
    probe = _SocketCreatingProbe()
    sup = Supervisor(process_runner=FakeProcessRunner(), readiness_probe=probe, socket_dir=sdir)
    try:
        sup.load(_model(), LoadConfig())
        assert _mode(sdir) == 0o700
    finally:
        probe.close()


# ---- app: URL handed to the upstream client, incl. the traversal guard ---------------


def _app(sdir: Path, tmp_blob_store, probe) :
    sup = Supervisor(process_runner=FakeProcessRunner(), readiness_probe=probe, socket_dir=sdir)
    up = FakeUpstreamClient(json_response={"ok": True})
    return create_app(blob_store=tmp_blob_store, supervisor=sup, upstream=up), sup, up


@pytest.fixture()
def stored_model(tmp_blob_store, tmp_path, minimal_gguf_bytes):
    src = tmp_path / "m.gguf"
    src.write_bytes(minimal_gguf_bytes)
    return tmp_blob_store.put_from_path(
        src,
        metadata={"name": "llama3:8b", "family": "llama", "quantization_level": "Q4_K_M",
                  "chat_template": DEFAULT_CHAT_TEMPLATE},
        provenance=Provenance(kind=ProvenanceKind.LOCAL_FILE, origin=str(src), sha256=""),
    )


def test_app_addresses_a_socket_instance_by_unix_url(sdir: Path, tmp_blob_store, stored_model) -> None:
    probe = _SocketCreatingProbe()
    try:
        app, sup, up = _app(sdir, tmp_blob_store, probe)
        inst = sup.load(stored_model, LoadConfig())
        resp = TestClient(app).post("/v1/chat/completions", json={"model": "llama3:8b", "messages": []})
        assert resp.status_code == 200
        assert up.requested_urls == [uds_base_url(inst.socket_path) + "/v1/chat/completions"]
        assert up.requested_urls[0].startswith(UDS_SCHEME)
    finally:
        probe.close()


@pytest.mark.parametrize("evil", ["%2e%2e/slots/0", "%2e%2e/%2e%2e/slots/0", "a/%2e%2e/%2e%2e/slots/0"])
def test_v1_traversal_guard_holds_for_socket_instances(sdir: Path, tmp_blob_store, stored_model, evil: str) -> None:
    probe = _SocketCreatingProbe()
    try:
        app, sup, up = _app(sdir, tmp_blob_store, probe)
        sup.load(stored_model, LoadConfig())
        resp = TestClient(app).post(f"/v1/{evil}", json={"model": "llama3:8b", "messages": []})
        assert resp.status_code == 400
        assert up.requested_urls == []  # never forwarded
    finally:
        probe.close()


def test_entrypoint_wires_the_inner_socket_dir(tmp_path: Path) -> None:
    from kuroshio.entrypoint import create_asgi_app

    d = tmp_path / "ctl"
    _pin = "a85c95ca6f5aa38c32f8ad470dba2b660e861f05a30d681b77e2bbe3bb2f5dab"
    app = create_asgi_app({
        "YSG_KUROSHIO_ROLE": "classifier", "YSG_KUROSHIO_BLOB_STORE_ROOT": str(tmp_path / "b"),
        "YSG_KUROSHIO_LLAMA_SERVER_SHA256": _pin,
        "YSG_KUROSHIO_INNER_SOCKET_DIR": str(d),
    })
    assert app.state.supervisor._socket_dir == d
    app2 = create_asgi_app({"YSG_KUROSHIO_ROLE": "classifier", "YSG_KUROSHIO_BLOB_STORE_ROOT": str(tmp_path / "b"), "YSG_KUROSHIO_LLAMA_SERVER_SHA256": _pin})
    assert app2.state.supervisor._socket_dir is None
