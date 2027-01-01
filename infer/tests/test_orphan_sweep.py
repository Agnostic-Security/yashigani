# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""G-3: startup orphan sweep for engine children left by a SIGKILLed supervisor.

Nothing here spawns a process or sends a signal: inspector / kill / sleep are fakes.
"""

from __future__ import annotations

import os
import signal
import socket
import tempfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kuroshio.app import create_app
from kuroshio.supervisor import orphans
from kuroshio.supervisor.supervisor import LoadConfig, Supervisor
from tests.conftest import FakeProcessRunner
from tests.test_supervisor import _resolved_model


class FakeInspector:
    def __init__(self) -> None:
        self.procs: dict[int, tuple[str, str]] = {}  # pid -> (start, command)

    def start_token(self, pid: int) -> str | None:
        p = self.procs.get(pid)
        return p[0] if p else None

    def command(self, pid: int) -> str | None:
        p = self.procs.get(pid)
        return p[1] if p else None


@pytest.fixture()
def sockdir():
    d = Path(tempfile.mkdtemp(prefix=".ksock", dir=Path.home())).resolve()
    d.chmod(0o700)
    yield d
    import shutil

    shutil.rmtree(d, ignore_errors=True)


def _mk_sock(d: Path, name: str) -> Path:
    p = d / name
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(p))
    s.close()
    return p


def _sweep(d: Path, insp: FakeInspector, kills: list[tuple[int, int]], own_pid: int = 500) -> list[int]:
    def kill(pid: int, sig: int) -> None:
        kills.append((pid, sig))
        if sig == signal.SIGKILL or True:
            insp.procs.pop(pid, None)

    return orphans.sweep_orphans(d, inspector=insp, own_pid=own_pid, kill=kill, sleep=lambda _s: None)


def test_dead_owner_live_verified_child_is_terminated_and_cleaned(sockdir: Path) -> None:
    insp = FakeInspector()
    insp.procs[900] = ("Mon Jan  1 10:00:00 2027", "/opt/k/llama/llama-server --model x")
    sock = _mk_sock(sockdir, "llama-aaaaaaaaaaaa-bbbbbbbb.sock")
    orphans.record_child(str(sock), pid=900, binary="/opt/k/llama/llama-server", inspector=insp, owner_pid=400)
    kills: list[tuple[int, int]] = []
    assert _sweep(sockdir, insp, kills) == [900]
    assert kills[0] == (900, signal.SIGTERM)
    assert not sock.exists() and not orphans.pidfile_for(str(sock)).exists()


def test_pid_reuse_by_an_unrelated_process_is_never_signalled(sockdir: Path) -> None:
    insp = FakeInspector()
    insp.procs[900] = ("Mon Jan  1 10:00:00 2027", "/opt/k/llama/llama-server")
    sock = _mk_sock(sockdir, "llama-aaaaaaaaaaaa-bbbbbbbb.sock")
    orphans.record_child(str(sock), pid=900, binary="/opt/k/llama/llama-server", inspector=insp, owner_pid=400)
    insp.procs[900] = ("Tue Jan  2 09:00:00 2027", "/usr/bin/vim notes.txt")  # reused pid, new start
    kills: list[tuple[int, int]] = []
    assert _sweep(sockdir, insp, kills) == []
    assert kills == []
    assert not sock.exists()  # the stale socket is still removed


def test_pid_reused_by_another_llama_server_with_a_different_start_is_not_signalled(sockdir: Path) -> None:
    insp = FakeInspector()
    insp.procs[900] = ("T0", "/opt/k/llama/llama-server")
    sock = _mk_sock(sockdir, "llama-aaaaaaaaaaaa-bbbbbbbb.sock")
    orphans.record_child(str(sock), pid=900, binary="/opt/k/llama/llama-server", inspector=insp, owner_pid=400)
    insp.procs[900] = ("T1-later", "/opt/other/llama-server")  # a DIFFERENT live engine now owns the pid
    kills: list[tuple[int, int]] = []
    assert _sweep(sockdir, insp, kills) == [] and kills == []


def test_same_start_but_different_binary_is_not_signalled(sockdir: Path) -> None:
    insp = FakeInspector()
    insp.procs[900] = ("T0", "/opt/k/llama/llama-server")
    sock = _mk_sock(sockdir, "llama-aaaaaaaaaaaa-bbbbbbbb.sock")
    orphans.record_child(str(sock), pid=900, binary="/opt/k/llama/llama-server", inspector=insp, owner_pid=400)
    insp.procs[900] = ("T0", "/usr/bin/python3 evil.py")
    kills: list[tuple[int, int]] = []
    assert _sweep(sockdir, insp, kills) == [] and kills == []


def test_child_of_a_live_sibling_supervisor_is_left_alone(sockdir: Path) -> None:
    insp = FakeInspector()
    insp.procs[900] = ("T0", "/opt/k/llama/llama-server")
    insp.procs[401] = ("OWNER-T", "python uvicorn")
    sock = _mk_sock(sockdir, "llama-aaaaaaaaaaaa-bbbbbbbb.sock")
    orphans.record_child(str(sock), pid=900, binary="/opt/k/llama/llama-server", inspector=insp, owner_pid=401)
    kills: list[tuple[int, int]] = []
    assert _sweep(sockdir, insp, kills) == [] and kills == []
    assert sock.exists() and orphans.pidfile_for(str(sock)).exists()


def test_stubborn_child_gets_sigkill_after_grace(sockdir: Path) -> None:
    insp = FakeInspector()
    insp.procs[900] = ("T0", "/opt/k/llama/llama-server")
    sock = _mk_sock(sockdir, "llama-aaaaaaaaaaaa-bbbbbbbb.sock")
    orphans.record_child(str(sock), pid=900, binary="/opt/k/llama/llama-server", inspector=insp, owner_pid=400)
    kills: list[tuple[int, int]] = []

    def kill(pid: int, sig: int) -> None:
        kills.append((pid, sig))
        if sig == signal.SIGKILL:
            insp.procs.pop(pid, None)  # SIGTERM ignored

    orphans.sweep_orphans(sockdir, inspector=insp, own_pid=500, kill=kill, sleep=lambda _s: None)
    assert [s for _p, s in kills] == [signal.SIGTERM, signal.SIGKILL]


def test_stale_socket_without_marker_is_removed_but_regular_files_are_not(sockdir: Path) -> None:
    insp = FakeInspector()
    stale = _mk_sock(sockdir, "llama-cccccccccccc-dddddddd.sock")
    keep = sockdir / "llama-notasocket.sock"
    keep.write_text("x")
    _sweep(sockdir, insp, [])
    assert not stale.exists()
    assert keep.exists(), "sweep must never unlink a non-socket"


def test_corrupt_or_foreign_marker_is_dropped_without_killing(sockdir: Path) -> None:
    insp = FakeInspector()
    sock = _mk_sock(sockdir, "llama-eeeeeeeeeeee-ffffffff.sock")
    orphans.pidfile_for(str(sock)).write_text("{not json")
    kills: list[tuple[int, int]] = []
    assert _sweep(sockdir, insp, kills) == [] and kills == []
    assert not orphans.pidfile_for(str(sock)).exists()


def test_missing_dir_is_a_noop(tmp_path: Path) -> None:
    assert _sweep(tmp_path / "nope", FakeInspector(), []) == []


# --- wiring: the supervisor writes the marker, unload removes it, lifespan sweeps ----------------


def test_supervisor_writes_marker_at_spawn_and_removes_it_on_unload(sockdir: Path) -> None:
    from tests.test_uds_inner_hop_wiring import _SocketCreatingProbe

    probe = _SocketCreatingProbe()
    sup = Supervisor(
        process_runner=FakeProcessRunner(), readiness_probe=probe, socket_dir=sockdir,
        process_inspector=FakeInspector(), llama_server_binary="/opt/k/llama-server",
    )
    m = _resolved_model("a" * 64)
    try:
        inst = sup.load(m, LoadConfig(expect_gpu=False))
        marker = orphans.pidfile_for(inst.socket_path)
        assert marker.exists() and (marker.stat().st_mode & 0o777) == 0o600
        sup.unload(m.sha256)
        assert not marker.exists()
    finally:
        probe.close()


def test_supervisor_sweep_is_noop_without_socket_dir() -> None:
    assert Supervisor(process_runner=FakeProcessRunner()).sweep_orphans() == []


def test_supervisor_sweep_orphans_reaps_a_previous_runs_child(sockdir: Path) -> None:
    insp = FakeInspector()
    insp.procs[900] = ("T0", "/opt/k/llama-server")
    sock = _mk_sock(sockdir, "llama-aaaaaaaaaaaa-bbbbbbbb.sock")
    orphans.record_child(str(sock), pid=900, binary="/opt/k/llama-server", inspector=insp, owner_pid=400)
    sup = Supervisor(process_runner=FakeProcessRunner(), socket_dir=sockdir, process_inspector=insp)
    killed: list[int] = []
    real = orphans.sweep_orphans

    def fake_sweep(d: Path, **kw: Any) -> list[int]:
        return real(d, kill=lambda pid, sig: (killed.append(pid), insp.procs.pop(pid, None)), sleep=lambda _s: None, **kw)

    orig = orphans.sweep_orphans
    import kuroshio.supervisor.supervisor as sv

    sv.sweep_orphans = fake_sweep  # type: ignore[assignment]
    try:
        sup.sweep_orphans()
    finally:
        sv.sweep_orphans = orig  # type: ignore[assignment]
    assert 900 in killed and not sock.exists()


class _Sup:
    def __init__(self, boom: bool = False) -> None:
        self.swept = 0
        self.boom = boom
        self.resident_shas: list[str] = []

    def sweep_orphans(self) -> list[int]:
        self.swept += 1
        if self.boom:
            raise RuntimeError("ps unavailable")
        return []

    def idle_unload_sweep(self) -> list[str]:
        return []

    def unload(self, sha: str) -> bool:
        return False


def test_app_lifespan_runs_the_orphan_sweep_before_serving() -> None:
    sup = _Sup()
    with TestClient(create_app(blob_store=object(), supervisor=sup, upstream=object())):  # type: ignore[arg-type]
        assert sup.swept == 1


def test_a_failing_orphan_sweep_does_not_take_the_service_down() -> None:
    sup = _Sup(boom=True)
    with TestClient(create_app(blob_store=object(), supervisor=sup, upstream=object())):  # type: ignore[arg-type]
        assert sup.swept == 1


# --- V-5 wiring -------------------------------------------------------------------------------


def test_runner_prefixes_the_sandbox_wrapper(monkeypatch: pytest.MonkeyPatch) -> None:
    from kuroshio.supervisor import process

    seen: dict[str, Any] = {}

    class _P:
        pid = 1

        def poll(self) -> None:
            return None

    def fake_popen(argv: list[str], **kw: Any) -> _P:
        seen["argv"] = argv
        return _P()

    monkeypatch.setattr(process.subprocess, "Popen", fake_popen)
    process.SubprocessProcessRunner(wrapper=("/usr/bin/sandbox-exec", "-f", "/p.sb")).spawn(
        binary="/b/llama-server", args=["--x"], env={}
    )
    assert seen["argv"] == ["/usr/bin/sandbox-exec", "-f", "/p.sb", "/b/llama-server", "--x"]
    process.SubprocessProcessRunner().spawn(binary="/b/llama-server", args=["--x"], env={})
    assert seen["argv"] == ["/b/llama-server", "--x"]


def test_entrypoint_wrapper_is_fail_closed(tmp_path: Path) -> None:
    from kuroshio.entrypoint import EntrypointConfigError, _build_child_wrapper

    assert _build_child_wrapper({}) == ()
    with pytest.raises(EntrypointConfigError):
        _build_child_wrapper({"YSG_KUROSHIO_CHILD_SANDBOX_PROFILE": "relative.sb"})
    with pytest.raises(EntrypointConfigError):
        _build_child_wrapper({"YSG_KUROSHIO_CHILD_SANDBOX_PROFILE": str(tmp_path / "missing.sb")})
    prof = tmp_path / "p.sb"
    prof.write_text("(version 1)")
    if os.access("/usr/bin/sandbox-exec", os.X_OK):
        assert _build_child_wrapper({"YSG_KUROSHIO_CHILD_SANDBOX_PROFILE": str(prof)}) == (
            "/usr/bin/sandbox-exec", "-f", str(prof),
        )
