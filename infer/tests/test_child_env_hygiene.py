# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""The spawned llama-server child gets a minimal allowlisted env, never the
control plane's full environment (Laura F1 / Captain F7, 6.0 Mac red-team).

Root defect: supervisor spawned with env={} and the Popen wrapper did
`env=env or None`, so {} -> None -> the child inherited the FULL parent env
(DYLD_* loader injection, HF_TOKEN, LLAMA_ARG_* self-redirect). Shared Linux+Mac.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from kuroshio.models import Provenance, ProvenanceKind, ResolvedModel
from kuroshio.supervisor.process import DeviceProbe, build_child_env
from kuroshio.supervisor.supervisor import LoadConfig, Supervisor

from tests.conftest import FakeProcessRunner


def _model(d: str = "a" * 64) -> ResolvedModel:
    return ResolvedModel(sha256=d, blob_path=Path(f"/b/{d}.gguf"), metadata={"name": "m"},
                         provenance=Provenance(kind=ProvenanceKind.LOCAL_FILE, origin="x", sha256=d))


class _MTL(DeviceProbe):
    def list_devices(self, binary: str) -> list[str]:
        return ["MTL0"]


# --- the allowlist helper ---------------------------------------------------

def test_denied_prefixes_never_forwarded() -> None:
    hostile = {
        "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib", "LD_PRELOAD": "x",
        "HF_TOKEN": "secret", "HUGGINGFACE_HUB_TOKEN": "s", "LLAMA_ARG_HOST": "0.0.0.0",
        "OLLAMA_BASE_URL": "http://evil", "YSG_KUROSHIO_ROLE": "chat",
        "HOME": "/Users/max", "TMPDIR": "/tmp/x",
    }
    env = build_child_env(hostile)
    assert env == {"HOME": "/Users/max", "TMPDIR": "/tmp/x"}
    for k in env:
        assert not k.startswith(("DYLD_", "LD_", "HF_", "HUGGING", "LLAMA_", "OLLAMA_", "YSG_"))


def test_empty_when_nothing_allowlisted() -> None:
    assert build_child_env({"DYLD_INSERT_LIBRARIES": "x", "PATH": "/evil"}) == {}


def test_result_is_never_the_parent_object() -> None:
    parent = {"HOME": "/h"}
    assert build_child_env(parent) is not parent


# --- the spawn path: supervisor must pass the curated env, not os.environ ----

def test_supervisor_spawns_with_curated_env_not_full_environ(monkeypatch: Any) -> None:
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib")
    monkeypatch.setenv("HF_TOKEN", "leaked")
    monkeypatch.setenv("YSG_KUROSHIO_ROLE", "chat")
    runner = FakeProcessRunner()
    sup = Supervisor(process_runner=runner, llama_server_binary="llama-server", device_probe=_MTL())
    sup.load(_model(), LoadConfig(n_gpu_layers=99))
    assert runner.spawned, "nothing spawned"
    env = runner.spawned[-1]["env"]
    assert "DYLD_INSERT_LIBRARIES" not in env, "DYLD_ leaked to the child"
    assert "HF_TOKEN" not in env and "YSG_KUROSHIO_ROLE" not in env
    assert env != dict(__import__("os").environ), "child got the FULL parent env"
    assert env.get("DYLD_INSERT_LIBRARIES") is None


# --- the REAL runner must pass the dict literally (catches `env or None`) ----

def test_real_runner_passes_empty_env_literally(monkeypatch: Any) -> None:
    """The FakeRunner can't catch the actual leak — it lived in the real
    Popen wrapper's `env=env or None`. Mock Popen and assert {} stays {}."""
    import kuroshio.supervisor.process as proc

    captured: dict[str, Any] = {}

    class _FakePopen:
        def __init__(self, argv: Any, **kw: Any) -> None:
            captured["env"] = kw.get("env")
        pid = 4242
        def poll(self) -> None: return None

    monkeypatch.setattr(proc.subprocess, "Popen", _FakePopen)
    proc.SubprocessProcessRunner().spawn(binary="llama-server", args=[], env={})
    assert captured["env"] == {}, "empty env must stay {} (not coerced to None = inherit-all)"
    assert captured["env"] is not None
