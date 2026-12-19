# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""build_args strips llama-server attack surface (6.0 Mac red-team): the Web UI
and the /slots monitoring endpoint are default-ENABLED and the gateway is the
only client. Flags verified present in the pinned b10976 build."""
from __future__ import annotations

from pathlib import Path

from kuroshio.models import Provenance, ProvenanceKind, ResolvedModel
from kuroshio.supervisor.process import DeviceProbe
from kuroshio.supervisor.supervisor import LoadConfig, Supervisor


def _sup() -> Supervisor:
    class _MTL(DeviceProbe):
        def list_devices(self, binary: str) -> list[str]:
            return ["MTL0"]
    class _R:
        def spawn(self, *, binary: str, args: list[str], env: dict[str, str]) -> object: ...
    return Supervisor(process_runner=_R(), device_probe=_MTL())  # type: ignore[arg-type]


def _model() -> ResolvedModel:
    d = "d" * 64
    return ResolvedModel(sha256=d, blob_path=Path("/b/m.gguf"), metadata={"name": "m"},
                         provenance=Provenance(kind=ProvenanceKind.LOCAL_FILE, origin="x", sha256=d))


def test_webui_disabled_and_loopback_pinned() -> None:
    args = _sup().build_args(_model(), LoadConfig(n_gpu_layers=99), 11500)
    assert "--no-webui" in args
    i = args.index("--host")
    assert args[i + 1] == "127.0.0.1"


def test_slots_endpoint_closed_without_save_path() -> None:
    args = _sup().build_args(_model(), LoadConfig(n_gpu_layers=99), 11500)
    assert "--no-slots" in args


def test_slots_left_enabled_when_persistence_configured() -> None:
    args = _sup().build_args(_model(), LoadConfig(n_gpu_layers=99, slot_save_path="/var/slots"), 11500)
    assert "--no-slots" not in args
    assert "--slot-save-path" in args
