# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Serve-time binary integrity verification (Captain/Nico, 6.0 Mac red-team).

The fetch-time Sigstore attestation proves the bytes were genuine WHEN FETCHED;
it cannot stop a swap of the on-disk binary between fetch and spawn. Supervisor
verifies the binary digest immediately before each real spawn, fail-closed.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest

from kuroshio.models import Provenance, ProvenanceKind, ResolvedModel
from kuroshio.supervisor.process import DeviceProbe
from kuroshio.supervisor.supervisor import (
    LoadConfig,
    Sha256BinaryVerifier,
    Supervisor,
    SupervisorError,
)
from tests.conftest import FakeProcessRunner


def _model(d: str = "c" * 64) -> ResolvedModel:
    return ResolvedModel(sha256=d, blob_path=Path(f"/b/{d}.gguf"), metadata={"name": "m"},
                         provenance=Provenance(kind=ProvenanceKind.LOCAL_FILE, origin="x", sha256=d))


class _MTL(DeviceProbe):
    def list_devices(self, binary: str) -> list[str]:
        return ["MTL0"]


def _write(tmp_path: Path, data: bytes) -> tuple[str, str]:
    f = tmp_path / "llama-server"
    f.write_bytes(data)
    return str(f), hashlib.sha256(data).hexdigest()


# --- the verifier ----------------------------------------------------------

def test_matching_digest_passes(tmp_path: Path) -> None:
    path, digest = _write(tmp_path, b"genuine-binary")
    Sha256BinaryVerifier(digest).verify(path)  # no raise


def test_mismatch_refuses(tmp_path: Path) -> None:
    path, _ = _write(tmp_path, b"genuine-binary")
    v = Sha256BinaryVerifier("a" * 64)
    with pytest.raises(SupervisorError, match="does not match"):
        v.verify(path)


def test_missing_binary_refuses(tmp_path: Path) -> None:
    with pytest.raises(SupervisorError, match="not readable"):
        Sha256BinaryVerifier("a" * 64).verify(str(tmp_path / "nope"))


def test_bad_expected_digest_rejected() -> None:
    with pytest.raises(SupervisorError, match="64-hex"):
        Sha256BinaryVerifier("deadbeef")


def test_swap_after_first_verify_is_caught(tmp_path: Path) -> None:
    """Cache must re-hash when size/mtime change — a post-verify swap is caught."""
    path, digest = _write(tmp_path, b"genuine-binary")
    v = Sha256BinaryVerifier(digest)
    v.verify(path)  # ok, caches
    Path(path).write_bytes(b"swapped-malicious-binary-different-length")
    with pytest.raises(SupervisorError, match="does not match"):
        v.verify(path)


# --- the load() wiring: fail-closed, no spawn ------------------------------

class _RaisingVerifier:
    def verify(self, binary_path: str) -> None:
        raise SupervisorError("digest mismatch (test)")


def test_load_fails_closed_when_binary_verifier_raises() -> None:
    runner = FakeProcessRunner()
    sup = Supervisor(process_runner=runner, device_probe=_MTL(),
                     binary_verifier=_RaisingVerifier())
    with pytest.raises(SupervisorError):
        sup.load(_model(), LoadConfig(n_gpu_layers=99))
    assert not runner.spawned, "binary must NOT be spawned when verification fails"


def test_load_proceeds_when_binary_verifier_passes(tmp_path: Path) -> None:
    path, digest = _write(tmp_path, b"ok-binary")
    runner = FakeProcessRunner()
    sup = Supervisor(process_runner=runner, device_probe=_MTL(),
                     llama_server_binary=path, binary_verifier=Sha256BinaryVerifier(digest))
    sup.load(_model(), LoadConfig(n_gpu_layers=99))
    assert runner.spawned, "verified binary should spawn"
