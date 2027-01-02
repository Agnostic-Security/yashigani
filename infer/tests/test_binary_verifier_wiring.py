# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Entrypoint wiring of serve-time binary verification (YSG_KUROSHIO_LLAMA_SERVER_SHA256)."""
from __future__ import annotations

import logging

import pytest

from kuroshio.entrypoint import _LLAMA_SERVER_SHA256_ENV, _build_binary_verifier
from kuroshio.supervisor.supervisor import Sha256BinaryVerifier, SupervisorError

_SHA = "a85c95ca6f5aa38c32f8ad470dba2b660e861f05a30d681b77e2bbe3bb2f5dab"


def test_sha_present_builds_verifier() -> None:
    v = _build_binary_verifier({_LLAMA_SERVER_SHA256_ENV: _SHA}, "chat")
    assert isinstance(v, Sha256BinaryVerifier)


def test_absent_on_spawning_role_refuses_fail_closed() -> None:
    # red-council 2027-01-02 / DoR D49: a spawning role (classifier/chat) must REFUSE to
    # start when the pinned digest is absent — serving an unverified llama-server is a
    # fail-open we no longer allow. No opt-out flag (no dishonest-mode escape hatch).
    with pytest.raises(RuntimeError, match=_LLAMA_SERVER_SHA256_ENV):
        _build_binary_verifier({}, "chat")


def test_absent_on_puller_is_silent(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        v = _build_binary_verifier({}, "puller")
    assert v is None
    assert caplog.text == ""


def test_bad_sha_rejected() -> None:
    with pytest.raises(SupervisorError, match="64-hex"):
        _build_binary_verifier({_LLAMA_SERVER_SHA256_ENV: "nothex"}, "chat")
