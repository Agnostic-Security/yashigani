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


def test_absent_on_spawning_role_warns_and_returns_none(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        v = _build_binary_verifier({}, "chat")
    assert v is None
    assert "DISABLED" in caplog.text and _LLAMA_SERVER_SHA256_ENV in caplog.text


def test_absent_on_puller_is_silent(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        v = _build_binary_verifier({}, "puller")
    assert v is None
    assert caplog.text == ""


def test_bad_sha_rejected() -> None:
    with pytest.raises(SupervisorError, match="64-hex"):
        _build_binary_verifier({_LLAMA_SERVER_SHA256_ENV: "nothex"}, "chat")
