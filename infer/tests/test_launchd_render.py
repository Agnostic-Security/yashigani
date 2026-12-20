# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""YSG-RISK-325: the macOS launchd plists must carry the single-source role env,
bind loopback only, and encode D29 (puller = only egress, only blob writer)."""

from __future__ import annotations

import plistlib

import pytest

from kuroshio.deploy import launchd
from kuroshio.deploy.role_env import (
    ROLE_CHAT,
    ROLE_CLASSIFIER,
    ROLE_PULLER,
    ROLES,
    render_launchd_environment_variables,
    role_fixed_env,
)

_SHA = "a" * 64
_KW = dict(
    prefix="/opt/yashigani/kuroshio",
    blob_root="/var/db/yashigani/kuroshio/blobs",
    state_root="/var/db/yashigani/kuroshio/state",
    log_dir="/var/log/yashigani",
    llama_sha256=_SHA,
)


def _render(role: str) -> str:
    return launchd.render_plist(
        role, llama_binary=None if role == ROLE_PULLER else "/opt/yashigani/kuroshio/llama/llama-server", **_KW
    )


def _load(role: str) -> dict:
    return plistlib.loads(_render(role).encode())


@pytest.mark.parametrize("role", ROLES)
def test_plist_carries_every_role_env_var(role: str) -> None:
    env = _load(role)["EnvironmentVariables"]
    for k, v in role_fixed_env(role).items():
        assert env[k] == v, f"{role}: {k} drifted from role_env"


@pytest.mark.parametrize("role", ROLES)
def test_env_block_is_the_single_source_renderer_output(role: str) -> None:
    # The block must be built by render_launchd_environment_variables, not a
    # hand-copied restatement: its exact text for the rendered env is present.
    env = launchd.role_environment(
        role,
        blob_root=_KW["blob_root"],
        state_root=_KW["state_root"],
        llama_binary=None if role == ROLE_PULLER else "/opt/yashigani/kuroshio/llama/llama-server",
        llama_sha256=None if role == ROLE_PULLER else _SHA,
    )
    assert render_launchd_environment_variables(env, indent="    ") in _render(role)


@pytest.mark.parametrize("role", ROLES)
def test_loopback_bind_only(role: str) -> None:
    args = _load(role)["ProgramArguments"]
    assert args[args.index("--host") + 1] == "127.0.0.1"
    assert "0.0.0.0" not in _render(role)
    assert "::" not in args


def test_each_role_has_distinct_account_label_and_port() -> None:
    plists = {r: _load(r) for r in ROLES}
    assert len({p["UserName"] for p in plists.values()}) == 3
    assert len({p["Label"] for p in plists.values()}) == 3
    ports = {p["ProgramArguments"][p["ProgramArguments"].index("--port") + 1] for p in plists.values()}
    assert len(ports) == 3
    for p in plists.values():
        assert p["UserName"].startswith("_") and p["UserName"] != "root"


def test_only_puller_has_no_inference_binary_and_inference_roles_do() -> None:
    assert "YSG_KUROSHIO_LLAMA_SERVER_BINARY" not in _load(ROLE_PULLER)["EnvironmentVariables"]
    for r in (ROLE_CLASSIFIER, ROLE_CHAT):
        env = _load(r)["EnvironmentVariables"]
        assert env["YSG_KUROSHIO_LLAMA_SERVER_BINARY"].endswith("/llama-server")
        assert env["YSG_KUROSHIO_LLAMA_SERVER_SHA256"] == _SHA


def test_pf_anchor_blocks_egress_for_classifier_and_chat_but_never_the_puller() -> None:
    anchor = launchd.render_pf_anchor()
    block = [l for l in anchor.splitlines() if l.startswith("block")]
    assert len(block) == 1 and "quick" in block[0] and "! lo0" in block[0]
    assert launchd.ROLE_USER[ROLE_CLASSIFIER] in block[0]
    assert launchd.ROLE_USER[ROLE_CHAT] in block[0]
    assert launchd.ROLE_USER[ROLE_PULLER] not in anchor


def test_puller_is_the_only_group_readable_blob_writer_umask() -> None:
    assert _load(ROLE_PULLER)["Umask"] == 0o027
    for r in (ROLE_CLASSIFIER, ROLE_CHAT):
        assert _load(r)["Umask"] == 0o077


@pytest.mark.parametrize(
    "kw",
    [
        {"blob_root": "/var/db/x; rm -rf /"},
        {"blob_root": "relative/path"},
        {"blob_root": "/var/../etc"},
        {"llama_sha256": "ZZ"},
    ],
)
def test_unsafe_inputs_are_refused(kw: dict) -> None:
    merged = {**_KW, "llama_binary": "/opt/yashigani/kuroshio/llama/llama-server", **kw}
    with pytest.raises(launchd.LaunchdRenderError):
        launchd.render_plist(ROLE_CHAT, **merged)


def test_spawning_role_without_binary_is_refused() -> None:
    with pytest.raises(launchd.LaunchdRenderError):
        launchd.render_plist(ROLE_CHAT, llama_binary=None, **_KW)


def test_no_ollama_in_any_rendered_artifact() -> None:
    blob = "".join(_render(r) for r in ROLES) + launchd.render_pf_anchor()
    assert "ollama" not in blob.lower()
    assert "11434" not in blob
