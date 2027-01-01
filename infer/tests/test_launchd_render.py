# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""YSG-RISK-325: the macOS launchd plists must carry the single-source role env,
bind loopback only, and encode D29 (puller = only egress, only blob writer)."""

from __future__ import annotations

import plistlib
from pathlib import Path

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
        sandbox_profile=None if role == ROLE_PULLER else launchd.sandbox_profile_path(_KW["prefix"], role),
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


def _rules(anchor: str) -> list[str]:
    return [ln for ln in anchor.splitlines() if ln and not ln.startswith("#")]


def test_pf_anchor_default_denies_egress_for_ALL_THREE_roles_including_the_puller() -> None:
    # D16 / finding F2: the puller previously had NO rule (unrestricted egress).
    anchor = launchd.render_pf_anchor()
    offnet = [ln for ln in _rules(anchor) if ln.startswith("block") and "! lo0" in ln]
    assert len(offnet) == 1 and "quick" in offnet[0]
    for r in ROLES:
        assert launchd.ROLE_USER[r] in offnet[0], f"{r} account missing from the off-host block"


def test_pf_puller_may_reach_only_the_egress_forwarder_port() -> None:
    anchor = launchd.render_pf_anchor(egress_forwarder_port=9410)
    puller = launchd.ROLE_USER[ROLE_PULLER]
    opens = [
        ln for ln in _rules(anchor)
        if ln.startswith("pass") and puller in ln and "flags S/SA" in ln
    ]
    assert len(opens) == 1 and "port 9410" in opens[0]
    # no pass rule lets ANY role open a connection anywhere else
    for ln in _rules(anchor):
        if ln.startswith("pass") and "flags S/SA" not in ln:
            assert "flags A/A" in ln, f"non-reply pass rule: {ln}"


def test_pf_blocks_role_to_role_loopback_so_chat_cannot_launder_egress_via_puller() -> None:
    # finding F4: `pass out quick on lo0 all` let chat dial the unauthenticated
    # puller at its loopback port. Every role tcp/udp on lo0 must now hit a quick block
    # that sits AFTER only the reply rules and the forwarder rule.
    rules = _rules(launchd.render_pf_anchor())
    lo_block = [i for i, ln in enumerate(rules) if ln.startswith("block") and " on lo0 " in ln]
    assert len(lo_block) == 1
    assert not any("all user" in ln and ln.startswith("pass") for ln in rules), "blanket lo0 pass is back"
    for i, ln in enumerate(rules):
        if ln.startswith("pass"):
            assert i < lo_block[0], "a pass rule after the lo0 block is unreachable/misleading"
    # replies are restricted to each role's OWN fixed ports (both slots)
    for r in ROLES:
        own = [ln for ln in rules if ln.startswith("pass") and launchd.ROLE_USER[r] in ln and "flags A/A" in ln]
        assert len(own) == 1
        for slot in launchd.SLOTS:
            assert str(launchd.role_port(r, slot)) in own[0]


def test_pf_anchor_is_accepted_by_pfctl_syntax_check(tmp_path) -> None:
    import shutil
    import subprocess

    if shutil.which("pfctl") is None:
        pytest.skip("pfctl not available")
    anchor = launchd.render_pf_anchor(users={ROLE_CLASSIFIER: "901", ROLE_CHAT: "902", ROLE_PULLER: "903"})
    f = tmp_path / "a.conf"
    f.write_text(anchor)
    r = subprocess.run(["pfctl", "-nf", str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_slot_ports_follow_D31_fixed_front_ports() -> None:
    assert launchd.role_port(ROLE_CHAT, "active") == 11436
    assert launchd.role_port(ROLE_CHAT, "candidate") == 11437
    every = [launchd.role_port(r, s) for r in ROLES for s in launchd.SLOTS]
    assert len(set(every)) == len(every)
    assert not set(every) & {11501, 11502, 11503}, "legacy single-slot ports must be gone"


def test_candidate_slot_has_distinct_labels_ports_and_state_but_same_accounts() -> None:
    a = plistlib.loads(launchd.render_plist(ROLE_CHAT, llama_binary="/opt/x/llama-server", **_KW).encode())
    c = plistlib.loads(
        launchd.render_plist(ROLE_CHAT, llama_binary="/opt/x/llama-server", slot="candidate", **_KW).encode()
    )
    assert a["Label"] != c["Label"]
    assert a["UserName"] == c["UserName"]
    assert a["StandardOutPath"] != c["StandardOutPath"]
    assert a["EnvironmentVariables"]["HOME"] != c["EnvironmentVariables"]["HOME"]
    pa, pc = (p["ProgramArguments"][p["ProgramArguments"].index("--port") + 1] for p in (a, c))
    assert (pa, pc) == ("11436", "11437")


@pytest.mark.parametrize("role", ROLES)
def test_per_role_tmpdir_is_inside_the_roles_private_home(role: str) -> None:
    env = _load(role)["EnvironmentVariables"]
    assert env["TMPDIR"] == env["HOME"] + "/tmp"
    assert env["TMPDIR"] != "/tmp" and env["HOME"].endswith(f"/{role}")


def test_role_logs_are_per_slot_and_per_role() -> None:
    outs = {_load(r)["StandardOutPath"] for r in ROLES}
    assert len(outs) == 3


@pytest.mark.parametrize("role", (ROLE_CLASSIFIER, ROLE_CHAT))
def test_spawning_roles_run_children_under_a_deny_network_sandbox_on_a_unix_socket(role: str) -> None:
    env = _load(role)["EnvironmentVariables"]
    assert env["YSG_KUROSHIO_CHILD_SANDBOX_PROFILE"].endswith(f"/sandbox/{role}.sb")
    assert env["YSG_KUROSHIO_INNER_SOCKET_DIR"] == env["HOME"] + "/sock"
    prof = launchd.render_sandbox_profile(role, state_root=_KW["state_root"])
    assert "(deny network*)" in prof
    assert env["YSG_KUROSHIO_INNER_SOCKET_DIR"] in prof
    assert "(allow network*)" not in prof and "(allow network-outbound)" not in prof


def test_puller_has_no_child_sandbox_or_socket_dir() -> None:
    env = _load(ROLE_PULLER)["EnvironmentVariables"]
    assert "YSG_KUROSHIO_CHILD_SANDBOX_PROFILE" not in env
    assert "YSG_KUROSHIO_INNER_SOCKET_DIR" not in env


def test_sandbox_profile_actually_denies_tcp_udp_but_allows_its_unix_socket(tmp_path) -> None:
    # BEHAVIOURAL: run real code under the rendered profile (sandbox-exec needs no root).
    import shutil
    import subprocess
    import sys

    if shutil.which("sandbox-exec") is None:
        pytest.skip("sandbox-exec not available")
    import tempfile

    # AF_UNIX paths are <=104 bytes on macOS; pytest's tmp_path is too long.
    base = Path(tempfile.mkdtemp(prefix=".ksb", dir=Path.home())).resolve()
    sock_dir = base / "sock"
    sock_dir.mkdir()
    prof = launchd.render_sandbox_profile(ROLE_CHAT, state_root="/var/db/yashigani/kuroshio/state")
    prof = prof.replace("/var/db/yashigani/kuroshio/state/active/chat/sock", str(sock_dir))
    pf = tmp_path / "p.sb"
    pf.write_text(prof)
    code = (
        "import socket,sys\n"
        "d=sys.argv[1]\n"
        "s=socket.socket(socket.AF_UNIX); s.bind(d+'/a.sock'); s.listen(1)\n"
        "c=socket.socket(socket.AF_UNIX); c.connect(d+'/a.sock')\n"
        "out=[]\n"
        "for fam,typ,addr in ((socket.AF_INET,socket.SOCK_STREAM,('127.0.0.1',9)),(socket.AF_INET,socket.SOCK_DGRAM,('1.1.1.1',53))):\n"
        "    try:\n"
        "        t=socket.socket(fam,typ); t.settimeout(1)\n"
        "        t.connect(addr) if typ==socket.SOCK_STREAM else t.sendto(b'x',addr)\n"
        "        out.append('allowed')\n"
        "    except PermissionError: out.append('denied')\n"
        "    except OSError: out.append('allowed-os')\n"
        "print(','.join(out))\n"
    )
    r = subprocess.run(
        ["sandbox-exec", "-f", str(pf), sys.executable, "-I", "-c", code, str(sock_dir)],
        capture_output=True, text=True,
    )
    shutil.rmtree(base, ignore_errors=True)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "denied,denied"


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
