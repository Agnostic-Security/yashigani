# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""macOS host-native launchd rendering for the Kuroshio roles (YSG-RISK-325).

Renders one LaunchDaemon plist per role (classifier / chat / puller) plus a pf
anchor that enforces the egress policy at the network layer. D29: three
dedicated, non-login macOS service accounts run as LaunchDaemons with
`UserName`; the puller is the ONLY role with egress and the ONLY blob-store
writer.

Single-source discipline: the policy-fixed part of each plist's
`EnvironmentVariables` comes from `role_env.role_fixed_env()` via
`render_launchd_environment_variables()` — never restated here, so the plist
cannot drift from compose/helm. This module adds only the *deployment* values
(paths, bind address, binary pin) that are Mac-specific by nature.

Enforcement map (what is a control vs. what is only declared):
  * loopback bind     — `--host 127.0.0.1` in ProgramArguments (uvicorn).
  * blob-store writer — filesystem: the blob root is owned by the puller
                        account, mode 0750, group-readable by the shared
                        group; classifier/chat accounts have no write bit.
  * egress (D16)      — pf anchor, default-deny for ALL THREE role accounts
                        (classifier, chat, puller): nothing leaves the host, and
                        no role may open a loopback connection to another role
                        or to any other local service. The ONE exception is the
                        puller -> Caddy egress-forwarder loopback port, the only
                        egress path D16 permits (OPA-gated at the forwarder).
                        Each role may only send replies from its own listening
                        port(s). (pf must reference the anchor; the privileged
                        setup script verifies it, it does not edit pf.conf.)
  * child containment — each llama-server child is wrapped in a sandbox-exec
                        deny-network profile (V-5): even a compromised engine
                        child cannot open a socket, only bind its own UNIX socket.
  * blue/green (D30/31) — two slots (active/candidate) share the three accounts;
                        ports, labels, code trees and state are per slot.
  * role behaviour    — entrypoint wires pull_resolver only for the puller.

This module only renders text. It performs no privileged action.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape as _x

from kuroshio.deploy.role_env import (
    ROLE_CHAT,
    ROLE_CLASSIFIER,
    ROLE_PULLER,
    ROLES,
    render_launchd_environment_variables,
    role_fixed_env,
)

LABEL_PREFIX = "com.agnosticsec.yashigani.kuroshio"
SHARED_GROUP = "_ysgkuroshio"
#: Service accounts (D29). Underscore-prefixed, non-login, no home.
ROLE_USER = {
    ROLE_CLASSIFIER: "_ysgkclassifier",
    ROLE_CHAT: "_ysgkchat",
    ROLE_PULLER: "_ysgkpuller",
}
#: Blue/green slots (D30). Both slots share the three role accounts (egress
#: policy is per ROLE, not per version).
SLOT_ACTIVE = "active"
SLOT_CANDIDATE = "candidate"
SLOTS: tuple[str, ...] = (SLOT_ACTIVE, SLOT_CANDIDATE)
#: D31: slot FRONT ports are FIXED, never probe-allocated: 11436 (active) /
#: 11437 (candidate). On the host-native path the client-facing front is the
#: chat role, so chat takes the slot front port; classifier and puller sit at
#: fixed offsets so every (slot, role) pair has a deterministic loopback port
#: that Caddy and pf can name without discovery. All bound to 127.0.0.1 only.
SLOT_FRONT_PORT = {SLOT_ACTIVE: 11436, SLOT_CANDIDATE: 11437}
_ROLE_PORT_OFFSET = {ROLE_CHAT: 0, ROLE_CLASSIFIER: 10, ROLE_PULLER: 20}
#: Loopback port of the Caddy egress-forwarder for the puller (D16's only
#: permitted egress path). ASSUMPTION: no Kuroshio-puller forwarder exists yet
#: in the tree; 9410 follows the :9400 forwarder convention. Override with
#: --egress-forwarder-port once the forwarder is published on host loopback.
DEFAULT_EGRESS_FORWARDER_PORT = 9410
LOOPBACK = "127.0.0.1"
#: macOS sun_path is 104 bytes; the supervisor's socket name is
#: "llama-<12 hex>-<8 hex>.sock" (32 chars) under <sock dir>/.
_SOCK_NAME_MAX = 32
_SUN_PATH_MAX = 104
ANCHOR_NAME = "com.agnosticsec.yashigani/kuroshio"

#: Roles that spawn llama-server (the puller ships/uses no inference binary).
_SPAWNING_ROLES = (ROLE_CLASSIFIER, ROLE_CHAT)

_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/+@-]+$")
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class LaunchdRenderError(ValueError):
    """Refused to render: an input would put an unsafe value into a plist."""


def label(role: str, slot: str = SLOT_ACTIVE) -> str:
    _check_role(role)
    _check_slot(slot)
    return f"{LABEL_PREFIX}.{slot}.{role}"


def role_port(role: str, slot: str = SLOT_ACTIVE) -> int:
    """Fixed loopback port for (role, slot) — D31, deterministic, never probed."""
    _check_role(role)
    _check_slot(slot)
    return SLOT_FRONT_PORT[slot] + _ROLE_PORT_OFFSET[role]


def _check_role(role: str) -> None:
    if role not in ROLES:
        raise LaunchdRenderError(f"unknown role {role!r}")


def _check_slot(slot: str) -> None:
    if slot not in SLOTS:
        raise LaunchdRenderError(f"unknown slot {slot!r}")


def role_home(state_root: str, role: str, slot: str = SLOT_ACTIVE) -> str:
    """Per-(slot, role) private state dir: HOME, TMPDIR and the inner-socket dir live under it."""
    _check_role(role)
    _check_slot(slot)
    return _check_path("state_root", state_root) + f"/{slot}/{role}"


def _check_path(name: str, value: str) -> str:
    # Positive allowlist: absolute, no spaces/metacharacters/traversal. These
    # land in a root-owned plist that launchd executes.
    if not _SAFE_PATH.match(value) or ".." in value.split("/"):
        raise LaunchdRenderError(f"{name}={value!r} is not a safe absolute path")
    return value


def role_environment(
    role: str,
    *,
    blob_root: str,
    state_root: str,
    llama_binary: str | None,
    llama_sha256: str | None,
    slot: str = SLOT_ACTIVE,
    sandbox_profile: str | None = None,
) -> dict[str, str]:
    """Policy-fixed env (single source) + Mac deployment values."""
    _check_role(role)
    env = role_fixed_env(role)
    env["YSG_KUROSHIO_BLOB_STORE_ROOT"] = _check_path("blob_root", blob_root)
    home = role_home(state_root, role, slot)
    env["HOME"] = home
    # Per-role TMPDIR (inside the role's 0700 home): roles never share /tmp, so
    # a compromised chat model cannot read/plant files in the classifier's temp.
    env["TMPDIR"] = f"{home}/tmp"
    env["PATH"] = "/usr/bin:/bin"
    if role in _SPAWNING_ROLES:
        if llama_binary is None:
            raise LaunchdRenderError(f"role {role} requires llama_binary")
        env["YSG_KUROSHIO_LLAMA_SERVER_BINARY"] = _check_path("llama_binary", llama_binary)
        if llama_sha256:
            if not _SHA256.match(llama_sha256):
                raise LaunchdRenderError("llama_sha256 must be 64 lowercase hex chars")
            env["YSG_KUROSHIO_LLAMA_SERVER_SHA256"] = llama_sha256
        # C.4 inner hop: the engine child speaks over a UNIX socket in a private
        # dir, so it needs NO loopback TCP at all (pf blocks role loopback TCP).
        sock_dir = f"{home}/sock"
        if len(sock_dir) + 1 + _SOCK_NAME_MAX >= _SUN_PATH_MAX:
            raise LaunchdRenderError(f"inner socket dir {sock_dir} too long for a macOS sun_path")
        env["YSG_KUROSHIO_INNER_SOCKET_DIR"] = sock_dir
        if sandbox_profile is not None:
            env["YSG_KUROSHIO_CHILD_SANDBOX_PROFILE"] = _check_path("sandbox_profile", sandbox_profile)
    return env


def sandbox_profile_path(code_dir: str, role: str) -> str:
    return f"{_check_path('code_dir', code_dir)}/sandbox/{role}.sb"


def render_sandbox_profile(role: str, *, state_root: str, slot: str = SLOT_ACTIVE) -> str:
    """sandbox-exec profile for a role's llama-server child: deny ALL network.

    V-5. Defence in depth behind pf: even if a child is compromised it cannot
    open a TCP/UDP socket. The single exception is the role's own inner UNIX
    socket directory (C.4), which llama-server must bind and the supervisor
    dials. `(allow default)` + an explicit network deny is deliberate: a
    deny-default profile would have to enumerate every Metal/IOKit/mach service
    and cannot be validated without a live GPU run; this profile removes exactly
    the capability D16 is about and nothing else.
    """
    sock_dir = role_home(state_root, role, slot) + "/sock"
    if not _SAFE_PATH.match(sock_dir) or '"' in sock_dir:
        raise LaunchdRenderError("unsafe socket dir for sandbox profile")
    return (
        "(version 1)\n"
        ";; Kuroshio engine child — deny network (V-5). Generated; do not hand-edit.\n"
        "(allow default)\n"
        "(deny network*)\n"
        f'(allow network* (local unix-socket (subpath "{sock_dir}")))\n'
        f'(allow network* (remote unix-socket (subpath "{sock_dir}")))\n'
    )


def render_plist(
    role: str,
    *,
    prefix: str,
    blob_root: str,
    state_root: str,
    log_dir: str,
    llama_binary: str | None,
    llama_sha256: str | None,
    slot: str = SLOT_ACTIVE,
) -> str:
    """Render the LaunchDaemon plist for `role` in `slot`.

    `prefix` is the RELEASE code dir (root-owned, immutable once installed); a new
    engine version is a new dir + a new plist, never an in-place overwrite.
    """
    _check_role(role)
    _check_slot(slot)
    prefix = _check_path("prefix", prefix)
    log_dir = _check_path("log_dir", log_dir)
    env = role_environment(
        role,
        blob_root=blob_root,
        state_root=state_root,
        llama_binary=llama_binary,
        llama_sha256=llama_sha256,
        slot=slot,
        sandbox_profile=sandbox_profile_path(prefix, role) if role in _SPAWNING_ROLES else None,
    )
    env_body = render_launchd_environment_variables(env, indent="    ")
    # puller writes blobs group-readable for the readers; the others write
    # nothing shareable. 0o027 = decimal 23, 0o077 = decimal 63.
    umask = 23 if role == ROLE_PULLER else 63
    args = [
        f"{prefix}/venv/bin/python",
        "-I",
        "-m",
        "uvicorn",
        "kuroshio.entrypoint:create_asgi_app",
        "--factory",
        "--host",
        LOOPBACK,
        "--port",
        str(role_port(role, slot)),
        "--no-server-header",
    ]
    args_xml = "\n".join(f"    <string>{_x(a)}</string>" for a in args)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{_x(label(role, slot))}</string>
  <key>UserName</key>
  <string>{_x(ROLE_USER[role])}</string>
  <key>GroupName</key>
  <string>{_x(SHARED_GROUP)}</string>
  <key>ProgramArguments</key>
  <array>
{args_xml}
  </array>
  <key>EnvironmentVariables</key>
  <dict>
{env_body}
  </dict>
  <key>WorkingDirectory</key>
  <string>{_x(role_home(state_root, role, slot))}</string>
  <key>Umask</key>
  <integer>{umask}</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>StandardOutPath</key>
  <string>{_x(log_dir)}/{slot}-{role}.log</string>
  <key>StandardErrorPath</key>
  <string>{_x(log_dir)}/{slot}-{role}.err.log</string>
</dict>
</plist>
"""


def render_pf_anchor(
    *,
    egress_forwarder_port: int = DEFAULT_EGRESS_FORWARDER_PORT,
    users: dict[str, str] | None = None,
) -> str:
    """pf rules, D16: default-deny egress for ALL THREE role accounts.

    First match wins (`quick`), so order is the policy:
      1. each role may send REPLIES from its own listening ports (both slots)
         to loopback — `flags A/A` excludes a connection-opening SYN, so a
         role cannot borrow its listening port to dial another role;
      2. the PULLER may open connections to the Caddy egress-forwarder's
         loopback port and nowhere else — the only egress path (D16);
      3. every other tcp/udp packet from any role account on lo0 is dropped:
         no role-to-role reach (chat -> puller egress laundering, F4), no reach
         to other local services (postgres/redis/caddy published on loopback);
      4. every tcp/udp packet from any role account off lo0 is dropped.
    `user` matching is tcp/udp only in pf, so icmp cannot be matched per UID —
    a known residual, recorded in the risk register, not papered over here.
    `users` exists only so tests can syntax-check with numeric ids.
    """
    if not (1 <= egress_forwarder_port <= 65535):
        raise LaunchdRenderError("egress_forwarder_port out of range")
    u = users or ROLE_USER
    all_users = ", ".join(u[r] for r in ROLES)
    lines = [
        "# Yashigani Kuroshio egress policy (D16/D29): default-deny for ALL roles.",
        "# Only path out: puller -> Caddy egress-forwarder on loopback (OPA-gated).",
        "# Generated by kuroshio.deploy.launchd — do not hand-edit.",
    ]
    for r in ROLES:
        ports = " ".join(str(role_port(r, s)) for s in SLOTS)
        lines.append(
            f"pass out quick on lo0 inet proto tcp from {LOOPBACK} port {{ {ports} }} "
            f"to {LOOPBACK} flags A/A no state user {u[r]}"
        )
    lines += [
        f"pass out quick on lo0 inet proto tcp from any to {LOOPBACK} port {egress_forwarder_port} "
        f"flags S/SA keep state user {u[ROLE_PULLER]}",
        f"block drop out quick on lo0 proto {{ tcp udp }} all user {{ {all_users} }}",
        f"block drop out quick on ! lo0 proto {{ tcp udp }} all user {{ {all_users} }}",
    ]
    return "\n".join(lines) + "\n"


def _write(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="staging dir (must already exist)")
    ap.add_argument("--prefix", default="/opt/yashigani/kuroshio")
    ap.add_argument("--slot", default=SLOT_ACTIVE, choices=SLOTS)
    ap.add_argument("--release", required=True, help="release id (new engine code tree = new id)")
    ap.add_argument("--blob-root", default="/var/db/yashigani/kuroshio/blobs")
    ap.add_argument("--state-root", default="/var/db/yashigani/kuroshio/state")
    ap.add_argument("--log-dir", default="/var/log/yashigani")
    ap.add_argument("--llama-sha256", default="")
    ap.add_argument("--egress-forwarder-port", type=int, default=DEFAULT_EGRESS_FORWARDER_PORT)
    ns = ap.parse_args(argv)
    out = Path(ns.out)
    if not out.is_dir():
        print(f"error: --out {out} is not a directory", file=sys.stderr)
        return 2
    try:
        if not _SAFE_TOKEN.match(ns.release):
            raise LaunchdRenderError(f"unsafe release id {ns.release!r}")
        code_dir = f"{_check_path('prefix', ns.prefix)}/{ns.slot}/{ns.release}"
        llama_binary = f"{code_dir}/llama/llama-server"
        for role in ROLES:
            _write(
                out / f"{label(role, ns.slot)}.plist",
                render_plist(
                    role,
                    prefix=code_dir,
                    blob_root=ns.blob_root,
                    state_root=ns.state_root,
                    log_dir=ns.log_dir,
                    llama_binary=None if role == ROLE_PULLER else llama_binary,
                    llama_sha256=None if role == ROLE_PULLER else (ns.llama_sha256 or None),
                    slot=ns.slot,
                ),
            )
            if role in _SPAWNING_ROLES:
                _write(
                    out / f"child-{role}.sb",
                    render_sandbox_profile(role, state_root=ns.state_root, slot=ns.slot),
                )
        _write(
            out / "kuroshio.pf.anchor",
            render_pf_anchor(egress_forwarder_port=ns.egress_forwarder_port),
        )
        _write(out / "slot.name", ns.slot + "\n")
        _write(out / "release.id", ns.release + "\n")
    except LaunchdRenderError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
