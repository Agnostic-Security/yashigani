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
  * egress            — pf anchor: classifier + chat accounts are blocked from
                        everything except lo0; the puller is not blocked.
                        (pf must reference the anchor; the privileged setup
                        script prints the exact line, it does not edit pf.conf.)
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
#: Loopback ports. Distinct per role; all bound to 127.0.0.1 only.
ROLE_PORT = {ROLE_CLASSIFIER: 11501, ROLE_CHAT: 11502, ROLE_PULLER: 11503}
LOOPBACK = "127.0.0.1"
ANCHOR_NAME = "com.agnosticsec.yashigani/kuroshio"

#: Roles that spawn llama-server (the puller ships/uses no inference binary).
_SPAWNING_ROLES = (ROLE_CLASSIFIER, ROLE_CHAT)

_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/+@-]+$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class LaunchdRenderError(ValueError):
    """Refused to render: an input would put an unsafe value into a plist."""


def label(role: str) -> str:
    _check_role(role)
    return f"{LABEL_PREFIX}.{role}"


def _check_role(role: str) -> None:
    if role not in ROLES:
        raise LaunchdRenderError(f"unknown role {role!r}")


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
) -> dict[str, str]:
    """Policy-fixed env (single source) + Mac deployment values."""
    _check_role(role)
    env = role_fixed_env(role)
    env["YSG_KUROSHIO_BLOB_STORE_ROOT"] = _check_path("blob_root", blob_root)
    env["HOME"] = _check_path("state_root", state_root) + f"/{role}"
    env["PATH"] = "/usr/bin:/bin"
    if role in _SPAWNING_ROLES:
        if llama_binary is None:
            raise LaunchdRenderError(f"role {role} requires llama_binary")
        env["YSG_KUROSHIO_LLAMA_SERVER_BINARY"] = _check_path("llama_binary", llama_binary)
        if llama_sha256:
            if not _SHA256.match(llama_sha256):
                raise LaunchdRenderError("llama_sha256 must be 64 lowercase hex chars")
            env["YSG_KUROSHIO_LLAMA_SERVER_SHA256"] = llama_sha256
    return env


def render_plist(
    role: str,
    *,
    prefix: str,
    blob_root: str,
    state_root: str,
    log_dir: str,
    llama_binary: str | None,
    llama_sha256: str | None,
) -> str:
    """Render the LaunchDaemon plist for `role`."""
    _check_role(role)
    prefix = _check_path("prefix", prefix)
    log_dir = _check_path("log_dir", log_dir)
    env = role_environment(
        role,
        blob_root=blob_root,
        state_root=state_root,
        llama_binary=llama_binary,
        llama_sha256=llama_sha256,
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
        str(ROLE_PORT[role]),
        "--no-server-header",
    ]
    args_xml = "\n".join(f"    <string>{_x(a)}</string>" for a in args)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{_x(label(role))}</string>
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
  <string>{_x(state_root)}/{role}</string>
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
  <string>{_x(log_dir)}/{role}.log</string>
  <key>StandardErrorPath</key>
  <string>{_x(log_dir)}/{role}.err.log</string>
</dict>
</plist>
"""


def render_pf_anchor() -> str:
    """pf rules: classifier + chat accounts may only talk on lo0; puller free.

    Quick-block rules come first so a later broad pass cannot re-open them.
    """
    users = ", ".join(ROLE_USER[r] for r in (ROLE_CLASSIFIER, ROLE_CHAT))
    return (
        "# Yashigani Kuroshio egress policy (D29): only the puller has egress.\n"
        "# Generated by kuroshio.deploy.launchd — do not hand-edit.\n"
        f"block drop out quick on ! lo0 proto {{ tcp udp icmp }} all user {{ {users} }}\n"
        f"pass out quick on lo0 all user {{ {users} }}\n"
    )


def _write(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="staging dir (must already exist)")
    ap.add_argument("--prefix", default="/opt/yashigani/kuroshio")
    ap.add_argument("--blob-root", default="/var/db/yashigani/kuroshio/blobs")
    ap.add_argument("--state-root", default="/var/db/yashigani/kuroshio/state")
    ap.add_argument("--log-dir", default="/var/log/yashigani")
    ap.add_argument("--llama-binary", default="/opt/yashigani/kuroshio/llama/llama-server")
    ap.add_argument("--llama-sha256", default="")
    ns = ap.parse_args(argv)
    out = Path(ns.out)
    if not out.is_dir():
        print(f"error: --out {out} is not a directory", file=sys.stderr)
        return 2
    try:
        for role in ROLES:
            _write(
                out / f"{label(role)}.plist",
                render_plist(
                    role,
                    prefix=ns.prefix,
                    blob_root=ns.blob_root,
                    state_root=ns.state_root,
                    log_dir=ns.log_dir,
                    llama_binary=None if role == ROLE_PULLER else ns.llama_binary,
                    llama_sha256=None if role == ROLE_PULLER else (ns.llama_sha256 or None),
                ),
            )
        _write(out / "kuroshio.pf.anchor", render_pf_anchor())
    except LaunchdRenderError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
