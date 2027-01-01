# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Startup orphan sweep for engine child processes (G-3 / YSG-RISK-299).

Graceful shutdown unloads every resident child (app lifespan), but SIGKILL of the
supervisor runs no hook in any language. launchd then reparents the llama-server
child to init; it keeps a Metal context and a socket alive with nothing owning it.
The guarantee for that case is a sweep at the NEXT startup, which needs a marker
that survives the supervisor: a 0600 pidfile next to each child's inner socket
(`<socket>.pid`), written at spawn and removed at unload.

Safety: a recorded pid is only ever signalled if (a) the recorded OWNER
supervisor is gone or is us, (b) the process at that pid still has the exact
start-time token recorded at spawn (pid-reuse guard), and (c) its command line
still names the engine binary. Anything unverifiable is left alone — an orphan
that lingers is a resource leak, a wrongly-killed unrelated process is an outage.

One codebase, no platform branching (D24): `ps -o lstart=,command=` is the same
on Linux and macOS. The inspector/kill/sleep are injectable so the unit tests
spawn nothing.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import stat
import subprocess
import time
from pathlib import Path
from typing import Callable, Protocol

logger = logging.getLogger(__name__)

PIDFILE_SUFFIX = ".pid"


class ProcessInspector(Protocol):
    def start_token(self, pid: int) -> str | None: ...
    def command(self, pid: int) -> str | None: ...


class PsProcessInspector:
    """`ps`-backed inspector. Returns None when the process does not exist."""

    def _ps(self, field: str, pid: int) -> str | None:
        try:
            out = subprocess.run(  # noqa: S603 - fixed argv, pid is an int
                ["/bin/ps", "-o", f"{field}=", "-p", str(int(pid))],
                capture_output=True, text=True, timeout=5, check=False,
                env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            )
        except (OSError, subprocess.SubprocessError):
            return None
        text = (out.stdout or "").strip()
        return text or None

    def start_token(self, pid: int) -> str | None:
        return self._ps("lstart", pid)

    def command(self, pid: int) -> str | None:
        return self._ps("command", pid)


def pidfile_for(socket_path: str) -> Path:
    return Path(socket_path + PIDFILE_SUFFIX)


def record_child(
    socket_path: str, *, pid: int, binary: str, inspector: ProcessInspector, owner_pid: int | None = None
) -> None:
    """Write the marker for a just-spawned child. Raises OSError if it cannot be written."""
    owner = os.getpid() if owner_pid is None else owner_pid
    body = json.dumps(
        {
            "pid": pid,
            "start": inspector.start_token(pid) or "",
            "binary": os.path.basename(binary),
            "owner_pid": owner,
            "owner_start": inspector.start_token(owner) or "",
        }
    )
    fd = os.open(pidfile_for(socket_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(body)


def forget_child(socket_path: str | None) -> None:
    if socket_path is None:
        return
    try:
        os.unlink(pidfile_for(socket_path))
    except FileNotFoundError:
        pass
    except OSError:
        logger.warning("could not remove child pidfile for %s", socket_path)


def _unlink(p: Path) -> None:
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass
    except OSError:
        logger.warning("orphan sweep: cannot unlink %s", p)


def sweep_orphans(
    socket_dir: Path,
    *,
    inspector: ProcessInspector | None = None,
    own_pid: int | None = None,
    kill: Callable[[int, int], None] = os.kill,
    sleep: Callable[[float], None] = time.sleep,
    term_grace_seconds: float = 3.0,
) -> list[int]:
    """Terminate verified orphan engine children recorded under `socket_dir`
    and remove their stale sockets + pidfiles. Returns the pids signalled."""
    insp = inspector or PsProcessInspector()
    me = os.getpid() if own_pid is None else own_pid
    killed: list[int] = []
    live_sockets: set[str] = set()
    try:
        entries = sorted(os.listdir(socket_dir))
    except FileNotFoundError:
        return killed
    for name in entries:
        if not name.endswith(PIDFILE_SUFFIX):
            continue
        pf = socket_dir / name
        sock = socket_dir / name[: -len(PIDFILE_SUFFIX)]
        try:
            st = os.lstat(pf)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                logger.warning("orphan sweep: ignoring non-regular/foreign pidfile %s", pf)
                continue
            rec = json.loads(pf.read_text())
            pid, start = int(rec["pid"]), str(rec["start"])
            owner_pid, owner_start = int(rec["owner_pid"]), str(rec["owner_start"])
            binary = str(rec["binary"])
        except (OSError, ValueError, KeyError, TypeError):
            logger.warning("orphan sweep: unreadable pidfile %s removed", pf)
            _unlink(pf)
            _unlink(sock)
            continue
        if owner_pid != me and owner_start and insp.start_token(owner_pid) == owner_start:
            live_sockets.add(str(sock))  # belongs to a live sibling supervisor
            continue
        if pid > 1 and pid != me and start and insp.start_token(pid) == start:
            cmd = insp.command(pid) or ""
            if binary and binary in cmd:
                kill(pid, signal.SIGTERM)
                waited = 0.0
                while waited < term_grace_seconds and insp.start_token(pid) == start:
                    sleep(0.1)
                    waited += 0.1
                if insp.start_token(pid) == start:  # re-verify identity before the hard kill
                    kill(pid, signal.SIGKILL)
                killed.append(pid)
                logger.warning("orphan sweep: terminated stale engine child pid=%d", pid)
        _unlink(sock)
        _unlink(pf)
    # stale sockets with no marker at all (dead child, or marker lost)
    for name in entries:
        if name.endswith(PIDFILE_SUFFIX) or not name.startswith("llama-") or not name.endswith(".sock"):
            continue
        p = socket_dir / name
        try:
            if stat.S_ISSOCK(os.lstat(p).st_mode) and str(p) not in live_sockets and not os.path.exists(str(p) + PIDFILE_SUFFIX):
                _unlink(p)
        except OSError:
            continue
    return killed
