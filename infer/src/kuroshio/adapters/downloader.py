# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Injectable network-download interface.

Every network-touching adapter (currently only Hugging Face) depends on
this ABC, never on `httpx`/`requests` directly. Unit tests inject a fake
implementation — this package's test suite makes NO live network calls
(hard constraint in the build brief). The real implementation
(`HttpxDownloader`) is exercised only by integration/manual testing, never
by `pytest` — except for its resource-bound helpers, which ARE unit-tested
because they are pure and network-free (YSG-RISK-328).

Resource bounds (YSG-RISK-328): a model pull is attacker-influenced (the
gateway forwards an `/api/pull` whose repo/filename can be chosen). Without
bounds, a single pull can fill the disk (DoS of the whole host) or a burst of
pulls can exhaust bandwidth/disk concurrently. `HttpxDownloader` therefore
enforces three bounds: a maximum byte size (checked against the declared
Content-Length AND counted during streaming, since the header can lie or be
absent), a free-disk-space floor (checked before and periodically during the
write), and a process-wide concurrency cap (non-blocking — a pull over the cap
fails fast rather than piling up).
"""

from __future__ import annotations

import shutil
import threading
from abc import ABC, abstractmethod
from pathlib import Path

# A 27B model at f16 is ~54 GiB; 64 GiB is generous headroom for the largest
# tier-ladder model while still refusing an absurd (terabyte) download.
DEFAULT_MAX_BYTES = 64 * 2**30
# Never fill the disk to the brim — keep this much free beyond the download.
DEFAULT_FREE_SPACE_MARGIN_BYTES = 2 * 2**30
# The puller is one process; a handful of concurrent large pulls is already
# enough to saturate disk/bandwidth. Over the cap fails fast.
DEFAULT_MAX_CONCURRENT_DOWNLOADS = 2
# Re-check free space this often while streaming (catches an unknown-length
# download that outgrows the disk mid-flight).
_FREE_SPACE_RECHECK_INTERVAL_BYTES = 256 * 2**20


class DownloadError(Exception):
    """Raised when a download fails (network error, non-2xx status, etc)."""


class DownloadTooLargeError(DownloadError):
    """The download exceeded the configured byte cap (YSG-RISK-328)."""


class DownloadConcurrencyError(DownloadError):
    """Too many downloads are already in flight (YSG-RISK-328)."""


class InsufficientDiskSpaceError(DownloadError):
    """Not enough free disk space to safely complete the download."""


def check_declared_size(content_length: int | None, max_bytes: int | None) -> None:
    """Reject a download whose *declared* size already exceeds the cap, before
    a single byte is streamed. A missing/unknown Content-Length is allowed
    through here — the streaming counter enforces the cap in that case."""
    if content_length is not None and max_bytes is not None and content_length > max_bytes:
        raise DownloadTooLargeError(
            f"declared size {content_length} bytes exceeds the {max_bytes}-byte download limit"
        )


def require_free_space(free_bytes: int, needed_bytes: int, margin_bytes: int) -> None:
    """Raise unless at least ``needed_bytes + margin_bytes`` is free."""
    if free_bytes < needed_bytes + margin_bytes:
        raise InsufficientDiskSpaceError(
            f"insufficient disk space: {free_bytes} free, need {needed_bytes} + {margin_bytes} margin"
        )


class Downloader(ABC):
    """Fetches a URL to a local destination path."""

    @abstractmethod
    def download(self, url: str, dest: Path, *, headers: dict[str, str] | None = None) -> None:
        """Stream `url` to `dest`. Implementations MUST write to a temp path
        and only make the final `dest` visible atomically on success —
        callers (e.g. the blob store) additionally verify content digest
        before trusting the download, but the downloader itself must never
        leave a partially-written file at `dest`."""
        raise NotImplementedError


class HttpxDownloader(Downloader):
    """Real network implementation, used only outside the unit-test suite."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 300.0,
        max_bytes: int | None = DEFAULT_MAX_BYTES,
        free_space_margin_bytes: int = DEFAULT_FREE_SPACE_MARGIN_BYTES,
        max_concurrent_downloads: int = DEFAULT_MAX_CONCURRENT_DOWNLOADS,
    ) -> None:
        self._timeout_seconds = timeout_seconds
        self._max_bytes = max_bytes
        self._free_space_margin_bytes = free_space_margin_bytes
        self._max_concurrent = max_concurrent_downloads
        # Process-wide across all calls on this instance (the puller shares one
        # downloader). Bounded so release-without-acquire can never over-count.
        self._slots = threading.BoundedSemaphore(max_concurrent_downloads)

    def download(self, url: str, dest: Path, *, headers: dict[str, str] | None = None) -> None:
        import os
        from uuid import uuid4

        import httpx

        if not self._slots.acquire(blocking=False):
            raise DownloadConcurrencyError(
                f"too many concurrent downloads (max {self._max_concurrent}) — try again shortly"
            )

        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.parent / f".tmp-{uuid4().hex}"
        try:
            with httpx.stream(
                "GET", url, headers=headers, timeout=self._timeout_seconds, follow_redirects=True
            ) as resp:
                resp.raise_for_status()
                content_length = _parse_content_length(resp.headers.get("content-length"))
                check_declared_size(content_length, self._max_bytes)
                require_free_space(
                    shutil.disk_usage(dest.parent).free,
                    content_length or 0,
                    self._free_space_margin_bytes,
                )
                written = 0
                since_free_check = 0
                with open(tmp, "wb") as fh:
                    for chunk in resp.iter_bytes():
                        written += len(chunk)
                        if self._max_bytes is not None and written > self._max_bytes:
                            raise DownloadTooLargeError(
                                f"download exceeded the {self._max_bytes}-byte limit mid-stream"
                            )
                        since_free_check += len(chunk)
                        if since_free_check >= _FREE_SPACE_RECHECK_INTERVAL_BYTES:
                            since_free_check = 0
                            require_free_space(
                                shutil.disk_usage(dest.parent).free, 0, self._free_space_margin_bytes
                            )
                        fh.write(chunk)
            os.replace(tmp, dest)
        except httpx.HTTPError as exc:
            raise DownloadError(f"download failed for {url}: {exc}") from exc
        finally:
            tmp.unlink(missing_ok=True)
            self._slots.release()


def _parse_content_length(raw: str | None) -> int | None:
    """Parse a Content-Length header to a non-negative int, or None if absent
    or malformed (a lying/garbage header must not defeat the stream counter)."""
    if raw is None:
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


__all__ = [
    "Downloader",
    "DownloadError",
    "DownloadTooLargeError",
    "DownloadConcurrencyError",
    "InsufficientDiskSpaceError",
    "HttpxDownloader",
    "check_declared_size",
    "require_free_space",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_FREE_SPACE_MARGIN_BYTES",
    "DEFAULT_MAX_CONCURRENT_DOWNLOADS",
]
