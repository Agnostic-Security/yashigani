# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Agnostic Security
"""YSG-RISK-328: HttpxDownloader resource bounds — size cap, free-space floor,
concurrency gate.

No live network: the real `download()` is exercised with a monkeypatched
`httpx.stream` and `shutil.disk_usage`, and the pure helpers are tested
directly. These pin that a pull cannot fill the disk or spawn unbounded
concurrent downloads.
"""
from __future__ import annotations

import types

import httpx
import pytest

import kuroshio.adapters.downloader as dl
from kuroshio.adapters.downloader import (
    DEFAULT_FREE_SPACE_MARGIN_BYTES,
    DownloadConcurrencyError,
    DownloadTooLargeError,
    HttpxDownloader,
    InsufficientDiskSpaceError,
    _parse_content_length,
    check_declared_size,
    require_free_space,
)


# --- pure helpers -----------------------------------------------------------


def test_check_declared_size_allows_unknown_and_under_limit() -> None:
    check_declared_size(None, 100)  # unknown length -> deferred to stream counter
    check_declared_size(100, 100)  # exactly at the limit is allowed


def test_check_declared_size_rejects_over_limit() -> None:
    with pytest.raises(DownloadTooLargeError):
        check_declared_size(101, 100)


def test_require_free_space_passes_and_fails() -> None:
    require_free_space(free_bytes=500, needed_bytes=100, margin_bytes=100)  # 500 >= 200
    with pytest.raises(InsufficientDiskSpaceError):
        require_free_space(free_bytes=150, needed_bytes=100, margin_bytes=100)  # 150 < 200


@pytest.mark.parametrize(
    "raw,expected",
    [("1024", 1024), (None, None), ("garbage", None), ("-5", None), ("0", 0)],
)
def test_parse_content_length(raw, expected) -> None:
    assert _parse_content_length(raw) == expected


# --- fakes for the real download() path (no network) ------------------------


class _FakeResp:
    def __init__(self, chunks: list[bytes], headers: dict[str, str] | None = None) -> None:
        self._chunks = chunks
        self.headers = headers or {}

    def raise_for_status(self) -> None:
        return None

    def iter_bytes(self):
        yield from self._chunks


class _FakeStream:
    def __init__(self, resp: _FakeResp) -> None:
        self._resp = resp

    def __enter__(self) -> _FakeResp:
        return self._resp

    def __exit__(self, *exc) -> bool:
        return False


def _patch(monkeypatch, resp: _FakeResp, free_bytes: int) -> None:
    monkeypatch.setattr(httpx, "stream", lambda *a, **k: _FakeStream(resp))
    monkeypatch.setattr(
        dl.shutil, "disk_usage", lambda _p: types.SimpleNamespace(total=0, used=0, free=free_bytes)
    )


def test_download_writes_file_within_bounds(monkeypatch, tmp_path) -> None:
    resp = _FakeResp([b"abc", b"def"], headers={"content-length": "6"})
    _patch(monkeypatch, resp, free_bytes=DEFAULT_FREE_SPACE_MARGIN_BYTES + 10_000)
    d = HttpxDownloader(max_bytes=1000)
    dest = tmp_path / "model.gguf"
    d.download("https://example/model.gguf", dest)
    assert dest.read_bytes() == b"abcdef"


def test_download_rejects_oversized_content_length(monkeypatch, tmp_path) -> None:
    resp = _FakeResp([b"x"], headers={"content-length": "99999"})
    _patch(monkeypatch, resp, free_bytes=DEFAULT_FREE_SPACE_MARGIN_BYTES + 10_000)
    d = HttpxDownloader(max_bytes=1000)
    dest = tmp_path / "model.gguf"
    with pytest.raises(DownloadTooLargeError):
        d.download("https://example/model.gguf", dest)
    assert not dest.exists()  # nothing left behind


def test_download_enforces_byte_cap_midstream_without_content_length(monkeypatch, tmp_path) -> None:
    # No content-length header -> the declared-size check can't fire; the
    # streaming counter must still abort once the written bytes exceed the cap.
    resp = _FakeResp([b"a" * 400, b"a" * 400, b"a" * 400], headers={})
    _patch(monkeypatch, resp, free_bytes=DEFAULT_FREE_SPACE_MARGIN_BYTES + 10_000)
    d = HttpxDownloader(max_bytes=1000)
    dest = tmp_path / "model.gguf"
    with pytest.raises(DownloadTooLargeError):
        d.download("https://example/model.gguf", dest)
    assert not dest.exists()


def test_download_requires_free_space_upfront(monkeypatch, tmp_path) -> None:
    resp = _FakeResp([b"abc"], headers={"content-length": "3"})
    _patch(monkeypatch, resp, free_bytes=10)  # far below the margin
    d = HttpxDownloader(max_bytes=1000)
    dest = tmp_path / "model.gguf"
    with pytest.raises(InsufficientDiskSpaceError):
        d.download("https://example/model.gguf", dest)
    assert not dest.exists()


def test_download_concurrency_gate_rejects_when_full(tmp_path) -> None:
    d = HttpxDownloader(max_concurrent_downloads=1)
    # Simulate one download already in flight by taking the only slot.
    assert d._slots.acquire(blocking=False) is True
    try:
        with pytest.raises(DownloadConcurrencyError):
            d.download("https://example/model.gguf", tmp_path / "x.gguf")
    finally:
        d._slots.release()


def test_download_releases_slot_after_success(monkeypatch, tmp_path) -> None:
    resp = _FakeResp([b"ok"], headers={"content-length": "2"})
    _patch(monkeypatch, resp, free_bytes=DEFAULT_FREE_SPACE_MARGIN_BYTES + 10_000)
    d = HttpxDownloader(max_bytes=1000, max_concurrent_downloads=1)
    d.download("https://example/m.gguf", tmp_path / "m.gguf")
    # slot must be free again — a second download acquires without error
    assert d._slots.acquire(blocking=False) is True
    d._slots.release()
