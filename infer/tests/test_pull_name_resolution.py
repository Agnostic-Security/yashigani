# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Agnostic Security
"""YSG-RISK-326: /api/pull body resolution — explicit triple AND ollama-style
name, the latter resolved through the signed catalogue.

These pin the entrypoint glue (`_resolve_pull_request`, `_pull_name_from_body`):
an explicit repo_id/revision/filename body is unchanged; a name-based body is
resolved to the catalogue's vetted (repo, revision, filename, sha256); a
name-based body with no catalogue is refused with a clear error rather than
silently falling through to an unverified pull.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from manifest_signer import ManifestSigner

from kuroshio.catalog import CatalogVerificationError, CatalogVerifier, SignedCatalog
from kuroshio.entrypoint import _pull_name_from_body, _resolve_pull_request

REVISION = "b" * 40
GOOD_SHA256 = "c" * 64
GOOD_LFS = "f" * 64


def _catalog_with(name: str) -> SignedCatalog:
    priv = ec.generate_private_key(ec.SECP256R1())
    entry = ManifestSigner(priv).mint(
        repo_id="acme/tiny-model",
        revision=REVISION,
        filename="tiny-model.Q4_K_M.gguf",
        name=name,
        quant="Q4_K_M",
        sha256=GOOD_SHA256,
        lfs_object_id=GOOD_LFS,
        provenance_tier="vetted",
        signer_key_id="k1",
        max_trust_age_seconds=90 * 24 * 3600,
        issued_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    cat = SignedCatalog(CatalogVerifier(priv.public_key()))
    cat.load_entries([entry])
    return cat


# --- name extraction --------------------------------------------------------


@pytest.mark.parametrize(
    "body,expected",
    [
        ({"name": "qwen3:1.7b"}, "qwen3:1.7b"),
        ({"model": "qwen3:1.7b"}, "qwen3:1.7b"),
        ({"name": "  qwen3:1.7b  "}, "qwen3:1.7b"),
        ({"name": ""}, None),
        ({"repo_id": "x"}, None),
        ({"name": 123}, None),
    ],
)
def test_pull_name_from_body(body, expected) -> None:
    assert _pull_name_from_body(body) == expected


# --- explicit-triple path unchanged -----------------------------------------


def test_explicit_triple_body_is_unchanged() -> None:
    body = {"repo_id": "acme/m", "revision": REVISION, "filename": "m.gguf"}
    kwargs = _resolve_pull_request(body, None)
    assert kwargs["repo_id"] == "acme/m"
    assert kwargs["revision"] == REVISION
    assert kwargs["filename"] == "m.gguf"


# --- name-based path resolves via the catalogue -----------------------------


def test_name_body_resolves_via_catalogue() -> None:
    cat = _catalog_with("qwen3:1.7b")
    kwargs = _resolve_pull_request({"name": "qwen3:1.7b"}, cat)
    assert kwargs["repo_id"] == "acme/tiny-model"
    assert kwargs["revision"] == REVISION
    assert kwargs["filename"] == "tiny-model.Q4_K_M.gguf"
    # the catalogue digest is authoritative for a name-based pull
    assert kwargs["expected_sha256"] == GOOD_SHA256


def test_name_body_licence_flag_only_true_bool() -> None:
    cat = _catalog_with("qwen3:1.7b")
    assert _resolve_pull_request({"name": "qwen3:1.7b", "licence_accepted": "false"}, cat)[
        "licence_accepted"
    ] is False
    assert _resolve_pull_request({"name": "qwen3:1.7b", "licence_accepted": True}, cat)[
        "licence_accepted"
    ] is True


def test_name_body_without_catalogue_is_refused() -> None:
    with pytest.raises(ValueError, match="no signed catalogue is configured"):
        _resolve_pull_request({"name": "qwen3:1.7b"}, None)


def test_unknown_name_surfaces_catalogue_error() -> None:
    cat = _catalog_with("qwen3:1.7b")
    with pytest.raises(CatalogVerificationError):
        _resolve_pull_request({"name": "nope:tag"}, cat)


def test_body_with_neither_repo_nor_name_is_refused() -> None:
    with pytest.raises(ValueError, match="neither an explicit repo_id nor a model name"):
        _resolve_pull_request({}, _catalog_with("qwen3:1.7b"))
