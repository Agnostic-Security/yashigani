# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Agnostic Security
"""YSG-RISK-326: pull-by-name resolution over the signed catalogue.

`name` is part of the SIGNED covenant, and `SignedCatalog.resolve_by_name`
is the only name-based lookup. These pin that a caller pulling `qwen3:1.7b`
gets exactly the (repo, revision, filename, sha256) an admin vetted under that
name — with every admission check (presence, TTL, revocation) inherited, and
with no way to alias a trusted name onto other bytes.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from manifest_signer import ManifestSigner

from kuroshio.catalog import (
    CatalogVerificationError,
    CatalogVerifier,
    SignedCatalog,
    SignedCatalogEntry,
    StaticRevocationSource,
)

REVISION = "b" * 40
GOOD_SHA256 = "c" * 64
GOOD_LFS = "f" * 64


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture()
def keypair():
    k = ec.generate_private_key(ec.SECP256R1())
    return k, k.public_key()


def _mint(
    private_key,
    *,
    name: str,
    repo_id: str = "acme/tiny-model",
    revision: str = REVISION,
    filename: str = "tiny-model.Q4_K_M.gguf",
    sha256: str = GOOD_SHA256,
    max_trust_age_seconds: int = 90 * 24 * 3600,
    issued_at: str | None = None,
) -> SignedCatalogEntry:
    return ManifestSigner(private_key).mint(
        repo_id=repo_id,
        revision=revision,
        filename=filename,
        name=name,
        quant="Q4_K_M",
        sha256=sha256,
        lfs_object_id=GOOD_LFS,
        provenance_tier="vetted",
        signer_key_id="k1",
        max_trust_age_seconds=max_trust_age_seconds,
        issued_at=issued_at,
    )


def _catalog(public_key, entries, *, revocation=None) -> SignedCatalog:
    cat = SignedCatalog(CatalogVerifier(public_key), revocation_source=revocation)
    cat.load_entries(entries)
    return cat


# --- the signed-covenant property -------------------------------------------


def test_name_is_part_of_the_signed_payload(keypair) -> None:
    priv, pub = keypair
    entry = _mint(priv, name="qwen3:1.7b")
    # Re-label the name while keeping the original signature: verification MUST fail,
    # proving the name is signed over (not an unsigned side-channel alias).
    relabelled = SignedCatalogEntry(
        repo_id=entry.repo_id,
        revision=entry.revision,
        filename=entry.filename,
        name="totally-different:tag",
        quant=entry.quant,
        sha256=entry.sha256,
        lfs_object_id=entry.lfs_object_id,
        provenance_tier=entry.provenance_tier,
        issued_at=entry.issued_at,
        max_trust_age_seconds=entry.max_trust_age_seconds,
        signer_key_id=entry.signer_key_id,
        signature=entry.signature,
    )
    with pytest.raises(CatalogVerificationError):
        CatalogVerifier(pub).verify(relabelled)


@pytest.mark.parametrize("bad", ["", "has space", "x" * 201, "tab\tname"])
def test_entry_rejects_malformed_name(bad: str) -> None:
    with pytest.raises(ValueError, match="name"):
        SignedCatalogEntry(
            repo_id="acme/tiny-model",
            revision=REVISION,
            filename="tiny-model.gguf",
            name=bad,
            quant="Q4_K_M",
            sha256=GOOD_SHA256,
            lfs_object_id=GOOD_LFS,
            provenance_tier="vetted",
            issued_at=_iso(datetime.now(timezone.utc)),
            max_trust_age_seconds=3600,
            signature=b"",
            signer_key_id="k1",
        )


# --- resolve_by_name ---------------------------------------------------------


def test_resolve_by_name_returns_the_admitted_entry(keypair) -> None:
    priv, pub = keypair
    entry = _mint(priv, name="qwen3:1.7b")
    cat = _catalog(pub, [entry])
    got = cat.resolve_by_name("qwen3:1.7b")
    assert (got.repo_id, got.revision, got.filename, got.sha256) == (
        entry.repo_id,
        entry.revision,
        entry.filename,
        entry.sha256,
    )


def test_resolve_by_name_unknown_name_raises(keypair) -> None:
    priv, pub = keypair
    cat = _catalog(pub, [_mint(priv, name="qwen3:1.7b")])
    with pytest.raises(CatalogVerificationError, match="pull name"):
        cat.resolve_by_name("not-catalogued:tag")


def test_resolve_by_name_inherits_ttl(keypair) -> None:
    priv, pub = keypair
    stale = _mint(
        priv,
        name="qwen3:1.7b",
        issued_at=_iso(datetime.now(timezone.utc) - timedelta(hours=2)),
        max_trust_age_seconds=60,
    )
    cat = _catalog(pub, [stale])  # load verifies signature only; TTL is checked at resolve time
    with pytest.raises(CatalogVerificationError, match="trust age"):
        cat.resolve_by_name("qwen3:1.7b")


def test_resolve_by_name_respects_revocation(keypair) -> None:
    priv, pub = keypair
    entry = _mint(priv, name="qwen3:1.7b")
    revocation = StaticRevocationSource([(entry.repo_id, entry.revision, entry.filename)])
    cat = _catalog(pub, [entry], revocation=revocation)
    with pytest.raises(CatalogVerificationError, match="deny-list"):
        cat.resolve_by_name("qwen3:1.7b")


def test_load_entries_refuses_duplicate_name(keypair) -> None:
    priv, pub = keypair
    a = _mint(priv, name="qwen3:1.7b", filename="a.Q4_K_M.gguf")
    b = _mint(priv, name="qwen3:1.7b", filename="b.Q4_K_M.gguf")  # same name, different bytes
    cat = SignedCatalog(CatalogVerifier(pub))
    with pytest.raises(CatalogVerificationError, match="duplicate pull name"):
        cat.load_entries([a, b])
