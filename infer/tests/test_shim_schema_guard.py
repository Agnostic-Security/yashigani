# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Agnostic Security
"""YSG-RISK-329: `format` JSON-schema bounds guard.

A client-supplied `format` schema is compiled to a GBNF grammar by
llama-server; an oversized / very deep / very broad schema makes that
compilation pathologically expensive and stalls the single-replica engine.
The guard rejects an over-budget schema with HTTP 400 BEFORE it is forwarded.

These tests pin: (1) real schemas pass; (2) each of the three bounds (size,
depth, nodes) rejects; (3) the rejection surfaces as HTTP 400 (not 500) on
both /api/chat and /api/generate; (4) the existing `"json"` and small-schema
behaviour is unchanged.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from kuroshio.models import Provenance, ProvenanceKind
from kuroshio.shim.chat import translate_chat_request
from kuroshio.shim.generate import translate_generate_request
from kuroshio.shim.schema_guard import (
    MAX_SCHEMA_DEPTH,
    MAX_SCHEMA_NODES,
    SchemaTooComplexError,
    validate_json_schema,
)
from tests.fixtures.gguf_builder import DEFAULT_CHAT_TEMPLATE
from tests.test_app import _build_app


@pytest.fixture()
def ingested_model(tmp_blob_store, minimal_gguf_bytes, tmp_path):
    src = tmp_path / "model.gguf"
    src.write_bytes(minimal_gguf_bytes)
    return tmp_blob_store.put_from_path(
        src,
        metadata={
            "name": "llama3:8b",
            "family": "llama",
            "quantization_level": "Q4_K_M",
            "chat_template": DEFAULT_CHAT_TEMPLATE,
        },
        provenance=Provenance(kind=ProvenanceKind.LOCAL_FILE, origin=str(src), sha256=""),
    )


def _schema_of_depth(depth: int) -> dict:
    """A dict schema of EXACTLY `depth` nested container levels (one dict per
    level, so the container depth is unambiguous for boundary assertions)."""
    node: dict = {"type": "object"}
    for _ in range(depth - 1):
        node = {"items": node}
    return node


def _schema_of_nodes(n: int) -> dict:
    """A shallow dict schema with ~`n` container nodes but a small serialized
    size (a list of `n` empty arrays) — trips the node cap, not the byte cap."""
    return {"items": [[] for _ in range(n)]}


# --- the guard in isolation -------------------------------------------------


def test_validate_accepts_a_realistic_schema() -> None:
    schema = {
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "age": {"type": "integer"},
            "tags": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["name"],
    }
    validate_json_schema(schema)  # must not raise


def test_validate_rejects_oversized_schema() -> None:
    # One string property whose description blows past the 16 KiB byte cap.
    huge = {"type": "object", "properties": {"x": {"type": "string", "description": "A" * 20000}}}
    with pytest.raises(SchemaTooComplexError, match="too large"):
        validate_json_schema(huge)


def test_validate_rejects_too_deep_schema() -> None:
    with pytest.raises(SchemaTooComplexError, match="too deeply"):
        validate_json_schema(_schema_of_depth(MAX_SCHEMA_DEPTH + 1))


def test_validate_rejects_too_many_nodes() -> None:
    # Many shallow sibling array nodes — breadth, not depth — trips the node cap
    # while staying under the depth and (just) within reach of the byte cap.
    wide = _schema_of_nodes(MAX_SCHEMA_NODES + 50)
    with pytest.raises(SchemaTooComplexError, match="too many nodes"):
        validate_json_schema(wide)


def test_validate_accepts_schema_at_the_depth_boundary() -> None:
    # Exactly MAX_SCHEMA_DEPTH must pass — the cap rejects only what EXCEEDS it.
    validate_json_schema(_schema_of_depth(MAX_SCHEMA_DEPTH))


# --- translation layer calls the guard --------------------------------------


def test_translate_chat_rejects_pathological_format() -> None:
    with pytest.raises(SchemaTooComplexError):
        translate_chat_request({"messages": [], "format": _schema_of_depth(MAX_SCHEMA_DEPTH + 1)})


def test_translate_generate_rejects_pathological_format() -> None:
    with pytest.raises(SchemaTooComplexError):
        translate_generate_request({"prompt": "x", "format": _schema_of_depth(MAX_SCHEMA_DEPTH + 1)})


def test_translate_chat_still_accepts_small_schema() -> None:
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}}
    assert translate_chat_request({"messages": [], "format": schema})["json_schema"] == schema


# --- end-to-end: the DoS schema is rejected with 400, never 500 -------------


def test_api_chat_rejects_pathological_format_with_400(tmp_blob_store, ingested_model) -> None:
    app, _supervisor, _upstream = _build_app(tmp_blob_store)
    client = TestClient(app)
    resp = client.post(
        "/api/chat",
        json={"model": "llama3:8b", "messages": [{"role": "user", "content": "hi"}], "format": _schema_of_depth(MAX_SCHEMA_DEPTH + 1)},
    )
    assert resp.status_code == 400  # a resource bound, not an unhandled 500


def test_api_generate_rejects_pathological_format_with_400(tmp_blob_store, ingested_model) -> None:
    app, _supervisor, _upstream = _build_app(tmp_blob_store)
    client = TestClient(app)
    resp = client.post(
        "/api/generate",
        json={"model": "llama3:8b", "prompt": "hi", "format": _schema_of_depth(MAX_SCHEMA_DEPTH + 1)},
    )
    assert resp.status_code == 400
