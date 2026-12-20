# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Ollama byte-parity: `stream: false` single-object replies + `format` constraint.

Two shared Linux+Mac gaps closed here:

  1. `stream: false` — ollama returns ONE JSON object (Content-Type
     application/json), NOT an NDJSON stream. Before the fix the handler always
     returned a streaming NDJSON response AND forwarded `stream:false` to
     llama-server, whose single application/json body was then fed through the
     SSE line parser and raised `SSEFramingError` -> 500. So this was an active
     bug, not merely a cosmetic divergence.

  2. `format` — ollama's `"json"` / JSON-schema constraint was dropped entirely,
     silently leaving structured-output requests unconstrained.

The parity assertion that matters: the non-stream object's field set must equal
the streaming `done: true` line's field set (only the content field differs),
which these tests pin by deriving both from the same builders.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kuroshio.models import Provenance, ProvenanceKind
from kuroshio.shim.chat import (
    chat_event_to_obj,
    chat_response_to_obj,
    translate_chat_request,
)
from kuroshio.shim.generate import (
    generate_event_to_obj,
    generate_response_to_obj,
    translate_generate_request,
)
from tests.fixtures.gguf_builder import DEFAULT_CHAT_TEMPLATE
from tests.test_app import _build_app  # reuse the in-process app harness


@pytest.fixture()
def ingested_model(tmp_blob_store, minimal_gguf_bytes, tmp_path):
    """Seed a resident `llama3:8b` so `/api/chat` + `/api/generate` resolve.

    Local mirror of `test_app.ingested_model` — defined here rather than
    cross-module-imported (which trips ruff F811 on the fixture-param pattern).
    """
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


# --- format -> json_schema translation ------------------------------------


def test_chat_format_json_maps_to_empty_json_schema() -> None:
    req = translate_chat_request({"messages": [], "format": "json"})
    assert req["json_schema"] == {}


def test_chat_format_schema_dict_passes_through() -> None:
    schema = {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}
    req = translate_chat_request({"messages": [], "format": schema})
    assert req["json_schema"] == schema


def test_chat_no_format_leaves_request_unconstrained() -> None:
    req = translate_chat_request({"messages": []})
    assert "json_schema" not in req


def test_chat_empty_format_string_is_unconstrained() -> None:
    # ollama treats format:"" as "no constraint" — must NOT emit an empty schema
    # (which would wrongly force any-JSON output).
    req = translate_chat_request({"messages": [], "format": ""})
    assert "json_schema" not in req


def test_generate_format_json_maps_to_empty_json_schema() -> None:
    req = translate_generate_request({"prompt": "x", "format": "json"})
    assert req["json_schema"] == {}


def test_generate_format_schema_dict_passes_through() -> None:
    schema = {"type": "array"}
    req = translate_generate_request({"prompt": "x", "format": schema})
    assert req["json_schema"] == schema


def test_generate_no_format_leaves_request_unconstrained() -> None:
    assert "json_schema" not in translate_generate_request({"prompt": "x"})


# --- non-stream single-object shape ----------------------------------------

# A single non-stream llama-server /completion reply: full `content`, stats.
_LLAMA_SINGLE: dict[str, Any] = {
    "content": "the whole answer",
    "tokens_evaluated": 11,
    "tokens_predicted": 4,
    "timings": {"predicted_ms": 42, "prompt_ms": 7},
}


def _streaming_done_fields_chat() -> set[str]:
    # the field set ollama emits on the streaming `done: true` chat line
    obj, is_final = chat_event_to_obj({**_LLAMA_SINGLE, "stop": True}, "m")
    assert is_final
    return set(obj.keys())


def test_chat_response_to_obj_field_set_equals_streaming_done_line() -> None:
    non_stream = chat_response_to_obj(_LLAMA_SINGLE, "llama3:8b")
    # Parity by construction: identical field set to the streaming final line.
    assert set(non_stream.keys()) == _streaming_done_fields_chat()


def test_chat_response_to_obj_carries_full_content_and_done_true() -> None:
    obj = chat_response_to_obj(_LLAMA_SINGLE, "llama3:8b")
    assert obj["done"] is True
    assert obj["done_reason"] == "stop"
    assert obj["message"] == {"role": "assistant", "content": "the whole answer"}
    assert obj["model"] == "llama3:8b"
    assert obj["eval_count"] == 4
    assert obj["prompt_eval_count"] == 11


def test_generate_response_to_obj_carries_full_response_and_done_true() -> None:
    obj = generate_response_to_obj(_LLAMA_SINGLE, "llama3:8b")
    done_obj, is_final = generate_event_to_obj({**_LLAMA_SINGLE, "stop": True}, "llama3:8b")
    assert is_final
    assert set(obj.keys()) == set(done_obj.keys())
    assert obj["done"] is True
    assert obj["response"] == "the whole answer"


def test_non_stream_never_relies_on_upstream_stop_flag() -> None:
    # llama-server may omit `stop` in non-stream mode; the builder must still
    # produce the done:true object (regression guard for the "forced stop" fix).
    no_stop = {k: v for k, v in _LLAMA_SINGLE.items()}
    assert "stop" not in no_stop
    assert chat_response_to_obj(no_stop, "m")["done"] is True
    assert generate_response_to_obj(no_stop, "m")["done"] is True


# --- app-level framing: stream:false returns ONE application/json object ----


def test_api_chat_stream_false_returns_single_json_object(tmp_blob_store, ingested_model) -> None:
    app, _supervisor, _upstream = _build_app(tmp_blob_store, json_response=_LLAMA_SINGLE)
    client = TestClient(app)
    resp = client.post(
        "/api/chat",
        json={"model": "llama3:8b", "messages": [{"role": "user", "content": "hi"}], "stream": False},
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
    # the whole body is ONE JSON object, not newline-delimited chunks
    body = resp.json()
    assert "\n" not in resp.text.strip()
    assert body["done"] is True
    assert body["message"]["content"] == "the whole answer"


def test_api_chat_stream_false_forwards_stream_false_upstream(tmp_blob_store, ingested_model) -> None:
    app, _supervisor, upstream = _build_app(tmp_blob_store, json_response=_LLAMA_SINGLE)
    client = TestClient(app)
    client.post(
        "/api/chat",
        json={"model": "llama3:8b", "messages": [{"role": "user", "content": "hi"}], "stream": False},
    )
    # request_json was used (not stream_lines) and the flag was forwarded
    assert upstream.requested_bodies[0]["stream"] is False


def test_api_generate_stream_false_returns_single_json_object(tmp_blob_store, ingested_model) -> None:
    app, _supervisor, _upstream = _build_app(tmp_blob_store, json_response=_LLAMA_SINGLE)
    client = TestClient(app)
    resp = client.post("/api/generate", json={"model": "llama3:8b", "prompt": "hi", "stream": False})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
    body = resp.json()
    assert body["done"] is True
    assert body["response"] == "the whole answer"


def test_api_generate_enforces_token_ceiling_when_num_predict_omitted(tmp_blob_store, ingested_model) -> None:
    # red-team F1: a request that omits num_predict must still be clamped to the
    # configured ceiling in the OUTGOING llama-server body, not left unbounded.
    from kuroshio.supervisor.supervisor import ResourceLimits

    sse = ['data: {"content": "", "stop": true, "timings": {"predicted_ms": 1}}', ""]
    app, _supervisor, upstream = _build_app(
        tmp_blob_store, sse_lines=sse, resource_limits=ResourceLimits(max_tokens_per_request=256)
    )
    client = TestClient(app)
    client.post("/api/generate", json={"model": "llama3:8b", "prompt": "hi"})  # no num_predict
    assert upstream.requested_bodies[0]["n_predict"] == 256


def test_api_generate_clamps_negative_num_predict(tmp_blob_store, ingested_model) -> None:
    # num_predict:-1 ("infinite") must be floored to the ceiling, not forwarded.
    from kuroshio.supervisor.supervisor import ResourceLimits

    sse = ['data: {"content": "", "stop": true, "timings": {"predicted_ms": 1}}', ""]
    app, _supervisor, upstream = _build_app(
        tmp_blob_store, sse_lines=sse, resource_limits=ResourceLimits(max_tokens_per_request=256)
    )
    client = TestClient(app)
    client.post("/api/generate", json={"model": "llama3:8b", "prompt": "hi", "options": {"num_predict": -1}})
    assert upstream.requested_bodies[0]["n_predict"] == 256


def test_api_chat_stream_true_still_ndjson(tmp_blob_store, ingested_model) -> None:
    # regression: the default (streaming) path is unchanged.
    sse_lines = [
        'data: {"content": "hel", "stop": false}',
        "",
        'data: {"content": "lo", "stop": true, "timings": {"predicted_ms": 1}}',
        "",
    ]
    app, _supervisor, _upstream = _build_app(tmp_blob_store, sse_lines=sse_lines)
    client = TestClient(app)
    resp = client.post(
        "/api/chat",
        json={"model": "llama3:8b", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/x-ndjson")
    lines = [ln for ln in resp.text.splitlines() if ln.strip()]
    assert len(lines) == 2
    assert json.loads(lines[-1])["done"] is True
