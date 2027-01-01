# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Stage C.3 — golden-fixture WIRE-format coverage for every ollama-compat route.

Complements ``test_shim_ollama_golden_parity.py`` (which pins key sets of the
tags/show/generate fixtures captured from a live ollama). This module drives the
REAL FastAPI routes in-process (fake supervisor + fake upstream, no GPU, no
llama-server, no network) and compares the HTTP response, field-for-field and
type-for-type, against committed golden files in ``fixtures/ollama-golden/``:

    chat_stream.ndjson / chat_nonstream.json      /api/chat       (both legs)
    generate_stream.ndjson / generate_nonstream.json /api/generate (both legs)
    tags.json / show.json                          /api/tags, /api/show
    ps.json                                        /api/ps
    embed.json / embeddings.json                   /api/embed, /api/embeddings
    pull_stream.ndjson                             /api/pull       (NDJSON)
    version.json                                   /api/version

Fixtures other than the four captured pre-existing ones are SYNTHETIC from
ollama's documented wire format (docs/api.md): only field names, JSON types,
key order-insensitive sets and ns units are asserted — never values.

Platform legs: every wire test is parametrised over ``leg`` in
{linux, darwin}. The product has exactly one code path (D24, no platform
branching); the legs differ only in the supervisor INPUTS a host feeds it
(Linux container: partial/full CUDA offload; macOS host-native: Metal
full-offload, ``n_gpu_layers=999``). The wire bytes must be identical across
legs. Select with ``pytest -m darwin`` / ``-m linux``.

Known divergences from ollama discovered while writing these fixtures are
pinned as ``xfail(strict=True)`` named DIV-n: they document the gap, and flip
RED the moment someone fixes it (forcing the xfail to be removed).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from kuroshio.models import Provenance, ProvenanceKind
from kuroshio.supervisor.supervisor import LoadConfig
from tests.fixtures.gguf_builder import DEFAULT_CHAT_TEMPLATE
from tests.test_app import _build_app

GOLDEN = Path(__file__).parent / "fixtures" / "ollama-golden"

LEGS = [
    pytest.param("linux", marks=pytest.mark.linux, id="linux"),
    pytest.param("darwin", marks=pytest.mark.darwin, id="darwin"),
]
# What each host feeds the (single, platform-agnostic) supervisor.
_LEG_N_GPU_LAYERS = {"linux": 33, "darwin": 999}


def _json(name: str) -> Any:
    return json.loads((GOLDEN / name).read_text())


def _ndjson(name: str) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in (GOLDEN / name).read_text().splitlines() if ln.strip()]


def _shape(value: Any) -> Any:
    """Recursive key->JSON-type map (values ignored). Empty list -> ['empty']."""
    if isinstance(value, dict):
        return {k: _shape(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_shape(value[0])] if value else ["empty"]
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if value is None:
        return "null"
    return "str"


def _keys(value: dict[str, Any]) -> set[str]:
    return set(value.keys())


@pytest.fixture(params=LEGS)
def leg(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture()
def model(tmp_blob_store, minimal_gguf_bytes, tmp_path):
    src = tmp_path / "model.gguf"
    src.write_bytes(minimal_gguf_bytes)
    return tmp_blob_store.put_from_path(
        src,
        metadata={
            "name": "llama3:8b",
            "family": "llama",
            "parameter_size": "8.0B",
            "quantization_level": "Q4_K_M",
            "chat_template": DEFAULT_CHAT_TEMPLATE,
        },
        provenance=Provenance(kind=ProvenanceKind.LOCAL_FILE, origin=str(src), sha256=""),
    )


# llama-server native shapes (synthetic): timings in MILLISECONDS.
_TIMINGS = {"predicted_ms": 47.739, "prompt_ms": 157.216}
_SSE = [
    'data: {"content": "Hel", "stop": false}',
    "",
    'data: {"content": "lo", "stop": false}',
    "",
    'data: {"content": "", "stop": true, "tokens_evaluated": 34, "tokens_predicted": 3, '
    '"tokens_cached_ids": [1, 2, 3], "timings": {"predicted_ms": 47.739, "prompt_ms": 157.216}}',
    "",
]
_SINGLE = {
    "content": "Hello",
    "tokens_evaluated": 34,
    "tokens_predicted": 3,
    "tokens_cached_ids": [1, 2, 3],
    "timings": _TIMINGS,
}


def _client(tmp_blob_store, **kw: Any) -> tuple[TestClient, Any]:
    app, supervisor, _up = _build_app(tmp_blob_store, **kw)
    return TestClient(app), supervisor


def _lines(resp) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in resp.text.splitlines() if ln.strip()]


# ---------------------------------------------------------------- /api/chat --


def test_chat_stream_content_type_and_chunk_shape(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, sse_lines=_SSE)
    resp = client.post("/api/chat", json={"model": "llama3:8b", "messages": [{"role": "user", "content": "hi"}]})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/x-ndjson")
    chunks = _lines(resp)
    golden = _ndjson("chat_stream.ndjson")
    assert len(chunks) == len(golden)
    non_final = [c for c in chunks if not c["done"]]
    golden_non_final = [c for c in golden if not c["done"]]
    for got in non_final:
        assert _shape(got) == _shape(golden_non_final[0])  # keys AND types
        assert got["message"]["role"] == "assistant"
    assert [c["message"]["content"] for c in chunks] == ["Hel", "lo", ""]
    assert all(c["model"] == "llama3:8b" for c in chunks)  # model echoed verbatim
    assert [c["done"] for c in chunks] == [False, False, True]


def test_chat_stream_final_has_done_reason_and_counts(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, sse_lines=_SSE)
    final = _lines(client.post("/api/chat", json={"model": "llama3:8b", "messages": []}))[-1]
    golden_final = _ndjson("chat_stream.ndjson")[-1]
    assert final["done"] is True
    assert final["done_reason"] == golden_final["done_reason"] == "stop"
    assert final["prompt_eval_count"] == 34 and final["eval_count"] == 3
    # fields the shim DOES emit have ollama's types
    for k in ("model", "created_at", "message", "done", "done_reason", "prompt_eval_count", "eval_count"):
        assert _shape(final[k]) == _shape(golden_final[k]), k


@pytest.mark.xfail(strict=True, reason="DIV-1: chat done object omits load_duration + prompt_eval_duration")
def test_chat_stream_final_key_set_equals_ollama(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, sse_lines=_SSE)
    final = _lines(client.post("/api/chat", json={"model": "llama3:8b", "messages": []}))[-1]
    assert _keys(final) == _keys(_ndjson("chat_stream.ndjson")[-1])


def test_chat_nonstream_single_object_matches_stream_final_keys(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, json_response=_SINGLE)
    resp = client.post("/api/chat", json={"model": "llama3:8b", "messages": [], "stream": False})
    assert resp.headers["content-type"].startswith("application/json")
    body = resp.json()
    golden = _json("chat_nonstream.json")
    assert body["message"] == {"role": "assistant", "content": "Hello"}
    assert body["done"] is True and body["done_reason"] == "stop"
    assert body["model"] == "llama3:8b"
    for k in ("model", "created_at", "message", "done", "done_reason", "prompt_eval_count", "eval_count"):
        assert _shape(body[k]) == _shape(golden[k]), k


@pytest.mark.xfail(strict=True, reason="DIV-1: chat non-stream omits load_duration + prompt_eval_duration")
def test_chat_nonstream_key_set_equals_ollama(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, json_response=_SINGLE)
    body = client.post("/api/chat", json={"model": "llama3:8b", "messages": [], "stream": False}).json()
    assert _keys(body) == _keys(_json("chat_nonstream.json"))


@pytest.mark.xfail(strict=True, reason="DIV-2: durations emitted in llama-server milliseconds (float), ollama = int ns")
@pytest.mark.parametrize("stream", [True, False], ids=["stream", "nonstream"])
def test_chat_durations_are_integer_nanoseconds(tmp_blob_store, model, leg, stream) -> None:
    client, _ = _client(tmp_blob_store, sse_lines=_SSE, json_response=_SINGLE)
    resp = client.post("/api/chat", json={"model": "llama3:8b", "messages": [], "stream": stream})
    final = _lines(resp)[-1] if stream else resp.json()
    assert final["eval_duration"] == 47_739_000
    assert isinstance(final["total_duration"], int)


# ------------------------------------------------------------ /api/generate --


def test_generate_stream_wire(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, sse_lines=_SSE)
    resp = client.post("/api/generate", json={"model": "llama3:8b", "prompt": "hi"})
    assert resp.headers["content-type"].startswith("application/x-ndjson")
    chunks = _lines(resp)
    golden = _ndjson("generate_stream.ndjson")
    gnf = next(c for c in golden if not c["done"])
    gfin = next(c for c in golden if c["done"])
    assert _shape(chunks[0]) == _shape(gnf)
    assert _keys(chunks[-1]) == _keys(gfin)  # full done envelope incl. context/load_duration
    assert chunks[-1]["done_reason"] == "stop"
    assert isinstance(chunks[-1]["context"], list)
    assert all(c["model"] == "llama3:8b" for c in chunks)
    # prompt_eval_duration is ns (pre-existing fix) — golden-typed as int
    assert chunks[-1]["prompt_eval_duration"] == 157_216_000
    assert _shape(chunks[-1]["prompt_eval_duration"]) == _shape(gfin["prompt_eval_duration"])


def test_generate_nonstream_wire(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, json_response=_SINGLE)
    resp = client.post("/api/generate", json={"model": "llama3:8b", "prompt": "hi", "stream": False})
    assert resp.headers["content-type"].startswith("application/json")
    body = resp.json()
    golden = _json("generate_nonstream.json")
    assert _keys(body) == _keys(golden)
    assert body["response"] == "Hello" and body["done"] is True
    assert body["context"] == [1, 2, 3]
    for k in ("model", "created_at", "response", "done", "done_reason", "context", "load_duration",
              "prompt_eval_count", "prompt_eval_duration", "eval_count"):
        assert _shape(body[k]) == _shape(golden[k]), k


@pytest.mark.xfail(strict=True, reason="DIV-2: total_duration/eval_duration emitted in ms (float), ollama = int ns")
@pytest.mark.parametrize("stream", [True, False], ids=["stream", "nonstream"])
def test_generate_durations_are_integer_nanoseconds(tmp_blob_store, model, leg, stream) -> None:
    client, _ = _client(tmp_blob_store, sse_lines=_SSE, json_response=_SINGLE)
    resp = client.post("/api/generate", json={"model": "llama3:8b", "prompt": "x", "stream": stream})
    final = _lines(resp)[-1] if stream else resp.json()
    assert final["eval_duration"] == 47_739_000
    assert isinstance(final["total_duration"], int)


# ------------------------------------------------------ /api/tags + /api/show --


def test_tags_http_wire_matches_golden(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store)
    resp = client.get("/api/tags")
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("application/json")
    body = resp.json()
    golden = _json("tags.json")
    assert _keys(body) == _keys(golden) == {"models"}
    entry, gentry = body["models"][0], golden["models"][0]
    assert _keys(entry) == _keys(gentry)
    for k in ("name", "model", "modified_at", "size", "digest", "capabilities"):
        assert _shape(entry[k]) == _shape(gentry[k]), k
    # details: the base block ollama always emits (context_length/embedding_length: see DIV-7)
    base = {"parent_model", "format", "family", "families", "parameter_size", "quantization_level"}
    assert base <= _keys(entry["details"]) and base <= _keys(gentry["details"])
    assert body["models"][0]["name"] == body["models"][0]["model"] == "llama3:8b"


def test_tags_bare_name_gets_latest_suffix(tmp_blob_store, minimal_gguf_bytes, tmp_path, leg) -> None:
    src = tmp_path / "m.gguf"
    src.write_bytes(minimal_gguf_bytes)
    tmp_blob_store.put_from_path(
        src, metadata={"name": "mymodel"}, provenance=Provenance(kind=ProvenanceKind.LOCAL_FILE, origin=str(src), sha256="")
    )
    client, _ = _client(tmp_blob_store)
    assert client.get("/api/tags").json()["models"][0]["name"] == "mymodel:latest"


def test_show_http_wire_matches_golden(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store)
    resp = client.post("/api/show", json={"model": "llama3:8b"})
    assert resp.status_code == 200
    body, golden = resp.json(), _json("show.json")
    assert _keys(body) == _keys(golden)
    for k in ("license", "modelfile", "template", "system"):
        if k in golden:
            assert isinstance(body[k], str), k
    assert isinstance(body["capabilities"], list) and isinstance(body["tensors"], list)
    assert _keys(body["details"]) == _keys(golden["details"])


def test_show_accepts_legacy_name_field(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store)
    assert client.post("/api/show", json={"name": "llama3:8b"}).status_code == 200


@pytest.mark.xfail(strict=True, reason="DIV-7: /api/tags details omits context_length + embedding_length that ollama emits")
def test_tags_details_key_set_equals_ollama(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store)
    entry = client.get("/api/tags").json()["models"][0]
    assert _keys(entry["details"]) == _keys(_json("tags.json")["models"][0]["details"])


# ----------------------------------------------------------------- /api/ps --


def test_ps_wire_superset_of_ollama_and_gpu_per_leg(tmp_blob_store, model, leg) -> None:
    client, supervisor = _client(tmp_blob_store)
    supervisor.load(model, LoadConfig(n_gpu_layers=_LEG_N_GPU_LAYERS[leg], expect_gpu=True))
    resp = client.get("/api/ps")
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("application/json")
    entry = resp.json()["models"][0]
    golden = _json("ps.json")["models"][0]
    assert _keys(entry) - _keys(golden) == {"num_gpu"}  # sole documented extension
    assert _keys(golden) - _keys(entry) == set()
    for k in ("name", "model", "size", "digest", "details", "size_vram"):
        assert _shape(entry[k]) == _shape(golden[k]), k
    assert entry["num_gpu"] == _LEG_N_GPU_LAYERS[leg]  # real offload count, not 0
    assert entry["digest"] == model.sha256


def test_ps_empty_when_nothing_resident(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store)
    assert client.get("/api/ps").json() == {"models": []}


@pytest.mark.xfail(strict=True, reason="DIV-3: ps expires_at is null; ollama emits an RFC3339 string")
def test_ps_expires_at_is_string(tmp_blob_store, model, leg) -> None:
    client, supervisor = _client(tmp_blob_store)
    supervisor.load(model, LoadConfig(n_gpu_layers=1))
    assert isinstance(client.get("/api/ps").json()["models"][0]["expires_at"], str)


# ------------------------------------------------- /api/embed + /api/embeddings --


_EMB = {"embedding": [0.1, 0.2, 0.3]}


def test_embed_wire(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, json_response=_EMB)
    body = client.post("/api/embed", json={"model": "llama3:8b", "input": "hi"}).json()
    golden = _json("embed.json")
    assert body["model"] == "llama3:8b"
    assert _shape(body["embeddings"]) == _shape(golden["embeddings"]) == [["float"]]
    assert _shape(body["model"]) == _shape(golden["model"])


@pytest.mark.xfail(strict=True, reason="DIV-4: /api/embed omits total_duration/load_duration/prompt_eval_count")
def test_embed_key_set_equals_ollama(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, json_response=_EMB)
    body = client.post("/api/embed", json={"model": "llama3:8b", "input": "hi"}).json()
    assert _keys(body) == _keys(_json("embed.json"))


def test_embeddings_legacy_wire(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, json_response=_EMB)
    body = client.post("/api/embeddings", json={"model": "llama3:8b", "prompt": "hi"}).json()
    golden = _json("embeddings.json")
    assert _keys(body) == _keys(golden) == {"embedding"}  # exact: singular, flat
    assert _shape(body) == _shape(golden)


# ---------------------------------------------------------------- /api/pull --


def test_pull_wire_ndjson_status_sequence(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, pull_resolver=lambda _b: model)
    resp = client.post("/api/pull", json={"model": "llama3:8b"})
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/x-ndjson")
    lines = _lines(resp)
    statuses = [ln["status"] for ln in lines]
    golden_statuses = [g["status"] for g in _ndjson("pull_stream.ndjson")]
    # every shim status is an ollama status string (progress lines are 'pulling <id>')
    ollama_vocab = {s for s in golden_statuses if not s.startswith("pulling ")} | {"pulling manifest"}
    # `licence alert` is the one documented non-ollama status (warn-not-block)
    assert all(s in ollama_vocab or s == "licence alert" for s in statuses), statuses
    assert statuses[0] == "pulling manifest" and statuses[-1] == "success"
    # ordering: verifying < writing manifest < success, as in ollama
    assert statuses.index("verifying sha256 digest") < statuses.index("writing manifest") < len(statuses) - 1
    assert all(isinstance(ln["status"], str) for ln in lines)
    assert lines[-1]["digest"] == model.sha256  # documented extra key on success


@pytest.mark.xfail(strict=True, reason="DIV-5: pull emits no per-layer 'pulling <id>' progress lines (digest/total/completed)")
def test_pull_emits_layer_progress(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store, pull_resolver=lambda _b: model)
    lines = _lines(client.post("/api/pull", json={"model": "llama3:8b"}))
    progress = [ln for ln in lines if ln["status"].startswith("pulling ") and ln["status"] != "pulling manifest"]
    assert progress and {"digest", "total", "completed"} <= _keys(progress[0])


# -------------------------------------------------------------- /api/version --


@pytest.mark.xfail(strict=True, reason="DIV-6: GET /api/version is not implemented (404); ollama returns {\"version\": str}")
def test_version_endpoint(tmp_blob_store, model, leg) -> None:
    client, _ = _client(tmp_blob_store)
    resp = client.get("/api/version")
    assert resp.status_code == 200
    assert _shape(resp.json()) == _shape(_json("version.json"))


# --------------------------------------------------- cross-leg byte identity --


def test_wire_bytes_identical_across_legs(tmp_blob_store, model) -> None:
    """The same request must produce the same wire body (modulo created_at) no
    matter which platform leg's supervisor inputs are in play — one codebase."""

    def norm(o: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in o.items() if k != "created_at"}

    outs = []
    for name in ("linux", "darwin"):
        client, supervisor = _client(tmp_blob_store, sse_lines=_SSE, json_response=_SINGLE)
        supervisor.load(model, LoadConfig(n_gpu_layers=_LEG_N_GPU_LAYERS[name]))
        chat = [norm(c) for c in _lines(client.post("/api/chat", json={"model": "llama3:8b", "messages": []}))]
        gen = norm(client.post("/api/generate", json={"model": "llama3:8b", "prompt": "x", "stream": False}).json())
        outs.append((chat, gen))
    assert outs[0] == outs[1]
