# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""`/api/embed` route + response shape — YSG-RISK-289.

The shim served `/api/embeddings` (legacy) but not `/api/embed` (>= 0.5.x),
which is the endpoint the Yashigani gateway actually calls. Repointing
OLLAMA_BASE_URL at the shim would therefore 404 here and surface as 502 to
every /v1/embeddings caller.

The contract under test is the CALLER's, read off
`src/yashigani/gateway/openai_router.py`: it POSTs {model, input} and reads
`resp_json["embeddings"]` as a list-of-float-lists plus `resp_json["model"]`.
"""

from __future__ import annotations

from kuroshio.shim.embeddings import translate_embeddings_request


def _embed_resp(*args, **kwargs):  # noqa: ANN002,ANN003,ANN202
    # Imported lazily so a missing symbol fails THIS test rather than module
    # collection — a collection error masks whether each test discriminates.
    from kuroshio.shim.embeddings import translate_embed_response

    return translate_embed_response(*args, **kwargs)


def test_embed_request_accepts_a_string_input() -> None:
    assert translate_embeddings_request({"model": "m", "input": "hello"}) == {"model": "m", "input": "hello"}


def test_embed_request_accepts_a_list_input() -> None:
    assert translate_embeddings_request({"model": "m", "input": ["a", "b"]}) == {
        "model": "m", "input": ["a", "b"]
    }


def _oai(*vecs: list[float], tokens: int = 1) -> dict:
    return {
        "data": [{"embedding": v, "index": i, "object": "embedding"} for i, v in enumerate(vecs)],
        "usage": {"prompt_tokens": tokens, "total_tokens": tokens},
    }


def test_embed_response_is_always_plural_even_for_one_vector() -> None:
    out = _embed_resp(_oai([0.1, 0.2]), model="m")
    assert out["embeddings"] == [[0.1, 0.2]] and out["model"] == "m"


def test_embed_response_batches_multiple_inputs() -> None:
    out = _embed_resp(_oai([1.0], [2.0], [3.0]), model="m")
    assert out["embeddings"] == [[1.0], [2.0], [3.0]]


def test_embed_response_echoes_the_requested_model_name() -> None:
    assert _embed_resp(_oai([]), model="qwen2.5:1.5b")["model"] == "qwen2.5:1.5b"


def test_embed_response_never_returns_the_singular_key() -> None:
    out = _embed_resp(_oai([1.0]), model="m")
    assert "embedding" not in out


def test_embed_response_rejects_nested_native_shape() -> None:
    import pytest

    with pytest.raises(ValueError):
        _embed_resp({"data": [{"embedding": [[1.0]], "index": 0}]}, model="m")
    with pytest.raises(ValueError):
        _embed_resp([{"index": 0, "embedding": [[1.0]]}], model="m")


def test_api_embed_route_is_registered() -> None:
    """The whole defect: the route did not exist."""
    from kuroshio import app as app_module

    src = __import__("inspect").getsource(app_module.create_app)
    assert '@app.post("/api/embed")' in src, (
        "the gateway calls /api/embed; without the route the cutover 502s "
        "every /v1/embeddings request (YSG-RISK-289)"
    )
    assert '@app.post("/api/embeddings")' in src, "legacy route must remain for older callers"
