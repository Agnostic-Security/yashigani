# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""YSG-RISK-334 regression: real-shaped llama-server b10976 embeddings.

Fixtures are captured from the LIVE b10976 binary (vectors trimmed to 8 floats).
`embedding_native.json` is the native `/embedding` shape (each vector wrapped in
an extra list, no token count) that produced triple-nested output; the shim now
calls `/v1/embeddings` (`oai_embeddings.json`: flat vectors + usage).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from kuroshio.shim.embeddings import (
    translate_embed_response,
    translate_embeddings_request,
    translate_embeddings_response,
)

_FX = Path(__file__).parent / "fixtures" / "llama-b10976"


def _oai() -> dict[str, Any]:
    return json.loads((_FX / "oai_embeddings.json").read_text())


def _batch() -> dict[str, Any]:
    r = _oai()
    second = copy.deepcopy(r["data"][0])
    second["index"] = 1
    second["embedding"] = [x + 1.0 for x in second["embedding"]]
    r["data"].append(second)
    r["usage"] = {"prompt_tokens": 5, "total_tokens": 5}
    return r


def test_embed_vectors_are_flat_and_count_is_real() -> None:
    real = _oai()
    out = translate_embed_response(real, model="m")
    assert isinstance(out["embeddings"][0][0], float)  # NOT a list
    assert out["embeddings"] == [real["data"][0]["embedding"]]
    assert out["prompt_eval_count"] == real["usage"]["prompt_tokens"] == 2
    assert out["load_duration"] == 0


def test_embed_batch_one_flat_vector_per_input() -> None:
    real = _batch()
    out = translate_embed_response(real, model="m")
    assert len(out["embeddings"]) == 2
    assert all(isinstance(v[0], float) for v in out["embeddings"])
    assert out["embeddings"][1][0] == real["data"][0]["embedding"][0] + 1.0
    assert out["prompt_eval_count"] == 5


def test_legacy_embeddings_is_flat_singular_and_batch_flat() -> None:
    one = translate_embeddings_response(_oai())
    assert isinstance(one["embedding"][0], float)
    many = translate_embeddings_response(_batch())
    assert all(isinstance(v[0], float) for v in many["embeddings"])


def test_native_nested_shape_is_rejected_not_passed_through() -> None:
    import pytest

    native = json.loads((_FX / "embedding_native.json").read_text())
    with pytest.raises(ValueError):
        translate_embed_response(native, model="m")


def test_request_maps_prompt_and_input_to_openai_input() -> None:
    assert translate_embeddings_request({"model": "m", "prompt": "a"}) == {"model": "m", "input": "a"}
    assert translate_embeddings_request({"model": "m", "input": ["a", "b"]}) == {
        "model": "m",
        "input": ["a", "b"],
    }
