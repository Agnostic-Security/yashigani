# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""`/api/embeddings` translation: ollama request/response <-> llama-server `/v1/embeddings`."""

from __future__ import annotations

from typing import Any


def translate_embeddings_request(ollama_request: dict[str, Any]) -> dict[str, Any]:
    """Ollama accepts either `prompt` (legacy `/api/embeddings`) or `input`
    (newer `/api/embed`, str or list[str]) — normalize both into the
    OpenAI-compat `POST /v1/embeddings` body `{model, input}` (YSG-RISK-334:
    llama-server b10976's native `/embedding` wraps every vector in an extra
    list and reports no token count; `/v1/embeddings` returns flat vectors +
    `usage.prompt_tokens`)."""
    if "input" in ollama_request:
        content = ollama_request["input"]
    else:
        content = ollama_request.get("prompt", "")
    return {"model": ollama_request.get("model", ""), "input": content}


def _vectors(llama_response: Any) -> list[list[float]]:
    """Flat vectors from an OpenAI-compat embeddings response, ordered by `index`."""
    if not isinstance(llama_response, dict):
        raise ValueError("upstream /v1/embeddings response is not an object")
    data = llama_response.get("data")
    if not isinstance(data, list):
        raise ValueError("upstream /v1/embeddings response has no `data` list")
    items = sorted((d for d in data if isinstance(d, dict)), key=lambda d: d.get("index", 0))
    vectors: list[list[float]] = []
    for item in items:
        vec = item.get("embedding")
        if not isinstance(vec, list) or (vec and isinstance(vec[0], list)):
            raise ValueError("upstream embedding is not a flat float vector")
        vectors.append(vec)
    return vectors


def translate_embeddings_response(llama_response: dict[str, Any]) -> dict[str, Any]:
    """Legacy `/api/embeddings`: singular flat `{"embedding": [...]}` for one
    input, `{"embeddings": [[...], ...]}` for a batch (pre-existing behaviour)."""
    vectors = _vectors(llama_response)
    if len(vectors) == 1:
        return {"embedding": vectors[0]}
    return {"embeddings": vectors}


def translate_embed_response(
    llama_response: dict[str, Any],
    *,
    model: str,
    total_duration_ns: int = 0,
    load_duration_ns: int = 0,
) -> dict[str, Any]:
    """Response shape for the NEWER `/api/embed` (ollama >= 0.5.x).

    YSG-RISK-289: the gateway (`openai_router.py`) reads `embeddings` as a list
    of FLAT float vectors, one per input, even for a single input.
    YSG-RISK-334: `prompt_eval_count` = `usage.prompt_tokens`. `load_duration`
    is passed through (b10976 emits none; 0 is accepted, never fabricated).
    """
    return {
        "model": model,
        "embeddings": _vectors(llama_response),
        "total_duration": total_duration_ns,
        "load_duration": load_duration_ns,
        "prompt_eval_count": _prompt_tokens(llama_response),
    }


def _prompt_tokens(llama_response: dict[str, Any]) -> int:
    usage = llama_response.get("usage")
    n = usage.get("prompt_tokens", 0) if isinstance(usage, dict) else 0
    return n if isinstance(n, int) and not isinstance(n, bool) else 0


__all__ = [
    "translate_embeddings_request",
    "translate_embeddings_response",
    "translate_embed_response",
]
