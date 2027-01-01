# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""`/api/generate` translation: ollama's prompt-based (non-chat) endpoint.

Same NDJSON-vs-SSE re-framing risk as `/api/chat` (chat.py), but the
response body shape differs: ollama uses a bare `"response"` string field
per chunk instead of a `"message": {"role", "content"}` object.

Red-Council C1 (2026-07-29): same `cache_prompt` explicit-emission fix as
`shim/chat.py` — see that module's docstring for the full rationale.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

from kuroshio.shim.framing import format_ndjson_line, ms_to_ns, parse_sse_events
from kuroshio.shim.schema_guard import validate_json_schema

_OPTION_MAP: dict[str, str] = {
    "temperature": "temperature",
    "top_p": "top_p",
    "top_k": "top_k",
    "num_predict": "n_predict",
    "num_ctx": "n_ctx",
    "repeat_penalty": "repeat_penalty",
    "seed": "seed",
    "stop": "stop",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def translate_generate_request(ollama_request: dict[str, Any], *, cache_prompt: bool = False) -> dict[str, Any]:
    """Translate an ollama `/api/generate` request body into a llama-server request body.

    Args:
        cache_prompt: see `shim.chat.translate_chat_request`'s docstring —
            identical rationale, always emitted explicitly, defaults False.
    """
    llama_request: dict[str, Any] = {
        "prompt": ollama_request.get("prompt", ""),
        "stream": bool(ollama_request.get("stream", True)),
        "cache_prompt": cache_prompt,
    }
    if ollama_request.get("system"):
        llama_request["system_prompt"] = ollama_request["system"]
    options = ollama_request.get("options") or {}
    for ollama_key, llama_key in _OPTION_MAP.items():
        if ollama_key in options:
            llama_request[llama_key] = options[ollama_key]
    _apply_format(ollama_request, llama_request)
    return llama_request


def _apply_format(ollama_request: dict[str, Any], llama_request: dict[str, Any]) -> None:
    """Translate ollama's `format` constraint into llama-server's `json_schema`.

    See `shim.chat._apply_format` for the full rationale — identical mapping:
    `"json"` -> `{}` (any valid JSON), a schema dict -> that schema, anything
    else left unconstrained (shared Linux+Mac).
    """
    fmt = ollama_request.get("format")
    if fmt == "json":
        llama_request["json_schema"] = {}
    elif isinstance(fmt, dict) and fmt:
        # Bound the schema before it reaches llama-server's grammar compiler
        # (YSG-RISK-329). Raises SchemaTooComplexError -> HTTP 400 in app.py.
        validate_json_schema(fmt)
        llama_request["json_schema"] = fmt


def _ndjson_chunk(model: str, response: str, *, done: bool, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "model": model,
        "created_at": _now_iso(),
        "response": response,
        "done": done,
    }
    if extra:
        obj.update(extra)
    return obj


def generate_event_to_obj(event: dict[str, Any], model: str) -> tuple[dict[str, Any], bool]:
    """Build ONE ollama generate object (dict) from one llama-server event.

    Returns `(obj, is_final)`. Single source of field/stat shape, shared by
    BOTH the streaming NDJSON path (`generate_event_to_ndjson`) and the
    non-stream single-object path (`generate_response_to_obj`), so the two
    framings can never diverge in field set. See `chat.chat_event_to_obj`.
    """
    stop = bool(event.get("stop", False))
    content = str(event.get("content", ""))
    if not stop:
        return _ndjson_chunk(model, content, done=False), False

    timings = event.get("timings") or {}
    load_ns = int(event.get("load_duration", 0))
    prompt_ns = ms_to_ns(timings.get("prompt_ms", 0))
    eval_ns = ms_to_ns(timings.get("predicted_ms", 0))
    extra = {
        "done_reason": "stop",
        "context": event.get("tokens_cached_ids", []),
        # ollama durations are integer NANOSECONDS; llama-server timings are ms.
        "total_duration": load_ns + prompt_ns + eval_ns,
        # ollama always emits load_duration (ns). llama-server does NOT surface
        # model-load time in the per-request completion `timings` block, so this
        # is a best-effort value: use a load timing if the supervisor injected
        # one onto the event, else 0. The field must be byte-present regardless
        # (ollama clients index it directly) — never silently omit it.
        "load_duration": load_ns,
        "prompt_eval_count": event.get("tokens_evaluated", 0),
        # ollama emits prompt_eval_duration in NANOSECONDS; llama-server reports
        # timings.prompt_ms in MILLISECONDS — convert ms -> ns.
        "prompt_eval_duration": prompt_ns,
        "eval_count": event.get("tokens_predicted", 0),
        "eval_duration": eval_ns,
    }
    return _ndjson_chunk(model, content, done=True, extra=extra), True


def generate_event_to_ndjson(event: dict[str, Any], model: str) -> tuple[bytes, bool]:
    """Streaming framing wrapper over `generate_event_to_obj` — see
    `chat.chat_event_to_ndjson`.
    """
    obj, is_final = generate_event_to_obj(event, model)
    return format_ndjson_line(obj), is_final


def generate_response_to_obj(llama_response: dict[str, Any], model: str) -> dict[str, Any]:
    """Non-stream `/api/generate`: build the single aggregated ollama object.

    When the client sends `stream: false`, ollama returns ONE JSON object whose
    `response` holds the WHOLE completion and whose remaining fields match the
    streaming `done: true` line. Reuses `generate_event_to_obj` with `stop`
    forced True so the field/stat shape is identical BY CONSTRUCTION. See
    `chat.chat_response_to_obj`.
    """
    event = dict(llama_response)
    event["stop"] = True
    obj, _ = generate_event_to_obj(event, model)
    return obj


def translate_generate_events_to_ndjson(events: Iterable[dict[str, Any]], model: str) -> Iterator[bytes]:
    for event in events:
        line, is_final = generate_event_to_ndjson(event, model)
        yield line
        if is_final:
            return


def translate_sse_lines_to_ndjson(sse_lines: Iterable[str], model: str) -> Iterator[bytes]:
    return translate_generate_events_to_ndjson(parse_sse_events(sse_lines), model)


__all__ = [
    "translate_generate_request",
    "generate_event_to_obj",
    "generate_event_to_ndjson",
    "generate_response_to_obj",
    "translate_generate_events_to_ndjson",
    "translate_sse_lines_to_ndjson",
]
