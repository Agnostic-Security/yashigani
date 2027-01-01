# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""`/api/chat` translation: ollama request/response <-> llama-server.

NOTE (known gap, deliberately out of v1-foundation scope): the council
review's Laura F4 finding (GGUF-embedded `chat_template` injection) calls
for pinning a vetted server-side template family and diffing GGUF-embedded
templates against known-good before this shim goes anywhere near
production traffic. That is a template-registry/config concern layered on
top of this translation function, not built here — flagged so it is not
mistaken for "already handled." (H4, 2026-07-29: the fail-closed GUARD that
refuses to serve a model with no extractable chat_template IS built now —
see `app.py`'s `_require_chat_template` — but the template-FAMILY-diffing
registry itself remains this documented gap.)

Red-Council C1 (2026-07-29 design review — Laura/Ava/Tom/Iris, all
independently CRITICAL): `translate_chat_request` now ALWAYS emits an
explicit `cache_prompt` field rather than silently omitting it (which let
llama-server's own default — `true` upstream — apply completely unexamined,
turning shared-process slot/prefix-cache reuse into a cross-tenant timing
side channel). The caller (`app.py`) passes `cache_prompt` through from
`LoadConfig.cache_prompt`, whose OWN default is `False` — see that
dataclass's docstring for the full isolation rationale.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

from kuroshio.shim.framing import format_ndjson_line, ms_to_ns, parse_sse_events
from kuroshio.shim.schema_guard import validate_json_schema

# Ollama `options` -> llama-server native sampling-param names.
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


def translate_chat_request(ollama_request: dict[str, Any], *, cache_prompt: bool = False) -> dict[str, Any]:
    """Translate an ollama `/api/chat` request body into a llama-server request body.

    Args:
        cache_prompt: forwarded verbatim as the outgoing `/completion` body's
            `cache_prompt` field — ALWAYS set explicitly (never omitted), so
            this shim never silently inherits llama-server's own default
            (Red-Council C1). Defaults to `False` (the isolation-safe
            baseline posture — see `supervisor.LoadConfig.cache_prompt`);
            callers that have decided a per-tenant/high-assurance posture
            makes cache reuse safe may explicitly pass `True`.
    """
    messages = ollama_request.get("messages", [])
    llama_request: dict[str, Any] = {
        "messages": list(messages),
        "stream": bool(ollama_request.get("stream", True)),
        "cache_prompt": cache_prompt,
    }
    options = ollama_request.get("options") or {}
    for ollama_key, llama_key in _OPTION_MAP.items():
        if ollama_key in options:
            llama_request[llama_key] = options[ollama_key]
    _apply_format(ollama_request, llama_request)
    return llama_request


def _apply_format(ollama_request: dict[str, Any], llama_request: dict[str, Any]) -> None:
    """Translate ollama's `format` constraint into llama-server's `json_schema`.

    ollama `/api/chat` and `/api/generate` accept a `format` field:
      - `"json"`      -> constrain output to any syntactically-valid JSON value;
      - a schema dict -> constrain output to that JSON Schema.
    llama-server's `/completion` accepts a `json_schema` object and compiles it
    to a GBNF grammar internally; an empty schema (`{}`) accepts any JSON value,
    which is the exact analogue of ollama's `"json"`. Without this mapping a
    structured-output request was silently unconstrained — the model was free to
    emit prose, breaking every ollama client that relies on `format` (shared
    Linux+Mac gap; the live grammar-compilation leg is verified on the Mac
    parity run, this translation is unit-asserted here).

    Anything else (missing, empty string, or a non-dict/non-"json" value) leaves
    the request unconstrained, matching ollama's own permissive handling.
    """
    fmt = ollama_request.get("format")
    if fmt == "json":
        llama_request["json_schema"] = {}
    elif isinstance(fmt, dict) and fmt:
        # Bound the schema before it reaches llama-server's grammar compiler
        # (YSG-RISK-329). Raises SchemaTooComplexError -> HTTP 400 in app.py.
        validate_json_schema(fmt)
        llama_request["json_schema"] = fmt


def _ndjson_chunk(model: str, content: str, *, done: bool, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "model": model,
        "created_at": _now_iso(),
        "message": {"role": "assistant", "content": content},
        "done": done,
    }
    if extra:
        obj.update(extra)
    return obj


def chat_event_to_obj(event: dict[str, Any], model: str) -> tuple[dict[str, Any], bool]:
    """Build ONE ollama chat object (dict) from one llama-server event.

    Each llama-server event is shaped `{"content": str, "stop": bool,
    "timings": {...}}` (native completion streaming shape). The final event
    (`stop: true`) becomes the ollama `"done": true` object, carrying through
    whatever timing stats llama-server reported (`total_duration`,
    `eval_count`, `eval_duration` — the fields the GPU-pressure dashboard
    and existing consumers read).

    Returns `(obj, is_final)`. This is the single source of field/stat shape,
    shared by BOTH the streaming NDJSON path (`chat_event_to_ndjson`) and the
    non-stream single-object path (`chat_response_to_obj`), so the two framings
    can never diverge in field set.
    """
    stop = bool(event.get("stop", False))
    content = str(event.get("content", ""))
    if not stop:
        return _ndjson_chunk(model, content, done=False), False

    timings = event.get("timings") or {}
    # ollama durations are integer NANOSECONDS; llama-server timings are ms.
    load_ns = int(event.get("load_duration", 0))
    prompt_ns = ms_to_ns(timings.get("prompt_ms", 0))
    eval_ns = ms_to_ns(timings.get("predicted_ms", 0))
    extra = {
        "done_reason": "stop",
        "total_duration": load_ns + prompt_ns + eval_ns,
        "load_duration": load_ns,
        "prompt_eval_count": event.get("tokens_evaluated", 0),
        "prompt_eval_duration": prompt_ns,
        "eval_count": event.get("tokens_predicted", 0),
        "eval_duration": eval_ns,
    }
    return _ndjson_chunk(model, content, done=True, extra=extra), True


def chat_event_to_ndjson(event: dict[str, Any], model: str) -> tuple[bytes, bool]:
    """Streaming framing: translate ONE llama-server SSE event into one ollama
    NDJSON line. Thin byte-framing wrapper over `chat_event_to_obj` — exposed
    per-event so the async HTTP app can forward each line as it arrives without
    buffering the whole response first.
    """
    obj, is_final = chat_event_to_obj(event, model)
    return format_ndjson_line(obj), is_final


def chat_response_to_obj(llama_response: dict[str, Any], model: str) -> dict[str, Any]:
    """Non-stream `/api/chat`: build the single aggregated ollama object.

    When the client sends `stream: false`, ollama returns ONE JSON object
    (Content-Type `application/json`, not NDJSON) whose `message.content` holds
    the WHOLE completion and whose remaining fields are exactly the streaming
    `done: true` line's fields. llama-server's non-stream `/completion` reply is
    a single object with the full `content` plus the same `timings`/`tokens_*`
    stats as a final streaming event — so we reuse `chat_event_to_obj` with
    `stop` forced True. Forcing `stop` (rather than trusting llama-server to set
    it in non-stream mode) makes the field/stat shape identical to the streaming
    final line BY CONSTRUCTION and never depends on an unverified upstream
    detail.
    """
    event = dict(llama_response)
    event["stop"] = True
    obj, _ = chat_event_to_obj(event, model)
    return obj


def translate_chat_events_to_ndjson(events: Iterable[dict[str, Any]], model: str) -> Iterator[bytes]:
    """Translate a sequence of decoded llama-server SSE event dicts into ollama NDJSON lines."""
    for event in events:
        line, is_final = chat_event_to_ndjson(event, model)
        yield line
        if is_final:
            return


def translate_sse_lines_to_ndjson(sse_lines: Iterable[str], model: str) -> Iterator[bytes]:
    """Convenience wrapper: parse raw SSE text lines, then translate to NDJSON bytes."""
    return translate_chat_events_to_ndjson(parse_sse_events(sse_lines), model)


__all__ = [
    "translate_chat_request",
    "chat_event_to_obj",
    "chat_event_to_ndjson",
    "chat_response_to_obj",
    "translate_chat_events_to_ndjson",
    "translate_sse_lines_to_ndjson",
]
