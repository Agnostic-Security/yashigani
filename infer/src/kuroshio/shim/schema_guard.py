# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Agnostic Security
"""Bounds-guard for a client-supplied ``format`` JSON schema before it reaches
llama-server's grammar compiler (YSG-RISK-329).

A ``format`` schema from an ollama client is compiled by llama-server into a
GBNF grammar. An attacker-sized schema — very deep nesting, very many nodes, or
a very large serialized form — can make that compilation pathologically
expensive, and a single such request stalls the single-replica engine (a DoS).
The gateway forwards only the mapped ``json_schema`` key (never a raw
``grammar``), so this is a *resource bound*, not an injection guard: an
over-budget schema is rejected with HTTP 400 BEFORE it reaches the compiler,
rather than being forwarded.

The limits are deliberately generous for real structured-output schemas and
only bite on abuse. They are a deterministic pre-filter; the live
grammar-compile leg on the Mac parity run may tighten them with measured
numbers (see the register note on YSG-RISK-329).
"""
from __future__ import annotations

import json
from typing import Any

# Serialized size of the schema. Real schemas are well under 1 KiB; 16 KiB is a
# wide margin that still blocks a megabyte-scale schema. Checked first because
# it cheaply bounds the cost of the depth/node walk below (a 16 KiB blob cannot
# hold more than a few thousand minimal nodes).
MAX_SCHEMA_BYTES = 16 * 1024
# Nesting depth. Legit schemas rarely exceed ~10; 64 is generous. Deep nesting
# is the catastrophic grammar-expansion vector.
MAX_SCHEMA_DEPTH = 64
# Total container nodes (objects + arrays). Bounds breadth-driven blowup.
MAX_SCHEMA_NODES = 2000


class SchemaTooComplexError(ValueError):
    """A client ``format`` schema exceeded a resource bound (YSG-RISK-329).

    Carries a client-safe message; the app layer maps it to HTTP 400."""


def validate_json_schema(schema: dict[str, Any]) -> None:
    """Raise :class:`SchemaTooComplexError` if ``schema`` exceeds the size,
    depth, or node bounds.

    The walk is iterative (an explicit stack, no recursion) so a hostile schema
    cannot blow the Python call stack inside the guard itself.
    """
    # Size bound first — cheap, and it caps the cost of everything below.
    try:
        serialized = json.dumps(schema, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise SchemaTooComplexError("format schema is not JSON-serializable") from exc
    if len(serialized) > MAX_SCHEMA_BYTES:
        raise SchemaTooComplexError(
            f"format schema too large: {len(serialized)} bytes exceeds the {MAX_SCHEMA_BYTES}-byte limit"
        )

    nodes = 0
    stack: list[tuple[Any, int]] = [(schema, 1)]
    while stack:
        node, depth = stack.pop()
        if not isinstance(node, (dict, list)):
            continue
        nodes += 1
        if depth > MAX_SCHEMA_DEPTH:
            raise SchemaTooComplexError(
                f"format schema nested too deeply: depth exceeds the {MAX_SCHEMA_DEPTH} limit"
            )
        if nodes > MAX_SCHEMA_NODES:
            raise SchemaTooComplexError(
                f"format schema has too many nodes: exceeds the {MAX_SCHEMA_NODES} limit"
            )
        children = node.values() if isinstance(node, dict) else node
        for value in children:
            if isinstance(value, (dict, list)):
                stack.append((value, depth + 1))


__all__ = ["SchemaTooComplexError", "validate_json_schema", "MAX_SCHEMA_BYTES", "MAX_SCHEMA_DEPTH", "MAX_SCHEMA_NODES"]
