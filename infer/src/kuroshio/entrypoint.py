# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""ASGI wiring entrypoint — env-var-driven construction of the yashigani-kuroshio app.

This module is the coordination-gap fix Captain flagged in
`infer/deploy/docker/entrypoint/kuroshio-entrypoint.sh` and `infer/deploy/README.md`: every
container `ENTRYPOINT` execs::

    uvicorn kuroshio.entrypoint:create_asgi_app --factory --host 0.0.0.0 --port 8000

`create_asgi_app` is that `--factory` target. `kuroshio.app.create_app` takes
constructor keyword arguments (`blob_store`, `supervisor`, `upstream`, `pull_resolver`,
`output_inspection_hook`) — it is not itself a bare factory. This module parses the
documented env-var contract, builds the real (non-fake) collaborators, and wires them
into `create_app`.

Fail-closed discipline: any missing/invalid REQUIRED env var raises
`EntrypointConfigError` (a `RuntimeError` subclass), uncaught, so the uvicorn process
exits non-zero at startup rather than serving with a half-built or wrongly-guessed
dependency graph. This is the Python-side half of the shell entrypoint's exit-78
(EX_CONFIG) fail-closed contract — the shell script already fails closed today because
this module did not exist; now that it exists, THIS module must keep failing closed on
bad input rather than silently guessing.

Env-var contract (source of truth: the inline comment block in
``infer/deploy/docker/entrypoint/kuroshio-entrypoint.sh``, mirrored in
``infer/deploy/README.md``)::

    YSG_KUROSHIO_ROLE                     REQUIRED. classifier | chat | puller.
    YSG_KUROSHIO_INNER_SOCKET_DIR         OPTIONAL (C.4). Absolute dir; llama-server binds a UNIX socket
                                        in it (0700 dir, 0600 socket) instead of a loopback TCP port.
    YSG_KUROSHIO_UDS_PATH / _TLS_CERT / _TLS_KEY / _TLS_CA
                                        OPTIONAL (C.4), all-or-none. Used by `python -m kuroshio.serve_uds`
                                        to serve THIS app over mTLS on a UNIX socket (TLS 1.3, client cert
                                        REQUIRED). Cert rotation = restart; hot reload is a later refinement.
    YSG_KUROSHIO_CHILD_SANDBOX_PROFILE    OPTIONAL (V-5). Absolute path of a sandbox-exec profile; every
                                        llama-server child is spawned under `/usr/bin/sandbox-exec -f`
                                        it. Fail-closed: set-but-unusable refuses to start.
    YSG_KUROSHIO_BLOB_STORE_ROOT          optional (already exists — config.py); defaults
                                        under the operator's home directory.
    YSG_KUROSHIO_LLAMA_SERVER_SHA256      optional; pinned ASSET_SHA256 of the llama-server
                                        binary (from the fetch manifest). When set, the binary is
                                        SHA-256-verified fail-closed before every spawn (TOCTOU).
    YSG_KUROSHIO_LLAMA_SERVER_BINARY      optional, default "llama-server"; ABSENT in the
                                        puller image (the puller never spawns it — the
                                        puller image ships no llama-server binary at
                                        all, and the puller role never has a blob to
                                        auto-load in practice; if it ever did, spawn
                                        would fail closed on the missing binary, which
                                        is the deploy-layer's write-path-isolation
                                        control, not a bug in this module).
    YSG_KUROSHIO_MAX_CTX                  optional int -> ResourceLimits.max_context_length
                                        (hard n_ctx ceiling; CLAMPED, never rejected).
    YSG_KUROSHIO_MAX_CONCURRENCY          optional int -> ResourceLimits.max_concurrent_requests.
    YSG_KUROSHIO_MAX_TOKENS_PER_REQUEST   optional int -> ResourceLimits.max_tokens_per_request.
    YSG_KUROSHIO_IDLE_UNLOAD_SECONDS      optional int -> Supervisor idle-unload timeout.
    YSG_KUROSHIO_MAX_RESIDENT_MODELS      optional int -> Supervisor LRU ceiling.
    YSG_KUROSHIO_KEEP_ALIVE_PIN            optional bool -> LoadConfig.keep_alive_pin ("true"
                                        for the classifier role, WARMUP-001 analog).
    YSG_KUROSHIO_EXPECT_GPU               optional bool, DEFAULT TRUE -> LoadConfig.expect_gpu.
                                        GPU is a minimum system requirement; a load on a
                                        CPU-only host is REFUSED. Also (healthz
                                        hard-fail gate on a GPU-tagged deployment).
    YSG_KUROSHIO_N_GPU_LAYERS             optional int -> LoadConfig.n_gpu_layers.
    YSG_KUROSHIO_OVERRIDE_TENSOR          optional, comma-separated MoE `--override-tensor`
                                        regex rules -> LoadConfig.override_tensor.
    YSG_KUROSHIO_CACHE_PROMPT             optional bool -> LoadConfig.cache_prompt (Red-Council
                                        C1, 2026-07-29). Defaults to false — the
                                        isolation-safe posture for a shared-process
                                        `kuroshio-chat` instance (see LoadConfig's docstring).
                                        An operator that has adopted the high-assurance
                                        per-tenant-instance posture (C3) may set this true.
    YSG_KUROSHIO_CACHE_TYPE_K             optional -> LoadConfig.cache_type_k (llama-server
                                        `--cache-type-k`). KV-cache quantization; `q8_0`
                                        roughly halves KV vs the f16 default at negligible
                                        quality cost. NOT defaulted — the right value differs
                                        by model and hardware tier, and `q4_0` in particular
                                        is model-dependent and needs per-model validation.
    YSG_KUROSHIO_CACHE_TYPE_V             optional -> LoadConfig.cache_type_v
                                        (`--cache-type-v`). Same contract as above.
    YSG_KUROSHIO_CHAT_MODEL               optional model NAME -> EngineConfig.default_chat_model
                                        (D37; default `qwen3.8:27b`). The CLIENT-facing chat model.
    YSG_KUROSHIO_TOOLING_MODEL            optional model NAME -> EngineConfig.tooling_model
                                        (D40; default `qwen3.8:27b`). Yashigani's OWN classifier /
                                        OPA-assistant model — independent of the chat model above.
    YSG_KUROSHIO_PARALLEL_SLOTS           optional int -> LoadConfig.parallel_slots (Red-Council
                                        C1). When unset, `Supervisor.build_args` derives the
                                        llama-server `--parallel` slot count from
                                        `ResourceLimits.max_concurrent_requests` instead —
                                        set this only to run a DIFFERENT slot count than the
                                        request-admission ceiling.

Every var above except ``YSG_KUROSHIO_ROLE`` is optional — absence means "use the existing
dataclass default" (never "crash"), matching the supervisor/app foundation's own
clamp-don't-reject philosophy. An explicitly-set-but-malformed value (not blank, not a
valid int/bool) DOES fail closed, since a silently-ignored typo in an explicit override is
worse than refusing to start (e.g. a typo'd "YSG_KUROSHIO_EXPECT_GPU=treu" silently defaulting
to `False` would quietly disable the GPU-engaged healthz hard-fail gate).

Pull-resolver wiring (see ``infer/deploy/README.md``'s "Classifier / chat / puller
container split" section): the PULLER role is wired to the existing, fully-tested
``HuggingFaceAdapter`` (``_build_pull_resolver``) so ``/api/pull`` actually fetches on
the one role that has egress and blob-store WRITE (D29); classifier and chat get
``pull_resolver=None`` and therefore still 501 on ``/api/pull``. This wiring is SHARED —
one code path for Linux and macOS, no ``sys.platform`` branch (D24) — because the gap it
closes (`pull_resolver` was a ``None`` stub) was shared across both platforms. Provenance
is catalog-authoritative when a ``SignedCatalog`` is wired; until the signing/key-custody
pipeline exists (open decision D-B) the adapter records ``provenance_tier=
"unverified-dev-mode"`` honestly while a pinned revision + ``expected_sha256`` still gate
the bytes. Write-path isolation is defence-in-depth, not the primary control: the deploy
layer already grants blob-store WRITE only to the puller container/pod (`kuroshio-
classifier` / `kuroshio-chat` mount the blob volume read-only), so a non-puller app cannot
write regardless, which is also why only the puller receives a resolver here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Mapping

if TYPE_CHECKING:
    from kuroshio.catalog import SignedCatalog
    from kuroshio.models import ResolvedModel

from fastapi import FastAPI

from kuroshio.app import create_app
from kuroshio.blobstore.store import BlobStore
from kuroshio.catalog import _NAME_RE as _MODEL_NAME_RE
from kuroshio.config import (
    CHAT_MODEL_ENV,
    DEFAULT_CHAT_MODEL,
    DEFAULT_TOOLING_MODEL,
    TOOLING_MODEL_ENV,
    EngineConfig,
    _default_blob_store_root,
)
import logging

from kuroshio.supervisor.process import SubprocessProcessRunner
from kuroshio.supervisor.readiness import HttpReadinessProbe
from kuroshio.supervisor.supervisor import (
    LoadConfig,
    ResourceLimits,
    Sha256BinaryVerifier,
    Supervisor,
)
from kuroshio.transport import inner_socket_dir_from_env
from kuroshio.upstream import HttpxUpstreamClient

#: The three container roles the deploy layer builds (see infer/deploy/README.md's
#: "Classifier / chat / puller container split" section). Anything else is refused.
VALID_ROLES = ("classifier", "chat", "puller")

_TRUE_VALUES = frozenset({"true", "1", "yes"})
_FALSE_VALUES = frozenset({"false", "0", "no"})

_ROLE_ENV = "YSG_KUROSHIO_ROLE"
_BLOB_STORE_ROOT_ENV = "YSG_KUROSHIO_BLOB_STORE_ROOT"
logger = logging.getLogger(__name__)

_LLAMA_SERVER_BINARY_ENV = "YSG_KUROSHIO_LLAMA_SERVER_BINARY"
_LLAMA_SERVER_SHA256_ENV = "YSG_KUROSHIO_LLAMA_SERVER_SHA256"
_CHILD_SANDBOX_PROFILE_ENV = "YSG_KUROSHIO_CHILD_SANDBOX_PROFILE"
_SANDBOX_EXEC = "/usr/bin/sandbox-exec"
_LICENCE_TIER_ENV = "YSG_KUROSHIO_LICENCE_TIER"
_PER_USER_CONTEXT_ENV = "YSG_KUROSHIO_PER_USER_CONTEXT"


@dataclass(frozen=True)
class LicenceTier:
    """Concurrency and per-user context, moved as ONE unit.

    Tiago 2026-09-15: "max_concurrent_requests, default 4 seems very low" /
    "should be different for every yashigani license type".

    Both are true and they are the same change. llama-server DIVIDES total
    context across slots (measured: `-c 4096 -np 1` -> 4096/slot, `-np 4` ->
    1024/slot), so a tier that raises concurrency alone does not add capacity —
    it silently divides every user's context by the new slot count. That is
    exactly how the shipped default ended up giving each user 1024 tokens
    (YSG-RISK-317). Binding them in one object is what makes that
    un-representable: you cannot express "more seats" without saying what each
    seat gets.

    THE NUMBERS BELOW ARE PROPOSALS, NOT COMMERCIAL POLICY. Tier values are
    Tiago's/Nora's call; this module only guarantees the two move together.
    Override any tier entirely with the explicit env vars, which always win.
    """

    name: str
    max_concurrent_requests: int
    per_user_context: int


#: Proposed tiers pending commercial sign-off. `community` is deliberately the
#: smallest rather than the current default of 4 slots: 4 was never chosen for
#: a tier, it was the admission ceiling that the slot count happened to inherit.
LICENCE_TIERS: dict[str, LicenceTier] = {
    "community": LicenceTier("community", max_concurrent_requests=2, per_user_context=8192),
    "smb": LicenceTier("smb", max_concurrent_requests=8, per_user_context=8192),
    "enterprise": LicenceTier("enterprise", max_concurrent_requests=32, per_user_context=16384),
    "datacenter": LicenceTier("datacenter", max_concurrent_requests=128, per_user_context=16384),
}


def resolve_licence_tier(name: str | None) -> LicenceTier | None:
    """Look up a tier by name. An unknown name is REFUSED, never defaulted.

    Silently falling back would hand a customer a tier they did not buy — in
    either direction. A typo in a deploy manifest must stop the deploy.
    """
    if name is None or not name.strip():
        return None
    key = name.strip().lower()
    tier = LICENCE_TIERS.get(key)
    if tier is None:
        raise EntrypointConfigError(
            f"unknown licence tier {name!r}. Known tiers: "
            f"{', '.join(sorted(LICENCE_TIERS))}. Refusing to guess — falling back to a "
            "default would serve a tier that was never purchased."
        )
    return tier


_MAX_CTX_ENV = "YSG_KUROSHIO_MAX_CTX"
_MAX_CONCURRENCY_ENV = "YSG_KUROSHIO_MAX_CONCURRENCY"
_MAX_TOKENS_PER_REQUEST_ENV = "YSG_KUROSHIO_MAX_TOKENS_PER_REQUEST"
_IDLE_UNLOAD_SECONDS_ENV = "YSG_KUROSHIO_IDLE_UNLOAD_SECONDS"
_MAX_RESIDENT_MODELS_ENV = "YSG_KUROSHIO_MAX_RESIDENT_MODELS"
_KEEP_ALIVE_PIN_ENV = "YSG_KUROSHIO_KEEP_ALIVE_PIN"
_EXPECT_GPU_ENV = "YSG_KUROSHIO_EXPECT_GPU"
_N_GPU_LAYERS_ENV = "YSG_KUROSHIO_N_GPU_LAYERS"
_OVERRIDE_TENSOR_ENV = "YSG_KUROSHIO_OVERRIDE_TENSOR"
_CACHE_PROMPT_ENV = "YSG_KUROSHIO_CACHE_PROMPT"
_PARALLEL_SLOTS_ENV = "YSG_KUROSHIO_PARALLEL_SLOTS"
_CHAT_MODEL_ENV = CHAT_MODEL_ENV
_TOOLING_MODEL_ENV = TOOLING_MODEL_ENV
_CACHE_TYPE_K_ENV = "YSG_KUROSHIO_CACHE_TYPE_K"
_CACHE_TYPE_V_ENV = "YSG_KUROSHIO_CACHE_TYPE_V"


class EntrypointConfigError(RuntimeError):
    """The env-var contract this module honours is missing or invalid.

    Deliberately left uncaught by `create_asgi_app` — see the module docstring's
    fail-closed discipline. An uncaught exception raised from a `uvicorn --factory`
    target aborts server startup with a non-zero process exit, which is the Python-side
    analogue of the shell entrypoint's `exit 78` (EX_CONFIG).
    """


@dataclass(frozen=True)
class RoleConfig:
    """Everything `create_asgi_app` needs, parsed once from the environment.

    Split out from `create_asgi_app` so the env-parsing half (pure, no filesystem/process
    I/O) is independently unit-testable from the wiring half (which constructs a real
    `BlobStore` — a `mkdir` side effect — and a real `Supervisor`/`HttpxUpstreamClient`).
    """

    role: str
    engine_config: EngineConfig
    resource_limits: ResourceLimits
    default_load_config: LoadConfig


def _require_role(env: Mapping[str, str]) -> str:
    role = (env.get(_ROLE_ENV) or "").strip()
    if not role:
        raise EntrypointConfigError(
            f"{_ROLE_ENV} is required and was not set (must be one of: {', '.join(VALID_ROLES)})"
        )
    if role not in VALID_ROLES:
        raise EntrypointConfigError(
            f"{_ROLE_ENV}={role!r} is not a recognised role (must be one of: {', '.join(VALID_ROLES)})"
        )
    return role


def _parse_optional_int(env: Mapping[str, str], name: str) -> int | None:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return None
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise EntrypointConfigError(f"{name}={raw!r} is not a valid integer") from exc


def _parse_optional_bool(env: Mapping[str, str], name: str, *, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUE_VALUES:
        return True
    if normalized in _FALSE_VALUES:
        return False
    raise EntrypointConfigError(f"{name}={raw!r} is not a valid boolean (expected one of true/false/1/0/yes/no)")


_KV_CACHE_TYPES = frozenset(
    {"f32", "f16", "bf16", "q8_0", "q5_0", "q5_1", "q4_0", "q4_1", "iq4_nl"}
)


def _parse_kv_cache_type(env: Mapping[str, str], name: str) -> str | None:
    """KV-cache quantization type, positively validated against an allowlist.

    Allowlist rather than pass-through: an unrecognised value is not silently
    forwarded to llama-server, because the failure mode is a process that
    either refuses to start or starts with a different cache type than the
    operator asked for. Both are worse than a config error at boot, and the
    second is silent. Fails closed, consistent with every other parser here
    (ISSUE-001: positive validation, never a denylist).
    """
    raw = env.get(name)
    if raw is None or not raw.strip():
        return None
    value = raw.strip().lower()
    if value not in _KV_CACHE_TYPES:
        raise EntrypointConfigError(
            f"{name}={raw!r} is not a recognised KV-cache type; "
            f"expected one of {sorted(_KV_CACHE_TYPES)}"
        )
    return value


def _parse_model_name(env: Mapping[str, str], name: str, default: str) -> str:
    """Model NAME from env, else `default`. Blank = unset. Fails closed on a
    malformed name (same bounded grammar the signed catalogue enforces)."""
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    if not _MODEL_NAME_RE.match(raw):
        raise EntrypointConfigError(
            f"{name}={raw!r} is not a valid model name (bounded, whitespace-free identifier)"
        )
    return raw


def _parse_override_tensor(env: Mapping[str, str]) -> tuple[str, ...]:
    raw = env.get(_OVERRIDE_TENSOR_ENV, "")
    if not raw.strip():
        return ()
    return tuple(rule.strip() for rule in raw.split(",") if rule.strip())


def _resolve_blob_store_root(env: Mapping[str, str]) -> Path:
    """Delegate to `config._default_blob_store_root`, the single source of truth for
    "what does an unset `YSG_KUROSHIO_BLOB_STORE_ROOT` default to" (Iris integration-seam
    audit F4 — this used to be a second, independently-maintained copy of the same
    override-or-home-default logic). Passing the injected `env` mapping through (rather
    than letting the default read `os.environ` directly) keeps this module's env-parsing
    fully unit-testable via a plain `dict`, without touching the real process environment
    or the real home directory."""
    return _default_blob_store_root(env)


def _build_binary_verifier(env: Mapping[str, str], role: str) -> Sha256BinaryVerifier | None:
    """Construct the serve-time binary verifier from the pinned ASSET_SHA256.

    The digest is the one `fetch-llama-server.sh` records in its manifest; the deploy
    layer surfaces it as ``YSG_KUROSHIO_LLAMA_SERVER_SHA256``. It is enforced
    fail-closed at every spawn. A role that SPAWNS a binary (classifier/chat, not
    puller) now REFUSES to start when the digest is absent: serving an unverified
    llama-server — swappable between fetch and spawn (TOCTOU) — is a fail-open we do
    not allow (red-council 2027-01-02 / YSG-RISK-333; DoR D49). There is deliberately
    no opt-out flag (no dishonest-mode escape hatch). The puller spawns no binary, so
    it needs no verifier and returns ``None``.
    """
    sha = (env.get(_LLAMA_SERVER_SHA256_ENV) or "").strip()
    if sha:
        return Sha256BinaryVerifier(sha)
    if role != "puller":
        raise RuntimeError(
            f"{_LLAMA_SERVER_SHA256_ENV} is not set for spawning role {role!r}: refusing to "
            "start. Serve-time llama-server binary verification cannot be skipped — a binary "
            "swapped between fetch and spawn (TOCTOU) would go uncaught. Wire the pinned "
            "ASSET_SHA256 from the fetch manifest (the installer passes --llama-sha256)."
        )
    return None


_PULL_REQUIRED_KEYS = ("repo_id", "revision", "filename")


def _translate_pull_body(body: Mapping[str, Any]) -> dict[str, Any]:
    """Map an `/api/pull` request body to `HuggingFaceAdapter.resolve()` kwargs.

    The engine's native pull contract is explicit — ``repo_id`` + a PINNED
    ``revision`` (commit hash, never a floating tag; the adapter enforces this)
    + ``filename`` — rather than ollama's opaque ``name:tag``, because the
    supply-chain guard (council High / Laura F2-F3 / Nico #1) requires a pinned
    revision and a `.gguf` filename that ollama's reference shape cannot carry.
    A missing required key raises `ValueError`, which `iter_pull_progress`
    surfaces as an ollama-shaped ``{"status":"error"}`` line (not a 500).
    """
    missing = [k for k in _PULL_REQUIRED_KEYS if not str(body.get(k, "")).strip()]
    if missing:
        raise ValueError(
            "/api/pull body is missing required field(s): "
            f"{', '.join(missing)} (need repo_id, revision=<commit-hash>, filename=<*.gguf>)"
        )
    return {
        "repo_id": body["repo_id"],
        "revision": body["revision"],
        "filename": body["filename"],
        "expected_sha256": (str(body["expected_sha256"]).strip() or None)
        if body.get("expected_sha256") is not None
        else None,
        # Only the JSON boolean `true` accepts the licence — NOT a truthy string.
        # bool("false") is True, so bool(...) would let {"licence_accepted":"false"}
        # (or any non-empty string) pass the gate (red-team F5). The real download
        # gate also defaults False, but the attestation must mean what it says.
        "licence_accepted": body.get("licence_accepted") is True,
    }


def _pull_name_from_body(body: Mapping[str, Any]) -> str | None:
    """The ollama-style public model name in an `/api/pull` body, if any.

    ollama clients (and the Yashigani gateway) send `{"name": "qwen3:1.7b"}`
    (newer builds `{"model": ...}`); either carries the name. Returns the
    trimmed name, or None if neither field holds a non-empty string."""
    for key in ("name", "model"):
        value = body.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _resolve_pull_request(
    body: Mapping[str, Any], catalog: "SignedCatalog | None"
) -> dict[str, Any]:
    """Turn an `/api/pull` body into `HuggingFaceAdapter.resolve()` kwargs,
    accepting BOTH shapes (YSG-RISK-326):

    - explicit engine contract (`repo_id` + pinned `revision` + `filename`) —
      unchanged, handled by `_translate_pull_body`;
    - ollama-style name (`{"name": "qwen3:1.7b"}`) — resolved through the
      signed catalogue to the exact (repo_id, revision, filename, sha256) an
      admin vetted under that name. The catalogue's sha256 is authoritative
      (`expected_sha256`), so a name can never be redirected onto other bytes.

    A name-based body with no catalogue configured is refused with a clear
    error (not a silent fall-through): pulling by name REQUIRES the signed
    covenant, otherwise a name is just an unverified alias.
    """
    if str(body.get("repo_id", "")).strip():
        return _translate_pull_body(body)
    name = _pull_name_from_body(body)
    if name is None:
        raise ValueError(
            "/api/pull body carries neither an explicit repo_id nor a model name "
            "(need repo_id+revision+filename, or name=<catalogued model>)"
        )
    if catalog is None:
        raise ValueError(
            f"cannot pull by name {name!r}: no signed catalogue is configured, so the name "
            "cannot be resolved to a verified (repo, revision, filename, sha256) — provide an "
            "explicit repo_id/revision/filename, or wire a SignedCatalog"
        )
    entry = catalog.resolve_by_name(name)  # raises CatalogVerificationError if unknown/expired/revoked
    return {
        "repo_id": entry.repo_id,
        "revision": entry.revision,
        "filename": entry.filename,
        # The catalogue digest is the authoritative one for a name-based pull.
        "expected_sha256": entry.sha256,
        # Only the JSON boolean `true` accepts the licence (never a truthy string).
        "licence_accepted": body.get("licence_accepted") is True,
    }


def _build_pull_resolver(
    env: Mapping[str, str],
    role: str,
    blob_store: BlobStore,
    catalog: "SignedCatalog | None" = None,
) -> "Callable[[dict[str, Any]], ResolvedModel] | None":
    """Wire the `/api/pull` source adapter — shared Linux+Mac, no platform branch (D24).

    Role-gated to the puller (D29): the puller is the ONLY role with egress and
    the ONLY blob-store writer, so classifier/chat get `None` → `/api/pull` 501s
    there exactly as before. For the puller it reuses the existing, fully-tested
    `HuggingFaceAdapter` + `HttpxDownloader` (the only network-touching adapter)
    — no new code, no Mac-specific path.

    Provenance tier: a `SignedCatalog` makes the catalog's signed sha256
    authoritative with no override. No signing/key-custody pipeline exists yet
    (open decision D-B), so — mirroring `_build_binary_verifier`'s warn-don't-
    refuse stance — this wires the adapter WITHOUT a catalog, which the adapter
    itself records honestly as ``provenance_tier="unverified-dev-mode"`` and a
    pinned revision + sha256 still gate the bytes. When a signed catalog lands,
    it attaches here via env with no change to this contract.
    """
    if role != "puller":
        return None

    from kuroshio.adapters.downloader import HttpxDownloader
    from kuroshio.adapters.huggingface import HuggingFaceAdapter

    logger.warning(
        "pull source adapter is wired WITHOUT a signed catalog (no key-custody "
        "pipeline yet — decision D-B). Hugging Face pulls record "
        "provenance_tier='unverified-dev-mode'; a pinned revision + expected_sha256 "
        "still gate the bytes, but no signed manifest is authoritative. Wire a "
        "SignedCatalog once a key exists to enforce catalog-authoritative digests."
    )
    adapter = HuggingFaceAdapter(blob_store, HttpxDownloader())

    def _resolve(body: dict[str, Any]) -> ResolvedModel:
        return adapter.resolve(**_resolve_pull_request(body, catalog))

    return _resolve


def load_role_config(env: Mapping[str, str]) -> RoleConfig:
    """Parse the full env-var contract into a `RoleConfig`.

    Pure function — reads only from `env`, does no filesystem/process I/O, so it is
    trivially unit-testable with a plain `dict`. Raises `EntrypointConfigError` on any
    missing/invalid value (see module docstring).
    """
    role = _require_role(env)

    llama_server_binary = (env.get(_LLAMA_SERVER_BINARY_ENV) or "").strip() or EngineConfig().llama_server_binary
    blob_store_root = _resolve_blob_store_root(env)
    idle_unload_seconds = _parse_optional_int(env, _IDLE_UNLOAD_SECONDS_ENV)
    max_resident_models = _parse_optional_int(env, _MAX_RESIDENT_MODELS_ENV)

    engine_kwargs: dict[str, Any] = {
        "blob_store_root": blob_store_root,
        "llama_server_binary": llama_server_binary,
    }
    if idle_unload_seconds is not None:
        engine_kwargs["idle_unload_seconds"] = idle_unload_seconds
    if max_resident_models is not None:
        engine_kwargs["max_resident_models"] = max_resident_models
    # D37/D40: chat and tooling model names are SEPARATE settings; neither
    # falls back to the other when only one is set.
    engine_kwargs["default_chat_model"] = _parse_model_name(env, _CHAT_MODEL_ENV, DEFAULT_CHAT_MODEL)
    engine_kwargs["tooling_model"] = _parse_model_name(env, _TOOLING_MODEL_ENV, DEFAULT_TOOLING_MODEL)
    engine_config = EngineConfig(**engine_kwargs)

    tier = resolve_licence_tier(env.get(_LICENCE_TIER_ENV))
    max_context_length = _parse_optional_int(env, _MAX_CTX_ENV)
    max_concurrent_requests = _parse_optional_int(env, _MAX_CONCURRENCY_ENV)
    # Explicit env always beats the tier — an operator who names a number meant
    # it. The tier only supplies what was not stated.
    if max_concurrent_requests is None and tier is not None:
        max_concurrent_requests = tier.max_concurrent_requests
    max_tokens_per_request = _parse_optional_int(env, _MAX_TOKENS_PER_REQUEST_ENV)
    resource_limits_kwargs: dict[str, Any] = {
        "max_context_length": max_context_length,
        "max_tokens_per_request": max_tokens_per_request,
    }
    if max_concurrent_requests is not None:
        resource_limits_kwargs["max_concurrent_requests"] = max_concurrent_requests
    resource_limits = ResourceLimits(**resource_limits_kwargs)

    keep_alive_pin = _parse_optional_bool(env, _KEEP_ALIVE_PIN_ENV, default=False)
    # Defaults to True: GPU is a MINIMUM SYSTEM REQUIREMENT (Tiago 2026-09-15,
    # YSG-RISK-301). This default MUST track LoadConfig.expect_gpu — it carried
    # its own `default=False` while the dataclass said otherwise, which is two
    # sources of truth for one contract and meant production never actually got
    # the requirement. The drift guard in tests/test_entrypoint.py pins them
    # together.
    expect_gpu = _parse_optional_bool(
        env, _EXPECT_GPU_ENV, default=LoadConfig().expect_gpu
    )
    n_gpu_layers = _parse_optional_int(env, _N_GPU_LAYERS_ENV)
    override_tensor = _parse_override_tensor(env)
    cache_prompt = _parse_optional_bool(env, _CACHE_PROMPT_ENV, default=False)
    parallel_slots = _parse_optional_int(env, _PARALLEL_SLOTS_ENV)
    per_user_context = _parse_optional_int(env, _PER_USER_CONTEXT_ENV)
    if per_user_context is None and tier is not None:
        per_user_context = tier.per_user_context
    cache_type_k = _parse_kv_cache_type(env, _CACHE_TYPE_K_ENV)
    cache_type_v = _parse_kv_cache_type(env, _CACHE_TYPE_V_ENV)
    default_load_config = LoadConfig(
        per_user_context=per_user_context,
        n_gpu_layers=n_gpu_layers,
        override_tensor=override_tensor,
        keep_alive_pin=keep_alive_pin,
        expect_gpu=expect_gpu,
        cache_prompt=cache_prompt,
        parallel_slots=parallel_slots,
        cache_type_k=cache_type_k,
        cache_type_v=cache_type_v,
    )

    return RoleConfig(
        role=role,
        engine_config=engine_config,
        resource_limits=resource_limits,
        default_load_config=default_load_config,
    )


def _build_child_wrapper(env: Mapping[str, str]) -> tuple[str, ...]:
    """argv prefix confining each engine child (V-5), or () when not configured.

    Fail closed: a configured-but-unusable sandbox must not silently degrade to
    an unconfined child.
    """
    raw = env.get(_CHILD_SANDBOX_PROFILE_ENV, "").strip()
    if not raw:
        return ()
    if not os.path.isabs(raw) or not os.path.isfile(raw):
        raise EntrypointConfigError(f"{_CHILD_SANDBOX_PROFILE_ENV}={raw!r} is not an existing absolute file")
    if not os.access(_SANDBOX_EXEC, os.X_OK):
        raise EntrypointConfigError(f"{_CHILD_SANDBOX_PROFILE_ENV} is set but {_SANDBOX_EXEC} is unavailable")
    return (_SANDBOX_EXEC, "-f", raw)


def create_asgi_app(env: Mapping[str, str] | None = None) -> FastAPI:
    """ASGI app factory — the `uvicorn ... --factory` target every container image execs.

    Builds the full dependency graph (a real `BlobStore` rooted at the configured/default
    path, a `Supervisor` over a real `SubprocessProcessRunner`, a real
    `HttpxUpstreamClient`) from the env-var contract and wires it into
    `kuroshio.app.create_app`. Fails closed (raises `EntrypointConfigError`,
    uncaught) on any missing/invalid required env var — see module docstring.

    Args:
        env: defaults to `os.environ` (the real container environment). Tests pass a
            fake mapping instead; production/`uvicorn --factory` calls this with no
            arguments.
    """
    active_env: Mapping[str, str] = os.environ if env is None else env
    role_config = load_role_config(active_env)

    blob_store = BlobStore(role_config.engine_config.blob_store_root)
    binary_verifier = _build_binary_verifier(active_env, role_config.role)
    supervisor = Supervisor(
        process_runner=SubprocessProcessRunner(wrapper=_build_child_wrapper(active_env)),
        binary_verifier=binary_verifier,
        llama_server_binary=role_config.engine_config.llama_server_binary,
        idle_unload_seconds=role_config.engine_config.idle_unload_seconds,
        max_resident_models=role_config.engine_config.max_resident_models,
        resource_limits=role_config.resource_limits,
        # Red-Council Tom F4: gate first-inference on a real `/health` poll of
        # the freshly-spawned llama-server, so the app never forwards to a
        # backend that is still loading the GGUF. Fails closed (terminates the
        # process, records nothing) if it never comes up. Defaults are sensible
        # for a cold GGUF load; the probe only ever blocks a model's FIRST load
        # (every later request hits the already-resident fast path).
        readiness_probe=HttpReadinessProbe(),
        # C.4 inner hop: llama-server on a UNIX socket in a 0700 dir (no TCP
        # listener) when YSG_KUROSHIO_INNER_SOCKET_DIR is set.
        socket_dir=inner_socket_dir_from_env(active_env),
    )
    upstream = HttpxUpstreamClient()

    return create_app(
        blob_store=blob_store,
        supervisor=supervisor,
        upstream=upstream,
        default_load_config=role_config.default_load_config,
        pull_resolver=_build_pull_resolver(active_env, role_config.role, blob_store),
    )


__all__ = [
    "VALID_ROLES",
    "EntrypointConfigError",
    "RoleConfig",
    "load_role_config",
    "create_asgi_app",
]
