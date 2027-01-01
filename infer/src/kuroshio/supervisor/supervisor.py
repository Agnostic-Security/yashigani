# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""llama-server lifecycle supervisor.

Responsibilities (design doc §2 amendment, platform-requirements doc §11):
  - spawn one `llama-server` process per loaded model, passing through
    `n_gpu_layers` and MoE expert-offload `--override-tensor` rules;
  - idle-unload timer + LRU eviction once over the resident-model ceiling;
  - multi-model residency + a keep-alive pin so a warm-pinned model (the
    mandatory sensitivity classifier, WARMUP-001) stays resident under
    LRU/idle pressure;
  - `/healthz`-shaped assertion that a GPU-expected model actually has
    offloaded layers > 0 — "flag in args != offload occurred" (Ava gate).

Process spawn is behind the injectable `ProcessRunner` (process.py) — no
real `llama-server` binary is required by this module's unit tests.

Red-Council H1 (Tom, 2026-07-29 design-review): `load()` also re-runs an
optional, injectable `ProvenanceVerifier` on EVERY call — including the
fast path for an already-resident model — not just once at pull time.
Signature/TTL/revocation verification previously happened only inside the
Hugging Face pull adapter's admission gate (`catalog.SignedCatalog.require`);
a model that became revoked or aged out AFTER it was already resident kept
being served indefinitely, because this module had no concept of
provenance at all, only sha256 identity. See `provenance_reverify.py` for
the concrete `ServeTimeProvenanceVerifier` implementation — this module
only depends on the narrow `ProvenanceVerifier` Protocol below, not on
`catalog.py`/`convert_provenance.py` directly, keeping the supervisor's own
dependency graph minimal.
"""

from __future__ import annotations

import os

import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import uuid
from pathlib import Path
from typing import Callable, Protocol

from kuroshio.models import ResolvedModel
from kuroshio.transport import ensure_private_dir
from kuroshio.supervisor.orphans import (
    ProcessInspector,
    PsProcessInspector,
    forget_child,
    record_child,
    sweep_orphans,
)
from kuroshio.supervisor.process import (
    build_child_env,
    DeviceProbe,
    ProcessHandle,
    ProcessRunner,
    SubprocessDeviceProbe,
    is_accelerator,
)


class ProvenanceVerifier(Protocol):
    """Structural contract for a serve-time provenance re-verification hook
    (Red-Council H1). `Supervisor.load()` calls `verify()` before EVERY
    (re)load of a model — including a hit against an already-resident
    instance — and treats any raised exception as fail-closed: the load is
    refused, nothing is spawned, no residency state changes. Implementations
    (e.g. `provenance_reverify.ServeTimeProvenanceVerifier`) decide what
    "fails" means (bad signature, expired TTL, revoked, tampered tier); this
    Protocol only defines the calling contract."""

    def verify(self, resolved_model: ResolvedModel) -> None: ...


class BinaryVerifier(Protocol):
    """Structural contract for serve-time verification of the llama-server
    binary itself. `Supervisor.load()` calls `verify()` immediately before
    each REAL spawn (not the already-resident fast path) and treats any raised
    exception as fail-closed: no process is exec'd.

    This closes the TOCTOU gap the fetch-time Sigstore attestation cannot: the
    attestation proves the bytes were genuine WHEN FETCHED, but a swap of the
    on-disk binary between fetch and spawn would otherwise exec unverified code
    (Captain/Nico, 6.0 Mac red-team). Implementations decide what "fails"
    means (digest mismatch, missing file)."""

    def verify(self, binary_path: str) -> None: ...


class ReadinessProbe(Protocol):
    """Structural contract for a post-spawn llama-server readiness gate
    (Red-Council Tom F4, 2026-07-29 design-review). After `Supervisor.load()`
    spawns a NEW llama-server process it calls `wait_until_ready(port)` BEFORE
    recording the instance or returning it to the caller — so the app never
    forwards a request to a port whose backend is still loading the GGUF and
    answering `/health` with `503` (or refusing the connection). The probe must
    block until the backend reports ready, or raise `BackendNotReadyError` once
    its own bounded timeout elapses (fail closed — never hang forever, never
    return while the backend is still loading). Only invoked on a real spawn,
    never on the already-resident fast path (that instance was already proven
    ready when it was first loaded). See `readiness.HttpReadinessProbe` for the
    concrete HTTP implementation; this Protocol only defines the calling
    contract so the supervisor's dependency graph stays minimal."""

    def wait_until_ready(self, port: int, *, socket_path: str | None = None) -> None: ...


class SupervisorError(Exception):
    """Base error for supervisor operations."""


class ModelNotLoadedError(SupervisorError):
    pass


class BackendNotReadyError(SupervisorError):
    """Raised (by a `ReadinessProbe`) when a freshly-spawned llama-server never
    became ready within the probe's bounded timeout (Red-Council Tom F4).
    `Supervisor.load()` treats it as fail-closed: the just-spawned process is
    terminated and no residency state is recorded, so a backend that never comes
    up neither hangs the request nor leaks an orphaned process."""


class ResourceLimitExceeded(SupervisorError):
    """Raised when a request would breach a configured resource ceiling.

    Red-council item #7: the supervisor exposes numeric ceilings (context
    length, concurrency, max tokens per request) that CLAMP to a configured
    max; a breach returns this error, which the HTTP app (app.py) turns into
    an HTTP 429 — never an unbounded resource grant that risks OOM. Actual
    cgroup/pids enforcement is a deployment-layer concern (Captain); this is
    the supervisor-level admission control in front of it.
    """


@dataclass(frozen=True)
class ResourceLimits:
    """Supervisor-wide resource ceilings.

    Attributes:
        max_context_length: hard ceiling for `n_ctx` / `--ctx-size` — a
            request asking for more is CLAMPED down to this value, never
            rejected outright (context length is a quality tradeoff, not an
            admission-control decision).
        max_concurrent_requests: per-model in-flight request ceiling.
            Breaching this raises `ResourceLimitExceeded` (the caller, e.g.
            app.py, turns this into HTTP 429) rather than queuing
            unboundedly or risking OOM under load.
        max_tokens_per_request: hard ceiling for `n_predict`/`max_tokens` —
            like context length, CLAMPED down rather than rejected.
    """

    max_context_length: int | None = None
    max_concurrent_requests: int = 4
    max_tokens_per_request: int | None = None


@dataclass(frozen=True)
class LoadConfig:
    """Per-model load configuration.

    Attributes:
        n_gpu_layers: layers offloaded to GPU (0 = CPU-only for this model).
        override_tensor: MoE expert-offload rules passed through as
            `--override-tensor` flags, e.g.
            `[r"\\.ffn_.*_exps\\.weight=CPU"]` to keep attention on GPU and
            push expert FFN tensors to CPU RAM (platform-requirements §11.2).
        keep_alive_pin: if True, this model is exempt from idle-unload and
            LRU eviction — used for the mandatory sensitivity classifier
            (WARMUP-001) so it stays warm while user chat models cycle.
        expect_gpu: GPU is a MINIMUM SYSTEM REQUIREMENT (Tiago 2026-09-15:
            "we support so many gpu types that supporting cpu usage is not
            something i want to do, the system minimal requirements must
            include one gpu"), so this defaults to True and a load is
            REFUSED outright when no accelerator is present. Opting out is
            for tests and for deliberate non-serving use only.
            Historically: if True, `/healthz` treats `n_gpu_layers == 0` as a hard
            failure (a GPU-tagged deployment silently fell back to CPU),
            not a warning (Captain #3 / platform-requirements §4.5).
        context_length: `--ctx-size` passthrough.
        extra_args: any additional raw `llama-server` CLI args.
        cache_prompt: Red-Council C1 (Laura/Ava/Tom/Iris, 2026-07-29
            design-review): whether the shim is ALLOWED to set
            `cache_prompt: true` on outgoing `/completion` bodies. Defaults
            to **False** — the conservative, isolation-safe posture. A
            shared `kuroshio-chat` process serves every tenant reaching that
            model through a finite llama-server slot pool; llama-server's
            own `cache_prompt` reuse selects a slot by longest-common-prefix
            match against WHATEVER is currently cached, with no notion of
            caller identity. With a near-universal shared system prompt
            (the common gated-deployment case), leaving `cache_prompt` at
            llama-server's own default (`true`) turns time-to-first-token
            into a cross-tenant prefix-confirmation side channel (Laura's
            F1 finding — deterministic given llama-server's documented
            slot-selection behaviour, not speculative). Forcing it off
            costs re-eval performance on legitimately-repeated prompts;
            that cost is accepted as the price of the baseline (shared-
            process) posture being safe OUT OF THE BOX. The only way to
            get real per-conversation isolation approaching "safe to leave
            cache_prompt on" is per-tenant model instances (C3, gated,
            separately tracked) — this default does not claim to be that;
            it only ensures the SHARED baseline this v1 foundation actually
            ships never silently inherits an unexamined library default.
            **Deferred, not built here:** a live multi-user canary-bleed
            proof (T1 in Ava's report — fire concurrent request pairs
            against a REAL llama-server and assert a per-run canary token
            never crosses between callers) requires an actual llama-server
            binary/GPU rig, which does not exist in this offline package;
            do not fabricate that proof here. What IS proven here (unit
            tests, this commit): the shim always emits an explicit
            `cache_prompt` field (never silently omitted so llama-server's
            own default applies), and it is wired end-to-end through
            `LoadConfig` / `EngineConfig` / the env-var contract so an
            operator opting into the high-assurance/per-tenant-instance
            posture can deliberately re-enable it.
        parallel_slots: sizes the `--parallel` (`-np`) llama-server CLI
            flag — previously never emitted at all (Tom/Laura/Ava/Iris
            finding: "whatever the compiled binary defaults to,
            unconfigured"). When `None` (the default), `build_args` derives
            it from `ResourceLimits.max_concurrent_requests` so the two
            previously "independent, unconnected numbers" (the Python
            admission-control ceiling and llama-server's own slot count)
            can never silently drift apart. An explicit value here
            overrides that derivation for deployments that need to run a
            different slot count than the request-admission ceiling (e.g.
            fewer slots than admitted requests, deliberately serializing
            some traffic) — a documented escape hatch, not a silent gap.
    """

    n_gpu_layers: int | None = None
    override_tensor: tuple[str, ...] = field(default_factory=tuple)
    keep_alive_pin: bool = False
    expect_gpu: bool = True
    context_length: int | None = None
    per_user_context: int | None = None
    slot_save_path: str | None = None
    extra_args: tuple[str, ...] = field(default_factory=tuple)
    cache_prompt: bool = False
    parallel_slots: int | None = None
    cache_type_k: str | None = None
    cache_type_v: str | None = None


@dataclass
class ModelInstance:
    sha256: str
    handle: ProcessHandle
    port: int
    load_config: LoadConfig
    loaded_at: datetime
    last_used_at: datetime
    #: Inner-hop UNIX socket (C.4). When set, `port` is 0 and meaningless.
    socket_path: str | None = None


def _unlink_quiet(path: str | None) -> None:
    """Remove a (possibly already gone) inner-hop socket file."""
    if path is None:
        return
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _default_clock() -> datetime:
    return datetime.now(timezone.utc)


class Supervisor:
    def __init__(
        self,
        *,
        process_runner: ProcessRunner,
        llama_server_binary: str = "llama-server",
        idle_unload_seconds: int = 600,
        max_resident_models: int = 3,
        resource_limits: ResourceLimits | None = None,
        port_allocator: Callable[[], int] | None = None,
        clock: Callable[[], datetime] | None = None,
        provenance_verifier: ProvenanceVerifier | None = None,
        readiness_probe: ReadinessProbe | None = None,
        device_probe: DeviceProbe | None = None,
        binary_verifier: BinaryVerifier | None = None,
        socket_dir: Path | None = None,
        process_inspector: ProcessInspector | None = None,
    ) -> None:
        # socket_dir: when set, every llama-server binds a UNIX socket inside this
        # 0700 directory instead of a loopback TCP port (C.4 inner hop). Config,
        # not a platform fork (D24).
        self._socket_dir = socket_dir
        self._inspector = process_inspector or PsProcessInspector()
        self._runner = process_runner
        self._binary = llama_server_binary
        self._idle_unload_seconds = idle_unload_seconds
        self._max_resident_models = max_resident_models
        self._resource_limits = resource_limits or ResourceLimits()
        self._clock = clock or _default_clock
        self._device_probe = device_probe or SubprocessDeviceProbe()
        # Devices are a property of (binary, host) and cannot change while we
        # run, so probe at most once rather than per load.
        self._device_cache: list[str] | None = None
        self._provenance_verifier = provenance_verifier
        self._binary_verifier = binary_verifier
        self._readiness_probe = readiness_probe
        self._instances: dict[str, ModelInstance] = {}
        self._inflight: dict[str, int] = {}
        self._port_allocator = port_allocator or self._default_port_allocator

    @property
    def resource_limits(self) -> ResourceLimits:
        return self._resource_limits

    def clamp_context_length(self, requested: int | None) -> int | None:
        """Clamp a requested context length to the configured ceiling (never rejects)."""
        limit = self._resource_limits.max_context_length
        if limit is None:
            return requested
        if requested is None:
            return limit
        return min(requested, limit)

    def clamp_max_tokens(self, requested: int | None) -> int | None:
        """Clamp a requested max-tokens/n_predict value to the configured ceiling (never rejects).

        A missing value (`None`) and a NEGATIVE value both mean "generate without
        a caller-imposed bound" — ollama/llama-server treat `n_predict=-1` and
        OpenAI treat an absent `max_tokens` as "until stop/context". Left
        unclamped, either lets one request run to the full context window and pin
        a slot (only 2-4 exist) — a trivial availability DoS (red-team F1). Both
        are therefore clamped to the ceiling when one is configured.
        """
        limit = self._resource_limits.max_tokens_per_request
        if limit is None:
            return requested
        if requested is None or requested < 0:
            return limit
        return min(requested, limit)

    def acquire_request_slot(self, sha256: str) -> None:
        """Admission control: raises `ResourceLimitExceeded` if `sha256` is
        already at its concurrency ceiling — callers turn this into a 429/503,
        never let the request through to risk OOM. Must be paired with
        `release_request_slot` (typically in a `finally`/generator-`finally`)."""
        current = self._inflight.get(sha256, 0)
        if current >= self._resource_limits.max_concurrent_requests:
            raise ResourceLimitExceeded(
                f"model {sha256} is at its concurrency ceiling "
                f"({self._resource_limits.max_concurrent_requests} in-flight requests)"
            )
        self._inflight[sha256] = current + 1

    def release_request_slot(self, sha256: str) -> None:
        current = self._inflight.get(sha256, 0)
        if current <= 1:
            self._inflight.pop(sha256, None)
        else:
            self._inflight[sha256] = current - 1

    def inflight_count(self, sha256: str) -> int:
        return self._inflight.get(sha256, 0)

    def _default_port_allocator(self) -> int:
        # YSG-RISK-298: was a sequential counter from 39000. That is safe inside
        # a container network namespace, which the engine owns exclusively, and
        # unsafe on a shared host — a macOS LaunchAgent deploy shares the port
        # space with everything else the machine runs, so the counter can hand
        # out a port another process already holds.
        #
        # Ask the OS for a free port instead (bind :0, read it back, release).
        # TOCTOU is real but bounded and already handled downstream: if another
        # process takes the port between here and llama-server's bind, the child
        # exits immediately, the readiness probe fails, and `load()` terminates
        # the handle and raises BackendNotReadyError without recording residency
        # — fail-closed, and the caller retries. Eliminating the race outright
        # would need fd-handoff support llama-server does not have.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port: int = probe.getsockname()[1]
        return port

    @property
    def resident_shas(self) -> list[str]:
        return list(self._instances.keys())

    def is_loaded(self, sha256: str) -> bool:
        return sha256 in self._instances

    def get_instance(self, sha256: str) -> ModelInstance | None:
        return self._instances.get(sha256)

    def build_args(
        self,
        resolved_model: ResolvedModel,
        load_config: LoadConfig,
        port: int,
        socket_path: str | None = None,
    ) -> list[str]:
        args: list[str] = ["--model", str(resolved_model.blob_path)]
        if socket_path is None:
            args += ["--port", str(port)]
        # Red-Council (6.0 Mac): llama-server DEFAULTS enable the Web UI and bind
        # is operator-controlled. The gateway is the ONLY client, so strip the UI
        # (attack surface we never use) and pin loopback. Flags verified present in
        # the pinned b10976 build via --help. `--host` natively accepts a UNIX
        # socket path ending in .sock (C.4 inner hop): no TCP listener exists at all.
        args += ["--host", socket_path if socket_path is not None else "127.0.0.1", "--no-webui"]
        if load_config.n_gpu_layers is not None:
            args += ["--n-gpu-layers", str(load_config.n_gpu_layers)]
        for rule in load_config.override_tensor:
            args += ["--override-tensor", rule]
        # Red-Council C1: always emit an explicit slot count rather than
        # relying on the llama-server binary's own compiled-in default,
        # which this codebase never examined before (Tom/Laura/Ava/Iris
        # finding). Deriving from `max_concurrent_requests` when the
        # deploy hasn't overridden it directly ties the Python-level
        # admission ceiling to the actual number of llama-server slots
        # serving that ceiling — previously two independent, unconnected
        # numbers.
        parallel = (
            load_config.parallel_slots
            if load_config.parallel_slots is not None
            else self._resource_limits.max_concurrent_requests
        )
        args += ["--parallel", str(parallel)]
        if load_config.slot_save_path is not None:
            args += ["--slot-save-path", load_config.slot_save_path]
        else:
            # The /slots monitoring endpoint is ENABLED by default and returns
            # per-slot state INCLUDING prompts — a cross-user leak. When no
            # slot-save path is configured nothing needs that endpoint, so close
            # it. A deploy that sets slot_save_path has opted into slot
            # persistence (which uses /slots), so it is left enabled there.
            args += ["--no-slots"]
        # --ctx-size is emitted AFTER --parallel is known, because llama-server
        # DIVIDES total context across slots. Measured on the pinned build:
        #
        #   -c 4096 -np 1  ->  n_ctx_slot = 4096
        #   -c 4096 -np 4  ->  n_ctx_slot = 1024
        #
        # We shipped `--parallel 4` and NO `--ctx-size`, so llama-server applied
        # its own 4096 default and quartered it: every user got 1024 tokens of
        # context (YSG-RISK-317). Nobody chose that — it fell out of the C1
        # coupling of the admission ceiling to the slot count.
        #
        # So `per_user_context` is the number an operator actually reasons about
        # ("how much context does ONE user get?") and the total is derived from
        # it. Tiering concurrency without this multiplication does not add
        # capacity, it silently divides everyone's context by the new slot count.
        if load_config.context_length is not None:
            # An explicit total still wins — deploys that already set it keep
            # their exact behaviour, and it is the escape hatch for anyone who
            # genuinely wants to reason in totals.
            args += ["--ctx-size", str(load_config.context_length)]
        elif load_config.per_user_context is not None:
            args += ["--ctx-size", str(load_config.per_user_context * parallel)]
        # KV-cache quantization. The single highest-value memory lever we have,
        # and it was not being passed at all.
        #
        # Measured on this line of work: model WEIGHTS are shared between two
        # engine processes running the same GGUF (page-cache-backed mmap, and
        # `ggml_metal_buffer_map()` wraps that mapping zero-copy rather than
        # allocating) — a second engine on the same model cost 0.82 GB, not a
        # second copy of the weights. So under blue/green (D30) the KV cache is
        # the ONLY thing that genuinely duplicates per slot, and it is also what
        # scales with context length — which dominates for the dev/science
        # workloads that are the majority of expected usage.
        #
        # `q8_0` roughly halves KV against the f16 default at negligible quality
        # cost and occasionally improves throughput. `q4_0` quarters it but is
        # model-dependent and needs per-model validation before it is trusted —
        # so neither is defaulted here. The deploy layer chooses, because the
        # right answer differs by model and by hardware tier, and a silent
        # default would be us making that call on the operator's behalf.
        if load_config.cache_type_k is not None:
            args += ["--cache-type-k", load_config.cache_type_k]
        if load_config.cache_type_v is not None:
            args += ["--cache-type-v", load_config.cache_type_v]
        args += list(load_config.extra_args)
        return args

    def _devices(self) -> list[str]:
        """Devices the llama-server binary can actually see. Probed once."""
        if self._device_cache is None:
            self._device_cache = self._device_probe.list_devices(self._binary)
        return self._device_cache

    def _require_accelerator(self) -> None:
        """Refuse to serve on a CPU-only host.

        Note this catches BOTH failure modes, which are different faults with
        the same symptom: a host with no GPU, and a binary built without the
        GPU backend compiled in. Neither is visible from `n_gpu_layers`, which
        is only ever what we asked for.

        An unreadable probe returns [] and therefore also refuses: "I could not
        tell" must never resolve to "GPU present".
        """
        devices = self._devices()
        accelerators = [d for d in devices if is_accelerator(d)]
        if not accelerators:
            raise SupervisorError(
                "refusing to load: no GPU accelerator is available, and GPU is a "
                "minimum system requirement for Kuroshio. "
                f"`{self._binary} --list-devices` reported {devices or 'nothing'}. "
                "CPU-only inference is not a supported configuration — it is not "
                "slow, it is unusable, and starting anyway would report a healthy "
                "deployment that cannot serve. Check that the host has a supported "
                "GPU (Metal / CUDA / ROCm / Vulkan / SYCL / CANN) and that the "
                "llama-server binary was built with that backend."
            )

    def load(self, resolved_model: ResolvedModel, load_config: LoadConfig) -> ModelInstance:
        """Spawn (or return the existing) instance for this model's digest.

        Red-Council H1: if a `ProvenanceVerifier` is configured, it is
        re-run here on EVERY call — including the fast path below for an
        already-resident model — before any residency state is touched.
        A raised exception fails this call closed: no spawn happens, the
        existing instance (if any) is left untouched, and the caller never
        gets a `ModelInstance` back for a model whose provenance no longer
        checks out.

        Red-Council Tom F4: on a REAL spawn (not the already-resident fast
        path) a configured `ReadinessProbe` is polled AFTER spawn and BEFORE
        the instance is recorded/returned — so the caller (and therefore the
        app forwarding traffic) never sees a `ModelInstance` for a backend
        whose port is not yet answering. If the probe raises
        `BackendNotReadyError` (its bounded timeout elapsed), the just-spawned
        process is terminated and no residency state is recorded: the load
        fails closed rather than hanging or leaking a never-ready process.
        """
        # GPU is a MINIMUM SYSTEM REQUIREMENT, checked BEFORE provenance and
        # before any spawn, because there is nothing to serve without one.
        # Tiago 2026-09-15: "no point in using yashigani, or kuroshio in cpu,
        # just does not work" / "the system minimal requirements must include
        # one gpu". So a CPU-only host must REFUSE TO START rather than come
        # up and quietly serve at unusable speed: a silent CPU fallback is not
        # a slow deployment, it is a dead one reporting green (YSG-RISK-301).
        if load_config.expect_gpu:
            self._require_accelerator()

        if self._provenance_verifier is not None:
            self._provenance_verifier.verify(resolved_model)

        existing = self._instances.get(resolved_model.sha256)
        if existing is not None:
            existing.last_used_at = self._clock()
            return existing

        self._evict_if_over_capacity()
        socket_path: str | None = None
        if self._socket_dir is not None:
            ensure_private_dir(self._socket_dir)
            socket_path = str(self._socket_dir / f"llama-{resolved_model.sha256[:12]}-{uuid.uuid4().hex[:8]}.sock")
            port = 0
        else:
            port = self._port_allocator()
        args = self.build_args(resolved_model, load_config, port, socket_path)
        # Serve-time binary verification (TOCTOU): verify the on-disk binary
        # immediately before exec, fail-closed. The fetch-time attestation
        # only covered the bytes as fetched.
        if self._binary_verifier is not None:
            self._binary_verifier.verify(self._binary)
        handle = self._runner.spawn(binary=self._binary, args=args, env=build_child_env(os.environ))
        if self._readiness_probe is not None:
            try:
                if socket_path is not None:
                    self._readiness_probe.wait_until_ready(port, socket_path=socket_path)
                else:
                    self._readiness_probe.wait_until_ready(port)
            except BackendNotReadyError:
                # Fail closed: terminate the spawned-but-never-ready process and
                # record nothing, so the model is not treated as resident and
                # nothing is leaked. The caller sees the raised error.
                handle.terminate()
                _unlink_quiet(socket_path)
                forget_child(socket_path)
                raise
        if socket_path is not None:
            # G-3: the marker that lets the NEXT startup find this child if we
            # are SIGKILLed. Fail closed — an unmarked child is an unsweepable one.
            try:
                record_child(socket_path, pid=handle.pid, binary=self._binary, inspector=self._inspector)
            except OSError as exc:
                handle.terminate()
                _unlink_quiet(socket_path)
                raise BackendNotReadyError(f"cannot record child marker for {socket_path}: {exc}") from exc
            # llama-server created the socket under the child's umask; the 0700
            # directory already blocks other UIDs, this makes the socket itself
            # owner-only too. Fail closed if it cannot be restricted.
            try:
                os.chmod(socket_path, 0o600)
            except OSError as exc:
                handle.terminate()
                _unlink_quiet(socket_path)
                forget_child(socket_path)
                raise BackendNotReadyError(f"cannot restrict inner socket {socket_path}: {exc}") from exc
        now = self._clock()
        instance = ModelInstance(
            sha256=resolved_model.sha256,
            handle=handle,
            port=port,
            load_config=load_config,
            loaded_at=now,
            last_used_at=now,
            socket_path=socket_path,
        )
        self._instances[resolved_model.sha256] = instance
        return instance

    def touch(self, sha256: str) -> None:
        """Mark a resident model as recently used (resets idle/LRU clocks)."""
        instance = self._instances.get(sha256)
        if instance is None:
            raise ModelNotLoadedError(sha256)
        instance.last_used_at = self._clock()

    def unload(self, sha256: str) -> bool:
        instance = self._instances.pop(sha256, None)
        if instance is None:
            return False
        instance.handle.terminate()
        _unlink_quiet(instance.socket_path)
        forget_child(instance.socket_path)
        return True

    def sweep_orphans(self) -> list[int]:
        """Startup sweep (G-3): terminate engine children a previous, SIGKILLed
        supervisor left behind, and remove their stale sockets/markers. Only
        meaningful when children are socket-bound (the marker lives beside the
        socket); a no-op otherwise. Call before serving the first request."""
        if self._socket_dir is None:
            return []
        return sweep_orphans(self._socket_dir, inspector=self._inspector)

    def idle_unload_sweep(self) -> list[str]:
        """Unload every non-pinned instance idle beyond the configured timeout."""
        now = self._clock()
        to_unload = [
            sha
            for sha, inst in self._instances.items()
            if not inst.load_config.keep_alive_pin
            and (now - inst.last_used_at).total_seconds() >= self._idle_unload_seconds
        ]
        for sha in to_unload:
            self.unload(sha)
        return to_unload

    def _evict_if_over_capacity(self) -> str | None:
        if len(self._instances) < self._max_resident_models:
            return None
        evictable = [inst for inst in self._instances.values() if not inst.load_config.keep_alive_pin]
        if not evictable:
            # Every resident is keep-alive-pinned (e.g. the mandatory
            # classifier + every chat model happens to be pinned) — the
            # supervisor allows exceeding the nominal ceiling rather than
            # silently refusing to serve; capacity planning is a deploy
            # concern, not something this v1 foundation enforces by denial.
            return None
        lru = min(evictable, key=lambda inst: inst.last_used_at)
        self.unload(lru.sha256)
        return lru.sha256

    def healthz(self, sha256: str) -> dict[str, object]:
        """GPU-engaged healthcheck (platform-requirements §4.5 / Captain #3).

        A GPU-expected model reporting zero offloaded layers is a hard
        `unhealthy`, never a silent CPU fallback treated as fine.
        """
        instance = self._instances.get(sha256)
        if instance is None:
            return {"status": "not_loaded", "sha256": sha256}

        alive = instance.handle.is_alive()
        offloaded_layers = instance.load_config.n_gpu_layers or 0
        # YSG-RISK-301: `gpu_engaged` used to be `offloaded_layers > 0` — the
        # value we PASSED to llama-server, never one read back. A host with no
        # GPU therefore ran on CPU and reported gpu_engaged:true, healthy.
        # The devices actually visible to the binary are the observed signal.
        devices = self._devices()
        accelerators = [d for d in devices if is_accelerator(d)]
        gpu_engaged = offloaded_layers > 0 and bool(accelerators)
        expect_gpu = instance.load_config.expect_gpu
        healthy = alive and (gpu_engaged if expect_gpu else True)
        return {
            "status": "healthy" if healthy else "unhealthy",
            "sha256": sha256,
            "alive": alive,
            "offloaded_layers": offloaded_layers,
            "expect_gpu": expect_gpu,
            "gpu_engaged": gpu_engaged,
            "accelerators": accelerators,
            "keep_alive_pin": instance.load_config.keep_alive_pin,
        }


__all__ = [
    "BackendNotReadyError",
    "LoadConfig",
    "ModelInstance",
    "ModelNotLoadedError",
    "ProvenanceVerifier",
    "ReadinessProbe",
    "ResourceLimitExceeded",
    "ResourceLimits",
    "Supervisor",
    "SupervisorError",
]


class Sha256BinaryVerifier:
    """Concrete `BinaryVerifier`: SHA-256 the on-disk binary and refuse to spawn
    unless it matches the pinned digest (the `ASSET_SHA256` recorded by
    fetch-llama-server.sh). Hashing is cached by (resolved path, size, mtime_ns)
    so a hot path that re-spawns the same unchanged binary does not re-hash tens
    of MB every cold-load; any size/mtime change forces a re-hash."""

    def __init__(self, expected_sha256: str) -> None:
        digest = expected_sha256.strip().lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise SupervisorError(
                f"Sha256BinaryVerifier: expected_sha256 is not a 64-hex digest: {expected_sha256!r}"
            )
        self._expected = digest
        self._cache: tuple[str, int, int, str] | None = None

    def verify(self, binary_path: str) -> None:
        try:
            p = Path(binary_path).resolve()
            st = p.stat()
        except OSError as exc:
            raise SupervisorError(
                f"refusing to spawn: llama-server binary not readable at {binary_path!r}: {exc}"
            ) from exc
        key = (str(p), st.st_size, st.st_mtime_ns)
        if self._cache is not None and self._cache[:3] == key:
            actual = self._cache[3]
        else:
            h = hashlib.sha256()
            with p.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            actual = h.hexdigest()
            self._cache = (str(p), st.st_size, st.st_mtime_ns, actual)
        if actual != self._expected:
            raise SupervisorError(
                "refusing to spawn: llama-server binary digest does not match the "
                f"pinned ASSET_SHA256. expected {self._expected}, on-disk {actual} "
                f"({p}). The binary was swapped or corrupted after fetch (TOCTOU)."
            )
