# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Single source of truth for per-ROLE *fixed* environment policy.

The env-var NAMES and the numeric/tier defaults live in `entrypoint.py`. What
was NOT in code — and was therefore hand-replicated across six compose files
and the helm chart, free to drift — is the per-role POLICY: which role pins the
mandatory sensitivity classifier resident, which disables idle-unload, which is
the egress/puller role. A drift there is a silent *security* regression (e.g.
the mandatory classifier idle-unloading because one manifest flipped
`KEEP_ALIVE_PIN`, or a second model becoming co-resident with it), so it belongs
in one authoritative place that every manifest is checked against.

This module is that place:

  * `role_fixed_env(role)` returns the env vars that MUST hold a specific value
    for the role to be correct, independent of deploy tuning (context size,
    memory limits, VRAM, concurrency — those stay per-manifest knobs).
  * The Mac launchd plist generator renders its `EnvironmentVariables` block
    FROM this via `render_launchd_environment_variables`.
  * The existing hand-tuned compose files and helm `values.yaml` are GUARDED
    against this module by `tests/test_deploy_role_env_parity.py`, so a manifest
    that disagrees with the policy fails the suite rather than shipping.

Shared Linux + Mac: the same policy drives every runtime; there is no
`sys.platform` here, only one table and per-target serializers.
"""

from __future__ import annotations

from xml.sax.saxutils import escape as _xml_escape

ROLE_CLASSIFIER = "classifier"
ROLE_CHAT = "chat"
ROLE_PULLER = "puller"
ROLES: tuple[str, ...] = (ROLE_CLASSIFIER, ROLE_CHAT, ROLE_PULLER)

# Env-var names. Kept as literals here (not imported from entrypoint) to avoid a
# runtime import cycle; `test_deploy_role_env_parity` asserts every name below is
# one entrypoint actually recognises, so a typo cannot pass silently.
_ROLE = "YSG_KUROSHIO_ROLE"
_KEEP_ALIVE_PIN = "YSG_KUROSHIO_KEEP_ALIVE_PIN"
_MAX_RESIDENT_MODELS = "YSG_KUROSHIO_MAX_RESIDENT_MODELS"
_IDLE_UNLOAD_SECONDS = "YSG_KUROSHIO_IDLE_UNLOAD_SECONDS"

#: Per-role POLICY-FIXED environment. Invariants, not tuning.
_ROLE_FIXED_ENV: dict[str, dict[str, str]] = {
    ROLE_CLASSIFIER: {
        _ROLE: "classifier",
        # The mandatory sensitivity classifier: pinned resident, never
        # idle-unloaded, exactly one model co-resident. Any drift here silently
        # degrades a security control — it must be identical on every runtime.
        _KEEP_ALIVE_PIN: "true",
        _MAX_RESIDENT_MODELS: "1",
        _IDLE_UNLOAD_SECONDS: "0",
    },
    ROLE_CHAT: {
        _ROLE: "chat",
        # Chat models are demand-loaded and idle-unloadable — the opposite of
        # the classifier. Pinning them would defeat residency management.
        _KEEP_ALIVE_PIN: "false",
    },
    ROLE_PULLER: {
        # The puller does not serve inference; its distinguishing policy (sole
        # egress, sole blob-store writer, the only wired pull_resolver) is
        # enforced in entrypoint by role, not by an env flag. Only ROLE is fixed.
        _ROLE: "puller",
    },
}


def role_fixed_env(role: str) -> dict[str, str]:
    """Return the policy-fixed env vars for `role` (a fresh copy per call)."""
    if role not in _ROLE_FIXED_ENV:
        raise ValueError(f"unknown role {role!r}; known roles: {', '.join(ROLES)}")
    return dict(_ROLE_FIXED_ENV[role])


def all_fixed_env_var_names() -> set[str]:
    """Every env-var name referenced by any role's fixed policy."""
    names: set[str] = set()
    for env in _ROLE_FIXED_ENV.values():
        names.update(env)
    return names


def render_launchd_environment_variables(env: dict[str, str], *, indent: str = "    ") -> str:
    """Render an env mapping as a launchd plist `EnvironmentVariables` dict.

    Returns the `<key>...<key><string>...</string>` body (no surrounding
    `<dict>`), sorted for deterministic output, XML-escaped. The Mac plist
    generator wraps this; callers merge `role_fixed_env(role)` with the
    deploy-specific tuning before rendering.
    """
    lines: list[str] = []
    for key in sorted(env):
        lines.append(f"{indent}<key>{_xml_escape(key)}</key>")
        lines.append(f"{indent}<string>{_xml_escape(env[key])}</string>")
    return "\n".join(lines)


def render_compose_environment(env: dict[str, str], *, indent: str = "      ") -> str:
    """Render an env mapping as a docker/podman compose `environment:` block
    (sorted, values quoted) — used by the parity guard and by docs generation.
    """
    return "\n".join(f'{indent}{key}: "{env[key]}"' for key in sorted(env))


__all__ = [
    "ROLE_CLASSIFIER",
    "ROLE_CHAT",
    "ROLE_PULLER",
    "ROLES",
    "role_fixed_env",
    "all_fixed_env_var_names",
    "render_launchd_environment_variables",
    "render_compose_environment",
]
