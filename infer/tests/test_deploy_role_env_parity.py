# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
"""Drift guard: every deploy manifest must agree with the single role-env source.

`kuroshio.deploy.role_env` is the authority for per-role POLICY-fixed env
(classifier pinned-resident/single-model/no-idle-unload; chat unpinned; puller
the egress role). The compose files and the helm chart were hand-maintained and
free to drift from that policy — a silent security regression (e.g. the
mandatory classifier idle-unloading). This test fails the suite if any manifest
*contradicts* the policy: for every policy var a manifest declares for a role,
the value must equal the source. Manifests need not express every policy var
(the classifier's `keep_alive_pin=true` makes its idle-unload moot), but they
may never disagree.

Also asserts every policy var NAME is one entrypoint actually recognises, so a
typo in role_env cannot pass silently.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from kuroshio.deploy.role_env import (
    ROLE_CHAT,
    ROLE_CLASSIFIER,
    ROLE_PULLER,
    all_fixed_env_var_names,
    role_fixed_env,
)

_INFER = Path(__file__).resolve().parents[1]
_BASE_COMPOSE = _INFER / "deploy/docker/docker-compose.kuroshio.yml"
_HELM = _INFER / "deploy/helm/yashigani-kuroshio"
_HELM_VALUES = _HELM / "values.yaml"
_HELM_CHAT_TEMPLATE = _HELM / "templates/deployment-chat.yaml"

_COMPOSE_SERVICE = {
    ROLE_CLASSIFIER: "kuroshio-classifier",
    ROLE_CHAT: "kuroshio-chat",
    ROLE_PULLER: "kuroshio-puller",
}


def _norm(v: object) -> str:
    # compose/helm scalars arrive as bool/int/str; policy values are strings.
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


# --- the policy var names must be real -------------------------------------


def test_every_policy_var_name_is_recognised_by_entrypoint() -> None:
    # entrypoint holds the canonical env-var-name constants; import and collect
    # them so a renamed/typo'd var in role_env fails here rather than silently.
    import kuroshio.entrypoint as ep

    recognised = {v for k, v in vars(ep).items() if k.endswith("_ENV") and isinstance(v, str)}
    unknown = all_fixed_env_var_names() - recognised
    assert not unknown, f"role_env references env vars entrypoint does not recognise: {sorted(unknown)}"


# --- compose must not contradict the policy --------------------------------


def _compose_env_for(role: str) -> dict[str, str]:
    doc = yaml.safe_load(_BASE_COMPOSE.read_text())
    svc = doc["services"][_COMPOSE_SERVICE[role]]
    env = svc.get("environment", {}) or {}
    assert isinstance(env, dict), "compose uses the map form of `environment:`"
    return {k: _norm(v) for k, v in env.items()}


def test_base_compose_agrees_with_role_env_policy() -> None:
    for role in (ROLE_CLASSIFIER, ROLE_CHAT, ROLE_PULLER):
        declared = _compose_env_for(role)
        for key, expected in role_fixed_env(role).items():
            if key in declared:
                assert declared[key] == expected, (
                    f"compose {_COMPOSE_SERVICE[role]} sets {key}={declared[key]!r} "
                    f"but role_env policy requires {expected!r}"
                )


def test_base_compose_declares_the_classifier_safety_invariants() -> None:
    # Stronger for the classifier specifically: the pinned-resident invariants
    # must be *present and correct* in compose, not merely non-contradicting —
    # these are the drift this guard exists to catch.
    declared = _compose_env_for(ROLE_CLASSIFIER)
    policy = role_fixed_env(ROLE_CLASSIFIER)
    for key in ("YSG_KUROSHIO_KEEP_ALIVE_PIN", "YSG_KUROSHIO_MAX_RESIDENT_MODELS", "YSG_KUROSHIO_IDLE_UNLOAD_SECONDS"):
        assert declared.get(key) == policy[key], f"classifier compose must pin {key}={policy[key]!r}"


# --- helm must not contradict the policy -----------------------------------
#
# The chart pins policy two ways: the classifier exposes it through values.yaml
# (`.Values.classifier.*`), while the chat deployment hardcodes it in the
# template (`value: "false"`). The guard checks each where it actually lives.

# values-driven policy: policy env var -> (values.yaml section, key)
_HELM_VALUES_KEY = {
    ("classifier", "YSG_KUROSHIO_KEEP_ALIVE_PIN"): ("classifier", "keepAlivePin"),
    ("classifier", "YSG_KUROSHIO_MAX_RESIDENT_MODELS"): ("classifier", "maxResidentModels"),
}


def test_helm_values_agree_with_role_env_policy() -> None:
    values = yaml.safe_load(_HELM_VALUES.read_text())
    checked = 0
    for (role, env_var), (section, vkey) in _HELM_VALUES_KEY.items():
        policy = role_fixed_env(role)
        assert env_var in policy, f"stale guard: {env_var} no longer a {role} policy var"
        assert section in values and vkey in values[section], f"values.yaml missing {section}.{vkey}"
        assert _norm(values[section][vkey]) == policy[env_var], (
            f"values.yaml {section}.{vkey}={values[section][vkey]!r} "
            f"contradicts role_env {env_var}={policy[env_var]!r}"
        )
        checked += 1
    assert checked == len(_HELM_VALUES_KEY), "expected to check every mapped helm values key"


def test_helm_chat_template_hardcodes_keep_alive_pin_per_policy() -> None:
    # chat pins KEEP_ALIVE_PIN directly in the template (not via values). Assert
    # the literal value on the line after the env-var name matches policy.
    expected = role_fixed_env(ROLE_CHAT)["YSG_KUROSHIO_KEEP_ALIVE_PIN"]
    lines = _HELM_CHAT_TEMPLATE.read_text().splitlines()
    for i, line in enumerate(lines):
        if "YSG_KUROSHIO_KEEP_ALIVE_PIN" in line:
            value_line = lines[i + 1]
            assert f'"{expected}"' in value_line, (
                f"chat template pins KEEP_ALIVE_PIN to {value_line.strip()!r}, "
                f"policy requires {expected!r}"
            )
            return
    raise AssertionError("chat deployment template does not set YSG_KUROSHIO_KEEP_ALIVE_PIN")
