"""Canonical shared secret SIGNATURES — one source for both the masker and the
deterministic detector (YSG-RISK-322, design-of-record Stage 1).

Lives in ``yashigani.common`` (a dependency leaf) ON PURPOSE: both consumers
import it — ``audit/masking.py`` and ``inspection/secret_detector.py`` — and
``inspection``'s package ``__init__`` pulls in ``pipeline`` which imports
``audit.masking``, so a shared module under ``inspection`` would create an
import cycle. ``common`` imports nothing from ``audit``/``inspection``, so it is
safe for both.

Root cause of 322: ``audit/masking.py`` (``_PATTERNS``) and
``inspection/secret_detector.py`` (``_KEY_PATTERNS``) each hand-maintained their
OWN list of vendor key formats, and the two diverged — bidirectionally (neither
was a superset). The calibration gate
(``tests/calibration/secret_detection/``) measured it: the detector missed
``github_pat_`` / ``glpat-``; the masker missed ``ASIA`` / ``gh[pousr]_`` (non-ghp)
/ ``sk-ant-`` / ``ya29.`` / Stripe.

This module is the single catalogue both now import, so they can no longer
diverge on KNOWN FORMATS. Each detector keeps its OWN extra logic on top (the
detector's entropy floors / decoders / reassembly and its capture-based
``labelled_secret``; the masker's Bearer/Basic/password structural patterns and
its generic-hex heuristic) — shared knowledge, independent mechanisms = genuine
redundancy (two eyes) without a coverage gap (shared brain).

Invariant for every entry here: **``group(0)`` IS the secret** (no sub-capture),
so a whole-match fingerprint (masker) and a whole-span record (detector) are both
correct. Capture-group patterns (Bearer/Basic/password/labelled) are NOT vendor
formats and stay with their owner. Each pattern is intentionally specific
(vendor prefix + fixed/min body) so it does not fire on prose; where the masker
and detector previously differed, the BROADER correct form was adopted (e.g.
AKIA|ASIA not AKIA-only; gh[pousr]_ not ghp_ only; sk-(ant-|proj-)? not sk- only).
"""

from __future__ import annotations

import re

# (name, compiled pattern). Order affects only which name is REPORTED first on a
# multi-match; any single hit is decisive. Keep most-specific-prefix first.
SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    # AWS access key id — permanent AKIA or temporary ASIA + 16 upper-alnum.
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    # GitHub tokens — ghp_/gho_/ghu_/ghs_/ghr_ + 36+ base62.
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    # GitHub fine-grained PAT — github_pat_ + body (detector lacked this: 322).
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    # GitLab PAT — glpat- + 20+ (detector lacked this: 322).
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9-]{20,}\b")),
    # Slack tokens — xoxb-/xoxa-/xoxp-/xoxr-/xoxs- + body.
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    # OpenAI / Anthropic style — sk-, sk-ant-, sk-proj- + 20+ (masker missed the hyphenated forms).
    ("sk_token", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b")),
    # Google API key — AIza + 35.
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    # Google OAuth client/refresh — ya29. prefix (masker lacked this: 322).
    ("google_oauth", re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}\b")),
    # JWT — three dot-separated base64url segments beginning eyJ.
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")),
    # PEM private-key header (any algo).
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    # Stripe live/secret keys (masker lacked this: 322).
    ("stripe_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
]


def names() -> list[str]:
    """Signature names, for audit/debug and cross-checks."""
    return [name for name, _ in SIGNATURES]
