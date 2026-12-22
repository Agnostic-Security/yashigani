"""Calibration gate for secret detection — YSG-RISK-322 Stage 1.

Design of record: ``Products/Yashigani/secret-detection-multilayer-shared-intel-design-20260916.md`` §5.

Measures the CURRENT masker + deterministic detector against the pre-declared
known-truth corpus (``corpus.py``) and locks the result as a baseline, ACS
known-truth-calibration style:

* The baseline records the MEASURED gap between today's code and correct ground
  truth — NOT an aspiration. Each later build stage (shared catalogue, union,
  both-ends, learning loop, currency refresh) closes part of the gap.
* The sets are asserted for EXACT equality, so the gate is a monotonic ledger:
    - a NEW false-negative/false-positive (regression) FAILS the gate;
    - a RESOLVED one also FAILS, forcing the baseline to be tightened in the
      same change that fixes it — improvements are deliberate and recorded, and
      the numbers can never silently drift.
* Anti-vacuous: the corpus must contain both secrets and benign, the detector
  must genuinely catch most secrets, and stay clean on benign — so the gate can
  never pass by trivially flagging everything or nothing.

Baseline measured 2026-12-22 on branch fix/kuroshio-control-plane-g1-g5-20260914.
"""

from __future__ import annotations

from yashigani.audit.masking import CredentialMasker
from yashigani.inspection.secret_detector import scan

from tests.calibration.secret_detection.corpus import BENIGN, SECRETS

# ---------------------------------------------------------------------------
# Measured baseline (ground truth = corpus; these are the CURRENT code's gaps).
# A set shrinks only when a stage closes that gap AND updates this baseline in
# the same commit (the ratchet). See module docstring.
# ---------------------------------------------------------------------------

# Detector (deterministic layer, authoritative floor): strong catch, zero FP.
BASELINE_DETECTOR_FN = frozenset({
    "github_finegrained",  # detector has only gh[pousr]_, not github_pat_ (design §5) — closed by shared catalogue
    "gitlab_pat",          # detector has no glpat- signature — closed by shared catalogue
})
BASELINE_DETECTOR_FP: frozenset[str] = frozenset()  # detector guards suppress all hex/UUID/MD5/base64 bait

# Masker (ingress redactor): leaky AND over-redacting — the raw 322 symptom.
BASELINE_MASKER_FN = frozenset({
    "anthropic_sk_ant",     # masker sk-[alnum]{20,} breaks on the ant- hyphen
    "aws_secret_key",       # masker has no generic high-entropy/40-base64 rule
    "aws_temp_key",         # masker AKIA-only, no ASIA
    "github_classic_gho",   # masker ghp_-only, not gh[pousr]_
    "google_oauth",         # masker has no ya29. signature
    "labelled_api_key",     # masker labels only password/pwd, not api_key=
    "stripe_live",          # masker has no (sk|rk)_live_ signature
})
BASELINE_MASKER_FP = frozenset({
    "git_sha1",   # masker [0-9a-fA-F]{32,64} redacts a 40-hex commit sha
    "md5_hex",    # ... a 32-hex md5
    "sha256_hex",  # ... a 64-hex sha256
    "uuid_hex",   # ... a 32-hex uuid4().hex
})

# ---------------------------------------------------------------------------
# Measurement (ground truth independent of code).
# ---------------------------------------------------------------------------

_MASKER = CredentialMasker()


def _detector_flags(value: str) -> bool:
    return scan(value).is_secret


def _masker_redacts(value: str) -> bool:
    return _MASKER.mask_string(value) != value


def _measure(flags) -> tuple[frozenset[str], frozenset[str]]:
    """Return (false_negatives, false_positives) for a flag function."""
    fn = frozenset(e.id for e in SECRETS if not flags(e.value))
    fp = frozenset(e.id for e in BENIGN if flags(e.value))
    return fn, fp


def _diff_message(kind: str, measured: frozenset[str], baseline: frozenset[str]) -> str:
    regressions = sorted(measured - baseline)
    resolved = sorted(baseline - measured)
    parts = [f"{kind} drift vs committed baseline."]
    if regressions:
        parts.append(f"  NEW (regression — must fix or justify): {regressions}")
    if resolved:
        parts.append(f"  RESOLVED (tighten baseline in this commit — ratchet): {resolved}")
    return "\n".join(parts)


DETECTOR_FN, DETECTOR_FP = _measure(_detector_flags)
MASKER_FN, MASKER_FP = _measure(_masker_redacts)


# ---------------------------------------------------------------------------
# Baseline gate (monotonic ledger — exact equality).
# ---------------------------------------------------------------------------

def test_detector_false_negatives_match_baseline() -> None:
    assert DETECTOR_FN == BASELINE_DETECTOR_FN, _diff_message(
        "detector false-negatives (missed secrets)", DETECTOR_FN, BASELINE_DETECTOR_FN)


def test_detector_false_positives_match_baseline() -> None:
    # The detector is the authoritative floor; its zero-FP property is load-bearing.
    assert DETECTOR_FP == BASELINE_DETECTOR_FP, _diff_message(
        "detector false-positives (flagged benign)", DETECTOR_FP, BASELINE_DETECTOR_FP)


def test_masker_false_negatives_match_baseline() -> None:
    assert MASKER_FN == BASELINE_MASKER_FN, _diff_message(
        "masker false-negatives (missed secrets)", MASKER_FN, BASELINE_MASKER_FN)


def test_masker_false_positives_match_baseline() -> None:
    assert MASKER_FP == BASELINE_MASKER_FP, _diff_message(
        "masker false-positives (over-redacted benign)", MASKER_FP, BASELINE_MASKER_FP)


# ---------------------------------------------------------------------------
# Anti-vacuous guards (the gate cannot pass by flagging all/nothing).
# ---------------------------------------------------------------------------

def test_corpus_has_both_classes() -> None:
    assert len(SECRETS) >= 10 and len(BENIGN) >= 8, (
        f"corpus too thin: {len(SECRETS)} secrets / {len(BENIGN)} benign")


def test_detector_genuinely_catches_most_secrets() -> None:
    caught = len(SECRETS) - len(DETECTOR_FN)
    assert caught >= len(SECRETS) * 3 // 4, (
        f"detector caught only {caught}/{len(SECRETS)} — path not genuinely exercised")


def test_detector_stays_clean_on_benign() -> None:
    # Distinct from the FP baseline test: asserts the *measured* clean rate, so a
    # future corpus change that made every benign flag could not pass silently.
    clean = len(BENIGN) - len(DETECTOR_FP)
    assert clean == len(BENIGN), f"detector flagged benign: {sorted(DETECTOR_FP)}"


def test_divergence_is_bidirectional() -> None:
    """322's core: neither list is a superset. The detector catches formats the
    masker misses, and the masker catches formats the detector misses — which is
    why the fix is ONE shared catalogue, not making one authoritative."""
    detector_only = {e.id for e in SECRETS if _detector_flags(e.value) and not _masker_redacts(e.value)}
    masker_only = {e.id for e in SECRETS if _masker_redacts(e.value) and not _detector_flags(e.value)}
    assert detector_only, "expected secrets the detector catches but the masker misses"
    assert masker_only, "expected secrets the masker catches but the detector misses"
    # The known §5 cases, pinned so a regression in either direction is visible.
    assert "github_finegrained" in masker_only
    assert "gitlab_pat" in masker_only
    assert "aws_temp_key" in detector_only
