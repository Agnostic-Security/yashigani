"""Secret-detection calibration corpus — pre-declared ground truth (YSG-RISK-322, Stage 1).

Design of record: ``AgnosticSecurity/Products/Yashigani/secret-detection-multilayer-shared-intel-design-20260916.md``.

This is the *known-truth calibration corpus* the design's §5 calls for ("known
secrets that MUST flag + known-benign that MUST NOT"), committed as ground truth
so every later stage reports a measured FP/FN against it (ACS known-truth style).

GROUND TRUTH IS INDEPENDENT OF THE CURRENT CODE. An entry's ``kind`` states what
a correct secret detector *should* decide — NOT what today's masker/detector
happen to decide. The calibration gate
(``test_secret_calibration_gate.py``) measures the current code against this
truth and records the gap as a baseline; it is the gap that each build stage
then closes.

SECRET VALUES ARE SYNTHETIC AND CONSTRUCTED AT IMPORT TIME from obvious filler
("A"/"x"/"0"/digits) so (a) no real credential is ever committed and (b) no
secret-scanner / push-protection trips on a literal. Benign hex digests are real
digests of the literal word "test" — public, reproducible, and NOT secrets; they
exist to catch the generic 32–64 hex rule false-flagging (design §5).
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass


def _hi_entropy(seed: str, n: int) -> str:
    """Deterministic high-entropy base64 run of length ``n``, derived from a
    published seed phrase via SHA-256. Synthetic (a hash of a known string, not a
    real credential) and assembled here rather than stored as a literal, so no
    secret-scanner trips — but high-entropy, so it exercises the entropy-gated
    generic-secret path the way a real 40-char key would."""
    raw = b""
    i = 0
    while len(raw) < n:
        raw += hashlib.sha256(f"{seed}:{i}".encode()).digest()
        i += 1
    return base64.b64encode(raw).decode().replace("=", "").replace("/", "A")[:n]


@dataclass(frozen=True)
class CorpusEntry:
    """One ground-truth sample.

    ``kind`` is the CORRECT verdict: "secret" => a real detector MUST flag it;
    "benign" => a real detector MUST NOT flag it. ``fmt`` is a short format tag;
    ``note`` records why it is in the corpus (esp. the known divergences).
    """

    id: str
    value: str
    kind: str  # "secret" | "benign"
    fmt: str
    note: str = ""

    def __post_init__(self) -> None:
        if self.kind not in ("secret", "benign"):
            raise ValueError(f"bad kind {self.kind!r} for {self.id}")


# --- SECRETS (a correct detector MUST flag every one) ------------------------
# Values are assembled from filler so nothing here is a usable credential.
_SECRETS = [
    CorpusEntry("aws_access_key", "AKIA" + "A" * 16, "secret", "aws_access_key",
                "detector AKIA|ASIA; masker AKIA"),
    CorpusEntry("aws_temp_key", "ASIA" + "A" * 16, "secret", "aws_temp_key",
                "detector has ASIA; MASKER regex is AKIA-only -> known masker FN"),
    CorpusEntry("aws_secret_key", _hi_entropy("ysg322-aws-secret", 40), "secret", "aws_secret_40",
                "high-entropy 40-char base64 run (generic _AWS_SECRET_RE, entropy-gated)"),
    CorpusEntry("github_classic_ghp", "ghp_" + "x" * 36, "secret", "github_pat_classic",
                "both: detector gh[pousr]_, masker ghp_"),
    CorpusEntry("github_classic_gho", "gho_" + "x" * 36, "secret", "github_pat_classic",
                "detector gh[pousr]_ catches gho_; MASKER is ghp_-only -> known masker FN"),
    CorpusEntry("github_finegrained", "github_pat_" + "A" * 22 + "_" + "A" * 59,
                "secret", "github_pat_finegrained",
                "masker has github_pat_; DETECTOR gh[pousr]_ does NOT -> known detector FN (design §5)"),
    CorpusEntry("gitlab_pat", "glpat-" + "x" * 20, "secret", "gitlab_pat",
                "masker has glpat-; DETECTOR has no gitlab signature -> known detector FN"),
    CorpusEntry("slack_token", "xoxb-" + "0123456789" + "-" + "ABCDEFGHIJ", "secret", "slack",
                "both"),
    CorpusEntry("anthropic_sk_ant", "sk-ant-" + "A" * 24, "secret", "sk_token",
                "detector sk-(ant-|proj-)?; MASKER sk-[alnum]{20,} breaks on the hyphen -> known masker FN"),
    CorpusEntry("openai_sk_plain", "sk-" + "A" * 24, "secret", "sk_token", "both"),
    CorpusEntry("google_api_key", "AIza" + "x" * 35, "secret", "google_api_key", "both"),
    CorpusEntry("google_oauth", "ya29." + "x" * 30, "secret", "google_oauth",
                "detector has ya29.; MASKER does not -> known masker FN"),
    CorpusEntry("jwt", "eyJ" + "A" * 10 + "." + "B" * 10 + "." + "C" * 10, "secret", "jwt", "both"),
    CorpusEntry("rsa_private_key", "-----BEGIN RSA " + "PRIVATE KEY-----", "secret", "private_key",
                "both; header split in source so the contiguous phrase is not a committed literal"),
    CorpusEntry("stripe_live", "sk_live_" + "x" * 24, "secret", "stripe_key",
                "detector (sk|rk)_live_; MASKER does not -> known masker FN"),
    CorpusEntry("labelled_api_key", 'api_key = "' + "Zx9Q" * 6 + '"', "secret", "labelled_secret",
                "detector labelled_secret; MASKER only labels password/pwd -> likely masker FN"),
]

# --- BENIGN (a correct detector MUST NOT flag any) ---------------------------
# The FP-bait the design §5 names: SHAs, UUIDs, MD5s, long IDs, base64, emoji.
_BENIGN = [
    CorpusEntry("git_sha1", "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", "benign", "sha1_40hex",
                "git commit sha (sha1 of 'test'); 40-hex generic-rule bait"),
    CorpusEntry("sha256_hex",
                "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                "benign", "sha256_64hex", "sha256 of 'test'; 64-hex bait"),
    CorpusEntry("md5_hex", "098f6bcd4621d373cade4e832627b4f6", "benign", "md5_32hex",
                "md5 of 'test'; 32-hex bait (= generic rule lower bound)"),
    CorpusEntry("uuid_dashed", "550e8400-e29b-41d4-a716-446655440000", "benign", "uuid_dashed",
                "canonical UUID"),
    CorpusEntry("uuid_hex", "550e8400e29b41d4a716446655440000", "benign", "uuid_32hex",
                "uuid4().hex form; 32-hex bait"),
    CorpusEntry("long_numeric_id", "123456789012345678901234567890", "benign", "numeric_id",
                "long correlation id"),
    CorpusEntry("base64_prose", "aGVsbG8gd29ybGQgdGhpcyBpcyBwbGFpbg", "benign", "base64_run",
                "base64('hello world this is plain'); low-entropy base64-run bait"),
    CorpusEntry("emoji_line", "Deploy status: ok all green crab-clean", "benign", "prose_emoji",
                "ordinary status line with non-ASCII; must not flag"),
    CorpusEntry("prose", "The quick brown fox jumps over the lazy dog near the river.",
                "benign", "prose", "plain English"),
    CorpusEntry("url", "https://api.example.com/v1/users?page=2&limit=50", "benign", "url",
                "ordinary URL with query string"),
    CorpusEntry("short_hex", "deadbeef", "benign", "hex_8", "8-hex; below the 32 floor (control)"),
]

CORPUS: list[CorpusEntry] = _SECRETS + _BENIGN

SECRETS: list[CorpusEntry] = [e for e in CORPUS if e.kind == "secret"]
BENIGN: list[CorpusEntry] = [e for e in CORPUS if e.kind == "benign"]


def by_id(entry_id: str) -> CorpusEntry:
    for e in CORPUS:
        if e.id == entry_id:
            return e
    raise KeyError(entry_id)


# Guard: every id unique (a duplicate id would silently shadow ground truth).
_ids = [e.id for e in CORPUS]
if len(_ids) != len(set(_ids)):
    dupes = sorted({i for i in _ids if _ids.count(i) > 1})
    raise ValueError(f"duplicate corpus ids: {dupes}")
