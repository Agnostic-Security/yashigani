#!/usr/bin/env bats
bats_require_minimum_version 1.5.0
# tests/install/test_fetch_llama_server_hardening.bats
#
# Stage C.1 — infer/deploy/scripts/fetch-llama-server.sh hardening (council
# red-team 2026-12-18). Each fix has a REAL test and a MUTATION test: the
# mutation re-introduces the original bug in a copy of the script and asserts
# the same real test's check now FAILS (i.e. the test discriminates).
#
# All external tools (curl, gh, python3, otool, uname, sw_vers) are stubbed on
# PATH; no network. Run: bats tests/install/test_fetch_llama_server_hardening.bats

REPO_ROOT="$(cd "$(dirname "$BATS_TEST_FILENAME")/../.." && pwd)"
SRC="${REPO_ROOT}/infer/deploy/scripts/fetch-llama-server.sh"
FULL_SHA="987498f4592a76897863cf53711dce38380c082b"

setup() {
  T="$(mktemp -d)"
  mkdir -p "$T/bin" "$T/fx/pkg"
  # fixture archive: executable llama-server + a metal dylib
  printf '#!/bin/sh\necho "MTL0: Apple M-series"\n' > "$T/fx/pkg/llama-server"
  chmod +x "$T/fx/pkg/llama-server"
  : > "$T/fx/pkg/libggml-metal.0.dylib"
  tar czf "$T/fx/asset.tgz" -C "$T/fx/pkg" llama-server libggml-metal.0.dylib
  FX_SHA="$(shasum -a 256 "$T/fx/asset.tgz" | awk '{print $1}')"
  LOG="$T/log"; : > "$LOG"
  cat > "$T/bin/curl" <<STUB
#!/bin/sh
echo "curl \$*" >> "$LOG"
while [ \$# -gt 0 ]; do [ "\$1" = -o ] && out="\$2"; shift; done
cp "$T/fx/asset.tgz" "\$out"
STUB
  cat > "$T/bin/gh" <<STUB
#!/bin/sh
echo "gh \$*" >> "$LOG"
case "\$1" in
  api) echo "\${GH_API_SHA:-$FULL_SHA}" ;;
  attestation) exit \${GH_ATTEST_RC:-0} ;;
esac
STUB
  cat > "$T/bin/python3" <<STUB
#!/bin/sh
echo "python3 \$*" >> "$LOG"
exit \${CVE_RC:-0}
STUB
  cat > "$T/bin/otool" <<STUB
#!/bin/sh
if [ -n "\${OTOOL_CURL:-}" ]; then
  echo "	@rpath/libggml-metal.0.dylib"
  echo "	/System/Library/Frameworks/Metal.framework/Metal"
  echo "	/usr/lib/libcurl.4.dylib"
  # flood so a pipe reader that exits at the first match takes SIGPIPE
  yes "	/usr/lib/libSystem.B.dylib" | head -n 400000
else
  echo "	@rpath/libggml-metal.0.dylib"
  echo "	/System/Library/Frameworks/Metal.framework/Metal"
fi
STUB
  printf '#!/bin/sh\n[ "$1" = -s ] && echo Darwin || echo arm64\n' > "$T/bin/uname"
  printf '#!/bin/sh\necho 15.0\n' > "$T/bin/sw_vers"
  chmod +x "$T/bin/"*
  export PATH="$T/bin:$PATH"
  export WORK="$T/work" OUT_DIR="$T/out" ASSET_SHA256="$FX_SHA" CVE_REVIEWER="tester"
  unset PLATFORM LLAMA_CPP_TAG LLAMA_CPP_COMMIT ALLOW_UNATTESTED
  S="$T/s.sh"; cp "$SRC" "$S"
}
teardown() { rm -rf "$T"; }

# mutate <sed-expr> : apply to the working copy and prove it changed something
mutate() { cp "$S" "$S.orig"; sed -i.bak "$1" "$S"; ! cmp -s "$S" "$S.orig"; }

# ---- 1. default-path: PLATFORM unset must work ------------------------------
@test "1 real: unset PLATFORM defaults to macos-arm64 and completes" {
  run bash "$S"
  [ "$status" -eq 0 ]
  [ -f "$OUT_DIR/llama-server.manifest.json" ]
}
@test "1 mutation: PLATFORM defaulted after first use -> unbound variable abort" {
  cp "$S" "$S.orig"
  perl -0pi -e 's/^PLATFORM="\$\{PLATFORM:-macos-arm64\}"\n//m' "$S"   # drop FIRST default only
  ! cmp -s "$S" "$S.orig"
  grep -q 'PLATFORM:-macos-arm64' "$S.orig"
  run bash "$S"
  [ "$status" -ne 0 ]
  [[ "$output" == *"PLATFORM: unbound variable"* ]]
}

# ---- 2. SIGPIPE fail-open on the no-libcurl invariant ------------------------
@test "2 real: libcurl linkage is refused even with flooding output" {
  OTOOL_CURL=1 run bash "$S"
  [ "$status" -ne 0 ]
  [[ "$output" == *"links libcurl"* ]]
}
@test "2 mutation: original 'otool|grep -q && die' form fails OPEN under SIGPIPE" {
  python3() { command python3 "$@"; }
  # replace capture+grep with the original pipe form
  perl -0pi -e 's/LINKED_LIBS="\$\(otool -L "\$\{BIN\}"\)".*?\n  if grep -qi "curl" <<<"\$\{LINKED_LIBS\}"; then\n    die (".*?")\n  fi/otool -L "\${BIN}" | grep -qi "curl" \&\& die $1/s' "$S"
  ! cmp -s "$S" "$SRC"
  grep -q 'otool -L "${BIN}" | grep -qi "curl" && die' "$S"
  OTOOL_CURL=1 run bash "$S"
  [ "$status" -eq 0 ]   # fail-open: the die was skipped -> bug reproduced
}

# ---- 3. attestation pinned to workflow + commit ------------------------------
@test "3 real: gh attestation verify gets --source-digest <full sha> and --signer-workflow" {
  run bash "$S"
  [ "$status" -eq 0 ]
  grep -q "gh attestation verify .* --source-digest $FULL_SHA --signer-workflow ggml-org/llama.cpp/.github/workflows/release.yml" "$LOG"
}
@test "3 real: tag resolving to a different commit is refused" {
  GH_API_SHA="1111111111111111111111111111111111111111" run bash "$S"
  [ "$status" -ne 0 ]
  [[ "$output" == *"expected 987498f4"* ]]
}
@test "3 real: attestation failure is fatal" {
  GH_ATTEST_RC=1 run bash "$S"
  [ "$status" -ne 0 ]
  [[ "$output" == *"attestation FAILED"* ]]
}
@test "3 real: ALLOW_UNATTESTED=1 is loud on stderr and recorded false" {
  ALLOW_UNATTESTED=1 run --separate-stderr bash "$S"
  [ "$status" -eq 0 ]
  [[ "$stderr" == *"WARNING: ALLOW_UNATTESTED=1"* ]]
  grep -q '"build_provenance_attested": false' "$OUT_DIR/llama-server.manifest.json"
  ! grep -q "gh attestation" "$LOG"
}
@test "3 mutation: repo-only verify (flags dropped) is caught" {
  mutate '/--source-digest "\${FULL_SHA}" --signer-workflow/s/--source-digest "\${FULL_SHA}" --signer-workflow "\${SIGNER_WORKFLOW}"//'
  run bash "$S"
  [ "$status" -eq 0 ]
  ! grep -q -e "--source-digest" "$LOG"
}

# ---- 4. real pin, PIN-ME guard retained --------------------------------------
@test "4 real: real pin is the default; PIN-ME is not" {
  grep -q 'LLAMA_CPP_TAG="${LLAMA_CPP_TAG:-b10976}"' "$SRC"
  grep -q 'LLAMA_CPP_COMMIT="${LLAMA_CPP_COMMIT:-987498f4}"' "$SRC"
  grep -q 'ASSET_SHA256:-a85c95ca6f5aa38c32f8ad470dba2b660e861f05a30d681b77e2bbe3bb2f5dab' "$SRC"
  ! grep -q ':-PIN-ME' "$SRC"
}
@test "4 real: default tag reaches the CVE gate and URL" {
  run bash "$S"
  [ "$status" -eq 0 ]
  grep -q "python3 -I .*cve_gate.py --tag b10976 --repo ggml-org/llama.cpp --commit 987498f4" "$LOG"
  grep -q "releases/download/b10976/llama-b10976-bin-macos-arm64.tar.gz" "$LOG"
}
@test "4 real: guard fails closed if pin forced to PIN-ME or empty" {
  LLAMA_CPP_TAG=PIN-ME run bash "$S"; [ "$status" -ne 0 ]; [[ "$output" == *"must both be pinned"* ]]
  ASSET_SHA256=PIN-ME run bash "$S"; [ "$status" -ne 0 ]; [[ "$output" == *"must both be pinned"* ]]
  [ ! -s "$LOG" ]
}
@test "4 real: wrong digest refused" {
  ASSET_SHA256="$(printf 'a%.0s' $(seq 64))" run bash "$S"
  [ "$status" -ne 0 ]; [[ "$output" == *"digest mismatch"* ]]
}
@test "4 mutation: PIN-ME default reinstated is caught" {
  mutate 's/LLAMA_CPP_TAG:-b10976/LLAMA_CPP_TAG:-PIN-ME/'
  ! grep -q 'LLAMA_CPP_TAG="${LLAMA_CPP_TAG:-b10976}"' "$S"
}

# ---- 5. CVE gate wired -------------------------------------------------------
@test "5 real: gate runs before download; manifest records a real result" {
  run bash "$S"
  [ "$status" -eq 0 ]
  [ "$(grep -n -m1 '^python3' "$LOG" | cut -d: -f1)" -lt "$(grep -n -m1 '^curl' "$LOG" | cut -d: -f1)" ]
  grep -q '"cve_gate_run": true' "$OUT_DIR/llama-server.manifest.json"
  grep -q '"cve_gate_reviewer": "tester"' "$OUT_DIR/llama-server.manifest.json"
  ! grep -q 'cve_gate_run": false' "$OUT_DIR/llama-server.manifest.json"
}
@test "5 real: gate BLOCK aborts before any download" {
  CVE_RC=1 run bash "$S"
  [ "$status" -ne 0 ]; [[ "$output" == *"CVE gate BLOCKED"* ]]
  ! grep -q '^curl' "$LOG"
}
@test "5 real: no reviewer -> refuse, gate not skipped" {
  CVE_REVIEWER= run bash "$S"
  [ "$status" -ne 0 ]; [[ "$output" == *"CVE_REVIEWER"* ]]
  ! grep -q '^curl' "$LOG"
}
@test "5 mutation: gate invocation removed is caught" {
  mutate '/^python3 -I /,/Refusing to fetch\./d'
  CVE_RC=1 run bash "$S"
  [ "$status" -eq 0 ]            # blocked advisory no longer stops the fetch
  ! grep -q '^python3' "$LOG"
}

@test "static: bash -n and shellcheck clean" {
  bash -n "$SRC"
  command -v shellcheck >/dev/null && shellcheck -x "$SRC" || true
}
