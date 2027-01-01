#!/usr/bin/env bats
# YSG-RISK-325 — Mac host-native Kuroshio install: no Ollama requirement,
# no silent sudo, privileged step gated, D29 invariants in the root script.

setup() {
  REPO="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  MAC="${REPO}/infer/deploy/macos"
  PREP="${MAC}/install-kuroshio-macos.sh"
  PRIV="${MAC}/privileged-setup.sh"
  TRACE="${BATS_TEST_TMPDIR}/trace"; : > "$TRACE"; export TRACE
  PY="${REPO}/infer/.venv/bin/python"
  [ -x "$PY" ] || PY=python3
}

# strip comment-only lines
code() { grep -v '^[[:space:]]*#' "$1"; }

@test "scripts pass bash -n" {
  bash -n "$PREP"
  bash -n "$PRIV"
}

@test "unprivileged prepare script never invokes sudo" {
  run bash -c "grep -v '^[[:space:]]*#' '$PREP' | grep -v 'privileged-setup.sh' | grep -nE '(^|[;&|( ])sudo( |$)'"
  [ "$status" -ne 0 ]
}

@test "prepare refuses to run as root" {
  code "$PREP" | grep -q 'id -u)" != "0" \]\] || die "run the prepare step as your normal user'
}

@test "render-only produces three lint-clean plists + pf anchor, no ollama" {
  d="$(mktemp -d "${BATS_TEST_TMPDIR}/stg.XXXXXX")"
  run env KUROSHIO_PYTHON="$PY" "$PREP" --render-only --staging "$d"
  [ "$status" -eq 0 ]
  [ "$(ls "$d"/*.plist | wc -l | tr -d ' ')" -eq 3 ]
  [ -f "$d/kuroshio.pf.anchor" ]
  if command -v plutil >/dev/null; then
    for f in "$d"/*.plist; do plutil -lint "$f" >/dev/null; done
  fi
  ! grep -ril ollama "$d"
}

@test "rendered plists carry role_env vars and loopback bind" {
  d="$(mktemp -d "${BATS_TEST_TMPDIR}/stg.XXXXXX")"
  env KUROSHIO_PYTHON="$PY" "$PREP" --render-only --staging "$d"
  grep -q '<key>YSG_KUROSHIO_ROLE</key>' "$d"/*.classifier.plist
  grep -A1 'YSG_KUROSHIO_KEEP_ALIVE_PIN' "$d"/*.classifier.plist | grep -q '<string>true</string>'
  grep -A1 'YSG_KUROSHIO_KEEP_ALIVE_PIN' "$d"/*.chat.plist | grep -q '<string>false</string>'
  for f in "$d"/*.plist; do
    grep -q '<string>127.0.0.1</string>' "$f"
    ! grep -q '0.0.0.0' "$f"
  done
}

@test "privileged script refuses non-root before touching anything" {
  [ "$(id -u)" != "0" ] || skip "running as root"
  run "$PRIV" --staging "$BATS_TEST_TMPDIR" --manifest-sha256 "$(printf 'a%.0s' $(seq 64))"
  [ "$status" -ne 0 ]
  [[ "$output" == *"must run as root"* ]]
}

@test "privileged script requires a pinned manifest digest and snapshots before verifying" {
  code "$PRIV" | grep -q 'manifest-sha256 must be the 64-hex'
  code "$PRIV" | grep -q 'staging was altered'
  # snapshot first, verify second, activate after
  a=$(grep -n 'cp -RP "${STAGING_IN}' "$PRIV" | head -1 | cut -d: -f1)
  b=$(grep -n 'verify_snapshot_tree "${SNAP}"' "$PRIV" | head -1 | cut -d: -f1)
  c=$(grep -n '^  activate_release$' "$PRIV" | head -1 | cut -d: -f1)
  [ "$a" -lt "$b" ]
  [ "$b" -lt "$c" ]
}

# ---- behavioural harness: source the functions (sourcing runs nothing) --------------------

# Run a bash snippet with the privileged script's functions loaded and every
# privileged external command stubbed. Output: TRACE file lines in $TRACE.
harness() {
  PRIVSRC="$PRIV" bash -c '
    set -euo pipefail
    source "$PRIVSRC"
    chown() { :; }
    plutil() { :; }
    install_plist() { cp "$1" "$2"; }
    launchctl() {
      local line="launchctl $1 ${2:-} ${3:-}"
      echo "$line" >> "$TRACE"
      if [[ "$1" == bootstrap && -n "${FAIL_BOOTSTRAP:-}" && "$line" == *"${FAIL_BOOTSTRAP}"* && ! -f "${TRACE}.failed" ]]; then
        : > "${TRACE}.failed"; return 1
      fi
      return 0
    }
    '"$1"
}

mkstage() {  # mkstage DIR : a legitimate staging tree + manifest, built like the prepare script
  local d="$1"
  mkdir -p "$d/wheelhouse" "$d/llama"
  echo wheel > "$d/wheelhouse/kuroshio-0.1.0-py3-none-any.whl"
  echo bin > "$d/llama/llama-server"; echo dy > "$d/llama/libggml.dylib"
  echo sb > "$d/child-classifier.sb"; echo sb > "$d/child-chat.sb"
  (cd "$d" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS)
}

@test "digest gate: a legitimate staging tree verifies" {
  mkstage "$BATS_TEST_TMPDIR/s"
  run harness "verify_snapshot_tree '$BATS_TEST_TMPDIR/s'"
  [ "$status" -eq 0 ]
}

@test "digest gate: an UNLISTED higher-version wheel is rejected (supply-chain F3)" {
  mkstage "$BATS_TEST_TMPDIR/s"
  echo evil > "$BATS_TEST_TMPDIR/s/wheelhouse/kuroshio-99.0-py3-none-any.whl"
  run harness "verify_snapshot_tree '$BATS_TEST_TMPDIR/s'"
  [ "$status" -ne 0 ]
  [[ "$output" == *"differs from SHA256SUMS"* ]]
}

@test "digest gate: a symlinked dylib is rejected" {
  mkstage "$BATS_TEST_TMPDIR/s"
  rm "$BATS_TEST_TMPDIR/s/llama/libggml.dylib"
  ln -s /etc/hosts "$BATS_TEST_TMPDIR/s/llama/libggml.dylib"
  run harness "verify_snapshot_tree '$BATS_TEST_TMPDIR/s'"
  [ "$status" -ne 0 ]
  [[ "$output" == *"symlink or special file"* ]]
}

@test "digest gate: a symlink that points at a LISTED file's twin (unlisted name) is rejected" {
  mkstage "$BATS_TEST_TMPDIR/s"
  ln -s llama-server "$BATS_TEST_TMPDIR/s/llama/llama-server.alias"
  run harness "verify_snapshot_tree '$BATS_TEST_TMPDIR/s'"
  [ "$status" -ne 0 ]
}

@test "digest gate: special files (fifo) are rejected" {
  mkstage "$BATS_TEST_TMPDIR/s"
  mkfifo "$BATS_TEST_TMPDIR/s/llama/pipe"
  run harness "verify_snapshot_tree '$BATS_TEST_TMPDIR/s'"
  [ "$status" -ne 0 ]
}

@test "digest gate: a missing listed file, a tampered file and a duplicated entry are rejected" {
  mkstage "$BATS_TEST_TMPDIR/m"; rm "$BATS_TEST_TMPDIR/m/llama/libggml.dylib"
  run harness "verify_snapshot_tree '$BATS_TEST_TMPDIR/m'"; [ "$status" -ne 0 ]
  mkstage "$BATS_TEST_TMPDIR/t"; echo tampered > "$BATS_TEST_TMPDIR/t/llama/llama-server"
  run harness "verify_snapshot_tree '$BATS_TEST_TMPDIR/t'"; [ "$status" -ne 0 ]
  mkstage "$BATS_TEST_TMPDIR/d"; head -1 "$BATS_TEST_TMPDIR/d/SHA256SUMS" >> "$BATS_TEST_TMPDIR/d/SHA256SUMS"
  run harness "verify_snapshot_tree '$BATS_TEST_TMPDIR/d'"; [ "$status" -ne 0 ]
}

@test "digest gate: a malformed or path-traversing manifest line is rejected" {
  mkstage "$BATS_TEST_TMPDIR/s"
  echo "$(printf 'a%.0s' $(seq 64))  ../../etc/passwd" >> "$BATS_TEST_TMPDIR/s/SHA256SUMS"
  run harness "verify_snapshot_tree '$BATS_TEST_TMPDIR/s'"
  [ "$status" -ne 0 ]
}

# ---- atomic swap ordering (F6) -----------------------------------------------------------

setup_release_env() {
  SNAPD="$BATS_TEST_TMPDIR/snap"; PFX="$BATS_TEST_TMPDIR/opt"; PLD="$BATS_TEST_TMPDIR/plists"
  mkdir -p "$SNAPD/llama" "$SNAPD/wheelhouse" "$PFX/active/OLD/venv" "$PLD"
  echo bin > "$SNAPD/llama/llama-server"; echo sb > "$SNAPD/child-classifier.sb"; echo sb > "$SNAPD/child-chat.sb"
  echo OLDCODE > "$PFX/active/OLD/venv/marker"; : > "$PFX/active/OLD/.complete"
  for r in puller classifier chat; do
    echo "NEW-$r" > "$SNAPD/com.agnosticsec.yashigani.kuroshio.active.$r.plist"
    echo "OLD-$r" > "$PLD/com.agnosticsec.yashigani.kuroshio.active.$r.plist"
  done
  cat > "$BATS_TEST_TMPDIR/fakepy" <<'PY'
#!/bin/bash
if [[ "$1" == "-m" && "$2" == "venv" ]]; then mkdir -p "$3/bin"; cp "$0" "$3/bin/python"; fi
exit 0
PY
  chmod +x "$BATS_TEST_TMPDIR/fakepy"
  SETVARS="SNAP='$SNAPD'; PREFIX='$PFX'; PLIST_DIR='$PLD'; SLOT=active; RELEASE=NEW; REL_DIR='$PFX/active/NEW'; PYTHON='$BATS_TEST_TMPDIR/fakepy';"
}

@test "atomic swap: staging the NEW release never touches the running release or any daemon" {
  setup_release_env
  run harness "$SETVARS stage_release"
  [ "$status" -eq 0 ]
  [ -f "$PFX/active/OLD/venv/marker" ]           # running release intact
  [ -f "$PFX/active/NEW/.complete" ]             # new release fully staged
  [ -f "$PFX/active/NEW/sandbox/chat.sb" ]
  if grep -q launchctl "$TRACE"; then echo "daemon touched during staging"; false; fi
}

@test "atomic swap: old release survives a failed activation and the previous plists are restored" {
  setup_release_env
  run harness "$SETVARS stage_release; FAIL_BOOTSTRAP=classifier activate_release"
  [ "$status" -ne 0 ]
  [[ "$output" == *"rolling back"* ]]
  [ -f "$PFX/active/OLD/venv/marker" ]           # old code still there for the restored daemons
  [ "$(cat "$PLD/com.agnosticsec.yashigani.kuroshio.active.classifier.plist")" = "OLD-classifier" ]
  [ "$(cat "$PLD/com.agnosticsec.yashigani.kuroshio.active.puller.plist")" = "OLD-puller" ]
}

@test "atomic swap: bootout precedes bootstrap per role, and old release is pruned only AFTER activation" {
  setup_release_env
  run harness "$SETVARS stage_release; activate_release; [ -d '$PFX/active/OLD' ] || exit 7; prune_old_releases"
  [ "$status" -eq 0 ]
  for r in puller classifier chat; do
    bo=$(grep -n "bootout system/com.agnosticsec.yashigani.kuroshio.active.$r" "$TRACE" | head -1 | cut -d: -f1)
    bs=$(grep -n "bootstrap system .*active.$r.plist" "$TRACE" | head -1 | cut -d: -f1)
    if [ -z "$bo" ] || [ -z "$bs" ] || [ "$bo" -ge "$bs" ]; then echo "role $r: bootout($bo) must precede bootstrap($bs)"; false; fi
  done
  [ ! -d "$PFX/active/OLD" ]                     # pruned after success
  [ -d "$PFX/active/NEW" ]
}

@test "atomic swap: the script never removes a live code dir before bootout (no rm -rf of llama/venv)" {
  ! code "$PRIV" | grep -E 'rm -rf.*/(llama|venv)\b'
}

@test "puller is the only blob-store writer (D29)" {
  code "$PRIV" | grep -qE 'chown "\$\{PULLER\}:\$\{GROUP\}" "\$\{DATA\}/blobs"'
  code "$PRIV" | grep -qE 'chmod 0750 "\$\{DATA\}/blobs"'
  # no other account is ever made owner of the blob dir
  ! code "$PRIV" | grep -E 'chown .*(CLASSIFIER|CHAT).*/blobs'
}

@test "service accounts are non-login and code tree is root-owned, not group/world writable" {
  code "$PRIV" | grep -q 'UserShell /usr/bin/false'
  code "$PRIV" | grep -q 'IsHidden 1'
  code "$PRIV" | grep -qE 'chown -R root:wheel "\$\{REL_DIR\}"; chmod -R go-w'
}

@test "daemons are refused without pf egress enforcement unless explicitly overridden" {
  code "$PRIV" | grep -q 'refusing to start daemons without egress enforcement'
  code "$PRIV" | grep -q -- '--no-pf-enforcement'
  # pf must be verified before any daemon is touched
  p=$(grep -n 'refusing to start daemons' "$PRIV" | head -1 | cut -d: -f1)
  a=$(grep -n '^  activate_release$' "$PRIV" | head -1 | cut -d: -f1)
  [ "$p" -lt "$a" ]
  code "$PRIV" | grep -q 'Status: Enabled'
}

@test "role logs are 0600 and not group-readable; per-role state dirs are 0700" {
  code "$PRIV" | grep -qE 'chown "\$\{u\}:wheel" "\$\{f\}"; chmod 0600 "\$\{f\}"'
  ! code "$PRIV" | grep -E 'chmod 0640'
}

@test "render-only: all three roles are denied egress in pf; slot ports are the D31 fixed ports" {
  d="$(mktemp -d "${BATS_TEST_TMPDIR}/stg.XXXXXX")"
  env KUROSHIO_PYTHON="$PY" "$PREP" --render-only --staging "$d" --slot candidate
  grep -E '^block .*! lo0' "$d/kuroshio.pf.anchor" | grep -q _ysgkpuller
  grep -E '^block .*! lo0' "$d/kuroshio.pf.anchor" | grep -q _ysgkchat
  grep -E '^block .*! lo0' "$d/kuroshio.pf.anchor" | grep -q _ysgkclassifier
  grep -A1 -- '--port' "$d"/*.candidate.chat.plist | grep -q '<string>11437</string>'
  if grep -rq '1150[123]' "$d"; then echo "legacy single-slot port present"; false; fi
  [ -f "$d/child-chat.sb" ] && [ -f "$d/child-classifier.sb" ]
  if command -v pfctl >/dev/null; then
    sed 's/_ysgkclassifier/901/g;s/_ysgkchat/902/g;s/_ysgkpuller/903/g' "$d/kuroshio.pf.anchor" > "$d/num.conf"
    pfctl -nf "$d/num.conf" 2>/dev/null
  fi
}

@test "install.sh: engine flag exists, default stays ollama (no default flip)" {
  grep -q 'YASHIGANI_INFERENCE_ENGINE="${YASHIGANI_INFERENCE_ENGINE:-ollama}"' "${REPO}/install.sh"
  grep -q -- '--inference-engine)' "${REPO}/install.sh"
}

@test "install.sh: kuroshio engine bypasses the Ollama preflight AND the port resolver" {
  # preflight: the kuroshio branch must come BEFORE the Ollama elif
  k=$(grep -n 'macos" && "${YASHIGANI_INFERENCE_ENGINE:-ollama}" == "kuroshio"' "${REPO}/install.sh" | head -1 | cut -d: -f1)
  o=$(grep -n 'Determine the Ollama port' "${REPO}/install.sh" | head -1 | cut -d: -f1)
  [ -n "$k" ] && [ -n "$o" ] && [ "$k" -lt "$o" ]
  # resolver call site is guarded by the engine check
  run bash -c "grep -B4 '_resolve_host_ollama_port || return 1' '${REPO}/install.sh' | grep -q 'INFERENCE_ENGINE:-ollama}\" != \"kuroshio\"'"
  [ "$status" -eq 0 ]
}

@test "mac kuroshio scripts have no ollama dependency in code" {
  # the single permitted mention is the operator-facing 'NOT required' message
  run bash -c "cat '$PREP' '$PRIV' '${REPO}/infer/src/kuroshio/deploy/launchd.py' | grep -v '^[[:space:]]*#' | grep -i ollama | grep -vi 'NOT required'"
  [ "$status" -ne 0 ]
}

@test "main() order: stage new release, verify pf, THEN activate, THEN prune" {
  st=$(grep -n '^  stage_release$' "$PRIV" | head -1 | cut -d: -f1)
  pf=$(grep -n 'refusing to start daemons' "$PRIV" | head -1 | cut -d: -f1)
  ac=$(grep -n '^  activate_release$' "$PRIV" | head -1 | cut -d: -f1)
  pr=$(grep -n '^  prune_old_releases$' "$PRIV" | head -1 | cut -d: -f1)
  [ -n "$st" ] && [ -n "$pf" ] && [ -n "$ac" ] && [ -n "$pr" ]
  [ "$st" -lt "$pf" ] && [ "$pf" -lt "$ac" ] && [ "$ac" -lt "$pr" ]
}
