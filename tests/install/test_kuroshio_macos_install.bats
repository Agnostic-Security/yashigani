#!/usr/bin/env bats
# YSG-RISK-325 — Mac host-native Kuroshio install: no Ollama requirement,
# no silent sudo, privileged step gated, D29 invariants in the root script.

setup() {
  REPO="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  MAC="${REPO}/infer/deploy/macos"
  PREP="${MAC}/install-kuroshio-macos.sh"
  PRIV="${MAC}/privileged-setup.sh"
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

@test "privileged script requires a pinned manifest digest and verifies the root-owned snapshot" {
  code "$PRIV" | grep -q 'manifest-sha256 must be the 64-hex'
  code "$PRIV" | grep -q 'staging was altered'
  # snapshot first, verify second, install after
  a=$(grep -n 'cp -R "${STAGING_IN}' "$PRIV" | head -1 | cut -d: -f1)
  b=$(grep -n 'staging was altered' "$PRIV" | head -1 | cut -d: -f1)
  c=$(grep -n '^  launchctl bootstrap system' "$PRIV" | head -1 | cut -d: -f1)
  [ "$a" -lt "$b" ]
  [ "$b" -lt "$c" ]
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
  code "$PRIV" | grep -qE 'chown -R root:wheel "\$\{PREFIX\}"; chmod -R go-w'
}

@test "daemons are refused without pf egress enforcement unless explicitly overridden" {
  code "$PRIV" | grep -q 'refusing to start daemons without egress enforcement'
  code "$PRIV" | grep -q -- '--no-pf-enforcement'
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
