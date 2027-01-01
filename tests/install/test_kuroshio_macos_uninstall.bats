#!/usr/bin/env bats
# YSG-RISK-335 — uninstall-kuroshio-macos.sh: fingerprint guard, dry-run,
# idempotency, --keep-data. Each case runs the script's functions in a fresh
# bash that SOURCES it and then overlays stubs (dscl/launchctl/pfctl/rm/rmdir
# as shell functions) and sandbox paths. Nothing touches the real system.

setup() {
  REPO="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  UN="${REPO}/infer/deploy/macos/uninstall-kuroshio-macos.sh"
  FIX="${BATS_TEST_TMPDIR}/fix"; ROOT="${BATS_TEST_TMPDIR}/root"
  TRACE="${BATS_TEST_TMPDIR}/trace"; : > "$TRACE"
  mkdir -p "${FIX}/Users" "${FIX}/Groups" "${ROOT}"
  PREFIX="${ROOT}/opt/kuroshio"; DATA="${ROOT}/var/db/kuroshio"; LOGDIR="${ROOT}/var/log/ysg"
  PLIST_DIR="${ROOT}/LaunchDaemons"; PF_ANCHOR_FILE="${ROOT}/pf.anchor"
  mkdir -p "$PLIST_DIR"
  LP=com.agnosticsec.yashigani.kuroshio
  T_DRY=0; T_KEEP=0
  STUBS="${BATS_TEST_TMPDIR}/stubs.sh"
  cat > "$STUBS" <<'STUB'
# shellcheck shell=bash
set +eu
PREFIX="$T_PREFIX"; DATA="$T_DATA"; LOGDIR="$T_LOGDIR"
PLIST_DIR="$T_PLIST_DIR"; PF_ANCHOR_FILE="$T_PF"
DRY_RUN="$T_DRY"; KEEP_DATA="$T_KEEP"
dscl() {
  case "$2" in
    -read)
      rec="${T_FIX}${3}"; attr="${4:-}"
      [[ -d "$rec" ]] || return 56
      [[ -z "$attr" ]] && return 0
      [[ -f "$rec/$attr" ]] || return 0
      printf '%s: %s\n' "$attr" "$(cat "$rec/$attr")" ;;
    *) tr_ dscl "$@" ;;
  esac
}
# The script sets IFS to newline/tab; join trace words with spaces.
tr_() { local IFS=' '; echo "$*" >> "$T_TRACE"; }
launchctl() { tr_ launchctl "$@"; }
pfctl() { tr_ pfctl "$@"; }
rm() { tr_ rm "$@"; command rm "$@"; }
rmdir() { tr_ rmdir "$@"; command rmdir "$@"; }
STUB
}

# runq FUNC [ARGS] — run a script function in a clean child bash.
runq() {
  status=0
  output="$(T_FIX="$FIX" T_TRACE="$TRACE" T_PREFIX="$PREFIX" T_DATA="$DATA" T_LOGDIR="$LOGDIR" \
    T_PLIST_DIR="$PLIST_DIR" T_PF="$PF_ANCHOR_FILE" T_DRY="$T_DRY" T_KEEP="$T_KEEP" \
    bash -c 'source "$1"; source "$2"; shift 2; "$@"' _ "$UN" "$STUBS" "$@" 2>&1)" || status=$?
}

mkuser() { # name [attr=value ...]  (defaults = a genuine Kuroshio account)
  local n="$1"; shift
  mkdir -p "${FIX}/Users/$n"
  printf '1' > "${FIX}/Users/$n/IsHidden"
  printf '/usr/bin/false' > "${FIX}/Users/$n/UserShell"
  printf '/var/empty' > "${FIX}/Users/$n/NFSHomeDirectory"
  printf '%s' "$((300 + RANDOM % 100))" > "${FIX}/Users/$n/UniqueID"
  printf 'Yashigani Kuroshio %s' "$n" > "${FIX}/Users/$n/RealName"
  local kv; for kv in "$@"; do printf '%s' "${kv#*=}" > "${FIX}/Users/$n/${kv%%=*}"; done
}
mkgroup() {
  mkdir -p "${FIX}/Groups/_ysgkuroshio"
  printf '350' > "${FIX}/Groups/_ysgkuroshio/PrimaryGroupID"
  printf 'Yashigani Kuroshio services' > "${FIX}/Groups/_ysgkuroshio/RealName"
}
mkinstall() {
  mkuser _ysgkclassifier; mkuser _ysgkchat; mkuser _ysgkpuller; mkgroup
  mkdir -p "$PREFIX/active/r1" "$DATA/blobs" "$DATA/state/active/puller" "$LOGDIR"
  echo b > "$DATA/blobs/model.gguf"
  : > "$PLIST_DIR/${LP}.active.chat.plist"; : > "$PF_ANCHOR_FILE"
  : > "$LOGDIR/active-chat.log"
}
reset_fixture() { command rm -rf "${FIX}/Users" "${FIX}/Groups"; mkdir -p "${FIX}/Users" "${FIX}/Groups"; : > "$TRACE"; }
mutations() { grep -cE '^(launchctl|pfctl|rm|rmdir|dscl) ' "$TRACE" || true; }

@test "script passes bash -n and -h prints usage" {
  bash -n "$UN"
  run bash "$UN" -h
  [ "$status" -eq 0 ]
  [[ "$output" == *"--keep-data"* && "$output" == *"--dry-run"* ]]
}

@test "GUARD: same-named account with a different fingerprint is refused, nothing touched" {
  local bad
  for bad in "IsHidden=0" "UserShell=/bin/zsh" "NFSHomeDirectory=/Users/x" \
             "UniqueID=501" "UniqueID=400" "UniqueID=29" "RealName=Some Human"; do
    reset_fixture; mkinstall; mkuser _ysgkchat "$bad"
    runq teardown
    [ "$status" -ne 0 ]
    [[ "$output" == *"NOT a Kuroshio service account"* ]]
    [ "$(mutations)" -eq 0 ]           # preflight aborts before ANY bootout/rm/dscl
    [ -e "$DATA/blobs/model.gguf" ]
    [ -e "$PREFIX/active/r1" ]
  done
}

@test "GUARD: delete_user refuses directly; a non-Kuroshio name is never deleted" {
  mkuser _ysgkpuller UserShell=/bin/bash
  runq delete_user _ysgkpuller
  [ "$status" -ne 0 ]
  mkuser alice
  runq user_fingerprint_ok alice
  [ "$status" -ne 0 ]
  runq delete_user alice   # not in the allowlist: fails before dscl -delete
  [ "$status" -ne 0 ]
  ! grep -q 'dscl' "$TRACE"
}

@test "GUARD: group with wrong gid or RealName is refused" {
  mkinstall; printf '20' > "${FIX}/Groups/_ysgkuroshio/PrimaryGroupID"
  runq teardown; [ "$status" -ne 0 ]; [ "$(mutations)" -eq 0 ]
  mkgroup; printf 'staff stuff' > "${FIX}/Groups/_ysgkuroshio/RealName"
  runq teardown; [ "$status" -ne 0 ]; [ "$(mutations)" -eq 0 ]
}

@test "full uninstall removes daemons, plists, pf, accounts, group, dirs incl. blobs" {
  mkinstall
  runq teardown
  [ "$status" -eq 0 ]
  grep -q "^pfctl -a com.agnosticsec.yashigani/kuroshio -F all" "$TRACE"
  [ "$(grep -c '^dscl . -delete /Users/_ysgk' "$TRACE")" -eq 3 ]
  grep -q '^dscl . -delete /Groups/_ysgkuroshio' "$TRACE"
  [ ! -e "$PLIST_DIR/${LP}.active.chat.plist" ]
  [ ! -e "$PF_ANCHOR_FILE" ]; [ ! -e "$PREFIX" ]; [ ! -e "$DATA" ]
  [ ! -e "$LOGDIR/active-chat.log" ]
  [[ "$output" == *"mode: FULL removal"* ]]
}

@test "--dry-run executes no mutating command and touches nothing" {
  mkinstall; T_DRY=1
  runq teardown
  [ "$status" -eq 0 ]
  [ "$(mutations)" -eq 0 ]
  [[ "$output" == *"DRY-RUN: launchctl bootout system/"* ]]
  [[ "$output" == *"DRY-RUN: dscl . -delete /Users/_ysgkpuller"* ]]
  [[ "$output" == *"DRY-RUN: rm -rf"* ]]
  [ -e "$DATA/blobs/model.gguf" ]; [ -e "$PREFIX/active/r1" ]; [ -e "$PF_ANCHOR_FILE" ]
  [ -e "$PLIST_DIR/${LP}.active.chat.plist" ]
  [ -e "$LOGDIR/active-chat.log" ]
}

@test "idempotent: nothing installed is success, twice" {
  runq teardown; [ "$status" -eq 0 ]
  runq teardown; [ "$status" -eq 0 ]
  ! grep -q '^dscl' "$TRACE"
  ! grep -q '^rm -rf' "$TRACE"
}

@test "idempotent: second run after a full uninstall is a clean no-op" {
  mkinstall; runq teardown; [ "$status" -eq 0 ]
  reset_fixture   # accounts now gone, as after the real dscl -delete
  runq teardown; [ "$status" -eq 0 ]
  ! grep -q '^dscl' "$TRACE"
}

@test "--keep-data spares blobs and only blobs; everything else is removed" {
  mkinstall; T_KEEP=1
  runq teardown
  [ "$status" -eq 0 ]
  [ -e "$DATA/blobs/model.gguf" ]
  [ ! -e "$DATA/state" ]; [ ! -e "$PREFIX" ]; [ ! -e "$PF_ANCHOR_FILE" ]
  [ ! -e "$LOGDIR/active-chat.log" ]
  [ "$(grep -c '^dscl . -delete /Users/_ysgk' "$TRACE")" -eq 3 ]
  ! grep -qE "^rm -rf -- ${DATA}\$" "$TRACE"
  [[ "$output" == *"mode: KEEP-DATA"* ]]
}

@test "unknown argument is rejected" {
  run bash "$UN" --bogus
  [ "$status" -ne 0 ]
}
