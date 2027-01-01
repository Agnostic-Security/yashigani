#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
#
# Kuroshio macOS host-native UNINSTALL — the privileged counterpart of
# privileged-setup.sh (YSG-RISK-335). Reverses exactly what that script creates.
#
#   sudo uninstall-kuroshio-macos.sh [--keep-data] [--dry-run] [-h|--help]
#
#   --keep-data  preserve /var/db/yashigani/kuroshio/blobs (and ONLY that) for an
#                upgrade. Default = FULL removal including blobs.
#   --dry-run    print every action; execute nothing that mutates the system.
#   -h, --help   this text.
#
# Order: preflight fingerprint guard (all accounts, before ANY change) ->
#   bootout 6 daemons -> remove 6 plists -> flush pf anchor + remove anchor file
#   (/etc/pf.conf is NEVER edited; the lines to delete are printed) ->
#   delete 3 accounts + group -> remove dirs.
#
# SAFETY: an account/group is deleted only if its name AND its full fingerprint
# match what privileged-setup.sh creates. A same-named account with a different
# fingerprint aborts the whole act before anything is changed.
# Idempotent: anything already absent is success. Sourcing defines functions only.
set -euo pipefail
IFS=$'\n\t'
PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

log() { printf '    --> %s\n' "$*"; }
warn() { printf '!!  WARN: %s\n' "$*" >&2; }
die() { printf '!!  FATAL: %s\n' "$*" >&2; exit 1; }

PREFIX=/opt/yashigani/kuroshio
DATA=/var/db/yashigani/kuroshio
LOGDIR=/var/log/yashigani
GROUP=_ysgkuroshio
ACCOUNTS=(_ysgkclassifier _ysgkchat _ysgkpuller)
LABELPFX=com.agnosticsec.yashigani.kuroshio
PF_ANCHOR="com.agnosticsec.yashigani/kuroshio"
PF_ANCHOR_FILE=/etc/pf.anchors/com.agnosticsec.yashigani.kuroshio
PLIST_DIR=/Library/LaunchDaemons
SLOTS=(active candidate)
ROLES=(puller classifier chat)
DRY_RUN=0
KEEP_DATA=0

usage() { sed -n '4,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

# Every mutating command goes through act(). --dry-act prints and does nothing.
act() {
  if [[ "${DRY_RUN}" == "1" ]]; then
    printf 'DRY-RUN: %s\n' "$*"
    return 0
  fi
  "$@"
}

# Read one dscl attribute as a single trimmed line. Handles both
# "Attr: value" and "Attr:\n value" output. Empty output if absent.
dscl_attr() {
  local rec="$1" attr="$2" out
  out="$(dscl . -read "${rec}" "${attr}" 2>/dev/null)" || return 0
  out="${out#"${attr}":}"
  out="$(printf '%s' "${out}" | tr '\n' ' ')"
  out="${out#"${out%%[![:space:]]*}"}"; out="${out%"${out##*[![:space:]]}"}"
  printf '%s' "${out}"
}

in_range_300_399() { [[ "$1" =~ ^3[0-9][0-9]$ ]]; }

record_exists() { dscl . -read "$1" >/dev/null 2>&1; }

# Returns 0 only if the user is exactly a Kuroshio service account. Prints the
# first mismatch to stderr and returns 1 otherwise. Caller treats 1 as ABORT.
user_fingerprint_ok() {
  local name="$1" rec v ok=0 n
  for n in "${ACCOUNTS[@]}"; do [[ "${name}" == "${n}" ]] && ok=1; done
  [[ "${ok}" == "1" ]] || { printf 'name %s is not a Kuroshio account\n' "${name}" >&2; return 1; }
  rec="/Users/${name}"
  v="$(dscl_attr "${rec}" IsHidden)"; [[ "${v}" == "1" ]] || { printf '%s IsHidden=%q\n' "${name}" "${v}" >&2; return 1; }
  v="$(dscl_attr "${rec}" UserShell)"; [[ "${v}" == "/usr/bin/false" ]] || { printf '%s UserShell=%q\n' "${name}" "${v}" >&2; return 1; }
  v="$(dscl_attr "${rec}" NFSHomeDirectory)"; [[ "${v}" == "/var/empty" ]] || { printf '%s NFSHomeDirectory=%q\n' "${name}" "${v}" >&2; return 1; }
  v="$(dscl_attr "${rec}" UniqueID)"; in_range_300_399 "${v}" || { printf '%s UniqueID=%q\n' "${name}" "${v}" >&2; return 1; }
  v="$(dscl_attr "${rec}" RealName)"; [[ "${v}" == "Yashigani Kuroshio ${name}" ]] || { printf '%s RealName=%q\n' "${name}" "${v}" >&2; return 1; }
  return 0
}

group_fingerprint_ok() {
  local rec="/Groups/${GROUP}" v
  v="$(dscl_attr "${rec}" PrimaryGroupID)"; in_range_300_399 "${v}" || { printf '%s PrimaryGroupID=%q\n' "${GROUP}" "${v}" >&2; return 1; }
  v="$(dscl_attr "${rec}" RealName)"; [[ "${v}" == "Yashigani Kuroshio services" ]] || { printf '%s RealName=%q\n' "${GROUP}" "${v}" >&2; return 1; }
  return 0
}

# Verify every PRESENT account/group BEFORE any mutation. Any mismatch aborts.
preflight_fingerprints() {
  local u
  for u in "${ACCOUNTS[@]}"; do
    record_exists "/Users/${u}" || continue
    user_fingerprint_ok "${u}" \
      || die "account ${u} exists but is NOT a Kuroshio service account (fingerprint mismatch above); refusing to touch anything"
  done
  if record_exists "/Groups/${GROUP}"; then
    group_fingerprint_ok \
      || die "group ${GROUP} exists but is NOT the Kuroshio group (fingerprint mismatch above); refusing to touch anything"
  fi
}

stop_daemons() {
  local s r label
  for s in "${SLOTS[@]}"; do for r in "${ROLES[@]}"; do
    label="${LABELPFX}.${s}.${r}"
    act launchctl bootout "system/${label}" 2>/dev/null || true
    log "booted out ${label} (if loaded)"
  done; done
}

remove_plists() {
  local s r f
  for s in "${SLOTS[@]}"; do for r in "${ROLES[@]}"; do
    f="${PLIST_DIR}/${LABELPFX}.${s}.${r}.plist"
    if [[ -e "${f}" || -L "${f}" ]]; then act rm -f -- "${f}"; log "removed ${f}"; fi
  done; done
}

remove_pf() {
  act pfctl -a "${PF_ANCHOR}" -F all 2>/dev/null || true
  log "flushed pf anchor ${PF_ANCHOR}"
  if [[ -e "${PF_ANCHOR_FILE}" || -L "${PF_ANCHOR_FILE}" ]]; then
    act rm -f -- "${PF_ANCHOR_FILE}"; log "removed ${PF_ANCHOR_FILE}"
  fi
  warn "/etc/pf.conf is NOT edited. If you added them, delete these lines yourself, then run: pfctl -f /etc/pf.conf"
  printf '        anchor "com.agnosticsec.yashigani/*"\n' >&2
  printf '        load anchor "com.agnosticsec.yashigani/kuroshio" from "/etc/pf.anchors/com.agnosticsec.yashigani.kuroshio"\n' >&2
}

# Guard re-checked here too (defence in depth): delete_user refuses on mismatch.
delete_user() {
  local u="$1"
  record_exists "/Users/${u}" || { log "account ${u} absent"; return 0; }
  user_fingerprint_ok "${u}" || die "refusing to delete ${u}: fingerprint mismatch"
  act dscl . -delete "/Users/${u}"
  log "deleted account ${u}"
}

delete_group() {
  record_exists "/Groups/${GROUP}" || { log "group ${GROUP} absent"; return 0; }
  group_fingerprint_ok || die "refusing to delete ${GROUP}: fingerprint mismatch"
  act dscl . -delete "/Groups/${GROUP}"
  log "deleted group ${GROUP}"
}

# Remove a fixed, known path. Refuses symlinks and anything not the exact constant.
rm_tree() {
  local p="$1"
  [[ -n "${p}" && "${p}" != "/" ]] || die "refusing rm of empty/root path"
  if [[ -L "${p}" ]]; then warn "${p} is a symlink; not following, removing the link only"; act rm -f -- "${p}"; return 0; fi
  [[ -e "${p}" ]] || return 0
  act rm -rf -- "${p}"; log "removed ${p}"
}

remove_dirs() {
  local s r f
  rm_tree "${PREFIX}"
  if [[ "${KEEP_DATA}" == "1" ]]; then
    rm_tree "${DATA}/state"
    log "--keep-data: preserved ${DATA}/blobs"
    warn "blobs stay owned by the (now deleted) puller uid; a reinstall normally reuses the lowest free id in 300-399"
  else
    rm_tree "${DATA}"
  fi
  for s in "${SLOTS[@]}"; do for r in "${ROLES[@]}"; do
    for f in "${LOGDIR}/${s}-${r}.log" "${LOGDIR}/${s}-${r}.err.log"; do
      if [[ -e "${f}" || -L "${f}" ]]; then act rm -f -- "${f}"; log "removed ${f}"; fi
    done
  done; done
  # Empty parents only; rmdir never removes a non-empty dir.
  act rmdir "${LOGDIR}" 2>/dev/null || true
  act rmdir "$(dirname "${PREFIX}")" 2>/dev/null || true
  act rmdir "$(dirname "${DATA}")" 2>/dev/null || true
}

teardown() {
  local u
  if [[ "${KEEP_DATA}" == "1" ]]; then log "mode: KEEP-DATA (blobs preserved)"; else log "mode: FULL removal (including blobs)"; fi
  [[ "${DRY_RUN}" == "1" ]] && log "DRY-RUN: nothing will be changed"
  preflight_fingerprints
  stop_daemons
  remove_plists
  remove_pf
  for u in "${ACCOUNTS[@]}"; do delete_user "${u}"; done
  delete_group
  remove_dirs
  log "done"
}

main() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --keep-data) KEEP_DATA=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "unknown argument: $1" ;;
    esac
  done
  [[ "$(uname -s)" == "Darwin" ]] || die "macOS only"
  [[ "$(id -u)" == "0" || "${DRY_RUN}" == "1" ]] || die "must act as root (via sudo)"
  teardown
}

# Sourced (tests): define functions only.
if [[ "${BASH_SOURCE[0]}" != "${0}" ]]; then return 0; fi
main "$@"
