#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
#
# Kuroshio macOS host-native install — the ONE PRIVILEGED STEP (YSG-RISK-325 / D29).
# Run by a macOS administrator via sudo, after install-kuroshio-macos.sh.
#
#   sudo privileged-setup.sh --staging DIR --manifest-sha256 HEX [--no-pf-enforcement]
#
# Does, idempotently:
#   1. snapshot staging into a root-owned dir, verify it against the digest the
#      operator pinned (TOCTOU: the user-writable staging dir is never trusted
#      after the check);
#   2. create group _ysgkuroshio and the three non-login service accounts;
#   3. stage the engine + llama-server into a NEW root-owned release dir
#      (<prefix>/<slot>/<release>) — the running release is never touched;
#   4. blob store owned by the PULLER account only (0750, group-readable);
#   5. load the pf egress anchor (ALL three roles default-deny; D16) and REFUSE
#      to change any daemon unless pf is enabled and references it
#      (override: --no-pf-enforcement);
#   6. only then swap: bootout -> install plist -> bootstrap per role, with
#      rollback to the previous plists on failure; prune old releases last.
#
# The snapshot gate is EXACT: the staged tree must contain only regular files and
# directories (no symlinks/specials) and exactly the files in SHA256SUMS — an
# unlisted wheel or a symlinked dylib is refused, not merely "not hashed".
# Sourcing this file (for tests) defines the functions and runs nothing.
set -euo pipefail
IFS=$'\n\t'
PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

log() { printf '    --> %s\n' "$*"; }
die() { printf '!!  FATAL: %s\n' "$*" >&2; exit 1; }

PREFIX=/opt/yashigani/kuroshio
DATA=/var/db/yashigani/kuroshio
LOGDIR=/var/log/yashigani
GROUP=_ysgkuroshio
CLASSIFIER=_ysgkclassifier; CHAT=_ysgkchat; PULLER=_ysgkpuller
LABELPFX=com.agnosticsec.yashigani.kuroshio
PF_ANCHOR="com.agnosticsec.yashigani/kuroshio"
PLIST_DIR=/Library/LaunchDaemons
ROLES_ORDER=(puller classifier chat)
SNAP=""; SLOT=""; RELEASE=""; REL_DIR=""; PYTHON=""

# Fail-closed verification of the snapshot tree. Runs on the ROOT-OWNED COPY.
#   1. only regular files + directories (no symlink, fifo, socket, device);
#   2. no newline/CR in any name (the manifest is line-oriented);
#   3. the set of files present == the set of files listed in SHA256SUMS
#      (nothing extra, nothing missing, no duplicate entries);
#   4. every listed file hashes to its recorded digest.
verify_snapshot_tree() {
  local snap="$1" bad listed present
  [[ -f "${snap}/SHA256SUMS" && ! -L "${snap}/SHA256SUMS" ]] || die "SHA256SUMS missing from staging"
  bad="$(find "${snap}" ! -type f ! -type d -print | sed -n '1p')"
  [[ -z "${bad}" ]] || die "staging contains a symlink or special file: ${bad}"
  bad="$(find "${snap}" \( -name $'*\n*' -o -name $'*\r*' \) -print | sed -n '1p')"
  [[ -z "${bad}" ]] || die "staging contains a file name with a line break"
  if grep -qvE '^[0-9a-f]{64}  \./[^[:space:]].*$' "${snap}/SHA256SUMS"; then
    die "SHA256SUMS has a malformed line"
  fi
  listed="$(sed -E 's/^[0-9a-f]{64}  //' "${snap}/SHA256SUMS" | LC_ALL=C sort)"
  [[ -z "$(printf '%s\n' "${listed}" | uniq -d)" ]] || die "SHA256SUMS lists a file twice"
  present="$(cd "${snap}" && find . -type f ! -path ./SHA256SUMS -print | LC_ALL=C sort)"
  if [[ "${listed}" != "${present}" ]]; then
    printf '%s\n' "--- file-set difference (manifest vs staged):" >&2
    diff <(printf '%s\n' "${listed}") <(printf '%s\n' "${present}") >&2 || true
    die "staged file set differs from SHA256SUMS (unlisted or missing files)"
  fi
  (cd "${snap}" && shasum -a 256 -c SHA256SUMS >/dev/null) || die "staged file digest mismatch"
}

# Build the NEW release dir. Never touches any other release, so the running
# daemons keep their binary + venv until activate_release swaps them.
stage_release() {
  [[ -n "${REL_DIR}" && "${REL_DIR}" == "${PREFIX}/${SLOT}/${RELEASE}" ]] || die "bad release dir"
  if [[ -e "${REL_DIR}/.complete" ]]; then log "release ${RELEASE} already staged"; return 0; fi
  # No .complete marker => this id was never activated (activation requires it).
  rm -rf -- "${REL_DIR:?}"
  mkdir -p "${PREFIX}/${SLOT}"
  mkdir "${REL_DIR}"
  cp -RP "${SNAP}/llama" "${REL_DIR}/llama"
  mkdir "${REL_DIR}/sandbox"
  local r
  for r in classifier chat; do
    cp -P "${SNAP}/child-${r}.sb" "${REL_DIR}/sandbox/${r}.sb"
  done
  "${PYTHON}" -m venv "${REL_DIR}/venv"
  "${REL_DIR}/venv/bin/python" -m pip install --quiet --no-index --only-binary=:all: \
    --find-links "${SNAP}/wheelhouse" kuroshio
  chown -R root:wheel "${REL_DIR}"; chmod -R go-w "${REL_DIR}"
  : > "${REL_DIR}/.complete"; chown root:wheel "${REL_DIR}/.complete"; chmod 0644 "${REL_DIR}/.complete"
}

install_plist() { install -m 0644 -o root -g wheel "$1" "$2"; }

# Restore the previous plists (or remove ours) for every role handled so far.
rollback_roles() {
  local r dst prev
  for r in "$@"; do
    dst="${PLIST_DIR}/${LABELPFX}.${SLOT}.${r}.plist"
    prev="${SNAP}/prev-${r}.plist"
    launchctl bootout "system/${LABELPFX}.${SLOT}.${r}" 2>/dev/null || true
    if [[ -f "${prev}" ]]; then
      install_plist "${prev}" "${dst}"
      launchctl bootstrap system "${dst}" || printf '!!  rollback bootstrap of %s failed\n' "${r}" >&2
    else
      rm -f -- "${dst}"
    fi
  done
}

# bootout -> install plist -> bootstrap, per role. Lint everything BEFORE the
# first bootout so a bad plist cannot leave the slot half-swapped.
activate_release() {
  local r src dst
  local -a done_roles=()
  for r in "${ROLES_ORDER[@]}"; do
    plutil -lint "${SNAP}/${LABELPFX}.${SLOT}.${r}.plist" >/dev/null || die "invalid plist for ${r}"
  done
  for r in "${ROLES_ORDER[@]}"; do
    src="${SNAP}/${LABELPFX}.${SLOT}.${r}.plist"
    dst="${PLIST_DIR}/${LABELPFX}.${SLOT}.${r}.plist"
    [[ ! -f "${dst}" ]] || cp -P "${dst}" "${SNAP}/prev-${r}.plist"
    done_roles+=("${r}")
    launchctl bootout "system/${LABELPFX}.${SLOT}.${r}" 2>/dev/null || true
    if ! { install_plist "${src}" "${dst}" && launchctl bootstrap system "${dst}"; }; then
      printf '!!  activation of %s failed; rolling back this slot\n' "${r}" >&2
      rollback_roles "${done_roles[@]}"
      die "activation failed for ${r}; previous release restored where one existed"
    fi
    log "bootstrapped ${LABELPFX}.${SLOT}.${r}"
  done
}

# Only after every role is up on the new release: drop the superseded releases.
prune_old_releases() {
  local d
  for d in "${PREFIX:?}/${SLOT:?}"/*; do
    [[ -d "${d}" && ! -L "${d}" && "${d}" != "${REL_DIR}" ]] || continue
    rm -rf -- "${d}"
    log "pruned superseded release ${d##*/}"
  done
}

next_id() {
  local id used
  for id in $(seq 300 399); do
    used="$(dscl . -search /Users UniqueID "${id}" 2>/dev/null || true)$(dscl . -search /Groups PrimaryGroupID "${id}" 2>/dev/null || true)"
    [[ -z "${used}" ]] || continue
    printf '%s' "${id}"; return 0
  done
  die "no free id in 300-399"
}

main() {
  [[ "$(id -u)" == "0" ]] || die "must run as root (via sudo)"
  [[ "$(uname -s)" == "Darwin" ]] || die "macOS only"

  local STAGING_IN="" WANT_SHA="" PF_ENFORCE=1
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --staging) STAGING_IN="${2:?}"; shift 2 ;;
      --manifest-sha256) WANT_SHA="${2:?}"; shift 2 ;;
      --no-pf-enforcement) PF_ENFORCE=0; shift ;;
      *) die "unknown argument: $1" ;;
    esac
  done
  [[ -d "${STAGING_IN}" ]] || die "--staging DIR required"
  [[ "${WANT_SHA}" =~ ^[0-9a-f]{64}$ ]] || die "--manifest-sha256 must be the 64-hex digest printed by the prepare step"

  # 1. root-owned snapshot, then verify the SNAPSHOT (never the user-writable dir).
  SNAP="$(mktemp -d /var/root/kuroshio-setup.XXXXXX)"
  trap 'rm -rf -- "${SNAP:?}"' EXIT
  cp -RP "${STAGING_IN}/." "${SNAP}/"
  chown -R root:wheel "${SNAP}"; chmod -R go-w "${SNAP}"
  local GOT_SHA
  GOT_SHA="$(shasum -a 256 "${SNAP}/SHA256SUMS" | awk '{print $1}')"
  [[ "${GOT_SHA}" == "${WANT_SHA}" ]] || die "SHA256SUMS digest ${GOT_SHA} != pinned ${WANT_SHA}; staging was altered"
  verify_snapshot_tree "${SNAP}"
  PYTHON="$(cat "${SNAP}/python.path")"
  case "${PYTHON}" in /Users/*) die "python under /Users is not executable by service accounts" ;; esac
  SLOT="$(tr -d '\n' < "${SNAP}/slot.name")"; RELEASE="$(tr -d '\n' < "${SNAP}/release.id")"
  [[ "${SLOT}" == "active" || "${SLOT}" == "candidate" ]] || die "bad slot ${SLOT}"
  [[ "${RELEASE}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "bad release id"
  REL_DIR="${PREFIX}/${SLOT}/${RELEASE}"

  # 2. accounts. Pick a free id in 300-399 shared by uid/gid space.
  local GID_N UID_N u
  if ! dscl . -read "/Groups/${GROUP}" >/dev/null 2>&1; then
    local NEW_GID; NEW_GID="$(next_id)"
    dscl . -create "/Groups/${GROUP}"
    dscl . -create "/Groups/${GROUP}" PrimaryGroupID "${NEW_GID}"
    dscl . -create "/Groups/${GROUP}" RealName "Yashigani Kuroshio services"
    log "created group ${GROUP} (${NEW_GID})"
  fi
  GID_N="$(dscl . -read "/Groups/${GROUP}" PrimaryGroupID | awk '{print $2}')"
  for u in "${CLASSIFIER}" "${CHAT}" "${PULLER}"; do
    if dscl . -read "/Users/${u}" >/dev/null 2>&1; then continue; fi
    UID_N="$(next_id)"
    dscl . -create "/Users/${u}"
    dscl . -create "/Users/${u}" UniqueID "${UID_N}"
    dscl . -create "/Users/${u}" PrimaryGroupID "${GID_N}"
    dscl . -create "/Users/${u}" UserShell /usr/bin/false
    dscl . -create "/Users/${u}" NFSHomeDirectory /var/empty
    dscl . -create "/Users/${u}" RealName "Yashigani Kuroshio ${u}"
    dscl . -create "/Users/${u}" Password '*'
    dscl . -create "/Users/${u}" IsHidden 1
    log "created service account ${u} (${UID_N})"
  done

  # 3. root-owned code in a NEW release dir; running daemons are untouched.
  mkdir -p "${PREFIX}"; chown root:wheel "${PREFIX}"; chmod 0755 "${PREFIX}"
  stage_release
  chown root:wheel "${PREFIX}/${SLOT}"; chmod 0755 "${PREFIX}/${SLOT}"

  # 4. data. Only the puller account can write blobs. State + logs are per slot, per role.
  mkdir -p "${DATA}/blobs" "${DATA}/state/${SLOT}" "${LOGDIR}"
  chown root:wheel "${DATA}" "${DATA}/state" "${DATA}/state/${SLOT}" "${LOGDIR}"
  chmod 0755 "${DATA}" "${LOGDIR}"; chmod 0711 "${DATA}/state" "${DATA}/state/${SLOT}"
  chown "${PULLER}:${GROUP}" "${DATA}/blobs"; chmod 0750 "${DATA}/blobs"
  local pair r f
  for pair in "classifier:${CLASSIFIER}" "chat:${CHAT}" "puller:${PULLER}"; do
    r="${pair%%:*}"; u="${pair##*:}"
    mkdir -p "${DATA}/state/${SLOT}/${r}/tmp"
    chown "${u}:${GROUP}" "${DATA}/state/${SLOT}/${r}" "${DATA}/state/${SLOT}/${r}/tmp"
    chmod 0700 "${DATA}/state/${SLOT}/${r}" "${DATA}/state/${SLOT}/${r}/tmp"
    for f in "${LOGDIR}/${SLOT}-${r}.log" "${LOGDIR}/${SLOT}-${r}.err.log"; do
      : > "${f}"; chown "${u}:wheel" "${f}"; chmod 0600 "${f}"   # not group-readable across roles
    done
  done

  # 5. egress anchor — loaded and verified BEFORE any daemon is touched.
  install -m 0644 -o root -g wheel "${SNAP}/kuroshio.pf.anchor" /etc/pf.anchors/com.agnosticsec.yashigani.kuroshio
  pfctl -a "${PF_ANCHOR}" -f /etc/pf.anchors/com.agnosticsec.yashigani.kuroshio 2>/dev/null \
    || die "could not load pf anchor"
  local PF_RULES PF_INFO pf_ok=1
  PF_RULES="$(pfctl -sr 2>/dev/null || true)"; PF_INFO="$(pfctl -si 2>/dev/null || true)"
  grep -q 'anchor "com.agnosticsec.yashigani' <<<"${PF_RULES}" || pf_ok=0
  grep -q 'Status: Enabled' <<<"${PF_INFO}" || pf_ok=0
  if [[ "${pf_ok}" != "1" ]]; then
    printf '!!  pf is not enabled, or does not reference the Kuroshio anchor: the egress block is INACTIVE.\n' >&2
    printf '    Add to /etc/pf.conf, then run: pfctl -f /etc/pf.conf -e\n' >&2
    printf '        anchor "com.agnosticsec.yashigani/*"\n' >&2
    printf '        load anchor "com.agnosticsec.yashigani/kuroshio" from "/etc/pf.anchors/com.agnosticsec.yashigani.kuroshio"\n' >&2
    if [[ "${PF_ENFORCE}" == "1" ]]; then
      die "refusing to start daemons without egress enforcement (re-run with --no-pf-enforcement to accept the risk)"
    fi
    printf '!!  --no-pf-enforcement given: continuing WITHOUT network egress enforcement.\n' >&2
  fi

  # 6. swap, then prune.
  activate_release
  prune_old_releases
  log "done"
}

# Sourced (tests): define functions only.
if [[ "${BASH_SOURCE[0]}" != "${0}" ]]; then return 0; fi
main "$@"
