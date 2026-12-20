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
#   3. install engine + llama-server root-owned (no service account can modify code);
#   4. blob store owned by the PULLER account only (0750, group-readable);
#   5. load the pf egress anchor (classifier/chat: loopback only) and REFUSE to
#      start the daemons unless pf references it (override: --no-pf-enforcement);
#   6. install plists root:wheel 0644 and `launchctl bootstrap system`.
set -euo pipefail
IFS=$'\n\t'
PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

log() { printf '    --> %s\n' "$*"; }
die() { printf '!!  FATAL: %s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" == "0" ]] || die "must run as root (via sudo)"
[[ "$(uname -s)" == "Darwin" ]] || die "macOS only"

STAGING_IN=""; WANT_SHA=""; PF_ENFORCE=1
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

PREFIX=/opt/yashigani/kuroshio
DATA=/var/db/yashigani/kuroshio
LOGDIR=/var/log/yashigani
GROUP=_ysgkuroshio
CLASSIFIER=_ysgkclassifier; CHAT=_ysgkchat; PULLER=_ysgkpuller
LABELPFX=com.agnosticsec.yashigani.kuroshio
PF_ANCHOR="com.agnosticsec.yashigani/kuroshio"

# 1. root-owned snapshot, then verify the SNAPSHOT.
SNAP="$(mktemp -d /var/root/kuroshio-setup.XXXXXX)"
trap 'rm -rf -- "${SNAP:?}"' EXIT
cp -R "${STAGING_IN}/." "${SNAP}/"
chown -R root:wheel "${SNAP}"; chmod -R go-w "${SNAP}"
GOT_SHA="$(shasum -a 256 "${SNAP}/SHA256SUMS" | awk '{print $1}')"
[[ "${GOT_SHA}" == "${WANT_SHA}" ]] || die "SHA256SUMS digest ${GOT_SHA} != pinned ${WANT_SHA}; staging was altered"
(cd "${SNAP}" && shasum -a 256 -c SHA256SUMS >/dev/null) || die "staged file digest mismatch"
PYTHON="$(cat "${SNAP}/python.path")"
case "${PYTHON}" in /Users/*) die "python under /Users is not executable by service accounts" ;; esac

# 2. accounts. Pick a free id in 300-399 shared by uid/gid space.
next_id() {
  local id used
  for id in $(seq 300 399); do
    used="$(dscl . -search /Users UniqueID "${id}" 2>/dev/null || true)$(dscl . -search /Groups PrimaryGroupID "${id}" 2>/dev/null || true)"
    [[ -z "${used}" ]] || continue
    printf '%s' "${id}"; return 0
  done
  die "no free id in 300-399"
}
if ! dscl . -read "/Groups/${GROUP}" >/dev/null 2>&1; then
  NEW_GID="$(next_id)"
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

# 3. root-owned code. Service accounts can read/execute, never modify.
mkdir -p "${PREFIX}"
[[ -d "${PREFIX}/llama" ]] && rm -rf -- "${PREFIX:?}/llama"
[[ -d "${PREFIX}/venv" ]] && rm -rf -- "${PREFIX:?}/venv"
cp -R "${SNAP}/llama" "${PREFIX}/llama"
"${PYTHON}" -m venv "${PREFIX}/venv"
"${PREFIX}/venv/bin/python" -m pip install --quiet --no-index --find-links "${SNAP}/wheelhouse" kuroshio
chown -R root:wheel "${PREFIX}"; chmod -R go-w "${PREFIX}"; chmod 0755 "${PREFIX}"

# 4. data. Only the puller account can write blobs.
mkdir -p "${DATA}/blobs" "${DATA}/state" "${LOGDIR}"
chown root:wheel "${DATA}" "${DATA}/state" "${LOGDIR}"; chmod 0755 "${DATA}" "${LOGDIR}"; chmod 0711 "${DATA}/state"
chown "${PULLER}:${GROUP}" "${DATA}/blobs"; chmod 0750 "${DATA}/blobs"
for pair in "classifier:${CLASSIFIER}" "chat:${CHAT}" "puller:${PULLER}"; do
  r="${pair%%:*}"; u="${pair##*:}"
  mkdir -p "${DATA}/state/${r}"; chown "${u}:${GROUP}" "${DATA}/state/${r}"; chmod 0700 "${DATA}/state/${r}"
  for f in "${LOGDIR}/${r}.log" "${LOGDIR}/${r}.err.log"; do
    : > "${f}"; chown "${u}:${GROUP}" "${f}"; chmod 0640 "${f}"
  done
done

# 5. egress anchor.
install -m 0644 -o root -g wheel "${SNAP}/kuroshio.pf.anchor" /etc/pf.anchors/com.agnosticsec.yashigani.kuroshio
pfctl -a "${PF_ANCHOR}" -f /etc/pf.anchors/com.agnosticsec.yashigani.kuroshio 2>/dev/null \
  || die "could not load pf anchor"
PF_RULES="$(pfctl -sr 2>/dev/null || true)"
if ! grep -q 'anchor "com.agnosticsec.yashigani' <<<"${PF_RULES}"; then
  printf '!!  pf does not reference the Kuroshio anchor, so the classifier/chat egress block is INACTIVE.\n' >&2
  printf '    Add to /etc/pf.conf, then run: pfctl -f /etc/pf.conf -e\n' >&2
  printf '        anchor "com.agnosticsec.yashigani/*"\n' >&2
  printf '        load anchor "com.agnosticsec.yashigani/kuroshio" from "/etc/pf.anchors/com.agnosticsec.yashigani.kuroshio"\n' >&2
  if [[ "${PF_ENFORCE}" == "1" ]]; then
    die "refusing to start daemons without egress enforcement (re-run with --no-pf-enforcement to accept the risk)"
  fi
  printf '!!  --no-pf-enforcement given: continuing WITHOUT network egress enforcement.\n' >&2
fi

# 6. daemons.
for r in puller classifier chat; do
  src="${SNAP}/${LABELPFX}.${r}.plist"
  dst="/Library/LaunchDaemons/${LABELPFX}.${r}.plist"
  plutil -lint "${src}" >/dev/null || die "invalid plist ${src}"
  launchctl bootout "system/${LABELPFX}.${r}" 2>/dev/null || true
  install -m 0644 -o root -g wheel "${src}" "${dst}"
  launchctl bootstrap system "${dst}"
  log "bootstrapped ${LABELPFX}.${r}"
done
log "done"
