#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Agnostic Security Ltd
#
# Kuroshio macOS host-native install — UNPRIVILEGED PREPARE step (YSG-RISK-325).
#
# Replaces the Ollama requirement on the Mac path. This script never calls
# sudo and never needs root. It PREPARES everything into a user-owned staging
# dir and then hands off to one clearly-gated admin step:
#
#   staging/
#     wheelhouse/            kuroshio + deps as wheels (so the root step is offline)
#     llama/                 verified llama-server + dylibs (+ manifest)
#     *.plist, kuroshio.pf.anchor   rendered from kuroshio.deploy.launchd
#     privileged-setup.sh    the ONLY script that needs root
#     SHA256SUMS             digests of every staged file
#
# The admin step (account creation, root-owned install, pf anchor, launchctl
# bootstrap) is printed, never run from here. The operator confirms the
# SHA256SUMS digest printed below and passes it to privileged-setup.sh, so a
# staging dir tampered with after this script ran is refused.
#
# Usage:
#   install-kuroshio-macos.sh --llama-dir DIR [--staging DIR] [--python PATH] [--slot active|candidate]
#   install-kuroshio-macos.sh --render-only [--staging DIR]   # plists + pf anchor only
set -euo pipefail
IFS=$'\n\t'
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/homebrew/bin
umask 077

log() { printf '    --> %s\n' "$*"; }
die() { printf '!!  FATAL: %s\n' "$*" >&2; exit 1; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INFER_DIR="$(cd "${HERE}/../.." && pwd)"

STAGING="${HOME}/.yashigani/kuroshio-staging"
LLAMA_DIR=""
PYTHON="${KUROSHIO_PYTHON:-}"
RENDER_ONLY=0
SLOT="active"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --staging)     STAGING="${2:?--staging needs a dir}"; shift 2 ;;
    --llama-dir)   LLAMA_DIR="${2:?--llama-dir needs a dir}"; shift 2 ;;
    --python)      PYTHON="${2:?--python needs a path}"; shift 2 ;;
    --slot)        SLOT="${2:?--slot needs active|candidate}"; shift 2 ;;
    --render-only) RENDER_ONLY=1; shift ;;
    -h|--help)     sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ "${SLOT}" == "active" || "${SLOT}" == "candidate" ]] || die "--slot must be active or candidate (D30 blue/green)"
# A fresh release id per prepare run: the engine code lands in a NEW dir, so an
# update never overwrites the code the running daemons are executing.
RELEASE="$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 3)"

[[ "$(id -u)" != "0" ]] || die "run the prepare step as your normal user, not root"

# Service accounts execute from /opt/yashigani; the venv's python must be
# reachable by them, so it cannot live under a user home.
pick_python() {
  local c
  for c in "${PYTHON}" python3.13 python3.12 python3; do
    [[ -n "${c}" ]] || continue
    c="$(command -v "${c}" 2>/dev/null || true)"
    [[ -n "${c}" ]] || continue
    if "${c}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
      printf '%s' "${c}"; return 0
    fi
  done
  return 1
}

mkdir -p "${STAGING:?}"
chmod go= "${STAGING:?}"
STAGING="$(cd "${STAGING:?}" && pwd)"
[[ -n "${STAGING}" && "${STAGING}" != "/" ]] || die "bad staging dir"
for stale in "${STAGING:?}"/*.plist "${STAGING:?}/kuroshio.pf.anchor" "${STAGING:?}/SHA256SUMS" \
             "${STAGING:?}/privileged-setup.sh" "${STAGING:?}/python.path" \
             "${STAGING:?}"/child-*.sb "${STAGING:?}/slot.name" "${STAGING:?}/release.id"; do
  [[ -e "${stale}" ]] && rm -f -- "${stale}"
done

LLAMA_SHA=""
if [[ "${RENDER_ONLY}" == "0" ]]; then
  [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" ]] \
    || die "host-native Metal install requires macOS on Apple Silicon"
  [[ -n "${LLAMA_DIR}" ]] || die "--llama-dir is required (output dir of deploy/scripts/fetch-llama-server.sh)"
  [[ -f "${LLAMA_DIR}/llama-server" && -f "${LLAMA_DIR}/llama-server.manifest.json" ]] \
    || die "${LLAMA_DIR} lacks llama-server and llama-server.manifest.json"
  LLAMA_SHA="$(shasum -a 256 "${LLAMA_DIR}/llama-server" | awk '{print $1}')"
  PINNED="$(sed -n 's/.*"sha256_presign": "\([0-9a-f]\{64\}\)".*/\1/p' "${LLAMA_DIR}/llama-server.manifest.json" | head -1)"
  [[ -n "${PINNED}" ]] || die "manifest has no sha256_presign"
  [[ "${LLAMA_SHA}" == "${PINNED}" ]] \
    || die "llama-server digest ${LLAMA_SHA} != manifest ${PINNED}. Refusing (tampered, or already codesigned: re-fetch)."
  PYTHON="$(pick_python)" || die "need Python >= 3.12 (set --python)"
  case "${PYTHON}" in
    /Users/*) die "python ${PYTHON} is under a home dir; service accounts cannot execute it. Use a system/Homebrew python." ;;
  esac

  [[ -d "${STAGING}/llama" ]] && rm -rf -- "${STAGING:?}/llama"
  [[ -d "${STAGING}/wheelhouse" ]] && rm -rf -- "${STAGING:?}/wheelhouse"
  cp -R "${LLAMA_DIR}" "${STAGING}/llama"
  log "building wheelhouse with ${PYTHON}"
  "${PYTHON}" -m pip wheel --quiet --wheel-dir "${STAGING}/wheelhouse" "${INFER_DIR}"
  printf '%s\n' "${PYTHON}" > "${STAGING}/python.path"
fi

log "rendering launchd plists + pf anchor from role_env (single source)"
RENDER_PY="${PYTHON:-python3}"
RENDER_ARGS=(--out "${STAGING}" --slot "${SLOT}" --release "${RELEASE}")
[[ -n "${LLAMA_SHA}" ]] && RENDER_ARGS+=(--llama-sha256 "${LLAMA_SHA}")
PYTHONPATH="${INFER_DIR}/src" "${RENDER_PY}" -m kuroshio.deploy.launchd "${RENDER_ARGS[@]}"

if [[ "${RENDER_ONLY}" == "1" ]]; then
  log "render-only: staged ${STAGING}"
  exit 0
fi

install -m 0755 "${HERE}/privileged-setup.sh" "${STAGING}/privileged-setup.sh"
# The root step refuses anything that is not a regular file; fail here, early,
# with the offending path rather than at the sudo step.
BAD_LINK="$(find "${STAGING}" ! -type f ! -type d -print | sed -n '1p')"
[[ -z "${BAD_LINK}" ]] || die "staging contains a symlink or special file: ${BAD_LINK}"
SUMS_TMP="$(mktemp "${STAGING}/.sums.XXXXXX")"
(cd "${STAGING}" && find . -type f ! -name SHA256SUMS ! -name '.sums.*' -print0 | sort -z | xargs -0 shasum -a 256) > "${SUMS_TMP}"
mv -f "${SUMS_TMP}" "${STAGING}/SHA256SUMS"
MANIFEST_SHA="$(shasum -a 256 "${STAGING}/SHA256SUMS" | awk '{print $1}')"

cat <<MSG

==============================================================================
 Kuroshio host-native engine: PREPARED (nothing privileged has been done)
==============================================================================
 Staged in: ${STAGING}
 Ollama is NOT required on this path.

 ONE ADMIN STEP REMAINS. A macOS administrator must run (review the script
 first; it creates 3 service accounts + 1 group, installs under /opt/yashigani
 root-owned, loads a pf egress anchor and bootstraps 3 LaunchDaemons):

   sudo ${STAGING}/privileged-setup.sh \\
        --staging ${STAGING} \\
        --manifest-sha256 ${MANIFEST_SHA}

 The script refuses to run if the staging dir no longer matches that digest.
==============================================================================
MSG
