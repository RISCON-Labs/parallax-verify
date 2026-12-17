#!/usr/bin/env bash
set -euo pipefail
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
PARENT="$KIT_DIR/source"
TARGET="$PARENT/pq-verify"
PIN_COMMIT="bacf2dcd1528b01454dc5e0f8c36c9d2bce38a7a"
REPO_URL="https://github.com/RISCON-Labs/pq-verify.git"
FORCE=0
if [ "${1:-}" = "--force" ]; then
  FORCE=1
fi

if [ -L "$KIT_DIR" ] || [ -L "$PARENT" ] || [ -L "$TARGET" ]; then
  echo "ERROR: refusing symlinked source target or parent" >&2
  exit 1
fi
if [ -e "$TARGET" ] && [ "$FORCE" -ne 1 ]; then
  echo "ERROR: $TARGET already exists; pass --force to replace via backup-and-rollback transaction" >&2
  exit 1
fi

mkdir -p "$PARENT"
STAGE_TMP="$(mktemp -d "$PARENT/.pq-verify-stage.XXXXXX")"
BACKUP=""
cleanup() {
  rm -rf "$STAGE_TMP"
  if [ -n "$BACKUP" ] && [ -e "$BACKUP" ] && [ ! -e "$TARGET" ]; then
    mv "$BACKUP" "$TARGET" || true
  fi
}
trap cleanup EXIT

GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
  git -c core.hooksPath=/dev/null -c core.fsmonitor=false clone --quiet "$REPO_URL" "$STAGE_TMP/repo"
GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
  git -c core.hooksPath=/dev/null -c core.fsmonitor=false -C "$STAGE_TMP/repo" checkout --quiet "$PIN_COMMIT"
ACTUAL="$(GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git -C "$STAGE_TMP/repo" rev-parse HEAD)"
if [ "$ACTUAL" != "$PIN_COMMIT" ]; then
  echo "ERROR: commit mismatch got=$ACTUAL expected=$PIN_COMMIT" >&2
  exit 1
fi

# Staged backup-and-rollback replacement (never deletes existing target before verified move)
if [ -e "$TARGET" ]; then
  BACKUP="$PARENT/.pq-verify-backup.$$"
  mv "$TARGET" "$BACKUP"
fi
if mv "$STAGE_TMP/repo" "$TARGET"; then
  if [ -n "$BACKUP" ] && [ -e "$BACKUP" ]; then
    rm -rf "$BACKUP"
    BACKUP=""
  fi
else
  echo "ERROR: swap failed; rolling back backup" >&2
  exit 1
fi
echo "FETCHED_VERIFIED_PQ_VERIFY commit=$ACTUAL dir=$TARGET"
