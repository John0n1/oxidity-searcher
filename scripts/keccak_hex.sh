#!/usr/bin/env bash
set -euo pipefail

resolve_cast() {
  if [[ -n "${CAST_BIN:-}" ]]; then
    printf '%s\n' "$CAST_BIN"
    return
  fi
  if command -v cast >/dev/null 2>&1; then
    command -v cast
    return
  fi
  if [[ -x "${HOME}/.foundry/bin/cast" ]]; then
    printf '%s\n' "${HOME}/.foundry/bin/cast"
    return
  fi
  printf 'cast not found; install Foundry or set CAST_BIN\n' >&2
  exit 1
}

cast_bin=$(resolve_cast)
IFS= read -r hex_value || [[ -n "$hex_value" ]]
"$cast_bin" keccak "$hex_value"
