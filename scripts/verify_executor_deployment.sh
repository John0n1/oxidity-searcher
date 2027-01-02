#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 5 ]]; then
  printf 'usage: %s <rpc-url> <executor> <owner> <weth> <balancer-vault>\n' "$0" >&2
  exit 2
fi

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

rpc_url=$1
executor=$2
expected_owner=$3
expected_weth=$4
expected_vault=$5
cast_bin=$(resolve_cast)

code=$($cast_bin code "$executor" --rpc-url "$rpc_url")
if [[ "$code" == "0x" ]]; then
  printf 'executor has no runtime code\n' >&2
  exit 1
fi

owner=$($cast_bin call "$executor" 'owner()(address)' --rpc-url "$rpc_url")
weth=$($cast_bin call "$executor" 'WETH()(address)' --rpc-url "$rpc_url")
vault=$($cast_bin call "$executor" 'balancerVault()(address)' --rpc-url "$rpc_url")
receiver=$($cast_bin call "$executor" 'profitReceiver()(address)' --rpc-url "$rpc_url")
paused=$($cast_bin call "$executor" 'paused()(bool)' --rpc-url "$rpc_url")
if ! position_open=$($cast_bin call "$executor" 'positionOpen()(bool)' --rpc-url "$rpc_url" 2>/dev/null); then
  printf 'executor does not expose positionOpen; redeploy the source contract before JIT or bait\n' >&2
  exit 1
fi
runtime_hash=$(printf '%s\n' "$code" | "$(dirname "$0")/keccak_hex.sh")

[[ "${owner,,}" == "${expected_owner,,}" ]] || { printf 'owner mismatch: %s\n' "$owner" >&2; exit 1; }
[[ "${weth,,}" == "${expected_weth,,}" ]] || { printf 'WETH mismatch: %s\n' "$weth" >&2; exit 1; }
[[ "${vault,,}" == "${expected_vault,,}" ]] || { printf 'Balancer Vault mismatch: %s\n' "$vault" >&2; exit 1; }
[[ "${receiver,,}" != "0x0000000000000000000000000000000000000000" ]] || { printf 'zero profit receiver\n' >&2; exit 1; }

printf 'executor deployment verified\naddress=%s\nowner=%s\nweth=%s\nbalancer_vault=%s\nprofit_receiver=%s\npaused=%s\nposition_open=%s\nruntime_code_keccak=%s\n' \
  "$executor" "$owner" "$weth" "$vault" "$receiver" "$paused" "$position_open" "$runtime_hash"
