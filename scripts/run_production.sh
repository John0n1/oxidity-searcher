#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>
# Shadow-first launcher. Live broadcast requires OXIDITY_ALLOW_LIVE=true.

set -euo pipefail

if [[ -f ".env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
else
  printf 'Error: .env not found. Copy .env.example to .env and fill placeholders.\n' >&2
  exit 1
fi

if [[ -z "${OXIDITY_WALLET_PRIVATE_KEY:-}" || "${OXIDITY_WALLET_PRIVATE_KEY}" == "replace_me" ]]; then
  printf 'Error: OXIDITY_WALLET_PRIVATE_KEY is missing or still a placeholder.\n' >&2
  exit 1
fi

if [[ -z "${OXIDITY_WALLET_ADDRESS:-}" || "${OXIDITY_WALLET_ADDRESS}" == "0x0000000000000000000000000000000000000000" ]]; then
  printf 'Error: OXIDITY_WALLET_ADDRESS is missing or still the zero placeholder.\n' >&2
  exit 1
fi

rpc_url="${HTTP_PROVIDER_1:-${HTTP_PROVIDER:-http://127.0.0.1:8545}}"
printf 'Checking local node HTTP RPC at %s...\n' "$rpc_url"

if curl -s -X POST "${rpc_url}" -H "Content-Type: application/json" --data '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' >/dev/null; then
  printf 'Local node responded to eth_blockNumber.\n'
else
  printf 'Warning: local RPC at %s is unresponsive.\n' "$rpc_url" >&2
fi

if [[ ! -f "config.toml" ]]; then
  printf 'Error: config.toml not found. Copy config.example.toml to config.toml.\n' >&2
  exit 1
fi

cargo build --release --quiet

export CHAINS="${CHAINS:-1}"
export RUST_LOG="${RUST_LOG:-info,oxidity_searcher=debug,strategy=debug}"

if [[ "${OXIDITY_ALLOW_LIVE:-}" == "true" ]]; then
  printf 'Starting without --shadow-mode because OXIDITY_ALLOW_LIVE=true.\n'
  printf 'This revival step does not treat a live start as profit proof.\n'
  exec target/release/oxidity-searcher --config config.toml
fi

printf 'Starting in shadow mode. No bundles will be submitted.\n'
printf 'Next proof is whether shadow estimates can show profit, not just that the process starts.\n'
exec target/release/oxidity-searcher --config config.toml --shadow-mode
