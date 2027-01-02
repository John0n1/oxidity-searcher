# Oxidity Searcher

Personal Ethereum mainnet searcher. It watches a local execution node, decodes DEX swaps, plans follow-up trades, simulates them, and can submit private bundles.

The current revival goal is a machine that can make profit. This repository is the first step: make the tree truthful and bootable so shadow mode can later show whether any opportunity survives simulation. Passing tests and starting the binary do not prove profit.

## What the runtime actually does

Implemented path:

1. Load `.env` and `config.toml` (or `--config`).
2. Require `OXIDITY_WALLET_PRIVATE_KEY` and `OXIDITY_WALLET_ADDRESS`.
3. Connect with `HTTP_PROVIDER` / `HTTP_PROVIDER_1` and matching websocket or IPC names.
4. Ingest pending transactions and optional MEV-Share hints.
5. Decode supported router calldata.
6. Plan backrun and cross-venue candidates, including flash-loan request building when enabled.
7. Simulate with `eth_simulateV1`, `debug_traceCall`, or `eth_call`.
8. In shadow or dry-run mode, record estimates and skip broadcast. Live submission is a separate operator choice.

Strategy paths on this branch:

- **JIT liquidity** (`try_jit_liquidity`): sizes to spendable capital, opens a V3 position with `executeOpenBundle`, simulates the observed swap and close, and in shadow mode records the result without broadcasting.
- **Bot trapping** (`try_bot_trapping_bait_arb`): detects unguarded swaps, sizes the trap to spendable capital, simulates bait or sandwich settlement, and in shadow mode does not broadcast.
- **Sandwich / front-run**: sizes to spendable capital after gas, skips a V2 size whose victim-impact edge cannot clear cost, and can front-run V2, V3, and V4 observations. MEV-Share hints stay backrun-only because the victim transaction is not available to order ahead of.

The live deployed executor does not have `executeOpenBundle` until the source contract is redeployed. `scripts/prepare_executor_deployment.sh` builds and checks artifacts and does not broadcast.

Ordering / front-run construction is gated by `sandwich_attacks_enabled` (runtime default `true` if unset). The example config sets the flag to `false` for first boot.

Honeypot screening is implemented as sell-path probes and a toxic-token cache. That is a safety filter, not a profit engine.

## Requirements

| Component | Requirement |
|---|---|
| OS | Linux |
| Rust | Current stable that can build edition 2024 (CI uses `stable`; this tree was verified with rustc 1.101) |
| Build deps | `pkg-config`, `libssl-dev` |
| Node | Local Reth, Geth, or Nethermind with HTTP and websocket RPC |
| Storage | SQLite, default `oxidity_searcher.db` |

Typical local endpoints:

```text
HTTP:      http://127.0.0.1:8545
WebSocket: ws://127.0.0.1:8546
IPC:       optional, IPC_PROVIDER_1
```

Useful RPC methods: `eth_subscribe`, `eth_call`, `eth_getBlockByNumber`, `eth_getTransactionCount`, `eth_feeHistory`, `eth_simulateV1`, `debug_traceCall`.

Executor source: [`data/UnifiedHardenedExecutor.sol`](data/UnifiedHardenedExecutor.sol).

## Quick start

```bash
git clone https://github.com/John0n1/oxidity-searcher.git
cd oxidity-searcher
cargo build --release
cp .env.example .env
cp config.example.toml config.toml
chmod 600 .env
```

Edit `.env` and replace the `replace_me` placeholders with a dedicated signer. Do not use a primary wallet.

Validate config without starting the engine:

```bash
target/release/oxidity-searcher --config config.toml --print-effective-config
```

Boot in shadow mode. This observes live state and does not broadcast:

```bash
target/release/oxidity-searcher --config config.toml --shadow-mode
```

`--dry-run` and `--shadow-mode` both force no submission. `shadow_mode = true` in `config.toml` and `OXIDITY_SHADOW_MODE=true` do the same. There is no `dry_run` field in `GlobalSettings`; dry-run is a CLI flag that maps onto the same no-broadcast path.

Shadow mode still needs a reachable local node and the required wallet env values. It does not need a deployed executor if `flashloan_enabled = false`.

## Configuration

The runtime reads environment variables and an optional TOML file. See [`docs/CONFIG.md`](docs/CONFIG.md).

| Variable | Purpose | Secret |
|---|---|:---:|
| `OXIDITY_WALLET_PRIVATE_KEY` | Transaction signer | Yes |
| `OXIDITY_WALLET_ADDRESS` | Signer address | No |
| `OXIDITY_BUNDLE_PRIVATE_KEY` | Relay authentication signer | Yes |
| `OXIDITY_FLASHLOAN_CONTRACT_ADDRESS` | Deployed executor | No |
| `HTTP_PROVIDER` / `HTTP_PROVIDER_1` | HTTP JSON-RPC | No |
| `WEBSOCKET_PROVIDER` / `WEBSOCKET_PROVIDER_1` | Websocket RPC | No |
| `RPC_REGISTRY_FAILOVER` | Use `wallet_registry` RPC lists and fail over | No |
| `RPC_SKIP_LOCALHOST` | Skip loopback RPC URLs | No |
| `IPC_PROVIDER` / `IPC_PROVIDER_1` | Optional IPC | No |
| `CHAINS` | Chain IDs, first boot `1` | No |
| `OXIDITY_SHADOW_MODE` / `SHADOW_MODE` | Force no broadcast | No |
| `DATABASE_URL` | SQLite URL | No |

`MAINNET_RPC_URL` is not read by the runtime.

## Testing

CI runs:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo check --workspace --all-targets --locked
cargo test --workspace --locked --all-targets --all-features
```

Several older files under `tests/` asserted local constants and did not call the engine. Those files were removed. Remaining tests include planner, decoder, config, simulation, and contract-adjacent checks. Two ignored tests in `tests/flashloan_build.rs` are manual mainnet smokes and need staging secrets.

Contract tests live under `test/` and expect Foundry. See [`docs/TESTING.md`](docs/TESTING.md).

## Documentation

| Document | Description |
|---|---|
| [docs/CONFIG.md](docs/CONFIG.md) | Env names, TOML fields, shadow/dry-run |
| [docs/CONTRACT_DEPLOYMENT.md](docs/CONTRACT_DEPLOYMENT.md) | Executor at `data/UnifiedHardenedExecutor.sol` |
| [docs/EXECUTION_CLIENT.md](docs/EXECUTION_CLIENT.md) | Local node RPC names |
| [docs/POOL_INDEX.md](docs/POOL_INDEX.md) | Curated pool index |
| [docs/TESTING.md](docs/TESTING.md) | Test and lint commands |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development checks |

## Security

This program handles private keys, a local node, public mempool data, and optional private relays. Simulation is a filter, not a guarantee of inclusion or profit. Keep signer capital small. Do not log secrets.

## License

Copyright © 2026 John Hauger Mitander  
Contact: `john@mitander.io`

Licensed under the [MIT License](LICENSE).
