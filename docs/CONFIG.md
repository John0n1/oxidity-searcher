# Configuration Guide

The searcher loads configuration from:

1. An optional TOML file (`--config`, `config.toml`, or an auto-detected `config.*.toml` with `THIS_ACTIVE = true`).
2. Allowlisted environment variables, including values from `.env` unless `OXIDITY_LOAD_DOTENV=false`.
3. CLI flags in `src/main.rs`, which override loaded settings for shadow/dry-run, strategy enablement, slippage, and data dir.

Copy the committed examples:

```bash
cp .env.example .env
cp config.example.toml config.toml
```

Do not commit `.env` or `config.toml`.

## Required environment

Config load fails without:

```env
OXIDITY_WALLET_PRIVATE_KEY=replace_me
OXIDITY_WALLET_ADDRESS=0xYourSignerAddress
```

Optional canonical env names:

| Canonical env | Settings field | Required |
|---|---|:---:|
| `OXIDITY_WALLET_PRIVATE_KEY` | `wallet_key` | Yes |
| `OXIDITY_WALLET_ADDRESS` | `wallet_address` | Yes |
| `OXIDITY_FLASHLOAN_CONTRACT_ADDRESS` | `executor_address` | No |
| `OXIDITY_BUNDLE_PRIVATE_KEY` | `bundle_signer_key` | No |
| `OXIDITY_LOG_LEVEL` | `log_level` | No |
| `OXIDITY_DEBUG` | `debug` | No |
| `OXIDITY_SHADOW_MODE` | `shadow_mode` | No |

## Node providers

The runtime looks for these names. It does not read `MAINNET_RPC_URL` or `MAINNET_WS_URL`.

```env
CHAINS=1
HTTP_PROVIDER_1=http://127.0.0.1:8545
WEBSOCKET_PROVIDER_1=ws://127.0.0.1:8546
# HTTP_PROVIDER and WEBSOCKET_PROVIDER are fallbacks when the chain-specific name is empty.
# IPC_PROVIDER_1=/path/to/reth.ipc
```

`HTTP_PROVIDER_1` is preferred over `HTTP_PROVIDER` for chain 1. The same pattern applies to websocket and IPC.

While a local node is still syncing, set `rpc_registry_failover = true` or `RPC_REGISTRY_FAILOVER=true`. The searcher then loads Ethereum `httpRpcs` and `wsRpcs` from `data/global_data.json` `wallet_registry`. `rpc_skip_localhost` defaults to true and drops loopback URLs. On RPC transport failure or rate limit, HTTP calls move to the next registry endpoint and wrap back to the first. A missing optional method such as `debug_traceCall` stays on the current endpoint so the existing fallback can run. A missing required method, including `eth_call` rejected as not whitelisted, tries the next endpoint. Websocket connect tries the registry list in order. Local IPC still wins when configured.

## Shadow mode and dry-run

Observation without broadcast:

```bash
target/release/oxidity-searcher --config config.toml --shadow-mode
```

Equivalent no-broadcast controls:

- CLI `--shadow-mode`
- CLI `--dry-run`
- TOML `shadow_mode = true`
- env `OXIDITY_SHADOW_MODE=true` or `SHADOW_MODE=true`

`dry_run` is not a TOML field on `GlobalSettings`. `--dry-run` is a CLI flag that is OR-ed with shadow mode and then passed into the engine as no-broadcast `dry_run`.

Shadow mode still needs the required wallet env values and a reachable node. It does not prove profit by itself. The next measurement is whether recorded shadow estimates survive later realized outcomes.

## Example `config.toml`

See committed [`config.example.toml`](../config.example.toml). First-boot values:

```toml
debug = false
shadow_mode = true
chains = [1]
flashloan_enabled = false
sandwich_attacks_enabled = false
simulation_backend = "debug_tracecall"
```

Notes that match the code:

- `simulation_backend` default is `debug_tracecall`. `eth_simulate`, `revm`, and `anvil` currently select the `eth_simulateV1` path.
- `flashloan_provider` is a comma-separated list. Supported tokens include `auto`, `balancer`, `aavev3`, `dydx`, `makerdao`, `uniswapv2`, and `uniswapv3`. Uniswap V4 selection is handled in planner/runtime code when the executor and PoolManager are configured.
- `sandwich_attacks_enabled` defaults to `true` in code if the field is unset. The example sets `false` for first boot. When the flag is on, the searcher can size and simulate sandwich, front-run, and unguarded-swap traps. Shadow mode still does not broadcast.
- Router discovery defaults to enabled with `router_discovery_auto_allow = false`.

## Other env names the runtime reads

Passthrough names include `CHAINS`, `DATABASE_URL`, `FLASHBOTS_RELAY_URL`, `MEV_SHARE_STREAM_URL`, `MEV_SHARE_RELAY_URL`, `MEV_SHARE_ENABLED`, `DATA_DIR`, `GLOBAL_DATA_PATH`, `STRATEGY_WORKERS`, `STRATEGY_ENABLED`, `SANDWICH_ATTACKS_ENABLED`, `FLASHLOAN_*`, and `ROUTER_DISCOVERY_*`.

Price-feed API keys such as `ETHERSCAN_API_KEY` are optional and unused for a local-node first boot.

## Live execution

This revival step does not enable live funds. If an operator later turns shadow mode off, that is a separate decision after shadow-mode profit evidence exists. Live mode still needs a deployed executor from `data/UnifiedHardenedExecutor.sol`, a funded signer, and a working relay key.
