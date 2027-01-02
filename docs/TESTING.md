# Testing and Verification

The Rust crate uses edition 2024. Use a current stable toolchain plus `pkg-config` and `libssl-dev`.

## CI commands

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo check --workspace --all-targets --locked
cargo test --workspace --locked --all-targets --all-features
```

These commands compile and run offline tests. They do not start a node, submit bundles, or measure profit.

## What the suite does and does not prove

Useful coverage includes config loading, decoder and planner unit tests, simulation helpers, migration lint, and Foundry executor tests.

Removed from this tree: integration files that only asserted local constants, such as checking that a three-string list has length 3 or that a `HashSet` insert is visible. Those files did not exercise the engine.

JIT, sandwich, and bot-trapping unit tests check sizing, detection, and that dummy executors do not submit. Foundry tests cover `executeOpenBundle`, NFT receipt, and recorded-position unwind.

Two tests in `tests/flashloan_build.rs` are ignored unless staging mainnet env vars are set. Do not run them as part of first boot.

## Shadow mode

```bash
cp .env.example .env
cp config.example.toml config.toml
# fill required wallet placeholders in .env
cargo build --release
target/release/oxidity-searcher --config config.toml --print-effective-config
target/release/oxidity-searcher --config config.toml --shadow-mode
```

Shadow mode needs a local node. After a run, query the SQLite ledger. Decoded swaps, planned candidates, and failed simulations are durable. Passed simulations still land in `execution_estimates`. Shadow mode does not write `settlements`.

```bash
sqlite3 oxidity_searcher.db "SELECT * FROM decoded_swaps ORDER BY observed_at DESC LIMIT 20;"
sqlite3 oxidity_searcher.db "SELECT candidate_id, opportunity_id, plan_type, size_wei, selected, status FROM planned_candidates ORDER BY created_at DESC LIMIT 20;"
sqlite3 oxidity_searcher.db "SELECT opportunity_id, reason, fail_selector, created_at FROM simulation_failures ORDER BY created_at DESC LIMIT 20;"
sqlite3 oxidity_searcher.db "SELECT (SELECT COUNT(*) FROM simulation_failures) AS failed, (SELECT COUNT(*) FROM planned_candidates WHERE status='simulated') AS passed;"
sqlite3 oxidity_searcher.db "SELECT * FROM execution_estimates ORDER BY created_at DESC LIMIT 10;"
```

Simulation fail rate is `failed / (failed + passed)` from those two counts. The next proof is whether estimates correspond to profit on later realized state. A successful start is not that proof.

## Contract tests

```bash
forge test
```

Executor source: `data/UnifiedHardenedExecutor.sol`.
