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

JIT liquidity and bot-trapping handlers are stubs. Unit tests now assert that `try_jit_liquidity` returns no submission. That is a truth check, not a strategy-quality claim.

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

Shadow mode needs a local node. After a run, inspect SQLite estimates only as a starting point:

```bash
sqlite3 oxidity_searcher.db "SELECT * FROM execution_estimates ORDER BY created_at DESC LIMIT 10;"
```

The next proof is whether those estimates correspond to profit on later realized state. A successful start is not that proof.

## Contract tests

```bash
forge test
```

Executor source: `data/UnifiedHardenedExecutor.sol`.
