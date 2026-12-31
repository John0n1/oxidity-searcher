# Contributing

This repository is a personal Ethereum mainnet searcher. Keep changes truthful: document only behavior the code actually runs, and do not add unfinished strategy claims.

## Checks

Use the same commands as CI:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-targets --all-features
cargo check --workspace --all-targets --locked
```

The crate uses edition 2024, so the toolchain must be new enough to compile that edition.

## Tests

Add tests that call the engine, decoder, planner, or config loader. Do not add tests that only restate local constants, and do not add coverage-padding loops.

Do not add or enable sandwich, front-run, or other new trading strategies unless that work is explicitly requested.

## Secrets

Never commit `.env`, `config.toml`, private keys, or live RPC credentials. `.env.example` and `config.example.toml` must stay placeholder-only.
