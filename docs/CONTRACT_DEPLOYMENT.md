# Contract Deployment Guide

The executor source is [`data/UnifiedHardenedExecutor.sol`](../data/UnifiedHardenedExecutor.sol). Foundry is already pointed at that directory:

```toml
# foundry.toml
src = "data"
```

This revival step does not deploy the contract or require a live executor. Shadow-mode boot can run with `flashloan_enabled = false`.

JIT, V4 sandwich open, and bait need the source entries `executeOpenBundle`, `onERC721Received`, `captureMintedPosition`, `unwindRecordedPosition`, `swapAllV2`, and `swapAllV3`. The live executor does not have those entries until it is redeployed. `scripts/prepare_executor_deployment.sh` rebuilds artifacts and prints the deploy command without broadcasting.

## Compile

```bash
forge build
```

`scripts/check_executor_artifacts.sh` rebuilds with Foundry, checks that `data/UnifiedHardenedExecutor_abi.json` matches the artifact ABI, and fails if runtime bytecode exceeds the EIP-170 24,576-byte limit. Compiling without `via_ir` can exceed that limit.

## Deploy

Use a local or operator-controlled RPC. Do not put a real private key in the repo.

```bash
forge create --rpc-url http://127.0.0.1:8545 \
  --private-key "$OXIDITY_WALLET_PRIVATE_KEY" \
  data/UnifiedHardenedExecutor.sol:UnifiedHardenedExecutor
```

Remix can compile the same file with Solidity `0.8.34`, optimizer 200 runs, `viaIR`, and Cancun.

## After deployment

1. Set `OXIDITY_FLASHLOAN_CONTRACT_ADDRESS` in `.env` to the deployed address.
2. Keep `flashloan_enabled = false` until the executor, owner, WETH, and Balancer Vault have been checked.
3. `scripts/verify_executor_deployment.sh` reads chain state with `cast` from `PATH`, `CAST_BIN`, or `$HOME/.foundry/bin/cast`.
4. For a provider other than the constructor Balancer vault, the owner must call `setApprovedProvider(provider, true)`.

The ABI copy used by the Rust runtime is `data/UnifiedHardenedExecutor_abi.json`.
