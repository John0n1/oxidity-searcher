#!/usr/bin/env bash
set -euo pipefail

# Builds the executor and prints the deployment command. This script does not
# broadcast a transaction and does not read a private key.

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_dir"

"$repo_dir/scripts/check_executor_artifacts.sh"

artifact="out/UnifiedHardenedExecutor.sol/UnifiedHardenedExecutor.json"
runtime_bytes=$(jq -r '.deployedBytecode.object' "$artifact" | awk '{print (length($0)-2)/2}')

printf '\nprepared executor deployment (not broadcast)\n'
printf 'source=data/UnifiedHardenedExecutor.sol\n'
printf 'runtime_bytes=%s\n' "$runtime_bytes"
printf 'required_entries=executeOpenBundle,positionOpen,onERC721Received,captureMintedPosition,unwindRecordedPosition,swapAllV2,swapAllV3\n'
printf 'live_executor_missing_until_redeploy=true\n'
printf '\nWhen a deploy key is available, the operator can run:\n'
printf 'forge create --rpc-url "$HTTP_PROVIDER" --private-key "$OXIDITY_WALLET_PRIVATE_KEY" \\\n'
printf '  data/UnifiedHardenedExecutor.sol:UnifiedHardenedExecutor \\\n'
printf '  --constructor-args "$OXIDITY_WALLET_ADDRESS" "$WETH" "$BALANCER_VAULT"\n'
printf '\nThis run did not deploy and did not submit trades.\n'
