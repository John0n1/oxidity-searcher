# Execution Client Guide

The searcher is meant to sit next to a local execution client. Public RPC endpoints are a poor fit for pending-transaction visibility and simulation latency.

## Local endpoints

```text
HTTP:      http://127.0.0.1:8545
WebSocket: ws://127.0.0.1:8546
```

Put those URLs in `.env` using the names the runtime actually reads:

```env
CHAINS=1
HTTP_PROVIDER_1=http://127.0.0.1:8545
WEBSOCKET_PROVIDER_1=ws://127.0.0.1:8546
```

`MAINNET_RPC_URL` and `MAINNET_WS_URL` are not used.

## Example Reth launch

```bash
reth node \
  --chain mainnet \
  --http \
  --http.addr 127.0.0.1 \
  --http.port 8545 \
  --http.api eth,net,web3,debug,trace \
  --ws \
  --ws.addr 127.0.0.1 \
  --ws.port 8546 \
  --ws.api eth,net,web3,debug,trace
```

Geth or Nethermind can be used if they expose the same HTTP/websocket methods, including `eth_simulateV1` and/or `debug_traceCall`.

## Check the node

```bash
curl -X POST http://127.0.0.1:8545 \
  -H "Content-Type: application/json" \
  --data '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
```

A synced local node is required before shadow mode can observe mainnet flow. Starting the searcher against a missing node is not a profit test.

If the local node is still syncing, enable `rpc_registry_failover` and keep shadow mode on. The runtime then uses the Ethereum RPC lists in `data/global_data.json` `wallet_registry`, skips localhost, and moves to the next endpoint when one fails or rate-limits. A missing optional method stays on the current endpoint. Switch back to the local node after it is synced. Public endpoints remain a poor fit for pending-transaction visibility and simulation latency.
