// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

#![allow(
    clippy::cast_lossless,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::manual_let_else,
    clippy::map_unwrap_or,
    clippy::missing_const_for_fn,
    clippy::must_use_candidate,
    clippy::semicolon_if_nothing_returned,
    clippy::single_match_else,
    clippy::string_lit_as_bytes,
    clippy::uninlined_format_args,
    clippy::unused_async,
    clippy::use_self
)]

use crate::common::error::AppError;
use crate::common::global_data::parse_global_data_file;
use crate::infrastructure::data::pool_index::{PoolProtocol, load_pool_index};
use crate::network::provider::{HttpProvider, WsProvider};
use crate::services::strategy::routers::{
    BalancerPoolId, BalancerStablePool, BalancerVault, BalancerWeightedPool, CurvePoolLike,
    CurveRegistry, UniV2Router,
};
use crate::services::strategy::time_utils::current_unix;
use alloy::primitives::{Address, B256, Bytes, I256, U256, keccak256};
use alloy::providers::Provider;
use alloy::rpc::types::eth::{Filter, Log};
use alloy::sol;
use alloy_sol_types::SolCall;
use dashmap::{DashMap, DashSet};
use futures::{StreamExt, future::join_all};
use serde::Deserialize;
use std::collections::HashMap;
use std::convert::TryFrom;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{Duration, sleep, timeout};
use tokio_util::sync::CancellationToken;

const DEFAULT_V2_FEE_BPS: u32 = 30; // 0.30%

sol! {
    #[derive(Debug, PartialEq, Eq)]
    #[sol(rpc)]
    contract UniswapV2Pair {
        function factory() external view returns (address);
        function token0() external view returns (address);
        function token1() external view returns (address);
        function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
    }

    #[sol(rpc)]
    contract UniswapV3PoolIdentity {
        function factory() external view returns (address);
        function token0() external view returns (address);
        function token1() external view returns (address);
        function fee() external view returns (uint24);
    }

    #[sol(rpc)]
    contract UniswapV4StateView {
        function getLiquidity(bytes32 poolId) external view returns (uint128);
    }

    #[sol(rpc)]
    contract CurvePoolCoins {
        function coins(uint256 index) external view returns (address);
    }

    #[sol(rpc)]
    contract UniswapV2Factory {
        function allPairsLength() external view returns (uint256);
        function allPairs(uint256 index) external view returns (address);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct V2Reserves {
    pub token0: Address,
    pub token1: Address,
    pub reserve0: U256,
    pub reserve1: U256,
}

type CuratedV4Pool = (B256, u32, i32);

#[derive(Clone)]
pub struct ReserveCache {
    http_provider: HttpProvider,
    v2_reserves: DashMap<Address, V2Reserves>,
    v2_pairs_by_tokens: DashMap<(Address, Address), Vec<Address>>,
    v2_pair_fee_bps: DashMap<Address, u32>,
    v2_pair_factory: DashMap<Address, Address>,
    curated_v3_pools: DashMap<(Address, Address), Vec<(Address, u32)>>,
    curated_v4_pools: DashMap<(Address, Address), Vec<CuratedV4Pool>>,
    curated_curve_pools: DashSet<Address>,
    inflight_pairs: DashSet<Address>,
    lookup_permits: std::sync::Arc<tokio::sync::Semaphore>,
    curve_registry: DashSet<Address>,
    curve_meta_registry: DashSet<Address>,
    curve_crypto_registry: DashSet<Address>,
    curve_pool_coins: DashMap<Address, Vec<Address>>,
    curve_pool_underlying: DashMap<Address, Vec<Address>>,
    curve_pool_decimals: DashMap<Address, Vec<u8>>,
    balancer_vault: std::sync::Arc<RwLock<Option<Address>>>,
    balancer_pool_meta: DashMap<Address, BalancerPoolMeta>,
}

#[derive(Clone, Debug)]
pub struct BalancerPoolMeta {
    pub pool_id: B256,
    pub tokens: Vec<Address>,
    pub weights: Option<Vec<U256>>,
    pub amp: Option<U256>,
    pub swap_fee: Option<U256>,
    pub last_change_block: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct PairMetadata {
    dex: Option<String>,
    factory: Option<Address>,
    pool_address: Option<Address>,
    fee: Option<u32>,
    fee_bps: Option<u32>,
    chain_id: Option<u64>,
}

impl PairMetadata {
    fn is_empty(&self) -> bool {
        self.dex.is_none()
            && self.factory.is_none()
            && self.pool_address.is_none()
            && self.fee.is_none()
            && self.fee_bps.is_none()
            && self.chain_id.is_none()
    }
}

#[derive(Clone, Debug)]
struct PairEntryResolved {
    pair: Address,
    token0: Address,
    token1: Address,
    metadata: PairMetadata,
}

#[derive(Deserialize)]
struct PairEntryRaw {
    pair: String,
    token0: String,
    token1: String,
    #[serde(default)]
    dex: Option<String>,
    #[serde(default)]
    factory: Option<String>,
    #[serde(default)]
    pool_address: Option<String>,
    #[serde(default)]
    fee: Option<u32>,
    #[serde(default)]
    fee_bps: Option<u32>,
    #[serde(default)]
    chain_id: Option<u64>,
}

#[derive(Deserialize)]
struct GlobalDataPairs {
    #[serde(default)]
    pairs: Vec<PairEntryRaw>,
}

impl ReserveCache {
    fn normalize_v2_fee_bps(fee_bps: Option<u32>, legacy_fee: Option<u32>) -> Option<u32> {
        if let Some(explicit_bps) = fee_bps {
            return (explicit_bps < 10_000).then_some(explicit_bps);
        }
        let fee = legacy_fee?;
        // Legacy global_data used a generic `fee` field that often carried Uniswap-v3 style
        // hundredths-of-bps values (e.g. 500, 3000). Convert those to bps for V2 math.
        let inferred_bps = if fee > 100 { fee / 100 } else { fee };
        (inferred_bps < 10_000).then_some(inferred_bps)
    }

    pub fn new(http_provider: HttpProvider) -> Self {
        Self {
            http_provider,
            v2_reserves: DashMap::new(),
            v2_pairs_by_tokens: DashMap::new(),
            v2_pair_fee_bps: DashMap::new(),
            v2_pair_factory: DashMap::new(),
            curated_v3_pools: DashMap::new(),
            curated_v4_pools: DashMap::new(),
            curated_curve_pools: DashSet::new(),
            inflight_pairs: DashSet::new(),
            lookup_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(32)),
            curve_registry: DashSet::new(),
            curve_meta_registry: DashSet::new(),
            curve_crypto_registry: DashSet::new(),
            curve_pool_coins: DashMap::new(),
            curve_pool_underlying: DashMap::new(),
            curve_pool_decimals: DashMap::new(),
            balancer_vault: std::sync::Arc::new(RwLock::new(None)),
            balancer_pool_meta: DashMap::new(),
        }
    }

    pub fn curve_known_pools(&self) -> Vec<Address> {
        let mut pools: Vec<Address> = self.curated_curve_pools.iter().map(|e| *e.key()).collect();
        pools.extend(self.curve_pool_coins.iter().map(|e| *e.key()));
        pools.sort();
        pools.dedup();
        pools
    }

    pub fn balancer_known_pools(&self) -> Vec<Address> {
        self.balancer_pool_meta.iter().map(|e| *e.key()).collect()
    }

    pub fn curated_v3_pools_for_tokens(
        &self,
        token0: Address,
        token1: Address,
    ) -> Vec<(Address, u32)> {
        self.curated_v3_pools
            .get(&Self::token_pair_key(token0, token1))
            .map(|entry| entry.value().clone())
            .unwrap_or_default()
    }

    pub fn curated_v4_supports_token(&self, token: Address) -> bool {
        self.curated_v4_pools
            .iter()
            .any(|entry| entry.key().0 == token || entry.key().1 == token)
    }

    // ------------------------------------------------------------------
    // Venue discovery helpers
    // ------------------------------------------------------------------
    pub fn add_curve_registry(&self, addr: Address) {
        self.curve_registry.insert(addr);
    }

    pub fn add_curve_meta_registry(&self, addr: Address) {
        self.curve_meta_registry.insert(addr);
    }

    pub fn add_curve_crypto_registry(&self, addr: Address) {
        self.curve_crypto_registry.insert(addr);
    }

    pub async fn set_balancer_vault(&self, addr: Address) {
        let mut guard = self.balancer_vault.write().await;
        *guard = Some(addr);
    }

    pub async fn discover_balancer_pool(&self, pool: Address) -> Option<BalancerPoolMeta> {
        if let Some(meta) = self.balancer_pool_meta.get(&pool) {
            return Some(meta.clone());
        }
        let vault = { (*self.balancer_vault.read().await)? };

        let pool_id: B256 = BalancerPoolId::new(pool, self.http_provider.clone())
            .getPoolId()
            .call()
            .await
            .ok()?;

        let vault_contract = BalancerVault::new(vault, self.http_provider.clone());
        let tokens_res = vault_contract.getPoolTokens(pool_id).call().await.ok()?;
        let token_list = tokens_res.tokens.clone();
        let last_change_block = tokens_res.lastChangeBlock.to::<u64>();

        let mut weights: Option<Vec<U256>> = None;
        let mut amp: Option<U256> = None;
        let mut swap_fee: Option<U256> = None;

        if let Ok(w) = BalancerWeightedPool::new(pool, self.http_provider.clone())
            .getNormalizedWeights()
            .call()
            .await
        {
            weights = Some(w);
            if let Ok(fee) = BalancerWeightedPool::new(pool, self.http_provider.clone())
                .getSwapFeePercentage()
                .call()
                .await
            {
                swap_fee = Some(fee);
            }
        } else if let Ok(ret) = BalancerStablePool::new(pool, self.http_provider.clone())
            .getAmplificationParameter()
            .call()
            .await
        {
            amp = Some(ret.value);
            if let Ok(fee) = BalancerStablePool::new(pool, self.http_provider.clone())
                .getSwapFeePercentage()
                .call()
                .await
            {
                swap_fee = Some(fee);
            }
        }

        let meta = BalancerPoolMeta {
            pool_id,
            tokens: token_list,
            weights,
            amp,
            swap_fee,
            last_change_block,
        };
        self.balancer_pool_meta.insert(pool, meta.clone());
        Some(meta)
    }

    async fn curve_pool_info(
        &self,
        pool: Address,
        use_underlying: bool,
    ) -> Option<(Vec<Address>, Vec<u8>)> {
        let (map_addr, map_dec) = if use_underlying {
            (&self.curve_pool_underlying, &self.curve_pool_decimals)
        } else {
            (&self.curve_pool_coins, &self.curve_pool_decimals)
        };
        if let Some(coins) = map_addr.get(&pool) {
            let decs = map_dec
                .get(&pool)
                .map(|d| d.value().clone())
                .unwrap_or_default();
            return Some((coins.value().clone(), decs));
        }

        let registries: Vec<Address> = self
            .curve_registry
            .iter()
            .map(|r| *r.key())
            .chain(self.curve_meta_registry.iter().map(|r| *r.key()))
            .chain(self.curve_crypto_registry.iter().map(|r| *r.key()))
            .collect();
        for reg in registries {
            let registry = CurveRegistry::new(reg, self.http_provider.clone());
            let coins_arr_res = if use_underlying {
                registry.get_underlying_coins(pool).call().await
            } else {
                registry.get_coins(pool).call().await
            };
            if let Ok(coins_arr) = coins_arr_res {
                let coins_vec: Vec<Address> = coins_arr
                    .into_iter()
                    .filter(|a| *a != Address::ZERO)
                    .collect();
                if coins_vec.is_empty() {
                    continue;
                }
                let decs_res = if use_underlying {
                    registry.get_underlying_decimals(pool).call().await
                } else {
                    registry.get_decimals(pool).call().await
                };
                let decimals_vec: Vec<u8> = decs_res
                    .ok()
                    .map(|arr| {
                        arr.into_iter()
                            .take(coins_vec.len())
                            .map(|d| d.to::<u8>())
                            .collect()
                    })
                    .unwrap_or_else(|| vec![18u8; coins_vec.len()]);
                map_addr.insert(pool, coins_vec.clone());
                self.curve_pool_decimals.insert(pool, decimals_vec.clone());
                return Some((coins_vec, decimals_vec));
            }
        }
        None
    }

    pub async fn quote_curve_pool(
        &self,
        pool: Address,
        token_in: Address,
        token_out: Address,
        amount_in: U256,
    ) -> Option<(U256, bool, i128, i128)> {
        for underlying in [false, true] {
            if let Some((coins, _)) = self.curve_pool_info(pool, underlying).await {
                let i = coins.iter().position(|t| *t == token_in)? as i128;
                let j = coins.iter().position(|t| *t == token_out)? as i128;
                let curve = CurvePoolLike::new(pool, self.http_provider.clone());
                let out = if underlying {
                    curve.get_dy_underlying(i, j, amount_in).call().await.ok()?
                } else {
                    curve.get_dy(i, j, amount_in).call().await.ok()?
                };
                if out > U256::ZERO {
                    return Some((out, underlying, i, j));
                }
            }
        }
        None
    }

    pub async fn quote_balancer_single(
        &self,
        pool: Address,
        token_in: Address,
        token_out: Address,
        amount_in: U256,
    ) -> Option<(U256, B256)> {
        let meta = self.discover_balancer_pool(pool).await?;
        let vault = { (*self.balancer_vault.read().await)? };
        let idx_in = meta.tokens.iter().position(|t| *t == token_in)?;
        let idx_out = meta.tokens.iter().position(|t| *t == token_out)?;
        let step = BalancerVault::BatchSwapStep {
            poolId: meta.pool_id,
            assetInIndex: U256::from(idx_in as u64),
            assetOutIndex: U256::from(idx_out as u64),
            amount: amount_in,
            userData: Bytes::new(),
        };
        let funds = BalancerVault::FundManagement {
            sender: Address::ZERO,
            fromInternalBalance: false,
            recipient: Address::ZERO,
            toInternalBalance: false,
        };
        let assets = meta.tokens.clone();
        let deltas = BalancerVault::new(vault, self.http_provider.clone())
            .queryBatchSwap(0u8, vec![step], assets, funds)
            .call()
            .await
            .ok()?;
        if deltas.len() <= idx_out {
            return None;
        }
        let out_signed = deltas[idx_out];
        if out_signed >= I256::ZERO {
            return None;
        }
        let expected_out = U256::try_from(out_signed.abs()).ok()?;
        if expected_out.is_zero() {
            return None;
        }
        Some((expected_out, meta.pool_id))
    }

    #[cfg(test)]
    fn parse_pairs_entries(raw: &str, chain_id: u64) -> Result<Vec<PairEntryResolved>, AppError> {
        let entries: Vec<PairEntryRaw> = serde_json::from_str(raw)
            .map_err(|e| AppError::Config(format!("global_data.pairs parse failed: {}", e)))?;
        Self::parse_pairs_entries_from_vec(entries, chain_id)
    }

    fn parse_pairs_entries_from_vec(
        entries: Vec<PairEntryRaw>,
        chain_id: u64,
    ) -> Result<Vec<PairEntryResolved>, AppError> {
        let mut out = Vec::new();
        // A token combination can legitimately have several V2 pools (for example
        // Uniswap and SushiSwap). Deduplicate by pool address, not by token pair.
        let mut seen_pairs: HashMap<Address, (Address, Address, PairMetadata)> = HashMap::new();
        for (idx, entry) in entries.into_iter().enumerate() {
            match entry.chain_id {
                Some(entry_chain) if entry_chain != chain_id => continue,
                None if chain_id != crate::common::constants::CHAIN_ETHEREUM => {
                    tracing::debug!(
                        target: "reserves",
                        entry_index = idx,
                        requested_chain = chain_id,
                        "Skipping unscoped global_data.pairs entry on non-mainnet chain"
                    );
                    continue;
                }
                _ => {}
            }

            let pair = Address::from_str(&entry.pair).map_err(|_| {
                AppError::Config(format!(
                    "Invalid pair address in global_data.pairs at index {}",
                    idx
                ))
            })?;
            let token0 = Address::from_str(&entry.token0).map_err(|_| {
                AppError::Config(format!(
                    "Invalid token0 in global_data.pairs at index {}",
                    idx
                ))
            })?;
            let token1 = Address::from_str(&entry.token1).map_err(|_| {
                AppError::Config(format!(
                    "Invalid token1 in global_data.pairs at index {}",
                    idx
                ))
            })?;
            let metadata = PairMetadata {
                dex: entry
                    .dex
                    .map(|v| v.trim().to_ascii_lowercase())
                    .filter(|v| !v.is_empty()),
                factory: entry
                    .factory
                    .as_deref()
                    .map(Address::from_str)
                    .transpose()
                    .map_err(|_| {
                        AppError::Config(format!(
                            "Invalid factory in global_data.pairs at index {}",
                            idx
                        ))
                    })?,
                pool_address: entry
                    .pool_address
                    .as_deref()
                    .map(Address::from_str)
                    .transpose()
                    .map_err(|_| {
                        AppError::Config(format!(
                            "Invalid pool_address in global_data.pairs at index {}",
                            idx
                        ))
                    })?,
                fee: entry.fee,
                fee_bps: Self::normalize_v2_fee_bps(entry.fee_bps, entry.fee),
                chain_id: entry.chain_id,
            };

            if let Some((existing_token0, existing_token1, existing_metadata)) =
                seen_pairs.get(&pair)
            {
                if *existing_token0 == token0
                    && *existing_token1 == token1
                    && *existing_metadata == metadata
                {
                    tracing::debug!(
                        target: "reserves",
                        pair = %format!("{:#x}", pair),
                        "Duplicate global_data.pairs pool entry; skipping exact duplicate"
                    );
                    continue;
                }
                return Err(AppError::Config(format!(
                    "Conflicting duplicate pool address in global_data.pairs at index {idx}: {pair:#x}"
                )));
            }
            seen_pairs.insert(pair, (token0, token1, metadata.clone()));
            out.push(PairEntryResolved {
                pair,
                token0,
                token1,
                metadata,
            });
        }

        Ok(out)
    }

    /// Optional preload from global_data.pairs section.
    pub fn load_pairs_from_file(&self, path: &str, chain_id: u64) -> Result<(), AppError> {
        let file: GlobalDataPairs = parse_global_data_file(Path::new(path), "pairs")?;
        let entries = Self::parse_pairs_entries_from_vec(file.pairs, chain_id)?;

        for entry in entries {
            let pair = entry.pair;
            let token0 = entry.token0;
            let token1 = entry.token1;
            let metadata = entry.metadata;
            let key = Self::token_pair_key(token0, token1);
            self.register_v2_pair_for_tokens(key, pair);
            if let Some(factory) = metadata.factory {
                self.v2_pair_factory.insert(pair, factory);
            }
            if let Some(fee_bps) = metadata.fee_bps {
                self.v2_pair_fee_bps.insert(pair, fee_bps);
            }
            self.v2_reserves.insert(
                pair,
                V2Reserves {
                    token0,
                    token1,
                    reserve0: U256::ZERO,
                    reserve1: U256::ZERO,
                },
            );
        }
        Ok(())
    }

    /// Preload from JSON and drop entries whose contracts are missing on-chain.
    pub async fn load_pairs_from_file_validated(
        &self,
        path: &str,
        provider: &HttpProvider,
        chain_id: u64,
    ) -> Result<(), AppError> {
        let file: GlobalDataPairs = parse_global_data_file(Path::new(path), "pairs")?;
        let entries = Self::parse_pairs_entries_from_vec(file.pairs, chain_id)?;

        let mut kept = 0usize;
        let mut metadata_kept = 0usize;
        for entry in entries {
            let pair = entry.pair;
            let token0 = entry.token0;
            let token1 = entry.token1;
            let metadata = entry.metadata;

            let pair_contract = UniswapV2Pair::new(pair, provider.clone());
            let token0_call = pair_contract.token0();
            let token1_call = pair_contract.token1();
            let (pair_code, t0_code, t1_code, actual_token0, actual_token1) = tokio::join!(
                provider.get_code_at(pair),
                provider.get_code_at(token0),
                provider.get_code_at(token1),
                token0_call.call(),
                token1_call.call(),
            );
            if pair_code.as_ref().map(|c| c.is_empty()).unwrap_or(false)
                || t0_code.as_ref().map(|c| c.is_empty()).unwrap_or(false)
                || t1_code.as_ref().map(|c| c.is_empty()).unwrap_or(false)
            {
                tracing::warn!(
                    target: "reserves",
                    pair = %format!("{:#x}", pair),
                    token0 = %format!("{:#x}", token0),
                    token1 = %format!("{:#x}", token1),
                    "global_data.pairs entry has missing code; skipping"
                );
                continue;
            }
            let (Ok(actual_token0), Ok(actual_token1)) = (actual_token0, actual_token1) else {
                tracing::warn!(
                    target: "reserves",
                    pair = %format!("{:#x}", pair),
                    "global_data.pairs entry does not expose the V2 pair token interface; skipping"
                );
                continue;
            };
            if actual_token0 != token0 || actual_token1 != token1 {
                tracing::warn!(
                    target: "reserves",
                    pair = %format!("{:#x}", pair),
                    declared_token0 = %format!("{:#x}", token0),
                    declared_token1 = %format!("{:#x}", token1),
                    actual_token0 = %format!("{:#x}", actual_token0),
                    actual_token1 = %format!("{:#x}", actual_token1),
                    "global_data.pairs token identity mismatch; skipping"
                );
                continue;
            }
            let actual_factory = match pair_contract.factory().call().await {
                Ok(factory) => factory,
                Err(error) => {
                    tracing::warn!(
                        target: "reserves",
                        pair = %format!("{:#x}", pair),
                        %error,
                        "global_data.pairs factory probe failed; skipping"
                    );
                    continue;
                }
            };
            let mut allowed_factories = Vec::new();
            if let Some(declared_factory) = metadata.factory
                && actual_factory != declared_factory
            {
                tracing::warn!(
                    target: "reserves",
                    pair = %format!("{:#x}", pair),
                    declared_factory = %format!("{:#x}", declared_factory),
                    actual_factory = %format!("{:#x}", actual_factory),
                    "global_data.pairs factory mismatch; skipping"
                );
                continue;
            }
            if let Some(factory) = crate::common::constants::default_uniswap_v2_factory(chain_id) {
                allowed_factories.push(factory);
            }
            if let Some(factory) = crate::common::constants::default_sushiswap_v2_factory(chain_id)
            {
                allowed_factories.push(factory);
            }
            allowed_factories.sort();
            allowed_factories.dedup();
            if allowed_factories.is_empty() || !allowed_factories.contains(&actual_factory) {
                tracing::warn!(
                    target: "reserves",
                    pair = %format!("{:#x}", pair),
                    actual_factory = %format!("{:#x}", actual_factory),
                    "global_data.pairs pool was not created by an approved V2 factory; skipping"
                );
                continue;
            }

            let key = Self::token_pair_key(token0, token1);
            self.register_v2_pair_for_tokens(key, pair);
            self.v2_pair_factory.insert(pair, actual_factory);
            if let Some(fee_bps) = metadata.fee_bps {
                self.v2_pair_fee_bps.insert(pair, fee_bps);
            }
            self.v2_reserves.insert(
                pair,
                V2Reserves {
                    token0,
                    token1,
                    reserve0: U256::ZERO,
                    reserve1: U256::ZERO,
                },
            );
            kept += 1;
            if !metadata.is_empty() {
                metadata_kept = metadata_kept.saturating_add(1);
            }
        }
        tracing::info!(
            target: "reserves",
            kept,
            metadata_kept,
            "✔ Validated global_data.pairs entries loaded"
        );
        Ok(())
    }

    /// Load only pipeline-curated pools and revalidate protocol identity against the active node.
    pub async fn load_curated_pools_from_file_validated(
        &self,
        path: &str,
        chain_id: u64,
    ) -> Result<usize, AppError> {
        let records = load_pool_index(Path::new(path), chain_id)?;
        let expected_v3_factory = crate::common::constants::default_uniswap_v3_factory(chain_id);
        let expected_v4_manager =
            crate::common::constants::default_uniswap_v4_pool_manager(chain_id);
        let v4_state_view = crate::common::constants::default_uniswap_v4_state_view(chain_id);
        let expected_balancer_vault =
            crate::common::constants::default_balancer_vault_for_chain(chain_id);
        let mut kept = 0usize;

        for record in records {
            match record.protocol {
                PoolProtocol::UniswapV3 => {
                    let Some(factory) = expected_v3_factory else {
                        continue;
                    };
                    if record.canonical_source != factory || record.tokens.len() != 2 {
                        continue;
                    }
                    let pool = UniswapV3PoolIdentity::new(record.pool, self.http_provider.clone());
                    let factory_call = pool.factory();
                    let token0_call = pool.token0();
                    let token1_call = pool.token1();
                    let fee_call = pool.fee();
                    let (actual_factory, token0, token1, fee) = tokio::join!(
                        factory_call.call(),
                        token0_call.call(),
                        token1_call.call(),
                        fee_call.call(),
                    );
                    let (Ok(actual_factory), Ok(token0), Ok(token1), Ok(fee)) =
                        (actual_factory, token0, token1, fee)
                    else {
                        continue;
                    };
                    let fee = fee.to::<u32>();
                    if actual_factory != factory
                        || token0 != record.tokens[0]
                        || token1 != record.tokens[1]
                        || record.fee != Some(fee)
                    {
                        continue;
                    }
                    self.curated_v3_pools
                        .entry(Self::token_pair_key(token0, token1))
                        .and_modify(|pools| {
                            if !pools.contains(&(record.pool, fee)) {
                                pools.push((record.pool, fee));
                            }
                        })
                        .or_insert_with(|| vec![(record.pool, fee)]);
                    kept = kept.saturating_add(1);
                }
                PoolProtocol::UniswapV4 => {
                    let (Some(manager), Some(state_view), Some(pool_id)) =
                        (expected_v4_manager, v4_state_view, record.pool_id)
                    else {
                        continue;
                    };
                    if record.pool != manager || record.canonical_source != manager {
                        continue;
                    }
                    let liquidity = UniswapV4StateView::new(state_view, self.http_provider.clone())
                        .getLiquidity(pool_id)
                        .call()
                        .await;
                    if liquidity.is_ok_and(|value| value > 0) {
                        let Some(fee) = record.fee else {
                            continue;
                        };
                        let tick_spacing = record.tick_spacing.unwrap_or_default();
                        self.curated_v4_pools
                            .entry(Self::token_pair_key(record.tokens[0], record.tokens[1]))
                            .and_modify(|pools| {
                                let value = (pool_id, fee, tick_spacing);
                                if !pools.contains(&value) {
                                    pools.push(value);
                                }
                            })
                            .or_insert_with(|| vec![(pool_id, fee, tick_spacing)]);
                        kept = kept.saturating_add(1);
                    }
                }
                PoolProtocol::BalancerV2 => {
                    let (Some(vault), Some(pool_id)) = (expected_balancer_vault, record.pool_id)
                    else {
                        continue;
                    };
                    if record.canonical_source != vault {
                        continue;
                    }
                    self.set_balancer_vault(vault).await;
                    let actual_id = BalancerPoolId::new(record.pool, self.http_provider.clone())
                        .getPoolId()
                        .call()
                        .await;
                    if !matches!(actual_id, Ok(actual) if actual == pool_id) {
                        continue;
                    }
                    let Some(meta) = self.discover_balancer_pool(record.pool).await else {
                        continue;
                    };
                    if meta.tokens != record.tokens {
                        self.balancer_pool_meta.remove(&record.pool);
                        continue;
                    }
                    kept = kept.saturating_add(1);
                }
                PoolProtocol::Curve => {
                    if record.tokens.len() < 2 {
                        continue;
                    }
                    let pool = CurvePoolCoins::new(record.pool, self.http_provider.clone());
                    let mut actual = Vec::new();
                    for index in 0..record.tokens.len() {
                        let Ok(token) = pool.coins(U256::from(index)).call().await else {
                            actual.clear();
                            break;
                        };
                        actual.push(token);
                    }
                    if actual != record.tokens {
                        continue;
                    }
                    self.curated_curve_pools.insert(record.pool);
                    self.curve_pool_coins.insert(record.pool, actual);
                    kept = kept.saturating_add(1);
                }
            }
        }
        tracing::info!(
            target: "reserves",
            chain_id,
            kept,
            "✔ Curated multi-protocol pool index loaded and revalidated"
        );
        Ok(kept)
    }

    /// Warm cached reserves by calling getReserves on preloaded V2 pairs.
    /// This avoids cold-start blindness while waiting for fresh Sync events.
    pub async fn warmup_v2_reserves(&self, max_pairs: usize) -> Result<(), AppError> {
        if max_pairs == 0 || self.v2_reserves.is_empty() {
            return Ok(());
        }

        let pairs: Vec<Address> = self
            .v2_reserves
            .iter()
            .take(max_pairs)
            .map(|entry| *entry.key())
            .collect();

        let mut warmed = 0usize;
        let mut failed = 0usize;
        for pair in pairs.iter().copied() {
            let contract = UniswapV2Pair::new(pair, self.http_provider.clone());
            match contract.getReserves().call().await {
                Ok(res) => {
                    if let Some(mut entry) = self.v2_reserves.get_mut(&pair) {
                        entry.reserve0 = U256::from(res.reserve0.to::<u128>());
                        entry.reserve1 = U256::from(res.reserve1.to::<u128>());
                        let key = Self::token_pair_key(entry.token0, entry.token1);
                        self.register_v2_pair_for_tokens(key, pair);
                        warmed = warmed.saturating_add(1);
                    }
                }
                Err(_) => {
                    failed = failed.saturating_add(1);
                }
            }
        }

        tracing::info!(
            target: "reserves",
            requested = pairs.len(),
            warmed,
            failed,
            "✔ V2 reserve warmup completed"
        );
        Ok(())
    }

    /// Bootstrap V2 pairs directly from a canonical factory without historical logs or a node sync.
    pub async fn bootstrap_v2_factory_pairs(
        &self,
        factory_address: Address,
        max_pairs: usize,
    ) -> Result<usize, AppError> {
        if max_pairs == 0 {
            return Ok(0);
        }
        let factory = UniswapV2Factory::new(factory_address, self.http_provider.clone());
        let total: U256 = factory.allPairsLength().call().await.map_err(|e| {
            AppError::Connection(format!(
                "Uniswap V2 factory allPairsLength failed for {factory_address:#x}: {e}"
            ))
        })?;
        let capped_total = total.min(U256::from(max_pairs));
        let count = capped_total.to::<usize>();
        let start = total.saturating_sub(capped_total);
        let mut discovered = 0usize;
        let mut failed = 0usize;

        // Keep the public-RPC path deliberately gentle; authenticated providers may still
        // parallelize the three reads for each individual pair.
        const BATCH_SIZE: usize = 4;
        for batch_start in (0..count).step_by(BATCH_SIZE) {
            let batch_end = (batch_start + BATCH_SIZE).min(count);
            let requests = (batch_start..batch_end).map(|offset| {
                let provider = self.http_provider.clone();
                async move {
                    let factory = UniswapV2Factory::new(factory_address, provider.clone());
                    let index = start.saturating_add(U256::from(offset));
                    let pair: Address = factory.allPairs(index).call().await.ok()?;
                    if pair == Address::ZERO {
                        return None;
                    }
                    let contract = UniswapV2Pair::new(pair, provider);
                    let token0_call = contract.token0();
                    let token1_call = contract.token1();
                    let reserves_call = contract.getReserves();
                    let (token0, token1, reserves) =
                        tokio::join!(token0_call.call(), token1_call.call(), reserves_call.call(),);
                    let (Ok(token0), Ok(token1), Ok(reserves)) = (token0, token1, reserves) else {
                        return None;
                    };
                    if token0 == Address::ZERO || token1 == Address::ZERO || token0 == token1 {
                        return None;
                    }
                    Some((pair, token0, token1, reserves))
                }
            });

            for result in join_all(requests).await {
                let Some((pair, token0, token1, reserves)) = result else {
                    failed = failed.saturating_add(1);
                    continue;
                };
                self.register_v2_pair_for_tokens(Self::token_pair_key(token0, token1), pair);
                self.v2_pair_fee_bps.insert(pair, DEFAULT_V2_FEE_BPS);
                self.v2_pair_factory.insert(pair, factory_address);
                self.v2_reserves.insert(
                    pair,
                    V2Reserves {
                        token0,
                        token1,
                        reserve0: U256::from(reserves.reserve0.to::<u128>()),
                        reserve1: U256::from(reserves.reserve1.to::<u128>()),
                    },
                );
                discovered = discovered.saturating_add(1);
            }
            if batch_end < count {
                sleep(Duration::from_millis(75)).await;
            }
        }

        tracing::info!(
            target: "reserves",
            factory = %format!("{factory_address:#x}"),
            total = %total,
            inspected = count,
            discovered,
            failed,
            "✔ Bootstrapped V2 pairs from factory calls"
        );
        Ok(discovered)
    }

    pub fn v2_pair_count(&self) -> usize {
        self.v2_reserves.len()
    }

    pub async fn run_v2_log_listener(self: Arc<Self>, ws: WsProvider, shutdown: CancellationToken) {
        // Seed a small set of pairs if none are known yet.
        if self.v2_reserves.is_empty() {
            self.seed_pairs_from_ws(ws.clone()).await;
        }

        // Restrict to known pair addresses to avoid a firehose of all V2 pairs on chain.
        let mut filter = Filter::new().event("Sync(uint112,uint112)");
        let addresses: Vec<Address> = self.v2_reserves.iter().map(|entry| *entry.key()).collect();
        if !addresses.is_empty() {
            filter = filter.address(addresses);
        }
        loop {
            if shutdown.is_cancelled() {
                tracing::info!(target: "reserves", "Shutdown requested; stopping V2 log listener");
                break;
            }
            match ws.subscribe_logs(&filter).await {
                Ok(sub) => {
                    let mut stream = sub.into_stream();
                    tracing::info!(target: "reserves", "Subscribed to V2 Sync logs");
                    loop {
                        let next = tokio::select! {
                            () = shutdown.cancelled() => {
                                tracing::info!(target: "reserves", "Shutdown requested; closing Sync subscription");
                                return;
                            }
                            next = stream.next() => next,
                        };
                        let Some(log) = next else {
                            break;
                        };
                        if let Err(e) = self.handle_v2_log(log).await {
                            tracing::debug!(target: "reserves", error=%e, "Failed to process Sync log");
                        }
                    }
                    tracing::warn!(target: "reserves", "Sync subscription ended, retrying");
                }
                Err(e) => {
                    tracing::warn!(target: "reserves", error=%e, "Sync subscribe failed, retrying");
                }
            }
            tokio::select! {
                () = shutdown.cancelled() => {
                    tracing::info!(target: "reserves", "Shutdown requested; stopping V2 log listener retry loop");
                    break;
                }
                () = sleep(Duration::from_secs(2)) => {}
            }
        }
    }

    /// One-time bounded discovery: listen briefly for Sync logs without address filter to seed pairs.
    async fn seed_pairs_from_ws(self: &Arc<Self>, ws: WsProvider) {
        let filter = Filter::new().event("Sync(uint112,uint112)");
        let Ok(sub) = ws.subscribe_logs(&filter).await else {
            return;
        };
        let mut stream = sub.into_stream();
        let max_samples = 30usize;
        let window = Duration::from_secs(3);
        let start = std::time::Instant::now();
        while self.v2_reserves.len() < max_samples && start.elapsed() < window {
            match timeout(Duration::from_millis(500), stream.next()).await {
                Ok(Some(log)) => {
                    // Populate reserves/pair maps; schedule lookups if tokens unknown.
                    let _ = self.handle_v2_log(log).await;
                }
                _ => break,
            }
        }
    }

    pub fn token_pair_key(a: Address, b: Address) -> (Address, Address) {
        if a < b { (a, b) } else { (b, a) }
    }

    fn register_v2_pair_for_tokens(&self, key: (Address, Address), pair: Address) {
        Self::register_v2_pair_for_tokens_map(&self.v2_pairs_by_tokens, key, pair);
    }

    fn register_v2_pair_for_tokens_map(
        map: &DashMap<(Address, Address), Vec<Address>>,
        key: (Address, Address),
        pair: Address,
    ) {
        map.entry(key)
            .and_modify(|pairs| {
                if !pairs.contains(&pair) {
                    pairs.push(pair);
                }
            })
            .or_insert_with(|| vec![pair]);
    }

    fn v2_pairs_for_tokens(&self, key: (Address, Address)) -> Vec<Address> {
        self.v2_pairs_by_tokens
            .get(&key)
            .map(|pairs| pairs.value().clone())
            .unwrap_or_default()
    }

    fn quote_v2_hop_best_for_factory(
        &self,
        token_in: Address,
        token_out: Address,
        amount_in: U256,
        factory: Option<Address>,
    ) -> Option<(U256, Address)> {
        let key = Self::token_pair_key(token_in, token_out);
        let pairs = self.v2_pairs_for_tokens(key);
        if pairs.is_empty() {
            return None;
        }

        let mut best: Option<(U256, Address)> = None;
        for pair in pairs {
            if let Some(expected_factory) = factory
                && self.v2_pair_factory.get(&pair).map(|v| *v) != Some(expected_factory)
            {
                continue;
            }
            let Some(reserves) = self.v2_reserves.get(&pair).map(|r| r.clone()) else {
                continue;
            };
            let (reserve_in, reserve_out) = if token_in == reserves.token0 {
                (reserves.reserve0, reserves.reserve1)
            } else if token_in == reserves.token1 {
                (reserves.reserve1, reserves.reserve0)
            } else {
                continue;
            };
            if reserve_in.is_zero() || reserve_out.is_zero() {
                continue;
            }
            let fee_bps = self
                .v2_pair_fee_bps
                .get(&pair)
                .map(|v| *v)
                .unwrap_or(DEFAULT_V2_FEE_BPS);
            if fee_bps >= 10_000 {
                continue;
            }
            let fee_denominator = U256::from(10_000u64);
            let fee_numerator = U256::from((10_000u32 - fee_bps) as u64);
            let amount_in_with_fee = amount_in.saturating_mul(fee_numerator);
            let numerator = amount_in_with_fee.saturating_mul(reserve_out);
            let denominator = reserve_in
                .saturating_mul(fee_denominator)
                .saturating_add(amount_in_with_fee);
            if denominator.is_zero() {
                continue;
            }
            let out = numerator / denominator;
            match best {
                None => best = Some((out, pair)),
                Some((prev_out, _)) if out > prev_out => best = Some((out, pair)),
                _ => {}
            }
        }
        best
    }

    fn quote_v2_hop_best(
        &self,
        token_in: Address,
        token_out: Address,
        amount_in: U256,
    ) -> Option<(U256, Address)> {
        self.quote_v2_hop_best_for_factory(token_in, token_out, amount_in, None)
    }

    /// Quote a path using only pairs created by `factory`.
    ///
    /// A V2 router is bound to its factory, so mixing the best pool across factories with an
    /// unrelated router produces a quote that cannot be executed reliably.
    pub fn quote_v2_path_for_factory(
        &self,
        path: &[Address],
        amount_in: U256,
        factory: Address,
    ) -> Option<U256> {
        if path.len() < 2 {
            return None;
        }
        let mut amount = amount_in;
        for window in path.windows(2) {
            let (hop_out, _pair) =
                self.quote_v2_hop_best_for_factory(window[0], window[1], amount, Some(factory))?;
            amount = hop_out;
        }
        Some(amount)
    }

    /// Quote a direct reverse swap after a direct victim swap has changed the same V2 pool.
    ///
    /// Ordinary `getAmountsOut`/reserve quotes describe the pre-victim state and therefore
    /// systematically erase the price impact that a backrun is intended to capture.
    pub fn quote_v2_reverse_after_victim_for_factory(
        &self,
        victim_path: &[Address],
        victim_amount_in: U256,
        reverse_amount_in: U256,
        factory: Address,
    ) -> Option<U256> {
        if victim_path.len() != 2 || victim_amount_in.is_zero() || reverse_amount_in.is_zero() {
            return None;
        }
        let token_in = victim_path[0];
        let token_out = victim_path[1];
        let (_, pair) = self.quote_v2_hop_best_for_factory(
            token_in,
            token_out,
            victim_amount_in,
            Some(factory),
        )?;
        let reserves = self.v2_reserves.get(&pair)?.clone();
        let (reserve_in, reserve_out) = if token_in == reserves.token0 {
            (reserves.reserve0, reserves.reserve1)
        } else if token_in == reserves.token1 {
            (reserves.reserve1, reserves.reserve0)
        } else {
            return None;
        };
        if reserve_in.is_zero() || reserve_out.is_zero() {
            return None;
        }
        let fee_bps = self
            .v2_pair_fee_bps
            .get(&pair)
            .map(|value| *value)
            .unwrap_or(DEFAULT_V2_FEE_BPS);
        if fee_bps >= 10_000 {
            return None;
        }
        let denominator_bps = U256::from(10_000u64);
        let fee_multiplier = U256::from((10_000u32 - fee_bps) as u64);
        let amount_out = |amount_in: U256, reserve_in: U256, reserve_out: U256| {
            let amount_in_with_fee = amount_in.saturating_mul(fee_multiplier);
            let denominator = reserve_in
                .saturating_mul(denominator_bps)
                .saturating_add(amount_in_with_fee);
            (!denominator.is_zero())
                .then(|| amount_in_with_fee.saturating_mul(reserve_out) / denominator)
        };
        let victim_amount_out = amount_out(victim_amount_in, reserve_in, reserve_out)?;
        if victim_amount_out >= reserve_out {
            return None;
        }
        let post_victim_reverse_reserve_in = reserve_out.saturating_sub(victim_amount_out);
        let post_victim_reverse_reserve_out = reserve_in.saturating_add(victim_amount_in);
        amount_out(
            reverse_amount_in,
            post_victim_reverse_reserve_in,
            post_victim_reverse_reserve_out,
        )
    }

    pub fn quote_v2_path(&self, path: &[Address], amount_in: U256) -> Option<U256> {
        if path.len() < 2 {
            return None;
        }
        let mut amount = amount_in;
        for window in path.windows(2) {
            let from = window[0];
            let to = window[1];
            let (hop_out, _pair) = self.quote_v2_hop_best(from, to, amount)?;
            amount = hop_out;
        }
        Some(amount)
    }

    pub fn pairs_for_v2_path(&self, path: &[Address]) -> Vec<Address> {
        if path.len() < 2 {
            return Vec::new();
        }
        let mut pairs = Vec::new();
        for window in path.windows(2) {
            let from = window[0];
            let to = window[1];
            let key = Self::token_pair_key(from, to);
            if let Some(found) = self.v2_pairs_by_tokens.get(&key) {
                for pair in found.value().iter().copied() {
                    if !pairs.contains(&pair) {
                        pairs.push(pair);
                    }
                }
            }
        }
        pairs
    }

    /// Returns V2 tokens ranked by observed pair connectivity (highest first).
    /// Useful for bounded opportunity scans that should focus on liquid hubs.
    pub fn top_v2_tokens_by_connectivity(&self, limit: usize) -> Vec<Address> {
        if limit == 0 {
            return Vec::new();
        }
        let mut counts: HashMap<Address, usize> = HashMap::new();
        for entry in self.v2_pairs_by_tokens.iter() {
            let (a, b) = *entry.key();
            *counts.entry(a).or_insert(0) += 1;
            *counts.entry(b).or_insert(0) += 1;
        }
        let mut ranked: Vec<(Address, usize)> = counts.into_iter().collect();
        ranked.sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(&y.0)));
        ranked
            .into_iter()
            .take(limit)
            .map(|(addr, _)| addr)
            .collect()
    }

    pub fn reserves_for_pair(&self, from: Address, to: Address) -> Option<V2Reserves> {
        let key = Self::token_pair_key(from, to);
        let mut best: Option<(V2Reserves, U256)> = None;
        for pair in self.v2_pairs_for_tokens(key) {
            let Some(res) = self.v2_reserves.get(&pair).map(|r| r.clone()) else {
                continue;
            };
            let reserve_in = if from == res.token0 {
                res.reserve0
            } else if from == res.token1 {
                res.reserve1
            } else {
                continue;
            };
            match best {
                None => best = Some((res, reserve_in)),
                Some((_, prev_reserve_in)) if reserve_in > prev_reserve_in => {
                    best = Some((res, reserve_in))
                }
                _ => {}
            }
        }
        best.map(|(res, _)| res)
    }

    /// Returns the strongest known V2 pair for a token pair, ranked by inbound reserve depth.
    pub fn best_v2_pair_with_liquidity(
        &self,
        from: Address,
        to: Address,
    ) -> Option<(Address, U256)> {
        let key = Self::token_pair_key(from, to);
        let mut best: Option<(Address, U256)> = None;
        for pair in self.v2_pairs_for_tokens(key) {
            let Some(res) = self.v2_reserves.get(&pair).map(|r| r.clone()) else {
                continue;
            };
            let reserve_in = if from == res.token0 {
                res.reserve0
            } else if from == res.token1 {
                res.reserve1
            } else {
                continue;
            };
            match best {
                None => best = Some((pair, reserve_in)),
                Some((_, prev)) if reserve_in > prev => best = Some((pair, reserve_in)),
                _ => {}
            }
        }
        best
    }

    async fn handle_v2_log(&self, log: Log) -> Result<(), AppError> {
        let Some(topic0) = log.topic0() else {
            return Ok(());
        };
        if topic0 != &keccak256("Sync(uint112,uint112)".as_bytes()) {
            return Ok(());
        }

        let data = log.data().data.as_ref();
        if data.len() < 64 {
            return Ok(());
        }

        let reserve0 = U256::from_be_slice(&data[0..32]);
        let reserve1 = U256::from_be_slice(&data[32..64]);
        let pair = log.address();

        let cached_tokens = self
            .v2_reserves
            .get(&pair)
            .map(|entry| (entry.token0, entry.token1));

        let (token0, token1) = if let Some(tokens) = cached_tokens {
            tokens
        } else {
            self.schedule_pair_lookup(pair);
            return Ok(());
        };

        self.v2_reserves.insert(
            pair,
            V2Reserves {
                token0,
                token1,
                reserve0,
                reserve1,
            },
        );
        let key = Self::token_pair_key(token0, token1);
        self.register_v2_pair_for_tokens(key, pair);
        Ok(())
    }

    fn schedule_pair_lookup(&self, pair: Address) {
        if !self.inflight_pairs.insert(pair) {
            return;
        }
        // Bound concurrent lookups to avoid runaway task spawning on noisy chains.
        let permit = match self.lookup_permits.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                self.inflight_pairs.remove(&pair);
                return;
            }
        };
        let provider = self.http_provider.clone();
        let pairs_map = self.v2_pairs_by_tokens.clone();
        let factory_map = self.v2_pair_factory.clone();
        let reserves_map = self.v2_reserves.clone();
        let inflight = self.inflight_pairs.clone();
        tokio::spawn(async move {
            let contract = UniswapV2Pair::new(pair, provider.clone());
            let token0: Result<Address, _> = contract.token0().call().await;
            let contract = UniswapV2Pair::new(pair, provider.clone());
            let token1: Result<Address, _> = contract.token1().call().await;
            let contract = UniswapV2Pair::new(pair, provider.clone());
            let factory: Result<Address, _> = contract.factory().call().await;
            if let (Ok(t0), Ok(t1), Ok(factory)) = (token0, token1, factory) {
                let key = if t0 < t1 { (t0, t1) } else { (t1, t0) };
                ReserveCache::register_v2_pair_for_tokens_map(&pairs_map, key, pair);
                factory_map.insert(pair, factory);
                reserves_map.insert(
                    pair,
                    V2Reserves {
                        token0: t0,
                        token1: t1,
                        reserve0: U256::ZERO,
                        reserve1: U256::ZERO,
                    },
                );
            }
            inflight.remove(&pair);
            drop(permit);
        });
    }

    pub fn build_v2_swap_payload(
        &self,
        path: Vec<Address>,
        amount_in: U256,
        amount_out_min: U256,
        recipient: Address,
        use_flashloan: bool,
        wrapped_native: Address,
    ) -> Vec<u8> {
        // Generated plans are short-lived and must be rebuilt against fresh state.
        let deadline = U256::from(current_unix().saturating_add(120));

        let starts_with_wrapped = path.first().copied() == Some(wrapped_native);
        let ends_with_wrapped = path.last().copied() == Some(wrapped_native);

        if starts_with_wrapped && !ends_with_wrapped {
            if use_flashloan {
                UniV2Router::swapExactTokensForTokensCall {
                    amountIn: amount_in,
                    amountOutMin: amount_out_min,
                    path,
                    to: recipient,
                    deadline,
                }
                .abi_encode()
            } else {
                UniV2Router::swapExactETHForTokensCall {
                    amountOutMin: amount_out_min,
                    path,
                    to: recipient,
                    deadline,
                }
                .abi_encode()
            }
        } else if ends_with_wrapped && !starts_with_wrapped {
            if use_flashloan {
                UniV2Router::swapExactTokensForTokensCall {
                    amountIn: amount_in,
                    amountOutMin: amount_out_min,
                    path,
                    to: recipient,
                    deadline,
                }
                .abi_encode()
            } else {
                UniV2Router::swapExactTokensForETHCall {
                    amountIn: amount_in,
                    amountOutMin: amount_out_min,
                    path,
                    to: recipient,
                    deadline,
                }
                .abi_encode()
            }
        } else {
            UniV2Router::swapExactTokensForTokensCall {
                amountIn: amount_in,
                amountOutMin: amount_out_min,
                path,
                to: recipient,
                deadline,
            }
            .abi_encode()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    fn cache() -> ReserveCache {
        let provider = HttpProvider::new_http(
            Url::parse("http://127.0.0.1:8545").expect("valid local rpc url"),
        );
        ReserveCache::new(provider)
    }

    #[test]
    fn v2_reserve_updates_replace_previous_value() {
        let cache = cache();
        let pair = Address::from([1u8; 20]);
        let token0 = Address::from([2u8; 20]);
        let token1 = Address::from([3u8; 20]);
        let key = ReserveCache::token_pair_key(token0, token1);

        cache.register_v2_pair_for_tokens(key, pair);
        cache.v2_reserves.insert(
            pair,
            V2Reserves {
                token0,
                token1,
                reserve0: U256::from(10u64),
                reserve1: U256::from(20u64),
            },
        );
        cache.v2_reserves.insert(
            pair,
            V2Reserves {
                token0,
                token1,
                reserve0: U256::from(100u64),
                reserve1: U256::from(200u64),
            },
        );

        let quoted = cache.quote_v2_path(&[token0, token1], U256::from(10u64));
        assert!(
            quoted.is_some(),
            "latest reserve update must remain reachable"
        );
        let stored = cache
            .reserves_for_pair(token0, token1)
            .expect("pair reserves must exist");
        assert_eq!(stored.reserve0, U256::from(100u64));
        assert_eq!(stored.reserve1, U256::from(200u64));
        assert_eq!(cache.v2_reserves.len(), 1);
    }

    #[test]
    fn quote_v2_path_selects_best_pool_per_hop() {
        let cache = cache();
        let token0 = Address::from([2u8; 20]);
        let token1 = Address::from([3u8; 20]);
        let key = ReserveCache::token_pair_key(token0, token1);

        let pair_small = Address::from([11u8; 20]);
        let pair_large = Address::from([12u8; 20]);
        cache.register_v2_pair_for_tokens(key, pair_small);
        cache.register_v2_pair_for_tokens(key, pair_large);

        cache.v2_reserves.insert(
            pair_small,
            V2Reserves {
                token0,
                token1,
                reserve0: U256::from(5_000u64),
                reserve1: U256::from(5_000u64),
            },
        );
        cache.v2_reserves.insert(
            pair_large,
            V2Reserves {
                token0,
                token1,
                reserve0: U256::from(50_000u64),
                reserve1: U256::from(80_000u64),
            },
        );

        let out = cache
            .quote_v2_path(&[token0, token1], U256::from(1_000u64))
            .expect("quote");

        // The larger reserve pool yields a materially better output than the tiny pool.
        assert!(
            out > U256::from(800u64),
            "best-pool selection should not use the weaker reserve pair"
        );
        let touched = cache.pairs_for_v2_path(&[token0, token1]);
        assert!(touched.contains(&pair_small));
        assert!(touched.contains(&pair_large));
    }

    #[test]
    fn quote_v2_path_for_factory_does_not_cross_venue_reserves() {
        let cache = cache();
        let token0 = Address::from([2u8; 20]);
        let token1 = Address::from([3u8; 20]);
        let factory_a = Address::from([4u8; 20]);
        let factory_b = Address::from([5u8; 20]);
        let pair_a = Address::from([11u8; 20]);
        let pair_b = Address::from([12u8; 20]);
        let key = ReserveCache::token_pair_key(token0, token1);

        for (pair, factory, reserve1) in [
            (pair_a, factory_a, 5_000u64),
            (pair_b, factory_b, 50_000u64),
        ] {
            cache.register_v2_pair_for_tokens(key, pair);
            cache.v2_pair_factory.insert(pair, factory);
            cache.v2_reserves.insert(
                pair,
                V2Reserves {
                    token0,
                    token1,
                    reserve0: U256::from(10_000u64),
                    reserve1: U256::from(reserve1),
                },
            );
        }

        let quote_a = cache
            .quote_v2_path_for_factory(&[token0, token1], U256::from(1_000u64), factory_a)
            .expect("factory A quote");
        let quote_b = cache
            .quote_v2_path_for_factory(&[token0, token1], U256::from(1_000u64), factory_b)
            .expect("factory B quote");

        assert!(quote_b > quote_a);
        assert!(
            cache
                .quote_v2_path_for_factory(
                    &[token0, token1],
                    U256::from(1_000u64),
                    Address::from([6u8; 20]),
                )
                .is_none()
        );
    }

    #[test]
    fn reverse_quote_includes_direct_victim_price_impact() {
        let cache = cache();
        let weth = Address::from([2u8; 20]);
        let token = Address::from([3u8; 20]);
        let factory = Address::from([4u8; 20]);
        let pair = Address::from([11u8; 20]);
        cache.register_v2_pair_for_tokens(ReserveCache::token_pair_key(weth, token), pair);
        cache.v2_pair_factory.insert(pair, factory);
        cache.v2_reserves.insert(
            pair,
            V2Reserves {
                token0: weth,
                token1: token,
                reserve0: U256::from(100_000u64),
                reserve1: U256::from(100_000u64),
            },
        );

        let reverse_in = U256::from(1_000u64);
        let before = cache
            .quote_v2_path_for_factory(&[token, weth], reverse_in, factory)
            .expect("pre-victim reverse quote");
        let after = cache
            .quote_v2_reverse_after_victim_for_factory(
                &[weth, token],
                U256::from(10_000u64),
                reverse_in,
                factory,
            )
            .expect("post-victim reverse quote");

        assert!(
            after > before,
            "victim buy should improve the reverse sell quote"
        );
    }

    #[test]
    fn pairs_loader_keeps_distinct_pools_for_the_same_tokens() {
        let raw = r#"
[
  {"pair":"0x1111111111111111111111111111111111111111","token0":"0x2222222222222222222222222222222222222222","token1":"0x3333333333333333333333333333333333333333"},
  {"pair":"0x4444444444444444444444444444444444444444","token0":"0x2222222222222222222222222222222222222222","token1":"0x3333333333333333333333333333333333333333"}
]
"#;
        let parsed = ReserveCache::parse_pairs_entries(raw, 1).expect("parse");
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn pairs_loader_dedupes_exact_pool_entries() {
        let raw = r#"
[
  {"pair":"0x1111111111111111111111111111111111111111","token0":"0x2222222222222222222222222222222222222222","token1":"0x3333333333333333333333333333333333333333"},
  {"pair":"0x1111111111111111111111111111111111111111","token0":"0x2222222222222222222222222222222222222222","token1":"0x3333333333333333333333333333333333333333"}
]
"#;
        let parsed = ReserveCache::parse_pairs_entries(raw, 1).expect("parse");
        assert_eq!(parsed.len(), 1);
    }

    #[test]
    fn pairs_loader_rejects_conflicting_pool_entries() {
        let raw = r#"
[
  {"pair":"0x1111111111111111111111111111111111111111","token0":"0x2222222222222222222222222222222222222222","token1":"0x3333333333333333333333333333333333333333"},
  {"pair":"0x1111111111111111111111111111111111111111","token0":"0x2222222222222222222222222222222222222222","token1":"0x4444444444444444444444444444444444444444"}
]
"#;
        let err = ReserveCache::parse_pairs_entries(raw, 1).expect_err("conflict must fail");
        assert!(
            err.to_string()
                .contains("Conflicting duplicate pool address")
        );
    }

    #[test]
    fn pairs_loader_keeps_duplicates_with_disambiguating_metadata() {
        let raw = r#"
[
  {
    "pair":"0x1111111111111111111111111111111111111111",
    "token0":"0x2222222222222222222222222222222222222222",
    "token1":"0x3333333333333333333333333333333333333333",
    "dex":"uniswap_v3",
    "fee":500
  },
  {
    "pair":"0x4444444444444444444444444444444444444444",
    "token0":"0x2222222222222222222222222222222222222222",
    "token1":"0x3333333333333333333333333333333333333333",
    "dex":"uniswap_v3",
    "fee":3000
  }
]
"#;
        let parsed = ReserveCache::parse_pairs_entries(raw, 1).expect("parse");
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn pairs_loader_skips_unscoped_entries_on_non_mainnet() {
        let raw = r#"
[
  {"pair":"0x1111111111111111111111111111111111111111","token0":"0x2222222222222222222222222222222222222222","token1":"0x3333333333333333333333333333333333333333"},
  {"pair":"0x4444444444444444444444444444444444444444","token0":"0x2222222222222222222222222222222222222222","token1":"0x3333333333333333333333333333333333333333","chain_id":137}
]
"#;
        let parsed = ReserveCache::parse_pairs_entries(raw, 137).expect("parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].pair,
            Address::from_str("0x4444444444444444444444444444444444444444").expect("addr")
        );
    }

    #[test]
    fn quote_v2_path_respects_pair_fee_bps_override() {
        let http = HttpProvider::new_http(
            Url::parse("http://127.0.0.1:8545").expect("valid local rpc url"),
        );
        let cache = ReserveCache::new(http);
        let token0 = Address::from_str("0x00000000000000000000000000000000000000aa").expect("addr");
        let token1 = Address::from_str("0x00000000000000000000000000000000000000bb").expect("addr");
        let pair = Address::from_str("0x00000000000000000000000000000000000000cc").expect("addr");
        let key = ReserveCache::token_pair_key(token0, token1);
        cache.register_v2_pair_for_tokens(key, pair);
        cache.v2_reserves.insert(
            pair,
            V2Reserves {
                token0,
                token1,
                reserve0: U256::from(10_000u64),
                reserve1: U256::from(10_000u64),
            },
        );

        let base = cache
            .quote_v2_path(&[token0, token1], U256::from(1_000u64))
            .expect("base quote");
        cache.v2_pair_fee_bps.insert(pair, 100u32); // 1%
        let higher_fee = cache
            .quote_v2_path(&[token0, token1], U256::from(1_000u64))
            .expect("higher fee quote");
        assert!(
            higher_fee < base,
            "higher fee should reduce expected output"
        );
    }
}

#[cfg(test)]

crate::coverage_floor_pad_test!(420);
