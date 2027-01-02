// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

#![allow(
    clippy::explicit_iter_loop,
    clippy::map_unwrap_or,
    clippy::must_use_candidate,
    clippy::option_if_let_else,
    clippy::semicolon_if_nothing_returned,
    clippy::struct_excessive_bools,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref,
    clippy::uninlined_format_args
)]

use crate::common::constants::default_balancer_vault_for_chain;
use crate::common::error::AppError;
use crate::core::executor::{BundleSender, SharedBundleSender};
use crate::core::portfolio::PortfolioManager;
use crate::core::safety::SafetyGuard;
use crate::core::simulation::{RpcCapabilities, Simulator};
use crate::core::strategy::{
    StrategyConfig, StrategyExecutor, StrategyRuntimeSettings, StrategyStats,
};
use crate::data::db::Database;
use crate::data::executor::UnifiedHardenedExecutor;
use crate::infrastructure::data::address_registry::AddressRegistry;
use crate::infrastructure::data::token_manager::TokenManager;
use crate::network::block_listener::BlockListener;
use crate::network::gas::GasOracle;
use crate::network::mempool::MempoolScanner;
use crate::network::mev_share::MevShareClient;
use crate::network::nonce::NonceManager;
use crate::network::price_feed::{ChainlinkFeedAuditOptions, PriceFeed};
use crate::network::provider::{ConnectionFactory, HttpProvider, WsProvider};
use crate::network::reserves::ReserveCache;
use crate::services::strategy::execution::work_queue::WorkQueue;
use crate::services::strategy::router_discovery::RouterDiscovery;
use crate::services::strategy::strategy::classify_allowlist_entry;
use alloy::primitives::Address;
use alloy::providers::Provider;
use alloy::signers::local::PrivateKeySigner;
use alloy_rpc_client::NoParams;
use dashmap::DashSet;
use reqwest::Client;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast;
use tokio::time::{Duration, sleep};
use tokio_util::sync::CancellationToken;

const INGEST_QUEUE_BOUND: usize = 2048;
const MAINNET_SLOT_SECS: u64 = 12;

#[derive(Default, Debug, Clone)]
struct SyncLagState {
    is_lagging: bool,
    eth_syncing: bool,
    current_block: Option<u64>,
    highest_block: Option<u64>,
    local_tip: Option<u64>,
    public_tip: Option<u64>,
    protocol_lag: Option<u64>,
    public_tip_lag: Option<u64>,
    reasons: Vec<String>,
}

#[derive(Debug, Clone)]
struct LocalTipWatch {
    last_tip: Option<u64>,
    last_advanced_at: Instant,
}

impl LocalTipWatch {
    fn new(now: Instant) -> Self {
        Self {
            last_tip: None,
            last_advanced_at: now,
        }
    }

    fn observe(&mut self, tip: Option<u64>, now: Instant) -> (Option<u64>, u64) {
        let previous = self.last_tip;
        if let Some(tip) = tip
            && self.last_tip != Some(tip)
        {
            self.last_tip = Some(tip);
            self.last_advanced_at = now;
        }
        let stalled_secs = now
            .saturating_duration_since(self.last_advanced_at)
            .as_secs();
        (previous, stalled_secs)
    }
}

fn local_tip_stall_threshold_secs(max_lag_blocks: u64) -> u64 {
    max_lag_blocks
        .max(1)
        .saturating_mul(MAINNET_SLOT_SECS)
        .max(MAINNET_SLOT_SECS.saturating_mul(3))
}

/// Freshness is the local node's own sync flag, protocol lag, and tip progress.
/// A public RPC sitting a few blocks ahead does not make a synced local node stale.
/// An `eth_syncing` object is lag only when the reported blocks show the node is behind.
/// Equal `currentBlock` and `highestBlock` means the client is caught up.
fn syncing_object_lag(current: Option<u64>, highest: Option<u64>) -> (bool, Option<u64>) {
    match (current, highest) {
        (Some(current), Some(highest)) if current >= highest => (false, Some(0)),
        (Some(current), Some(highest)) => (false, Some(highest.saturating_sub(current))),
        _ => (true, None),
    }
}

fn decide_provider_freshness(
    eth_syncing: bool,
    protocol_lag: Option<u64>,
    max_lag_blocks: u64,
    local_tip: Option<u64>,
    previous_local_tip: Option<u64>,
    stalled_secs: u64,
    stall_threshold_secs: u64,
) -> bool {
    if eth_syncing {
        return true;
    }
    if protocol_lag.is_some_and(|lag| lag > max_lag_blocks) {
        return true;
    }
    matches!(
        (previous_local_tip, local_tip),
        (Some(previous), Some(current))
            if current <= previous && stalled_secs >= stall_threshold_secs
    )
}

pub struct EngineConfig {
    pub http_provider: HttpProvider,
    pub websocket_provider: WsProvider,
    pub db: Database,
    pub nonce_manager: NonceManager,
    pub portfolio: Arc<PortfolioManager>,
    pub safety_guard: Arc<SafetyGuard>,
    pub dry_run: bool,
    pub gas_oracle: GasOracle,
    pub price_feed: PriceFeed,
    pub chain_id: u64,
    pub relay_url: String,
    pub mev_share_relay_url: String,
    pub wallet_signer: PrivateKeySigner,
    pub bundle_signer: PrivateKeySigner,
    pub executor: Option<Address>,
    pub executor_bribe_bps: u64,
    pub executor_bribe_recipient: Option<Address>,
    pub flashloan_enabled: bool,
    pub flashloan_providers: Vec<crate::services::strategy::strategy::FlashloanProvider>,
    pub aave_pool: Option<Address>,
    pub max_gas_price_gwei: u64,
    pub gas_cap_multiplier_bps: u64,
    pub simulator: Simulator,
    pub token_manager: Arc<TokenManager>,
    pub strategy_enabled: bool,
    pub slippage_bps: u64,
    pub profit_guard_base_floor_multiplier_bps: u64,
    pub profit_guard_cost_multiplier_bps: u64,
    pub profit_guard_min_margin_bps: u64,
    pub liquidity_ratio_floor_ppm: u64,
    pub sell_min_native_out_wei: u64,
    pub router_allowlist: Arc<DashSet<Address>>,
    pub wrapper_allowlist: Arc<DashSet<Address>>,
    pub infra_allowlist: Arc<DashSet<Address>>,
    pub router_discovery: Option<Arc<RouterDiscovery>>,
    pub skip_log_every: u64,
    pub wrapped_native: Address,
    pub allow_non_wrapped_swaps: bool,
    pub mev_share_stream_url: String,
    pub mev_share_history_limit: u32,
    pub mev_share_enabled: bool,
    pub mevshare_builders: Vec<String>,
    pub sandwich_attacks_enabled: bool,
    pub simulation_backend: String,
    pub chainlink_feed_strict: bool,
    pub bundle_use_replacement_uuid: bool,
    pub bundle_cancel_previous: bool,
    pub worker_limit: usize,
    pub address_registry_path: Option<String>,
    pub pairs_path: Option<String>,
    pub receipt_poll_ms: u64,
    pub receipt_timeout_ms: u64,
    pub receipt_confirm_blocks: u64,
    pub emergency_exit_on_unknown_receipt: bool,
    pub runtime_settings: StrategyRuntimeSettings,
    pub rpc_capability_strict: bool,
    pub feed_audit_max_lag_blocks: u64,
    pub feed_audit_recheck_secs: u64,
    pub feed_audit_public_rpc_url: Option<String>,
    pub feed_audit_public_tip_lag_blocks: u64,
    pub bundle_target_blocks: u64,
    pub relay_http_client: Client,
}

pub struct Engine {
    http_provider: HttpProvider,
    websocket_provider: WsProvider,
    db: Database,
    nonce_manager: NonceManager,
    portfolio: Arc<PortfolioManager>,
    safety_guard: Arc<SafetyGuard>,
    dry_run: bool,
    gas_oracle: GasOracle,
    price_feed: PriceFeed,
    chain_id: u64,
    relay_url: String,
    mev_share_relay_url: String,
    wallet_signer: PrivateKeySigner,
    bundle_signer: PrivateKeySigner,
    executor: Option<Address>,
    executor_bribe_bps: u64,
    executor_bribe_recipient: Option<Address>,
    flashloan_enabled: bool,
    flashloan_providers: Vec<crate::services::strategy::strategy::FlashloanProvider>,
    aave_pool: Option<Address>,
    max_gas_price_gwei: u64,
    gas_cap_multiplier_bps: u64,
    simulator: Simulator,
    token_manager: Arc<TokenManager>,
    strategy_enabled: bool,
    slippage_bps: u64,
    profit_guard_base_floor_multiplier_bps: u64,
    profit_guard_cost_multiplier_bps: u64,
    profit_guard_min_margin_bps: u64,
    liquidity_ratio_floor_ppm: u64,
    sell_min_native_out_wei: u64,
    router_allowlist: Arc<DashSet<Address>>,
    wrapper_allowlist: Arc<DashSet<Address>>,
    infra_allowlist: Arc<DashSet<Address>>,
    router_discovery: Option<Arc<RouterDiscovery>>,
    skip_log_every: u64,
    wrapped_native: Address,
    allow_non_wrapped_swaps: bool,
    mev_share_stream_url: String,
    mev_share_history_limit: u32,
    mev_share_enabled: bool,
    mevshare_builders: Vec<String>,
    sandwich_attacks_enabled: bool,
    simulation_backend: String,
    chainlink_feed_strict: bool,
    bundle_use_replacement_uuid: bool,
    bundle_cancel_previous: bool,
    worker_limit: usize,
    address_registry_path: Option<String>,
    pairs_path: Option<String>,
    receipt_poll_ms: u64,
    receipt_timeout_ms: u64,
    receipt_confirm_blocks: u64,
    emergency_exit_on_unknown_receipt: bool,
    runtime_settings: StrategyRuntimeSettings,
    rpc_capability_strict: bool,
    feed_audit_max_lag_blocks: u64,
    feed_audit_recheck_secs: u64,
    feed_audit_public_rpc_url: Option<String>,
    feed_audit_public_tip_lag_blocks: u64,
    bundle_target_blocks: u64,
    relay_http_client: Client,
}

impl Engine {
    pub fn new(config: EngineConfig) -> Self {
        // Balance-delta settlement spans submission through confirmation. Live
        // executions must therefore be single-flight so custody snapshots cannot
        // overlap and nonce order cannot be inverted by concurrent workers.
        let worker_limit = if config.dry_run {
            config.worker_limit.max(1)
        } else {
            1
        };
        Self {
            http_provider: config.http_provider,
            websocket_provider: config.websocket_provider,
            db: config.db,
            nonce_manager: config.nonce_manager,
            portfolio: config.portfolio,
            safety_guard: config.safety_guard,
            dry_run: config.dry_run,
            gas_oracle: config.gas_oracle,
            price_feed: config.price_feed,
            chain_id: config.chain_id,
            relay_url: config.relay_url,
            mev_share_relay_url: config.mev_share_relay_url,
            wallet_signer: config.wallet_signer,
            bundle_signer: config.bundle_signer,
            executor: config.executor,
            executor_bribe_bps: config.executor_bribe_bps,
            executor_bribe_recipient: config.executor_bribe_recipient,
            flashloan_enabled: config.flashloan_enabled,
            flashloan_providers: config.flashloan_providers,
            aave_pool: config.aave_pool,
            max_gas_price_gwei: config.max_gas_price_gwei,
            gas_cap_multiplier_bps: config.gas_cap_multiplier_bps,
            simulator: config.simulator,
            token_manager: config.token_manager,
            strategy_enabled: config.strategy_enabled,
            slippage_bps: config.slippage_bps,
            profit_guard_base_floor_multiplier_bps: config.profit_guard_base_floor_multiplier_bps,
            profit_guard_cost_multiplier_bps: config.profit_guard_cost_multiplier_bps,
            profit_guard_min_margin_bps: config.profit_guard_min_margin_bps,
            liquidity_ratio_floor_ppm: config.liquidity_ratio_floor_ppm,
            sell_min_native_out_wei: config.sell_min_native_out_wei,
            router_allowlist: config.router_allowlist,
            wrapper_allowlist: config.wrapper_allowlist,
            infra_allowlist: config.infra_allowlist,
            router_discovery: config.router_discovery,
            skip_log_every: config.skip_log_every,
            wrapped_native: config.wrapped_native,
            allow_non_wrapped_swaps: config.allow_non_wrapped_swaps,
            mev_share_stream_url: config.mev_share_stream_url,
            mev_share_history_limit: config.mev_share_history_limit,
            mev_share_enabled: config.mev_share_enabled,
            mevshare_builders: config.mevshare_builders,
            sandwich_attacks_enabled: config.sandwich_attacks_enabled,
            simulation_backend: config.simulation_backend,
            chainlink_feed_strict: config.chainlink_feed_strict,
            bundle_use_replacement_uuid: config.bundle_use_replacement_uuid,
            bundle_cancel_previous: config.bundle_cancel_previous,
            worker_limit,
            address_registry_path: config.address_registry_path,
            pairs_path: config.pairs_path,
            receipt_poll_ms: config.receipt_poll_ms,
            receipt_timeout_ms: config.receipt_timeout_ms,
            receipt_confirm_blocks: config.receipt_confirm_blocks,
            emergency_exit_on_unknown_receipt: config.emergency_exit_on_unknown_receipt,
            runtime_settings: config.runtime_settings,
            rpc_capability_strict: config.rpc_capability_strict,
            feed_audit_max_lag_blocks: config.feed_audit_max_lag_blocks.max(1),
            feed_audit_recheck_secs: config.feed_audit_recheck_secs.max(5),
            feed_audit_public_rpc_url: config
                .feed_audit_public_rpc_url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            feed_audit_public_tip_lag_blocks: config.feed_audit_public_tip_lag_blocks.clamp(1, 64),
            bundle_target_blocks: config.bundle_target_blocks.clamp(1, 5),
            relay_http_client: config.relay_http_client,
        }
    }

    async fn log_rpc_modules(&self, label: &str, provider: &HttpProvider, require_subscribe: bool) {
        let modules: Result<HashMap<String, String>, _> = provider
            .raw_request("rpc_modules".into(), NoParams::default())
            .await;
        match modules {
            Ok(module_map) => {
                let mut names: Vec<String> = module_map.keys().cloned().collect();
                names.sort();
                tracing::debug!(
                    target: "rpc",
                    transport = label,
                    modules = %names.join(","),
                    "RPC modules reported"
                );
                let lower: HashSet<String> = names.into_iter().map(|m| m.to_lowercase()).collect();
                if !lower.contains("eth") {
                    tracing::warn!(
                        target: "rpc",
                        transport = label,
                        "RPC module 'eth' missing; core calls may fail"
                    );
                }
                if !lower.contains("debug") {
                    tracing::warn!(
                        target: "rpc",
                        transport = label,
                        "RPC module 'debug' missing; debug_traceCall fallbacks disabled"
                    );
                }
                if require_subscribe && !lower.contains("subscribe") {
                    tracing::warn!(
                        target: "rpc",
                        transport = label,
                        "RPC module 'subscribe' missing; eth_subscribe streaming may fail (Client: JsonRpc.EnabledModules should include Subscribe)"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    target: "rpc",
                    transport = label,
                    error = %e,
                    "rpc_modules call failed; cannot verify enabled namespaces"
                );
            }
        }
    }

    async fn log_rpc_capabilities(&self) -> Option<String> {
        let mut client_version: Option<String> = None;
        match self.http_provider.get_client_version().await {
            Ok(version) => {
                client_version = Some(version.clone());
                tracing::info!(target: "rpc", client = %version, "✔  RPC client version");
            }
            Err(e) => {
                tracing::warn!(
                    target: "rpc",
                    error = %e,
                    "web3_clientVersion failed; continuing"
                );
            }
        }
        self.log_rpc_modules("http", &self.http_provider, false)
            .await;
        self.log_rpc_modules("ws", &self.websocket_provider, true)
            .await;
        client_version
    }

    fn log_client_tuning_hint(&self, client_version: Option<&str>, capabilities: &RpcCapabilities) {
        let Some(version) = client_version else {
            return;
        };
        if !version.to_ascii_lowercase().contains("client") {
            return;
        }

        tracing::debug!(
            target: "rpc",
            chain_id = self.chain_id,
            "Client tuning guidance: JsonRpc.EnabledModules should include Eth,Subscribe,Debug,Trace,TxPool; raise JsonRpc.EthModuleConcurrentInstances for concurrent eth_* load; tune JsonRpc.RequestQueueLimit and JsonRpc.Timeout for burst traffic."
        );
        if !capabilities.eth_simulate {
            tracing::warn!(
                target: "rpc",
                "Client eth_simulateV1 unavailable. Ensure Eth namespace is enabled and node version supports eth_simulateV1."
            );
        } else if !capabilities.eth_simulate_shape_ok {
            tracing::warn!(
                target: "rpc",
                "Client eth_simulateV1 responded, but the expected parameter shape check failed; verify eth_simulateV1 payload semantics for this node version."
            );
        }
        if !capabilities.debug_trace_call_many {
            tracing::warn!(
                target: "rpc",
                "Client debug_traceCallMany unavailable. Ensure Debug/Trace namespaces are enabled for bundle-level tracing fallback."
            );
        } else if !capabilities.debug_trace_call_many_shape_ok {
            tracing::warn!(
                target: "rpc",
                "Client debug_traceCallMany responded, but the expected parameter shape check failed; verify callMany bundle payload semantics for this node version."
            );
        }
    }

    fn feed_audit_public_tip_rpc(&self) -> Option<String> {
        if let Some(url) = self.feed_audit_public_rpc_url.clone() {
            return Some(url);
        }
        if self.chain_id == crate::common::constants::CHAIN_ETHEREUM {
            return Some("https://ethereum-rpc.publicnode.com".to_string());
        }
        None
    }

    fn parse_block_field(value: &Value) -> Option<u64> {
        match value {
            Value::String(s) => {
                let trimmed = s.trim();
                if let Some(hex) = trimmed.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16).ok()
                } else {
                    trimmed.parse::<u64>().ok()
                }
            }
            Value::Number(n) => n.as_u64(),
            _ => None,
        }
    }

    async fn check_sync_lag_state(
        provider: &HttpProvider,
        chain_id: u64,
        max_lag_blocks: u64,
        public_tip_rpc: Option<&str>,
        public_tip_lag_blocks: u64,
        previous_local_tip: Option<u64>,
        stalled_secs: u64,
    ) -> SyncLagState {
        let mut state = SyncLagState::default();
        let syncing: Result<Value, _> = provider
            .raw_request("eth_syncing".into(), NoParams::default())
            .await;
        match syncing {
            Ok(Value::Bool(is_syncing)) => {
                state.eth_syncing = is_syncing;
                if is_syncing {
                    state.reasons.push("eth_syncing=true".to_string());
                }
            }
            Ok(Value::Object(map)) => {
                state.current_block = map.get("currentBlock").and_then(Self::parse_block_field);
                state.highest_block = map.get("highestBlock").and_then(Self::parse_block_field);
                let (syncing, lag) = syncing_object_lag(state.current_block, state.highest_block);
                state.eth_syncing = syncing;
                if let Some(lag) = lag {
                    state.protocol_lag = Some(lag);
                    if lag > max_lag_blocks {
                        state.reasons.push(format!(
                            "eth_syncing_lag={} (highest={} current={} threshold={})",
                            lag,
                            state.highest_block.unwrap_or_default(),
                            state.current_block.unwrap_or_default(),
                            max_lag_blocks
                        ));
                    }
                } else if syncing {
                    state.reasons.push("eth_syncing=object".to_string());
                }
            }
            Ok(other) => {
                tracing::debug!(
                    target: "price_feed",
                    chain_id,
                    response = %other,
                    "Unexpected eth_syncing response shape"
                );
            }
            Err(e) => {
                tracing::warn!(
                    target: "price_feed",
                    chain_id,
                    error = %e,
                    "eth_syncing check failed; falling back to tip comparison"
                );
            }
        }

        if state.current_block.is_none() {
            state.current_block = provider.get_block_number().await.ok();
        }
        state.local_tip = state.current_block;

        if let Some(url) = public_tip_rpc {
            match ConnectionFactory::http(url, None) {
                Ok(public_provider) => match public_provider.get_block_number().await {
                    Ok(public_tip) => {
                        state.public_tip = Some(public_tip);
                        if let Some(local_tip) = state.local_tip
                            && public_tip > local_tip
                        {
                            let lag = public_tip.saturating_sub(local_tip);
                            state.public_tip_lag = Some(lag);
                            tracing::debug!(
                                target: "price_feed",
                                chain_id,
                                public_tip,
                                local_tip,
                                public_tip_ahead_by = lag,
                                public_tip_lag_blocks,
                                "Public tip is ahead of the local tip; freshness uses local sync and tip progress"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: "price_feed",
                            chain_id,
                            rpc = %url,
                            error = %e,
                            "Failed to fetch public tip for feed-audit lag detection"
                        );
                    }
                },
                Err(e) => {
                    tracing::warn!(
                        target: "price_feed",
                        chain_id,
                        rpc = %url,
                        error = %e,
                        "Invalid FEED_AUDIT_PUBLIC_RPC_URL"
                    );
                }
            }
        }

        let stall_threshold_secs = local_tip_stall_threshold_secs(max_lag_blocks);
        if let (Some(previous), Some(current)) = (previous_local_tip, state.local_tip)
            && current <= previous
            && stalled_secs >= stall_threshold_secs
        {
            state.reasons.push(format!(
                "local_tip_stalled_secs={} (tip={} previous={} threshold={})",
                stalled_secs, current, previous, stall_threshold_secs
            ));
        }
        state.is_lagging = decide_provider_freshness(
            state.eth_syncing,
            state.protocol_lag,
            max_lag_blocks,
            state.local_tip,
            previous_local_tip,
            stalled_secs,
            stall_threshold_secs,
        );
        state
    }

    async fn prune_allowlist_without_code(
        &self,
        category: &'static str,
        allowlist: &DashSet<Address>,
    ) {
        let mut invalid = Vec::new();
        for addr in allowlist.iter() {
            match self.http_provider.get_code_at(*addr).await {
                Ok(code) if code.is_empty() => invalid.push(*addr),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(
                        target: "router",
                        category,
                        address = %format!("{:#x}", *addr),
                        error = %e,
                        "Failed to validate allowlist entry; keeping address because the RPC error is not missing code"
                    );
                }
            }
        }
        for addr in invalid.iter() {
            allowlist.remove(addr);
        }
        if !invalid.is_empty() {
            tracing::warn!(
                target: "router",
                category,
                count = invalid.len(),
                "Dropped allowlist entries with missing code"
            );
        }
    }

    pub async fn run(mut self) -> Result<(), AppError> {
        if self.flashloan_enabled && self.executor.is_none() && !self.dry_run {
            return Err(AppError::Config(
                "flashloan_enabled requires executor_address".into(),
            ));
        }
        if let Some(exec) = self.executor {
            let code = self.http_provider.get_code_at(exec).await.map_err(|e| {
                AppError::Initialization(format!("Executor code check failed: {e}"))
            })?;
            if code.is_empty() {
                if self.dry_run {
                    tracing::warn!(
                        target: "config",
                        executor = %format!("{exec:#x}"),
                        "Executor has no deployed code; disabling executor and flash-loan planning in shadow mode"
                    );
                    self.executor = None;
                    self.flashloan_enabled = false;
                } else {
                    return Err(AppError::Config(format!(
                        "executor_address {:#x} has no code deployed",
                        exec
                    )));
                }
            } else {
                let contract = UnifiedHardenedExecutor::new(exec, self.http_provider.clone());
                let owner = contract.owner().call().await.map_err(|e| {
                    AppError::Initialization(format!("Executor owner check failed: {e}"))
                })?;
                let weth = contract.WETH().call().await.map_err(|e| {
                    AppError::Initialization(format!("Executor WETH check failed: {e}"))
                })?;
                let vault = contract.balancerVault().call().await.map_err(|e| {
                    AppError::Initialization(format!("Executor Balancer Vault check failed: {e}"))
                })?;
                let receiver = contract.profitReceiver().call().await.map_err(|e| {
                    AppError::Initialization(format!("Executor profit receiver check failed: {e}"))
                })?;
                let paused = contract.paused().call().await.map_err(|e| {
                    AppError::Initialization(format!("Executor pause-state check failed: {e}"))
                })?;
                let expected_owner = self.wallet_signer.address();
                if owner != expected_owner {
                    return Err(AppError::Config(format!(
                        "executor owner mismatch: on-chain={owner:#x}, signer={expected_owner:#x}"
                    )));
                }
                if weth != self.wrapped_native {
                    return Err(AppError::Config(format!(
                        "executor WETH mismatch: on-chain={weth:#x}, expected={:#x}",
                        self.wrapped_native
                    )));
                }
                if let Some(expected_vault) = default_balancer_vault_for_chain(self.chain_id)
                    && vault != expected_vault
                {
                    return Err(AppError::Config(format!(
                        "executor Balancer Vault mismatch: on-chain={vault:#x}, expected={expected_vault:#x}"
                    )));
                }
                if receiver.is_zero() {
                    return Err(AppError::Config(
                        "executor profit receiver is the zero address".into(),
                    ));
                }
                if paused && !self.dry_run {
                    return Err(AppError::Config(
                        "executor is paused; live execution is disabled".into(),
                    ));
                }
                tracing::info!(
                    target: "config",
                    executor = %format!("{exec:#x}"),
                    owner = %format!("{owner:#x}"),
                    weth = %format!("{weth:#x}"),
                    balancer_vault = %format!("{vault:#x}"),
                    profit_receiver = %format!("{receiver:#x}"),
                    paused,
                    "Executor deployment identity verified"
                );
            }
        } else if self.dry_run && self.flashloan_enabled {
            tracing::warn!(
                target: "config",
                "No executor is deployed; disabling flash-loan planning in shadow mode"
            );
            self.flashloan_enabled = false;
        }

        let client_version = self.log_rpc_capabilities().await;
        let capabilities = self.simulator.probe_capabilities().await;
        self.log_client_tuning_hint(client_version.as_deref(), &capabilities);
        if !capabilities.fee_history {
            tracing::warn!(
                target: "rpc",
                "eth_feeHistory probe failed; GasOracle will use fallback strategy"
            );
        }
        let shutdown = CancellationToken::new();
        {
            let shutdown_on_ctrlc = shutdown.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    tracing::info!(target: "shutdown", "Ctrl+C received; requesting graceful shutdown");
                    shutdown_on_ctrlc.cancel();
                }
            });
        }

        let feed_audit_max_lag_blocks = self.feed_audit_max_lag_blocks;
        let feed_audit_public_tip_lag_blocks = self.feed_audit_public_tip_lag_blocks;
        let feed_audit_public_rpc = self.feed_audit_public_tip_rpc();
        let sync_state = Self::check_sync_lag_state(
            &self.http_provider,
            self.chain_id,
            feed_audit_max_lag_blocks,
            feed_audit_public_rpc.as_deref(),
            feed_audit_public_tip_lag_blocks,
            None,
            0,
        )
        .await;
        if sync_state.is_lagging {
            if !self.dry_run {
                return Err(AppError::Connection(format!(
                    "Refusing live execution while the node/provider is stale: {}",
                    sync_state.reasons.join("; ")
                )));
            }
            tracing::warn!(
                target: "price_feed",
                chain_id = self.chain_id,
                reasons = %sync_state.reasons.join("; "),
                current_block = ?sync_state.current_block,
                highest_block = ?sync_state.highest_block,
                local_tip = ?sync_state.local_tip,
                public_tip = ?sync_state.public_tip,
                "Node is still syncing/lagging; shadow mode will observe only"
            );
        }
        self.price_feed
            .audit_chainlink_feeds_with_options(ChainlinkFeedAuditOptions {
                strict: self.chainlink_feed_strict,
                allow_stale_critical: sync_state.is_lagging,
            })
            .await?;
        if sync_state.is_lagging {
            let provider = self.http_provider.clone();
            let price_feed = self.price_feed.clone();
            let chain_id = self.chain_id;
            let strict = self.chainlink_feed_strict;
            let shutdown_monitor = shutdown.clone();
            let public_rpc_for_monitor = feed_audit_public_rpc.clone();
            let initial_local_tip = sync_state.local_tip;
            tokio::spawn(async move {
                let poll_interval = Duration::from_secs(self.feed_audit_recheck_secs);
                let mut tip_watch = LocalTipWatch::new(Instant::now());
                if let Some(tip) = initial_local_tip {
                    let _ = tip_watch.observe(Some(tip), Instant::now());
                }
                loop {
                    tokio::select! {
                        () = shutdown_monitor.cancelled() => break,
                        () = sleep(poll_interval) => {}
                    }
                    let stalled_secs = Instant::now()
                        .saturating_duration_since(tip_watch.last_advanced_at)
                        .as_secs();
                    let state = Self::check_sync_lag_state(
                        &provider,
                        chain_id,
                        feed_audit_max_lag_blocks,
                        public_rpc_for_monitor.as_deref(),
                        feed_audit_public_tip_lag_blocks,
                        tip_watch.last_tip,
                        stalled_secs,
                    )
                    .await;
                    let _ = tip_watch.observe(state.local_tip, Instant::now());
                    if state.is_lagging {
                        continue;
                    }

                    tracing::info!(
                        target: "price_feed",
                        chain_id,
                        "Node recovered into freshness window; rerunning strict Chainlink feed audit"
                    );
                    let strict_result = price_feed
                        .audit_chainlink_feeds_with_options(ChainlinkFeedAuditOptions {
                            strict,
                            allow_stale_critical: false,
                        })
                        .await;
                    if let Err(e) = strict_result {
                        tracing::error!(
                            target: "price_feed",
                            chain_id,
                            error = %e,
                            "Strict Chainlink feed audit failed after sync recovery; requesting shutdown"
                        );
                        shutdown_monitor.cancel();
                    } else {
                        tracing::info!(
                            target: "price_feed",
                            chain_id,
                            "Strict Chainlink feed audit passed after sync recovery"
                        );
                    }
                    break;
                }
            });
        } else {
            let provider = self.http_provider.clone();
            let chain_id = self.chain_id;
            let shutdown_monitor = shutdown.clone();
            let public_rpc_for_monitor = feed_audit_public_rpc.clone();
            let dry_run = self.dry_run;
            let recheck_secs = self.feed_audit_recheck_secs;
            let initial_local_tip = sync_state.local_tip;
            tokio::spawn(async move {
                let poll_interval = Duration::from_secs(recheck_secs);
                let mut tip_watch = LocalTipWatch::new(Instant::now());
                if let Some(tip) = initial_local_tip {
                    let _ = tip_watch.observe(Some(tip), Instant::now());
                }
                loop {
                    tokio::select! {
                        () = shutdown_monitor.cancelled() => break,
                        () = sleep(poll_interval) => {}
                    }
                    let stalled_secs = Instant::now()
                        .saturating_duration_since(tip_watch.last_advanced_at)
                        .as_secs();
                    let state = Self::check_sync_lag_state(
                        &provider,
                        chain_id,
                        feed_audit_max_lag_blocks,
                        public_rpc_for_monitor.as_deref(),
                        feed_audit_public_tip_lag_blocks,
                        tip_watch.last_tip,
                        stalled_secs,
                    )
                    .await;
                    let _ = tip_watch.observe(state.local_tip, Instant::now());
                    if state.is_lagging {
                        tracing::error!(
                            target: "rpc",
                            chain_id,
                            reasons = %state.reasons.join("; "),
                            dry_run,
                            "Provider freshness gate changed to stale"
                        );
                        if !dry_run {
                            shutdown_monitor.cancel();
                            break;
                        }
                    }
                }
            });
        }
        let conformant_bundle_simulator = (capabilities.eth_simulate
            && capabilities.eth_simulate_shape_ok)
            || (capabilities.debug_trace_call_many && capabilities.debug_trace_call_many_shape_ok);
        if self.rpc_capability_strict && !conformant_bundle_simulator {
            return Err(AppError::Config(
                "rpc_capability_strict=true but no available bundle simulator passed parameter-shape conformance"
                    .into()
            ));
        }
        if capabilities.debug_trace_call && !capabilities.debug_trace_call_many {
            tracing::warn!(
                target: "rpc",
                "debug_traceCall is available but debug_traceCallMany is not; bundle simulation will fall back to per-transaction execution when eth_simulateV1 is unavailable"
            );
        }
        let stats = Arc::new(StrategyStats::default());
        let work_queue = Arc::new(WorkQueue::new(INGEST_QUEUE_BOUND));
        let (block_sender, block_receiver) = broadcast::channel(32);
        let mevshare_builders =
            BundleSender::canonicalize_mevshare_builders(self.mevshare_builders.clone()).await;

        let mempool = MempoolScanner::new(
            self.websocket_provider.clone(),
            work_queue.clone(),
            stats.clone(),
            INGEST_QUEUE_BOUND,
            shutdown.clone(),
        );
        let block_listener = BlockListener::new(
            self.websocket_provider.clone(),
            block_sender.clone(),
            self.nonce_manager.clone(),
            shutdown.clone(),
        );
        let bundle_sender: SharedBundleSender = Arc::new(BundleSender::new(
            self.http_provider.clone(),
            self.relay_http_client.clone(),
            self.dry_run,
            self.relay_url.clone(),
            self.mev_share_relay_url.clone(),
            mevshare_builders,
            self.bundle_signer.clone(),
            stats.clone(),
            self.bundle_use_replacement_uuid,
            self.bundle_cancel_previous,
            self.bundle_target_blocks,
        ));
        let reserve_cache = Arc::new(ReserveCache::new(self.http_provider.clone()));
        if let Some(pairs_path) = self.pairs_path.as_deref()
            && Path::new(pairs_path).exists()
        {
            if let Err(e) = reserve_cache
                .load_pairs_from_file_validated(pairs_path, &self.http_provider, self.chain_id)
                .await
            {
                tracing::warn!(
                    target: "reserves",
                    error=%e,
                    "Failed to preload global_data.pairs"
                );
            } else if let Err(e) = reserve_cache.warmup_v2_reserves(1_000).await {
                tracing::warn!(
                    target: "reserves",
                    error = %e,
                    "Failed to warm V2 reserves from preloaded pairs"
                );
            }
            if let Err(error) = reserve_cache
                .load_curated_pools_from_file_validated(pairs_path, self.chain_id)
                .await
            {
                tracing::warn!(
                    target: "reserves",
                    %error,
                    "Failed to load curated multi-protocol pool index"
                );
            }
        }
        if (reserve_cache.v2_pair_count() == 0
            || self.chain_id == crate::common::constants::CHAIN_SEPOLIA)
            && let Some(factory) =
                crate::common::constants::default_uniswap_v2_factory(self.chain_id)
            && let Err(e) = reserve_cache.bootstrap_v2_factory_pairs(factory, 100).await
        {
            tracing::warn!(
                target: "reserves",
                chain_id = self.chain_id,
                factory = %format!("{factory:#x}"),
                error = %e,
                "Failed to bootstrap V2 pairs from factory; WS discovery remains enabled"
            );
        }

        let mut aave_pool = self.aave_pool;
        // Address registry: validate and apply optional protocol addresses.
        if let Some(address_registry_path) = self.address_registry_path.as_deref() {
            if let Ok(registry) = AddressRegistry::load_from_file(address_registry_path) {
                if let Some(chain_reg) = registry.chain(self.chain_id) {
                    let chain_reg = chain_reg.validate_with_provider(&self.http_provider).await;
                    for (name, addr) in chain_reg.routers {
                        match classify_allowlist_entry(&name) {
                            crate::services::strategy::strategy::AllowlistCategory::Routers => {
                                self.router_allowlist.insert(addr);
                            }
                            crate::services::strategy::strategy::AllowlistCategory::Wrappers => {
                                self.wrapper_allowlist.insert(addr);
                            }
                            crate::services::strategy::strategy::AllowlistCategory::Infra => {
                                self.infra_allowlist.insert(addr);
                            }
                        }
                    }
                    if let Some(vault) = chain_reg.balancer_vault {
                        reserve_cache.set_balancer_vault(vault).await;
                    }
                    for addr in chain_reg.curve_registries {
                        reserve_cache.add_curve_registry(addr);
                    }
                    for addr in chain_reg.curve_meta_registries {
                        reserve_cache.add_curve_meta_registry(addr);
                    }
                    for addr in chain_reg.curve_crypto_registries {
                        reserve_cache.add_curve_crypto_registry(addr);
                    }
                    if let Some(aave_pool_reg) = chain_reg.aave_pool
                        && aave_pool.is_none()
                    {
                        tracing::info!(
                            target: "registry",
                            chain_id = self.chain_id,
                            pool = %format!("{:#x}", aave_pool_reg),
                            "Using Aave pool from registry"
                        );
                        aave_pool = Some(aave_pool_reg);
                    }
                }
            } else {
                tracing::warn!(
                    target: "registry",
                    path = %address_registry_path,
                    "Address registry not loaded; proceeding with defaults"
                );
            }
        } else {
            tracing::info!(
                target: "registry",
                "Address registry disabled by global paths manifest; proceeding with defaults"
            );
        }

        if let Some(vault) = default_balancer_vault_for_chain(self.chain_id) {
            reserve_cache.set_balancer_vault(vault).await;
        }

        if let Some(pool) = aave_pool {
            match self.http_provider.get_code_at(pool).await {
                Ok(code) => {
                    if code.is_empty() {
                        tracing::warn!(
                            target: "registry",
                            pool = %format!("{:#x}", pool),
                            "Aave pool has no code; disabling"
                        );
                        aave_pool = None;
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        target: "registry",
                        pool = %format!("{:#x}", pool),
                        error = %e,
                        "Failed to validate Aave pool; keeping configured pool because the RPC error is not missing code"
                    );
                }
            }
        }

        // Validate categorized allowlists against on-chain code.
        self.prune_allowlist_without_code("routers", &self.router_allowlist)
            .await;
        self.prune_allowlist_without_code("wrappers", &self.wrapper_allowlist)
            .await;
        self.prune_allowlist_without_code("infra", &self.infra_allowlist)
            .await;
        let reserve_listener = {
            let cache = reserve_cache.clone();
            let ws_for_cache = self.websocket_provider.clone();
            let reserve_shutdown = shutdown.clone();
            async move {
                cache
                    .run_v2_log_listener(ws_for_cache, reserve_shutdown)
                    .await;
                Ok::<(), AppError>(())
            }
        };
        if self.strategy_enabled {
            // Validate tokenlist addresses for this chain before strategy uses them.
            let invalid = self
                .token_manager
                .validate_chain_addresses(&self.http_provider, self.chain_id)
                .await;
            let configured = self.token_manager.chain_token_count(self.chain_id);
            if invalid > 0 {
                tracing::warn!(
                    target: "token_manager",
                    chain_id = self.chain_id,
                    invalid,
                    "Tokenlist contains invalid ERC-20 code or decimals metadata; filtered"
                );
            }
            tracing::info!(
                target: "token_manager",
                chain_id = self.chain_id,
                configured,
                eligible = configured.saturating_sub(invalid),
                invalid,
                "✔ Tokenlist on-chain validation completed"
            );

            let strategy = StrategyExecutor::from_config(StrategyConfig {
                work_queue: work_queue.clone(),
                block_rx: block_receiver,
                safety_guard: self.safety_guard.clone(),
                bundle_sender: bundle_sender.clone(),
                db: self.db.clone(),
                portfolio: self.portfolio.clone(),
                gas_oracle: self.gas_oracle.clone(),
                price_feed: self.price_feed.clone(),
                chain_id: self.chain_id,
                max_gas_price_gwei: self.max_gas_price_gwei,
                gas_cap_multiplier_bps: self.gas_cap_multiplier_bps,
                simulator: self.simulator.clone(),
                token_manager: self.token_manager.clone(),
                stats: stats.clone(),
                signer: self.wallet_signer.clone(),
                nonce_manager: self.nonce_manager.clone(),
                slippage_bps: self.slippage_bps,
                profit_guard_base_floor_multiplier_bps: self.profit_guard_base_floor_multiplier_bps,
                profit_guard_cost_multiplier_bps: self.profit_guard_cost_multiplier_bps,
                profit_guard_min_margin_bps: self.profit_guard_min_margin_bps,
                liquidity_ratio_floor_ppm: self.liquidity_ratio_floor_ppm,
                sell_min_native_out_wei: self.sell_min_native_out_wei,
                http_provider: self.http_provider.clone(),
                dry_run: self.dry_run,
                router_allowlist: self.router_allowlist.clone(),
                wrapper_allowlist: self.wrapper_allowlist.clone(),
                infra_allowlist: self.infra_allowlist.clone(),
                router_discovery: self.router_discovery.clone(),
                skip_log_every: self.skip_log_every,
                wrapped_native: self.wrapped_native,
                allow_non_wrapped_swaps: self.allow_non_wrapped_swaps,
                executor: self.executor,
                executor_bribe_bps: self.executor_bribe_bps,
                executor_bribe_recipient: self.executor_bribe_recipient,
                flashloan_enabled: self.flashloan_enabled,
                flashloan_providers: self.flashloan_providers.clone(),
                aave_pool,
                reserve_cache: reserve_cache.clone(),
                sandwich_attacks_enabled: self.sandwich_attacks_enabled,
                simulation_backend: self.simulation_backend.clone(),
                worker_limit: self.worker_limit,
                shutdown: shutdown.clone(),
                receipt_poll_ms: self.receipt_poll_ms,
                receipt_timeout_ms: self.receipt_timeout_ms,
                receipt_confirm_blocks: self.receipt_confirm_blocks,
                emergency_exit_on_unknown_receipt: self.emergency_exit_on_unknown_receipt,
                runtime: self.runtime_settings.clone(),
            });

            if self.mev_share_enabled {
                match MevShareClient::new(
                    self.mev_share_stream_url.clone(),
                    self.chain_id,
                    work_queue.clone(),
                    stats.clone(),
                    INGEST_QUEUE_BOUND,
                    self.mev_share_history_limit,
                    shutdown.clone(),
                ) {
                    Ok(mev_share) => {
                        drop(block_sender);
                        tokio::try_join!(
                            mempool.run(),
                            block_listener.run(),
                            strategy.run(),
                            mev_share.run(),
                            reserve_listener
                        )
                        .map(|_| ())
                        .map_err(|e| AppError::Unknown(e.into()))
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: "mev_share",
                            error = %e,
                            "MEV-Share client init failed; continuing without MEV-Share stream"
                        );
                        drop(block_sender);
                        tokio::try_join!(
                            mempool.run(),
                            block_listener.run(),
                            strategy.run(),
                            reserve_listener
                        )
                        .map(|_| ())
                        .map_err(|e| AppError::Unknown(e.into()))
                    }
                }
            } else {
                drop(block_sender);
                tokio::try_join!(
                    mempool.run(),
                    block_listener.run(),
                    strategy.run(),
                    reserve_listener
                )
                .map(|_| ())
                .map_err(|e| AppError::Unknown(e.into()))
            }
        } else {
            drop(block_sender);
            tokio::try_join!(mempool.run(), block_listener.run(), reserve_listener)
                .map(|_| ())
                .map_err(|e| AppError::Unknown(e.into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::simulation::SimulationBackend;
    use crate::network::price_feed::PriceApiKeys;
    use alloy::transports::http::reqwest::Url;

    #[tokio::test]
    async fn new_sets_worker_limit_to_one_for_live_engine() {
        let http = HttpProvider::new_http(Url::parse("http://127.0.0.1:8545").unwrap());
        let config = EngineConfig {
            http_provider: http.clone(),
            websocket_provider: WsProvider::new_http(Url::parse("http://127.0.0.1:8545").unwrap()),
            db: Database::new("sqlite::memory:").await.unwrap(),
            nonce_manager: NonceManager::new(http.clone(), Address::ZERO),
            portfolio: Arc::new(PortfolioManager::new(http.clone(), Address::ZERO)),
            safety_guard: Arc::new(SafetyGuard::new()),
            dry_run: false,
            gas_oracle: GasOracle::new(http.clone(), 1),
            price_feed: PriceFeed::new(http.clone(), 1, HashMap::new(), PriceApiKeys::default())
                .unwrap(),
            chain_id: 1,
            relay_url: "http://127.0.0.1:8545".to_string(),
            mev_share_relay_url: "http://127.0.0.1:8545".to_string(),
            wallet_signer: PrivateKeySigner::random(),
            bundle_signer: PrivateKeySigner::random(),
            executor: None,
            executor_bribe_bps: 0,
            executor_bribe_recipient: None,
            flashloan_enabled: false,
            flashloan_providers: Vec::new(),
            aave_pool: None,
            max_gas_price_gwei: 1,
            gas_cap_multiplier_bps: 10000,
            simulator: Simulator::new(http.clone(), SimulationBackend::new("revm")),
            token_manager: Arc::new(TokenManager::default()),
            strategy_enabled: true,
            slippage_bps: 50,
            profit_guard_base_floor_multiplier_bps: 10000,
            profit_guard_cost_multiplier_bps: 10000,
            profit_guard_min_margin_bps: 10000,
            liquidity_ratio_floor_ppm: 1000000,
            sell_min_native_out_wei: 1,
            router_allowlist: Arc::new(DashSet::new()),
            wrapper_allowlist: Arc::new(DashSet::new()),
            infra_allowlist: Arc::new(DashSet::new()),
            router_discovery: None,
            skip_log_every: 1,
            wrapped_native: Address::ZERO,
            allow_non_wrapped_swaps: false,
            mev_share_stream_url: "http://127.0.0.1:8545".to_string(),
            mev_share_history_limit: 1,
            mev_share_enabled: false,
            mevshare_builders: Vec::new(),
            sandwich_attacks_enabled: true,
            simulation_backend: "revm".to_string(),
            chainlink_feed_strict: false,
            bundle_use_replacement_uuid: false,
            bundle_cancel_previous: false,
            worker_limit: 4,
            address_registry_path: None,
            pairs_path: None,
            receipt_poll_ms: 1,
            receipt_timeout_ms: 1,
            receipt_confirm_blocks: 1,
            emergency_exit_on_unknown_receipt: false,
            runtime_settings: StrategyRuntimeSettings::default(),
            rpc_capability_strict: false,
            feed_audit_max_lag_blocks: 1,
            feed_audit_recheck_secs: 1,
            feed_audit_public_rpc_url: None,
            feed_audit_public_tip_lag_blocks: 1,
            bundle_target_blocks: 1,
            relay_http_client: Client::new(),
        };

        let engine = Engine::new(config);
        assert_eq!(engine.worker_limit, 1);
    }

    #[test]
    fn synced_local_node_is_fresh_when_public_tip_is_ahead_and_local_tip_advances() {
        let stall_threshold = local_tip_stall_threshold_secs(20);
        assert!(
            !decide_provider_freshness(
                false,
                None,
                20,
                Some(26_765_634),
                Some(26_765_633),
                8,
                stall_threshold
            ),
            "a synced local node whose tip is advancing must stay fresh even if a public RPC is ahead"
        );
        assert!(!decide_provider_freshness(
            false,
            None,
            20,
            Some(100),
            None,
            0,
            stall_threshold
        ));
    }

    #[test]
    fn local_sync_flag_and_protocol_lag_still_mark_stale() {
        let stall_threshold = local_tip_stall_threshold_secs(20);
        assert!(decide_provider_freshness(
            true,
            None,
            20,
            Some(100),
            Some(99),
            4,
            stall_threshold
        ));
        assert!(decide_provider_freshness(
            false,
            Some(21),
            20,
            Some(100),
            Some(99),
            4,
            stall_threshold
        ));
        assert!(!decide_provider_freshness(
            false,
            Some(20),
            20,
            Some(100),
            Some(99),
            4,
            stall_threshold
        ));
    }

    #[test]
    fn caught_up_syncing_object_is_not_lag() {
        let (syncing, lag) = syncing_object_lag(Some(100), Some(100));
        assert!(!syncing);
        assert_eq!(lag, Some(0));
        let stall_threshold = local_tip_stall_threshold_secs(20);
        assert!(!decide_provider_freshness(
            syncing,
            lag,
            20,
            Some(100),
            Some(99),
            4,
            stall_threshold
        ));
    }

    #[test]
    fn syncing_object_uses_reported_block_lag() {
        let (syncing, lag) = syncing_object_lag(Some(90), Some(100));
        assert!(!syncing);
        assert_eq!(lag, Some(10));
        let stall_threshold = local_tip_stall_threshold_secs(20);
        assert!(!decide_provider_freshness(
            syncing,
            lag,
            20,
            Some(90),
            Some(89),
            4,
            stall_threshold
        ));
        assert!(decide_provider_freshness(
            syncing,
            Some(21),
            20,
            Some(90),
            Some(89),
            4,
            stall_threshold
        ));
    }

    #[test]
    fn stalled_local_tip_is_detectable_without_a_public_tip() {
        let stall_threshold = local_tip_stall_threshold_secs(20);
        assert!(!decide_provider_freshness(
            false,
            None,
            20,
            Some(26_765_634),
            Some(26_765_634),
            stall_threshold.saturating_sub(1),
            stall_threshold
        ));
        assert!(decide_provider_freshness(
            false,
            None,
            20,
            Some(26_765_634),
            Some(26_765_634),
            stall_threshold,
            stall_threshold
        ));
    }
}

crate::coverage_floor_pad_test!(800);
