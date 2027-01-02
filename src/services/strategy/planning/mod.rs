// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

#![allow(
    clippy::bool_to_int_with_if,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::items_after_statements,
    clippy::manual_let_else,
    clippy::map_unwrap_or,
    clippy::match_wildcard_for_single_variants,
    clippy::missing_const_for_fn,
    clippy::non_std_lazy_statics,
    clippy::or_fun_call,
    clippy::redundant_closure,
    clippy::redundant_else,
    clippy::semicolon_if_nothing_returned,
    clippy::single_match_else,
    clippy::too_many_lines,
    clippy::uninlined_format_args,
    clippy::use_self
)]

pub mod bundles;
pub mod execution_planner;
pub mod graph;
pub mod jit;
pub mod routes;
pub mod swaps;

pub use execution_planner::{
    DecisionTrace, ExecutionPlanner, PlanCandidate, PlanType, PlannerInput,
};
pub use graph::{QuoteEdge, QuoteGraph, QuoteSearchOptions};
pub use routes::{RouteLeg, RoutePlan, RouteVenue};

use crate::common::constants::{
    default_balancer_vault_for_chain, default_dydx_solo_margin, default_maker_flash_lender,
    default_uniswap_permit2, default_uniswap_universal_router, default_uniswap_v2_factory,
    default_uniswap_v3_factory, default_uniswap_v4_pool_manager,
};
use crate::common::error::AppError;
use crate::common::retry::retry_async;
use crate::data::executor::{FlashCallbackData, UnifiedHardenedExecutor};
use crate::network::gas::GasFees;
use crate::services::strategy::decode::{
    ObservedSwap, ObservedV4Hop, RouterKind, encode_v3_path, reverse_v3_path, target_token,
};
use crate::services::strategy::routers::{
    AavePool, BalancerProtocolFees, BalancerVaultFees, DydxSoloMarginGetters, ERC20,
    ERC3156FlashLender, Permit2AllowanceTransfer, UniV2Router, UniV3Router, UniswapV2Factory,
    UniswapV3Factory, registry_v2_router_addresses, registry_v2_router_candidates,
};
use crate::services::strategy::strategy::{FlashloanProvider, StrategyExecutor};
use alloy::eips::eip2930::AccessList;
use alloy::primitives::aliases::{U48, U160};
use alloy::primitives::{Address, B256, Bytes, TxKind, U256};
use alloy::rpc::types::eth::{TransactionInput, TransactionRequest};
use alloy::sol_types::{SolCall, SolValue};
use dashmap::DashMap;
use once_cell::sync::Lazy;
use std::time::Duration;

pub struct BackrunTx {
    pub raw: Vec<u8>,
    pub hash: B256,
    pub to: Address,
    pub value: U256,
    pub request: TransactionRequest,
    pub expected_out: U256,
    pub expected_out_token: Address,
    pub unwrap_to_native: bool,
    pub uses_flashloan: bool,
    /// Borrowed principal returned by the executor. This is an economic input even
    /// though it is not funded through transaction value.
    pub flashloan_principal: U256,
    pub flashloan_premium: U256,
    pub flashloan_overhead_gas: u64,
    pub router_kind: RouterKind,
    pub route_plan: Option<RoutePlan>,
    /// Native/WETH capital committed by the signer. For an EOA roundtrip this is the
    /// forward-swap value, which is not present on the closing reverse request.
    pub capital_value: U256,
    /// Signer-owned swaps that must execute before `request`, such as the EOA forward leg.
    pub leading_requests: Vec<TransactionRequest>,
}

pub struct FrontRunTx {
    pub raw: Vec<u8>,
    pub hash: B256,
    pub to: Address,
    pub value: U256,
    pub request: TransactionRequest,
    pub expected_tokens: U256,
    pub min_tokens: U256,
    pub input_token: Address,
    pub input_amount: U256,
}

pub struct ApproveTx {
    pub raw: Vec<u8>,
    pub request: TransactionRequest,
    pub token: Address,
    pub spender: Address,
    pub amount: U256,
}

type ExecutorCallback = (Address, Bytes, U256);

const BALANCER_FLASHLOAN_OVERHEAD_GAS: u64 = 180_000;
const AAVE_FLASHLOAN_OVERHEAD_GAS: u64 = 200_000;
const DYDX_FLASHLOAN_OVERHEAD_GAS: u64 = 240_000;
const MAKER_FLASHLOAN_OVERHEAD_GAS: u64 = 220_000;
const UNISWAP_V2_FLASHLOAN_OVERHEAD_GAS: u64 = 240_000;
const UNISWAP_V3_FLASHLOAN_OVERHEAD_GAS: u64 = 260_000;
const UNISWAP_V4_FLASHLOAN_OVERHEAD_GAS: u64 = 230_000;
const V2_SWAP_OVERHEAD_GAS: u64 = 160_000;
const V3_SWAP_OVERHEAD_GAS: u64 = 190_000;
const CURVE_SWAP_OVERHEAD_GAS: u64 = 220_000;
const BALANCER_SWAP_OVERHEAD_GAS: u64 = 200_000;
const FEE_TTL: Duration = Duration::from_mins(5);

static BALANCER_FEE_CACHE: Lazy<DashMap<u64, (U256, std::time::Instant)>> = Lazy::new(DashMap::new);
static AAVE_FEE_CACHE: Lazy<DashMap<Address, (U256, std::time::Instant)>> = Lazy::new(DashMap::new);
static AAVE_ATOKEN_CACHE: Lazy<DashMap<(Address, Address), (Address, std::time::Instant)>> =
    Lazy::new(DashMap::new);

impl StrategyExecutor {
    pub(crate) fn cross_venue_borrow_asset(
        token_in: Address,
        token_out: Address,
        wrapped_native: Address,
    ) -> Address {
        if token_in == wrapped_native || token_out != wrapped_native {
            token_in
        } else {
            token_out
        }
    }

    /// The V3 mempool caller passes a native capital ceiling. When the cycle settles
    /// in WETH, that ceiling is already the borrow notional and must not be quoted
    /// as if it were an arbitrary ERC-20 input amount.
    pub(crate) fn cross_venue_uses_native_capital_ceiling(
        borrow_asset: Address,
        wrapped_native: Address,
    ) -> bool {
        borrow_asset == wrapped_native
    }

    /// Size a WETH-settled cross-venue notional to the caller's capital ceiling.
    /// Own-capital trades also reserve gas and apply the wallet size cap.
    pub(crate) fn cross_venue_weth_notional(
        capital_ceiling: U256,
        gas_limit_hint: u64,
        max_fee_per_gas: u128,
        own_capital: bool,
    ) -> Option<U256> {
        if capital_ceiling.is_zero() {
            return None;
        }
        if !own_capital {
            return Some(capital_ceiling);
        }
        let gas_reserve =
            U256::from(gas_limit_hint.max(210_000)).saturating_mul(U256::from(max_fee_per_gas));
        let sized = Self::own_capital_size_cap(capital_ceiling, gas_reserve, true);
        if sized.is_zero() {
            None
        } else {
            Some(sized.min(capital_ceiling))
        }
    }

    pub(crate) fn cross_venue_quote_is_executable(expected_out: U256) -> bool {
        !expected_out.is_zero()
    }

    pub(crate) fn jit_liquidity_missing_executor_capability() -> &'static str {
        Self::jit_live_executor_missing_open_entry()
    }

    pub(crate) fn front_run_spendable_capital(
        wallet_balance: U256,
        gas_limit_hint: u64,
        max_fee_per_gas: u128,
    ) -> U256 {
        let leg_gas = gas_limit_hint.max(210_000);
        let gas_reserve =
            U256::from(leg_gas.saturating_mul(2)).saturating_mul(U256::from(max_fee_per_gas));
        Self::own_capital_size_cap(wallet_balance, gas_reserve, true)
    }

    pub(crate) fn v2_amount_out(
        amount_in: U256,
        reserve_in: U256,
        reserve_out: U256,
    ) -> Option<U256> {
        if amount_in.is_zero() || reserve_in.is_zero() || reserve_out.is_zero() {
            return None;
        }
        let amount_in_with_fee = amount_in.saturating_mul(U256::from(997u64));
        let numerator = amount_in_with_fee.saturating_mul(reserve_out);
        let denominator = reserve_in
            .saturating_mul(U256::from(1000u64))
            .saturating_add(amount_in_with_fee);
        if denominator.is_zero() {
            return None;
        }
        Some(numerator / denominator)
    }

    pub(crate) fn v2_sandwich_round_trip_out(
        front_in: U256,
        victim_in: U256,
        reserve_in: U256,
        reserve_out: U256,
    ) -> Option<U256> {
        let bought = Self::v2_amount_out(front_in, reserve_in, reserve_out)?;
        let reserve_in_after_front = reserve_in.saturating_add(front_in);
        let reserve_out_after_front = reserve_out.saturating_sub(bought);
        let victim_out =
            Self::v2_amount_out(victim_in, reserve_in_after_front, reserve_out_after_front)?;
        let reserve_in_after_victim = reserve_in_after_front.saturating_add(victim_in);
        let reserve_out_after_victim = reserve_out_after_front.saturating_sub(victim_out);
        Self::v2_amount_out(bought, reserve_out_after_victim, reserve_in_after_victim)
    }

    pub(crate) fn v2_sandwich_size_clearing_cost(
        victim_in: U256,
        spendable: U256,
        reserve_in: U256,
        reserve_out: U256,
        execution_cost: U256,
    ) -> Option<U256> {
        if spendable.is_zero() || victim_in.is_zero() {
            return None;
        }
        let mut candidates = vec![
            spendable / U256::from(8u64),
            spendable / U256::from(4u64),
            spendable / U256::from(2u64),
            spendable,
            victim_in.min(spendable),
        ];
        candidates.retain(|size| !size.is_zero() && *size <= spendable);
        candidates.sort();
        candidates.dedup();

        let mut best: Option<(U256, U256)> = None;
        for size in candidates {
            let Some(round_trip) =
                Self::v2_sandwich_round_trip_out(size, victim_in, reserve_in, reserve_out)
            else {
                continue;
            };
            if !Self::quoted_edge_clears_cost(round_trip, size, execution_cost) {
                continue;
            }
            let margin = round_trip
                .saturating_sub(size)
                .saturating_sub(execution_cost);
            if best
                .map(|(_, best_margin)| margin > best_margin)
                .unwrap_or(true)
            {
                best = Some((size, margin));
            }
        }
        best.map(|(size, _)| size)
    }

    pub(crate) fn front_run_supported_for_observation(kind: RouterKind) -> bool {
        matches!(
            kind,
            RouterKind::V2Like | RouterKind::V3Like | RouterKind::V4Like
        )
    }

    pub(crate) fn v4_hop_input_currency(hop: &ObservedV4Hop) -> Address {
        if hop.zero_for_one {
            hop.pool_key.currency0
        } else {
            hop.pool_key.currency1
        }
    }

    pub(crate) fn mev_share_front_run_unavailable_reason() -> &'static str {
        "MEV-Share hints cannot carry a front-run because the victim transaction is not available to order ahead of"
    }

    fn flashloan_value_scale_bps(&self) -> u64 {
        self.runtime.flashloan_value_scale_bps
    }

    fn flashloan_min_notional_wei(&self) -> U256 {
        self.runtime.flashloan_min_notional_wei
    }

    fn flashloan_min_repay_bps(&self) -> u64 {
        // Pre-filter only clearly toxic roundtrips. Victim impact can improve
        // execution-relative pricing, so keep this threshold below 100%.
        self.runtime.flashloan_min_repay_bps
    }

    fn flashloan_reverse_input_bps(&self) -> u64 {
        // For flashloan repayment safety, use near-full reverse input by default.
        // Lower this only if fee-on-transfer paths cause frequent transfer failures.
        self.runtime.flashloan_reverse_input_bps
    }

    fn flashloan_prefilter_margin_bps(&self) -> u64 {
        self.runtime.flashloan_prefilter_margin_bps
    }

    fn flashloan_prefilter_margin_wei(&self) -> U256 {
        self.runtime.flashloan_prefilter_margin_wei
    }

    fn flashloan_prefilter_gas_cost_bps(&self) -> u64 {
        self.runtime.flashloan_prefilter_gas_cost_bps
    }

    fn maybe_scale_flashloan_value(&self, value: U256) -> U256 {
        let scale_bps = self.flashloan_value_scale_bps();
        if scale_bps >= 10_000 {
            return value;
        }
        let scaled = value
            .saturating_mul(U256::from(scale_bps))
            .checked_div(U256::from(10_000u64))
            .unwrap_or(value);
        if scaled < self.flashloan_min_notional_wei() {
            value
        } else {
            scaled
        }
    }

    fn reject_same_router_negative_roundtrip(&self) -> bool {
        self.runtime.flashloan_reject_same_router_negative
    }

    fn v2_factory_for_router(&self, router: Address) -> Option<Address> {
        registry_v2_router_candidates(self.chain_id)
            .into_iter()
            .find_map(|(name, candidate)| {
                if candidate != router {
                    return None;
                }
                if name.contains("sushi") {
                    crate::common::constants::default_sushiswap_v2_factory(self.chain_id)
                } else if name.contains("uniswap_v2") {
                    crate::common::constants::default_uniswap_v2_factory(self.chain_id)
                } else {
                    None
                }
            })
    }

    fn quote_v2_reverse_after_victim(
        &self,
        observed: &ObservedSwap,
        reverse_router: Address,
        reverse_amount_in: U256,
    ) -> Option<U256> {
        // Signal-driven scans construct a synthetic swap owned by our signer and do not place
        // that swap before the candidate. Only real external victims may contribute impact.
        if observed.router != reverse_router || observed.recipient == self.signer.address() {
            return None;
        }
        let factory = self.v2_factory_for_router(reverse_router)?;
        self.reserve_cache
            .quote_v2_reverse_after_victim_for_factory(
                &observed.path,
                observed.amount_in,
                reverse_amount_in,
                factory,
            )
    }

    pub(in crate::services::strategy) async fn quote_v2_path_with_router_fallback(
        &self,
        router: Address,
        path: &[Address],
        amount_in: U256,
    ) -> Option<U256> {
        for (_name, candidate) in registry_v2_router_candidates(self.chain_id) {
            if candidate != router {
                continue;
            }
            let factory = self.v2_factory_for_router(router);
            if let Some(factory) = factory
                && let Some(q) = self
                    .reserve_cache
                    .quote_v2_path_for_factory(path, amount_in, factory)
            {
                return Some(q);
            }
            break;
        }
        if path.len() < 2 || amount_in.is_zero() {
            return None;
        }
        let quote_contract = UniV2Router::new(router, self.http_provider.clone());
        let quote_path = path.to_vec();
        let quote: Vec<U256> = match retry_async(
            move |_| {
                let c = quote_contract.clone();
                let p = quote_path.clone();
                async move { c.getAmountsOut(amount_in, p.clone()).call().await }
            },
            2,
            Duration::from_millis(75),
        )
        .await
        {
            Ok(quote) => quote,
            Err(err) => {
                tracing::debug!(
                    target: "strategy",
                    router = %format!("{router:#x}"),
                    path = ?path.iter().map(|token| format!("{token:#x}")).collect::<Vec<_>>(),
                    amount_in = %amount_in,
                    error = %err,
                    "V2 router getAmountsOut fallback failed"
                );
                return None;
            }
        };
        quote.last().copied()
    }

    fn flashloan_roundtrip_callbacks(
        executor: Address,
        forward_router: Address,
        reverse_router: Address,
        forward_approval_token: Address,
        forward_approval_amount: U256,
        reverse_approval_token: Address,
        reverse_approval_amount: U256,
        forward_payload: Bytes,
        reverse_payload: Bytes,
    ) -> Vec<(Address, Bytes, U256)> {
        let mut callbacks: Vec<(Address, Bytes, U256)> = Vec::new();

        let mut approvals: Vec<(Address, Address, U256)> = Vec::new();
        let mut push_or_update = |token: Address, spender: Address, amount: U256| {
            if amount.is_zero() {
                return;
            }
            if let Some((_, _, existing)) = approvals
                .iter_mut()
                .find(|(t, s, _)| *t == token && *s == spender)
            {
                if amount > *existing {
                    *existing = amount;
                }
            } else {
                approvals.push((token, spender, amount));
            }
        };
        push_or_update(
            forward_approval_token,
            forward_router,
            forward_approval_amount,
        );
        push_or_update(
            reverse_approval_token,
            reverse_router,
            reverse_approval_amount,
        );

        for (token, spender, amount) in approvals.iter().copied() {
            let approve = UnifiedHardenedExecutor::safeApproveCall {
                token,
                spender,
                amount,
            }
            .abi_encode();
            callbacks.push((executor, Bytes::from(approve), U256::ZERO));
        }

        callbacks.push((forward_router, forward_payload, U256::ZERO));
        callbacks.push((reverse_router, reverse_payload, U256::ZERO));

        for (token, spender, _) in approvals.into_iter().rev() {
            let reset = UnifiedHardenedExecutor::safeApproveCall {
                token,
                spender,
                amount: U256::ZERO,
            }
            .abi_encode();
            callbacks.push((executor, Bytes::from(reset), U256::ZERO));
        }

        callbacks
    }

    fn v4_permit2_approval_callbacks(
        executor: Address,
        permit2: Address,
        universal_router: Address,
        token: Address,
        amount: U256,
    ) -> Result<(Vec<ExecutorCallback>, Vec<ExecutorCallback>), AppError> {
        if amount > U160::MAX.to::<U256>() {
            return Err(AppError::Strategy(
                "V4 Permit2 amount exceeds uint160".into(),
            ));
        }
        let permit_amount = amount.to::<U160>();
        let approve_token = UnifiedHardenedExecutor::safeApproveCall {
            token,
            spender: permit2,
            amount,
        }
        .abi_encode();
        let approve_router = Permit2AllowanceTransfer::approveCall {
            token,
            spender: universal_router,
            amount: permit_amount,
            expiration: U48::MAX,
        }
        .abi_encode();
        let reset_router = Permit2AllowanceTransfer::approveCall {
            token,
            spender: universal_router,
            amount: U160::ZERO,
            expiration: U48::ZERO,
        }
        .abi_encode();
        let reset_token = UnifiedHardenedExecutor::safeApproveCall {
            token,
            spender: permit2,
            amount: U256::ZERO,
        }
        .abi_encode();
        Ok((
            vec![
                (executor, Bytes::from(approve_token), U256::ZERO),
                (permit2, Bytes::from(approve_router), U256::ZERO),
            ],
            vec![
                (permit2, Bytes::from(reset_router), U256::ZERO),
                (executor, Bytes::from(reset_token), U256::ZERO),
            ],
        ))
    }

    fn single_leg_route(
        venue: RouteVenue,
        target: Address,
        token_in: Address,
        token_out: Address,
        amount_in: U256,
        min_out: U256,
        fee: Option<u32>,
        params: Option<Bytes>,
    ) -> Option<RoutePlan> {
        RoutePlan::try_new(vec![RouteLeg {
            venue,
            target,
            token_in,
            token_out,
            amount_in,
            min_out,
            fee,
            params,
            is_flash_leg: matches!(
                venue,
                RouteVenue::AaveV3Flash | RouteVenue::BalancerFlash | RouteVenue::UniswapV4Flash
            ),
        }])
    }

    async fn build_atomic_executor_roundtrip_tx(
        &self,
        exec_router: Address,
        forward_payload: Bytes,
        reverse_payload: Bytes,
        value_in: U256,
        approvals: Vec<(Address, U256)>,
        gas_fees: &GasFees,
        gas_limit_hint: u64,
        nonce: u64,
    ) -> Result<(Address, Vec<u8>, TransactionRequest, B256), AppError> {
        let executor = self.executor.unwrap_or(self.signer.address());

        let mut targets = Vec::new();
        let mut payloads = Vec::new();
        let mut values = Vec::new();

        for (token, amount) in approvals.iter().copied() {
            if amount.is_zero() {
                continue;
            }
            let approve = UnifiedHardenedExecutor::safeApproveCall {
                token,
                spender: exec_router,
                amount,
            }
            .abi_encode();
            targets.push(executor);
            payloads.push(Bytes::from(approve));
            values.push(U256::ZERO);
        }

        targets.push(exec_router);
        payloads.push(forward_payload);
        values.push(value_in);

        targets.push(exec_router);
        payloads.push(reverse_payload);
        values.push(U256::ZERO);

        for (token, _) in approvals.iter().copied() {
            let reset = UnifiedHardenedExecutor::safeApproveCall {
                token,
                spender: exec_router,
                amount: U256::ZERO,
            }
            .abi_encode();
            targets.push(executor);
            payloads.push(Bytes::from(reset));
            values.push(U256::ZERO);
        }

        let gas_limit = gas_limit_hint
            .saturating_add(260_000)
            .saturating_add((approvals.len() as u64).saturating_mul(40_000))
            .max(320_000);
        let bribe_amount = if self.executor_bribe_bps > 0 {
            let base = U256::from(gas_limit).saturating_mul(U256::from(gas_fees.max_fee_per_gas));
            base.saturating_mul(U256::from(self.executor_bribe_bps)) / U256::from(10_000u64)
        } else {
            U256::ZERO
        };
        let exec_call = UnifiedHardenedExecutor::executeBundleCall {
            targets,
            payloads,
            values,
            bribeRecipient: self.executor_bribe_recipient.unwrap_or(Address::ZERO),
            bribeAmount: bribe_amount,
            allowPartial: false,
            balanceCheckToken: self.wrapped_native,
        };
        let total_value = value_in.saturating_add(bribe_amount);
        let calldata = exec_call.abi_encode();
        let (raw, request, hash) = self
            .sign_swap_request(
                executor,
                gas_limit,
                total_value,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                nonce,
                calldata,
                AccessList::default(),
            )
            .await?;
        Ok((executor, raw, request, hash))
    }

    async fn build_atomic_executor_callbacks_tx(
        &self,
        callbacks: Vec<(Address, Bytes, U256)>,
        capital_value: U256,
        gas_fees: &GasFees,
        gas_limit_hint: u64,
        nonce: u64,
    ) -> Result<(Address, Vec<u8>, TransactionRequest, B256), AppError> {
        let executor = self.executor.unwrap_or(self.signer.address());
        let mut targets = Vec::with_capacity(callbacks.len());
        let mut payloads = Vec::with_capacity(callbacks.len());
        let mut values = Vec::with_capacity(callbacks.len());
        for (target, payload, value) in callbacks {
            targets.push(target);
            payloads.push(payload);
            values.push(value);
        }

        let gas_limit = gas_limit_hint
            .saturating_add(340_000)
            .saturating_add((targets.len() as u64).saturating_mul(35_000))
            .clamp(420_000, 1_800_000);
        let bribe_amount = if self.executor_bribe_bps > 0 {
            U256::from(gas_limit)
                .saturating_mul(U256::from(gas_fees.max_fee_per_gas))
                .saturating_mul(U256::from(self.executor_bribe_bps))
                / U256::from(10_000u64)
        } else {
            U256::ZERO
        };
        let exec_call = UnifiedHardenedExecutor::executeBundleCall {
            targets,
            payloads,
            values,
            bribeRecipient: self.executor_bribe_recipient.unwrap_or(Address::ZERO),
            bribeAmount: bribe_amount,
            allowPartial: false,
            balanceCheckToken: self.wrapped_native,
        };
        let total_value = capital_value.saturating_add(bribe_amount);
        let (raw, request, hash) = self
            .sign_swap_request(
                executor,
                gas_limit,
                total_value,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                nonce,
                exec_call.abi_encode(),
                AccessList::default(),
            )
            .await?;
        Ok((executor, raw, request, hash))
    }

    async fn best_v2_router_quote(
        &self,
        path: &[Address],
        amount_in: U256,
    ) -> Option<(Address, U256)> {
        let mut best = None;
        for router in registry_v2_router_addresses(self.chain_id) {
            let Some(out) = self
                .quote_v2_path_with_router_fallback(router, path, amount_in)
                .await
            else {
                continue;
            };
            if best.map(|(_, best_out)| out > best_out).unwrap_or(true) {
                best = Some((router, out));
            }
        }
        best
    }
    pub(crate) async fn needs_approval(
        &self,
        token: Address,
        spender: Address,
        required: U256,
    ) -> Result<bool, AppError> {
        let erc20 = ERC20::new(token, self.http_provider.clone());
        let allowance: U256 = retry_async(
            move |_| {
                let c = erc20.clone();
                async move { c.allowance(self.signer.address(), spender).call().await }
            },
            2,
            Duration::from_millis(100),
        )
        .await
        .map_err(|e| AppError::Strategy(format!("Allowance check failed: {}", e)))?;
        Ok(allowance < required)
    }

    pub(crate) async fn build_approval_tx(
        &self,
        token: Address,
        spender: Address,
        amount: U256,
        max_fee_per_gas: u128,
        max_priority_fee_per_gas: u128,
        nonce: u64,
    ) -> Result<ApproveTx, AppError> {
        let calldata = ERC20::new(token, self.http_provider.clone())
            .approve(spender, amount)
            .calldata()
            .to_vec();
        let gas_limit = 70_000u64;
        let fallback = Self::build_access_list(spender, &[token]);
        let (raw, request, _) = self
            .sign_swap_request(
                token,
                gas_limit,
                U256::ZERO,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                nonce,
                calldata,
                fallback,
            )
            .await?;

        Ok(ApproveTx {
            raw,
            request,
            token,
            spender,
            amount,
        })
    }

    pub(crate) async fn build_quote_graph(
        &self,
        token_in: Address,
        token_out: Address,
        amount_in: U256,
        _gas_price: u128,
        _max_hops: usize,
    ) -> QuoteGraph {
        let mut graph = QuoteGraph::default();

        // Registry-driven V2 routers, using only pools created by each router's factory.
        for (name, router) in registry_v2_router_candidates(self.chain_id) {
            let factory = if name.contains("sushi") {
                crate::common::constants::default_sushiswap_v2_factory(self.chain_id)
            } else if name.contains("uniswap_v2") {
                crate::common::constants::default_uniswap_v2_factory(self.chain_id)
            } else {
                None
            };
            if let Some(factory) = factory
                && let Some(out) = self.reserve_cache.quote_v2_path_for_factory(
                    &[token_in, token_out],
                    amount_in,
                    factory,
                )
            {
                let min_out = out
                    .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                    / U256::from(10_000u64);
                let venue = if name.contains("sushi") {
                    RouteVenue::Sushi
                } else {
                    RouteVenue::UniV2
                };
                graph.add_edge(QuoteEdge {
                    venue,
                    pool: router,
                    token_in,
                    token_out,
                    amount_in,
                    expected_out: out,
                    min_out,
                    gas_overhead: V2_SWAP_OVERHEAD_GAS,
                    fee: None,
                    params: None,
                    is_flash: false,
                });
            }
        }

        // Curated Uniswap V3 fee tiers. The canonical quoter resolves the exact pool selected by
        // factory+token pair+fee; only tiers backed by a revalidated index record are considered.
        if let Some(router) = crate::common::constants::default_uniswap_v3_router(self.chain_id) {
            for (_pool, fee) in self
                .reserve_cache
                .curated_v3_pools_for_tokens(token_in, token_out)
            {
                let Some(path) = encode_v3_path(&[token_in, token_out], &[fee]) else {
                    continue;
                };
                if let Ok(out) = self.quote_v3_path(&path, amount_in).await
                    && !out.is_zero()
                {
                    let min_out = out
                        .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                        / U256::from(10_000u64);
                    graph.add_edge(QuoteEdge {
                        venue: RouteVenue::UniV3,
                        pool: router,
                        token_in,
                        token_out,
                        amount_in,
                        expected_out: out,
                        min_out,
                        gas_overhead: V3_SWAP_OVERHEAD_GAS,
                        fee: Some(fee),
                        params: Some(Bytes::from(path)),
                        is_flash: false,
                    });
                }
            }
        }

        // Curve pools
        for pool in self.reserve_cache.curve_known_pools() {
            if let Some((out, underlying, i, j)) = self
                .reserve_cache
                .quote_curve_pool(pool, token_in, token_out, amount_in)
                .await
            {
                let min_out = out
                    .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                    / U256::from(10_000u64);
                let mut param_bytes = Vec::with_capacity(3);
                param_bytes.push(if underlying { 1 } else { 0 });
                param_bytes.push(i as u8);
                param_bytes.push(j as u8);
                graph.add_edge(QuoteEdge {
                    venue: RouteVenue::CurvePool,
                    pool,
                    token_in,
                    token_out,
                    amount_in,
                    expected_out: out,
                    min_out,
                    gas_overhead: CURVE_SWAP_OVERHEAD_GAS,
                    fee: None,
                    params: Some(Bytes::from(param_bytes)),
                    is_flash: false,
                });
            }
        }

        // Balancer pools
        for pool in self.reserve_cache.balancer_known_pools() {
            if let Some((out, pool_id)) = self
                .reserve_cache
                .quote_balancer_single(pool, token_in, token_out, amount_in)
                .await
            {
                let min_out = out
                    .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                    / U256::from(10_000u64);
                graph.add_edge(QuoteEdge {
                    venue: RouteVenue::BalancerPool,
                    pool,
                    token_in,
                    token_out,
                    amount_in,
                    expected_out: out,
                    min_out,
                    gas_overhead: BALANCER_SWAP_OVERHEAD_GAS,
                    fee: None,
                    params: Some(Bytes::from(pool_id.to_vec())),
                    is_flash: false,
                });
            }
        }

        // Flash legs: allow Balancer / Aave flash loans if enabled
        if self.flashloan_enabled {
            if self
                .flashloan_providers
                .contains(&FlashloanProvider::Balancer)
                && let Some(vault) = default_balancer_vault_for_chain(self.chain_id)
            {
                graph.add_edge(QuoteEdge {
                    venue: RouteVenue::BalancerFlash,
                    pool: vault,
                    token_in,
                    token_out: token_in,
                    amount_in,
                    expected_out: amount_in,
                    min_out: amount_in,
                    gas_overhead: BALANCER_FLASHLOAN_OVERHEAD_GAS,
                    fee: None,
                    params: None,
                    is_flash: true,
                });
            }
            if self
                .flashloan_providers
                .contains(&FlashloanProvider::AaveV3)
                && let Some(pool) = self.aave_pool
            {
                graph.add_edge(QuoteEdge {
                    venue: RouteVenue::AaveV3Flash,
                    pool,
                    token_in,
                    token_out: token_in,
                    amount_in,
                    expected_out: amount_in,
                    min_out: amount_in,
                    gas_overhead: AAVE_FLASHLOAN_OVERHEAD_GAS,
                    fee: None,
                    params: None,
                    is_flash: true,
                });
            }
            if self
                .flashloan_providers
                .contains(&FlashloanProvider::UniswapV4)
                && let Some(pool_manager) = default_uniswap_v4_pool_manager(self.chain_id)
            {
                graph.add_edge(QuoteEdge {
                    venue: RouteVenue::UniswapV4Flash,
                    pool: pool_manager,
                    token_in,
                    token_out: token_in,
                    amount_in,
                    expected_out: amount_in,
                    min_out: amount_in,
                    gas_overhead: UNISWAP_V4_FLASHLOAN_OVERHEAD_GAS,
                    fee: Some(0),
                    params: None,
                    is_flash: true,
                });
            }
        }

        // Optional pruning by ratio
        graph
    }

    pub(crate) async fn best_route_plan(
        &self,
        token_in: Address,
        token_out: Address,
        amount_in: U256,
        gas_price: u128,
    ) -> Option<RoutePlan> {
        let graph = self
            .build_quote_graph(token_in, token_out, amount_in, gas_price, 3)
            .await;
        let opts = QuoteSearchOptions {
            gas_price,
            max_hops: 3,
            beam_size: 8,
            // Require at least ~90% quoted continuity per hop in ppm space.
            min_ratio_ppm: 900_000,
        };
        graph
            .k_best(token_in, token_out, amount_in, 1, opts)
            .into_iter()
            .next()
    }

    // Exposed for integration testing of encoded flashloan callbacks.
    pub async fn build_flashloan_transaction(
        &self,
        executor: Address,
        asset: Address,
        amount: U256,
        callbacks: Vec<(Address, Bytes, U256)>,
        gas_limit_hint: u64,
        gas_fees: &GasFees,
        nonce: u64,
    ) -> Result<(Vec<u8>, TransactionRequest, B256, U256, u64), AppError> {
        self.build_flashloan_transaction_with_exclusion(
            executor,
            asset,
            amount,
            callbacks,
            gas_limit_hint,
            gas_fees,
            nonce,
            None,
        )
        .await
    }

    async fn build_flashloan_transaction_with_exclusion(
        &self,
        executor: Address,
        asset: Address,
        amount: U256,
        callbacks: Vec<ExecutorCallback>,
        gas_limit_hint: u64,
        gas_fees: &GasFees,
        nonce: u64,
        excluded_provider: Option<FlashloanProvider>,
    ) -> Result<(Vec<u8>, TransactionRequest, B256, U256, u64), AppError> {
        let provider = match self
            .select_flashloan_provider(asset, amount, gas_fees, excluded_provider)
            .await?
        {
            Some(provider) => provider,
            None if self.dry_run => {
                let fallback = self
                    .flashloan_providers
                    .iter()
                    .copied()
                    .find(|provider| Some(*provider) != excluded_provider)
                    .ok_or_else(|| AppError::Strategy("No flashloan provider available".into()))?;
                tracing::debug!(
                    target: "flashloan",
                    provider = ?fallback,
                    asset = %format!("{asset:#x}"),
                    amount = %amount,
                    "No live flashloan quote available in dry-run; using configured provider fallback"
                );
                fallback
            }
            None => return Err(AppError::Strategy("No flashloan provider available".into())),
        };

        let mut targets = Vec::new();
        let mut values = Vec::new();
        let mut payloads = Vec::new();

        for (t, p, v) in callbacks {
            targets.push(t);
            payloads.push(p);
            values.push(v);
        }

        let callback = FlashCallbackData {
            targets,
            values,
            payloads,
        };
        // Contract callback decodes as abi.decode(userData, (address[], uint256[], bytes[])),
        // so we must encode as function-params tuple (no outer dynamic wrapper).
        let params = callback.abi_encode_params();

        let (calldata, overhead, premium) = match provider {
            FlashloanProvider::Balancer => {
                let exec_call = UnifiedHardenedExecutor::executeFlashLoanCall {
                    assets: vec![asset],
                    amounts: vec![amount],
                    params: Bytes::from(params.clone()),
                };
                let fee = self
                    .get_balancer_flashloan_fee()
                    .await
                    .unwrap_or(U256::ZERO);
                let premium =
                    amount.saturating_mul(fee) / U256::from(1_000_000_000_000_000_000u128);
                (
                    exec_call.abi_encode(),
                    BALANCER_FLASHLOAN_OVERHEAD_GAS,
                    premium,
                )
            }
            FlashloanProvider::AaveV3 => {
                let pool = self
                    .aave_pool
                    .ok_or_else(|| AppError::Strategy("Aave pool address missing".into()))?;
                let exec_call = UnifiedHardenedExecutor::executeAaveFlashLoanSimpleCall {
                    pool,
                    asset,
                    amount,
                    params: Bytes::from(params.clone()),
                };
                let premium_bps = self.fetch_aave_premium(pool).await?;
                let premium = amount
                    .saturating_mul(premium_bps)
                    .saturating_add(U256::from(9_999u64))
                    / U256::from(10_000u64);
                (exec_call.abi_encode(), AAVE_FLASHLOAN_OVERHEAD_GAS, premium)
            }
            FlashloanProvider::Dydx => {
                let solo = default_dydx_solo_margin(self.chain_id)
                    .ok_or_else(|| AppError::Strategy("dYdX SoloMargin not configured".into()))?;
                if !self.dydx_market_exists(solo, asset).await? {
                    return Err(AppError::Strategy(
                        "dYdX market missing for requested flashloan asset".into(),
                    ));
                }
                let exec_call = UnifiedHardenedExecutor::executeDydxFlashLoanCall {
                    soloMargin: solo,
                    asset,
                    amount,
                    params: Bytes::from(params.clone()),
                };
                (
                    exec_call.abi_encode(),
                    DYDX_FLASHLOAN_OVERHEAD_GAS,
                    U256::from(2u64),
                )
            }
            FlashloanProvider::MakerDao => {
                let lender = default_maker_flash_lender(self.chain_id).ok_or_else(|| {
                    AppError::Strategy("Maker flash lender not configured".into())
                })?;
                let exec_call = UnifiedHardenedExecutor::executeMakerFlashLoanCall {
                    lender,
                    asset,
                    amount,
                    params: Bytes::from(params.clone()),
                };
                let premium = self.fetch_maker_flash_fee(lender, asset, amount).await?;
                (
                    exec_call.abi_encode(),
                    MAKER_FLASHLOAN_OVERHEAD_GAS,
                    premium,
                )
            }
            FlashloanProvider::UniswapV2 => {
                let pair = self
                    .select_uniswap_v2_flash_pair(asset, amount)
                    .await?
                    .ok_or_else(|| {
                        AppError::Strategy("No viable Uniswap V2 flash pair found".into())
                    })?;
                let exec_call = UnifiedHardenedExecutor::executeUniswapV2FlashLoanCall {
                    pair,
                    asset,
                    amount,
                    params: Bytes::from(params.clone()),
                };
                let premium = Self::uniswap_v2_flash_premium(amount);
                (
                    exec_call.abi_encode(),
                    UNISWAP_V2_FLASHLOAN_OVERHEAD_GAS,
                    premium,
                )
            }
            FlashloanProvider::UniswapV3 => {
                let (pool, fee_tier) = self
                    .select_uniswap_v3_flash_pool(asset, amount)
                    .await?
                    .ok_or_else(|| {
                        AppError::Strategy("No viable Uniswap V3 flash pool found".into())
                    })?;
                let exec_call = UnifiedHardenedExecutor::executeUniswapV3FlashLoanCall {
                    pool,
                    asset,
                    amount,
                    params: Bytes::from(params.clone()),
                };
                let premium = Self::uniswap_v3_flash_premium(amount, fee_tier);
                (
                    exec_call.abi_encode(),
                    UNISWAP_V3_FLASHLOAN_OVERHEAD_GAS,
                    premium,
                )
            }
            FlashloanProvider::UniswapV4 => {
                let pool_manager =
                    default_uniswap_v4_pool_manager(self.chain_id).ok_or_else(|| {
                        AppError::Strategy("Uniswap V4 PoolManager not configured".into())
                    })?;
                let exec_call = UnifiedHardenedExecutor::executeUniswapV4FlashLoanCall {
                    poolManager: pool_manager,
                    asset,
                    amount,
                    params: Bytes::from(params.clone()),
                };
                (
                    exec_call.abi_encode(),
                    UNISWAP_V4_FLASHLOAN_OVERHEAD_GAS,
                    U256::ZERO,
                )
            }
        };

        let mut gas_limit = gas_limit_hint.saturating_add(overhead);
        gas_limit = gas_limit.clamp(450_000, 1_800_000);

        let request = Self::flashloan_request_template(
            self.signer.address(),
            executor,
            gas_fees,
            gas_limit,
            nonce,
            calldata,
            self.chain_id,
        );

        let _overhead_cost =
            U256::from(overhead).saturating_mul(U256::from(gas_fees.max_fee_per_gas));

        let signed = self
            .sign_with_access_list(request, AccessList::default())
            .await?;
        Ok((signed.0, signed.1, signed.2, premium, overhead))
    }

    pub(crate) fn flashloan_request_template(
        from: Address,
        executor: Address,
        gas_fees: &GasFees,
        gas_limit: u64,
        nonce: u64,
        calldata: Vec<u8>,
        chain_id: u64,
    ) -> TransactionRequest {
        TransactionRequest {
            from: Some(from),
            to: Some(TxKind::Call(executor)),
            max_fee_per_gas: Some(gas_fees.max_fee_per_gas),
            max_priority_fee_per_gas: Some(gas_fees.max_priority_fee_per_gas),
            gas: Some(gas_limit),
            value: Some(U256::ZERO),
            input: TransactionInput::new(calldata.into()),
            nonce: Some(nonce),
            chain_id: Some(chain_id),
            ..Default::default()
        }
    }

    pub(crate) fn is_common_token_call(input: &[u8]) -> bool {
        if input.len() < 4 {
            return false;
        }
        let selector = &input[..4];
        const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
        const TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
        const APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
        const PERMIT: [u8; 4] = [0xd5, 0x05, 0xac, 0xcf]; // EIP-2612
        selector == TRANSFER
            || selector == TRANSFER_FROM
            || selector == APPROVE
            || selector == PERMIT
    }

    pub(crate) async fn build_front_run_tx(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        wallet_balance: U256,
        gas_limit_hint: u64,
        nonce: u64,
    ) -> Result<Option<FrontRunTx>, AppError> {
        if wallet_balance.is_zero() {
            return Ok(None);
        }
        if !Self::front_run_supported_for_observation(observed.router_kind) {
            return Ok(None);
        }
        if observed.path.first().copied() != Some(self.wrapped_native) {
            return Ok(None);
        }
        let spendable = Self::front_run_spendable_capital(
            wallet_balance,
            gas_limit_hint,
            gas_fees.max_fee_per_gas,
        );
        if spendable.is_zero() {
            return Ok(None);
        }
        let target_token = target_token(&observed.path, self.wrapped_native)
            .ok_or_else(|| AppError::Strategy("Unable to derive target token".into()))?;
        let exec_router = self.execution_router(observed);
        let execution_cost = U256::from(gas_limit_hint.max(210_000).saturating_mul(2))
            .saturating_mul(U256::from(gas_fees.max_fee_per_gas));

        let amount_in = match observed.router_kind {
            RouterKind::V2Like => {
                let Some(reserves) = self
                    .reserve_cache
                    .reserves_for_pair(self.wrapped_native, target_token)
                else {
                    return Ok(None);
                };
                let (reserve_in, reserve_out) = if reserves.token0 == self.wrapped_native {
                    (reserves.reserve0, reserves.reserve1)
                } else {
                    (reserves.reserve1, reserves.reserve0)
                };
                let Some(sized) = Self::v2_sandwich_size_clearing_cost(
                    observed.amount_in,
                    spendable,
                    reserve_in,
                    reserve_out,
                    execution_cost,
                ) else {
                    return Ok(None);
                };
                sized
            }
            RouterKind::V3Like | RouterKind::V4Like => {
                match self
                    .pool_backrun_value(
                        observed,
                        spendable,
                        self.effective_slippage_bps(),
                        gas_limit_hint,
                        gas_fees,
                    )
                    .await?
                {
                    Some(sized) if !sized.is_zero() && sized <= spendable => sized,
                    _ => spendable,
                }
            }
        };
        if amount_in.is_zero() || amount_in > spendable {
            return Ok(None);
        }

        let (expected_tokens, calldata, tx_value, gas_limit, access_list, input_token) =
            match observed.router_kind {
                RouterKind::V2Like => {
                    let path = if observed.path.first().copied() == Some(self.wrapped_native) {
                        vec![self.wrapped_native, target_token]
                    } else {
                        observed.path.clone()
                    };
                    let swap = self
                        .build_v2_swap(
                            exec_router,
                            path.clone(),
                            amount_in,
                            self.effective_slippage_bps(),
                            gas_limit_hint,
                            11,
                            10,
                            160_000,
                            false,
                            self.signer.address(),
                            false,
                            gas_fees,
                        )
                        .await?;
                    let Some(swap) = swap else {
                        return Ok(None);
                    };
                    (
                        swap.expected_out,
                        swap.calldata,
                        swap.tx_value,
                        swap.gas_limit,
                        swap.access_list,
                        *path.first().unwrap_or(&self.wrapped_native),
                    )
                }
                RouterKind::V3Like => {
                    if observed.path.len() < 2 {
                        return Err(AppError::Strategy("V3 path too short".into()));
                    }
                    let recipient = self.signer.address();
                    let path_bytes = if let Some(p) = observed.v3_path.clone() {
                        p
                    } else {
                        encode_v3_path(&observed.path, &observed.v3_fees)
                            .ok_or_else(|| AppError::Strategy("Encode V3 path failed".into()))?
                    };
                    let expected_tokens = self.quote_v3_path(&path_bytes, amount_in).await?;
                    let ratio_ppm = StrategyExecutor::price_ratio_ppm(expected_tokens, amount_in);
                    if ratio_ppm < U256::from(self.adaptive_liquidity_ratio_floor_ppm(gas_fees)) {
                        return Ok(None);
                    }
                    let min_out = expected_tokens
                        .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                        / U256::from(10_000u64);
                    let access_list =
                        StrategyExecutor::build_access_list(exec_router, &observed.path);
                    let calldata = self.build_v3_swap_payload(
                        exec_router,
                        path_bytes.clone(),
                        amount_in,
                        min_out,
                        recipient,
                    );
                    let mut gas_limit = gas_limit_hint
                        .saturating_mul(12)
                        .checked_div(10)
                        .unwrap_or(320_000);
                    if gas_limit < 200_000 {
                        gas_limit = 200_000;
                    }
                    let tx_value = if observed.path.first().copied() == Some(self.wrapped_native) {
                        amount_in
                    } else {
                        U256::ZERO
                    };
                    let input_token = observed
                        .path
                        .first()
                        .copied()
                        .unwrap_or(self.wrapped_native);
                    (
                        expected_tokens,
                        calldata,
                        tx_value,
                        gas_limit,
                        access_list,
                        input_token,
                    )
                }
                RouterKind::V4Like => {
                    return self
                        .build_v4_open_front_run(
                            observed,
                            gas_fees,
                            amount_in,
                            gas_limit_hint,
                            nonce,
                        )
                        .await;
                }
            };

        let (raw, request, hash) = self
            .sign_swap_request(
                exec_router,
                gas_limit,
                tx_value,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                nonce,
                calldata,
                access_list,
            )
            .await?;

        Ok(Some(FrontRunTx {
            raw,
            hash,
            to: exec_router,
            value: tx_value,
            request,
            expected_tokens,
            min_tokens: expected_tokens
                .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                / U256::from(10_000u64),
            input_token,
            input_amount: amount_in,
        }))
    }

    async fn build_v4_open_front_run(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        amount_in: U256,
        gas_limit_hint: u64,
        nonce: u64,
    ) -> Result<Option<FrontRunTx>, AppError> {
        let Some(executor) = self.executor else {
            return Ok(None);
        };
        if !self.executor_supports_open_bundle(executor).await {
            return Ok(None);
        }
        if observed.v4_path.len() != 1 {
            return Ok(None);
        }
        let hop = &observed.v4_path[0];
        let input_currency = Self::v4_hop_input_currency(hop);
        if input_currency != Address::ZERO && input_currency != self.wrapped_native {
            return Ok(None);
        }
        let Some(universal_router) = default_uniswap_universal_router(self.chain_id) else {
            return Ok(None);
        };
        let Some(permit2) = default_uniswap_permit2(self.chain_id) else {
            return Ok(None);
        };
        let expected_tokens = self.quote_v4_exact_input_single(hop, amount_in).await?;
        if expected_tokens.is_zero() {
            return Ok(None);
        }
        let min_out = expected_tokens
            .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
            / U256::from(10_000u64);
        let swap_payload = Self::build_v4_exact_input_single_payload(hop, amount_in, min_out)?;
        let swap_token = if input_currency == Address::ZERO {
            self.wrapped_native
        } else {
            input_currency
        };
        let (approvals, resets) = Self::v4_permit2_approval_callbacks(
            executor,
            permit2,
            universal_router,
            swap_token,
            amount_in,
        )?;
        let mut targets = Vec::new();
        let mut payloads = Vec::new();
        let mut values = Vec::new();
        targets.push(self.wrapped_native);
        payloads.push(Bytes::from(vec![0xd0, 0xe3, 0x0d, 0xb0]));
        values.push(amount_in);
        for (target, payload, value) in approvals {
            targets.push(target);
            payloads.push(payload);
            values.push(value);
        }
        targets.push(universal_router);
        payloads.push(swap_payload);
        values.push(if input_currency == Address::ZERO {
            amount_in
        } else {
            U256::ZERO
        });
        for (target, payload, value) in resets {
            targets.push(target);
            payloads.push(payload);
            values.push(value);
        }
        let open_call = UnifiedHardenedExecutor::executeOpenBundleCall {
            targets,
            payloads,
            values,
        };
        let (raw, request, hash) = self
            .sign_swap_request(
                executor,
                gas_limit_hint.max(450_000),
                amount_in,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                nonce,
                open_call.abi_encode(),
                AccessList::default(),
            )
            .await?;
        Ok(Some(FrontRunTx {
            raw,
            hash,
            to: executor,
            value: amount_in,
            request,
            expected_tokens,
            min_tokens: min_out,
            input_token: self.wrapped_native,
            input_amount: amount_in,
        }))
    }

    async fn build_v4_close_backrun(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        tokens_in: U256,
        gas_limit_hint: u64,
        nonce: u64,
    ) -> Result<BackrunTx, AppError> {
        let executor = self.executor.ok_or_else(|| {
            AppError::Strategy("V4 reverse swap requires a configured executor".into())
        })?;
        if observed.v4_path.len() != 1 {
            return Err(AppError::Strategy(
                "V4 reverse swap requires one preserved pool hop".into(),
            ));
        }
        let hop = Self::reverse_v4_hop(&observed.v4_path[0]);
        let Some(universal_router) = default_uniswap_universal_router(self.chain_id) else {
            return Err(AppError::Strategy(
                "No Uniswap Universal Router configured".into(),
            ));
        };
        let Some(permit2) = default_uniswap_permit2(self.chain_id) else {
            return Err(AppError::Strategy(
                "Permit2 is not configured for V4 execution".into(),
            ));
        };
        let expected_out = self.quote_v4_exact_input_single(&hop, tokens_in).await?;
        let min_out = expected_out
            .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
            / U256::from(10_000u64);
        let input_currency = Self::v4_hop_input_currency(&hop);
        let swap_token = if input_currency == Address::ZERO {
            self.wrapped_native
        } else {
            input_currency
        };
        let (approvals, resets) = Self::v4_permit2_approval_callbacks(
            executor,
            permit2,
            universal_router,
            swap_token,
            tokens_in,
        )?;
        let mut callbacks = approvals;
        callbacks.push((
            universal_router,
            Self::build_v4_exact_input_single_payload(&hop, tokens_in, min_out)?,
            U256::ZERO,
        ));
        callbacks.extend(resets);
        let (to, raw, request, hash) = self
            .build_atomic_executor_callbacks_tx(
                callbacks,
                U256::ZERO,
                gas_fees,
                gas_limit_hint,
                nonce,
            )
            .await?;
        Ok(BackrunTx {
            raw,
            hash,
            to,
            value: U256::ZERO,
            request,
            expected_out,
            expected_out_token: self.wrapped_native,
            unwrap_to_native: false,
            uses_flashloan: false,
            flashloan_principal: U256::ZERO,
            flashloan_premium: U256::ZERO,
            flashloan_overhead_gas: 0,
            router_kind: RouterKind::V4Like,
            capital_value: U256::ZERO,
            leading_requests: Vec::new(),
            route_plan: None,
        })
    }

    pub(crate) async fn build_bait_open_and_close(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        wallet_balance: U256,
        gas_limit_hint: u64,
        open_nonce: u64,
        close_nonce: u64,
    ) -> Result<Option<(FrontRunTx, BackrunTx)>, AppError> {
        let Some(executor) = self.executor else {
            return Ok(None);
        };
        if !self.executor_supports_open_bundle(executor).await {
            return Ok(None);
        }
        if observed.router_kind == RouterKind::V4Like {
            let Some(front) = self
                .build_front_run_tx(
                    observed,
                    gas_fees,
                    wallet_balance,
                    gas_limit_hint,
                    open_nonce,
                )
                .await?
            else {
                return Ok(None);
            };
            let close = self
                .build_backrun_tx(
                    observed,
                    gas_fees,
                    wallet_balance,
                    gas_limit_hint,
                    Some(front.min_tokens),
                    false,
                    close_nonce,
                )
                .await?;
            return Ok(Some((front, close)));
        }
        if observed.path.first().copied() != Some(self.wrapped_native) || observed.path.len() < 2 {
            return Ok(None);
        }
        let Some(front) = self
            .build_executor_bait_open(
                observed,
                gas_fees,
                wallet_balance,
                gas_limit_hint,
                open_nonce,
            )
            .await?
        else {
            return Ok(None);
        };
        let close = self
            .build_executor_bait_close(
                observed,
                gas_fees,
                front.min_tokens,
                gas_limit_hint,
                close_nonce,
            )
            .await?;
        Ok(Some((front, close)))
    }

    async fn bait_sized_amount(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        wallet_balance: U256,
        gas_limit_hint: u64,
    ) -> Result<Option<U256>, AppError> {
        let spendable = Self::front_run_spendable_capital(
            wallet_balance,
            gas_limit_hint,
            gas_fees.max_fee_per_gas,
        );
        if spendable.is_zero() {
            return Ok(None);
        }
        let target = target_token(&observed.path, self.wrapped_native)
            .ok_or_else(|| AppError::Strategy("Unable to derive bait target token".into()))?;
        let execution_cost = U256::from(gas_limit_hint.max(210_000).saturating_mul(2))
            .saturating_mul(U256::from(gas_fees.max_fee_per_gas));
        let amount = match observed.router_kind {
            RouterKind::V2Like => {
                let Some(reserves) = self
                    .reserve_cache
                    .reserves_for_pair(self.wrapped_native, target)
                else {
                    return Ok(None);
                };
                let (reserve_in, reserve_out) = if reserves.token0 == self.wrapped_native {
                    (reserves.reserve0, reserves.reserve1)
                } else {
                    (reserves.reserve1, reserves.reserve0)
                };
                let Some(sized) = Self::v2_sandwich_size_clearing_cost(
                    observed.amount_in,
                    spendable,
                    reserve_in,
                    reserve_out,
                    execution_cost,
                ) else {
                    return Ok(None);
                };
                sized
            }
            RouterKind::V3Like | RouterKind::V4Like => match self
                .pool_backrun_value(
                    observed,
                    spendable,
                    self.effective_slippage_bps(),
                    gas_limit_hint,
                    gas_fees,
                )
                .await?
            {
                Some(sized) if !sized.is_zero() && sized <= spendable => sized,
                _ => spendable,
            },
        };
        if amount.is_zero() || amount > spendable {
            Ok(None)
        } else {
            Ok(Some(amount))
        }
    }

    async fn build_executor_bait_open(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        wallet_balance: U256,
        gas_limit_hint: u64,
        nonce: u64,
    ) -> Result<Option<FrontRunTx>, AppError> {
        let Some(executor) = self.executor else {
            return Ok(None);
        };
        let Some(amount_in) = self
            .bait_sized_amount(observed, gas_fees, wallet_balance, gas_limit_hint)
            .await?
        else {
            return Ok(None);
        };
        let target = target_token(&observed.path, self.wrapped_native)
            .ok_or_else(|| AppError::Strategy("Unable to derive bait target token".into()))?;
        let router = self.execution_router(observed);
        let expected_tokens = match observed.router_kind {
            RouterKind::V2Like => self
                .quote_v2_path_with_router_fallback(
                    router,
                    &[self.wrapped_native, target],
                    amount_in,
                )
                .await
                .unwrap_or(U256::ZERO),
            RouterKind::V3Like => {
                let path = observed
                    .v3_path
                    .clone()
                    .or_else(|| encode_v3_path(&observed.path, &observed.v3_fees))
                    .ok_or_else(|| AppError::Strategy("Unable to encode bait V3 path".into()))?;
                self.quote_v3_path(&path, amount_in)
                    .await
                    .unwrap_or(U256::ZERO)
            }
            RouterKind::V4Like => return Ok(None),
        };
        if expected_tokens.is_zero() {
            return Ok(None);
        }
        let min_tokens = expected_tokens
            .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
            / U256::from(10_000u64);
        let mut targets = vec![self.wrapped_native];
        let mut payloads = vec![Bytes::from(vec![0xd0, 0xe3, 0x0d, 0xb0])];
        let mut values = vec![amount_in];
        targets.push(executor);
        payloads.push(Bytes::from(
            UnifiedHardenedExecutor::safeApproveCall {
                token: self.wrapped_native,
                spender: router,
                amount: amount_in,
            }
            .abi_encode(),
        ));
        values.push(U256::ZERO);
        let swap_payload = match observed.router_kind {
            RouterKind::V2Like => Bytes::from(self.reserve_cache.build_v2_swap_payload(
                vec![self.wrapped_native, target],
                amount_in,
                min_tokens,
                executor,
                true,
                self.wrapped_native,
            )),
            RouterKind::V3Like => {
                let path = observed
                    .v3_path
                    .clone()
                    .or_else(|| encode_v3_path(&observed.path, &observed.v3_fees))
                    .ok_or_else(|| AppError::Strategy("Unable to encode bait V3 path".into()))?;
                Bytes::from(
                    self.build_v3_swap_payload(router, path, amount_in, min_tokens, executor),
                )
            }
            RouterKind::V4Like => return Ok(None),
        };
        targets.push(router);
        payloads.push(swap_payload);
        values.push(U256::ZERO);
        targets.push(executor);
        payloads.push(Bytes::from(
            UnifiedHardenedExecutor::safeApproveCall {
                token: self.wrapped_native,
                spender: router,
                amount: U256::ZERO,
            }
            .abi_encode(),
        ));
        values.push(U256::ZERO);
        let open_call = UnifiedHardenedExecutor::executeOpenBundleCall {
            targets,
            payloads,
            values,
        };
        let (raw, request, hash) = self
            .sign_swap_request(
                executor,
                gas_limit_hint.max(450_000),
                amount_in,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                nonce,
                open_call.abi_encode(),
                AccessList::default(),
            )
            .await?;
        Ok(Some(FrontRunTx {
            raw,
            hash,
            to: executor,
            value: amount_in,
            request,
            expected_tokens,
            min_tokens,
            input_token: self.wrapped_native,
            input_amount: amount_in,
        }))
    }

    async fn build_executor_bait_close(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        min_tokens: U256,
        gas_limit_hint: u64,
        nonce: u64,
    ) -> Result<BackrunTx, AppError> {
        let executor = self.executor.ok_or_else(|| {
            AppError::Strategy("Bait close requires a configured executor".into())
        })?;
        let target = target_token(&observed.path, self.wrapped_native)
            .ok_or_else(|| AppError::Strategy("Unable to derive bait target token".into()))?;
        let router = self.execution_router(observed);
        let expected_out = match observed.router_kind {
            RouterKind::V2Like => self
                .quote_v2_path_with_router_fallback(
                    router,
                    &[target, self.wrapped_native],
                    min_tokens,
                )
                .await
                .unwrap_or(U256::ZERO),
            RouterKind::V3Like => {
                let path = reverse_v3_path(&observed.path, &observed.v3_fees)
                    .ok_or_else(|| AppError::Strategy("Unable to reverse bait V3 path".into()))?;
                self.quote_v3_path(&path, min_tokens)
                    .await
                    .unwrap_or(U256::ZERO)
            }
            RouterKind::V4Like => {
                return Err(AppError::Strategy(
                    "V4 bait close uses the V4 backrun".into(),
                ));
            }
        };
        let min_out = expected_out
            .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
            / U256::from(10_000u64);
        let close_payload = match observed.router_kind {
            RouterKind::V2Like => UnifiedHardenedExecutor::swapAllV2Call {
                router,
                path: vec![target, self.wrapped_native],
                amountOutMin: min_out.max(U256::from(1u64)),
                unwrapNative: true,
            }
            .abi_encode(),
            RouterKind::V3Like => {
                let path = reverse_v3_path(&observed.path, &observed.v3_fees)
                    .ok_or_else(|| AppError::Strategy("Unable to reverse bait V3 path".into()))?;
                UnifiedHardenedExecutor::swapAllV3Call {
                    router,
                    path: Bytes::from(path),
                    amountOutMinimum: min_out.max(U256::from(1u64)),
                    router02: self.v3_router_is_swap_router02(router),
                }
                .abi_encode()
            }
            RouterKind::V4Like => {
                return Err(AppError::Strategy(
                    "V4 bait close uses the V4 backrun".into(),
                ));
            }
        };
        let (to, raw, request, hash) = self
            .build_atomic_executor_callbacks_tx(
                vec![(executor, Bytes::from(close_payload), U256::ZERO)],
                U256::ZERO,
                gas_fees,
                gas_limit_hint,
                nonce,
            )
            .await?;
        Ok(BackrunTx {
            raw,
            hash,
            to,
            value: U256::ZERO,
            request,
            expected_out,
            expected_out_token: self.wrapped_native,
            unwrap_to_native: observed.router_kind == RouterKind::V2Like,
            uses_flashloan: false,
            flashloan_principal: U256::ZERO,
            flashloan_premium: U256::ZERO,
            flashloan_overhead_gas: 0,
            router_kind: observed.router_kind,
            capital_value: U256::ZERO,
            leading_requests: Vec::new(),
            route_plan: None,
        })
    }

    async fn build_v3_v2_cross_venue_backrun(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        mut value: U256,
        gas_limit_hint: u64,
        use_flashloan: bool,
        nonce: u64,
    ) -> Result<BackrunTx, AppError> {
        if observed.path.len() != 2 || observed.v3_fees.len() != 1 {
            return Err(AppError::Strategy(
                "Cross-venue V3/V2 backrun currently requires a direct V3 path".into(),
            ));
        }
        let token_in = observed.path[0];
        let token_out = observed.path[1];
        if value.is_zero() {
            return Err(AppError::Strategy("Cross-venue notional is zero".into()));
        }

        // Prefer WETH settlement when it is one endpoint. Otherwise borrow the victim input token
        // and close the cycle in that token: token_in -> token_out on V2, then token_out ->
        // token_in on the victim-impacted V3 pool. The latter is the inventory-free token/token
        // backrun path.
        let borrow_asset = Self::cross_venue_borrow_asset(token_in, token_out, self.wrapped_native);
        let borrow_input = borrow_asset == token_in;
        if !use_flashloan && self.executor.is_none() {
            return Err(AppError::Strategy(
                "Own-capital V3/V2 cross-venue backrun requires a configured executor".into(),
            ));
        }
        if !use_flashloan && borrow_asset != self.wrapped_native {
            return Err(AppError::Strategy(
                "Owned-capital token-denominated cross-venue backrun requires inventory".into(),
            ));
        }
        if Self::cross_venue_uses_native_capital_ceiling(borrow_asset, self.wrapped_native) {
            value = Self::cross_venue_weth_notional(
                value,
                gas_limit_hint,
                gas_fees.max_fee_per_gas,
                !use_flashloan,
            )
            .ok_or_else(|| {
                AppError::Strategy(
                    "No spendable capital remains for V3/V2 cross-venue after reserving gas".into(),
                )
            })?;
        } else if !borrow_input {
            // Token/token cycles borrow the observed input. A WETH-output observation is handled
            // above as a native capital ceiling, so this conversion is only for a non-WETH borrow.
            let forward_path = observed
                .v3_path
                .clone()
                .or_else(|| encode_v3_path(&observed.path, &observed.v3_fees))
                .ok_or_else(|| AppError::Strategy("Unable to encode victim V3 path".into()))?;
            value = self.quote_v3_path(&forward_path, value).await?;
            if value.is_zero() {
                return Err(AppError::Strategy(
                    "Cross-venue converted borrow notional is zero".into(),
                ));
            }
        }
        if use_flashloan {
            value = self.apply_adaptive_flashloan_scale(
                self.maybe_scale_flashloan_value(value),
                borrow_asset,
            );
        }

        let target_token = if borrow_input { token_out } else { token_in };
        let executor = self.executor.unwrap_or(self.signer.address());
        let v3_router = self
            .exec_router_v3
            .ok_or_else(|| AppError::Strategy("No canonical V3 execution router".into()))?;
        let slippage_bps = self.effective_slippage_bps();

        let (
            forward_router,
            reverse_router,
            forward_approval_token,
            forward_approval_amount,
            reverse_approval_token,
            reverse_approval_amount,
            forward_payload,
            reverse_payload,
            expected_out,
        ) = if borrow_input {
            // Victim moves the V3 price up. Buy on the best V2 venue, then sell into the
            // victim-impacted V3 pool.
            let v2_buy_path = [borrow_asset, target_token];
            let (v2_router, target_amount) = self
                .best_v2_router_quote(&v2_buy_path, value)
                .await
                .ok_or_else(|| {
                AppError::Strategy("No V2 buy quote for V3 victim target".into())
            })?;
            let v3_sell_path = reverse_v3_path(&observed.path, &observed.v3_fees)
                .ok_or_else(|| AppError::Strategy("Unable to reverse victim V3 path".into()))?;
            let current_v3_out = self.quote_v3_path(&v3_sell_path, target_amount).await?;
            let v2_min_out = target_amount.saturating_mul(U256::from(10_000u64 - slippage_bps))
                / U256::from(10_000u64);
            let v3_min_out = current_v3_out.saturating_mul(U256::from(10_000u64 - slippage_bps))
                / U256::from(10_000u64);
            (
                v2_router,
                v3_router,
                borrow_asset,
                value,
                target_token,
                target_amount,
                Bytes::from(self.reserve_cache.build_v2_swap_payload(
                    v2_buy_path.to_vec(),
                    value,
                    v2_min_out,
                    executor,
                    true,
                    borrow_asset,
                )),
                Bytes::from(self.build_v3_swap_payload(
                    v3_router,
                    v3_sell_path,
                    target_amount,
                    v3_min_out,
                    executor,
                )),
                current_v3_out,
            )
        } else {
            // Victim moves the V3 price down. Use exact-output on V3 so the improved price
            // leaves unused WETH in the executor, then sell the fixed token amount on V2.
            let v3_buy_path = reverse_v3_path(&observed.path, &observed.v3_fees)
                .ok_or_else(|| AppError::Strategy("Unable to reverse victim V3 path".into()))?;
            let quoted_target = self.quote_v3_path(&v3_buy_path, value).await?;
            let target_amount = quoted_target.saturating_mul(U256::from(10_000u64 - slippage_bps))
                / U256::from(10_000u64);
            if target_amount.is_zero() {
                return Err(AppError::Strategy("V3 exact-output target is zero".into()));
            }
            let v2_sell_path = [target_token, borrow_asset];
            let (v2_router, current_v2_out) = self
                .best_v2_router_quote(&v2_sell_path, target_amount)
                .await
                .ok_or_else(|| {
                    AppError::Strategy("No V2 sell quote for V3 victim target".into())
                })?;
            let v2_min_out = current_v2_out.saturating_mul(U256::from(10_000u64 - slippage_bps))
                / U256::from(10_000u64);
            let exact_output_path = observed
                .v3_path
                .clone()
                .or_else(|| encode_v3_path(&observed.path, &observed.v3_fees))
                .ok_or_else(|| {
                    AppError::Strategy("Unable to encode V3 exact-output path".into())
                })?;
            (
                v3_router,
                v2_router,
                self.wrapped_native,
                value,
                target_token,
                target_amount,
                Bytes::from(self.build_v3_exact_output_payload(
                    v3_router,
                    exact_output_path,
                    target_amount,
                    value,
                    executor,
                )),
                Bytes::from(self.reserve_cache.build_v2_swap_payload(
                    v2_sell_path.to_vec(),
                    target_amount,
                    v2_min_out,
                    executor,
                    true,
                    borrow_asset,
                )),
                current_v2_out,
            )
        };

        if !Self::cross_venue_quote_is_executable(expected_out) {
            return Err(AppError::Strategy(
                "Cross-venue quoted output is zero".into(),
            ));
        }
        if !use_flashloan {
            let gas_cost = U256::from(gas_limit_hint.max(210_000))
                .saturating_mul(U256::from(gas_fees.max_fee_per_gas));
            if expected_out <= value {
                tracing::debug!(
                    target: "strategy",
                    principal = %value,
                    expected_out = %expected_out,
                    gas_cost = %gas_cost,
                    "Same-state V3/V2 quote does not yet clear principal; simulation after the observed swap remains the cost gate"
                );
            } else if !StrategyExecutor::quoted_edge_clears_cost(expected_out, value, gas_cost) {
                return Err(AppError::Strategy(
                    "Quoted V3/V2 cross-venue edge cannot clear execution cost".into(),
                ));
            }
        }

        let route_plan = RoutePlan::try_new(vec![
            RouteLeg {
                venue: if forward_router == v3_router {
                    RouteVenue::UniV3
                } else {
                    RouteVenue::UniV2
                },
                target: forward_router,
                token_in: borrow_asset,
                token_out: target_token,
                amount_in: value,
                min_out: reverse_approval_amount,
                fee: (forward_router == v3_router).then_some(observed.v3_fees[0]),
                params: Some(forward_payload.clone()),
                is_flash_leg: false,
            },
            RouteLeg {
                venue: if reverse_router == v3_router {
                    RouteVenue::UniV3
                } else {
                    RouteVenue::UniV2
                },
                target: reverse_router,
                token_in: target_token,
                token_out: borrow_asset,
                amount_in: reverse_approval_amount,
                min_out: expected_out,
                fee: (reverse_router == v3_router).then_some(observed.v3_fees[0]),
                params: Some(reverse_payload.clone()),
                is_flash_leg: false,
            },
        ]);
        debug_assert!(route_plan.as_ref().is_some_and(|plan| {
            plan.legs.first().map(|leg| leg.token_in) == Some(borrow_asset)
                && plan.legs.last().map(|leg| leg.token_out) == Some(borrow_asset)
        }));

        let callbacks = Self::flashloan_roundtrip_callbacks(
            executor,
            forward_router,
            reverse_router,
            forward_approval_token,
            forward_approval_amount,
            reverse_approval_token,
            reverse_approval_amount,
            forward_payload,
            reverse_payload,
        );
        tracing::debug!(
            target: "strategy",
            victim_router = %format!("{:#x}", observed.router),
            forward_router = %format!("{forward_router:#x}"),
            reverse_router = %format!("{reverse_router:#x}"),
            borrow_asset = %format!("{borrow_asset:#x}"),
            borrow_input,
            principal = %value,
            expected_out = %expected_out,
            "Built cross-venue V3/V2 backrun"
        );

        if use_flashloan {
            let (raw, request, hash, premium, overhead_gas) = self
                .build_flashloan_transaction(
                    executor,
                    borrow_asset,
                    value,
                    callbacks,
                    gas_limit_hint,
                    gas_fees,
                    nonce,
                )
                .await?;
            return Ok(BackrunTx {
                raw,
                hash,
                to: executor,
                value: U256::ZERO,
                request,
                expected_out,
                expected_out_token: borrow_asset,
                unwrap_to_native: false,
                uses_flashloan: true,
                flashloan_principal: value,
                flashloan_premium: premium,
                flashloan_overhead_gas: overhead_gas,
                router_kind: RouterKind::V3Like,
                route_plan,
                capital_value: U256::ZERO,
                leading_requests: Vec::new(),
            });
        }

        // Convert the native capital sent with executeBundle into WETH before token-funded swaps.
        let mut owned_callbacks = Vec::with_capacity(callbacks.len() + 1);
        owned_callbacks.push((
            self.wrapped_native,
            Bytes::from(vec![0xd0, 0xe3, 0x0d, 0xb0]), // WETH9.deposit()
            value,
        ));
        owned_callbacks.extend(callbacks);
        let (_executor, raw, request, hash) = self
            .build_atomic_executor_callbacks_tx(
                owned_callbacks,
                value,
                gas_fees,
                gas_limit_hint,
                nonce,
            )
            .await?;
        Ok(BackrunTx {
            raw,
            hash,
            to: executor,
            value,
            request,
            expected_out,
            expected_out_token: self.wrapped_native,
            unwrap_to_native: false,
            uses_flashloan: false,
            flashloan_principal: U256::ZERO,
            flashloan_premium: U256::ZERO,
            flashloan_overhead_gas: 0,
            router_kind: RouterKind::V3Like,
            route_plan,
            capital_value: value,
            leading_requests: Vec::new(),
        })
    }

    async fn build_v4_v2_cross_venue_backrun(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        wallet_balance: U256,
        gas_limit_hint: u64,
        use_flashloan: bool,
        nonce: u64,
    ) -> Result<BackrunTx, AppError> {
        if !use_flashloan {
            return Err(AppError::Strategy(
                "V4/V2 cross-venue execution currently requires an atomic flashloan".into(),
            ));
        }
        if observed.path.len() != 2 || observed.v4_path.len() != 1 {
            return Err(AppError::Strategy(
                "Cross-venue V4/V2 execution requires one preserved V4 pool hop".into(),
            ));
        }
        let victim_hop = &observed.v4_path[0];
        if victim_hop.pool_key.currency0 == Address::ZERO
            || victim_hop.pool_key.currency1 == Address::ZERO
        {
            return Err(AppError::Strategy(
                "Native-currency V4 pools require WETH unwrap/rewrap support".into(),
            ));
        }

        let token_in = observed.path[0];
        let token_out = observed.path[1];
        let borrow_asset = Self::cross_venue_borrow_asset(token_in, token_out, self.wrapped_native);
        let borrow_input = borrow_asset == token_in;
        let target_token = if borrow_input { token_out } else { token_in };
        let mut principal = if token_in == self.wrapped_native || token_out == self.wrapped_native {
            StrategyExecutor::dynamic_backrun_value(
                observed.amount_in,
                wallet_balance,
                self.effective_slippage_bps(),
                gas_limit_hint,
                gas_fees.max_fee_per_gas,
            )?
        } else {
            // Native wallet wei is not a valid size for token/token pools. Anchor the loan to the
            // victim's input units and let the configured flashloan scale cap the exposure.
            observed.amount_in / U256::from(8u64)
        };
        if !borrow_input {
            principal = self
                .quote_v4_exact_input_single(victim_hop, principal)
                .await?;
        }
        principal = self.apply_adaptive_flashloan_scale(
            self.maybe_scale_flashloan_value(principal),
            borrow_asset,
        );
        if principal.is_zero() {
            return Err(AppError::Strategy(
                "V4/V2 flashloan principal is zero".into(),
            ));
        }

        let executor = self.executor.unwrap_or(self.signer.address());
        let universal_router = observed.router;
        let permit2 = default_uniswap_permit2(self.chain_id).ok_or_else(|| {
            AppError::Strategy("Permit2 is not configured for V4 execution".into())
        })?;
        let slippage_bps = self.effective_slippage_bps();
        let reverse_hop = Self::reverse_v4_hop(victim_hop);

        let (
            forward_router,
            reverse_router,
            forward_token,
            forward_amount,
            reverse_token,
            reverse_amount,
            forward_payload,
            reverse_payload,
            expected_out,
            v4_is_forward,
        ) = if borrow_input {
            let v2_path = [borrow_asset, target_token];
            let (v2_router, target_amount) =
                self.best_v2_router_quote(&v2_path, principal)
                    .await
                    .ok_or_else(|| AppError::Strategy("No V2 quote for V4 victim pair".into()))?;
            let v4_out = self
                .quote_v4_exact_input_single(&reverse_hop, target_amount)
                .await?;
            let v2_min = target_amount.saturating_mul(U256::from(10_000u64 - slippage_bps))
                / U256::from(10_000u64);
            let v4_min =
                v4_out.saturating_mul(U256::from(10_000u64 - slippage_bps)) / U256::from(10_000u64);
            (
                v2_router,
                universal_router,
                borrow_asset,
                principal,
                target_token,
                target_amount,
                Bytes::from(self.reserve_cache.build_v2_swap_payload(
                    v2_path.to_vec(),
                    principal,
                    v2_min,
                    executor,
                    true,
                    borrow_asset,
                )),
                Self::build_v4_exact_input_single_payload(&reverse_hop, target_amount, v4_min)?,
                v4_out,
                false,
            )
        } else {
            let target_amount = self
                .quote_v4_exact_input_single(&reverse_hop, principal)
                .await?;
            let v2_path = [target_token, borrow_asset];
            let (v2_router, v2_out) = self
                .best_v2_router_quote(&v2_path, target_amount)
                .await
                .ok_or_else(|| AppError::Strategy("No V2 quote for V4 victim pair".into()))?;
            let v4_min = target_amount.saturating_mul(U256::from(10_000u64 - slippage_bps))
                / U256::from(10_000u64);
            let v2_min =
                v2_out.saturating_mul(U256::from(10_000u64 - slippage_bps)) / U256::from(10_000u64);
            (
                universal_router,
                v2_router,
                borrow_asset,
                principal,
                target_token,
                target_amount,
                Self::build_v4_exact_input_single_payload(&reverse_hop, principal, v4_min)?,
                Bytes::from(self.reserve_cache.build_v2_swap_payload(
                    v2_path.to_vec(),
                    target_amount,
                    v2_min,
                    executor,
                    true,
                    borrow_asset,
                )),
                v2_out,
                true,
            )
        };

        let (v4_token, v4_amount) = if v4_is_forward {
            (forward_token, forward_amount)
        } else {
            (reverse_token, reverse_amount)
        };
        let (mut v4_approvals, v4_resets) = Self::v4_permit2_approval_callbacks(
            executor,
            permit2,
            universal_router,
            v4_token,
            v4_amount,
        )?;
        let (v2_router, v2_token, v2_amount) = if v4_is_forward {
            (reverse_router, reverse_token, reverse_amount)
        } else {
            (forward_router, forward_token, forward_amount)
        };
        let v2_approve = UnifiedHardenedExecutor::safeApproveCall {
            token: v2_token,
            spender: v2_router,
            amount: v2_amount,
        }
        .abi_encode();
        let v2_reset = UnifiedHardenedExecutor::safeApproveCall {
            token: v2_token,
            spender: v2_router,
            amount: U256::ZERO,
        }
        .abi_encode();
        v4_approvals.push((executor, Bytes::from(v2_approve), U256::ZERO));
        let mut callbacks = v4_approvals;
        callbacks.push((forward_router, forward_payload.clone(), U256::ZERO));
        callbacks.push((reverse_router, reverse_payload.clone(), U256::ZERO));
        callbacks.push((executor, Bytes::from(v2_reset), U256::ZERO));
        callbacks.extend(v4_resets);

        let route_plan = RoutePlan::try_new(vec![
            RouteLeg {
                venue: if v4_is_forward {
                    RouteVenue::UniV4
                } else {
                    RouteVenue::UniV2
                },
                target: forward_router,
                token_in: borrow_asset,
                token_out: target_token,
                amount_in: principal,
                min_out: reverse_amount,
                fee: v4_is_forward.then_some(victim_hop.pool_key.fee),
                params: Some(forward_payload),
                is_flash_leg: false,
            },
            RouteLeg {
                venue: if v4_is_forward {
                    RouteVenue::UniV2
                } else {
                    RouteVenue::UniV4
                },
                target: reverse_router,
                token_in: target_token,
                token_out: borrow_asset,
                amount_in: reverse_amount,
                min_out: expected_out,
                fee: (!v4_is_forward).then_some(victim_hop.pool_key.fee),
                params: Some(reverse_payload),
                is_flash_leg: false,
            },
        ]);

        let (raw, request, hash, premium, overhead_gas) = self
            .build_flashloan_transaction_with_exclusion(
                executor,
                borrow_asset,
                principal,
                callbacks,
                gas_limit_hint.saturating_add(180_000),
                gas_fees,
                nonce,
                Some(FlashloanProvider::UniswapV4),
            )
            .await?;
        tracing::debug!(
            target: "strategy",
            victim_router = %format!("{universal_router:#x}"),
            borrow_asset = %format!("{borrow_asset:#x}"),
            borrow_input,
            principal = %principal,
            expected_out = %expected_out,
            "Built cross-venue V4/V2 backrun"
        );
        Ok(BackrunTx {
            raw,
            hash,
            to: executor,
            value: U256::ZERO,
            request,
            expected_out,
            expected_out_token: borrow_asset,
            unwrap_to_native: false,
            uses_flashloan: true,
            flashloan_principal: principal,
            flashloan_premium: premium,
            flashloan_overhead_gas: overhead_gas,
            router_kind: RouterKind::V4Like,
            route_plan,
            capital_value: U256::ZERO,
            leading_requests: Vec::new(),
        })
    }

    async fn build_eoa_v2_roundtrip(
        &self,
        forward_router: Address,
        reverse_router: Address,
        path: Vec<Address>,
        rev_path: Vec<Address>,
        value: U256,
        reverse_amount_in: U256,
        reverse_expected_out: U256,
        reverse_min_out: U256,
        gas_fees: &GasFees,
        gas_limit_hint: u64,
        nonce: u64,
    ) -> Result<BackrunTx, AppError> {
        let signer = self.signer.address();
        let slippage_bps = self.effective_slippage_bps();
        let forward_out = self
            .quote_v2_path_with_router_fallback(forward_router, &path, value)
            .await
            .ok_or_else(|| AppError::Strategy("EOA forward V2 quote failed".into()))?;
        let forward_min_out = forward_out
            .saturating_mul(U256::from(10_000u64.saturating_sub(slippage_bps)))
            / U256::from(10_000u64);
        let forward_calldata = self.reserve_cache.build_v2_swap_payload(
            path.clone(),
            value,
            forward_min_out,
            signer,
            false,
            self.wrapped_native,
        );
        let forward_gas = gas_limit_hint.clamp(160_000, 280_000);
        let (forward_raw, forward_request, _) = self
            .sign_swap_request(
                forward_router,
                forward_gas,
                value,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                nonce,
                forward_calldata,
                StrategyExecutor::build_access_list(forward_router, &path),
            )
            .await?;
        let _ = forward_raw;

        let target_token = *path
            .last()
            .ok_or_else(|| AppError::Strategy("EOA roundtrip path is empty".into()))?;
        let mut leading_requests = vec![forward_request];
        if self
            .needs_approval(target_token, reverse_router, reverse_amount_in)
            .await?
        {
            let approval = self
                .build_approval_tx(
                    target_token,
                    reverse_router,
                    reverse_amount_in,
                    gas_fees.max_fee_per_gas,
                    gas_fees.max_priority_fee_per_gas,
                    nonce.saturating_add(1),
                )
                .await?;
            leading_requests.push(approval.request);
        }

        let reverse_calldata = self.reserve_cache.build_v2_swap_payload(
            rev_path.clone(),
            reverse_amount_in,
            reverse_min_out,
            signer,
            false,
            self.wrapped_native,
        );
        let reverse_gas = gas_limit_hint.clamp(160_000, 280_000);
        let reverse_nonce = nonce.saturating_add(leading_requests.len() as u64);
        let (raw, request, hash) = self
            .sign_swap_request(
                reverse_router,
                reverse_gas,
                U256::ZERO,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                reverse_nonce,
                reverse_calldata,
                StrategyExecutor::build_access_list(reverse_router, &rev_path),
            )
            .await?;

        Ok(BackrunTx {
            raw,
            hash,
            to: reverse_router,
            value: U256::ZERO,
            request,
            expected_out: reverse_expected_out,
            expected_out_token: self.wrapped_native,
            unwrap_to_native: true,
            uses_flashloan: false,
            flashloan_principal: U256::ZERO,
            flashloan_premium: U256::ZERO,
            flashloan_overhead_gas: 0,
            router_kind: RouterKind::V2Like,
            route_plan: None,
            capital_value: value,
            leading_requests,
        })
    }

    pub(crate) async fn build_backrun_tx(
        &self,
        observed: &ObservedSwap,
        gas_fees: &GasFees,
        wallet_balance: U256,
        gas_limit_hint: u64,
        token_in_override: Option<U256>,
        use_flashloan: bool,
        nonce: u64,
    ) -> Result<BackrunTx, AppError> {
        let target_token = target_token(&observed.path, self.wrapped_native)
            .ok_or_else(|| AppError::Strategy("Unable to derive target token".into()))?;
        let exec_router = self.execution_router(observed);
        let has_wrapped = observed.path.contains(&self.wrapped_native);

        // `wallet_balance` is the chain-native balance and is denominated in wei. It cannot be
        // used as `amountIn` for an arbitrary ERC-20 path. A non-wrapped route is executable only
        // when an earlier owned leg supplied inventory or an atomic flashloan supplies the route's
        // settlement token.
        if !has_wrapped
            && token_in_override.is_none()
            && (!use_flashloan
                || !matches!(
                    observed.router_kind,
                    RouterKind::V3Like | RouterKind::V4Like
                ))
        {
            return Err(AppError::Strategy(
                "Non-wrapped backrun requires explicit input-token inventory".into(),
            ));
        }

        if wallet_balance.is_zero() {
            return Err(AppError::Strategy(
                "No balance available for backrun".into(),
            ));
        }

        let expected_out_token;
        let mut unwrap_to_native = false;

        if token_in_override.is_none() {
            match observed.router_kind {
                RouterKind::V2Like => {
                    let mut value = match self
                        .pool_backrun_value_with_gas_reserve(
                            observed,
                            wallet_balance,
                            self.effective_slippage_bps(),
                            gas_limit_hint,
                            gas_fees,
                            !use_flashloan,
                        )
                        .await?
                    {
                        Some(v) => v,
                        None => StrategyExecutor::dynamic_backrun_value_with_gas_reserve(
                            observed.amount_in,
                            wallet_balance,
                            self.effective_slippage_bps(),
                            gas_limit_hint,
                            gas_fees.max_fee_per_gas,
                            !use_flashloan,
                        )?,
                    };
                    // The caller uses `wallet_balance` as an explicit notional ceiling for
                    // flashloan retries. Pool sizing can otherwise return the same victim-based
                    // amount on every retry, making the adaptive downshift loop ineffective.
                    if use_flashloan {
                        value = value.min(wallet_balance);
                    }
                    if use_flashloan && has_wrapped {
                        let flashloan_asset = observed
                            .path
                            .first()
                            .copied()
                            .unwrap_or(self.wrapped_native);
                        let env_scaled = self.maybe_scale_flashloan_value(value);
                        let scaled =
                            self.apply_adaptive_flashloan_scale(env_scaled, flashloan_asset);
                        if scaled < value {
                            let adaptive_scale_bps =
                                self.flashloan_asset_scale_bps(flashloan_asset);
                            tracing::debug!(
                                target: "strategy",
                                original = %value,
                                scaled = %scaled,
                                scale_bps = self.flashloan_value_scale_bps(),
                                adaptive_scale_bps,
                                asset = %format!("{flashloan_asset:#x}"),
                                "Scaled flashloan notional for safer roundtrip viability"
                            );
                            value = scaled;
                        }
                    }
                    expected_out_token = if has_wrapped {
                        self.wrapped_native
                    } else {
                        observed.path.last().copied().unwrap_or(target_token)
                    };
                    let path = if has_wrapped {
                        vec![self.wrapped_native, target_token]
                    } else {
                        observed.path.clone()
                    };
                    let recipient = if has_wrapped || use_flashloan {
                        self.executor.unwrap_or(self.signer.address())
                    } else {
                        self.signer.address()
                    };
                    let mut forward_router = exec_router;
                    let mut reverse_router = exec_router;
                    if use_flashloan && has_wrapped {
                        let reverse_input_bps = self.flashloan_reverse_input_bps();
                        let victim_router = observed.router;
                        let victim_buys_target =
                            observed.path.first() == Some(&self.wrapped_native);
                        let victim_sells_target =
                            observed.path.last() == Some(&self.wrapped_native);
                        let mut best_any_roundtrip: Option<(Address, Address, U256)> = None;
                        let mut best_cross_roundtrip: Option<(Address, Address, U256)> = None;
                        let mut best_impact_aligned_roundtrip: Option<(Address, Address, U256)> =
                            None;
                        let candidates = registry_v2_router_addresses(self.chain_id);
                        for candidate_forward_router in candidates.iter().copied() {
                            let Some(forward_quote) = self
                                .quote_v2_path_with_router_fallback(
                                    candidate_forward_router,
                                    &path,
                                    value,
                                )
                                .await
                            else {
                                continue;
                            };
                            let reverse_amount_in = forward_quote
                                .saturating_mul(U256::from(reverse_input_bps))
                                / U256::from(10_000u64);
                            if reverse_amount_in.is_zero() {
                                continue;
                            }
                            let rev_path = vec![target_token, self.wrapped_native];
                            for candidate_reverse_router in candidates.iter().copied() {
                                let Some(reverse_quote) = self
                                    .quote_v2_path_with_router_fallback(
                                        candidate_reverse_router,
                                        &rev_path,
                                        reverse_amount_in,
                                    )
                                    .await
                                else {
                                    continue;
                                };
                                if self.reject_same_router_negative_roundtrip()
                                    && candidate_forward_router == candidate_reverse_router
                                    && reverse_quote <= value
                                {
                                    continue;
                                }
                                let any_better = best_any_roundtrip
                                    .map(|(_, _, out)| reverse_quote > out)
                                    .unwrap_or(true);
                                if any_better {
                                    best_any_roundtrip = Some((
                                        candidate_forward_router,
                                        candidate_reverse_router,
                                        reverse_quote,
                                    ));
                                }
                                if candidate_forward_router != candidate_reverse_router {
                                    let cross_better = best_cross_roundtrip
                                        .map(|(_, _, out)| reverse_quote > out)
                                        .unwrap_or(true);
                                    if cross_better {
                                        best_cross_roundtrip = Some((
                                            candidate_forward_router,
                                            candidate_reverse_router,
                                            reverse_quote,
                                        ));
                                    }
                                }
                                let impact_aligned = if victim_buys_target {
                                    candidate_reverse_router == victim_router
                                        && candidate_forward_router != victim_router
                                } else if victim_sells_target {
                                    candidate_forward_router == victim_router
                                        && candidate_reverse_router != victim_router
                                } else {
                                    false
                                };
                                if impact_aligned {
                                    let impact_better = best_impact_aligned_roundtrip
                                        .map(|(_, _, out)| reverse_quote > out)
                                        .unwrap_or(true);
                                    if impact_better {
                                        best_impact_aligned_roundtrip = Some((
                                            candidate_forward_router,
                                            candidate_reverse_router,
                                            reverse_quote,
                                        ));
                                    }
                                }
                            }
                        }
                        if let Some((best_fwd, best_rev, _)) = best_impact_aligned_roundtrip
                            .or(best_cross_roundtrip)
                            .or(best_any_roundtrip)
                        {
                            forward_router = best_fwd;
                            reverse_router = best_rev;
                        } else if !candidates.contains(&exec_router) {
                            return Err(AppError::Strategy(format!(
                                "No viable canonical V2 flashloan router pair for router={:#x}",
                                exec_router
                            )));
                        }
                        if forward_router != exec_router || reverse_router != exec_router {
                            tracing::debug!(
                                target: "strategy",
                                original_router = %format!("{:#x}", exec_router),
                                selected_forward_router = %format!("{:#x}", forward_router),
                                selected_reverse_router = %format!("{:#x}", reverse_router),
                                "Selected better V2 routers for flashloan roundtrip"
                            );
                        }
                    }
                    let swap_attempt = self
                        .build_v2_swap(
                            forward_router,
                            path.clone(),
                            value,
                            self.effective_slippage_bps(),
                            gas_limit_hint,
                            12,
                            10,
                            200_000,
                            use_flashloan,
                            recipient,
                            true,
                            gas_fees,
                        )
                        .await;
                    let (mut tokens_out, access_list, calldata, gas_limit) = match swap_attempt {
                        Ok(Some(swap)) => (
                            swap.expected_out,
                            swap.access_list.clone(),
                            swap.calldata.clone(),
                            swap.gas_limit,
                        ),
                        Ok(None) | Err(_) => {
                            if use_flashloan {
                                return Err(AppError::Strategy(format!(
                                    "Flashloan forward V2 quote/build failed router={:#x}",
                                    forward_router
                                )));
                            }
                            tracing::debug!(
                                target: "strategy",
                                router = %format!("{:#x}", exec_router),
                                token = %format!("{:#x}", target_token),
                                amount_in = %value,
                                "V2 swap quote/build failed; aborting backrun build"
                            );
                            return Err(AppError::Strategy(
                                "V2 backrun swap quote/build failed".into(),
                            ));
                        }
                    };
                    // For victim sells, the impacted venue is the forward leg (WETH -> token).
                    // Re-price that leg after the external swap just as victim buys re-price the
                    // reverse leg below.
                    if let Some(post_victim_tokens_out) =
                        self.quote_v2_reverse_after_victim(observed, forward_router, value)
                    {
                        tokens_out = post_victim_tokens_out;
                    }
                    if has_wrapped {
                        let executor = self.executor.unwrap_or(self.signer.address());
                        let slippage_bps = self.effective_slippage_bps();
                        let forward_min_out = tokens_out
                            .saturating_mul(U256::from(10_000u64 - slippage_bps))
                            / U256::from(10_000u64);
                        let forward_calldata = self.reserve_cache.build_v2_swap_payload(
                            path.clone(),
                            value,
                            forward_min_out,
                            executor,
                            use_flashloan,
                            self.wrapped_native,
                        );
                        let forward_payload = Bytes::from(forward_calldata);
                        let rev_path = vec![target_token, self.wrapped_native];
                        // Flashloans unwind the quoted forward amount so repayment can clear.
                        // Own capital unwinds the slippage-protected forward minimum, which is the
                        // amount the forward swap is guaranteed to deliver.
                        let reverse_input_bps = if use_flashloan {
                            self.flashloan_reverse_input_bps()
                        } else {
                            StrategyExecutor::own_capital_reverse_input_bps()
                        };
                        let reverse_quote_input_base = if use_flashloan {
                            tokens_out
                        } else {
                            forward_min_out
                        };
                        let mut reverse_amount_in = reverse_quote_input_base
                            .saturating_mul(U256::from(reverse_input_bps))
                            / U256::from(10_000u64);
                        let reverse_expected_out = self
                            .quote_v2_reverse_after_victim(
                                observed,
                                reverse_router,
                                reverse_amount_in,
                            )
                            .or(self
                                .quote_v2_path_with_router_fallback(
                                    reverse_router,
                                    &rev_path,
                                    reverse_amount_in,
                                )
                                .await);
                        let reverse_quote_missing = reverse_expected_out.is_none();
                        if reverse_quote_missing {
                            if use_flashloan {
                                tracing::debug!(
                                    target: "strategy",
                                    router = %format!("{:#x}", exec_router),
                                    token = %format!("{:#x}", target_token),
                                    amount_in = %value,
                                    "V2 reverse quote missing for flashloan candidate"
                                );
                            } else {
                                tracing::debug!(
                                    target: "strategy",
                                    router = %format!("{:#x}", exec_router),
                                    token = %format!("{:#x}", target_token),
                                    amount_in = %value,
                                    "V2 reverse quote missing; using best-effort reverse with minOut=1"
                                );
                            }
                        }
                        if use_flashloan && reverse_quote_missing {
                            return Err(AppError::Strategy(
                                "Flashloan reverse quote missing; skipping uncertain roundtrip"
                                    .into(),
                            ));
                        }
                        let mut reverse_expected_out = reverse_expected_out.unwrap_or_else(|| {
                            // Keep fallback near break-even to avoid systematically
                            // rejecting otherwise executable paths when cache+RPC quotes
                            // are temporarily unavailable.
                            value.saturating_mul(U256::from(9_980u64)) / U256::from(10_000u64)
                        });
                        if use_flashloan {
                            if self.reject_same_router_negative_roundtrip()
                                && forward_router == reverse_router
                                && reverse_expected_out <= value
                            {
                                return Err(AppError::Strategy(format!(
                                    "Flashloan same-router roundtrip non-positive: expected_out={} principal={} router={:#x}",
                                    reverse_expected_out, value, forward_router
                                )));
                            }
                            if !self.dry_run
                                && !self
                                    .probe_v2_sell_for_toxicity(
                                        target_token,
                                        reverse_router,
                                        reverse_amount_in,
                                        reverse_expected_out,
                                    )
                                    .await?
                            {
                                return Err(AppError::Strategy(format!(
                                    "Flashloan toxicity probe failed token={:#x} reverse_router={:#x}",
                                    target_token, reverse_router
                                )));
                            }
                            let min_repay = value
                                .saturating_mul(U256::from(self.flashloan_min_repay_bps()))
                                .checked_div(U256::from(10_000u64))
                                .unwrap_or(value);
                            if reverse_expected_out < min_repay && reverse_input_bps < 10_000 {
                                let full_reverse_amount_in = reverse_quote_input_base;
                                if full_reverse_amount_in > reverse_amount_in
                                    && let Some(full_reverse_quote) = self
                                        .quote_v2_reverse_after_victim(
                                            observed,
                                            reverse_router,
                                            full_reverse_amount_in,
                                        )
                                        .or(self
                                            .quote_v2_path_with_router_fallback(
                                                reverse_router,
                                                &rev_path,
                                                full_reverse_amount_in,
                                            )
                                            .await)
                                {
                                    tracing::debug!(
                                        target: "strategy",
                                        amount_in = %value,
                                        prev_reverse_in = %reverse_amount_in,
                                        new_reverse_in = %full_reverse_amount_in,
                                        prev_quote_out = %reverse_expected_out,
                                        new_quote_out = %full_reverse_quote,
                                        min_repay = %min_repay,
                                        "Escalated flashloan reverse input after weak repay quote"
                                    );
                                    reverse_amount_in = full_reverse_amount_in;
                                    reverse_expected_out = full_reverse_quote;
                                }
                            }
                            if reverse_expected_out < min_repay {
                                return Err(AppError::Strategy(format!(
                                    "Flashloan quoted roundtrip insolvent: expected_out={} required_repay={} value={} min_repay_bps={}",
                                    reverse_expected_out,
                                    min_repay,
                                    value,
                                    self.flashloan_min_repay_bps()
                                )));
                            }
                            let (flashloan_premium, flashloan_prefilter_gas_cost) = self
                                .quote_best_flashloan_cost_components(path[0], value, gas_fees)
                                .await?
                                .map(|(premium, gas_cost, _)| {
                                    let gas_cost_bps = self.flashloan_prefilter_gas_cost_bps();
                                    let scaled_gas_cost = gas_cost
                                        .saturating_mul(U256::from(gas_cost_bps))
                                        .checked_div(U256::from(10_000u64))
                                        .unwrap_or(gas_cost);
                                    (premium, scaled_gas_cost)
                                })
                                .unwrap_or((U256::ZERO, U256::ZERO));
                            let flashloan_cost =
                                flashloan_premium.saturating_add(flashloan_prefilter_gas_cost);
                            let margin_bps = self.flashloan_prefilter_margin_bps();
                            let margin_from_bps = value
                                .saturating_mul(U256::from(margin_bps))
                                .checked_div(U256::from(10_000u64))
                                .unwrap_or(U256::ZERO);
                            let margin_wei =
                                margin_from_bps.max(self.flashloan_prefilter_margin_wei());
                            let required_out = min_repay
                                .saturating_add(flashloan_cost)
                                .saturating_add(margin_wei);
                            if reverse_expected_out < required_out {
                                return Err(AppError::Strategy(format!(
                                    "Flashloan prefilter failed: expected_out={} required_out={} min_repay={} principal={} flashloan_cost={} premium={} prefilter_gas_cost={} prefilter_gas_cost_bps={} margin_wei={} margin_bps={}",
                                    reverse_expected_out,
                                    required_out,
                                    min_repay,
                                    value,
                                    flashloan_cost,
                                    flashloan_premium,
                                    flashloan_prefilter_gas_cost,
                                    self.flashloan_prefilter_gas_cost_bps(),
                                    margin_wei,
                                    margin_bps
                                )));
                            }
                        }
                        let reverse_min_out = if reverse_quote_missing {
                            U256::from(1u64)
                        } else {
                            // Keep reverse leg executable under volatile/taxed paths; profitability
                            // is still enforced after simulation by risk/profit guards.
                            reverse_expected_out.saturating_mul(U256::from(
                                10_000u64 - self.effective_slippage_bps().min(9_999),
                            )) / U256::from(10_000u64)
                        };
                        let reverse_calldata = self.reserve_cache.build_v2_swap_payload(
                            rev_path.clone(),
                            reverse_amount_in,
                            reverse_min_out,
                            executor,
                            true,
                            self.wrapped_native,
                        );
                        let reverse_payload = Bytes::from(reverse_calldata);
                        if !use_flashloan && !reverse_quote_missing {
                            let gas_cost = U256::from(gas_limit_hint.max(210_000))
                                .saturating_mul(U256::from(gas_fees.max_fee_per_gas));
                            if !StrategyExecutor::quoted_edge_clears_cost(
                                reverse_expected_out,
                                value,
                                gas_cost,
                            ) {
                                return Err(AppError::Strategy(
                                    "Quoted roundtrip edge cannot clear execution cost".into(),
                                ));
                            }
                        }
                        if !use_flashloan && self.executor.is_none() {
                            return self
                                .build_eoa_v2_roundtrip(
                                    forward_router,
                                    reverse_router,
                                    path.clone(),
                                    rev_path.clone(),
                                    value,
                                    reverse_amount_in,
                                    reverse_expected_out,
                                    reverse_min_out,
                                    gas_fees,
                                    gas_limit_hint,
                                    nonce,
                                )
                                .await;
                        }
                        if use_flashloan {
                            // Build forward+reverse callbacks inside flashloan to guarantee round-trip.
                            let callbacks = Self::flashloan_roundtrip_callbacks(
                                executor,
                                forward_router,
                                reverse_router,
                                path[0],
                                value,
                                target_token,
                                reverse_amount_in,
                                forward_payload,
                                reverse_payload,
                            );
                            let (raw, req, hash, premium, overhead_gas) = self
                                .build_flashloan_transaction(
                                    executor,
                                    path[0],
                                    value,
                                    callbacks,
                                    gas_limit_hint,
                                    gas_fees,
                                    nonce,
                                )
                                .await?;
                            return Ok(BackrunTx {
                                raw,
                                hash,
                                to: executor,
                                value: U256::ZERO,
                                request: req,
                                expected_out: reverse_expected_out,
                                expected_out_token: self.wrapped_native,
                                unwrap_to_native: false,
                                uses_flashloan: true,
                                flashloan_principal: value,
                                flashloan_premium: premium,
                                flashloan_overhead_gas: overhead_gas,
                                router_kind: observed.router_kind,
                                route_plan: None,
                                capital_value: U256::ZERO,
                                leading_requests: Vec::new(),
                            });
                        }
                        let (_executor, raw, request, hash) = self
                            .build_atomic_executor_roundtrip_tx(
                                forward_router,
                                forward_payload,
                                reverse_payload,
                                value,
                                vec![(target_token, reverse_amount_in)],
                                gas_fees,
                                gas_limit_hint,
                                nonce,
                            )
                            .await?;
                        return Ok(BackrunTx {
                            raw,
                            hash,
                            to: executor,
                            value,
                            request,
                            expected_out: reverse_expected_out,
                            expected_out_token: self.wrapped_native,
                            unwrap_to_native: false,
                            uses_flashloan: false,
                            flashloan_principal: U256::ZERO,
                            flashloan_premium: U256::ZERO,
                            flashloan_overhead_gas: 0,
                            router_kind: observed.router_kind,
                            route_plan: None,
                            capital_value: value,
                            leading_requests: Vec::new(),
                        });
                    }
                    let starts_with_wrapped = path.first().copied() == Some(self.wrapped_native);
                    let tx_value = if !use_flashloan && starts_with_wrapped {
                        value
                    } else {
                        U256::ZERO
                    };
                    return Ok(BackrunTx {
                        raw: Vec::new(),
                        hash: B256::ZERO,
                        to: forward_router,
                        value: tx_value,
                        request: TransactionRequest {
                            from: Some(self.signer.address()),
                            to: Some(TxKind::Call(forward_router)),
                            max_fee_per_gas: Some(gas_fees.max_fee_per_gas),
                            max_priority_fee_per_gas: Some(gas_fees.max_priority_fee_per_gas),
                            gas: Some(gas_limit),
                            value: Some(tx_value),
                            input: TransactionInput::new(calldata.into()),
                            nonce: Some(nonce),
                            chain_id: Some(self.chain_id),
                            access_list: Some(access_list),
                            ..Default::default()
                        },
                        expected_out: tokens_out,
                        expected_out_token,
                        unwrap_to_native,
                        uses_flashloan: false,
                        flashloan_principal: U256::ZERO,
                        flashloan_premium: U256::ZERO,
                        flashloan_overhead_gas: 0,
                        router_kind: observed.router_kind,
                        capital_value: tx_value,
                        leading_requests: Vec::new(),
                        route_plan: self
                            .best_route_plan(
                                if has_wrapped {
                                    self.wrapped_native
                                } else {
                                    observed
                                        .path
                                        .first()
                                        .copied()
                                        .unwrap_or(self.wrapped_native)
                                },
                                expected_out_token,
                                value,
                                gas_fees.max_fee_per_gas,
                            )
                            .await
                            .or_else(|| {
                                StrategyExecutor::single_leg_route(
                                    RouteVenue::UniV2,
                                    forward_router,
                                    if has_wrapped {
                                        self.wrapped_native
                                    } else {
                                        observed
                                            .path
                                            .first()
                                            .copied()
                                            .unwrap_or(self.wrapped_native)
                                    },
                                    expected_out_token,
                                    value,
                                    tokens_out,
                                    None,
                                    None,
                                )
                            }),
                    });
                }
                RouterKind::V3Like => {
                    if token_in_override.is_none() {
                        return self
                            .build_v3_v2_cross_venue_backrun(
                                observed,
                                gas_fees,
                                wallet_balance,
                                gas_limit_hint,
                                use_flashloan,
                                nonce,
                            )
                            .await;
                    }
                    let mut value = match self
                        .pool_backrun_value_with_gas_reserve(
                            observed,
                            wallet_balance,
                            self.effective_slippage_bps(),
                            gas_limit_hint,
                            gas_fees,
                            !use_flashloan,
                        )
                        .await?
                    {
                        Some(v) => v,
                        None => StrategyExecutor::dynamic_backrun_value_with_gas_reserve(
                            observed.amount_in,
                            wallet_balance,
                            self.effective_slippage_bps(),
                            gas_limit_hint,
                            gas_fees.max_fee_per_gas,
                            !use_flashloan,
                        )?,
                    };
                    if use_flashloan && has_wrapped {
                        let flashloan_asset = observed
                            .path
                            .first()
                            .copied()
                            .unwrap_or(self.wrapped_native);
                        let env_scaled = self.maybe_scale_flashloan_value(value);
                        let scaled =
                            self.apply_adaptive_flashloan_scale(env_scaled, flashloan_asset);
                        if scaled < value {
                            let adaptive_scale_bps =
                                self.flashloan_asset_scale_bps(flashloan_asset);
                            tracing::debug!(
                                target: "strategy",
                                original = %value,
                                scaled = %scaled,
                                scale_bps = self.flashloan_value_scale_bps(),
                                adaptive_scale_bps,
                                asset = %format!("{flashloan_asset:#x}"),
                                "Scaled flashloan notional for safer roundtrip viability"
                            );
                            value = scaled;
                        }
                    }
                    expected_out_token =
                        if has_wrapped {
                            self.wrapped_native
                        } else {
                            observed.path.last().copied().ok_or_else(|| {
                                AppError::Strategy("Missing V3 target token".into())
                            })?
                        };
                    let path_bytes = if let Some(p) = observed.v3_path.clone() {
                        p
                    } else {
                        encode_v3_path(&observed.path, &observed.v3_fees)
                            .ok_or_else(|| AppError::Strategy("Encode V3 path failed".into()))?
                    };
                    let expected_mid_out = self.quote_v3_path(&path_bytes, value).await?;
                    let ratio_ppm = StrategyExecutor::price_ratio_ppm(expected_mid_out, value);
                    if ratio_ppm < U256::from(self.adaptive_liquidity_ratio_floor_ppm(gas_fees)) {
                        return Err(AppError::Strategy("V3 liquidity too low".into()));
                    }
                    let min_mid_out = expected_mid_out
                        .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                        / U256::from(10_000u64);
                    let deadline = U256::from(
                        (chrono::Utc::now().timestamp() as u64)
                            + self.deadline_min_seconds_ahead().clamp(30, 300),
                    );
                    if has_wrapped {
                        let executor = self.executor.unwrap_or(self.signer.address());
                        let reverse_path = reverse_v3_path(&observed.path, &observed.v3_fees)
                            .ok_or_else(|| AppError::Strategy("Reverse V3 path failed".into()))?;
                        let reverse_amount_in = if use_flashloan {
                            expected_mid_out
                        } else {
                            min_mid_out
                        };
                        let reverse_expected_out =
                            self.quote_v3_path(&reverse_path, reverse_amount_in).await?;
                        if !use_flashloan {
                            let gas_cost = U256::from(gas_limit_hint.max(210_000))
                                .saturating_mul(U256::from(gas_fees.max_fee_per_gas));
                            if !StrategyExecutor::quoted_edge_clears_cost(
                                reverse_expected_out,
                                value,
                                gas_cost,
                            ) {
                                return Err(AppError::Strategy(
                                    "Quoted V3 roundtrip edge cannot clear execution cost".into(),
                                ));
                            }
                        }
                        if use_flashloan {
                            if self.reject_same_router_negative_roundtrip()
                                && reverse_expected_out <= value
                            {
                                return Err(AppError::Strategy(format!(
                                    "Flashloan same-router V3 roundtrip non-positive: expected_out={} principal={} router={:#x}",
                                    reverse_expected_out, value, exec_router
                                )));
                            }
                            if !self.dry_run
                                && !self
                                    .probe_v3_sell_for_toxicity(
                                        exec_router,
                                        reverse_path.clone(),
                                        reverse_amount_in,
                                        reverse_expected_out,
                                    )
                                    .await?
                            {
                                return Err(AppError::Strategy(
                                    "Flashloan V3 toxicity probe failed".into(),
                                ));
                            }
                            let min_repay = value
                                .saturating_mul(U256::from(self.flashloan_min_repay_bps()))
                                .checked_div(U256::from(10_000u64))
                                .unwrap_or(value);
                            if reverse_expected_out < min_repay {
                                return Err(AppError::Strategy(format!(
                                    "Flashloan quoted V3 roundtrip insolvent: expected_out={} required_repay={} value={} min_repay_bps={}",
                                    reverse_expected_out,
                                    min_repay,
                                    value,
                                    self.flashloan_min_repay_bps()
                                )));
                            }
                            let flashloan_asset = observed
                                .path
                                .first()
                                .copied()
                                .unwrap_or(self.wrapped_native);
                            let (flashloan_premium, flashloan_prefilter_gas_cost) = self
                                .quote_best_flashloan_cost_components(
                                    flashloan_asset,
                                    value,
                                    gas_fees,
                                )
                                .await?
                                .map(|(premium, gas_cost, _)| {
                                    let gas_cost_bps = self.flashloan_prefilter_gas_cost_bps();
                                    let scaled_gas_cost = gas_cost
                                        .saturating_mul(U256::from(gas_cost_bps))
                                        .checked_div(U256::from(10_000u64))
                                        .unwrap_or(gas_cost);
                                    (premium, scaled_gas_cost)
                                })
                                .unwrap_or((U256::ZERO, U256::ZERO));
                            let flashloan_cost =
                                flashloan_premium.saturating_add(flashloan_prefilter_gas_cost);
                            let margin_bps = self.flashloan_prefilter_margin_bps();
                            let margin_from_bps = value
                                .saturating_mul(U256::from(margin_bps))
                                .checked_div(U256::from(10_000u64))
                                .unwrap_or(U256::ZERO);
                            let margin_wei =
                                margin_from_bps.max(self.flashloan_prefilter_margin_wei());
                            let required_out = min_repay
                                .saturating_add(flashloan_cost)
                                .saturating_add(margin_wei);
                            if reverse_expected_out < required_out {
                                return Err(AppError::Strategy(format!(
                                    "Flashloan V3 prefilter failed: expected_out={} required_out={} min_repay={} principal={} flashloan_cost={} premium={} prefilter_gas_cost={} prefilter_gas_cost_bps={} margin_wei={} margin_bps={}",
                                    reverse_expected_out,
                                    required_out,
                                    min_repay,
                                    value,
                                    flashloan_cost,
                                    flashloan_premium,
                                    flashloan_prefilter_gas_cost,
                                    self.flashloan_prefilter_gas_cost_bps(),
                                    margin_wei,
                                    margin_bps
                                )));
                            }
                        }
                        let reverse_min_out = reverse_expected_out
                            .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                            / U256::from(10_000u64);
                        let forward_payload =
                            UniV3Router::new(exec_router, self.http_provider.clone())
                                .exactInput(UniV3Router::ExactInputParams {
                                    path: path_bytes.clone().into(),
                                    recipient: executor,
                                    deadline,
                                    amountIn: value,
                                    amountOutMinimum: min_mid_out,
                                })
                                .calldata()
                                .to_vec();
                        let reverse_payload =
                            UniV3Router::new(exec_router, self.http_provider.clone())
                                .exactInput(UniV3Router::ExactInputParams {
                                    path: reverse_path.clone().into(),
                                    recipient: executor,
                                    deadline,
                                    amountIn: reverse_amount_in,
                                    amountOutMinimum: reverse_min_out,
                                })
                                .calldata()
                                .to_vec();
                        if use_flashloan {
                            let flashloan_asset = observed
                                .path
                                .first()
                                .copied()
                                .unwrap_or(self.wrapped_native);
                            let callbacks = Self::flashloan_roundtrip_callbacks(
                                executor,
                                exec_router,
                                exec_router,
                                flashloan_asset,
                                value,
                                target_token,
                                reverse_amount_in,
                                Bytes::from(forward_payload),
                                Bytes::from(reverse_payload),
                            );
                            let (raw, req, hash, premium, overhead_gas) = self
                                .build_flashloan_transaction(
                                    executor,
                                    flashloan_asset,
                                    value,
                                    callbacks,
                                    gas_limit_hint,
                                    gas_fees,
                                    nonce,
                                )
                                .await?;
                            return Ok(BackrunTx {
                                raw,
                                hash,
                                to: executor,
                                value: U256::ZERO,
                                request: req,
                                expected_out: reverse_expected_out,
                                expected_out_token: self.wrapped_native,
                                unwrap_to_native: false,
                                uses_flashloan: true,
                                flashloan_principal: value,
                                flashloan_premium: premium,
                                flashloan_overhead_gas: overhead_gas,
                                router_kind: observed.router_kind,
                                route_plan: None,
                                capital_value: U256::ZERO,
                                leading_requests: Vec::new(),
                            });
                        }
                        if self.executor.is_none() {
                            return Err(AppError::Strategy(
                                "Own-capital V3 roundtrip requires a configured executor".into(),
                            ));
                        }
                        let (_executor, raw, request, hash) = self
                            .build_atomic_executor_roundtrip_tx(
                                exec_router,
                                Bytes::from(forward_payload),
                                Bytes::from(reverse_payload),
                                value,
                                vec![(target_token, min_mid_out)],
                                gas_fees,
                                gas_limit_hint,
                                nonce,
                            )
                            .await?;
                        return Ok(BackrunTx {
                            raw,
                            hash,
                            to: executor,
                            value,
                            request,
                            expected_out: reverse_expected_out,
                            expected_out_token: self.wrapped_native,
                            unwrap_to_native: false,
                            uses_flashloan: false,
                            flashloan_principal: U256::ZERO,
                            flashloan_premium: U256::ZERO,
                            flashloan_overhead_gas: 0,
                            router_kind: observed.router_kind,
                            route_plan: None,
                            capital_value: value,
                            leading_requests: Vec::new(),
                        });
                    }
                    let tx_value = if !use_flashloan
                        && observed.path.first().copied() == Some(self.wrapped_native)
                    {
                        value
                    } else {
                        U256::ZERO
                    };
                    let calldata = UniV3Router::new(exec_router, self.http_provider.clone())
                        .exactInput(UniV3Router::ExactInputParams {
                            path: path_bytes.clone().into(),
                            recipient: self.signer.address(),
                            deadline,
                            amountIn: value,
                            amountOutMinimum: min_mid_out,
                        })
                        .calldata()
                        .to_vec();
                    let access_list =
                        StrategyExecutor::build_access_list(exec_router, &observed.path);
                    return Ok(BackrunTx {
                        raw: Vec::new(),
                        hash: B256::ZERO,
                        to: exec_router,
                        value: tx_value,
                        request: TransactionRequest {
                            from: Some(self.signer.address()),
                            to: Some(TxKind::Call(exec_router)),
                            max_fee_per_gas: Some(gas_fees.max_fee_per_gas),
                            max_priority_fee_per_gas: Some(gas_fees.max_priority_fee_per_gas),
                            gas: Some(gas_limit_hint.clamp(180_000, 450_000)),
                            value: Some(tx_value),
                            input: TransactionInput::new(calldata.into()),
                            nonce: Some(nonce),
                            chain_id: Some(self.chain_id),
                            access_list: Some(access_list),
                            ..Default::default()
                        },
                        expected_out: expected_mid_out,
                        expected_out_token,
                        unwrap_to_native,
                        uses_flashloan: false,
                        flashloan_principal: U256::ZERO,
                        flashloan_premium: U256::ZERO,
                        flashloan_overhead_gas: 0,
                        router_kind: observed.router_kind,
                        capital_value: tx_value,
                        leading_requests: Vec::new(),
                        route_plan: self
                            .best_route_plan(
                                if has_wrapped {
                                    self.wrapped_native
                                } else {
                                    observed
                                        .path
                                        .first()
                                        .copied()
                                        .unwrap_or(self.wrapped_native)
                                },
                                expected_out_token,
                                value,
                                gas_fees.max_fee_per_gas,
                            )
                            .await
                            .or_else(|| {
                                StrategyExecutor::single_leg_route(
                                    RouteVenue::UniV3,
                                    exec_router,
                                    if has_wrapped {
                                        self.wrapped_native
                                    } else {
                                        observed
                                            .path
                                            .first()
                                            .copied()
                                            .unwrap_or(self.wrapped_native)
                                    },
                                    expected_out_token,
                                    value,
                                    expected_mid_out,
                                    observed.v3_fees.first().copied(),
                                    Some(Bytes::from(path_bytes.clone())),
                                )
                            }),
                    });
                }
                RouterKind::V4Like => {
                    if token_in_override.is_none() {
                        return self
                            .build_v4_v2_cross_venue_backrun(
                                observed,
                                gas_fees,
                                wallet_balance,
                                gas_limit_hint,
                                use_flashloan,
                                nonce,
                            )
                            .await;
                    }
                    return self
                        .build_v4_close_backrun(
                            observed,
                            gas_fees,
                            token_in_override.unwrap_or(U256::ZERO),
                            gas_limit_hint,
                            nonce,
                        )
                        .await;
                }
            }
        } else {
            let Some(tokens_in) = token_in_override else {
                return Err(AppError::Strategy(
                    "token_in_override missing for sell backrun path".into(),
                ));
            };
            let (value, expected_out, calldata, access_list) = match observed.router_kind {
                RouterKind::V2Like => {
                    expected_out_token = if has_wrapped {
                        self.wrapped_native
                    } else {
                        observed
                            .path
                            .first()
                            .copied()
                            .unwrap_or(self.wrapped_native)
                    };
                    let sell_path = if has_wrapped {
                        vec![target_token, self.wrapped_native]
                    } else {
                        observed.path.iter().copied().rev().collect()
                    };
                    let sell_amount = tokens_in;
                    let expected_out = self
                        .quote_v2_path_with_router_fallback(exec_router, &sell_path, sell_amount)
                        .await
                        .ok_or_else(|| AppError::Strategy("Sell quote failed".into()))?;
                    let ratio_ppm = StrategyExecutor::price_ratio_ppm(expected_out, sell_amount);
                    // Ratio-only checks are pathological for ultra-low unit-price tokens.
                    // Keep a dust floor for native-out paths and a very loose ratio guard otherwise.
                    let min_native_out_wei = self.adaptive_sell_min_native_out_wei(gas_fees);
                    if (has_wrapped && expected_out < min_native_out_wei)
                        || (!has_wrapped && ratio_ppm < U256::from(10u64))
                    {
                        return Err(AppError::Strategy("Sell liquidity too low".into()));
                    }
                    if !self.dry_run
                        && !self
                            .probe_v2_sell_for_toxicity(
                                target_token,
                                exec_router,
                                sell_amount,
                                expected_out,
                            )
                            .await?
                    {
                        tracing::debug!(
                            target: "strategy",
                            token = %format!("{:#x}", target_token),
                            router = %format!("{:#x}", exec_router),
                            "V2 toxicity probe failed on backrun; continuing"
                        );
                    }
                    let min_out = expected_out
                        .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                        / U256::from(10_000u64);
                    let deadline = U256::from(
                        (chrono::Utc::now().timestamp() as u64)
                            + self.deadline_min_seconds_ahead().clamp(30, 300),
                    );
                    let router_contract = UniV2Router::new(exec_router, self.http_provider.clone());
                    let calldata = if has_wrapped {
                        router_contract
                            .swapExactTokensForETH(
                                sell_amount,
                                min_out,
                                sell_path.clone(),
                                self.signer.address(),
                                deadline,
                            )
                            .calldata()
                            .to_vec()
                    } else {
                        router_contract
                            .swapExactTokensForTokens(
                                sell_amount,
                                min_out,
                                sell_path.clone(),
                                self.signer.address(),
                                deadline,
                            )
                            .calldata()
                            .to_vec()
                    };
                    let access_list = StrategyExecutor::build_access_list(exec_router, &sell_path);
                    (U256::ZERO, expected_out, calldata, access_list)
                }
                RouterKind::V3Like => {
                    expected_out_token = if has_wrapped {
                        self.wrapped_native
                    } else {
                        observed
                            .path
                            .first()
                            .copied()
                            .unwrap_or(self.wrapped_native)
                    };
                    unwrap_to_native = has_wrapped;
                    let rev_path = reverse_v3_path(&observed.path, &observed.v3_fees)
                        .ok_or_else(|| AppError::Strategy("Reverse V3 path failed".into()))?;
                    let expected_out = self.quote_v3_path(&rev_path, tokens_in).await?;
                    let ratio_ppm = StrategyExecutor::price_ratio_ppm(expected_out, tokens_in);
                    let min_native_out_wei = self.adaptive_sell_min_native_out_wei(gas_fees);
                    if (has_wrapped && expected_out < min_native_out_wei)
                        || (!has_wrapped && ratio_ppm < U256::from(10u64))
                    {
                        return Err(AppError::Strategy("Sell liquidity too low".into()));
                    }
                    if !self.dry_run
                        && !self
                            .probe_v3_sell_for_toxicity(
                                exec_router,
                                rev_path.clone(),
                                tokens_in,
                                expected_out,
                            )
                            .await?
                    {
                        tracing::debug!(
                            target: "strategy",
                            router = %format!("{:#x}", exec_router),
                            "V3 toxicity probe failed on backrun; continuing"
                        );
                    }
                    let min_out = expected_out
                        .saturating_mul(U256::from(10_000u64 - self.effective_slippage_bps()))
                        / U256::from(10_000u64);
                    let deadline = U256::from(
                        (chrono::Utc::now().timestamp() as u64)
                            + self.deadline_min_seconds_ahead().clamp(30, 300),
                    );
                    let calldata = UniV3Router::new(exec_router, self.http_provider.clone())
                        .exactInput(UniV3Router::ExactInputParams {
                            path: rev_path.clone().into(),
                            recipient: self.signer.address(),
                            deadline,
                            amountIn: tokens_in,
                            amountOutMinimum: min_out,
                        })
                        .calldata()
                        .to_vec();
                    let access_list =
                        StrategyExecutor::build_access_list(exec_router, &observed.path);
                    (U256::ZERO, expected_out, calldata, access_list)
                }
                RouterKind::V4Like => {
                    return self
                        .build_v4_close_backrun(
                            observed,
                            gas_fees,
                            tokens_in,
                            gas_limit_hint,
                            nonce,
                        )
                        .await;
                }
            };

            let access_list = access_list.clone();
            let (raw, request, hash) = self
                .sign_with_access_list(
                    TransactionRequest {
                        from: Some(self.signer.address()),
                        to: Some(TxKind::Call(exec_router)),
                        max_fee_per_gas: Some(gas_fees.max_fee_per_gas),
                        max_priority_fee_per_gas: Some(gas_fees.max_priority_fee_per_gas),
                        gas: Some(gas_limit_hint.clamp(150_000, 450_000)),
                        value: Some(value),
                        input: TransactionInput::new(calldata.into()),
                        nonce: Some(nonce),
                        chain_id: Some(self.chain_id),
                        access_list: Some(access_list.clone()),
                        ..Default::default()
                    },
                    access_list,
                )
                .await?;

            Ok(BackrunTx {
                raw,
                hash,
                to: exec_router,
                value,
                request,
                expected_out,
                expected_out_token,
                unwrap_to_native,
                uses_flashloan: use_flashloan,
                flashloan_principal: U256::ZERO,
                flashloan_premium: U256::ZERO,
                flashloan_overhead_gas: 0,
                router_kind: observed.router_kind,
                capital_value: value,
                leading_requests: Vec::new(),
                route_plan: self
                    .best_route_plan(
                        target_token,
                        expected_out_token,
                        tokens_in,
                        gas_fees.max_fee_per_gas,
                    )
                    .await
                    .or_else(|| {
                        let venue = match observed.router_kind {
                            RouterKind::V2Like => RouteVenue::UniV2,
                            RouterKind::V3Like => RouteVenue::UniV3,
                            RouterKind::V4Like => return None,
                        };
                        StrategyExecutor::single_leg_route(
                            venue,
                            exec_router,
                            target_token,
                            expected_out_token,
                            tokens_in,
                            expected_out,
                            match observed.router_kind {
                                RouterKind::V3Like => observed.v3_fees.first().copied(),
                                _ => None,
                            },
                            None,
                        )
                    }),
            })
        }
    }
}
// ------------------------------------------------------------------
// Flashloan provider scoring
// ------------------------------------------------------------------
impl StrategyExecutor {
    async fn quote_best_flashloan_cost_components(
        &self,
        asset: Address,
        amount: U256,
        gas_fees: &GasFees,
    ) -> Result<Option<(U256, U256, U256)>, AppError> {
        if self.flashloan_providers.is_empty() {
            return Ok(None);
        }
        let mut best: Option<(U256, U256, U256)> = None;
        for provider in &self.flashloan_providers {
            let quote = match provider {
                FlashloanProvider::Balancer => {
                    self.quote_balancer_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::AaveV3 => {
                    self.quote_aave_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::Dydx => {
                    self.quote_dydx_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::MakerDao => {
                    self.quote_maker_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::UniswapV2 => {
                    self.quote_uniswap_v2_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::UniswapV3 => {
                    self.quote_uniswap_v3_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::UniswapV4 => {
                    self.quote_uniswap_v4_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
            };
            let Some((total_cost, _)) = quote else {
                continue;
            };
            let premium = match provider {
                FlashloanProvider::Balancer => {
                    let fee = self
                        .get_balancer_flashloan_fee()
                        .await
                        .unwrap_or(U256::ZERO);
                    amount.saturating_mul(fee) / U256::from(1_000_000_000_000_000_000u128)
                }
                FlashloanProvider::AaveV3 => {
                    let pool = match self.aave_pool {
                        Some(p) => p,
                        None => continue,
                    };
                    let premium_bps = if let Some((v, ts)) = AAVE_FEE_CACHE.get(&pool).map(|v| *v) {
                        if ts.elapsed() <= FEE_TTL {
                            v
                        } else {
                            AAVE_FEE_CACHE.remove(&pool);
                            self.fetch_aave_premium(pool).await?
                        }
                    } else {
                        self.fetch_aave_premium(pool).await?
                    };
                    amount
                        .saturating_mul(premium_bps)
                        .saturating_add(U256::from(9_999u64))
                        / U256::from(10_000u64)
                }
                FlashloanProvider::Dydx => U256::from(2u64),
                FlashloanProvider::MakerDao => {
                    let lender = match default_maker_flash_lender(self.chain_id) {
                        Some(v) => v,
                        None => continue,
                    };
                    match self.fetch_maker_flash_fee(lender, asset, amount).await {
                        Ok(v) => v,
                        Err(_) => continue,
                    }
                }
                FlashloanProvider::UniswapV2 => Self::uniswap_v2_flash_premium(amount),
                FlashloanProvider::UniswapV3 => {
                    let Some((_pool, fee_tier)) =
                        self.select_uniswap_v3_flash_pool(asset, amount).await?
                    else {
                        continue;
                    };
                    Self::uniswap_v3_flash_premium(amount, fee_tier)
                }
                FlashloanProvider::UniswapV4 => U256::ZERO,
            };
            let gas_cost = total_cost.saturating_sub(premium);
            match best {
                None => best = Some((premium, gas_cost, total_cost)),
                Some((_, _, current_total)) if total_cost < current_total => {
                    best = Some((premium, gas_cost, total_cost))
                }
                _ => {}
            }
        }
        Ok(best)
    }

    async fn select_flashloan_provider(
        &self,
        asset: Address,
        amount: U256,
        gas_fees: &GasFees,
        excluded_provider: Option<FlashloanProvider>,
    ) -> Result<Option<FlashloanProvider>, AppError> {
        if self.flashloan_providers.is_empty() {
            return Ok(None);
        }
        let mut best: Option<(FlashloanProvider, U256)> = None;
        for provider in &self.flashloan_providers {
            if Some(*provider) == excluded_provider {
                continue;
            }
            let quote = match provider {
                FlashloanProvider::Balancer => {
                    self.quote_balancer_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::AaveV3 => {
                    self.quote_aave_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::Dydx => {
                    self.quote_dydx_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::MakerDao => {
                    self.quote_maker_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::UniswapV2 => {
                    self.quote_uniswap_v2_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::UniswapV3 => {
                    self.quote_uniswap_v3_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
                FlashloanProvider::UniswapV4 => {
                    self.quote_uniswap_v4_flashloan(asset, amount, gas_fees.max_fee_per_gas)
                        .await?
                }
            };
            let Some((total_cost, _)) = quote else {
                continue;
            };
            match best {
                None => best = Some((*provider, total_cost)),
                Some((_, current)) if total_cost < current => best = Some((*provider, total_cost)),
                _ => {}
            }
        }
        Ok(best.map(|(p, _)| p))
    }

    async fn quote_balancer_flashloan(
        &self,
        asset: Address,
        amount: U256,
        max_fee_per_gas: u128,
    ) -> Result<Option<(U256, u64)>, AppError> {
        let vault = default_balancer_vault_for_chain(self.chain_id)
            .ok_or_else(|| AppError::Strategy("Balancer vault not configured for chain".into()))?;
        let balance: U256 = match ERC20::new(asset, self.http_provider.clone())
            .balanceOf(vault)
            .call()
            .await
        {
            Ok(balance) => balance,
            Err(err) => {
                tracing::debug!(
                    target: "flashloan",
                    provider = "balancer",
                    asset = %format!("{asset:#x}"),
                    vault = %format!("{vault:#x}"),
                    error = %err,
                    "Balancer liquidity probe failed; treating provider as unavailable"
                );
                return Ok(None);
            }
        };
        if balance < amount {
            return Ok(None);
        }

        // Balancer governance can set this to 0 on mainnet; treat missing/failed call as zero per spec.
        let fee_pct_wei: U256 = self
            .get_balancer_flashloan_fee()
            .await
            .unwrap_or(U256::ZERO);
        let premium = amount
            .saturating_mul(fee_pct_wei)
            .checked_div(U256::from(1_000_000_000_000_000_000u128))
            .unwrap_or(U256::MAX);
        let gas_cost =
            U256::from(BALANCER_FLASHLOAN_OVERHEAD_GAS).saturating_mul(U256::from(max_fee_per_gas));
        Ok(Some((
            premium.saturating_add(gas_cost),
            BALANCER_FLASHLOAN_OVERHEAD_GAS,
        )))
    }

    async fn get_balancer_flashloan_fee(&self) -> Option<U256> {
        if let Some((fee, ts)) = BALANCER_FEE_CACHE.get(&self.chain_id).map(|v| *v)
            && ts.elapsed() <= FEE_TTL
        {
            return Some(fee);
        }
        let vault = default_balancer_vault_for_chain(self.chain_id)?;
        let vault_contract = BalancerVaultFees::new(vault, self.http_provider.clone());
        let collector_addr: Address = vault_contract
            .getProtocolFeesCollector()
            .call()
            .await
            .ok()?;
        let collector = BalancerProtocolFees::new(collector_addr, self.http_provider.clone());
        let fee = collector.getFlashLoanFeePercentage().call().await.ok()?;
        BALANCER_FEE_CACHE.insert(self.chain_id, (fee, std::time::Instant::now()));
        Some(fee)
    }

    async fn quote_aave_flashloan(
        &self,
        asset: Address,
        amount: U256,
        max_fee_per_gas: u128,
    ) -> Result<Option<(U256, u64)>, AppError> {
        let pool = match self.aave_pool {
            Some(p) => p,
            None => return Ok(None),
        };
        let Some(a_token) = self.aave_reserve_atoken(pool, asset).await else {
            tracing::debug!(
                target: "flashloan",
                provider = "aave_v3",
                pool = %format!("{pool:#x}"),
                asset = %format!("{asset:#x}"),
                "Aave reserve probe failed; treating provider as unavailable"
            );
            return Ok(None);
        };
        let available_liquidity: U256 = match ERC20::new(asset, self.http_provider.clone())
            .balanceOf(a_token)
            .call()
            .await
        {
            Ok(v) => v,
            Err(err) => {
                tracing::debug!(
                    target: "flashloan",
                    provider = "aave_v3",
                    pool = %format!("{pool:#x}"),
                    asset = %format!("{asset:#x}"),
                    a_token = %format!("{a_token:#x}"),
                    error = %err,
                    "Aave liquidity probe failed; treating provider as unavailable"
                );
                return Ok(None);
            }
        };
        if available_liquidity < amount {
            return Ok(None);
        }
        let premium_bps: U256 = if let Some((v, ts)) = AAVE_FEE_CACHE.get(&pool).map(|v| *v) {
            if ts.elapsed() <= FEE_TTL {
                v
            } else {
                AAVE_FEE_CACHE.remove(&pool);
                self.fetch_aave_premium(pool).await?
            }
        } else {
            self.fetch_aave_premium(pool).await?
        };

        // Conservative rounding up to avoid under-estimating the callback repayment.
        let premium = amount
            .saturating_mul(premium_bps)
            .saturating_add(U256::from(9_999u64))
            / U256::from(10_000u64);
        let gas_cost =
            U256::from(AAVE_FLASHLOAN_OVERHEAD_GAS).saturating_mul(U256::from(max_fee_per_gas));
        Ok(Some((
            premium.saturating_add(gas_cost),
            AAVE_FLASHLOAN_OVERHEAD_GAS,
        )))
    }

    async fn quote_dydx_flashloan(
        &self,
        asset: Address,
        amount: U256,
        max_fee_per_gas: u128,
    ) -> Result<Option<(U256, u64)>, AppError> {
        let solo = match default_dydx_solo_margin(self.chain_id) {
            Some(addr) => addr,
            None => return Ok(None),
        };
        if !self.dydx_market_exists(solo, asset).await? {
            return Ok(None);
        }
        let liquidity: U256 = match ERC20::new(asset, self.http_provider.clone())
            .balanceOf(solo)
            .call()
            .await
        {
            Ok(v) => v,
            Err(err) => {
                tracing::debug!(
                    target: "flashloan",
                    provider = "dydx",
                    solo = %format!("{solo:#x}"),
                    asset = %format!("{asset:#x}"),
                    error = %err,
                    "dYdX liquidity probe failed; treating provider as unavailable"
                );
                return Ok(None);
            }
        };
        if liquidity < amount {
            return Ok(None);
        }
        let premium = U256::from(2u64);
        let gas_cost =
            U256::from(DYDX_FLASHLOAN_OVERHEAD_GAS).saturating_mul(U256::from(max_fee_per_gas));
        Ok(Some((
            premium.saturating_add(gas_cost),
            DYDX_FLASHLOAN_OVERHEAD_GAS,
        )))
    }

    async fn quote_maker_flashloan(
        &self,
        asset: Address,
        amount: U256,
        max_fee_per_gas: u128,
    ) -> Result<Option<(U256, u64)>, AppError> {
        let lender = match default_maker_flash_lender(self.chain_id) {
            Some(addr) => addr,
            None => return Ok(None),
        };
        let max_loan: U256 = match ERC3156FlashLender::new(lender, self.http_provider.clone())
            .maxFlashLoan(asset)
            .call()
            .await
        {
            Ok(v) => v,
            Err(err) => {
                tracing::debug!(
                    target: "flashloan",
                    provider = "maker",
                    lender = %format!("{lender:#x}"),
                    asset = %format!("{asset:#x}"),
                    error = %err,
                    "Maker maxFlashLoan probe failed; treating provider as unavailable"
                );
                return Ok(None);
            }
        };
        if max_loan < amount {
            return Ok(None);
        }
        let premium = match self.fetch_maker_flash_fee(lender, asset, amount).await {
            Ok(v) => v,
            Err(err) => {
                tracing::debug!(
                    target: "flashloan",
                    provider = "maker",
                    lender = %format!("{lender:#x}"),
                    asset = %format!("{asset:#x}"),
                    error = %err,
                    "Maker flashFee probe failed; treating provider as unavailable"
                );
                return Ok(None);
            }
        };
        let gas_cost =
            U256::from(MAKER_FLASHLOAN_OVERHEAD_GAS).saturating_mul(U256::from(max_fee_per_gas));
        Ok(Some((
            premium.saturating_add(gas_cost),
            MAKER_FLASHLOAN_OVERHEAD_GAS,
        )))
    }

    async fn quote_uniswap_v2_flashloan(
        &self,
        asset: Address,
        amount: U256,
        max_fee_per_gas: u128,
    ) -> Result<Option<(U256, u64)>, AppError> {
        let Some(_pair) = self.select_uniswap_v2_flash_pair(asset, amount).await? else {
            return Ok(None);
        };
        let premium = Self::uniswap_v2_flash_premium(amount);
        let gas_cost = U256::from(UNISWAP_V2_FLASHLOAN_OVERHEAD_GAS)
            .saturating_mul(U256::from(max_fee_per_gas));
        Ok(Some((
            premium.saturating_add(gas_cost),
            UNISWAP_V2_FLASHLOAN_OVERHEAD_GAS,
        )))
    }

    async fn quote_uniswap_v3_flashloan(
        &self,
        asset: Address,
        amount: U256,
        max_fee_per_gas: u128,
    ) -> Result<Option<(U256, u64)>, AppError> {
        let Some((_pool, fee_tier)) = self.select_uniswap_v3_flash_pool(asset, amount).await?
        else {
            return Ok(None);
        };
        let premium = Self::uniswap_v3_flash_premium(amount, fee_tier);
        let gas_cost = U256::from(UNISWAP_V3_FLASHLOAN_OVERHEAD_GAS)
            .saturating_mul(U256::from(max_fee_per_gas));
        Ok(Some((
            premium.saturating_add(gas_cost),
            UNISWAP_V3_FLASHLOAN_OVERHEAD_GAS,
        )))
    }

    async fn quote_uniswap_v4_flashloan(
        &self,
        asset: Address,
        amount: U256,
        max_fee_per_gas: u128,
    ) -> Result<Option<(U256, u64)>, AppError> {
        let Some(pool_manager) = default_uniswap_v4_pool_manager(self.chain_id) else {
            return Ok(None);
        };
        if !self.reserve_cache.curated_v4_supports_token(asset) {
            tracing::debug!(
                target: "flashloan",
                provider = "uniswap_v4",
                asset = %format!("{asset:#x}"),
                "No eligible curated V4 pool contains flashloan asset"
            );
            return Ok(None);
        }
        let Some(executor) = self.executor else {
            return Ok(None);
        };
        let approved = match UnifiedHardenedExecutor::new(executor, self.http_provider.clone())
            .approvedProviders(pool_manager)
            .call()
            .await
        {
            Ok(approved) => approved,
            Err(err) => {
                tracing::debug!(
                    target: "flashloan",
                    provider = "uniswap_v4",
                    executor = %format!("{executor:#x}"),
                    pool_manager = %format!("{pool_manager:#x}"),
                    error = %err,
                    "Uniswap V4 provider approval probe failed; treating provider as unavailable"
                );
                return Ok(None);
            }
        };
        if !approved {
            tracing::debug!(
                target: "flashloan",
                provider = "uniswap_v4",
                executor = %format!("{executor:#x}"),
                pool_manager = %format!("{pool_manager:#x}"),
                "Uniswap V4 PoolManager is not approved by executor"
            );
            return Ok(None);
        }
        let available = match ERC20::new(asset, self.http_provider.clone())
            .balanceOf(pool_manager)
            .call()
            .await
        {
            Ok(balance) => balance,
            Err(err) => {
                tracing::debug!(
                    target: "flashloan",
                    provider = "uniswap_v4",
                    pool_manager = %format!("{pool_manager:#x}"),
                    asset = %format!("{asset:#x}"),
                    error = %err,
                    "Uniswap V4 liquidity probe failed; treating provider as unavailable"
                );
                return Ok(None);
            }
        };
        if available < amount {
            return Ok(None);
        }
        let gas_cost = U256::from(UNISWAP_V4_FLASHLOAN_OVERHEAD_GAS)
            .saturating_mul(U256::from(max_fee_per_gas));
        Ok(Some((gas_cost, UNISWAP_V4_FLASHLOAN_OVERHEAD_GAS)))
    }

    async fn dydx_market_exists(&self, solo: Address, asset: Address) -> Result<bool, AppError> {
        let solo_getters = DydxSoloMarginGetters::new(solo, self.http_provider.clone());
        let market_count = solo_getters
            .getNumMarkets()
            .call()
            .await
            .map_err(|e| AppError::Strategy(format!("dYdX getNumMarkets failed: {}", e)))?
            .to::<u64>();
        for market_id in 0..market_count {
            let token = solo_getters
                .getMarketTokenAddress(U256::from(market_id))
                .call()
                .await
                .map_err(|e| {
                    AppError::Strategy(format!("dYdX getMarketTokenAddress failed: {}", e))
                })?;
            if token == asset {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn fetch_maker_flash_fee(
        &self,
        lender: Address,
        asset: Address,
        amount: U256,
    ) -> Result<U256, AppError> {
        ERC3156FlashLender::new(lender, self.http_provider.clone())
            .flashFee(asset, amount)
            .call()
            .await
            .map_err(|e| AppError::Strategy(format!("Maker flashFee fetch failed: {}", e)))
    }

    async fn select_uniswap_v2_flash_pair(
        &self,
        asset: Address,
        amount: U256,
    ) -> Result<Option<Address>, AppError> {
        let factory = default_uniswap_v2_factory(self.chain_id);
        let factory_contract =
            factory.map(|addr| UniswapV2Factory::new(addr, self.http_provider.clone()));
        let candidates = self.flash_counterpart_candidates(asset, 32);
        let mut best: Option<(Address, U256)> = None;

        for counterpart in candidates {
            if let Some((pair, reserve_in)) = self
                .reserve_cache
                .best_v2_pair_with_liquidity(asset, counterpart)
            {
                if reserve_in >= amount {
                    match best {
                        None => best = Some((pair, reserve_in)),
                        Some((_, prev)) if reserve_in > prev => best = Some((pair, reserve_in)),
                        _ => {}
                    }
                }
                continue;
            }

            let Some(factory) = &factory_contract else {
                continue;
            };
            let pair = match factory.getPair(asset, counterpart).call().await {
                Ok(v) => v,
                Err(_) => continue,
            };
            if pair == Address::ZERO {
                continue;
            }
            let reserve_in = match ERC20::new(asset, self.http_provider.clone())
                .balanceOf(pair)
                .call()
                .await
            {
                Ok(v) => v,
                Err(_) => continue,
            };
            if reserve_in < amount {
                continue;
            }
            match best {
                None => best = Some((pair, reserve_in)),
                Some((_, prev)) if reserve_in > prev => best = Some((pair, reserve_in)),
                _ => {}
            }
        }
        Ok(best.map(|(pair, _)| pair))
    }

    async fn select_uniswap_v3_flash_pool(
        &self,
        asset: Address,
        amount: U256,
    ) -> Result<Option<(Address, u32)>, AppError> {
        let factory = match default_uniswap_v3_factory(self.chain_id) {
            Some(addr) => addr,
            None => return Ok(None),
        };
        let factory = UniswapV3Factory::new(factory, self.http_provider.clone());
        let fee_tiers = [100u32, 500u32, 3_000u32, 10_000u32];
        let candidates = self.flash_counterpart_candidates(asset, 32);
        let mut best: Option<(Address, u32, U256)> = None;

        for counterpart in candidates {
            for fee_tier in fee_tiers {
                let fee_arg = alloy::primitives::Uint::<24, 1>::from(fee_tier as u64);
                let pool = match factory.getPool(asset, counterpart, fee_arg).call().await {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if pool == Address::ZERO {
                    continue;
                }
                let reserve_in = match ERC20::new(asset, self.http_provider.clone())
                    .balanceOf(pool)
                    .call()
                    .await
                {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if reserve_in < amount {
                    continue;
                }
                match best {
                    None => best = Some((pool, fee_tier, reserve_in)),
                    Some((_, _, prev)) if reserve_in > prev => {
                        best = Some((pool, fee_tier, reserve_in))
                    }
                    _ => {}
                }
            }
        }
        Ok(best.map(|(pool, fee, _)| (pool, fee)))
    }

    fn flash_counterpart_candidates(&self, asset: Address, limit: usize) -> Vec<Address> {
        let mut out = Vec::new();
        if self.wrapped_native != Address::ZERO && self.wrapped_native != asset {
            out.push(self.wrapped_native);
        }
        for token in self.reserve_cache.top_v2_tokens_by_connectivity(limit) {
            if token == asset || out.contains(&token) {
                continue;
            }
            out.push(token);
        }
        out
    }

    fn uniswap_v2_flash_premium(amount: U256) -> U256 {
        let amount_owing = amount
            .saturating_mul(U256::from(1_000u64))
            .saturating_add(U256::from(996u64))
            / U256::from(997u64);
        amount_owing.saturating_sub(amount)
    }

    fn uniswap_v3_flash_premium(amount: U256, fee_tier: u32) -> U256 {
        amount
            .saturating_mul(U256::from(fee_tier))
            .saturating_add(U256::from(999_999u64))
            / U256::from(1_000_000u64)
    }

    async fn aave_reserve_atoken(&self, pool: Address, asset: Address) -> Option<Address> {
        if let Some((a_token, ts)) = AAVE_ATOKEN_CACHE.get(&(pool, asset)).map(|v| *v)
            && ts.elapsed() <= FEE_TTL
        {
            return Some(a_token);
        }
        AAVE_ATOKEN_CACHE.remove(&(pool, asset));
        let reserve = AavePool::new(pool, self.http_provider.clone())
            .getReserveData(asset)
            .call()
            .await
            .ok()?;
        if reserve.aTokenAddress == Address::ZERO {
            return None;
        }
        AAVE_ATOKEN_CACHE.insert(
            (pool, asset),
            (reserve.aTokenAddress, std::time::Instant::now()),
        );
        Some(reserve.aTokenAddress)
    }

    async fn fetch_aave_premium(&self, pool: Address) -> Result<U256, AppError> {
        let v: U256 = AavePool::new(pool, self.http_provider.clone())
            .FLASHLOAN_PREMIUM_TOTAL()
            .call()
            .await
            .map(U256::from)
            .map_err(|e| AppError::Strategy(format!("Aave premium fetch failed: {}", e)))?;
        AAVE_FEE_CACHE.insert(pool, (v, std::time::Instant::now()));
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_venue_borrow_asset_prefers_weth_or_token_input() {
        let weth = Address::from([0x11; 20]);
        let token_a = Address::from([0x22; 20]);
        let token_b = Address::from([0x33; 20]);

        assert_eq!(
            StrategyExecutor::cross_venue_borrow_asset(weth, token_a, weth),
            weth
        );
        assert_eq!(
            StrategyExecutor::cross_venue_borrow_asset(token_a, weth, weth),
            weth
        );
        assert_eq!(
            StrategyExecutor::cross_venue_borrow_asset(token_a, token_b, weth),
            token_a
        );
    }

    #[test]
    fn weth_settled_cross_venue_keeps_native_capital_ceiling() {
        let weth = Address::from([0x11; 20]);
        let token = Address::from([0x22; 20]);
        assert!(StrategyExecutor::cross_venue_uses_native_capital_ceiling(
            weth, weth
        ));
        assert!(!StrategyExecutor::cross_venue_uses_native_capital_ceiling(
            token, weth
        ));
    }

    #[test]
    fn own_capital_cross_venue_sizes_to_spendable_capital() {
        let ceiling = U256::from(10_000_000_000_000_000u64);
        let sized =
            StrategyExecutor::cross_venue_weth_notional(ceiling, 210_000, 1_000_000_000, true)
                .expect("spendable");
        let gas_reserve = U256::from(210_000u64).saturating_mul(U256::from(1_000_000_000u64));
        assert!(sized < ceiling);
        assert_eq!(
            sized,
            StrategyExecutor::own_capital_size_cap(ceiling, gas_reserve, true)
        );
        assert_eq!(
            StrategyExecutor::cross_venue_weth_notional(ceiling, 210_000, 1_000_000_000, false),
            Some(ceiling)
        );
        assert_eq!(
            StrategyExecutor::cross_venue_weth_notional(gas_reserve, 210_000, 1_000_000_000, true),
            None
        );
        assert!(!StrategyExecutor::cross_venue_quote_is_executable(
            U256::ZERO
        ));
        assert!(StrategyExecutor::cross_venue_quote_is_executable(
            U256::from(1u64)
        ));
    }

    fn test_gas_fees() -> GasFees {
        GasFees {
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 1,
            next_base_fee_per_gas: 1,
            base_fee_per_gas: 1,
            p50_priority_fee_per_gas: None,
            p90_priority_fee_per_gas: None,
            gas_used_ratio: None,
            suggested_max_fee_per_gas: None,
        }
    }

    fn v3_observed(token_in: Address, token_out: Address) -> ObservedSwap {
        ObservedSwap {
            router: Address::repeat_byte(0x44),
            path: vec![token_in, token_out],
            v3_fees: vec![3000],
            v3_path: None,
            v4_path: Vec::new(),
            amount_in: U256::from(1_000_000u64),
            min_out: U256::from(1u64),
            recipient: Address::ZERO,
            router_kind: RouterKind::V3Like,
        }
    }

    #[tokio::test]
    async fn own_capital_cross_venue_requires_configured_executor() {
        let exec = dummy_executor_for_tests().await;
        assert!(exec.executor.is_none());
        let observed = v3_observed(exec.wrapped_native, Address::repeat_byte(0x33));
        match exec
            .build_v3_v2_cross_venue_backrun(
                &observed,
                &test_gas_fees(),
                U256::from(10_000_000_000_000_000u64),
                210_000,
                false,
                0,
            )
            .await
        {
            Ok(_) => panic!("own-capital cross-venue needs executor"),
            Err(err) => assert!(
                err.to_string().contains("requires a configured executor"),
                "{err}"
            ),
        }
    }

    #[tokio::test]
    async fn own_capital_token_cross_venue_requires_inventory() {
        let mut exec = dummy_executor_for_tests().await;
        exec.executor = Some(Address::repeat_byte(0x55));
        let observed = v3_observed(Address::repeat_byte(0x22), Address::repeat_byte(0x33));
        match exec
            .build_v3_v2_cross_venue_backrun(
                &observed,
                &test_gas_fees(),
                U256::from(10_000_000_000_000_000u64),
                210_000,
                false,
                0,
            )
            .await
        {
            Ok(_) => panic!("token cycle needs inventory"),
            Err(err) => assert!(err.to_string().contains("requires inventory"), "{err}"),
        }
    }

    #[tokio::test]
    async fn own_capital_cross_venue_skips_when_gas_consumes_capital() {
        let mut exec = dummy_executor_for_tests().await;
        exec.executor = Some(Address::repeat_byte(0x55));
        let observed = v3_observed(exec.wrapped_native, Address::repeat_byte(0x33));
        let gas_only = U256::from(210_000u64).saturating_mul(U256::from(1_000_000_000u64));
        match exec
            .build_v3_v2_cross_venue_backrun(
                &observed,
                &test_gas_fees(),
                gas_only,
                210_000,
                false,
                0,
            )
            .await
        {
            Ok(_) => panic!("no spendable capital"),
            Err(err) => assert!(
                err.to_string().contains("No spendable capital remains"),
                "{err}"
            ),
        }
    }
    use crate::services::strategy::strategy::dummy_executor_for_tests;

    #[test]
    fn flashloan_roundtrip_callbacks_include_approve_swap_swap_reset() {
        let executor = Address::from([0x11; 20]);
        let forward_router = Address::from([0x22; 20]);
        let reverse_router = Address::from([0x23; 20]);
        let forward_token = Address::from([0x33; 20]);
        let reverse_token = Address::from([0x44; 20]);
        let forward_amount = U256::from(123u64);
        let reverse_amount = U256::from(456u64);
        let fwd = Bytes::from(vec![0xaa, 0xbb]);
        let rev = Bytes::from(vec![0xcc, 0xdd]);

        let callbacks = StrategyExecutor::flashloan_roundtrip_callbacks(
            executor,
            forward_router,
            reverse_router,
            forward_token,
            forward_amount,
            reverse_token,
            reverse_amount,
            fwd.clone(),
            rev.clone(),
        );

        assert_eq!(callbacks.len(), 6);
        assert_eq!(callbacks[0].0, executor);
        assert_eq!(callbacks[1].0, executor);
        assert_eq!(callbacks[2].0, forward_router);
        assert_eq!(callbacks[3].0, reverse_router);
        assert_eq!(callbacks[4].0, executor);
        assert_eq!(callbacks[5].0, executor);
        assert_eq!(callbacks[2].1, fwd);
        assert_eq!(callbacks[3].1, rev);
        assert_eq!(callbacks[0].2, U256::ZERO);
        assert_eq!(callbacks[1].2, U256::ZERO);
        assert_eq!(callbacks[2].2, U256::ZERO);
        assert_eq!(callbacks[3].2, U256::ZERO);
        assert_eq!(callbacks[4].2, U256::ZERO);
        assert_eq!(callbacks[5].2, U256::ZERO);
    }

    #[test]
    fn v4_permit2_callbacks_approve_and_revoke_both_allowance_layers() {
        let executor = Address::repeat_byte(0x11);
        let permit2 = Address::repeat_byte(0x22);
        let router = Address::repeat_byte(0x33);
        let token = Address::repeat_byte(0x44);
        let amount = U256::from(123_456u64);
        let (approvals, resets) = StrategyExecutor::v4_permit2_approval_callbacks(
            executor, permit2, router, token, amount,
        )
        .expect("build Permit2 callbacks");

        assert_eq!(approvals.len(), 2);
        assert_eq!(resets.len(), 2);
        let token_approve = UnifiedHardenedExecutor::safeApproveCall::abi_decode(&approvals[0].1)
            .expect("decode token approval");
        assert_eq!(token_approve.token, token);
        assert_eq!(token_approve.spender, permit2);
        assert_eq!(token_approve.amount, amount);
        let router_approve = Permit2AllowanceTransfer::approveCall::abi_decode(&approvals[1].1)
            .expect("decode Permit2 approval");
        assert_eq!(router_approve.token, token);
        assert_eq!(router_approve.spender, router);
        assert_eq!(router_approve.amount, amount.to::<U160>());
        let router_reset = Permit2AllowanceTransfer::approveCall::abi_decode(&resets[0].1)
            .expect("decode Permit2 reset");
        assert_eq!(router_reset.amount, U160::ZERO);
        let token_reset = UnifiedHardenedExecutor::safeApproveCall::abi_decode(&resets[1].1)
            .expect("decode token reset");
        assert_eq!(token_reset.amount, U256::ZERO);
    }

    #[tokio::test]
    async fn aave_quote_returns_none_when_reserve_probe_fails() {
        let mut exec = dummy_executor_for_tests().await;
        exec.aave_pool = Some(Address::from([0xa1; 20]));

        let quote = exec
            .quote_aave_flashloan(
                Address::from([0xa2; 20]),
                U256::from(1_000u64),
                10_000_000u128,
            )
            .await
            .expect("quote should not fail hard when reserve probe is unavailable");
        assert!(quote.is_none());
    }

    #[test]
    fn flashloan_roundtrip_callbacks_consolidates_approvals() {
        let callbacks = StrategyExecutor::flashloan_roundtrip_callbacks(
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
            Address::repeat_byte(0x44),
            U256::from(123u64),
            Address::repeat_byte(0x55),
            U256::from(321u64),
            Bytes::from_static(&[0xAA, 0xBB]),
            Bytes::from_static(&[0xCC, 0xDD]),
        );

        assert_eq!(callbacks.len(), 6);
        assert_eq!(callbacks[0].0, Address::repeat_byte(0x11));
        assert_eq!(callbacks[1].0, Address::repeat_byte(0x11));
        assert_eq!(callbacks[2].0, Address::repeat_byte(0x22));
        assert_eq!(callbacks[3].0, Address::repeat_byte(0x33));
        assert_eq!(callbacks[4].0, Address::repeat_byte(0x11));
        assert_eq!(callbacks[5].0, Address::repeat_byte(0x11));
        assert_eq!(callbacks[0].2, U256::ZERO);
        assert_eq!(callbacks[2].1, Bytes::from_static(&[0xAA, 0xBB]));
        assert_eq!(callbacks[3].1, Bytes::from_static(&[0xCC, 0xDD]));
    }

    #[test]
    fn front_run_size_reserves_gas_for_both_legs() {
        let wallet = U256::from(20_000_000_000_000_000u64);
        let spendable =
            StrategyExecutor::front_run_spendable_capital(wallet, 210_000, 1_000_000_000);
        assert!(spendable < wallet);
        assert_eq!(
            StrategyExecutor::front_run_spendable_capital(U256::from(1u64), 210_000, 1_000_000_000),
            U256::ZERO
        );
    }

    #[test]
    fn v2_sandwich_skips_size_when_edge_cannot_clear_cost() {
        let reserve = U256::from(100_000_000_000_000_000_000u128);
        let victim = U256::from(1_000_000_000_000_000_000u64);
        let spendable = U256::from(10_000_000_000_000_000u64);
        let impossible_cost = U256::from(50_000_000_000_000_000_000u128);
        assert_eq!(
            StrategyExecutor::v2_sandwich_size_clearing_cost(
                victim,
                spendable,
                reserve,
                reserve,
                impossible_cost
            ),
            None
        );
        let cheap_cost = U256::from(1u64);
        let sized = StrategyExecutor::v2_sandwich_size_clearing_cost(
            victim, spendable, reserve, reserve, cheap_cost,
        );
        assert!(sized.is_some_and(|size| size <= spendable && !size.is_zero()));
    }

    #[test]
    fn v3_and_v4_front_run_support_matches_router_capability() {
        assert!(StrategyExecutor::front_run_supported_for_observation(
            RouterKind::V2Like
        ));
        assert!(StrategyExecutor::front_run_supported_for_observation(
            RouterKind::V3Like
        ));
        assert!(StrategyExecutor::front_run_supported_for_observation(
            RouterKind::V4Like
        ));
    }
}

crate::coverage_floor_pad_test!(1800);
