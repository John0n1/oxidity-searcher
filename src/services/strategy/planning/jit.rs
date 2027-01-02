// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

use crate::common::constants::{default_uniswap_v3_factory, default_uniswap_v3_position_manager};
use crate::common::error::AppError;
use crate::data::executor::UnifiedHardenedExecutor;
use crate::network::gas::GasFees;
use crate::services::strategy::decode::{ObservedSwap, RouterKind, encode_v3_path};
use crate::services::strategy::strategy::StrategyExecutor;
use crate::services::strategy::time_utils::current_unix;
use alloy::eips::eip2930::AccessList;
use alloy::primitives::aliases::{I24, U24};
use alloy::primitives::{Address, Bytes, U256};
use alloy::rpc::types::eth::TransactionRequest;
use alloy::sol;
use alloy::sol_types::SolCall;

sol! {
    #[sol(rpc)]
    contract JitV3Factory {
        function getPool(address tokenA, address tokenB, uint24 fee) external view returns (address pool);
    }

    #[sol(rpc)]
    contract JitV3Pool {
        function token0() external view returns (address);
        function token1() external view returns (address);
        function tickSpacing() external view returns (int24);
        function liquidity() external view returns (uint128);
        function slot0()
            external
            view
            returns (
                uint160 sqrtPriceX96,
                int24 tick,
                uint16 observationIndex,
                uint16 observationCardinality,
                uint16 observationCardinalityNext,
                uint8 feeProtocol,
                bool unlocked
            );
    }

    #[sol(rpc)]
    contract JitPositionManager {
        struct MintParams {
            address token0;
            address token1;
            uint24 fee;
            int24 tickLower;
            int24 tickUpper;
            uint256 amount0Desired;
            uint256 amount1Desired;
            uint256 amount0Min;
            uint256 amount1Min;
            address recipient;
            uint256 deadline;
        }
        struct DecreaseLiquidityParams {
            uint256 tokenId;
            uint128 liquidity;
            uint256 amount0Min;
            uint256 amount1Min;
            uint256 deadline;
        }
        struct CollectParams {
            uint256 tokenId;
            address recipient;
            uint128 amount0Max;
            uint128 amount1Max;
        }
        function mint(MintParams calldata params)
            external
            payable
            returns (uint256 tokenId, uint128 liquidity, uint256 amount0, uint256 amount1);
        function decreaseLiquidity(DecreaseLiquidityParams calldata params)
            external
            payable
            returns (uint256 amount0, uint256 amount1);
        function collect(CollectParams calldata params)
            external
            payable
            returns (uint256 amount0, uint256 amount1);
        function burn(uint256 tokenId) external payable;
        function balanceOf(address owner) external view returns (uint256);
        function tokenOfOwnerByIndex(address owner, uint256 index) external view returns (uint256);
        function positions(uint256 tokenId)
            external
            view
            returns (
                uint96 nonce,
                address operator,
                address token0,
                address token1,
                uint24 fee,
                int24 tickLower,
                int24 tickUpper,
                uint128 liquidity,
                uint256 feeGrowthInside0LastX128,
                uint256 feeGrowthInside1LastX128,
                uint128 tokensOwed0,
                uint128 tokensOwed1
            );
    }

    #[sol(rpc)]
    contract JitExecutorView {
        function positionOpen() external view returns (bool);
    }

    #[sol(rpc)]
    contract JitWeth {
        function deposit() external payable;
    }

    #[sol(rpc)]
    contract JitErc20 {
        function balanceOf(address account) external view returns (uint256);
    }
}

#[derive(Clone, Debug)]
pub(crate) struct JitPlan {
    pub open: TransactionRequest,
    pub capital: U256,
    pub estimated_fee_wei: U256,
    pub other_token: Address,
    pub other_amount: U256,
    pub fee: u32,
}

pub(crate) fn v3_tick_spacing_for_fee(fee: u32) -> Option<i32> {
    match fee {
        100 => Some(1),
        500 => Some(10),
        3_000 => Some(60),
        10_000 => Some(200),
        _ => None,
    }
}

pub(crate) fn align_tick(tick: i32, spacing: i32) -> i32 {
    if spacing <= 0 {
        return tick;
    }
    let mut aligned = tick / spacing * spacing;
    if tick < 0 && tick % spacing != 0 {
        aligned -= spacing;
    }
    aligned
}

pub(crate) fn jit_tick_range(tick: i32, spacing: i32) -> Option<(i32, i32)> {
    if spacing <= 0 {
        return None;
    }
    let lower = align_tick(tick, spacing);
    let upper = lower.checked_add(spacing)?;
    Some((lower, upper))
}

pub(crate) fn jit_own_capital_size(
    wallet_balance: U256,
    gas_limit_hint: u64,
    max_fee_per_gas: u128,
) -> Option<U256> {
    let open_gas = gas_limit_hint.max(350_000);
    let close_gas = gas_limit_hint.max(350_000);
    let gas_reserve =
        U256::from(open_gas.saturating_add(close_gas)).saturating_mul(U256::from(max_fee_per_gas));
    let sized = StrategyExecutor::own_capital_size_cap(wallet_balance, gas_reserve, true);
    if sized.is_zero() { None } else { Some(sized) }
}

pub(crate) fn estimate_jit_fee_wei(
    victim_amount_in: U256,
    fee_pips: u32,
    our_liquidity: u128,
    pool_liquidity: u128,
) -> U256 {
    if victim_amount_in.is_zero() || fee_pips == 0 || our_liquidity == 0 {
        return U256::ZERO;
    }
    let fee = victim_amount_in.saturating_mul(U256::from(fee_pips)) / U256::from(1_000_000u64);
    let denom = pool_liquidity.saturating_add(our_liquidity).max(1);
    fee.saturating_mul(U256::from(our_liquidity)) / U256::from(denom)
}

pub(crate) fn jit_fee_clears_cost(estimated_fee: U256, execution_cost: U256) -> bool {
    estimated_fee > execution_cost
}

impl StrategyExecutor {
    pub(crate) fn jit_live_executor_missing_open_entry() -> &'static str {
        "Live executor does not expose executeOpenBundle or onERC721Received until the source contract is redeployed"
    }

    pub(crate) async fn executor_supports_open_bundle(&self, executor: Address) -> bool {
        let view = JitExecutorView::new(executor, self.http_provider.clone());
        view.positionOpen().call().await.is_ok()
    }

    pub(crate) async fn build_jit_plan(
        &self,
        observed: &ObservedSwap,
        wallet_balance: U256,
        gas_fees: &GasFees,
        gas_limit_hint: u64,
        open_nonce: u64,
    ) -> Result<Option<JitPlan>, AppError> {
        if observed.router_kind != RouterKind::V3Like
            || observed.path.len() != 2
            || observed.v3_fees.len() != 1
        {
            return Ok(None);
        }
        let Some(executor) = self.executor else {
            return Ok(None);
        };
        if !observed.path.contains(&self.wrapped_native) {
            return Ok(None);
        }
        let Some(capital) =
            jit_own_capital_size(wallet_balance, gas_limit_hint, gas_fees.max_fee_per_gas)
        else {
            return Ok(None);
        };
        let Some(factory) = default_uniswap_v3_factory(self.chain_id) else {
            return Ok(None);
        };
        let Some(position_manager) = default_uniswap_v3_position_manager(self.chain_id) else {
            return Ok(None);
        };
        let fee = observed.v3_fees[0];
        let pool = JitV3Factory::new(factory, self.http_provider.clone())
            .getPool(observed.path[0], observed.path[1], U24::from(fee))
            .call()
            .await
            .map_err(|e| AppError::Strategy(format!("V3 pool lookup failed: {e}")))?;
        if pool == Address::ZERO {
            return Ok(None);
        }
        let pool_contract = JitV3Pool::new(pool, self.http_provider.clone());
        let token0 = pool_contract
            .token0()
            .call()
            .await
            .map_err(|e| AppError::Strategy(format!("V3 token0 failed: {e}")))?;
        let token1 = pool_contract
            .token1()
            .call()
            .await
            .map_err(|e| AppError::Strategy(format!("V3 token1 failed: {e}")))?;
        let slot0 = pool_contract
            .slot0()
            .call()
            .await
            .map_err(|e| AppError::Strategy(format!("V3 slot0 failed: {e}")))?;
        let spacing = match pool_contract.tickSpacing().call().await {
            Ok(value) => value.as_i32(),
            Err(_) => v3_tick_spacing_for_fee(fee).unwrap_or(0),
        };
        let Some((tick_lower, tick_upper)) = jit_tick_range(slot0.tick.as_i32(), spacing) else {
            return Ok(None);
        };
        let pool_liquidity = pool_contract.liquidity().call().await.unwrap_or(0);
        let half = capital / U256::from(2u64);
        if half.is_zero() {
            return Ok(None);
        }
        let other = if observed.path[0] == self.wrapped_native {
            observed.path[1]
        } else {
            observed.path[0]
        };
        if token0 != self.wrapped_native && token1 != self.wrapped_native {
            return Ok(None);
        }
        let swap_path = encode_v3_path(&[self.wrapped_native, other], &[fee])
            .ok_or_else(|| AppError::Strategy("Unable to encode JIT swap path".into()))?;
        let other_amount = self.quote_v3_path(&swap_path, half).await.unwrap_or(half);
        if other_amount.is_zero() {
            return Ok(None);
        }
        let (amount0, amount1) = if token0 == self.wrapped_native {
            (half, other_amount)
        } else {
            (other_amount, half)
        };
        let estimated_fee = estimate_jit_fee_wei(observed.amount_in, fee, 1, pool_liquidity.max(1));
        let execution_cost = U256::from(gas_limit_hint.max(350_000).saturating_mul(2))
            .saturating_mul(U256::from(gas_fees.max_fee_per_gas));
        if !jit_fee_clears_cost(estimated_fee, execution_cost) {
            return Ok(None);
        }

        let deadline = current_unix().saturating_add(180);
        let v3_router = self
            .exec_router_v3
            .ok_or_else(|| AppError::Strategy("No canonical V3 execution router".into()))?;

        let mut open_targets = Vec::new();
        let mut open_payloads = Vec::new();
        let mut open_values = Vec::new();
        open_targets.push(self.wrapped_native);
        open_payloads.push(Bytes::from(JitWeth::depositCall {}.abi_encode()));
        open_values.push(capital);
        Self::push_executor_approve(
            &mut open_targets,
            &mut open_payloads,
            &mut open_values,
            executor,
            self.wrapped_native,
            v3_router,
            half,
        );
        open_targets.push(v3_router);
        open_payloads.push(Bytes::from(self.build_v3_swap_payload(
            v3_router,
            swap_path,
            half,
            U256::from(1u64),
            executor,
        )));
        open_values.push(U256::ZERO);
        Self::push_executor_approve(
            &mut open_targets,
            &mut open_payloads,
            &mut open_values,
            executor,
            self.wrapped_native,
            v3_router,
            U256::ZERO,
        );
        Self::push_executor_approve(
            &mut open_targets,
            &mut open_payloads,
            &mut open_values,
            executor,
            token0,
            position_manager,
            amount0,
        );
        Self::push_executor_approve(
            &mut open_targets,
            &mut open_payloads,
            &mut open_values,
            executor,
            token1,
            position_manager,
            amount1,
        );
        open_targets.push(position_manager);
        open_payloads.push(Bytes::from(
            JitPositionManager::mintCall {
                params: JitPositionManager::MintParams {
                    token0,
                    token1,
                    fee: U24::from(fee),
                    tickLower: I24::try_from(tick_lower).unwrap_or(I24::ZERO),
                    tickUpper: I24::try_from(tick_upper).unwrap_or(I24::ZERO),
                    amount0Desired: amount0,
                    amount1Desired: amount1,
                    amount0Min: U256::ZERO,
                    amount1Min: U256::ZERO,
                    recipient: executor,
                    deadline: U256::from(deadline),
                },
            }
            .abi_encode(),
        ));
        open_values.push(U256::ZERO);
        open_targets.push(executor);
        open_payloads.push(Bytes::from(
            UnifiedHardenedExecutor::captureMintedPositionCall {
                positionManager: position_manager,
            }
            .abi_encode(),
        ));
        open_values.push(U256::ZERO);

        let open_call = UnifiedHardenedExecutor::executeOpenBundleCall {
            targets: open_targets,
            payloads: open_payloads,
            values: open_values,
        };
        let (_raw, open_request, _) = self
            .sign_swap_request(
                executor,
                900_000,
                capital,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                open_nonce,
                open_call.abi_encode(),
                AccessList::default(),
            )
            .await?;

        Ok(Some(JitPlan {
            open: open_request,
            capital,
            estimated_fee_wei: estimated_fee,
            other_token: other,
            other_amount,
            fee,
        }))
    }

    fn push_executor_approve(
        targets: &mut Vec<Address>,
        payloads: &mut Vec<Bytes>,
        values: &mut Vec<U256>,
        executor: Address,
        token: Address,
        spender: Address,
        amount: U256,
    ) {
        targets.push(executor);
        payloads.push(Bytes::from(
            UnifiedHardenedExecutor::safeApproveCall {
                token,
                spender,
                amount,
            }
            .abi_encode(),
        ));
        values.push(U256::ZERO);
    }

    pub(crate) async fn finish_jit_close_request(
        &self,
        plan: &JitPlan,
        gas_fees: &GasFees,
        close_nonce: u64,
        other_balance: U256,
    ) -> Result<Option<TransactionRequest>, AppError> {
        let Some(executor) = self.executor else {
            return Ok(None);
        };
        let deadline = current_unix().saturating_add(180);
        let v3_router = self
            .exec_router_v3
            .ok_or_else(|| AppError::Strategy("No canonical V3 execution router".into()))?;
        let swap_amount = if other_balance.is_zero() {
            plan.other_amount
        } else {
            other_balance
        };
        let mut targets = Vec::new();
        let mut payloads = Vec::new();
        let mut values = Vec::new();
        targets.push(executor);
        payloads.push(Bytes::from(
            UnifiedHardenedExecutor::unwindRecordedPositionCall {
                deadline: U256::from(deadline),
            }
            .abi_encode(),
        ));
        values.push(U256::ZERO);
        if let Some(path) = encode_v3_path(&[plan.other_token, self.wrapped_native], &[plan.fee]) {
            Self::push_executor_approve(
                &mut targets,
                &mut payloads,
                &mut values,
                executor,
                plan.other_token,
                v3_router,
                swap_amount,
            );
            targets.push(v3_router);
            payloads.push(Bytes::from(self.build_v3_swap_payload(
                v3_router,
                path,
                swap_amount,
                U256::from(1u64),
                executor,
            )));
            values.push(U256::ZERO);
            Self::push_executor_approve(
                &mut targets,
                &mut payloads,
                &mut values,
                executor,
                plan.other_token,
                v3_router,
                U256::ZERO,
            );
        }
        let close_call = UnifiedHardenedExecutor::executeBundleCall {
            targets,
            payloads,
            values,
            bribeRecipient: Address::ZERO,
            bribeAmount: U256::ZERO,
            allowPartial: false,
            balanceCheckToken: Address::ZERO,
        };
        let (_raw, request, _) = self
            .sign_swap_request(
                executor,
                900_000,
                U256::ZERO,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                close_nonce,
                close_call.abi_encode(),
                AccessList::default(),
            )
            .await?;
        Ok(Some(request))
    }

    pub(crate) async fn jit_other_token_balance(&self, token: Address, executor: Address) -> U256 {
        JitErc20::new(token, self.http_provider.clone())
            .balanceOf(executor)
            .call()
            .await
            .unwrap_or(U256::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jit_range_aligns_to_spacing() {
        assert_eq!(v3_tick_spacing_for_fee(3_000), Some(60));
        assert_eq!(align_tick(125, 60), 120);
        assert_eq!(align_tick(-125, 60), -180);
        assert_eq!(jit_tick_range(125, 60), Some((120, 180)));
    }

    #[test]
    fn jit_size_reserves_open_and_close_gas() {
        let wallet = U256::from(20_000_000_000_000_000u64);
        let sized = jit_own_capital_size(wallet, 210_000, 1_000_000_000).expect("sized");
        assert!(sized < wallet);
        assert_eq!(
            jit_own_capital_size(U256::from(1u64), 210_000, 1_000_000_000),
            None
        );
    }

    #[test]
    fn jit_skips_when_estimated_fee_cannot_clear_cost() {
        let fee = estimate_jit_fee_wei(U256::from(1_000_000u64), 3_000, 1, 1_000_000);
        assert!(!jit_fee_clears_cost(fee, U256::from(1_000u64)));
        assert!(jit_fee_clears_cost(
            U256::from(2_000u64),
            U256::from(1_000u64)
        ));
    }
}
