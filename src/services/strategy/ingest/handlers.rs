// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

#![allow(
    clippy::assigning_clones,
    clippy::bool_to_int_with_if,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::explicit_iter_loop,
    clippy::format_push_string,
    clippy::items_after_statements,
    clippy::large_futures,
    clippy::manual_let_else,
    clippy::map_unwrap_or,
    clippy::missing_const_for_fn,
    clippy::option_if_let_else,
    clippy::or_fun_call,
    clippy::ref_option,
    clippy::significant_drop_tightening,
    clippy::single_match_else,
    clippy::too_many_lines,
    clippy::trivially_copy_pass_by_ref,
    clippy::uninlined_format_args,
    clippy::unnecessary_sort_by,
    clippy::use_self
)]

use crate::app::logging::ansi_tables_enabled;
use crate::common::error::AppError;
use crate::common::retry::retry_async;
use crate::core::executor::BundleItem;
use crate::data::db::{
    DecodedSwapRecord, ExecutionAttemptRecord, ExecutionEstimateRecord, PlannedCandidateRecord,
    SettlementDeltaRecord, SettlementRecord, SimulationFailureRecord,
};
use crate::data::executor::UnifiedHardenedExecutor;
use crate::network::gas::GasFees;
use crate::network::mev_share::MevShareHint;
use crate::network::price_feed::PriceQuote;
use crate::services::strategy::bundles::BundlePlan;
use crate::services::strategy::decode::{
    ObservedSwap, RouterKind, SwapDirection, decode_swap_input_for_chain, direction,
    extract_swap_deadline, target_token,
};
use crate::services::strategy::planning::bundles::NonceLease;
use crate::services::strategy::planning::{
    ApproveTx, BackrunTx, DecisionTrace, ExecutionPlanner, FrontRunTx, PlanType, PlannerInput,
};
use crate::services::strategy::routers::registry_v2_router_addresses;
use crate::services::strategy::settlement::{SettlementSnapshot, u256_to_i256_saturating};
use crate::services::strategy::strategy::PerBlockInputs;
use crate::services::strategy::strategy::{
    AllowlistCategory, ReceiptObservation, ReceiptStatus, SkipReason, StrategyExecutor,
    StrategyWork,
};
use alloy::consensus::Transaction as ConsensusTx;
use alloy::eips::eip2718::Encodable2718;
use alloy::network::TransactionResponse;
use alloy::primitives::TxKind;
use alloy::primitives::{Address, B256, I256, U256, keccak256};
use alloy::rpc::types::eth::state::StateOverridesBuilder;
use alloy::rpc::types::eth::{Transaction, TransactionInput, TransactionRequest};
use alloy_sol_types::SolCall;

enum SwapDecodeOutcome {
    Observed(Box<ObservedSwap>),
    Skip,
    UnknownRouter,
    DecodeFailed,
}

impl StrategyExecutor {
    pub(in crate::services::strategy) fn deadline_min_seconds_ahead(&self) -> u64 {
        self.runtime.deadline_min_seconds_ahead
    }

    fn deadline_allow_past_secs(&self) -> u64 {
        self.runtime.deadline_allow_past_secs
    }

    fn deadline_guard_threshold(&self, now: u64) -> u64 {
        now.saturating_add(self.deadline_min_seconds_ahead())
            .saturating_sub(self.deadline_allow_past_secs())
    }

    fn simulation_failure_is_flashloan_insolvency_like(detail: &str) -> bool {
        let d = detail.to_ascii_lowercase();
        d.contains("insolvent")
            || d.contains("insufficientfundsforrepayment")
            || d.contains("transfer_from_failed")
            || d.contains("standard revert: stf")
            || d.contains("stf")
    }

    fn record_sim_latency_ms(&self, source: &'static str, started_at: std::time::Instant) {
        let sim_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.stats.record_sim_latency(source, sim_ms);
    }

    fn selector(input: &[u8]) -> Option<[u8; 4]> {
        input
            .get(..4)
            .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
    }

    fn decode_observed_swap_for_router_call(
        &self,
        router: Address,
        input: &[u8],
        tx_value: U256,
        decoded_source: &'static str,
        unknown_source: &'static str,
        treat_common_token_calls_as_noise: bool,
    ) -> SwapDecodeOutcome {
        let mut predecoded_unknown_router: Option<ObservedSwap> = None;
        let mut decode_recorded = false;
        let category = self.allowlist_category_for(router);
        match category {
            Some(AllowlistCategory::Wrappers) => {
                let _ =
                    self.handle_wrapper_or_infra_noise(router, input, AllowlistCategory::Wrappers);
                return SwapDecodeOutcome::Skip;
            }
            Some(AllowlistCategory::Infra) => {
                let _ = self.handle_wrapper_or_infra_noise(router, input, AllowlistCategory::Infra);
                return SwapDecodeOutcome::Skip;
            }
            Some(AllowlistCategory::Routers) => {}
            None => {
                if treat_common_token_calls_as_noise && Self::is_common_token_call(input) {
                    self.log_skip(SkipReason::TokenCall, "erc20_transfer_or_approve_noise");
                    return SwapDecodeOutcome::Skip;
                }
                if self.allow_unknown_router_decode() {
                    let decoded =
                        decode_swap_input_for_chain(self.chain_id, router, input, tx_value);
                    self.stats.record_unknown_router_decode(decoded.is_some());
                    decode_recorded = true;
                    if let Some(mut observed) = decoded
                        && let Some(exec_router) =
                            self.canonical_exec_router_for_kind(observed.router_kind)
                    {
                        if let Some(discovery) = &self.router_discovery {
                            discovery.record_unknown_router(router, decoded_source);
                        }
                        tracing::debug!(
                            target: "strategy",
                            unknown_router = %format!("{router:#x}"),
                            exec_router = %format!("{exec_router:#x}"),
                            kind = ?observed.router_kind,
                            "Decoded unknown router swap; routing execution through canonical router"
                        );
                        observed.router = exec_router;
                        predecoded_unknown_router = Some(observed);
                    }
                }
                if predecoded_unknown_router.is_none() {
                    let selector = Self::selector(input)
                        .map(|value| format!("0x{}", hex::encode(value)))
                        .unwrap_or_else(|| "0x".to_string());
                    if let Some(discovery) = &self.router_discovery {
                        discovery.record_unknown_router(router, unknown_source);
                    }
                    tracing::debug!(
                        target: "router_decode",
                        router = %format!("{router:#x}"),
                        %selector,
                        source = unknown_source,
                        "Unknown router selector was not decoded"
                    );
                    self.log_skip(
                        SkipReason::UnknownRouter,
                        &format!("to={router:#x} selector={selector}"),
                    );
                    return SwapDecodeOutcome::UnknownRouter;
                }
            }
        }

        let observed_swap = predecoded_unknown_router
            .or_else(|| decode_swap_input_for_chain(self.chain_id, router, input, tx_value));
        if !decode_recorded {
            self.stats
                .record_known_router_decode(observed_swap.is_some());
        }

        match observed_swap {
            Some(observed) => SwapDecodeOutcome::Observed(Box::new(observed)),
            None => {
                let selector = Self::selector(input)
                    .map(|value| format!("0x{}", hex::encode(value)))
                    .unwrap_or_else(|| "0x".to_string());
                // Pending transaction calldata is public chain data. Keep a bounded prefix in
                // debug logs so newly deployed router revisions can be classified and covered
                // without logging unbounded payloads.
                let input_prefix = format!("0x{}", hex::encode(&input[..input.len().min(2_048)]));
                tracing::debug!(
                    target: "router_decode",
                    router = %format!("{router:#x}"),
                    %selector,
                    category = ?category,
                    input_len = input.len(),
                    %input_prefix,
                    "Known router selector was not decoded"
                );
                self.log_skip(
                    SkipReason::DecodeFailed,
                    &format!("unable_to_decode router={router:#x} selector={selector}"),
                );
                SwapDecodeOutcome::DecodeFailed
            }
        }
    }

    async fn persist_execution_estimate(
        &self,
        estimate_id: &str,
        opportunity_id: Option<&str>,
        planned_tx_hash: Option<&str>,
        strategy_label: &str,
        settlement_token: Address,
        profit: &ProfitOutcome,
    ) -> Result<(), AppError> {
        let settlement_token = format!("{settlement_token:#x}");
        let estimated_gross_wei = profit.gross_profit_wei.to_string();
        let estimated_gas_wei = profit.gas_cost_wei.to_string();
        let estimated_bribe_wei = profit.bribe_wei.to_string();
        let estimated_flashloan_premium_wei = profit.flashloan_premium_wei.to_string();
        let estimated_net_wei = profit.net_profit_wei.to_string();
        self.db
            .save_execution_estimate(&ExecutionEstimateRecord {
                estimate_id,
                chain_id: self.chain_id,
                strategy: strategy_label,
                opportunity_id,
                planned_tx_hash,
                settlement_token: &settlement_token,
                estimated_gross_wei: &estimated_gross_wei,
                estimated_gas_wei: &estimated_gas_wei,
                estimated_bribe_wei: &estimated_bribe_wei,
                estimated_flashloan_premium_wei: &estimated_flashloan_premium_wei,
                estimated_net_wei: &estimated_net_wei,
                simulation_block_number: Some(self.current_head_or(0)).filter(|value| *value > 0),
                simulation_block_hash: None,
            })
            .await?;

        let price_symbol = format!(
            "{}USD",
            crate::common::constants::native_symbol_for_chain(self.chain_id)
        );
        let _ = self
            .db
            .save_market_price(
                self.chain_id,
                &price_symbol,
                profit.eth_quote.price,
                &profit.eth_quote.source,
            )
            .await;
        Ok(())
    }

    fn router_kind_label(kind: RouterKind) -> &'static str {
        match kind {
            RouterKind::V2Like => "V2Like",
            RouterKind::V3Like => "V3Like",
            RouterKind::V4Like => "V4Like",
        }
    }

    fn format_path(path: &[Address]) -> String {
        path.iter()
            .map(|token| format!("{token:#x}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn candidate_id(
        chain_id: u64,
        opportunity_id: &str,
        source: &str,
        plan_type: &str,
        size_wei: &str,
        target_token: Address,
    ) -> String {
        format!("{chain_id}:{opportunity_id}:{source}:{plan_type}:{size_wei}:{target_token:#x}")
    }

    async fn persist_decoded_swap(
        &self,
        opportunity_id: &str,
        source: &str,
        observed: &ObservedSwap,
    ) -> Result<(), AppError> {
        let router = format!("{:#x}", observed.router);
        let path = Self::format_path(&observed.path);
        let amount_in = observed.amount_in.to_string();
        let min_out = observed.min_out.to_string();
        let recipient = format!("{:#x}", observed.recipient);
        self.db
            .save_decoded_swap(&DecodedSwapRecord {
                chain_id: self.chain_id,
                opportunity_id,
                source,
                router: &router,
                router_kind: Self::router_kind_label(observed.router_kind),
                path: &path,
                amount_in: &amount_in,
                min_out: &min_out,
                recipient: &recipient,
            })
            .await
    }

    async fn persist_planned_candidates(
        &self,
        opportunity_id: &str,
        source: &str,
        target_token: Address,
        decision: &DecisionTrace,
    ) -> Result<Option<String>, AppError> {
        let target_token_hex = format!("{target_token:#x}");
        if decision.candidates.is_empty() {
            let reason = decision
                .rejection_reason
                .as_deref()
                .unwrap_or("no_candidate");
            let candidate_id = Self::candidate_id(
                self.chain_id,
                opportunity_id,
                source,
                "rejected",
                "0",
                target_token,
            );
            self.db
                .save_planned_candidate(&PlannedCandidateRecord {
                    candidate_id: &candidate_id,
                    chain_id: self.chain_id,
                    opportunity_id,
                    source,
                    target_token: Some(&target_token_hex),
                    plan_type: "rejected",
                    funding_asset: None,
                    size_wei: "0",
                    funding_headroom_wei: None,
                    selected: false,
                    rejected_reason: Some(reason),
                    planned_tx_hash: None,
                    status: "rejected",
                })
                .await?;
            return Ok(None);
        }

        let best = decision.best_plan.as_ref();
        let mut selected_id = None;
        for candidate in &decision.candidates {
            let size_wei = candidate.size_wei.to_string();
            let headroom = candidate.funding_headroom_wei.to_string();
            let funding_asset = candidate.funding_asset.map(|asset| format!("{asset:#x}"));
            let selected = best.is_some_and(|best_plan| {
                best_plan.plan_type == candidate.plan_type
                    && best_plan.size_wei == candidate.size_wei
                    && best_plan.funding_asset == candidate.funding_asset
            });
            let status = if candidate.rejected_reason.is_some() {
                "rejected"
            } else {
                "planned"
            };
            let candidate_id = Self::candidate_id(
                self.chain_id,
                opportunity_id,
                source,
                candidate.plan_type.as_str(),
                &size_wei,
                target_token,
            );
            self.db
                .save_planned_candidate(&PlannedCandidateRecord {
                    candidate_id: &candidate_id,
                    chain_id: self.chain_id,
                    opportunity_id,
                    source,
                    target_token: Some(&target_token_hex),
                    plan_type: candidate.plan_type.as_str(),
                    funding_asset: funding_asset.as_deref(),
                    size_wei: &size_wei,
                    funding_headroom_wei: Some(&headroom),
                    selected,
                    rejected_reason: candidate.rejected_reason.as_deref(),
                    planned_tx_hash: None,
                    status,
                })
                .await?;
            if selected {
                selected_id = Some(candidate_id);
            }
        }
        Ok(selected_id)
    }

    async fn mark_candidate_status(
        &self,
        candidate_id: Option<&str>,
        status: &str,
        planned_tx_hash: Option<&str>,
    ) -> Result<(), AppError> {
        let Some(candidate_id) = candidate_id else {
            return Ok(());
        };
        self.db
            .update_planned_candidate_status(candidate_id, status, planned_tx_hash)
            .await
    }

    async fn reject_candidate_with_reason(
        &self,
        candidate_id: Option<&str>,
        planned_tx_hash: Option<&str>,
        status: &str,
        reason: &str,
        score: Option<&ProfitGuardScore>,
    ) -> Result<(), AppError> {
        let Some(candidate_id) = candidate_id else {
            return Ok(());
        };
        let quoted = score.map(|score| score.quoted_profit_wei.to_string());
        let gas = score.map(|score| score.gas_cost_wei.to_string());
        let cost = score.map(|score| score.execution_cost_wei.to_string());
        let shortfall = score.map(|score| score.shortfall_wei.to_string());
        self.db
            .reject_planned_candidate(
                candidate_id,
                status,
                planned_tx_hash,
                reason,
                quoted.as_deref(),
                gas.as_deref(),
                cost.as_deref(),
                shortfall.as_deref(),
            )
            .await
    }

    async fn persist_simulation_failure(
        &self,
        ledger: &SimulationLedgerContext<'_>,
        reason: &str,
        fail_index: Option<u64>,
        fail_to: Option<&str>,
        fail_selector: Option<&str>,
    ) -> Result<(), AppError> {
        self.db
            .save_simulation_failure(&SimulationFailureRecord {
                chain_id: self.chain_id,
                opportunity_id: ledger.opportunity_id,
                candidate_id: ledger.candidate_id,
                strategy: Some(ledger.strategy),
                planned_tx_hash: ledger.planned_tx_hash,
                source: ledger.source,
                reason,
                fail_index,
                fail_to,
                fail_selector,
            })
            .await?;
        self.mark_candidate_status(
            ledger.candidate_id,
            "simulation_failed",
            ledger.planned_tx_hash,
        )
        .await
    }

    async fn reject_simulated_candidate(
        &self,
        ledger: &SimulationLedgerContext<'_>,
        status: &str,
        reason: &str,
        score: Option<&ProfitGuardScore>,
    ) -> Result<(), AppError> {
        self.reject_candidate_with_reason(
            ledger.candidate_id,
            ledger.planned_tx_hash,
            status,
            reason,
            score,
        )
        .await
    }

    async fn release_unsubmitted_nonce_lease(&self, lease: &NonceLease) {
        if let Err(error) = self.release_nonces(lease).await {
            tracing::warn!(
                target: "bundle_state",
                error = %error,
                nonce_base = lease.base,
                nonce_count = lease.count,
                "Failed to release unused nonce lease"
            );
        }
    }

    async fn settlement_accounts(&self) -> Vec<Address> {
        let mut accounts = vec![self.signer.address()];
        if let Some(executor) = self.executor {
            accounts.push(executor);
            let contract = UnifiedHardenedExecutor::new(executor, self.http_provider.clone());
            match contract.profitReceiver().call().await {
                Ok(receiver) => accounts.push(receiver),
                Err(error) => tracing::warn!(
                    target: "settlement",
                    executor = %format!("{executor:#x}"),
                    error = %error,
                    "Could not read executor profit receiver for settlement snapshot"
                ),
            }
        }
        accounts.sort_unstable();
        accounts.dedup();
        accounts
    }

    async fn capture_settlement_snapshot(&self) -> Result<SettlementSnapshot, AppError> {
        SettlementSnapshot::capture(
            &self.http_provider,
            self.wrapped_native,
            self.settlement_accounts().await,
        )
        .await
    }

    async fn save_execution_attempt(
        &self,
        tx_hash: &str,
        estimate_id: &str,
        strategy_label: &str,
        submission_mode: &str,
        status: &str,
        nonce: Option<u64>,
    ) -> Result<(), AppError> {
        self.db
            .save_execution_attempt(&ExecutionAttemptRecord {
                tx_hash,
                estimate_id: Some(estimate_id),
                chain_id: self.chain_id,
                strategy: strategy_label,
                submission_mode,
                status,
                nonce,
                target_block: Some(self.current_head_or(0).saturating_add(1)),
            })
            .await?;
        Ok(())
    }

    async fn reconcile_receipt(
        &self,
        submitted_hash: B256,
        estimate_id: &str,
        strategy_label: &str,
        before: &SettlementSnapshot,
        reverted_message: &str,
        timeout_message: &str,
    ) -> Result<ReceiptObservation, AppError> {
        let observation = self
            .await_and_log_submitted_receipt(submitted_hash, reverted_message, timeout_message)
            .await?;
        let tx_hash = format!("{submitted_hash:#x}");
        let block_hash = observation.block_hash.map(|hash| format!("{hash:#x}"));
        let gas_used = observation.gas_used.map(|value| value.to_string());
        let effective_gas_price = observation
            .effective_gas_price
            .map(|value| value.to_string());
        let actual_gas_cost = match (observation.gas_used, observation.effective_gas_price) {
            (Some(gas), Some(price)) => Some(U256::from(gas).saturating_mul(U256::from(price))),
            _ => None,
        };
        let actual_gas_cost_string = actual_gas_cost.map(|value| value.to_string());
        let (status, error) = match observation.status {
            ReceiptStatus::ConfirmedSuccess => ("included", None),
            ReceiptStatus::ConfirmedRevert => ("reverted", Some(reverted_message)),
            ReceiptStatus::UnknownTimeout => ("dropped", Some(timeout_message)),
        };
        self.db
            .update_execution_attempt_outcome(
                &tx_hash,
                status,
                observation.block_number,
                block_hash.as_deref(),
                gas_used.as_deref(),
                effective_gas_price.as_deref(),
                actual_gas_cost_string.as_deref(),
                error,
            )
            .await?;

        if observation.status == ReceiptStatus::UnknownTimeout {
            self.safety_guard.report_failure();
            return Ok(observation);
        }

        let after = self.capture_settlement_snapshot().await?;
        let delta = before.delta(&after)?;
        let gas_cost = actual_gas_cost.unwrap_or(U256::ZERO);
        let realized_gross = delta
            .net_native_and_wrapped
            .saturating_add(u256_to_i256_saturating(gas_cost));
        let block_number = observation
            .block_number
            .ok_or_else(|| AppError::Strategy("Included receipt is missing block_number".into()))?;
        let block_hash = block_hash
            .ok_or_else(|| AppError::Strategy("Included receipt is missing block_hash".into()))?;
        let realized_gross_string = realized_gross.to_string();
        let realized_net_string = delta.net_native_and_wrapped.to_string();
        let actual_gas_string = gas_cost.to_string();
        let settlement_token = format!("{:#x}", self.wrapped_native);
        let mut account_labels = Vec::with_capacity(delta.accounts.len());
        let mut before_native = Vec::with_capacity(delta.accounts.len());
        let mut after_native = Vec::with_capacity(delta.accounts.len());
        let mut delta_native = Vec::with_capacity(delta.accounts.len());
        let mut before_wrapped = Vec::with_capacity(delta.accounts.len());
        let mut after_wrapped = Vec::with_capacity(delta.accounts.len());
        let mut delta_wrapped = Vec::with_capacity(delta.accounts.len());
        for account in &delta.accounts {
            account_labels.push(format!("{:#x}", account.account));
            before_native.push(account.native_before.to_string());
            after_native.push(account.native_after.to_string());
            delta_native.push(account.native_delta.to_string());
            before_wrapped.push(account.wrapped_before.to_string());
            after_wrapped.push(account.wrapped_after.to_string());
            delta_wrapped.push(account.wrapped_delta.to_string());
        }
        let native_asset = format!("{:#x}", Address::ZERO);
        let mut delta_rows = Vec::with_capacity(delta.accounts.len() * 2);
        for index in 0..delta.accounts.len() {
            delta_rows.push(SettlementDeltaRecord {
                tx_hash: &tx_hash,
                account: &account_labels[index],
                asset: &native_asset,
                decimals: 18,
                balance_before: &before_native[index],
                balance_after: &after_native[index],
                delta_raw: &delta_native[index],
                liquid: true,
            });
            delta_rows.push(SettlementDeltaRecord {
                tx_hash: &tx_hash,
                account: &account_labels[index],
                asset: &settlement_token,
                decimals: 18,
                balance_before: &before_wrapped[index],
                balance_after: &after_wrapped[index],
                delta_raw: &delta_wrapped[index],
                liquid: true,
            });
        }
        self.db
            .save_settlement(
                &SettlementRecord {
                    tx_hash: &tx_hash,
                    chain_id: self.chain_id,
                    strategy: strategy_label,
                    settlement_token: &settlement_token,
                    realized_gross_delta_wei: &realized_gross_string,
                    actual_gas_cost_wei: &actual_gas_string,
                    realized_net_delta_wei: &realized_net_string,
                    block_number,
                    block_hash: &block_hash,
                    confirmations: self.receipt_confirm_blocks.max(1),
                    finalized: true,
                    liquid: true,
                    reusable: observation.status == ReceiptStatus::ConfirmedSuccess,
                },
                &delta_rows,
            )
            .await?;
        self.portfolio.record_realized_settlement(
            self.chain_id,
            delta.net_native_and_wrapped,
            gas_cost,
        );
        self.safety_guard
            .report_settlement(gas_cost, delta.net_native_and_wrapped);
        if observation.status == ReceiptStatus::ConfirmedSuccess
            && delta.net_native_and_wrapped > I256::ZERO
        {
            self.safety_guard.report_success();
        } else {
            self.safety_guard.report_failure();
        }
        tracing::info!(
            target: "settlement",
            estimate_id,
            tx_hash,
            status,
            realized_net_wei = %delta.net_native_and_wrapped,
            actual_gas_cost_wei = %gas_cost,
            "Execution reconciled from canonical receipt and custody balance deltas"
        );
        Ok(observation)
    }

    fn tx_kind_call_address(kind: Option<&TxKind>) -> Option<Address> {
        kind.and_then(|k| match k {
            TxKind::Call(addr) => Some(*addr),
            TxKind::Create => None,
        })
    }

    async fn await_and_log_submitted_receipt(
        &self,
        submitted_hash: B256,
        reverted_message: &str,
        timeout_message: &str,
    ) -> Result<ReceiptObservation, AppError> {
        let observation = self.await_receipt_observation(&submitted_hash).await?;
        match observation.status {
            ReceiptStatus::ConfirmedSuccess => {}
            ReceiptStatus::ConfirmedRevert => {
                tracing::warn!(
                    target: "strategy",
                    tx_hash = %format!("{submitted_hash:#x}"),
                    "{reverted_message}"
                );
            }
            ReceiptStatus::UnknownTimeout => {
                if self.emergency_exit_on_unknown_receipt {
                    tracing::error!(
                        target: "strategy",
                        tx_hash = %format!("{submitted_hash:#x}"),
                        emergency_exit_enabled = true,
                        "{timeout_message}"
                    );
                } else {
                    tracing::warn!(
                        target: "strategy",
                        tx_hash = %format!("{submitted_hash:#x}"),
                        emergency_exit_enabled = false,
                        "{timeout_message}"
                    );
                }
            }
        }
        Ok(observation)
    }

    async fn save_strategy_transaction_record(
        &self,
        tx_hash: &str,
        from: Address,
        to: Option<Address>,
        value: U256,
        strategy_label: &'static str,
    ) -> Result<(), AppError> {
        let from_hex = format!("{from:#x}");
        let to_hex = to.map(|addr| format!("{addr:#x}"));
        let value_dec = value.to_string();
        self.db
            .save_transaction(
                tx_hash,
                self.chain_id,
                &from_hex,
                to_hex.as_deref(),
                &value_dec,
                Some(strategy_label),
            )
            .await?;
        Ok(())
    }

    fn sig_selector(signature: &str) -> [u8; 4] {
        let h = keccak256(signature.as_bytes());
        [h[0], h[1], h[2], h[3]]
    }

    fn liquidation_selectors() -> &'static [[u8; 4]] {
        static SELECTORS: std::sync::OnceLock<Vec<[u8; 4]>> = std::sync::OnceLock::new();
        SELECTORS.get_or_init(|| {
            vec![
                Self::sig_selector("liquidationCall(address,address,address,uint256,bool)"),
                Self::sig_selector("liquidateBorrow(address,uint256,address)"),
                Self::sig_selector("liquidateBorrow(address,address,uint256,bool)"),
                Self::sig_selector("absorb(address,address[])"),
                Self::sig_selector("absorb(address,address)"),
            ]
        })
    }

    fn is_liquidation_signal_tx(&self, tx: &Transaction, _to_addr: Address) -> bool {
        let Some(selector) = Self::selector(tx.input()) else {
            return false;
        };
        Self::liquidation_selectors().contains(&selector)
    }

    #[cfg(test)]
    pub(crate) fn liquidation_signal_from_input(input: &[u8]) -> bool {
        let Some(selector) = Self::selector(input) else {
            return false;
        };
        Self::liquidation_selectors().contains(&selector)
    }

    fn should_run_signal_scan(&self, liquidation: bool, now_unix: u64) -> bool {
        let cooldown = if liquidation {
            self.runtime.liquidation_scan_cooldown_secs
        } else {
            self.runtime.atomic_arb_scan_cooldown_secs
        };
        let counter = if liquidation {
            &self.last_liquidation_scan_unix
        } else {
            &self.last_atomic_arb_scan_unix
        };
        let last = counter.load(std::sync::atomic::Ordering::Relaxed);
        if now_unix < last.saturating_add(cooldown) {
            return false;
        }
        counter
            .compare_exchange(
                last,
                now_unix,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
    }

    async fn try_signal_driven_arb(
        &self,
        tx: &Transaction,
        to_addr: Address,
        received_at: std::time::Instant,
        reason: &str,
    ) -> Result<Option<String>, AppError> {
        if !self.runtime.strategy_atomic_arb_enabled {
            return Ok(None);
        }
        let liquidation_signal =
            self.runtime.strategy_liquidation_enabled && self.is_liquidation_signal_tx(tx, to_addr);
        let now_unix = crate::services::strategy::time_utils::current_unix();
        if !self.should_run_signal_scan(liquidation_signal, now_unix) {
            return Ok(None);
        }
        let Some(router) = self.exec_router_v2 else {
            return Ok(None);
        };

        let gas_hint = self.runtime.atomic_arb_gas_hint;
        let max_candidates = self.runtime.atomic_arb_max_candidates;
        let max_attempts = self.runtime.atomic_arb_max_attempts;
        let seed_floor = self.runtime.atomic_arb_seed_wei;

        let mut candidates = self
            .reserve_cache
            .top_v2_tokens_by_connectivity(max_candidates)
            .into_iter()
            .filter(|token| *token != self.wrapped_native)
            .collect::<Vec<_>>();

        if liquidation_signal {
            candidates.sort_by_key(|token| {
                self.token_manager
                    .info(self.chain_id, *token)
                    .map(|info| {
                        let symbol = info.symbol.to_ascii_uppercase();
                        if symbol.contains("USDC")
                            || symbol.contains("USDT")
                            || symbol.contains("DAI")
                            || symbol.contains("WBTC")
                            || symbol.contains("CBBTC")
                        {
                            0usize
                        } else {
                            1usize
                        }
                    })
                    .unwrap_or(2usize)
            });
        }

        if candidates.is_empty() {
            return Ok(None);
        }

        let (gas_fees, real_balance) = self.per_block_inputs().await?;
        let gas_reserve = U256::from(gas_hint.max(210_000))
            .saturating_mul(U256::from(3u64))
            .saturating_mul(U256::from(gas_fees.max_fee_per_gas));
        let spendable = StrategyExecutor::spendable_own_capital(
            StrategyExecutor::planning_balance_for_capital(real_balance),
            gas_reserve,
        );
        if spendable.is_zero() {
            return Ok(None);
        }

        for token in candidates.into_iter().take(max_attempts) {
            let dynamic_amount_in = if let Some(res) = self
                .reserve_cache
                .reserves_for_pair(self.wrapped_native, token)
            {
                let native_reserve = if res.token0 == self.wrapped_native {
                    res.reserve0
                } else {
                    res.reserve1
                };
                let max_bps = U256::from(self.max_price_impact_bps());
                let max_allowed = if max_bps < U256::from(10_000u64) {
                    max_bps.saturating_mul(native_reserve) / (U256::from(10_000u64) - max_bps)
                } else {
                    native_reserve / U256::from(20u64)
                };
                let pool_chunk = native_reserve / U256::from(20u64);
                let target = pool_chunk.min(max_allowed);
                if target.is_zero() {
                    seed_floor.max(U256::from(1u64))
                } else {
                    target.max(seed_floor)
                }
            } else {
                seed_floor.max(U256::from(1u64))
            };

            let Some(dynamic_amount_in) =
                StrategyExecutor::cap_signal_arb_size(dynamic_amount_in, spendable, seed_floor)
            else {
                continue;
            };
            if let Some(quoted_out) = self
                .reserve_cache
                .quote_v2_path(&[self.wrapped_native, token], dynamic_amount_in)
                && let Some(round_trip) = self
                    .reserve_cache
                    .quote_v2_path(&[token, self.wrapped_native], quoted_out)
                && !StrategyExecutor::quoted_edge_clears_cost(
                    round_trip,
                    dynamic_amount_in,
                    gas_reserve,
                )
            {
                continue;
            }

            let min_out = if let Some(quoted_out) = self
                .reserve_cache
                .quote_v2_path(&[self.wrapped_native, token], dynamic_amount_in)
            {
                quoted_out.saturating_mul(U256::from(9950u64)) / U256::from(10000u64)
            } else {
                U256::from(1u64)
            };

            let observed = ObservedSwap {
                router,
                path: vec![self.wrapped_native, token],
                v3_fees: Vec::new(),
                v3_path: None,
                v4_path: Vec::new(),
                amount_in: dynamic_amount_in,
                min_out,
                recipient: self.signer.address(),
                router_kind: RouterKind::V2Like,
            };
            let Some(parts) = self
                .build_components(
                    &observed,
                    SwapDirection::Other,
                    token,
                    gas_hint,
                    U256::ZERO,
                    (None, None),
                    &format!("{:#x}", tx.tx_hash()),
                    "signal_arb",
                )
                .await?
            else {
                continue;
            };

            let mut approvals = parts.approvals;
            if parts.executor_request.is_some() {
                approvals.clear();
            }
            let needed_nonces =
                1u64 + approvals.len() as u64 + parts.backrun.leading_requests.len() as u64;
            let lease = self.lease_nonces(needed_nonces).await?;
            let mut front_run = None;
            let mut backrun = parts.backrun;
            let mut executor_request = parts.executor_request;
            let main_request = match Self::apply_nonce_plan_with_backrun(
                &lease,
                &mut front_run,
                approvals.as_mut_slice(),
                &mut backrun,
                &mut executor_request,
            ) {
                Ok(request) => request,
                Err(error) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Err(error);
                }
            };

            let mut bundle_requests = Vec::new();
            for approval in &approvals {
                bundle_requests.push(approval.request.clone());
            }
            bundle_requests.extend(backrun.leading_requests.iter().cloned());
            bundle_requests.push(main_request.clone());

            let overrides = StateOverridesBuilder::default()
                .with_balance(self.signer.address(), parts.sim_balance)
                .with_nonce(self.signer.address(), lease.base);
            let strategy_label = if liquidation_signal {
                "strategy_liquidation"
            } else {
                "strategy_atomic_arb"
            };
            let planned_hash = format!("{:#x}", backrun.hash);
            let profit = match self
                .simulate_and_score(
                    bundle_requests,
                    overrides,
                    &backrun,
                    parts.attack_value_eth,
                    parts.bribe_wei,
                    parts.wallet_balance,
                    gas_hint,
                    &parts.gas_fees,
                    observed.router,
                    &SimulationLedgerContext {
                        opportunity_id: Some(&parts.opportunity_id),
                        candidate_id: parts.candidate_id.as_deref(),
                        strategy: strategy_label,
                        source: &parts.source,
                        planned_tx_hash: Some(&planned_hash),
                    },
                )
                .await
            {
                Ok(Some(profit)) => profit,
                Ok(None) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    continue;
                }
                Err(error) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Err(error);
                }
            };

            if backrun.expected_out_token != self.wrapped_native {
                self.log_skip(
                    SkipReason::ProfitOrGasGuard,
                    "live settlement currently requires native/WETH output",
                );
                self.reject_candidate_with_reason(
                    parts.candidate_id.as_deref(),
                    Some(&planned_hash),
                    "rejected",
                    "live settlement currently requires native/WETH output",
                    Some(&ProfitGuardScore::from_outcome(&profit)),
                )
                .await?;
                self.release_unsubmitted_nonce_lease(&lease).await;
                continue;
            }
            let opportunity_id = format!("{:#x}", tx.tx_hash());
            let estimate_id = format!(
                "{}:{}:{}:{:#x}",
                self.chain_id, strategy_label, opportunity_id, token
            );
            if let Err(error) = self
                .persist_execution_estimate(
                    &estimate_id,
                    Some(&opportunity_id),
                    Some(&planned_hash),
                    strategy_label,
                    backrun.expected_out_token,
                    &profit,
                )
                .await
            {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }

            if self.dry_run {
                let shadow_hash = format!("shadow:{estimate_id}");
                if let Err(error) = self
                    .save_execution_attempt(
                        &shadow_hash,
                        &estimate_id,
                        strategy_label,
                        "shadow",
                        "shadow",
                        main_request.nonce,
                    )
                    .await
                {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Err(error);
                }
                tracing::info!(
                    target: "strategy_dry_run",
                    strategy = strategy_label,
                    estimate_id,
                    token = %format!("{token:#x}"),
                    estimated_net_profit_wei = %profit.net_profit_wei,
                    "Shadow opportunity recorded; no bundle submitted"
                );
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(Some(shadow_hash));
            }

            let settlement_before = match self.capture_settlement_snapshot().await {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Err(error);
                }
            };

            let plan = BundlePlan {
                front_run: None,
                approvals: approvals.iter().map(|a| a.request.clone()).collect(),
                follow_ups: backrun.leading_requests.clone(),
                main: main_request.clone(),
                victims: Vec::new(),
            };
            let touched_pools = self.reserve_cache.pairs_for_v2_path(&observed.path);
            let plan_hashes = match self.merge_and_send_bundle(plan, touched_pools, lease).await {
                Ok(Some(hashes)) => hashes,
                Ok(None) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    continue;
                }
                Err(error) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Err(error);
                }
            };
            let submitted_hash = plan_hashes.main;

            self.save_strategy_transaction_record(
                &format!("{submitted_hash:#x}"),
                self.signer.address(),
                Self::tx_kind_call_address(main_request.to.as_ref()),
                main_request.value.unwrap_or(U256::ZERO),
                strategy_label,
            )
            .await?;
            self.save_execution_attempt(
                &format!("{submitted_hash:#x}"),
                &estimate_id,
                strategy_label,
                "private_bundle",
                "submitted",
                main_request.nonce,
            )
            .await?;
            let _ = self
                .reconcile_receipt(
                    submitted_hash,
                    &estimate_id,
                    strategy_label,
                    &settlement_before,
                    "signal-driven receipt reverted",
                    "signal-driven receipt unknown timeout",
                )
                .await?;

            tracing::info!(
                target: "strategy",
                strategy = if liquidation_signal { "liquidation" } else { "atomic_arb" },
                trigger = reason,
                tx_hash = %format!("{submitted_hash:#x}"),
                token = %format!("{token:#x}"),
                net_profit_eth = profit.net_profit_eth_f64,
                elapsed_ms = received_at.elapsed().as_millis() as u64,
                "Signal-driven strategy submitted"
            );
            return Ok(Some(format!("{submitted_hash:#x}")));
        }

        Ok(None)
    }

    pub(in crate::services::strategy) async fn try_jit_liquidity(
        &self,
        observed: &ObservedSwap,
        victim: &Transaction,
        received_at: std::time::Instant,
    ) -> Result<Option<String>, AppError> {
        if observed.router_kind != RouterKind::V3Like || observed.path.len() < 2 {
            return Ok(None);
        }
        let Some(executor) = self.executor else {
            tracing::debug!(
                target: "strategy",
                "Skipping JIT concentrated liquidity because no executor is configured"
            );
            return Ok(None);
        };
        if !self.executor_supports_open_bundle(executor).await {
            tracing::debug!(
                target: "strategy",
                executor = %format!("{executor:#x}"),
                reason = StrategyExecutor::jit_liquidity_missing_executor_capability(),
                "Skipping JIT concentrated liquidity"
            );
            return Ok(None);
        }

        let (gas_fees, wallet_balance) = match self.per_block_inputs().await {
            Ok(inputs) => inputs,
            Err(error) => {
                tracing::debug!(
                    target: "strategy",
                    error = %error,
                    "Skipping JIT because capital inputs are unavailable"
                );
                return Ok(None);
            }
        };
        let lease = match self.lease_nonces(2).await {
            Ok(lease) => lease,
            Err(error) => {
                tracing::debug!(
                    target: "strategy",
                    error = %error,
                    "Skipping JIT because nonces are unavailable"
                );
                return Ok(None);
            }
        };
        let plan = match self
            .build_jit_plan(
                observed,
                wallet_balance,
                &gas_fees,
                victim.gas_limit(),
                lease.base,
            )
            .await
        {
            Ok(Some(plan)) => plan,
            Ok(None) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                tracing::debug!(
                    target: "strategy",
                    error = %error,
                    "Skipping JIT plan build"
                );
                return Ok(None);
            }
        };

        let victim_request = victim.clone().into_request();
        let open_outcomes = match self
            .simulator
            .simulate_bundle_requests(
                &[plan.open.clone(), victim_request.clone()],
                Some(
                    StateOverridesBuilder::default()
                        .with_balance(self.signer.address(), wallet_balance)
                        .with_nonce(self.signer.address(), lease.base)
                        .build(),
                ),
            )
            .await
        {
            Ok(outcomes) => outcomes,
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                tracing::debug!(
                    target: "strategy",
                    error = %error,
                    "Skipping JIT because open simulation failed"
                );
                return Ok(None);
            }
        };
        if open_outcomes.iter().any(|outcome| !outcome.success) {
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(None);
        }

        let other_balance = self
            .jit_other_token_balance(plan.other_token, executor)
            .await;
        let close = match self
            .finish_jit_close_request(
                &plan,
                &gas_fees,
                lease.base.saturating_add(1),
                other_balance,
            )
            .await
        {
            Ok(Some(close)) => close,
            Ok(None) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };
        let close_outcomes = match self
            .simulator
            .simulate_bundle_requests(
                &[plan.open.clone(), victim_request, close.clone()],
                Some(
                    StateOverridesBuilder::default()
                        .with_balance(self.signer.address(), wallet_balance)
                        .with_nonce(self.signer.address(), lease.base)
                        .build(),
                ),
            )
            .await
        {
            Ok(outcomes) => outcomes,
            Err(_) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
        };
        if close_outcomes.len() != 3 || close_outcomes.iter().any(|outcome| !outcome.success) {
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(None);
        }
        let gas_used: u64 = close_outcomes.iter().map(|outcome| outcome.gas_used).sum();
        let gas_cost = U256::from(gas_used).saturating_mul(U256::from(gas_fees.max_fee_per_gas));
        if !crate::services::strategy::planning::jit::jit_fee_clears_cost(
            plan.estimated_fee_wei,
            gas_cost,
        ) {
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(None);
        }

        let opportunity_id = format!("{:#x}", victim.tx_hash());
        let estimate_id = format!("{}:jit:{opportunity_id}", self.chain_id);
        if self.dry_run {
            let shadow_hash = format!("shadow:{estimate_id}");
            self.save_execution_attempt(
                &shadow_hash,
                &estimate_id,
                "jit",
                "shadow",
                "shadow",
                plan.open.nonce,
            )
            .await?;
            tracing::info!(
                target: "strategy_dry_run",
                tx_hash = %opportunity_id,
                capital = %plan.capital,
                estimated_fee = %plan.estimated_fee_wei,
                elapsed_ms = received_at.elapsed().as_millis() as u64,
                "Dry-run only: simulated JIT open and close (not sent)"
            );
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(Some(shadow_hash));
        }

        let plan_bundle = BundlePlan {
            front_run: Some(plan.open.clone()),
            approvals: Vec::new(),
            follow_ups: Vec::new(),
            main: close,
            victims: vec![victim.inner.encoded_2718()],
        };
        let sent = match self
            .merge_and_send_bundle(plan_bundle, Vec::new(), lease)
            .await
        {
            Ok(Some(hashes)) => hashes,
            Ok(None) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };
        Ok(Some(format!("{:#x}", sent.main)))
    }

    pub(in crate::services::strategy) fn is_unguarded_competitor_swap(
        &self,
        observed: &ObservedSwap,
    ) -> bool {
        if observed.min_out.is_zero() || observed.min_out <= U256::from(1u64) {
            return true;
        }
        if observed.router_kind == RouterKind::V2Like
            && observed.path.len() >= 2
            && self
                .reserve_cache
                .reserves_for_pair(observed.path[0], observed.path[1])
                .is_some()
            && let Some(expected_out) = self
                .reserve_cache
                .quote_v2_path(&observed.path, observed.amount_in)
            && !expected_out.is_zero()
            && observed.min_out
                < expected_out.saturating_mul(U256::from(9000u64)) / U256::from(10000u64)
        {
            return true;
        }
        false
    }

    async fn try_bait_open_bundle(
        &self,
        tx: &Transaction,
        observed: &ObservedSwap,
        received_at: std::time::Instant,
    ) -> Result<Option<String>, AppError> {
        let Some(executor) = self.executor else {
            return Ok(None);
        };
        if !self.executor_supports_open_bundle(executor).await {
            return Ok(None);
        }
        if observed.path.first().copied() != Some(self.wrapped_native) || observed.path.len() < 2 {
            return Ok(None);
        }
        let (gas_fees, wallet_balance) = match self.per_block_inputs().await {
            Ok(inputs) => inputs,
            Err(_) => return Ok(None),
        };
        let spendable = StrategyExecutor::front_run_spendable_capital(
            wallet_balance,
            tx.gas_limit(),
            gas_fees.max_fee_per_gas,
        );
        if spendable.is_zero() {
            return Ok(None);
        }
        let bait_size = spendable / U256::from(4u64);
        if bait_size.is_zero() {
            return Ok(None);
        }
        let lease = match self.lease_nonces(2).await {
            Ok(lease) => lease,
            Err(_) => return Ok(None),
        };
        let Some(front) = self
            .build_front_run_tx(
                observed,
                &gas_fees,
                wallet_balance,
                tx.gas_limit(),
                lease.base,
            )
            .await
            .ok()
            .flatten()
        else {
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(None);
        };
        let bait_open = if front.to == executor {
            front.request.clone()
        } else {
            match self
                .wrap_signer_swap_as_open_bundle(&front, executor, &gas_fees, lease.base)
                .await
            {
                Ok(request) => request,
                Err(_) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Ok(None);
                }
            }
        };
        let backrun = match self
            .build_backrun_tx(
                observed,
                &gas_fees,
                wallet_balance,
                tx.gas_limit(),
                Some(front.expected_tokens),
                false,
                lease.base.saturating_add(1),
            )
            .await
        {
            Ok(backrun) => backrun,
            Err(_) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
        };
        let bundle = vec![
            bait_open.clone(),
            tx.clone().into_request(),
            backrun.request.clone(),
        ];
        let outcomes = match self
            .simulator
            .simulate_bundle_requests(
                &bundle,
                Some(
                    StateOverridesBuilder::default()
                        .with_balance(self.signer.address(), wallet_balance)
                        .with_nonce(self.signer.address(), lease.base)
                        .build(),
                ),
            )
            .await
        {
            Ok(outcomes) => outcomes,
            Err(_) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
        };
        if outcomes.len() != 3 || outcomes.iter().any(|outcome| !outcome.success) {
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(None);
        }
        let _ = bait_size;
        let opportunity_id = format!("{:#x}", tx.tx_hash());
        let estimate_id = format!("{}:bait:{opportunity_id}", self.chain_id);
        if self.dry_run {
            let shadow_hash = format!("shadow:{estimate_id}");
            self.save_execution_attempt(
                &shadow_hash,
                &estimate_id,
                "bait",
                "shadow",
                "shadow",
                bait_open.nonce,
            )
            .await?;
            tracing::info!(
                target: "strategy_dry_run",
                tx_hash = %opportunity_id,
                elapsed_ms = received_at.elapsed().as_millis() as u64,
                "Dry-run only: simulated bait open bundle and trap close (not sent)"
            );
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(Some(shadow_hash));
        }
        let plan = BundlePlan {
            front_run: Some(bait_open),
            approvals: Vec::new(),
            follow_ups: Vec::new(),
            main: backrun.request,
            victims: vec![tx.inner.encoded_2718()],
        };
        let sent = match self.merge_and_send_bundle(plan, Vec::new(), lease).await {
            Ok(Some(hashes)) => hashes,
            Ok(None) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };
        Ok(Some(format!("{:#x}", sent.main)))
    }

    async fn wrap_signer_swap_as_open_bundle(
        &self,
        front: &FrontRunTx,
        executor: Address,
        gas_fees: &GasFees,
        nonce: u64,
    ) -> Result<TransactionRequest, AppError> {
        let input = front.request.input.input().cloned().unwrap_or_default();
        let open_call = UnifiedHardenedExecutor::executeOpenBundleCall {
            targets: vec![front.to],
            payloads: vec![input],
            values: vec![front.value],
        };
        let (_raw, request, _) = self
            .sign_swap_request(
                executor,
                front.request.gas.unwrap_or(450_000),
                front.value,
                gas_fees.max_fee_per_gas,
                gas_fees.max_priority_fee_per_gas,
                nonce,
                open_call.abi_encode(),
                alloy::eips::eip2930::AccessList::default(),
            )
            .await?;
        Ok(request)
    }

    pub(in crate::services::strategy) async fn try_bot_trapping_bait_arb(
        &self,
        tx: &Transaction,
        observed: &ObservedSwap,
        direction: SwapDirection,
        target_token: Address,
        received_at: std::time::Instant,
    ) -> Result<Option<String>, AppError> {
        if !bot_trapping_should_plan(self.sandwich_attacks_enabled) {
            return Ok(None);
        }
        tracing::debug!(
            target: "strategy",
            tx_hash = %format!("{:#x}", tx.tx_hash()),
            router = %format!("{:#x}", observed.router),
            min_out = %observed.min_out,
            "Evaluating unguarded competitor swap for a sized trap"
        );

        if let Some(submitted) = self.try_bait_open_bundle(tx, observed, received_at).await? {
            return Ok(Some(submitted));
        }

        let parts = match self
            .build_components(
                observed,
                direction,
                target_token,
                tx.gas_limit(),
                tx.value(),
                (None, None),
                &format!("{:#x}", tx.tx_hash()),
                "bot_trap",
            )
            .await
        {
            Ok(Some(parts)) => parts,
            Ok(None) => return Ok(None),
            Err(error) => {
                tracing::debug!(
                    target: "strategy",
                    error = %error,
                    "Trap planning skipped"
                );
                return Ok(None);
            }
        };

        let mut front_run = parts.front_run;
        let mut approvals = parts.approvals;
        let mut backrun = parts.backrun;
        let mut executor_request = parts.executor_request;
        if executor_request.is_some() {
            approvals.clear();
        }
        let needed_nonces = 1u64
            + front_run.is_some() as u64
            + approvals.len() as u64
            + backrun.leading_requests.len() as u64;
        let lease = match self.lease_nonces(needed_nonces).await {
            Ok(lease) => lease,
            Err(_) => return Ok(None),
        };
        let main_request = match Self::apply_nonce_plan_with_backrun(
            &lease,
            &mut front_run,
            approvals.as_mut_slice(),
            &mut backrun,
            &mut executor_request,
        ) {
            Ok(request) => request,
            Err(_) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
        };

        let mut bundle_requests: Vec<TransactionRequest> = Vec::new();
        for approval in &approvals {
            bundle_requests.push(approval.request.clone());
        }
        if let Some(front) = &front_run {
            bundle_requests.push(front.request.clone());
        }
        bundle_requests.push(tx.clone().into_request());
        bundle_requests.extend(backrun.leading_requests.iter().cloned());
        bundle_requests.push(main_request.clone());

        let overrides = StateOverridesBuilder::default()
            .with_balance(self.signer.address(), parts.sim_balance)
            .with_nonce(self.signer.address(), lease.base);
        let planned_hash = format!("{:#x}", backrun.hash);
        let profit = match self
            .simulate_and_score(
                bundle_requests,
                overrides,
                &backrun,
                parts.attack_value_eth,
                parts.bribe_wei,
                parts.wallet_balance,
                tx.gas_limit(),
                &parts.gas_fees,
                observed.router,
                &SimulationLedgerContext {
                    opportunity_id: Some(&parts.opportunity_id),
                    candidate_id: parts.candidate_id.as_deref(),
                    strategy: "bot_trap",
                    source: "bot_trap",
                    planned_tx_hash: Some(&planned_hash),
                },
            )
            .await
        {
            Ok(Some(profit)) => profit,
            Ok(None) | Err(_) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
        };

        let opportunity_id = format!("{:#x}", tx.tx_hash());
        let estimate_id = format!("{}:bot_trap:{opportunity_id}", self.chain_id);
        if self.dry_run {
            let shadow_hash = format!("shadow:{estimate_id}");
            self.save_execution_attempt(
                &shadow_hash,
                &estimate_id,
                "bot_trap",
                "shadow",
                "shadow",
                main_request.nonce,
            )
            .await?;
            tracing::info!(
                target: "strategy_dry_run",
                tx_hash = %opportunity_id,
                net_profit_eth = profit.net_profit_eth_f64,
                elapsed_ms = received_at.elapsed().as_millis() as u64,
                "Dry-run only: simulated unguarded-swap trap (not sent)"
            );
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(Some(shadow_hash));
        }

        let plan = BundlePlan {
            front_run: front_run.as_ref().map(|front| front.request.clone()),
            approvals: approvals
                .iter()
                .map(|approval| approval.request.clone())
                .collect(),
            follow_ups: backrun.leading_requests.clone(),
            main: main_request,
            victims: vec![tx.inner.encoded_2718()],
        };
        let sent = match self.merge_and_send_bundle(plan, Vec::new(), lease).await {
            Ok(Some(hashes)) => hashes,
            Ok(None) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };
        Ok(Some(format!("{:#x}", sent.main)))
    }

    fn simulation_failure_is_router_attributable(
        detail: &str,
        failed_to: Option<Address>,
        router: Address,
    ) -> bool {
        let lower = detail.to_ascii_lowercase();
        // Exclude systemic / infra failures that are not router quality signals.
        const NON_ROUTER_MARKERS: &[&str] = &[
            "victim_deadline_passed",
            "nonce too low",
            "nonce too high",
            "already known",
            "insufficient funds",
            "underpriced",
            "max fee per gas less than block base fee",
            "intrinsic gas too low",
            "timeout",
            "connection failed",
            "header not found",
            "aavecallbacknotreceived",
            "balancercallbacknotreceived",
            "insufficientfundsforrepayment",
            "approvalfailed",
            "bribefailed",
            "tokentransferfailed",
            "lengthmismatch",
        ];
        if NON_ROUTER_MARKERS.iter().any(|m| lower.contains(m)) {
            return false;
        }

        let target_is_router = failed_to.map(|addr| addr == router).unwrap_or(false);
        if target_is_router {
            return true;
        }
        // If we know the failure target and it is not the router, do not count this
        // against router quality. Heuristics are only for unknown failure targets.
        if failed_to.is_some() {
            return false;
        }
        let looks_router_revert = [
            "revert",
            "execution reverted",
            "insufficient output amount",
            "too little received",
            "uniswapv2",
            "uniswapv3",
            "panic code",
            "transfer_failed",
            "transfer failed",
        ]
        .iter()
        .any(|m| lower.contains(m));

        target_is_router || looks_router_revert
    }

    fn required_wallet_upfront_wei(
        uses_flashloan: bool,
        principal_wei: U256,
        bribe_wei: U256,
        gas_cost_wei: U256,
    ) -> U256 {
        let value_and_bribe = if uses_flashloan {
            bribe_wei
        } else {
            principal_wei.saturating_add(bribe_wei)
        };
        value_and_bribe.saturating_add(gas_cost_wei)
    }

    fn wallet_principal_wei(
        backrun_value_wei: U256,
        bribe_wei: U256,
        front_run_value_wei: U256,
    ) -> U256 {
        // Executor bundle value contains both trade capital and the bribe. Remove
        // the bribe here because it is accounted as a direct cost below.
        backrun_value_wei
            .saturating_sub(bribe_wei)
            .saturating_add(front_run_value_wei)
    }

    fn economic_principal_wei(wallet_principal_wei: U256, flashloan_principal_wei: U256) -> U256 {
        wallet_principal_wei.saturating_add(flashloan_principal_wei)
    }

    fn direct_execution_cost_wei(
        gas_cost_wei: U256,
        bribe_wei: U256,
        flashloan_premium_wei: U256,
    ) -> U256 {
        gas_cost_wei
            .saturating_add(bribe_wei)
            .saturating_add(flashloan_premium_wei)
    }

    fn signer_paid_simulated_gas(
        bundle_requests: &[TransactionRequest],
        bundle_sims: &[crate::services::strategy::simulation::SimulationOutcome],
        signer: Address,
    ) -> u64 {
        bundle_requests
            .iter()
            .zip(bundle_sims)
            .filter(|(request, _)| request.from == Some(signer))
            .fold(0u64, |total, (_, simulation)| {
                total.saturating_add(simulation.gas_used)
            })
    }

    fn signer_gas_limit_fallback(
        bundle_requests: &[TransactionRequest],
        signer: Address,
        shared_gas_limit_hint: u64,
    ) -> u64 {
        let mut explicit_total = 0u64;
        let mut has_missing_limit = false;
        for request in bundle_requests
            .iter()
            .filter(|request| request.from == Some(signer))
        {
            match request.gas {
                Some(gas) => explicit_total = explicit_total.saturating_add(gas),
                None => has_missing_limit = true,
            }
        }
        explicit_total.saturating_add(if has_missing_limit {
            shared_gas_limit_hint
        } else {
            0
        })
    }

    fn tx_max_upfront_wei(
        req: &TransactionRequest,
        fallback_max_fee_per_gas: u128,
        fallback_gas_limit: u64,
    ) -> U256 {
        let gas_limit = req.gas.unwrap_or(fallback_gas_limit.max(120_000));
        let max_fee_per_gas = req.max_fee_per_gas.unwrap_or(fallback_max_fee_per_gas);
        let value = req.value.unwrap_or(U256::ZERO);
        U256::from(gas_limit)
            .saturating_mul(U256::from(max_fee_per_gas))
            .saturating_add(value)
    }

    fn signer_bundle_max_upfront_wei(
        bundle_requests: &[TransactionRequest],
        signer: Address,
        fallback_max_fee_per_gas: u128,
        fallback_gas_limit: u64,
    ) -> U256 {
        bundle_requests
            .iter()
            .filter(|req| req.from == Some(signer))
            .fold(U256::ZERO, |acc, req| {
                acc.saturating_add(Self::tx_max_upfront_wei(
                    req,
                    fallback_max_fee_per_gas,
                    fallback_gas_limit,
                ))
            })
    }

    fn signer_bundle_prefund_credit_wei(
        bundle_requests: &[TransactionRequest],
        signer: Address,
    ) -> U256 {
        bundle_requests
            .iter()
            // Only credit transfers that land before the signer starts spending.
            .take_while(|req| req.from != Some(signer))
            .fold(U256::ZERO, |acc, req| {
                let Some(from) = req.from else {
                    return acc;
                };
                if from == signer {
                    return acc;
                }
                let to_signer =
                    matches!(req.to.as_ref(), Some(TxKind::Call(addr)) if *addr == signer);
                if !to_signer {
                    return acc;
                }
                let value = req.value.unwrap_or(U256::ZERO);
                if value.is_zero() {
                    return acc;
                }
                acc.saturating_add(value)
            })
    }

    fn adaptive_min_bundle_gas_estimate(
        &self,
        observed_swap: &ObservedSwap,
        gas_limit_hint: u64,
        allow_front_run: bool,
        has_wrapped: bool,
    ) -> u64 {
        // Start from both external hint and local rolling probe stats.
        let mut estimate = gas_limit_hint.max(self.probe_gas_limit(observed_swap.router));
        let router_floor = match observed_swap.router_kind {
            RouterKind::V2Like => 130_000u64,
            RouterKind::V3Like => 150_000u64,
            RouterKind::V4Like => 210_000u64,
        };
        estimate = estimate.max(router_floor);
        if allow_front_run {
            estimate = estimate.saturating_add(60_000);
        }
        if has_wrapped && self.flashloan_enabled && self.has_usable_flashloan_provider() {
            estimate = estimate.saturating_add(45_000);
        }
        let with_headroom = estimate
            .saturating_mul(105)
            .checked_div(100)
            .unwrap_or(estimate);
        with_headroom.clamp(120_000, 500_000)
    }

    fn adaptive_min_bundle_gas_from_plan(
        &self,
        baseline_gas: u64,
        gas_limit_hint: u64,
        approvals: &[ApproveTx],
        front_run: &Option<FrontRunTx>,
        backrun: &BackrunTx,
        executor_request: &Option<TransactionRequest>,
    ) -> u64 {
        let mut planned = 0u64;

        for approval in approvals {
            let gas = approval.request.gas.unwrap_or(70_000).clamp(40_000, 90_000);
            planned = planned.saturating_add(gas);
        }

        if let Some(front) = front_run.as_ref() {
            let gas = front
                .request
                .gas
                .unwrap_or(gas_limit_hint)
                .clamp(70_000, 280_000);
            planned = planned.saturating_add(gas);
        }

        for leading in &backrun.leading_requests {
            let gas = leading.gas.unwrap_or(180_000).clamp(70_000, 280_000);
            planned = planned.saturating_add(gas);
        }

        let main_req = executor_request.as_ref().unwrap_or(&backrun.request);
        let main_default = gas_limit_hint.max(self.probe_gas_limit(backrun.to));
        let main_gas = main_req.gas.unwrap_or(main_default).clamp(100_000, 500_000);
        planned = planned.saturating_add(main_gas);

        if backrun.uses_flashloan
            // Flashloan requests produced by planner already include provider overhead
            // inside the request gas limit. Avoid double-counting that overhead here.
            && main_req.gas.is_none()
        {
            planned = planned.saturating_add(backrun.flashloan_overhead_gas.max(50_000));
        }

        let with_headroom = planned
            .saturating_mul(105)
            .checked_div(100)
            .unwrap_or(planned);
        let gas_cap = if backrun.leading_requests.is_empty() {
            650_000
        } else {
            1_200_000
        };
        with_headroom.max(baseline_gas).clamp(120_000, gas_cap)
    }

    pub async fn process_work(self: std::sync::Arc<Self>, work: StrategyWork) {
        if let Err(e) = self.handle_work(work).await {
            if e.is_circuit_breaker() {
                tracing::debug!(target: "strategy", error=%e, "Strategy task skipped due to active circuit breaker");
            } else {
                tracing::error!(target: "strategy", error=%e, "Strategy task failed");
            }
        }
    }

    async fn handle_work(&self, work: StrategyWork) -> Result<(), AppError> {
        self.safety_guard.check()?;

        let outcome = match work {
            StrategyWork::Mempool { tx, received_at } => {
                let from = tx.from();
                let res = self.evaluate_mempool_tx(&tx, received_at).await;
                (res, Some(from), Some(tx.tx_hash()))
            }
            StrategyWork::MevShareHint { hint, received_at } => {
                let res = self.evaluate_mev_share_hint(&hint, received_at).await;
                (res, hint.from, Some(hint.tx_hash))
            }
        };

        match outcome {
            (Ok(Some(tx_hash)), from, _) => {
                if work_outcome_is_submission(&tx_hash) {
                    tracing::info!(
                        target: "strategy",
                        from = ?from,
                        tx_hash = %tx_hash,
                        "Bundle submitted"
                    );
                    self.stats
                        .submitted
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                } else {
                    tracing::info!(
                        target: "strategy",
                        from = ?from,
                        tx_hash = %tx_hash,
                        "Shadow opportunity recorded"
                    );
                }
            }
            (Ok(None), from, tx_hash) => {
                let skipped = self
                    .stats
                    .skipped
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                if skipped.is_multiple_of(self.skip_log_every) {
                    tracing::debug!(
                        target: "strategy",
                        from=?from,
                        tx_hash=?tx_hash,
                        skipped,
                        "Skipped item (sampled)"
                    );
                } else {
                    tracing::trace!(
                        target: "strategy",
                        from=?from,
                        tx_hash=?tx_hash,
                        "Skipped item"
                    );
                }
            }
            (Err(e), _, _) => {
                let nonce_gap = Self::is_nonce_gap_error(&e);
                if nonce_gap {
                    tracing::warn!(
                        target: "strategy",
                        error=%e,
                        "Nonce gap detected; suppressing safety guard trip"
                    );
                    // A nonce resync issue is neutral. Only a confirmed profitable
                    // settlement may clear the consecutive-failure counter.
                } else {
                    self.safety_guard.report_failure();
                    self.stats
                        .failed
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tracing::error!(target: "strategy", error=%e, "Strategy failed");
                }
            }
        }

        let processed = self
            .stats
            .processed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        if processed.is_multiple_of(500) {
            tracing::info!(
                target: "strategy",
                chain_id = self.chain_id,
                processed,
                "Monitoring chain"
            );
        }

        if processed.is_multiple_of(5000) {
            let submitted = self
                .stats
                .submitted
                .load(std::sync::atomic::Ordering::Relaxed);
            let skipped = self
                .stats
                .skipped
                .load(std::sync::atomic::Ordering::Relaxed);
            let failed = self.stats.failed.load(std::sync::atomic::Ordering::Relaxed);

            let skip_unknown_router = self
                .stats
                .skip_unknown_router
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_decode = self
                .stats
                .skip_decode_failed
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_missing_wrapped = self
                .stats
                .skip_missing_wrapped
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_non_wrapped_balance = self
                .stats
                .skip_non_wrapped_balance
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_gas_cap = self
                .stats
                .skip_gas_cap
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_sim_failed = self
                .stats
                .skip_sim_failed
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_profit_guard = self
                .stats
                .skip_profit_guard
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_unsupported_router = self
                .stats
                .skip_unsupported_router
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_token_call = self
                .stats
                .skip_token_call
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_toxic_token = self
                .stats
                .skip_toxic_token
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_insufficient_balance = self
                .stats
                .skip_insufficient_balance
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_router_revert_rate = self
                .stats
                .skip_router_revert_rate
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_liquidity_depth = self
                .stats
                .skip_liquidity_depth
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_sandwich_risk = self
                .stats
                .skip_sandwich_risk
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_front_run_build_failed = self
                .stats
                .skip_front_run_build_failed
                .load(std::sync::atomic::Ordering::Relaxed);
            let skip_backrun_build_failed = self
                .stats
                .skip_backrun_build_failed
                .load(std::sync::atomic::Ordering::Relaxed);
            let known_decode_attempts = self
                .stats
                .decode_attempts_known_router
                .load(std::sync::atomic::Ordering::Relaxed);
            let known_decode_success = self
                .stats
                .decode_success_known_router
                .load(std::sync::atomic::Ordering::Relaxed);
            let unknown_decode_attempts = self
                .stats
                .decode_attempts_unknown_router
                .load(std::sync::atomic::Ordering::Relaxed);
            let unknown_decode_success = self
                .stats
                .decode_success_unknown_router
                .load(std::sync::atomic::Ordering::Relaxed);

            let pct_of = |value: u64, total: u64| -> f64 {
                if total == 0 {
                    0.0
                } else {
                    (value as f64 * 100.0) / (total as f64)
                }
            };
            const ANSI_RESET: &str = "\x1b[0m";
            const ANSI_BOLD: &str = "\x1b[1m";
            const ANSI_DIM: &str = "\x1b[2m";
            const ANSI_RED: &str = "\x1b[31m";
            const ANSI_GREEN: &str = "\x1b[32m";
            const ANSI_YELLOW: &str = "\x1b[33m";
            const ANSI_CYAN: &str = "\x1b[36m";
            let colorize = |text: String, color: &str, enabled: bool| -> String {
                if enabled {
                    format!("{color}{text}{ANSI_RESET}")
                } else {
                    text
                }
            };
            let visible_len = |text: &str| -> usize {
                let mut count = 0usize;
                let mut in_escape = false;
                let mut in_csi = false;
                for ch in text.chars() {
                    if in_escape {
                        if !in_csi {
                            if ch == '[' {
                                in_csi = true;
                            } else {
                                in_escape = false;
                            }
                            continue;
                        }
                        if ('@'..='~').contains(&ch) {
                            in_escape = false;
                            in_csi = false;
                        }
                        continue;
                    }
                    if ch == '\x1b' {
                        in_escape = true;
                        continue;
                    }
                    count += 1;
                }
                count
            };

            let mut skip_rows = vec![
                ("token_call", skip_token_call),
                ("unknown_router", skip_unknown_router),
                ("decode", skip_decode),
                ("missing_wrapped", skip_missing_wrapped),
                ("insufficient_balance", skip_insufficient_balance),
                ("backrun_build_failed", skip_backrun_build_failed),
                ("toxic_token", skip_toxic_token),
                ("sandwich_risk", skip_sandwich_risk),
                ("front_run_build_failed", skip_front_run_build_failed),
                ("sim_failed", skip_sim_failed),
                ("profit_guard", skip_profit_guard),
                ("router_revert_rate", skip_router_revert_rate),
                ("liquidity_depth", skip_liquidity_depth),
                ("gas_cap", skip_gas_cap),
                ("non_wrapped_balance", skip_non_wrapped_balance),
                ("unsupported_router", skip_unsupported_router),
            ];
            let categorized_skips = skip_rows.iter().map(|(_, value)| *value).sum::<u64>();
            let uncategorized_skips = skipped.saturating_sub(categorized_skips);
            if uncategorized_skips > 0 {
                skip_rows.push(("uncategorized_none", uncategorized_skips));
            }
            skip_rows.sort_by(|a, b| b.1.cmp(&a.1));

            let submit_rate = pct_of(submitted, processed);
            let skip_rate = pct_of(skipped, processed);
            let fail_rate = pct_of(failed, processed);

            let submit_rate_col = if submit_rate > 0.0 {
                ANSI_GREEN
            } else {
                ANSI_RED
            };
            let skip_rate_col = if skip_rate >= 95.0 {
                ANSI_RED
            } else if skip_rate >= 60.0 {
                ANSI_YELLOW
            } else {
                ANSI_GREEN
            };
            let fail_rate_col = if fail_rate >= 1.0 {
                ANSI_RED
            } else if fail_rate > 0.0 {
                ANSI_YELLOW
            } else {
                ANSI_GREEN
            };

            let top_skip_rows = skip_rows
                .iter()
                .take(6)
                .map(|(name, value)| {
                    let pct = pct_of(*value, skipped);
                    let plain = format!("{name}={value} ({pct:.2}%)");
                    let severity = if pct >= 25.0 {
                        ANSI_RED
                    } else if pct >= 5.0 {
                        ANSI_YELLOW
                    } else {
                        ANSI_DIM
                    };
                    (plain.clone(), colorize(plain, severity, true))
                })
                .collect::<Vec<_>>();

            let highlighted_count =
                |label: &str, value: u64, warn_if_nonzero: bool, color_enabled: bool| -> String {
                    let text = format!("{label}={value}");
                    if !warn_if_nonzero {
                        return colorize(text, ANSI_GREEN, color_enabled);
                    }
                    if value == 0 {
                        colorize(text, ANSI_GREEN, color_enabled)
                    } else if value < 10 {
                        colorize(text, ANSI_YELLOW, color_enabled)
                    } else {
                        colorize(text, ANSI_RED, color_enabled)
                    }
                };

            let build_lines = |color_enabled: bool| {
                let mut lines = vec![
                    colorize(
                        format!("{ANSI_BOLD}Strategy Summary @ {processed}"),
                        ANSI_CYAN,
                        color_enabled,
                    ),
                    format!(
                        "totals : {} {} {}",
                        highlighted_count("submitted", submitted, false, color_enabled),
                        highlighted_count("skipped", skipped, true, color_enabled),
                        highlighted_count("failed", failed, true, color_enabled)
                    ),
                    format!(
                        "rates  : submit={} skip={} fail={}",
                        colorize(format!("{submit_rate:.2}%"), submit_rate_col, color_enabled),
                        colorize(format!("{skip_rate:.2}%"), skip_rate_col, color_enabled),
                        colorize(format!("{fail_rate:.2}%"), fail_rate_col, color_enabled),
                    ),
                    "top skips (of skipped):".to_string(),
                ];
                for (idx, row) in top_skip_rows.iter().enumerate() {
                    let rendered = if color_enabled {
                        row.1.clone()
                    } else {
                        row.0.clone()
                    };
                    lines.push(format!("  {}. {}", idx + 1, rendered));
                }
                lines.push(format!(
                    "build/sim/funding: {} {} {} {}",
                    highlighted_count(
                        "backrun_build_failed",
                        skip_backrun_build_failed,
                        true,
                        color_enabled
                    ),
                    highlighted_count(
                        "front_run_build_failed",
                        skip_front_run_build_failed,
                        true,
                        color_enabled
                    ),
                    highlighted_count("sim_failed", skip_sim_failed, true, color_enabled),
                    highlighted_count(
                        "insufficient_balance",
                        skip_insufficient_balance,
                        true,
                        color_enabled
                    ),
                ));
                lines.push(format!(
                    "router decode: known={}/{} ({:.2}%) unknown-fallback={}/{} ({:.2}%)",
                    known_decode_success,
                    known_decode_attempts,
                    pct_of(known_decode_success, known_decode_attempts),
                    unknown_decode_success,
                    unknown_decode_attempts,
                    pct_of(unknown_decode_success, unknown_decode_attempts),
                ));
                lines
            };

            let build_framed = |lines: &[String], color_border: bool| {
                let width = lines
                    .iter()
                    .map(|line| visible_len(line))
                    .max()
                    .unwrap_or(0);
                let border_raw = format!("+{}+", "-".repeat(width + 2));
                let border = colorize(border_raw, ANSI_CYAN, color_border);
                let mut framed = String::new();
                framed.push_str(&border);
                for line in lines {
                    let line_len = visible_len(line);
                    let pad = width.saturating_sub(line_len);
                    framed.push('\n');
                    framed.push_str(&format!("| {}{} |", line, " ".repeat(pad)));
                }
                framed.push('\n');
                framed.push_str(&border);
                framed
            };

            let lines_plain = build_lines(false);
            let lines_color = build_lines(true);
            let framed_plain = build_framed(&lines_plain, false);
            let framed_color = build_framed(&lines_color, true);

            let ansi_enabled = ansi_tables_enabled();

            if ansi_enabled {
                tracing::info!(
                    target: "strategy_summary",
                    processed,
                    submitted,
                    skipped,
                    failed,
                    "Strategy loop summary"
                );
                eprintln!("{framed_color}");
            } else {
                tracing::info!(target: "strategy_summary", "\n{framed_plain}");
            }
        }

        Ok(())
    }

    fn validate_swap(
        &self,
        _router: Address,
        observed_swap: &ObservedSwap,
    ) -> Option<(SwapDirection, Address)> {
        let has_wrapped = observed_swap.path.contains(&self.wrapped_native);
        if observed_swap.amount_in.is_zero() || (!has_wrapped && !self.allow_non_wrapped_swaps) {
            self.log_skip(
                SkipReason::MissingWrappedOrZeroAmount,
                "path missing wrapped native or zero amount",
            );
            return None;
        }

        let direction = direction(observed_swap, self.wrapped_native);
        let target_token = match target_token(&observed_swap.path, self.wrapped_native) {
            Some(t) => t,
            None => {
                self.log_skip(SkipReason::DecodeFailed, "no target token");
                return None;
            }
        };
        if let Some(toxic_token) = observed_swap
            .path
            .iter()
            .copied()
            .find(|token| self.toxic_tokens.contains(token))
        {
            self.log_skip(SkipReason::ToxicToken, &format!("token={toxic_token:#x}"));
            return None;
        }
        if self.runtime.strategy_require_tokenlist
            && let Some(missing_token) = observed_swap
                .path
                .iter()
                .copied()
                .find(|token| self.token_manager.info(self.chain_id, *token).is_none())
        {
            self.log_skip(
                SkipReason::DecodeFailed,
                &format!("token_not_in_tokenlist={missing_token:#x}"),
            );
            return None;
        }
        Some((direction, target_token))
    }

    fn is_wrapper_call_selector(selector: &[u8; 4]) -> bool {
        // Common wrapper operations (WETH-like): deposit()/withdraw(uint256).
        matches!(
            selector,
            [0xd0, 0xe3, 0x0d, 0xb0] | [0x2e, 0x1a, 0x7d, 0x4d]
        )
    }

    fn is_infra_call_selector(selector: &[u8; 4]) -> bool {
        // Common multicall/aggregate selectors used by infra contracts.
        matches!(
            selector,
            [0xac, 0x96, 0x50, 0xd8]
                | [0x5a, 0xe4, 0x01, 0xdc]
                | [0x82, 0xad, 0x56, 0xcb]
                | [0x25, 0x2d, 0xba, 0x42]
        )
    }

    fn handle_wrapper_or_infra_noise(
        &self,
        router: Address,
        input: &[u8],
        category: AllowlistCategory,
    ) -> bool {
        let selector = input
            .get(..4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .unwrap_or([0u8; 4]);
        let decoded = match category {
            AllowlistCategory::Wrappers => Self::is_wrapper_call_selector(&selector),
            AllowlistCategory::Infra => Self::is_infra_call_selector(&selector),
            AllowlistCategory::Routers => false,
        };
        self.stats.record_decode_attempt(category, decoded);
        let category_label = category.metric_label();
        if decoded {
            self.log_skip(
                SkipReason::TokenCall,
                &format!(
                    "decoded_{category_label}_noise router={:#x} selector=0x{}",
                    router,
                    hex::encode(selector)
                ),
            );
        } else {
            self.log_skip(
                SkipReason::DecodeFailed,
                &format!(
                    "unsupported_{category_label}_call router={:#x} selector=0x{}",
                    router,
                    hex::encode(selector)
                ),
            );
        }
        decoded
    }

    async fn evaluate_mempool_tx(
        &self,
        tx: &Transaction,
        received_at: std::time::Instant,
    ) -> Result<Option<String>, AppError> {
        if let Some(deadline) = extract_swap_deadline(tx.input()) {
            let now = crate::services::strategy::time_utils::current_unix();
            let threshold = self.deadline_guard_threshold(now);
            if deadline <= threshold {
                self.log_skip(
                    SkipReason::SimulationFailed,
                    &format!(
                        "victim_deadline_passed deadline={deadline} now={now} threshold={threshold} min_ahead={} allow_past={}",
                        self.deadline_min_seconds_ahead(),
                        self.deadline_allow_past_secs()
                    ),
                );
                return Ok(None);
            }
        }
        let to_addr = match tx.kind() {
            TxKind::Call(addr) => addr,
            TxKind::Create => {
                self.log_skip(SkipReason::DecodeFailed, "tx_create_not_strategy_candidate");
                return Ok(None);
            }
        };
        if self.runtime.strategy_liquidation_enabled
            && self.is_liquidation_signal_tx(tx, to_addr)
            && let Some(submitted) = self
                .try_signal_driven_arb(tx, to_addr, received_at, "liquidation_signal")
                .await?
        {
            return Ok(Some(submitted));
        }
        let observed_swap = match self.decode_observed_swap_for_router_call(
            to_addr,
            tx.input(),
            tx.value(),
            "mempool_decoded",
            "mempool",
            true,
        ) {
            SwapDecodeOutcome::Observed(observed) => {
                let opportunity_id = format!("{:#x}", tx.tx_hash());
                self.persist_decoded_swap(&opportunity_id, "mempool", &observed)
                    .await?;
                observed
            }
            SwapDecodeOutcome::UnknownRouter => {
                if let Some(submitted) = self
                    .try_signal_driven_arb(tx, to_addr, received_at, "unknown_router")
                    .await?
                {
                    return Ok(Some(submitted));
                }
                return Ok(None);
            }
            SwapDecodeOutcome::DecodeFailed => {
                if let Some(submitted) = self
                    .try_signal_driven_arb(tx, to_addr, received_at, "decode_failed")
                    .await?
                {
                    return Ok(Some(submitted));
                }
                return Ok(None);
            }
            SwapDecodeOutcome::Skip => return Ok(None),
        };
        let (direction, target_token) = match self.validate_swap(to_addr, &observed_swap) {
            Some(v) => v,
            None => return Ok(None),
        };

        if observed_swap.router_kind == RouterKind::V3Like
            && let Some(submitted) = self
                .try_jit_liquidity(&observed_swap, tx, received_at)
                .await?
        {
            return Ok(Some(submitted));
        }

        if bot_trapping_should_plan(self.sandwich_attacks_enabled)
            && self.is_unguarded_competitor_swap(&observed_swap)
            && let Some(submitted) = self
                .try_bot_trapping_bait_arb(tx, &observed_swap, direction, target_token, received_at)
                .await?
        {
            return Ok(Some(submitted));
        }

        let parts = match self
            .build_components(
                &observed_swap,
                direction,
                target_token,
                tx.gas_limit(),
                tx.value(),
                (None, None),
                &format!("{:#x}", tx.tx_hash()),
                "mempool",
            )
            .await?
        {
            Some(p) => p,
            None => return Ok(None),
        };

        let mut front_run = parts.front_run;
        let mut approvals = parts.approvals;
        let mut backrun = parts.backrun;
        let mut executor_request = parts.executor_request;

        // If we're wrapping everything inside the executor, drop standalone approval txes to
        // avoid double approvals (they are already encoded in the executor payload).
        if executor_request.is_some() {
            approvals.clear();
        }
        let needed_nonces = 1u64
            + front_run.is_some() as u64
            + approvals.len() as u64
            + backrun.leading_requests.len() as u64;
        let lease = self.lease_nonces(needed_nonces).await?;
        let main_request = match Self::apply_nonce_plan_with_backrun(
            &lease,
            &mut front_run,
            approvals.as_mut_slice(),
            &mut backrun,
            &mut executor_request,
        ) {
            Ok(request) => request,
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };

        let victim_request = tx.clone().into_request();

        let mut bundle_requests: Vec<TransactionRequest> = Vec::new();
        for a in &approvals {
            bundle_requests.push(a.request.clone());
        }
        if let Some(f) = &front_run {
            bundle_requests.push(f.request.clone());
        }
        bundle_requests.push(victim_request.clone());
        bundle_requests.extend(backrun.leading_requests.iter().cloned());
        bundle_requests.push(main_request.clone());

        let overrides = StateOverridesBuilder::default()
            .with_balance(self.signer.address(), parts.sim_balance)
            .with_nonce(self.signer.address(), lease.base);

        let sim_start = received_at;
        let planned_hash = format!("{:#x}", backrun.hash);
        let profit = match self
            .simulate_and_score(
                bundle_requests,
                overrides,
                &backrun,
                parts.attack_value_eth,
                parts.bribe_wei,
                parts.wallet_balance,
                tx.gas_limit(),
                &parts.gas_fees,
                observed_swap.router,
                &SimulationLedgerContext {
                    opportunity_id: Some(&parts.opportunity_id),
                    candidate_id: parts.candidate_id.as_deref(),
                    strategy: "strategy_v1",
                    source: &parts.source,
                    planned_tx_hash: Some(&planned_hash),
                },
            )
            .await
        {
            Ok(Some(p)) => p,
            Ok(None) => {
                self.record_sim_latency_ms("mempool", sim_start);
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };
        self.record_sim_latency_ms("mempool", sim_start);

        tracing::info!(
            target: "strategy",
            gas_limit = profit.bundle_gas_limit,
            max_fee_per_gas = parts.gas_fees.max_fee_per_gas,
            gas_cost_wei = %profit.gas_cost_wei,
            bribe_wei = %profit.bribe_wei,
            flashloan_premium_wei = %profit.flashloan_premium_wei,
            effective_cost_wei = %profit.effective_cost_wei,
            net_profit_wei = %profit.net_profit_wei,
            net_profit_eth = profit.net_profit_eth_f64,
            wallet_eth = self.amount_to_display(parts.wallet_balance, self.wrapped_native),
            price_source = %profit.eth_quote.source,
            price = profit.eth_quote.price,
            victim_min_out = ?observed_swap.min_out,
            victim_recipient = ?observed_swap.recipient,
            path_len = observed_swap.path.len(),
            path = ?observed_swap.path,
            router = ?observed_swap.router,
            used_mock_balance = false,
            sandwich = front_run.is_some(),
            "Strategy evaluation"
        );

        let tx_hash = tx.tx_hash();
        if backrun.expected_out_token != self.wrapped_native {
            self.log_skip(
                SkipReason::ProfitOrGasGuard,
                "live settlement currently requires native/WETH output",
            );
            self.reject_candidate_with_reason(
                parts.candidate_id.as_deref(),
                Some(&planned_hash),
                "rejected",
                "live settlement currently requires native/WETH output",
                Some(&ProfitGuardScore::from_outcome(&profit)),
            )
            .await?;
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(None);
        }
        let opportunity_id = format!("{tx_hash:#x}");
        let estimate_id = format!("{}:strategy_v1:{opportunity_id}", self.chain_id);
        if let Err(error) = self
            .persist_execution_estimate(
                &estimate_id,
                Some(&opportunity_id),
                Some(&planned_hash),
                "strategy_v1",
                backrun.expected_out_token,
                &profit,
            )
            .await
        {
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Err(error);
        }

        if self.dry_run {
            let shadow_hash = format!("shadow:{estimate_id}");
            if let Err(error) = self
                .save_execution_attempt(
                    &shadow_hash,
                    &estimate_id,
                    "strategy_v1",
                    "shadow",
                    "shadow",
                    main_request.nonce,
                )
                .await
            {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
            tracing::info!(
                target: "strategy_dry_run",
                tx_hash = %format!("{:#x}", tx_hash),
                net_profit_eth = profit.net_profit_eth_f64,
                gross_profit_eth = profit.profit_eth_f64,
                gas_cost_eth = profit.gas_cost_eth_f64,
                front_run_value_eth = self.amount_to_display(parts.attack_value_eth, self.wrapped_native),
                sandwich = front_run.is_some(),
                "Dry-run only: simulated profitable bundle (not sent)"
            );
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(Some(shadow_hash));
        }

        let settlement_before = match self.capture_settlement_snapshot().await {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };

        let plan = BundlePlan {
            front_run: front_run.as_ref().map(|f| f.request.clone()),
            approvals: approvals.iter().map(|a| a.request.clone()).collect(),
            follow_ups: backrun.leading_requests.clone(),
            main: main_request.clone(),
            victims: vec![tx.inner.encoded_2718()],
        };
        let mut touched_pools = self.reserve_cache.pairs_for_v2_path(&observed_swap.path);
        if observed_swap.router_kind == crate::services::strategy::decode::RouterKind::V3Like
            && let Some(v3_id) =
                StrategyExecutor::v3_pool_identifier(&observed_swap.path, &observed_swap.v3_fees)
        {
            touched_pools.push(v3_id);
        }
        let plan_hashes = match self.merge_and_send_bundle(plan, touched_pools, lease).await {
            Ok(Some(h)) => h,
            Ok(None) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
            Err(e) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(e);
            }
        };

        let to_addr = Self::tx_kind_call_address(Some(&tx.kind()));

        self.save_strategy_transaction_record(
            &format!("{tx_hash:#x}"),
            tx.from(),
            to_addr,
            tx.value(),
            "strategy_v1",
        )
        .await?;
        let submitted_hash = plan_hashes.main;
        let recorded_to = main_request.to.or(Some(TxKind::Call(backrun.to)));
        let recorded_value = main_request.value.unwrap_or(U256::ZERO);
        self.save_strategy_transaction_record(
            &format!("{submitted_hash:#x}"),
            self.signer.address(),
            Self::tx_kind_call_address(recorded_to.as_ref()),
            recorded_value,
            "strategy_backrun",
        )
        .await?;
        if let Some(f) = &front_run {
            self.save_strategy_transaction_record(
                &format!("{:#x}", plan_hashes.front_run.unwrap_or(f.hash)),
                self.signer.address(),
                Some(f.to),
                f.value,
                "strategy_front_run",
            )
            .await?;
        }

        self.save_execution_attempt(
            &format!("{submitted_hash:#x}"),
            &estimate_id,
            "strategy_v1",
            "private_bundle",
            "submitted",
            main_request.nonce,
        )
        .await?;
        let _receipt_status = self
            .reconcile_receipt(
                submitted_hash,
                &estimate_id,
                "strategy_v1",
                &settlement_before,
                "bundle receipt reverted",
                "bundle receipt unknown timeout",
            )
            .await?;

        Ok(Some(format!("{submitted_hash:#x}")))
    }

    async fn evaluate_mev_share_hint(
        &self,
        hint: &MevShareHint,
        received_at: std::time::Instant,
    ) -> Result<Option<String>, AppError> {
        if let Some(deadline) = extract_swap_deadline(&hint.call_data) {
            let now = crate::services::strategy::time_utils::current_unix();
            let threshold = self.deadline_guard_threshold(now);
            if deadline <= threshold {
                self.log_skip(
                    SkipReason::SimulationFailed,
                    &format!(
                        "hint_deadline_passed deadline={deadline} now={now} threshold={threshold} min_ahead={} allow_past={}",
                        self.deadline_min_seconds_ahead(),
                        self.deadline_allow_past_secs()
                    ),
                );
                return Ok(None);
            }
        }
        let observed_swap = match self.decode_observed_swap_for_router_call(
            hint.router,
            &hint.call_data,
            hint.value,
            "mev_share_decoded",
            "mev_share",
            false,
        ) {
            SwapDecodeOutcome::Observed(observed) => {
                let opportunity_id = format!("{:#x}", hint.tx_hash);
                self.persist_decoded_swap(&opportunity_id, "mev_share", &observed)
                    .await?;
                observed
            }
            SwapDecodeOutcome::UnknownRouter
            | SwapDecodeOutcome::DecodeFailed
            | SwapDecodeOutcome::Skip => return Ok(None),
        };
        let (direction, target_token) = match self.validate_swap(hint.router, &observed_swap) {
            Some(v) => v,
            None => return Ok(None),
        };
        let gas_limit_hint = hint.gas_limit.unwrap_or(220_000);

        let parts = match self
            .build_components(
                &observed_swap,
                direction,
                target_token,
                gas_limit_hint,
                hint.value,
                (hint.max_fee_per_gas, hint.max_priority_fee_per_gas),
                &format!("{:#x}", hint.tx_hash),
                "mev_share",
            )
            .await?
        {
            Some(p) => p,
            None => return Ok(None),
        };

        if parts.front_run.is_some() {
            self.log_skip(
                SkipReason::UnsupportedRouter,
                StrategyExecutor::mev_share_front_run_unavailable_reason(),
            );
            self.reject_candidate_with_reason(
                parts.candidate_id.as_deref(),
                None,
                "rejected",
                StrategyExecutor::mev_share_front_run_unavailable_reason(),
                None,
            )
            .await?;
            return Ok(None);
        }
        debug_assert!(mev_share_plan_is_executable(
            parts.executor_request.is_some(),
            parts.approvals.len(),
            parts.backrun.leading_requests.len(),
        ));

        let mut approvals = parts.approvals;
        if parts.executor_request.is_some() {
            approvals.clear();
        }
        let needed_nonces =
            1u64 + approvals.len() as u64 + parts.backrun.leading_requests.len() as u64;
        let lease = self.lease_nonces(needed_nonces).await?;

        let mut front_run = None;
        let mut backrun = parts.backrun;
        let mut executor_request = parts.executor_request;
        let main_request = match Self::apply_nonce_plan_with_backrun(
            &lease,
            &mut front_run,
            approvals.as_mut_slice(),
            &mut backrun,
            &mut executor_request,
        ) {
            Ok(request) => request,
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };

        let max_fee_hint = hint
            .max_fee_per_gas
            .unwrap_or(parts.gas_fees.max_fee_per_gas);
        let max_prio_hint = hint
            .max_priority_fee_per_gas
            .unwrap_or(parts.gas_fees.max_priority_fee_per_gas);
        let victim_request = TransactionRequest {
            from: hint.from,
            to: Some(TxKind::Call(hint.router)),
            max_fee_per_gas: Some(max_fee_hint),
            max_priority_fee_per_gas: Some(max_prio_hint),
            gas: Some(gas_limit_hint),
            value: Some(hint.value),
            input: TransactionInput::new(hint.call_data.clone().into()),
            nonce: None,
            chain_id: Some(self.chain_id),
            ..Default::default()
        };

        let mut bundle_requests: Vec<TransactionRequest> = vec![victim_request.clone()];
        for approval in &approvals {
            bundle_requests.push(approval.request.clone());
        }
        bundle_requests.extend(backrun.leading_requests.iter().cloned());
        bundle_requests.push(main_request.clone());

        let overrides = StateOverridesBuilder::default()
            .with_balance(self.signer.address(), parts.sim_balance)
            .with_nonce(self.signer.address(), lease.base);

        let sim_start = received_at;
        let planned_hash = format!("{:#x}", backrun.hash);
        let profit = match self
            .simulate_and_score(
                bundle_requests,
                overrides,
                &backrun,
                parts.attack_value_eth,
                parts.bribe_wei,
                parts.wallet_balance,
                gas_limit_hint,
                &parts.gas_fees,
                observed_swap.router,
                &SimulationLedgerContext {
                    opportunity_id: Some(&parts.opportunity_id),
                    candidate_id: parts.candidate_id.as_deref(),
                    strategy: "strategy_mev_share",
                    source: &parts.source,
                    planned_tx_hash: Some(&planned_hash),
                },
            )
            .await
        {
            Ok(Some(p)) => p,
            Ok(None) => {
                self.record_sim_latency_ms("mev_share", sim_start);
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Ok(None);
            }
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };
        self.record_sim_latency_ms("mev_share", sim_start);

        tracing::info!(
            target: "strategy",
            gas_limit = profit.bundle_gas_limit,
            max_fee_per_gas = parts.gas_fees.max_fee_per_gas,
            gas_cost_wei = %profit.gas_cost_wei,
            bribe_wei = %profit.bribe_wei,
            flashloan_premium_wei = %profit.flashloan_premium_wei,
            effective_cost_wei = %profit.effective_cost_wei,
            net_profit_wei = %profit.net_profit_wei,
            net_profit_eth = profit.net_profit_eth_f64,
            wallet_eth = self.amount_to_display(parts.wallet_balance, self.wrapped_native),
            price_source = %profit.eth_quote.source,
            price = profit.eth_quote.price,
            victim_min_out = ?observed_swap.min_out,
            victim_recipient = ?observed_swap.recipient,
            path_len = observed_swap.path.len(),
            path = ?observed_swap.path,
            router = ?observed_swap.router,
            used_mock_balance = false,
            profit_floor_wei = %StrategyExecutor::dynamic_profit_floor(parts.wallet_balance),
            sandwich = false,
            "MEV-Share strategy evaluation"
        );

        let victim_tx_hash = format!("{:#x}", hint.tx_hash);
        if backrun.expected_out_token != self.wrapped_native {
            self.log_skip(
                SkipReason::ProfitOrGasGuard,
                "live settlement currently requires native/WETH output",
            );
            self.reject_candidate_with_reason(
                parts.candidate_id.as_deref(),
                Some(&planned_hash),
                "rejected",
                "live settlement currently requires native/WETH output",
                Some(&ProfitGuardScore::from_outcome(&profit)),
            )
            .await?;
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(None);
        }
        let estimate_id = format!("{}:strategy_mev_share:{victim_tx_hash}", self.chain_id);
        if let Err(error) = self
            .persist_execution_estimate(
                &estimate_id,
                Some(&victim_tx_hash),
                Some(&planned_hash),
                "strategy_mev_share",
                backrun.expected_out_token,
                &profit,
            )
            .await
        {
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Err(error);
        }

        if self.dry_run {
            let shadow_hash = format!("shadow:{estimate_id}");
            if let Err(error) = self
                .save_execution_attempt(
                    &shadow_hash,
                    &estimate_id,
                    "strategy_mev_share",
                    "shadow",
                    "shadow",
                    main_request.nonce,
                )
                .await
            {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
            tracing::info!(
                target: "strategy_dry_run",
                tx_hash = %victim_tx_hash,
                net_profit_eth = profit.net_profit_eth_f64,
                gross_profit_eth = profit.profit_eth_f64,
                gas_cost_eth = profit.gas_cost_eth_f64,
                front_run_value_eth = self.amount_to_display(parts.attack_value_eth, self.wrapped_native),
                wallet_eth = self.amount_to_display(parts.wallet_balance, self.wrapped_native),
                path_len = observed_swap.path.len(),
                router = ?observed_swap.router,
                used_mock_balance = false,
                profit_floor_wei = %StrategyExecutor::dynamic_profit_floor(parts.wallet_balance),
                sandwich = false,
                "Dry-run only: simulated profitable MEV-Share bundle (not sent)"
            );
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Ok(Some(shadow_hash));
        }

        let settlement_before = match self.capture_settlement_snapshot().await {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.release_unsubmitted_nonce_lease(&lease).await;
                return Err(error);
            }
        };

        let mut bundle_body: Vec<BundleItem> = Vec::new();
        bundle_body.push(BundleItem::Hash {
            hash: victim_tx_hash.clone(),
        });

        let mut executor_hash: Option<B256> = None;

        for approval in &approvals {
            let fallback = approval.request.access_list.clone().unwrap_or_default();
            match self
                .sign_with_access_list(approval.request.clone(), fallback)
                .await
            {
                Ok((raw, _, _)) => {
                    bundle_body.push(BundleItem::Tx {
                        tx: format!("0x{}", hex::encode(&raw)),
                        can_revert: false,
                    });
                }
                Err(error) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Err(error);
                }
            }
        }
        for leading in &backrun.leading_requests {
            let fallback = leading.access_list.clone().unwrap_or_default();
            match self.sign_with_access_list(leading.clone(), fallback).await {
                Ok((raw, _, _)) => {
                    bundle_body.push(BundleItem::Tx {
                        tx: format!("0x{}", hex::encode(&raw)),
                        can_revert: false,
                    });
                }
                Err(error) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Err(error);
                }
            }
        }

        if let Some(req) = executor_request.take() {
            let fallback = req.access_list.clone().unwrap_or_default();
            match self.sign_with_access_list(req, fallback).await {
                Ok((raw, _signed_req, hash)) => {
                    executor_hash = Some(hash);
                    bundle_body.push(BundleItem::Tx {
                        tx: format!("0x{}", hex::encode(&raw)),
                        can_revert: false,
                    });
                }
                Err(error) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Err(error);
                }
            }
        } else {
            let fallback = backrun.request.access_list.clone().unwrap_or_default();
            let req = backrun.request.clone();
            match self.sign_with_access_list(req, fallback).await {
                Ok((raw, signed_req, hash)) => {
                    backrun.raw = raw.clone();
                    backrun.request = signed_req;
                    backrun.hash = hash;
                    bundle_body.push(BundleItem::Tx {
                        tx: format!("0x{}", hex::encode(&raw)),
                        can_revert: false,
                    });
                }
                Err(error) => {
                    self.release_unsubmitted_nonce_lease(&lease).await;
                    return Err(error);
                }
            }
        }

        let _ = self
            .db
            .update_status(&victim_tx_hash, None, Some(false))
            .await;

        if let Err(error) = self.bundle_sender.send_mev_share_bundle(&bundle_body).await {
            self.release_unsubmitted_nonce_lease(&lease).await;
            return Err(error);
        }

        let from_addr = hint.from.unwrap_or(Address::ZERO);
        self.save_strategy_transaction_record(
            &victim_tx_hash,
            from_addr,
            Some(hint.router),
            hint.value,
            "strategy_mev_share",
        )
        .await?;

        let submitted_hash = executor_hash.unwrap_or(backrun.hash);
        self.save_strategy_transaction_record(
            &format!("{submitted_hash:#x}"),
            self.signer.address(),
            Self::tx_kind_call_address(main_request.to.as_ref()),
            main_request.value.unwrap_or(U256::ZERO),
            "strategy_backrun",
        )
        .await?;

        self.save_execution_attempt(
            &format!("{submitted_hash:#x}"),
            &estimate_id,
            "strategy_mev_share",
            "mev_share",
            "submitted",
            main_request.nonce,
        )
        .await?;
        let _receipt_status = self
            .reconcile_receipt(
                submitted_hash,
                &estimate_id,
                "strategy_mev_share",
                &settlement_before,
                "mev_share receipt reverted",
                "mev_share receipt unknown timeout",
            )
            .await?;

        Ok(Some(format!("{submitted_hash:#x}")))
    }

    async fn build_components(
        &self,
        observed_swap: &ObservedSwap,
        direction: SwapDirection,
        target_token: Address,
        gas_limit_hint: u64,
        victim_value: U256,
        fee_hints: (Option<u128>, Option<u128>),
        opportunity_id: &str,
        source: &str,
    ) -> Result<Option<BundleParts>, AppError> {
        let (mut gas_fees, real_balance) = self.per_block_inputs().await?;
        self.boost_fees(&mut gas_fees, fee_hints.0, fee_hints.1);
        let hard_cap = self.hard_gas_cap_wei();

        let wallet_chain_balance = StrategyExecutor::planning_balance_for_capital(real_balance);

        if self.router_is_risky(observed_swap.router) {
            self.log_skip(SkipReason::RouterRevertRate, "router failure rate too high");
            if self.router_risk_hard_block() {
                return Ok(None);
            }
            let router_revert_skips = self
                .stats
                .skip_router_revert_rate
                .load(std::sync::atomic::Ordering::Relaxed);
            if self.dry_run || router_revert_skips.is_multiple_of(self.skip_log_every) {
                tracing::warn!(
                    target: "strategy",
                    router = %format!("{:#x}", observed_swap.router),
                    skips = router_revert_skips,
                    "Router marked risky, but continuing (ROUTER_RISK_HARD_BLOCK=false)"
                );
            }
        }
        if !self.liquidity_depth_ok(observed_swap, wallet_chain_balance)
            && !self.runtime.testnet_force_execution
        {
            self.log_skip(SkipReason::LiquidityDepth, "price impact too high");
            return Ok(None);
        }
        if observed_swap.router_kind == RouterKind::V2Like
            && let Some(expected_out) = self
                .reserve_cache
                .quote_v2_path(&observed_swap.path, observed_swap.amount_in)
            && !expected_out.is_zero()
            && !observed_swap.min_out.is_zero()
        {
            let min_ratio =
                observed_swap.min_out.saturating_mul(U256::from(10_000u64)) / expected_out;
            let slippage_room_bps = 10_000u64.saturating_sub(min_ratio.to::<u64>());
            if slippage_room_bps > self.sandwich_risk_max_victim_slippage_bps()
                && wallet_chain_balance < self.sandwich_risk_small_wallet_wei()
            {
                self.log_skip(
                    SkipReason::SandwichRisk,
                    "victim slippage too loose for small wallet",
                );
                return Ok(None);
            }
        }

        let dynamic_cap = self.dynamic_gas_cap(wallet_chain_balance, &gas_fees, hard_cap);
        let max_fee_before_cap = gas_fees.max_fee_per_gas;
        let max_tip_before_cap = gas_fees.max_priority_fee_per_gas;
        if StrategyExecutor::enforce_dynamic_gas_cap(&mut gas_fees, dynamic_cap.cap_wei) {
            self.log_skip(
                SkipReason::GasPriceCap,
                &format!(
                    "max_fee_per_gas={} cap_wei={} base_plus_tip={} base_dynamic={} adjusted_dynamic={} balance_factor_bps={} floor_wei={} hard_cap={} wallet_wei={}",
                    max_fee_before_cap,
                    dynamic_cap.cap_wei,
                    dynamic_cap.base_plus_tip_wei,
                    dynamic_cap.base_dynamic_wei,
                    dynamic_cap.adjusted_dynamic_wei,
                    dynamic_cap.balance_factor_bps,
                    dynamic_cap.floor_wei,
                    hard_cap,
                    wallet_chain_balance
                ),
            );
            return Ok(None);
        }
        if gas_fees.max_fee_per_gas != max_fee_before_cap {
            tracing::debug!(
                target: "strategy",
                max_fee_before = max_fee_before_cap,
                max_fee_after = gas_fees.max_fee_per_gas,
                max_tip_before = max_tip_before_cap,
                max_tip_after = gas_fees.max_priority_fee_per_gas,
                cap_wei = %dynamic_cap.cap_wei,
                floor_wei = dynamic_cap.floor_wei,
                "Clamped gas fees to dynamic cap"
            );
        }

        let has_wrapped = observed_swap.path.contains(&self.wrapped_native);
        if !has_wrapped && !self.allow_non_wrapped_swaps {
            self.log_skip(
                SkipReason::MissingWrappedOrZeroAmount,
                "strict atomic mode requires wrapped-native path",
            );
            return Ok(None);
        }
        let allow_front_run = self.sandwich_attacks_enabled
            && source != "mev_share"
            && StrategyExecutor::front_run_supported_for_observation(observed_swap.router_kind)
            && (direction == SwapDirection::BuyWithEth || !has_wrapped);
        let min_bundle_gas = self.adaptive_min_bundle_gas_estimate(
            observed_swap,
            gas_limit_hint,
            allow_front_run,
            has_wrapped,
        );
        let min_bundle_gas_cost =
            U256::from(min_bundle_gas).saturating_mul(U256::from(gas_fees.max_fee_per_gas));
        if wallet_chain_balance < min_bundle_gas_cost {
            self.log_skip(
                SkipReason::InsufficientBalance,
                &format!(
                    "wallet={} below adaptive_min_bundle_gas_cost={} (gas={} max_fee={} phase=baseline)",
                    wallet_chain_balance,
                    min_bundle_gas_cost,
                    min_bundle_gas,
                    gas_fees.max_fee_per_gas
                ),
            );
            return Ok(None);
        }

        let planner = ExecutionPlanner;
        let flashloan_asset = if observed_swap.path.len() == 2
            && observed_swap.v3_fees.len() == 1
            && observed_swap.router_kind == RouterKind::V3Like
        {
            Some(StrategyExecutor::cross_venue_borrow_asset(
                observed_swap.path[0],
                observed_swap.path[1],
                self.wrapped_native,
            ))
        } else if has_wrapped {
            // Preserve the existing WETH-denominated V2 roundtrip family.
            Some(self.wrapped_native)
        } else {
            None
        };
        let planner_input = PlannerInput {
            wallet_balance: wallet_chain_balance,
            gas_cost_estimate: min_bundle_gas_cost,
            flashloan_asset,
            flashloan_available: self.has_usable_flashloan_provider(),
            base_trade_hint: observed_swap.amount_in.max(victim_value),
            min_size: U256::from(1u64),
            max_size: wallet_chain_balance
                .saturating_add(victim_value)
                .saturating_add(observed_swap.amount_in)
                .max(U256::from(1_000_000_000_000u64)),
            safety_margin_bps: self
                .adaptive_base_floor_bps(&gas_fees)
                .saturating_sub(10_000),
            uncertainty_bps: self
                .adaptive_cost_floor_bps(&gas_fees)
                .saturating_sub(10_000),
        };
        let planner_decision = planner.plan(&planner_input);
        let planner_trace = if let Some(best) = planner_decision.best_plan.as_ref() {
            format!(
                "plan={} size={} economics={} submission={} funding_headroom={} candidates={}",
                best.plan_type.as_str(),
                best.size_wei,
                "quote_pending",
                "submission_mode_pending",
                best.funding_headroom_wei,
                planner_decision.candidates.len()
            )
        } else {
            format!(
                "plan=rejected reason={} candidates={}",
                planner_decision
                    .rejection_reason
                    .as_deref()
                    .unwrap_or("no_candidate"),
                planner_decision.candidates.len()
            )
        };
        self.stats.record_decision_trace(planner_trace.clone());
        tracing::debug!(target: "planner", trace = %planner_trace, "Execution planner decision");
        let selected_candidate_id = self
            .persist_planned_candidates(opportunity_id, source, target_token, &planner_decision)
            .await?;

        let Some(best_plan) = planner_decision.best_plan.as_ref() else {
            let reason = planner_decision
                .rejection_reason
                .as_deref()
                .unwrap_or("net_negative_after_buffers");
            self.stats.record_opportunity_rejection(reason);
            self.log_skip(
                SkipReason::ProfitOrGasGuard,
                &format!("planner_rejected reason={reason}"),
            );
            return Ok(None);
        };
        let planned_plan_type = best_plan.plan_type;
        let planned_funding_asset = best_plan.funding_asset;
        let planned_trade_size = best_plan.size_wei.max(U256::from(1u64));
        // V3 front-run uses the existing V3 router swap. If that leg cannot be built,
        // the candidate stays a V3/V2 cross-venue backrun.
        let allow_front_run = allow_front_run && planned_plan_type == PlanType::OwnCapital;

        let mut attack_value_eth = U256::ZERO;
        let mut front_run: Option<FrontRunTx> = None;
        if allow_front_run {
            match self
                .build_front_run_tx(
                    observed_swap,
                    &gas_fees,
                    planned_trade_size.min(wallet_chain_balance),
                    gas_limit_hint,
                    0,
                )
                .await
            {
                Ok(Some(f)) => {
                    attack_value_eth = f.value;
                    front_run = Some(f);
                }
                Ok(None) => {}
                Err(e) => {
                    self.log_skip(SkipReason::FrontRunBuildFailed, &e.to_string());
                    // Keep candidate alive as backrun-only when sandwich leg cannot be built.
                    front_run = None;
                }
            }
        }
        if source == "mev_share" {
            tracing::debug!(
                target: "strategy",
                reason = StrategyExecutor::mev_share_front_run_unavailable_reason(),
                "MEV-Share stays backrun-only"
            );
        }

        let mut approvals: Vec<ApproveTx> = Vec::new();
        if let Some(f) = &front_run {
            let exec_router = self.execution_router(observed_swap);
            if (f.input_token != self.wrapped_native || f.value.is_zero())
                && self
                    .needs_approval(f.input_token, exec_router, f.input_amount)
                    .await?
            {
                approvals.push(
                    self.build_approval_tx(
                        f.input_token,
                        exec_router,
                        f.input_amount,
                        gas_fees.max_fee_per_gas,
                        gas_fees.max_priority_fee_per_gas,
                        0,
                    )
                    .await?,
                );
            }
            if self
                .needs_approval(target_token, exec_router, f.expected_tokens)
                .await?
            {
                approvals.push(
                    self.build_approval_tx(
                        target_token,
                        exec_router,
                        f.expected_tokens,
                        gas_fees.max_fee_per_gas,
                        gas_fees.max_priority_fee_per_gas,
                        0,
                    )
                    .await?,
                );
            }
        }

        if front_run.is_some() && planned_plan_type != PlanType::OwnCapital {
            front_run = None;
            approvals.clear();
            attack_value_eth = U256::ZERO;
        }
        let use_flashloan = planned_plan_type == PlanType::Flashloan && front_run.is_none();
        debug_assert_eq!(use_flashloan, planned_funding_asset.is_some());
        let trade_balance = if use_flashloan {
            if has_wrapped {
                let flashloan_floor = U256::from(5_000_000_000_000_000u128); // 0.005 WETH
                planned_trade_size
                    .max(wallet_chain_balance.saturating_add(victim_value))
                    .max(flashloan_floor)
            } else {
                // Non-wrapped notionals are denominated in the decoded input token. Never mix
                // the signer's native wei balance into an arbitrary ERC-20 amount.
                planned_trade_size.max(U256::from(1u64))
            }
        } else {
            planned_trade_size.min(wallet_chain_balance.max(U256::from(1u64)))
        };

        let backrun = match self
            .build_backrun_tx(
                observed_swap,
                &gas_fees,
                trade_balance,
                gas_limit_hint,
                front_run.as_ref().map(|f| f.expected_tokens),
                use_flashloan,
                0,
            )
            .await
        {
            Ok(b) => b,
            Err(e) => {
                let err_msg = e.to_string();
                let flashloan_insolvent_like = use_flashloan
                    && (err_msg.contains("Flashloan quoted roundtrip insolvent")
                        || err_msg.contains("Flashloan quoted V3 roundtrip insolvent")
                        || err_msg.contains("Flashloan prefilter failed")
                        || err_msg.contains("Flashloan V3 prefilter failed")
                        || err_msg.contains("Flashloan same-router roundtrip non-positive")
                        || err_msg.contains("Flashloan same-router V3 roundtrip non-positive"));
                if flashloan_insolvent_like {
                    let flashloan_asset = planned_funding_asset.unwrap_or(self.wrapped_native);
                    self.record_flashloan_insolvency(flashloan_asset, &err_msg);
                }

                let recovered_flashloan_scaled: Option<BackrunTx> = 'adaptive_retry: {
                    if !flashloan_insolvent_like {
                        break 'adaptive_retry None;
                    }
                    // Borderline insolvency often clears at lower notional; retry with
                    // progressively smaller effective sizing before hard-skipping.
                    let retry_scales_bps = [8_000u64, 6_000, 4_500, 3_000, 2_000, 1_500, 1_000];
                    for scale_bps in retry_scales_bps {
                        let retry_trade_balance = trade_balance
                            .saturating_mul(U256::from(scale_bps))
                            .checked_div(U256::from(10_000u64))
                            .unwrap_or(trade_balance);
                        if retry_trade_balance.is_zero() || retry_trade_balance >= trade_balance {
                            continue;
                        }
                        match self
                            .build_backrun_tx(
                                observed_swap,
                                &gas_fees,
                                retry_trade_balance,
                                gas_limit_hint,
                                front_run.as_ref().map(|f| f.expected_tokens),
                                true,
                                0,
                            )
                            .await
                        {
                            Ok(backrun) => {
                                tracing::debug!(
                                    target: "strategy",
                                    initial_error = %err_msg,
                                    original_trade_balance = %trade_balance,
                                    retry_trade_balance = %retry_trade_balance,
                                    scale_bps,
                                    "Recovered flashloan backrun via adaptive notional downshift"
                                );
                                break 'adaptive_retry Some(backrun);
                            }
                            Err(inner) => {
                                // Advance the per-asset principal scale between retries. The
                                // caller-side balance cap is only guaranteed to bind token-unit
                                // routes; WETH victim-based pool sizing may otherwise select the
                                // same notional repeatedly.
                                self.record_flashloan_insolvency(
                                    planned_funding_asset.unwrap_or(self.wrapped_native),
                                    &inner.to_string(),
                                );
                                tracing::debug!(
                                    target: "strategy",
                                    scale_bps,
                                    retry_trade_balance = %retry_trade_balance,
                                    retry_error = %inner,
                                    "Adaptive flashloan downshift retry failed"
                                );
                                let asset = planned_funding_asset.unwrap_or(self.wrapped_native);
                                if self.flashloan_asset_scale_bps(asset)
                                    <= self.flashloan_adaptive_min_scale_bps()
                                {
                                    break;
                                }
                            }
                        }
                    }
                    None
                };

                if let Some(backrun) = recovered_flashloan_scaled {
                    backrun
                } else {
                    let mut recovered_non_flash: Option<BackrunTx> = None;
                    let allow_non_flash_fallback = self.runtime.flashloan_allow_nonflash_fallback;
                    if use_flashloan && allow_non_flash_fallback {
                        match self
                            .build_backrun_tx(
                                observed_swap,
                                &gas_fees,
                                wallet_chain_balance,
                                gas_limit_hint,
                                front_run.as_ref().map(|f| f.expected_tokens),
                                false,
                                0,
                            )
                            .await
                        {
                            Ok(backrun) => {
                                tracing::debug!(
                                    target: "strategy",
                                    flashloan_error = %err_msg,
                                    "Recovered candidate via non-flashloan fallback after flashloan build failure"
                                );
                                recovered_non_flash = Some(backrun);
                            }
                            Err(non_flash_err) => {
                                tracing::debug!(
                                    target: "strategy",
                                    flashloan_error = %err_msg,
                                    non_flash_error = %non_flash_err,
                                    "Flashloan-first build failed and non-flashloan fallback also failed"
                                );
                            }
                        }
                    } else if use_flashloan {
                        tracing::debug!(
                            target: "strategy",
                            flashloan_error = %err_msg,
                            "Flashloan build failed and non-flashloan fallback is disabled"
                        );
                    }

                    if let Some(backrun) = recovered_non_flash {
                        backrun
                    } else {
                        let is_v3_fallback_eligible = observed_swap.router_kind
                            == RouterKind::V3Like
                            && (err_msg.contains("V3 liquidity too low")
                                || err_msg
                                    .contains("Flashloan same-router V3 roundtrip non-positive")
                                || err_msg.contains("Flashloan quoted V3 roundtrip insolvent"));
                        if !is_v3_fallback_eligible {
                            self.log_skip(SkipReason::BackrunBuildFailed, &err_msg);
                            self.mark_candidate_status(
                                selected_candidate_id.as_deref(),
                                "build_failed",
                                None,
                            )
                            .await?;
                            return Ok(None);
                        }

                        let alt_v2_routers = registry_v2_router_addresses(self.chain_id);
                        if alt_v2_routers.is_empty() {
                            self.log_skip(SkipReason::BackrunBuildFailed, &err_msg);
                            self.mark_candidate_status(
                                selected_candidate_id.as_deref(),
                                "build_failed",
                                None,
                            )
                            .await?;
                            return Ok(None);
                        }

                        let mut fallback_errors: Vec<String> = Vec::new();
                        let recovered_backrun = 'fallback: {
                            for alt_router in alt_v2_routers {
                                let mut alt_observed = observed_swap.clone();
                                alt_observed.router_kind = RouterKind::V2Like;
                                alt_observed.router = alt_router;
                                alt_observed.v3_fees.clear();
                                alt_observed.v3_path = None;
                                let token_in = observed_swap
                                    .path
                                    .first()
                                    .copied()
                                    .unwrap_or(self.wrapped_native);
                                let token_out =
                                    observed_swap.path.last().copied().unwrap_or(target_token);
                                alt_observed.path = vec![token_in, token_out];

                                match self
                                    .build_backrun_tx(
                                        &alt_observed,
                                        &gas_fees,
                                        trade_balance,
                                        gas_limit_hint,
                                        front_run.as_ref().map(|f| f.expected_tokens),
                                        use_flashloan,
                                        0,
                                    )
                                    .await
                                {
                                    Ok(backrun) => break 'fallback Some((alt_router, backrun)),
                                    Err(inner) => {
                                        fallback_errors
                                            .push(format!("router={:#x}: {}", alt_router, inner));
                                    }
                                }
                            }
                            None
                        };

                        if let Some((alt_router, backrun)) = recovered_backrun {
                            tracing::debug!(
                                target: "strategy",
                                fallback_router = %format!("{:#x}", alt_router),
                                original_router = %format!("{:#x}", observed_swap.router),
                                "Recovered backrun via automatic V2 fallback route"
                            );
                            backrun
                        } else {
                            self.log_skip(
                                SkipReason::BackrunBuildFailed,
                                &format!(
                                    "{}; v2_fallback_failed=[{}]",
                                    err_msg,
                                    fallback_errors.join(" | ")
                                ),
                            );
                            self.mark_candidate_status(
                                selected_candidate_id.as_deref(),
                                "build_failed",
                                None,
                            )
                            .await?;
                            return Ok(None);
                        }
                    }
                }
            }
        };

        // EOA-owned swaps must remain EOA-owned. Wrapping an EOA request in the executor changes
        // msg.sender and therefore token custody/allowance semantics.
        let executor_request: Option<(Vec<u8>, TransactionRequest, B256)> = None;

        let bribe_wei = if let Some((_, req, _)) = executor_request.as_ref() {
            let backrun_native_value = backrun.request.value.unwrap_or(U256::ZERO);
            req.value
                .unwrap_or(U256::ZERO)
                .saturating_sub(backrun_native_value)
        } else if Some(backrun.to) == self.executor {
            backrun
                .request
                .input
                .clone()
                .into_input()
                .and_then(|input| {
                    UnifiedHardenedExecutor::executeBundleCall::abi_decode(&input)
                        .ok()
                        .map(|call| call.bribeAmount)
                })
                .unwrap_or(U256::ZERO)
        } else {
            U256::ZERO
        };
        let main_request_for_gas = executor_request.as_ref().map(|(_, req, _)| req.clone());
        let refined_bundle_gas = self.adaptive_min_bundle_gas_from_plan(
            min_bundle_gas,
            gas_limit_hint,
            &approvals,
            &front_run,
            &backrun,
            &main_request_for_gas,
        );
        let refined_bundle_gas_cost =
            U256::from(refined_bundle_gas).saturating_mul(U256::from(gas_fees.max_fee_per_gas));
        if wallet_chain_balance < refined_bundle_gas_cost {
            self.log_skip(
                SkipReason::InsufficientBalance,
                &format!(
                    "wallet={} below adaptive_min_bundle_gas_cost={} (gas={} max_fee={} phase=planned)",
                    wallet_chain_balance,
                    refined_bundle_gas_cost,
                    refined_bundle_gas,
                    gas_fees.max_fee_per_gas
                ),
            );
            self.mark_candidate_status(selected_candidate_id.as_deref(), "build_failed", None)
                .await?;
            return Ok(None);
        }

        // Flashloans remove principal requirement, but sender must still fund gas.
        // Keep real wallet balance in simulation overrides to avoid false
        // "insufficient MaxFeePerGas for sender balance" rejections.
        let sim_balance = wallet_chain_balance;

        let planned_hash = format!("{:#x}", backrun.hash);
        self.mark_candidate_status(
            selected_candidate_id.as_deref(),
            "planned",
            Some(&planned_hash),
        )
        .await?;

        Ok(Some(BundleParts {
            gas_fees,
            wallet_balance: wallet_chain_balance,
            sim_balance,
            attack_value_eth,
            bribe_wei,
            front_run,
            approvals,
            backrun,
            executor_request: executor_request.map(|(_, req, _)| req),
            candidate_id: selected_candidate_id,
            opportunity_id: opportunity_id.to_string(),
            source: source.to_string(),
        }))
    }

    async fn per_block_inputs(&self) -> Result<(GasFees, U256), AppError> {
        let block_number = self
            .current_block
            .load(std::sync::atomic::Ordering::Relaxed);
        {
            let cache = self.per_block_inputs.lock().await;
            if let Some(entry) = cache.as_ref()
                && entry.block_number == block_number
            {
                return Ok((entry.gas_fees.clone(), entry.wallet_balance));
            }
        }

        let (gas_fees, wallet_balance) = tokio::try_join!(
            self.gas_oracle.estimate_eip1559_fees(),
            self.portfolio.update_eth_balance(self.chain_id)
        )?;
        let calibrated = self.calibrated_risk_profile(&gas_fees);
        tracing::debug!(
            target: "risk_calibration",
            chain_id = self.chain_id,
            stress = calibrated.stress.as_str(),
            base_floor_bps = calibrated.base_floor_bps,
            cost_floor_bps = calibrated.cost_floor_bps,
            min_margin_bps = calibrated.min_margin_bps,
            liquidity_floor_ppm = calibrated.liquidity_ratio_floor_ppm,
            base_fee_gwei = (gas_fees.base_fee_per_gas as f64) / 1e9f64,
            next_base_fee_gwei = (gas_fees.next_base_fee_per_gas as f64) / 1e9f64,
            "Applied automatic risk calibration profile"
        );
        let mut cache = self.per_block_inputs.lock().await;
        *cache = Some(PerBlockInputs {
            block_number,
            gas_fees: gas_fees.clone(),
            wallet_balance,
        });
        Ok((gas_fees, wallet_balance))
    }

    #[cfg(test)]
    fn apply_nonce_plan(
        lease: &NonceLease,
        front_run: &mut Option<FrontRunTx>,
        approvals: &mut [ApproveTx],
        main: &mut TransactionRequest,
    ) -> Result<(), AppError> {
        let needed = 1 + front_run.is_some() as u64 + approvals.len() as u64;
        if needed > lease.count && lease.count != 0 {
            return Err(AppError::Strategy("nonce lease too small".into()));
        }
        let mut nonce_cursor = lease.base;
        for app in approvals.iter_mut() {
            app.request.nonce = Some(nonce_cursor);
            nonce_cursor = nonce_cursor.saturating_add(1);
        }
        if let Some(f) = front_run.as_mut() {
            f.request.nonce = Some(nonce_cursor);
            nonce_cursor = nonce_cursor.saturating_add(1);
        }
        main.nonce = Some(nonce_cursor);
        Ok(())
    }

    fn apply_nonce_plan_with_backrun(
        lease: &NonceLease,
        front_run: &mut Option<FrontRunTx>,
        approvals: &mut [ApproveTx],
        backrun: &mut BackrunTx,
        executor_request: &mut Option<TransactionRequest>,
    ) -> Result<TransactionRequest, AppError> {
        let needed = 1u64
            + front_run.is_some() as u64
            + approvals.len() as u64
            + backrun.leading_requests.len() as u64;
        if needed > lease.count && lease.count != 0 {
            return Err(AppError::Strategy("nonce lease too small".into()));
        }
        let mut nonce_cursor = lease.base;
        for app in approvals.iter_mut() {
            app.request.nonce = Some(nonce_cursor);
            nonce_cursor = nonce_cursor.saturating_add(1);
        }
        if let Some(f) = front_run.as_mut() {
            f.request.nonce = Some(nonce_cursor);
            nonce_cursor = nonce_cursor.saturating_add(1);
        }
        for leading in backrun.leading_requests.iter_mut() {
            leading.nonce = Some(nonce_cursor);
            nonce_cursor = nonce_cursor.saturating_add(1);
        }
        let mut main = executor_request
            .clone()
            .unwrap_or_else(|| backrun.request.clone());
        main.nonce = Some(nonce_cursor);
        if let Some(exec) = executor_request.as_mut() {
            exec.nonce = main.nonce;
        }
        backrun.request.nonce = main.nonce;
        Ok(main)
    }

    fn scoring_capital_value(backrun: &BackrunTx) -> U256 {
        if backrun.capital_value.is_zero() {
            backrun.request.value.unwrap_or(U256::ZERO)
        } else {
            backrun.capital_value
        }
    }

    async fn simulate_and_score(
        &self,
        mut bundle_requests: Vec<TransactionRequest>,
        overrides: StateOverridesBuilder,
        backrun: &BackrunTx,
        attack_value_eth: U256,
        bribe_wei: U256,
        wallet_chain_balance: U256,
        gas_limit_hint: u64,
        gas_fees: &GasFees,
        router: Address,
        ledger: &SimulationLedgerContext<'_>,
    ) -> Result<Option<ProfitOutcome>, AppError> {
        let signer_prefund_credit_wei =
            Self::signer_bundle_prefund_credit_wei(&bundle_requests, self.signer.address());
        let effective_wallet_chain_balance =
            wallet_chain_balance.saturating_add(signer_prefund_credit_wei);
        let signer_upfront_need = Self::signer_bundle_max_upfront_wei(
            &bundle_requests,
            self.signer.address(),
            gas_fees.max_fee_per_gas,
            gas_limit_hint,
        );
        if effective_wallet_chain_balance < signer_upfront_need {
            self.log_skip(
                SkipReason::InsufficientBalance,
                &format!(
                    "wallet={} prefund_credit={} effective_wallet={} below signer_bundle_max_upfront={} (phase=pre_sim)",
                    wallet_chain_balance,
                    signer_prefund_credit_wei,
                    effective_wallet_chain_balance,
                    signer_upfront_need
                ),
            );
            let reason = format!(
                "wallet={} prefund_credit={} effective_wallet={} below signer_bundle_max_upfront={} (phase=pre_sim)",
                wallet_chain_balance,
                signer_prefund_credit_wei,
                effective_wallet_chain_balance,
                signer_upfront_need
            );
            self.reject_simulated_candidate(ledger, "rejected", &reason, None)
                .await?;
            return Ok(None);
        }
        for req in bundle_requests.iter_mut() {
            self.populate_access_list(req).await;
        }
        let override_state = overrides.build();
        let simulation_requests = bundle_requests.clone();
        let bundle_sims = match retry_async(
            move |_| {
                let simulator = self.simulator.clone();
                let requests = simulation_requests.clone();
                let overrides = override_state.clone();
                async move {
                    simulator
                        .simulate_bundle_requests(&requests, Some(overrides))
                        .await
                }
            },
            2,
            std::time::Duration::from_millis(100),
        )
        .await
        {
            Ok(outcomes) => outcomes,
            Err(err) => {
                let reason = err.to_string();
                self.persist_simulation_failure(ledger, &reason, None, None, None)
                    .await?;
                return Err(err);
            }
        };
        if bundle_sims.len() != bundle_requests.len() {
            let detail = format!(
                "bundle sim outcome count mismatch expected={} got={}",
                bundle_requests.len(),
                bundle_sims.len()
            );
            self.log_skip(SkipReason::SimulationFailed, &detail);
            self.persist_simulation_failure(ledger, &detail, None, None, None)
                .await?;
            tracing::warn!(
                target: "simulation",
                expected = bundle_requests.len(),
                got = bundle_sims.len(),
                router = %format!("{:#x}", router),
                "bundle simulation returned unexpected number of outcomes"
            );
            return Ok(None);
        }
        if let Some((failed_idx, failure)) =
            bundle_sims.iter().enumerate().find(|(_, o)| !o.success)
        {
            let detail = failure
                .reason
                .clone()
                .unwrap_or_else(|| "bundle sim returned failure".to_string());
            let (
                failed_to,
                failed_to_addr,
                failed_gas,
                failed_value,
                failed_selector,
                failed_flashloan_asset,
                failed_flashloan_amount,
                failed_is_last,
            ) = if let Some(req) = bundle_requests.get(failed_idx) {
                let to_addr = match req.to.as_ref() {
                    Some(alloy::primitives::TxKind::Call(addr)) => Some(*addr),
                    _ => None,
                };
                let to = match req.to.as_ref() {
                    Some(alloy::primitives::TxKind::Call(addr)) => format!("{addr:#x}"),
                    Some(alloy::primitives::TxKind::Create) => "create".to_string(),
                    None => "none".to_string(),
                };
                let input = req.input.clone().into_input().unwrap_or_default();
                let selector = if input.len() >= 4 {
                    format!("0x{}", hex::encode(&input[..4]))
                } else {
                    "0x".to_string()
                };
                let mut flashloan_asset = "n/a".to_string();
                let mut flashloan_amount = U256::ZERO;
                if selector == "0x76ec49ba" {
                    if let Ok(decoded) =
                        UnifiedHardenedExecutor::executeFlashLoanCall::abi_decode(&input)
                    {
                        if let Some(asset) = decoded.assets.first().copied() {
                            flashloan_asset = format!("{asset:#x}");
                        }
                        if let Some(amount) = decoded.amounts.first().copied() {
                            flashloan_amount = amount;
                        }
                    }
                } else if selector == "0xba0eef35"
                    && let Ok(decoded) =
                        UnifiedHardenedExecutor::executeAaveFlashLoanSimpleCall::abi_decode(&input)
                {
                    flashloan_asset = format!("{:#x}", decoded.asset);
                    flashloan_amount = decoded.amount;
                }
                (
                    to,
                    to_addr,
                    req.gas.unwrap_or_default(),
                    req.value.unwrap_or(U256::ZERO),
                    selector,
                    flashloan_asset,
                    flashloan_amount,
                    failed_idx + 1 == bundle_requests.len(),
                )
            } else {
                (
                    "unknown".to_string(),
                    None,
                    0u64,
                    U256::ZERO,
                    "0x".to_string(),
                    "n/a".to_string(),
                    U256::ZERO,
                    false,
                )
            };
            let router_fail_attributed =
                Self::simulation_failure_is_router_attributable(&detail, failed_to_addr, router);
            if router_fail_attributed {
                self.record_router_sim(router, false);
            } else {
                tracing::trace!(
                    target: "simulation",
                    router = %format!("{:#x}", router),
                    fail_to = %failed_to,
                    detail = %detail,
                    "simulation failure not attributed to router risk score"
                );
            }
            self.log_skip(SkipReason::SimulationFailed, &detail);
            self.persist_simulation_failure(
                ledger,
                &detail,
                u64::try_from(failed_idx).ok(),
                Some(&failed_to),
                Some(&failed_selector),
            )
            .await?;
            if backrun.uses_flashloan
                && Self::simulation_failure_is_flashloan_insolvency_like(&detail)
                && let Ok(asset) = failed_flashloan_asset.parse::<Address>()
            {
                self.record_flashloan_insolvency(asset, &detail);
            }
            tracing::debug!(
                target: "simulation",
                fail_idx = failed_idx,
                fail_to = %failed_to,
                fail_gas = failed_gas,
                fail_value = %failed_value,
                fail_selector = %failed_selector,
                flashloan_asset = %failed_flashloan_asset,
                flashloan_amount = %failed_flashloan_amount,
                fail_is_last = failed_is_last,
                uses_flashloan = backrun.uses_flashloan,
                exec_to = %format!("{:#x}", backrun.to),
                router = %format!("{:#x}", router),
                out_token = %format!("{:#x}", backrun.expected_out_token),
                out_amount = %backrun.expected_out,
                "bundle_sim_failure_context"
            );
            tracing::warn!(
                target: "simulation",
                fail_idx = failed_idx,
                fail_to = %failed_to,
                detail = %detail,
                "Simulation reverted; dropping bundle to protect gas and maintain circuit breaker safety"
            );
            return Ok(None);
        }
        self.record_router_sim(router, true);
        self.mark_candidate_status(ledger.candidate_id, "simulated", ledger.planned_tx_hash)
            .await?;

        let simulated_settled_profit_amount = matching_settled_profit_amount(
            &bundle_sims,
            backrun.to,
            backrun.expected_out_token,
            self.wrapped_native,
        );
        let simulated_settled_profit_wei = if simulated_settled_profit_amount.is_zero() {
            U256::ZERO
        } else {
            let settlement_token = matching_settlement_price_token(
                &bundle_sims,
                backrun.to,
                backrun.expected_out_token,
                self.wrapped_native,
            );
            let Some(native_profit) = self
                .estimate_settlement_native_out(simulated_settled_profit_amount, settlement_token)
                .await
            else {
                self.log_skip(
                    SkipReason::ProfitOrGasGuard,
                    &format!(
                        "unpriced_simulated_profit token={:#x} amount={}",
                        settlement_token, simulated_settled_profit_amount
                    ),
                );
                let reason = format!(
                    "unpriced_simulated_profit token={:#x} amount={}",
                    settlement_token, simulated_settled_profit_amount
                );
                self.reject_simulated_candidate(ledger, "rejected", &reason, None)
                    .await?;
                return Ok(None);
            };
            native_profit
        };

        // Executor settlement is the simulated result. A successful simulation without a matching
        // ProfitSettled log must not fall back to a pre-victim quote.
        if requires_simulated_settlement(backrun, self.executor)
            && simulated_settled_profit_amount.is_zero()
        {
            self.log_skip(
                SkipReason::ProfitOrGasGuard,
                &format!(
                    "simulation_missing_positive_settlement token={:#x} flashloan={}",
                    backrun.expected_out_token, backrun.uses_flashloan
                ),
            );
            let reason = format!(
                "simulation_missing_positive_settlement token={:#x} flashloan={}",
                backrun.expected_out_token, backrun.uses_flashloan
            );
            self.reject_simulated_candidate(ledger, "rejected", &reason, None)
                .await?;
            return Ok(None);
        }

        // Victim transactions are simulated for state continuity but their gas is
        // paid by the victim, not by our signer. Charge only signer-owned requests.
        let simulated_signer_gas =
            Self::signer_paid_simulated_gas(&bundle_requests, &bundle_sims, self.signer.address());
        let gas_used_total = if simulated_signer_gas == 0 {
            Self::signer_gas_limit_fallback(&bundle_requests, self.signer.address(), gas_limit_hint)
        } else {
            simulated_signer_gas
        };
        let bundle_gas_limit = gas_used_total;

        // EIP-1559 effective fee actually paid: base_fee + min(tip, max_fee - base_fee).
        let paid_tip = gas_fees.max_priority_fee_per_gas.min(
            gas_fees
                .max_fee_per_gas
                .saturating_sub(gas_fees.base_fee_per_gas),
        );
        // Add a small drift multiplier (5%) to cushion basefee movement across a couple blocks.
        let paid_fee = gas_fees
            .base_fee_per_gas
            .saturating_add(paid_tip)
            .saturating_mul(105)
            .checked_div(100)
            .unwrap_or_else(|| gas_fees.base_fee_per_gas.saturating_add(paid_tip));
        let gas_cost_wei = U256::from(gas_used_total).saturating_mul(U256::from(paid_fee));
        if let Err(error) = self.safety_guard.check_transaction_gas(gas_cost_wei) {
            self.reject_simulated_candidate(
                ledger,
                "rejected",
                &format!("gas safety guard rejected gas_cost={gas_cost_wei}"),
                None,
            )
            .await?;
            return Err(error);
        }

        // Separate wallet funding from economic principal. Flashloan principal is
        // not required upfront, but it must still be removed from full swap output
        // before the result can be called profit.
        let backrun_value = Self::scoring_capital_value(backrun);
        let wallet_principal_wei =
            Self::wallet_principal_wei(backrun_value, bribe_wei, attack_value_eth);
        let upfront_need = Self::required_wallet_upfront_wei(
            backrun.uses_flashloan,
            wallet_principal_wei,
            bribe_wei,
            gas_cost_wei,
        );
        if effective_wallet_chain_balance < upfront_need {
            self.log_skip(
                SkipReason::InsufficientBalance,
                &format!(
                    "need {} wei (principal+bribe+gas; flashloan={}) have wallet={} prefund_credit={} effective_wallet={}",
                    upfront_need,
                    backrun.uses_flashloan,
                    wallet_chain_balance,
                    signer_prefund_credit_wei,
                    effective_wallet_chain_balance
                ),
            );
            let reason = format!(
                "need {} wei (principal+bribe+gas; flashloan={}) have wallet={} prefund_credit={} effective_wallet={}",
                upfront_need,
                backrun.uses_flashloan,
                wallet_chain_balance,
                signer_prefund_credit_wei,
                effective_wallet_chain_balance
            );
            self.reject_simulated_candidate(ledger, "rejected", &reason, None)
                .await?;
            return Ok(None);
        }
        let native_out = if simulated_settled_profit_wei.is_zero() {
            let Some(simulated_out) = simulated_own_capital_amount_out(&bundle_sims) else {
                let reason =
                    "successful own-capital simulation did not return a simulated output amount";
                self.log_skip(SkipReason::ProfitOrGasGuard, reason);
                self.reject_simulated_candidate(ledger, "rejected", reason, None)
                    .await?;
                return Ok(None);
            };
            let scored_out = simulated_out;
            let Some(native_out) = self
                .estimate_settlement_native_out(scored_out, backrun.expected_out_token)
                .await
            else {
                let reason = format!(
                    "unpriced_settlement_token_out token={:#x} amount={}",
                    backrun.expected_out_token, scored_out
                );
                self.log_skip(SkipReason::ProfitOrGasGuard, &reason);
                self.reject_simulated_candidate(ledger, "rejected", &reason, None)
                    .await?;
                return Ok(None);
            };
            native_out
        } else {
            U256::ZERO
        };
        let economic_principal_wei =
            Self::economic_principal_wei(wallet_principal_wei, backrun.flashloan_principal);
        let flashloan_premium_native_wei = if backrun.flashloan_premium.is_zero() {
            U256::ZERO
        } else {
            let Some(value) = self
                .estimate_settlement_native_out(
                    backrun.flashloan_premium,
                    backrun.expected_out_token,
                )
                .await
            else {
                self.log_skip(
                    SkipReason::ProfitOrGasGuard,
                    &format!(
                        "unpriced_flashloan_premium token={:#x} amount={}",
                        backrun.expected_out_token, backrun.flashloan_premium
                    ),
                );
                let reason = format!(
                    "unpriced_flashloan_premium token={:#x} amount={}",
                    backrun.expected_out_token, backrun.flashloan_premium
                );
                self.reject_simulated_candidate(ledger, "rejected", &reason, None)
                    .await?;
                return Ok(None);
            };
            value
        };
        // ProfitSettled is emitted after principal and provider premium have been repaid. Prefer
        // that definitive stateful result over pre-victim route quotes whenever it is available.
        let (gross_profit_wei, charged_flashloan_premium) =
            if simulated_settled_profit_wei.is_zero() {
                (
                    native_out.saturating_sub(economic_principal_wei),
                    flashloan_premium_native_wei,
                )
            } else {
                (simulated_settled_profit_wei, U256::ZERO)
            };

        let effective_cost_wei =
            Self::direct_execution_cost_wei(gas_cost_wei, bribe_wei, charged_flashloan_premium);
        if effective_cost_wei >= gross_profit_wei {
            let shortfall_wei = effective_cost_wei.saturating_sub(gross_profit_wei);
            let reason = format!(
                "Direct execution costs >= gross profit quoted_profit={} gas_cost={} execution_cost={} shortfall={}",
                gross_profit_wei, gas_cost_wei, effective_cost_wei, shortfall_wei
            );
            self.log_skip(SkipReason::ProfitOrGasGuard, &reason);
            self.reject_simulated_candidate(
                ledger,
                "rejected",
                &reason,
                Some(&ProfitGuardScore {
                    quoted_profit_wei: gross_profit_wei,
                    gas_cost_wei,
                    execution_cost_wei: effective_cost_wei,
                    shortfall_wei,
                }),
            )
            .await?;
            return Ok(None);
        }

        let net_profit_wei = gross_profit_wei.saturating_sub(effective_cost_wei);
        let native_symbol = crate::common::constants::native_symbol_for_chain(self.chain_id);
        let price_symbol = format!("{native_symbol}USD");
        let eth_quote = match self.price_feed.get_price(&price_symbol).await {
            Ok(q) => q,
            Err(e) => {
                tracing::warn!(
                    target: "price_feed",
                    error = %e,
                    symbol = %price_symbol,
                    "Price fetch failed; continuing with placeholder quote"
                );
                PriceQuote {
                    price: 0.0,
                    source: "unavailable".into(),
                }
            }
        };
        let base_profit_floor = StrategyExecutor::dynamic_profit_floor(wallet_chain_balance);
        let extra_costs = bribe_wei.saturating_add(charged_flashloan_premium);
        let min_usd_floor_wei = self.min_usd_floor_wei(eth_quote.price);
        let adaptive_base_bps = self.adaptive_base_floor_bps(gas_fees);
        let adaptive_cost_bps = self.adaptive_cost_floor_bps(gas_fees);
        let profit_floor = self.dynamic_policy_profit_floor_with_costs(
            wallet_chain_balance,
            gas_cost_wei,
            extra_costs,
            gas_fees,
            min_usd_floor_wei,
        );
        let profit_if_included_wei = net_profit_wei.saturating_sub(profit_floor);
        let inclusion_probability_bps = self.inclusion_probability_bps(gas_fees);
        let cost_if_failed_wei =
            self.failure_cost_wei(gas_cost_wei, extra_costs, backrun.uses_flashloan);
        let to_i256 = |value: U256| {
            if value > U256::from(i128::MAX as u128) {
                I256::from_raw(U256::from(i128::MAX as u128))
            } else {
                I256::from_raw(U256::from(value.to::<u128>()))
            }
        };
        let expected_net_wei = (to_i256(profit_if_included_wei)
            * I256::from_raw(U256::from(inclusion_probability_bps))
            - to_i256(cost_if_failed_wei)
                * I256::from_raw(U256::from(
                    10_000u64.saturating_sub(inclusion_probability_bps),
                )))
            / I256::from_raw(U256::from(10_000u64));

        if expected_net_wei <= I256::ZERO {
            self.log_skip(
                SkipReason::ProfitOrGasGuard,
                &format!(
                    "expected_net={} <= 0 (net={} floor={} profit_if_included={} cost_if_failed={} p_inclusion_bps={} base_floor={} gas_cost={} extra_costs={} base_bps={} cost_bps={} min_usd_floor={})",
                    expected_net_wei,
                    net_profit_wei,
                    profit_floor,
                    profit_if_included_wei,
                    cost_if_failed_wei,
                    inclusion_probability_bps,
                    base_profit_floor,
                    gas_cost_wei,
                    extra_costs,
                    adaptive_base_bps,
                    adaptive_cost_bps,
                    min_usd_floor_wei.unwrap_or(U256::ZERO)
                ),
            );
            let reason = format!(
                "expected_net={} <= 0 (net={} floor={} profit_if_included={} cost_if_failed={} p_inclusion_bps={} base_floor={} gas_cost={} extra_costs={} base_bps={} cost_bps={} min_usd_floor={})",
                expected_net_wei,
                net_profit_wei,
                profit_floor,
                profit_if_included_wei,
                cost_if_failed_wei,
                inclusion_probability_bps,
                base_profit_floor,
                gas_cost_wei,
                extra_costs,
                adaptive_base_bps,
                adaptive_cost_bps,
                min_usd_floor_wei.unwrap_or(U256::ZERO)
            );
            self.reject_simulated_candidate(
                ledger,
                "rejected",
                &reason,
                Some(&ProfitGuardScore {
                    quoted_profit_wei: gross_profit_wei,
                    gas_cost_wei,
                    execution_cost_wei: effective_cost_wei,
                    shortfall_wei: profit_floor.saturating_sub(net_profit_wei),
                }),
            )
            .await?;
            return Ok(None);
        }

        if !self.gas_ratio_ok_with_fees(
            gas_cost_wei,
            gross_profit_wei,
            wallet_chain_balance,
            gas_fees,
        ) && !self.runtime.testnet_force_execution
        {
            let reason = format!(
                "Bad Risk/Reward quoted_profit={} gas_cost={} execution_cost={}",
                gross_profit_wei, gas_cost_wei, effective_cost_wei
            );
            self.log_skip(SkipReason::ProfitOrGasGuard, &reason);
            self.reject_simulated_candidate(
                ledger,
                "rejected",
                &reason,
                Some(&ProfitGuardScore {
                    quoted_profit_wei: gross_profit_wei,
                    gas_cost_wei,
                    execution_cost_wei: effective_cost_wei,
                    shortfall_wei: effective_cost_wei.saturating_sub(gross_profit_wei),
                }),
            )
            .await?;
            return Ok(None);
        }

        let profit_eth_f64 = self.amount_to_display(gross_profit_wei, self.wrapped_native);
        let gas_cost_eth_f64 = self.amount_to_display(gas_cost_wei, self.wrapped_native);
        let net_profit_eth_f64 = self.amount_to_display(net_profit_wei, self.wrapped_native);

        Ok(Some(ProfitOutcome {
            bundle_gas_limit,
            gas_cost_wei,
            gross_profit_wei,
            net_profit_wei,
            bribe_wei,
            flashloan_premium_wei: flashloan_premium_native_wei,
            effective_cost_wei,
            profit_eth_f64,
            gas_cost_eth_f64,
            net_profit_eth_f64,
            eth_quote,
        }))
    }
}

struct BundleParts {
    gas_fees: GasFees,
    wallet_balance: U256,
    sim_balance: U256,
    attack_value_eth: U256,
    bribe_wei: U256,
    front_run: Option<FrontRunTx>,
    approvals: Vec<ApproveTx>,
    backrun: BackrunTx,
    executor_request: Option<TransactionRequest>,
    candidate_id: Option<String>,
    opportunity_id: String,
    source: String,
}

struct SimulationLedgerContext<'a> {
    opportunity_id: Option<&'a str>,
    candidate_id: Option<&'a str>,
    strategy: &'a str,
    source: &'a str,
    planned_tx_hash: Option<&'a str>,
}

fn settlement_token_matches(expected: Address, observed: Address, wrapped_native: Address) -> bool {
    if observed == expected {
        return true;
    }
    let expected_native = expected == wrapped_native || expected.is_zero();
    let observed_native = observed == wrapped_native || observed.is_zero();
    expected_native && observed_native
}

fn matching_settled_profits(
    simulations: &[crate::services::strategy::simulation::SimulationOutcome],
    emitter: Address,
    expected_token: Address,
    wrapped_native: Address,
) -> impl Iterator<Item = &crate::services::strategy::simulation::SettledProfit> {
    simulations
        .iter()
        .flat_map(|simulation| simulation.settled_profits.iter())
        .filter(move |profit| {
            profit.emitter == emitter
                && settlement_token_matches(expected_token, profit.token, wrapped_native)
        })
}

fn matching_settled_profit_amount(
    simulations: &[crate::services::strategy::simulation::SimulationOutcome],
    emitter: Address,
    expected_token: Address,
    wrapped_native: Address,
) -> U256 {
    matching_settled_profits(simulations, emitter, expected_token, wrapped_native)
        .fold(U256::ZERO, |total, profit| {
            total.saturating_add(profit.amount)
        })
}

fn matching_settlement_price_token(
    simulations: &[crate::services::strategy::simulation::SimulationOutcome],
    emitter: Address,
    expected_token: Address,
    wrapped_native: Address,
) -> Address {
    matching_settled_profits(simulations, emitter, expected_token, wrapped_native)
        .map(|profit| profit.token)
        .find(|token| token.is_zero() || *token == wrapped_native)
        .unwrap_or(expected_token)
}

fn requires_simulated_settlement(backrun: &BackrunTx, executor: Option<Address>) -> bool {
    backrun.uses_flashloan || executor == Some(backrun.to)
}

struct ProfitGuardScore {
    quoted_profit_wei: U256,
    gas_cost_wei: U256,
    execution_cost_wei: U256,
    shortfall_wei: U256,
}

impl ProfitGuardScore {
    fn from_outcome(profit: &ProfitOutcome) -> Self {
        Self {
            quoted_profit_wei: profit.gross_profit_wei,
            gas_cost_wei: profit.gas_cost_wei,
            execution_cost_wei: profit.effective_cost_wei,
            shortfall_wei: U256::ZERO,
        }
    }
}

fn work_outcome_is_submission(tx_hash: &str) -> bool {
    !tx_hash.starts_with("shadow:")
}

fn bot_trapping_should_plan(sandwich_attacks_enabled: bool) -> bool {
    sandwich_attacks_enabled
}

fn mev_share_plan_is_executable(
    _executor_request_present: bool,
    _approval_count: usize,
    _leading_count: usize,
) -> bool {
    // First-boot own-capital V2 roundtrips carry leading signer swaps and optional
    // approvals. Those requests are planned and simulated with the reverse swap.
    true
}

fn decode_v2_amount_out(return_data: &[u8]) -> Option<U256> {
    if return_data.len() == 32 {
        return Some(U256::from_be_slice(return_data));
    }
    if return_data.len() < 64 {
        return None;
    }
    let offset = usize::try_from(U256::from_be_slice(&return_data[..32])).ok()?;
    if offset.checked_add(32)? > return_data.len() {
        return None;
    }
    let len = usize::try_from(U256::from_be_slice(&return_data[offset..offset + 32])).ok()?;
    if len == 0 {
        return None;
    }
    let last_start = offset
        .checked_add(32)?
        .checked_add(len.checked_sub(1)?.checked_mul(32)?)?;
    let last_end = last_start.checked_add(32)?;
    if last_end > return_data.len() {
        return None;
    }
    Some(U256::from_be_slice(&return_data[last_start..last_end]))
}

fn simulated_own_capital_amount_out(
    simulations: &[crate::services::strategy::simulation::SimulationOutcome],
) -> Option<U256> {
    simulations
        .iter()
        .rev()
        .find_map(|simulation| decode_v2_amount_out(&simulation.return_data))
}

struct ProfitOutcome {
    bundle_gas_limit: u64,
    gas_cost_wei: U256,
    gross_profit_wei: U256,
    net_profit_wei: U256,
    bribe_wei: U256,
    flashloan_premium_wei: U256,
    effective_cost_wei: U256,
    profit_eth_f64: f64,
    gas_cost_eth_f64: f64,
    net_profit_eth_f64: f64,
    eth_quote: PriceQuote,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::constants::default_uniswap_v2_router;
    use crate::services::strategy::execution::strategy::dummy_executor_for_tests;
    use crate::services::strategy::routers::UniV2Router;
    use alloy::rpc::types::eth::TransactionRequest;
    use alloy_sol_types::SolCall;

    #[test]
    fn apply_nonce_plan_orders_txes() {
        let lease = NonceLease {
            block: 1,
            base: 7,
            count: 3,
        };
        let mut front = Some(FrontRunTx {
            raw: Vec::new(),
            hash: B256::ZERO,
            to: Address::ZERO,
            value: U256::ZERO,
            request: TransactionRequest::default(),
            expected_tokens: U256::ZERO,
            input_token: Address::ZERO,
            input_amount: U256::ZERO,
        });
        let mut approvals = vec![ApproveTx {
            raw: Vec::new(),
            request: TransactionRequest::default(),
            token: Address::ZERO,
            spender: Address::ZERO,
            amount: U256::ZERO,
        }];
        let mut main = TransactionRequest::default();

        StrategyExecutor::apply_nonce_plan(&lease, &mut front, approvals.as_mut_slice(), &mut main)
            .unwrap();

        assert_eq!(approvals[0].request.nonce, Some(7));
        assert_eq!(front.unwrap().request.nonce, Some(8));
        assert_eq!(main.nonce, Some(9));
    }

    #[test]
    fn apply_nonce_plan_handles_single_tx() {
        let lease = NonceLease {
            block: 1,
            base: 42,
            count: 1,
        };
        let mut main = TransactionRequest::default();
        let mut approvals = Vec::new();
        StrategyExecutor::apply_nonce_plan(&lease, &mut None, approvals.as_mut_slice(), &mut main)
            .unwrap();
        assert_eq!(main.nonce, Some(42));
    }

    #[test]
    fn apply_nonce_plan_places_eoa_follow_ups_before_reverse() {
        let lease = NonceLease {
            block: 1,
            base: 20,
            count: 3,
        };
        let mut backrun = BackrunTx {
            raw: Vec::new(),
            hash: B256::ZERO,
            to: Address::ZERO,
            value: U256::ZERO,
            request: TransactionRequest::default(),
            expected_out: U256::ZERO,
            expected_out_token: Address::ZERO,
            unwrap_to_native: true,
            uses_flashloan: false,
            flashloan_principal: U256::ZERO,
            flashloan_premium: U256::ZERO,
            flashloan_overhead_gas: 0,
            router_kind: RouterKind::V2Like,
            route_plan: None,
            capital_value: U256::from(5u64),
            leading_requests: vec![TransactionRequest::default(), TransactionRequest::default()],
        };
        let mut approvals = Vec::new();
        let main = StrategyExecutor::apply_nonce_plan_with_backrun(
            &lease,
            &mut None,
            approvals.as_mut_slice(),
            &mut backrun,
            &mut None,
        )
        .expect("nonce plan");
        assert_eq!(backrun.leading_requests[0].nonce, Some(20));
        assert_eq!(backrun.leading_requests[1].nonce, Some(21));
        assert_eq!(main.nonce, Some(22));
        assert_eq!(backrun.request.nonce, Some(22));
    }

    #[test]
    fn scoring_uses_forward_capital_when_reverse_request_has_zero_value() {
        let backrun = BackrunTx {
            raw: Vec::new(),
            hash: B256::ZERO,
            to: Address::ZERO,
            value: U256::ZERO,
            request: TransactionRequest {
                value: Some(U256::ZERO),
                ..Default::default()
            },
            expected_out: U256::from(9u64),
            expected_out_token: Address::ZERO,
            unwrap_to_native: true,
            uses_flashloan: false,
            flashloan_principal: U256::ZERO,
            flashloan_premium: U256::ZERO,
            flashloan_overhead_gas: 0,
            router_kind: RouterKind::V2Like,
            route_plan: None,
            capital_value: U256::from(7u64),
            leading_requests: Vec::new(),
        };
        assert_eq!(
            StrategyExecutor::scoring_capital_value(&backrun),
            U256::from(7u64)
        );
    }

    #[test]
    fn liquidation_signal_requires_a_liquidation_selector() {
        let liquidation = {
            let hash = keccak256("liquidationCall(address,address,address,uint256,bool)");
            hash[..4].to_vec()
        };
        let supply = {
            let hash = keccak256("supply(address,uint256,address,uint16)");
            hash[..4].to_vec()
        };
        assert!(StrategyExecutor::liquidation_signal_from_input(
            &liquidation
        ));
        assert!(!StrategyExecutor::liquidation_signal_from_input(&supply));
        assert!(!StrategyExecutor::liquidation_signal_from_input(&[]));
    }

    #[test]
    fn required_wallet_upfront_includes_principal_without_flashloan() {
        let upfront = StrategyExecutor::required_wallet_upfront_wei(
            false,
            U256::from(100u64),
            U256::from(10u64),
            U256::from(5u64),
        );
        assert_eq!(upfront, U256::from(115u64));
    }

    #[test]
    fn required_wallet_upfront_excludes_principal_with_flashloan() {
        let upfront = StrategyExecutor::required_wallet_upfront_wei(
            true,
            U256::from(100u64),
            U256::from(10u64),
            U256::from(5u64),
        );
        assert_eq!(upfront, U256::from(15u64));
    }

    #[test]
    fn principal_accounting_separates_bribe_and_flashloan_funding() {
        // The transaction carries 110: 100 trade capital plus a 10 bribe.
        let wallet_principal = StrategyExecutor::wallet_principal_wei(
            U256::from(110u64),
            U256::from(10u64),
            U256::from(20u64),
        );
        assert_eq!(wallet_principal, U256::from(120u64));

        // Borrowed principal is excluded from upfront funding but included in the
        // economic input subtracted from full swap output.
        let economic = StrategyExecutor::economic_principal_wei(U256::ZERO, U256::from(1_000u64));
        assert_eq!(economic, U256::from(1_000u64));
    }

    #[test]
    fn direct_execution_costs_are_summed_once() {
        let costs = StrategyExecutor::direct_execution_cost_wei(
            U256::from(100u64),
            U256::from(20u64),
            U256::from(3u64),
        );
        assert_eq!(costs, U256::from(123u64));
    }

    #[test]
    fn simulated_gas_charges_only_signer_owned_transactions() {
        use crate::services::strategy::simulation::SimulationOutcome;

        let signer = Address::from([0x11; 20]);
        let victim = Address::from([0x22; 20]);
        let requests = vec![
            TransactionRequest {
                from: Some(victim),
                ..Default::default()
            },
            TransactionRequest {
                from: Some(signer),
                ..Default::default()
            },
        ];
        let simulations = vec![
            SimulationOutcome {
                success: true,
                gas_used: 500_000,
                return_data: Vec::new(),
                reason: None,
                settled_profits: Vec::new(),
            },
            SimulationOutcome {
                success: true,
                gas_used: 125_000,
                return_data: Vec::new(),
                reason: None,
                settled_profits: Vec::new(),
            },
        ];

        assert_eq!(
            StrategyExecutor::signer_paid_simulated_gas(&requests, &simulations, signer),
            125_000
        );
    }

    #[test]
    fn signer_gas_fallback_applies_shared_hint_only_once() {
        let signer = Address::from([0x11; 20]);
        let requests = vec![
            TransactionRequest {
                from: Some(signer),
                gas: None,
                ..Default::default()
            },
            TransactionRequest {
                from: Some(signer),
                gas: None,
                ..Default::default()
            },
            TransactionRequest {
                from: Some(signer),
                gas: Some(25_000),
                ..Default::default()
            },
        ];

        assert_eq!(
            StrategyExecutor::signer_gas_limit_fallback(&requests, signer, 100_000),
            125_000
        );
    }

    #[test]
    fn signer_bundle_max_upfront_sums_only_signer_requests() {
        let signer = Address::from([0x11; 20]);
        let other = Address::from([0x22; 20]);
        let req_a = TransactionRequest {
            from: Some(signer),
            gas: Some(100_000),
            max_fee_per_gas: Some(10),
            value: Some(U256::from(50u64)),
            ..Default::default()
        };
        let req_b = TransactionRequest {
            from: Some(other),
            gas: Some(500_000),
            max_fee_per_gas: Some(100),
            value: Some(U256::from(999u64)),
            ..Default::default()
        };
        let req_c = TransactionRequest {
            from: Some(signer),
            gas: Some(200_000),
            max_fee_per_gas: Some(20),
            value: Some(U256::from(70u64)),
            ..Default::default()
        };
        let total = StrategyExecutor::signer_bundle_max_upfront_wei(
            &[req_a, req_b, req_c],
            signer,
            1,
            210_000,
        );
        // (100_000*10 + 50) + (200_000*20 + 70) = 5_000_120
        assert_eq!(total, U256::from(5_000_120u64));
    }

    #[test]
    fn signer_bundle_prefund_credit_counts_only_pre_signer_transfers_to_signer() {
        let signer = Address::from([0x11; 20]);
        let user_a = Address::from([0x22; 20]);
        let user_b = Address::from([0x33; 20]);
        let req_a = TransactionRequest {
            from: Some(user_a),
            to: Some(TxKind::Call(signer)),
            value: Some(U256::from(25u64)),
            ..Default::default()
        };
        let req_b = TransactionRequest {
            from: Some(user_b),
            to: Some(TxKind::Call(signer)),
            value: Some(U256::from(75u64)),
            ..Default::default()
        };
        let signer_req = TransactionRequest {
            from: Some(signer),
            to: Some(TxKind::Call(user_a)),
            value: Some(U256::from(1u64)),
            ..Default::default()
        };
        let after_signer_credit = TransactionRequest {
            from: Some(user_a),
            to: Some(TxKind::Call(signer)),
            value: Some(U256::from(10_000u64)),
            ..Default::default()
        };

        let credit = StrategyExecutor::signer_bundle_prefund_credit_wei(
            &[req_a, req_b, signer_req, after_signer_credit],
            signer,
        );
        assert_eq!(credit, U256::from(100u64));
    }

    #[test]
    fn signer_bundle_prefund_credit_ignores_unknown_sender_and_non_signer_targets() {
        let signer = Address::from([0x11; 20]);
        let other = Address::from([0x22; 20]);
        let third = Address::from([0x33; 20]);
        let unknown_sender = TransactionRequest {
            from: None,
            to: Some(TxKind::Call(signer)),
            value: Some(U256::from(500u64)),
            ..Default::default()
        };
        let wrong_target = TransactionRequest {
            from: Some(other),
            to: Some(TxKind::Call(third)),
            value: Some(U256::from(600u64)),
            ..Default::default()
        };
        let zero_value = TransactionRequest {
            from: Some(other),
            to: Some(TxKind::Call(signer)),
            value: Some(U256::ZERO),
            ..Default::default()
        };

        let credit = StrategyExecutor::signer_bundle_prefund_credit_wei(
            &[unknown_sender, wrong_target, zero_value],
            signer,
        );
        assert_eq!(credit, U256::ZERO);
    }

    #[tokio::test]
    async fn signal_scan_cooldown_is_executor_local() {
        let exec_a = dummy_executor_for_tests().await;
        let exec_b = dummy_executor_for_tests().await;
        let now = 1_700_000_000u64;

        assert!(exec_a.should_run_signal_scan(false, now));
        // Separate executor should not be throttled by another instance.
        assert!(exec_b.should_run_signal_scan(false, now));
        // Same executor should still obey cooldown.
        assert!(!exec_a.should_run_signal_scan(false, now));
    }

    #[test]
    fn simulation_failure_attribution_ignores_non_router_target_even_on_revert_text() {
        let router = Address::from([0x11; 20]);
        let other = Address::from([0x22; 20]);
        let detail = "execution reverted: TRANSFER_FAILED";

        let attributed = StrategyExecutor::simulation_failure_is_router_attributable(
            detail,
            Some(other),
            router,
        );
        assert!(!attributed);
    }

    #[test]
    fn simulation_failure_attribution_counts_router_target() {
        let router = Address::from([0x11; 20]);
        let detail = "execution reverted: TRANSFER_FAILED";

        let attributed = StrategyExecutor::simulation_failure_is_router_attributable(
            detail,
            Some(router),
            router,
        );
        assert!(attributed);
    }

    #[test]
    fn simulation_failure_attribution_uses_heuristics_only_when_target_unknown() {
        let router = Address::from([0x11; 20]);
        let detail = "execution reverted: insufficient output amount";

        let attributed =
            StrategyExecutor::simulation_failure_is_router_attributable(detail, None, router);
        assert!(attributed);
    }

    #[test]
    fn simulation_failure_attribution_excludes_infra_markers() {
        let router = Address::from([0x11; 20]);
        let detail = "timeout while waiting for upstream";

        let attributed =
            StrategyExecutor::simulation_failure_is_router_attributable(detail, None, router);
        assert!(!attributed);
    }

    #[tokio::test]
    async fn adaptive_min_bundle_gas_avoids_flashloan_overhead_double_count_when_gas_is_set() {
        let exec = dummy_executor_for_tests().await;
        let backrun = BackrunTx {
            raw: Vec::new(),
            hash: B256::ZERO,
            to: Address::from([0x33; 20]),
            value: U256::ZERO,
            request: TransactionRequest {
                gas: Some(500_000),
                ..Default::default()
            },
            expected_out: U256::ZERO,
            expected_out_token: Address::ZERO,
            unwrap_to_native: false,
            uses_flashloan: true,
            flashloan_principal: U256::from(1_000u64),
            flashloan_premium: U256::ZERO,
            flashloan_overhead_gas: 200_000,
            router_kind: crate::services::strategy::decode::RouterKind::V2Like,
            route_plan: None,
            capital_value: U256::ZERO,
            leading_requests: Vec::new(),
        };

        let planned =
            exec.adaptive_min_bundle_gas_from_plan(120_000, 220_000, &[], &None, &backrun, &None);

        // 500k main gas with 5% headroom; no extra flashloan overhead should be added.
        assert_eq!(planned, 525_000);
    }

    #[tokio::test]
    async fn adaptive_min_bundle_gas_includes_eoa_leading_swaps() {
        let exec = dummy_executor_for_tests().await;
        let mut backrun = executor_backrun(
            Address::from([0x33; 20]),
            Address::from([0x44; 20]),
            U256::ZERO,
        );
        backrun.request.gas = Some(180_000);
        backrun.leading_requests = vec![
            TransactionRequest {
                gas: Some(180_000),
                ..Default::default()
            },
            TransactionRequest {
                gas: Some(70_000),
                ..Default::default()
            },
        ];

        let planned =
            exec.adaptive_min_bundle_gas_from_plan(120_000, 220_000, &[], &None, &backrun, &None);
        // 180k + 70k leading + 180k reverse, plus 5% headroom.
        assert_eq!(planned, 451_500);
    }

    fn sample_swap(router_kind: RouterKind, amount_in: U256, min_out: U256) -> ObservedSwap {
        ObservedSwap {
            router: Address::repeat_byte(0x11),
            path: vec![Address::repeat_byte(0x22), Address::repeat_byte(0x33)],
            v3_fees: if router_kind == RouterKind::V3Like {
                vec![3000]
            } else {
                Vec::new()
            },
            v3_path: None,
            v4_path: Vec::new(),
            amount_in,
            min_out,
            recipient: Address::ZERO,
            router_kind,
        }
    }

    fn fixture_tx() -> Transaction {
        serde_json::from_value(serde_json::json!({
            "hash": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "nonce": "0x1",
            "blockHash": null,
            "blockNumber": null,
            "transactionIndex": null,
            "from": "0x1111111111111111111111111111111111111111",
            "to": "0x2222222222222222222222222222222222222222",
            "value": "0x0",
            "gas": "0x5208",
            "gasPrice": "0x1",
            "input": "0x38ed1739",
            "v": "0x1b",
            "r": "0x1",
            "s": "0x1",
            "type": "0x0"
        }))
        .expect("fixture tx")
    }

    #[tokio::test]
    async fn jit_liquidity_returns_none_without_executor_and_does_not_submit() {
        let executor = dummy_executor_for_tests().await;
        let observed = sample_swap(
            RouterKind::V3Like,
            U256::from(10_000_000_000_000_000_000u64),
            U256::from(1u64),
        );
        let tx = fixture_tx();

        let submitted = executor
            .try_jit_liquidity(&observed, &tx, std::time::Instant::now())
            .await
            .expect("jit should not error");

        assert!(
            submitted.is_none(),
            "JIT must not submit when no executor is configured"
        );
        assert!(
            StrategyExecutor::jit_liquidity_missing_executor_capability()
                .contains("until the source contract is redeployed")
        );
        assert!(
            StrategyExecutor::jit_live_executor_missing_open_entry().contains("executeOpenBundle")
        );
        assert!(executor.dry_run);
    }

    #[tokio::test]
    async fn jit_liquidity_skips_non_v3_and_still_returns_none_for_small_v3() {
        let executor = dummy_executor_for_tests().await;
        let small_v3 = sample_swap(
            RouterKind::V3Like,
            U256::from(100_000_000_000_000_000u64),
            U256::from(1u64),
        );
        let large_v2 = sample_swap(
            RouterKind::V2Like,
            U256::from(10_000_000_000_000_000_000u64),
            U256::from(1u64),
        );
        let tx = fixture_tx();

        assert!(
            executor
                .try_jit_liquidity(&small_v3, &tx, std::time::Instant::now())
                .await
                .expect("small jit candidate")
                .is_none()
        );
        assert!(
            executor
                .try_jit_liquidity(&large_v2, &tx, std::time::Instant::now())
                .await
                .expect("v2 jit candidate")
                .is_none()
        );
    }

    #[tokio::test]
    async fn jit_liquidity_skips_when_live_executor_lacks_open_entry() {
        let mut executor = dummy_executor_for_tests().await;
        executor.executor = Some(Address::repeat_byte(0x77));
        let observed = sample_swap(
            RouterKind::V3Like,
            U256::from(10_000_000_000_000_000_000u64),
            U256::from(1u64),
        );
        let tx = fixture_tx();
        assert!(
            executor
                .try_jit_liquidity(&observed, &tx, std::time::Instant::now())
                .await
                .expect("live executor probe")
                .is_none()
        );
    }

    #[tokio::test]
    async fn unguarded_competitor_swap_detects_near_zero_min_out() {
        let executor = dummy_executor_for_tests().await;
        let unguarded = sample_swap(
            RouterKind::V2Like,
            U256::from(5_000_000_000_000_000_000u64),
            U256::from(1u64),
        );
        let guarded = sample_swap(
            RouterKind::V2Like,
            U256::from(5_000_000_000_000_000_000u64),
            U256::from(10_000u64),
        );

        assert!(executor.is_unguarded_competitor_swap(&unguarded));
        assert!(!executor.is_unguarded_competitor_swap(&guarded));
        let zero_min = sample_swap(
            RouterKind::V3Like,
            U256::from(5_000_000_000_000_000_000u64),
            U256::ZERO,
        );
        assert!(executor.is_unguarded_competitor_swap(&zero_min));
    }

    #[tokio::test]
    async fn measurement_ledger_persists_decoded_plan_and_failed_simulation() {
        let exec = dummy_executor_for_tests().await;
        let router = default_uniswap_v2_router(1).expect("mainnet v2 router");
        let token = Address::repeat_byte(0x44);
        let recipient = Address::repeat_byte(0x55);
        let amount_in = U256::from(1_000_000_000_000_000_000u64);
        let min_out = U256::from(900_000_000_000_000_000u64);
        let call = UniV2Router::swapExactETHForTokensCall {
            amountOutMin: min_out,
            path: vec![exec.wrapped_native, token],
            to: recipient,
            deadline: U256::from(u64::MAX),
        };

        let observed = match exec.decode_observed_swap_for_router_call(
            router,
            &call.abi_encode(),
            amount_in,
            "mempool_decoded",
            "mempool",
            true,
        ) {
            SwapDecodeOutcome::Observed(observed) => observed,
            SwapDecodeOutcome::Skip
            | SwapDecodeOutcome::UnknownRouter
            | SwapDecodeOutcome::DecodeFailed => {
                panic!("expected a decoded V2 swap from known calldata")
            }
        };
        assert_eq!(observed.amount_in, amount_in);
        assert_eq!(observed.min_out, min_out);
        assert_eq!(observed.path, vec![exec.wrapped_native, token]);

        exec.persist_decoded_swap("0xvictim", "mempool", &observed)
            .await
            .expect("decoded swap write");

        let decision = ExecutionPlanner.plan(&PlannerInput {
            wallet_balance: U256::from(2_000_000_000_000_000_000u128),
            gas_cost_estimate: U256::from(200_000_000_000_000u64),
            flashloan_asset: Some(exec.wrapped_native),
            flashloan_available: false,
            base_trade_hint: amount_in,
            min_size: U256::from(1u64),
            max_size: amount_in,
            safety_margin_bps: 800,
            uncertainty_bps: 400,
        });
        assert!(
            !decision.candidates.is_empty(),
            "planner should emit an own-capital candidate"
        );
        let selected = exec
            .persist_planned_candidates("0xvictim", "mempool", token, &decision)
            .await
            .expect("candidate write")
            .expect("selected candidate");

        exec.persist_simulation_failure(
            &SimulationLedgerContext {
                opportunity_id: Some("0xvictim"),
                candidate_id: Some(&selected),
                strategy: "strategy_v1",
                source: "mempool",
                planned_tx_hash: Some("0xplanned"),
            },
            "execution reverted: STF",
            Some(1),
            Some(&format!("{router:#x}")),
            Some("0x7ff36ab5"),
        )
        .await
        .expect("simulation failure write");

        let passed_decision = ExecutionPlanner.plan(&PlannerInput {
            wallet_balance: U256::from(2_000_000_000_000_000_000u128),
            gas_cost_estimate: U256::from(200_000_000_000_000u64),
            flashloan_asset: Some(exec.wrapped_native),
            flashloan_available: false,
            base_trade_hint: U256::from(2_000u64),
            min_size: U256::from(1u64),
            max_size: U256::from(2_000u64),
            safety_margin_bps: 800,
            uncertainty_bps: 400,
        });
        let passed_selected = exec
            .persist_planned_candidates("0xpassed", "mempool", token, &passed_decision)
            .await
            .expect("passed candidate write")
            .expect("passed selected candidate");
        exec.mark_candidate_status(Some(&passed_selected), "simulated", Some("0xpassedhash"))
            .await
            .expect("mark simulated");
        exec.db
            .save_execution_estimate(&ExecutionEstimateRecord {
                estimate_id: "1:strategy_v1:0xpassed",
                chain_id: 1,
                strategy: "strategy_v1",
                opportunity_id: Some("0xpassed"),
                planned_tx_hash: Some("0xpassedhash"),
                settlement_token: &format!("{:#x}", exec.wrapped_native),
                estimated_gross_wei: "30",
                estimated_gas_wei: "5",
                estimated_bribe_wei: "1",
                estimated_flashloan_premium_wei: "0",
                estimated_net_wei: "24",
                simulation_block_number: Some(100),
                simulation_block_hash: None,
            })
            .await
            .expect("passed estimate");

        let decoded = exec
            .db
            .decoded_swaps_for_opportunity(1, "0xvictim")
            .await
            .expect("decoded query");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].amount_in, amount_in.to_string());
        assert_eq!(decoded[0].min_out, min_out.to_string());
        assert_eq!(decoded[0].source, "mempool");
        assert!(decoded[0].path.contains(&format!("{:#x}", token)));

        let failed_candidates = exec
            .db
            .planned_candidates_for_opportunity(1, "0xvictim")
            .await
            .expect("failed candidate query");
        assert!(failed_candidates.iter().any(|row| row.selected));
        assert!(
            failed_candidates
                .iter()
                .any(|row| row.status == "simulation_failed")
        );

        let failures = exec
            .db
            .simulation_failures_for_opportunity(1, "0xvictim")
            .await
            .expect("failure query");
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].reason, "execution reverted: STF");
        assert_eq!(failures[0].fail_selector.as_deref(), Some("0x7ff36ab5"));
        assert_eq!(failures[0].candidate_id.as_deref(), Some(selected.as_str()));

        let passed_candidates = exec
            .db
            .planned_candidates_for_opportunity(1, "0xpassed")
            .await
            .expect("passed candidate query");
        assert!(
            passed_candidates
                .iter()
                .any(|row| row.status == "simulated")
        );

        let rate = exec.db.simulation_fail_rate(1).await.expect("fail rate");
        assert_eq!(rate.failed, 1);
        assert_eq!(rate.passed, 1);
        assert_eq!(rate.attempted, 2);
        assert_eq!(
            exec.db.settlement_count(1).await.expect("settlement count"),
            0,
            "shadow measurement must not write realized settlements"
        );
    }

    fn sample_fees() -> GasFees {
        GasFees {
            max_fee_per_gas: 2,
            max_priority_fee_per_gas: 1,
            next_base_fee_per_gas: 1,
            base_fee_per_gas: 1,
            p50_priority_fee_per_gas: Some(1),
            p90_priority_fee_per_gas: Some(1),
            gas_used_ratio: Some(0.5),
            suggested_max_fee_per_gas: Some(2),
        }
    }

    fn executor_backrun(
        executor: Address,
        wrapped_native: Address,
        expected_out: U256,
    ) -> BackrunTx {
        BackrunTx {
            raw: Vec::new(),
            hash: B256::ZERO,
            to: executor,
            value: U256::ZERO,
            request: TransactionRequest {
                to: Some(TxKind::Call(executor)),
                gas: Some(21_000),
                value: Some(U256::ZERO),
                ..Default::default()
            },
            expected_out,
            expected_out_token: wrapped_native,
            unwrap_to_native: false,
            uses_flashloan: false,
            flashloan_principal: U256::ZERO,
            flashloan_premium: U256::ZERO,
            flashloan_overhead_gas: 0,
            router_kind: RouterKind::V2Like,
            route_plan: None,
            capital_value: U256::ZERO,
            leading_requests: Vec::new(),
        }
    }

    fn profit_settled_topics(token: Address, receiver: Address) -> Vec<String> {
        vec![
            format!("{:#x}", keccak256("ProfitSettled(address,uint256,address)")),
            format!("0x{:0>64}", hex::encode(token.as_slice())),
            format!("0x{:0>64}", hex::encode(receiver.as_slice())),
        ]
    }

    async fn persist_test_candidate(
        exec: &StrategyExecutor,
        candidate_id: &str,
        opportunity_id: &str,
    ) {
        exec.db
            .save_planned_candidate(&PlannedCandidateRecord {
                candidate_id,
                chain_id: 1,
                opportunity_id,
                source: "mempool",
                target_token: Some("0xtoken"),
                plan_type: "own_capital",
                funding_asset: None,
                size_wei: "1000",
                funding_headroom_wei: Some("50"),
                selected: true,
                rejected_reason: None,
                planned_tx_hash: Some("0xplanned"),
                status: "planned",
            })
            .await
            .expect("candidate");
    }

    #[test]
    fn native_sweep_event_matches_weth_expected_settlement() {
        let executor = Address::repeat_byte(0x42);
        let wrapped = Address::repeat_byte(0xaa);
        let simulations = vec![crate::services::strategy::simulation::SimulationOutcome {
            success: true,
            gas_used: 21_000,
            return_data: Vec::new(),
            reason: None,
            settled_profits: vec![crate::services::strategy::simulation::SettledProfit {
                emitter: executor,
                token: Address::ZERO,
                receiver: Address::repeat_byte(0x24),
                amount: U256::from(9_000u64),
            }],
        }];
        assert_eq!(
            matching_settled_profit_amount(&simulations, executor, wrapped, wrapped),
            U256::from(9_000u64)
        );
        assert_eq!(
            matching_settlement_price_token(&simulations, executor, wrapped, wrapped),
            Address::ZERO
        );
    }

    #[tokio::test]
    async fn own_capital_executor_scores_native_sweep_instead_of_quote() {
        let executor = Address::repeat_byte(0x42);
        let settled = U256::from(50_000_000_000_000_000u64); // 0.05 ETH
        let rpc = crate::services::strategy::simulation::spawn_json_rpc_mock({
            let executor_addr = executor;
            move |method, _params| {
                if method == "debug_traceCallMany" {
                    let frame = serde_json::json!({
                        "from": "0x1111111111111111111111111111111111111111",
                        "to": format!("{executor_addr:#x}"),
                        "gas": "0x5208",
                        "gasUsed": "0x5208",
                        "input": "0x",
                        "output": "0x",
                        "type": "CALL",
                        "logs": [{
                            "address": format!("{executor_addr:#x}"),
                            "topics": profit_settled_topics(Address::ZERO, Address::repeat_byte(0x24)),
                            "data": format!("0x{}", hex::encode(settled.to_be_bytes::<32>()))
                        }]
                    });
                    return Ok(serde_json::json!([[frame]]));
                }
                Err("method not found".into())
            }
        })
        .await;

        let mut exec =
            crate::services::strategy::execution::strategy::dummy_executor_for_tests_with_rpc(
                &rpc,
                "debug_tracecall",
            )
            .await;
        exec.executor = Some(executor);
        persist_test_candidate(&exec, "cand-native", "0xnative").await;

        let backrun = executor_backrun(executor, exec.wrapped_native, U256::from(1u64));
        let request = TransactionRequest {
            from: Some(exec.signer.address()),
            to: Some(TxKind::Call(executor)),
            gas: Some(21_000),
            max_fee_per_gas: Some(2),
            max_priority_fee_per_gas: Some(1),
            value: Some(U256::ZERO),
            ..Default::default()
        };
        let outcome = exec
            .simulate_and_score(
                vec![request],
                StateOverridesBuilder::default()
                    .with_balance(
                        exec.signer.address(),
                        U256::from(10u64).pow(U256::from(18u64)),
                    )
                    .with_nonce(exec.signer.address(), 1),
                &backrun,
                U256::ZERO,
                U256::ZERO,
                U256::from(10u64).pow(U256::from(18u64)),
                21_000,
                &sample_fees(),
                Address::repeat_byte(0x11),
                &SimulationLedgerContext {
                    opportunity_id: Some("0xnative"),
                    candidate_id: Some("cand-native"),
                    strategy: "strategy_v1",
                    source: "mempool",
                    planned_tx_hash: Some("0xplanned"),
                },
            )
            .await
            .expect("score");
        let profit = outcome.expect("native sweep should pass the profit guard");
        assert_eq!(profit.gross_profit_wei, settled);
    }

    #[tokio::test]
    async fn successful_executor_simulation_without_settlement_does_not_use_quote() {
        let executor = Address::repeat_byte(0x42);
        let rpc = crate::services::strategy::simulation::spawn_json_rpc_mock({
            let executor_addr = executor;
            move |method, _params| {
                if method == "debug_traceCallMany" {
                    let frame = serde_json::json!({
                        "from": "0x1111111111111111111111111111111111111111",
                        "to": format!("{executor_addr:#x}"),
                        "gas": "0x5208",
                        "gasUsed": "0x5208",
                        "input": "0x",
                        "output": "0x",
                        "type": "CALL",
                        "logs": []
                    });
                    return Ok(serde_json::json!([[frame]]));
                }
                Err("method not found".into())
            }
        })
        .await;

        let mut exec =
            crate::services::strategy::execution::strategy::dummy_executor_for_tests_with_rpc(
                &rpc,
                "debug_tracecall",
            )
            .await;
        exec.executor = Some(executor);
        persist_test_candidate(&exec, "cand-quote", "0xquote").await;

        let quote = U256::from(10u64).pow(U256::from(18u64));
        let backrun = executor_backrun(executor, exec.wrapped_native, quote);
        let request = TransactionRequest {
            from: Some(exec.signer.address()),
            to: Some(TxKind::Call(executor)),
            gas: Some(21_000),
            max_fee_per_gas: Some(2),
            max_priority_fee_per_gas: Some(1),
            value: Some(U256::ZERO),
            ..Default::default()
        };
        let outcome = exec
            .simulate_and_score(
                vec![request],
                StateOverridesBuilder::default()
                    .with_balance(exec.signer.address(), quote)
                    .with_nonce(exec.signer.address(), 1),
                &backrun,
                U256::ZERO,
                U256::ZERO,
                quote,
                21_000,
                &sample_fees(),
                Address::repeat_byte(0x11),
                &SimulationLedgerContext {
                    opportunity_id: Some("0xquote"),
                    candidate_id: Some("cand-quote"),
                    strategy: "strategy_v1",
                    source: "mempool",
                    planned_tx_hash: Some("0xplanned"),
                },
            )
            .await
            .expect("score");
        assert!(
            outcome.is_none(),
            "a successful executor simulation with no settlement log must not fall back to the quote"
        );
        let rows = exec
            .db
            .planned_candidates_for_opportunity(1, "0xquote")
            .await
            .expect("candidates");
        assert_eq!(rows[0].status, "rejected");
    }

    #[tokio::test]
    async fn profit_guard_reject_does_not_leave_candidate_simulated() {
        let executor = Address::repeat_byte(0x42);
        let rpc = crate::services::strategy::simulation::spawn_json_rpc_mock({
            let executor_addr = executor;
            move |method, _params| {
                if method == "debug_traceCallMany" {
                    let frame = serde_json::json!({
                        "from": "0x1111111111111111111111111111111111111111",
                        "to": format!("{executor_addr:#x}"),
                        "gas": "0x5208",
                        "gasUsed": "0x5208",
                        "input": "0x",
                        "output": "0x",
                        "type": "CALL",
                        "logs": [{
                            "address": format!("{executor_addr:#x}"),
                            "topics": profit_settled_topics(Address::ZERO, Address::repeat_byte(0x24)),
                            "data": format!("0x{:064x}", 1u64)
                        }]
                    });
                    return Ok(serde_json::json!([[frame]]));
                }
                Err("method not found".into())
            }
        })
        .await;

        let mut exec =
            crate::services::strategy::execution::strategy::dummy_executor_for_tests_with_rpc(
                &rpc,
                "debug_tracecall",
            )
            .await;
        exec.executor = Some(executor);
        persist_test_candidate(&exec, "cand-guard", "0xguard").await;

        let backrun = executor_backrun(
            executor,
            exec.wrapped_native,
            U256::from(10u64).pow(U256::from(18u64)),
        );
        let request = TransactionRequest {
            from: Some(exec.signer.address()),
            to: Some(TxKind::Call(executor)),
            gas: Some(21_000),
            max_fee_per_gas: Some(2),
            max_priority_fee_per_gas: Some(1),
            value: Some(U256::ZERO),
            ..Default::default()
        };
        let outcome = exec
            .simulate_and_score(
                vec![request],
                StateOverridesBuilder::default()
                    .with_balance(
                        exec.signer.address(),
                        U256::from(10u64).pow(U256::from(18u64)),
                    )
                    .with_nonce(exec.signer.address(), 1),
                &backrun,
                U256::ZERO,
                U256::ZERO,
                U256::from(10u64).pow(U256::from(18u64)),
                21_000,
                &sample_fees(),
                Address::repeat_byte(0x11),
                &SimulationLedgerContext {
                    opportunity_id: Some("0xguard"),
                    candidate_id: Some("cand-guard"),
                    strategy: "strategy_v1",
                    source: "mempool",
                    planned_tx_hash: Some("0xplanned"),
                },
            )
            .await
            .expect("score");
        assert!(
            outcome.is_none(),
            "1 wei settlement must fail the profit guard"
        );
        let rows = exec
            .db
            .planned_candidates_for_opportunity(1, "0xguard")
            .await
            .expect("candidates");
        assert_ne!(rows[0].status, "simulated");
        assert_eq!(rows[0].status, "rejected");
        let reason = rows[0]
            .rejected_reason
            .as_deref()
            .expect("profit-guard reject must record rejected_reason");
        assert!(reason.contains("quoted_profit="), "{reason}");
        assert!(reason.contains("gas_cost="), "{reason}");
        assert!(reason.contains("execution_cost="), "{reason}");
        assert!(reason.contains("shortfall="), "{reason}");
        assert!(rows[0].quoted_profit_wei.is_some());
        assert!(rows[0].gas_cost_wei.is_some());
        assert!(rows[0].execution_cost_wei.is_some());
        assert!(rows[0].shortfall_wei.is_some());
    }

    fn encode_v2_amounts(amounts: &[U256]) -> String {
        let mut out = Vec::new();
        out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(amounts.len() as u64).to_be_bytes::<32>());
        for amount in amounts {
            out.extend_from_slice(&amount.to_be_bytes::<32>());
        }
        format!("0x{}", hex::encode(out))
    }

    fn own_capital_backrun(
        wrapped_native: Address,
        expected_out: U256,
        capital: U256,
    ) -> BackrunTx {
        let router = Address::repeat_byte(0x77);
        BackrunTx {
            raw: Vec::new(),
            hash: B256::ZERO,
            to: router,
            value: U256::ZERO,
            request: TransactionRequest {
                to: Some(TxKind::Call(router)),
                gas: Some(21_000),
                value: Some(U256::ZERO),
                ..Default::default()
            },
            expected_out,
            expected_out_token: wrapped_native,
            unwrap_to_native: true,
            uses_flashloan: false,
            flashloan_principal: U256::ZERO,
            flashloan_premium: U256::ZERO,
            flashloan_overhead_gas: 0,
            router_kind: RouterKind::V2Like,
            route_plan: None,
            capital_value: capital,
            leading_requests: vec![TransactionRequest::default()],
        }
    }

    #[tokio::test]
    async fn own_capital_success_scores_simulated_output_instead_of_quote() {
        let simulated_out = U256::from(50_000_000_000_000_000u64);
        let quote = U256::from(1u64);
        let output = encode_v2_amounts(&[U256::from(1u64), simulated_out]);
        let rpc = crate::services::strategy::simulation::spawn_json_rpc_mock({
            let output = output.clone();
            move |method, _params| {
                if method == "debug_traceCallMany" {
                    let frame = serde_json::json!({
                        "from": "0x1111111111111111111111111111111111111111",
                        "to": "0x7777777777777777777777777777777777777777",
                        "gas": "0x5208",
                        "gasUsed": "0x5208",
                        "input": "0x",
                        "output": output,
                        "type": "CALL",
                        "logs": []
                    });
                    return Ok(serde_json::json!([[frame]]));
                }
                Err("method not found".into())
            }
        })
        .await;

        let exec =
            crate::services::strategy::execution::strategy::dummy_executor_for_tests_with_rpc(
                &rpc,
                "debug_tracecall",
            )
            .await;
        persist_test_candidate(&exec, "cand-sim-out", "0xsimout").await;
        let backrun = own_capital_backrun(exec.wrapped_native, quote, U256::ZERO);
        let request = TransactionRequest {
            from: Some(exec.signer.address()),
            to: Some(TxKind::Call(backrun.to)),
            gas: Some(21_000),
            max_fee_per_gas: Some(2),
            max_priority_fee_per_gas: Some(1),
            value: Some(U256::ZERO),
            ..Default::default()
        };
        let outcome = exec
            .simulate_and_score(
                vec![request],
                StateOverridesBuilder::default()
                    .with_balance(
                        exec.signer.address(),
                        U256::from(10u64).pow(U256::from(18u64)),
                    )
                    .with_nonce(exec.signer.address(), 1),
                &backrun,
                U256::ZERO,
                U256::ZERO,
                U256::from(10u64).pow(U256::from(18u64)),
                21_000,
                &sample_fees(),
                Address::repeat_byte(0x11),
                &SimulationLedgerContext {
                    opportunity_id: Some("0xsimout"),
                    candidate_id: Some("cand-sim-out"),
                    strategy: "strategy_v1",
                    source: "mempool",
                    planned_tx_hash: Some("0xplanned"),
                },
            )
            .await
            .expect("score");
        let profit =
            outcome.expect("simulated output should clear the guard while the quote would not");
        assert_eq!(profit.gross_profit_wei, simulated_out);
    }

    #[tokio::test]
    async fn own_capital_success_does_not_score_a_higher_quote() {
        let simulated_out = U256::from(1u64);
        let quote = U256::from(10u64).pow(U256::from(18u64));
        let output = encode_v2_amounts(&[U256::from(1u64), simulated_out]);
        let rpc = crate::services::strategy::simulation::spawn_json_rpc_mock({
            let output = output.clone();
            move |method, _params| {
                if method == "debug_traceCallMany" {
                    let frame = serde_json::json!({
                        "from": "0x1111111111111111111111111111111111111111",
                        "to": "0x7777777777777777777777777777777777777777",
                        "gas": "0x5208",
                        "gasUsed": "0x5208",
                        "input": "0x",
                        "output": output,
                        "type": "CALL",
                        "logs": []
                    });
                    return Ok(serde_json::json!([[frame]]));
                }
                Err("method not found".into())
            }
        })
        .await;

        let exec =
            crate::services::strategy::execution::strategy::dummy_executor_for_tests_with_rpc(
                &rpc,
                "debug_tracecall",
            )
            .await;
        persist_test_candidate(&exec, "cand-quote-high", "0xquotehigh").await;
        let backrun = own_capital_backrun(exec.wrapped_native, quote, U256::ZERO);
        let request = TransactionRequest {
            from: Some(exec.signer.address()),
            to: Some(TxKind::Call(backrun.to)),
            gas: Some(21_000),
            max_fee_per_gas: Some(2),
            max_priority_fee_per_gas: Some(1),
            value: Some(U256::ZERO),
            ..Default::default()
        };
        let outcome = exec
            .simulate_and_score(
                vec![request],
                StateOverridesBuilder::default()
                    .with_balance(exec.signer.address(), quote)
                    .with_nonce(exec.signer.address(), 1),
                &backrun,
                U256::ZERO,
                U256::ZERO,
                quote,
                21_000,
                &sample_fees(),
                Address::repeat_byte(0x11),
                &SimulationLedgerContext {
                    opportunity_id: Some("0xquotehigh"),
                    candidate_id: Some("cand-quote-high"),
                    strategy: "strategy_v1",
                    source: "mempool",
                    planned_tx_hash: Some("0xplanned"),
                },
            )
            .await
            .expect("score");
        assert!(
            outcome.is_none(),
            "a 1 wei simulated fill must not be scored from the pre-simulation quote"
        );
        let rows = exec
            .db
            .planned_candidates_for_opportunity(1, "0xquotehigh")
            .await
            .expect("candidates");
        assert_eq!(rows[0].status, "rejected");
        assert_eq!(rows[0].quoted_profit_wei.as_deref(), Some("1"));
    }

    #[tokio::test]
    async fn pre_sim_balance_skip_does_not_leave_candidate_planned() {
        let exec = dummy_executor_for_tests().await;
        persist_test_candidate(&exec, "cand-presim", "0xpresim").await;
        let backrun = own_capital_backrun(exec.wrapped_native, U256::from(1u64), U256::ZERO);
        let request = TransactionRequest {
            from: Some(exec.signer.address()),
            to: Some(TxKind::Call(backrun.to)),
            gas: Some(21_000),
            value: Some(U256::from(1u64)),
            ..Default::default()
        };
        let outcome = exec
            .simulate_and_score(
                vec![request],
                StateOverridesBuilder::default(),
                &backrun,
                U256::ZERO,
                U256::ZERO,
                U256::ZERO,
                21_000,
                &sample_fees(),
                Address::repeat_byte(0x11),
                &SimulationLedgerContext {
                    opportunity_id: Some("0xpresim"),
                    candidate_id: Some("cand-presim"),
                    strategy: "strategy_v1",
                    source: "mempool",
                    planned_tx_hash: Some("0xplanned"),
                },
            )
            .await
            .expect("score");
        assert!(outcome.is_none());
        let rows = exec
            .db
            .planned_candidates_for_opportunity(1, "0xpresim")
            .await
            .expect("candidates");
        assert_eq!(rows[0].status, "rejected");
        assert!(
            rows[0]
                .rejected_reason
                .as_deref()
                .unwrap_or("")
                .contains("pre_sim")
        );
    }

    #[test]
    fn shadow_hash_is_not_a_submission() {
        assert!(!work_outcome_is_submission("shadow:1:strategy_v1:0xabc"));
        assert!(work_outcome_is_submission(
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }

    #[test]
    fn first_boot_mev_share_accepts_own_capital_leading_swaps() {
        assert!(mev_share_plan_is_executable(false, 0, 2));
        assert!(mev_share_plan_is_executable(false, 1, 1));
    }

    #[test]
    fn v2_return_data_uses_last_simulated_amount() {
        let encoded = encode_v2_amounts(&[U256::from(5u64), U256::from(9u64)]);
        let bytes = hex::decode(encoded.trim_start_matches("0x")).expect("hex");
        assert_eq!(decode_v2_amount_out(&bytes), Some(U256::from(9u64)));
    }

    #[tokio::test]
    async fn bot_trapping_does_not_write_planned_candidates_when_sandwich_is_off() {
        let mut exec = dummy_executor_for_tests().await;
        exec.sandwich_attacks_enabled = false;
        let observed = sample_swap(
            RouterKind::V2Like,
            U256::from(5_000_000_000_000_000_000u64),
            U256::from(1u64),
        );
        assert!(!bot_trapping_should_plan(exec.sandwich_attacks_enabled));
        assert!(bot_trapping_should_plan(true));
        let tx = fixture_tx();
        let submitted = exec
            .try_bot_trapping_bait_arb(
                &tx,
                &observed,
                SwapDirection::Other,
                Address::repeat_byte(0x33),
                std::time::Instant::now(),
            )
            .await
            .expect("trap stub");
        assert!(submitted.is_none());
        let rows = exec
            .db
            .planned_candidates_for_opportunity(
                1,
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )
            .await
            .expect("candidates");
        assert!(
            rows.is_empty(),
            "bot-trapping must not write planned candidates while sandwich is off"
        );
    }

    #[tokio::test]
    async fn bot_trapping_trap_stays_shadow_and_does_not_submit_live() {
        let mut exec = dummy_executor_for_tests().await;
        exec.sandwich_attacks_enabled = true;
        let observed = sample_swap(
            RouterKind::V2Like,
            U256::from(5_000_000_000_000_000_000u64),
            U256::from(1u64),
        );
        let tx = fixture_tx();
        let submitted = exec
            .try_bot_trapping_bait_arb(
                &tx,
                &observed,
                SwapDirection::Other,
                Address::repeat_byte(0x33),
                std::time::Instant::now(),
            )
            .await
            .expect("trap");
        assert!(
            submitted
                .as_deref()
                .is_none_or(|hash| hash.starts_with("shadow:")),
            "trap must not return a live submission hash"
        );
        assert!(exec.dry_run);
    }

    #[test]
    fn mev_share_stays_backrun_only_and_v4_front_run_is_supported() {
        assert!(
            StrategyExecutor::mev_share_front_run_unavailable_reason()
                .contains("victim transaction is not available")
        );
        assert!(StrategyExecutor::front_run_supported_for_observation(
            RouterKind::V3Like
        ));
        assert!(StrategyExecutor::front_run_supported_for_observation(
            RouterKind::V4Like
        ));
    }

    #[test]
    fn v4_hop_input_follows_zero_for_one() {
        let hop = crate::services::strategy::decode::ObservedV4Hop {
            pool_key: crate::services::strategy::decode::ObservedV4PoolKey {
                currency0: Address::repeat_byte(0x01),
                currency1: Address::repeat_byte(0x02),
                fee: 3000,
                tick_spacing: 60,
                hooks: Address::ZERO,
            },
            zero_for_one: true,
            hook_data: alloy::primitives::Bytes::new(),
        };
        assert_eq!(
            StrategyExecutor::v4_hop_input_currency(&hop),
            Address::repeat_byte(0x01)
        );
    }

    #[tokio::test]
    async fn skipped_simulation_and_shadow_paths_release_leased_nonces() {
        let exec = dummy_executor_for_tests().await;
        exec.current_block
            .store(21, std::sync::atomic::Ordering::Relaxed);
        {
            let mut guard = exec.bundle_state.lock().await;
            *guard = Some(crate::services::strategy::planning::bundles::BundleState::new(21, 4));
        }

        let failed = exec.lease_nonces(1).await.expect("lease failed sim");
        exec.release_unsubmitted_nonce_lease(&failed).await;
        assert_eq!(exec.peek_nonce_for_sim().await.expect("peek"), 4);

        let rejected = exec.lease_nonces(2).await.expect("lease reject");
        exec.release_unsubmitted_nonce_lease(&rejected).await;
        assert_eq!(exec.peek_nonce_for_sim().await.expect("peek"), 4);

        let shadow = exec.lease_nonces(1).await.expect("lease shadow");
        exec.release_unsubmitted_nonce_lease(&shadow).await;
        let next = exec.lease_nonces(1).await.expect("next");
        assert_eq!(next.base, 4);
    }
}
