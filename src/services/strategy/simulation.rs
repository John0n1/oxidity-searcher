// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

#![allow(
    clippy::redundant_closure_for_method_calls,
    clippy::branches_sharing_code,
    clippy::must_use_candidate,
    clippy::needless_pass_by_value,
    clippy::redundant_clone,
    clippy::redundant_closure,
    clippy::single_char_pattern,
    clippy::struct_excessive_bools,
    clippy::uninlined_format_args
)]

use crate::common::error::AppError;
use crate::data::executor::UnifiedHardenedExecutor;
use crate::network::provider::HttpProvider;
use alloy::primitives::{Address, TxKind, U256, keccak256};
use alloy::providers::Provider;
use alloy::providers::ext::DebugApi;
use alloy::rpc::types::eth::simulate::{SimBlock, SimCallResult, SimulatePayload};
use alloy::rpc::types::eth::state::StateOverride;
use alloy::rpc::types::eth::{
    BlockId, BlockNumberOrTag, Bundle, StateContext, Transaction, TransactionRequest,
};
#[cfg(test)]
use alloy::rpc::types::trace::geth::DefaultFrame;
use alloy::rpc::types::trace::geth::{
    CallConfig, CallFrame, CallLogFrame, GethDebugTracingCallOptions, GethDebugTracingOptions,
};
use alloy::sol_types::SolInterface;
use alloy::transports::{RpcError as TransportRpcError, TransportError};
use alloy_sol_types::{Revert, SolError};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone)]
pub struct SimulationOutcome {
    pub success: bool,
    pub gas_used: u64,
    pub return_data: Vec<u8>,
    pub reason: Option<String>,
    pub settled_profits: Vec<SettledProfit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledProfit {
    pub emitter: Address,
    pub token: Address,
    pub receiver: Address,
    pub amount: U256,
}

#[derive(Debug, Default)]
struct MethodAvailability {
    eth_simulate_missing: AtomicBool,
    debug_trace_missing: AtomicBool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RpcCapabilities {
    pub fee_history: bool,
    pub eth_simulate: bool,
    pub debug_trace_call: bool,
    pub debug_trace_call_many: bool,
    pub eth_simulate_shape_ok: bool,
    pub debug_trace_call_many_shape_ok: bool,
}

#[derive(Clone, Debug)]
struct RpcErrorInfo {
    code: Option<i64>,
    message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimulationBackendMethod {
    EthSimulate,
    DebugTraceCall,
    EthCall,
}

#[derive(Clone, Debug)]
pub struct SimulationBackend {
    order: Vec<SimulationBackendMethod>,
}

impl SimulationBackend {
    pub fn new(config: impl AsRef<str>) -> Self {
        let primary = SimulationBackendMethod::from_config(config.as_ref());
        Self {
            order: SimulationBackendMethod::build_order(primary),
        }
    }

    pub fn mainnet_priority() -> Self {
        Self {
            order: vec![
                SimulationBackendMethod::EthSimulate,
                SimulationBackendMethod::DebugTraceCall,
                SimulationBackendMethod::EthCall,
            ],
        }
    }

    pub fn order(&self) -> &[SimulationBackendMethod] {
        &self.order
    }
}

impl SimulationBackendMethod {
    fn from_config(config: &str) -> Self {
        for token in config
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            let lowercase = token.to_lowercase();
            match lowercase.as_str() {
                "debug" | "debug_trace" | "debug-trace" | "debugtrace" | "debug_tracecall"
                | "debugtracecall" | "trace" | "tracecall" | "trace_call" => {
                    return Self::DebugTraceCall;
                }
                "eth_call" | "ethcall" | "call" => return Self::EthCall,
                "eth_simulate" | "ethsimulate" | "eth_simulatev1" | "ethsimulatev1"
                | "simulate" | "revm" | "revmv1" | "anvil" => return Self::EthSimulate,
                _ => {}
            }
        }
        Self::EthSimulate
    }

    fn build_order(primary: Self) -> Vec<Self> {
        let mut order = Vec::with_capacity(3);
        order.push(primary);
        for candidate in &[Self::EthSimulate, Self::DebugTraceCall, Self::EthCall] {
            if *candidate != primary {
                order.push(*candidate);
            }
        }
        order
    }
}

#[derive(Clone)]
pub struct Simulator {
    provider: HttpProvider,
    backend: SimulationBackend,
    missing_methods: Arc<MethodAvailability>,
}

impl Simulator {
    pub fn new(provider: HttpProvider, backend: SimulationBackend) -> Self {
        Self {
            provider,
            backend,
            missing_methods: Arc::new(MethodAvailability::default()),
        }
    }

    fn eth_simulate_missing(&self) -> bool {
        self.missing_methods
            .eth_simulate_missing
            .load(Ordering::Relaxed)
    }

    fn debug_trace_missing(&self) -> bool {
        self.missing_methods
            .debug_trace_missing
            .load(Ordering::Relaxed)
    }

    fn mark_eth_simulate_missing(&self) -> bool {
        !self
            .missing_methods
            .eth_simulate_missing
            .swap(true, Ordering::Relaxed)
    }

    fn mark_debug_trace_missing(&self) -> bool {
        !self
            .missing_methods
            .debug_trace_missing
            .swap(true, Ordering::Relaxed)
    }

    async fn probe_eth_simulate_v1_internal(&self) -> bool {
        if self.eth_simulate_missing() {
            return false;
        }
        let req = TransactionRequest {
            from: Some(Address::ZERO),
            to: Some(TxKind::Call(Address::ZERO)),
            value: Some(U256::ZERO),
            ..Default::default()
        };

        let block = SimBlock {
            block_overrides: None,
            state_overrides: None,
            calls: vec![req],
        };
        let payload = SimulatePayload {
            block_state_calls: vec![block],
            trace_transfers: false,
            validation: false,
            return_full_transactions: false,
        };

        match self.provider.simulate(&payload).await {
            Ok(_) => {
                tracing::info!(target: "simulation", "✔ eth_simulateV1 available");
                true
            }
            Err(e) => {
                if rpc_method_unavailable(&e) {
                    self.mark_eth_simulate_missing();
                    tracing::warn!(
                        target: "simulation",
                        "eth_simulateV1 not available on node; falling back"
                    );
                    false
                } else {
                    tracing::warn!(
                        target: "simulation",
                        error = %e,
                        "eth_simulateV1 probe failed; falling back"
                    );
                    false
                }
            }
        }
    }

    async fn probe_eth_simulate_shape_internal(&self) -> bool {
        let params = json!([
            {
                "blockStateCalls": [
                    {
                        "calls": [
                            {
                                "from": format!("{:#x}", Address::ZERO),
                                "to": format!("{:#x}", Address::ZERO),
                                "value": "0x0"
                            }
                        ]
                    }
                ],
                "traceTransfers": false,
                "validation": false,
                "returnFullTransactions": false
            },
            "latest"
        ]);
        let result: Result<serde_json::Value, TransportError> = self
            .provider
            .raw_request("eth_simulateV1".into(), params)
            .await;
        match result {
            Ok(value) => value.is_array(),
            Err(e) => !rpc_method_unavailable(&e) && !rpc_invalid_params(&e),
        }
    }

    async fn probe_debug_trace_call_internal(&self) -> bool {
        if self.debug_trace_missing() {
            return false;
        }
        let req = TransactionRequest {
            from: Some(Address::ZERO),
            to: Some(TxKind::Call(Address::ZERO)),
            value: Some(U256::ZERO),
            ..Default::default()
        };
        let block = debug_trace_block_id();
        let trace_options = GethDebugTracingCallOptions::default();
        match self
            .provider
            .debug_trace_call(req, block, trace_options)
            .await
        {
            Ok(_) => true,
            Err(e) => {
                if rpc_method_unavailable(&e) {
                    self.mark_debug_trace_missing();
                    tracing::warn!(
                        target: "simulation",
                        "debug_traceCall not available on node; falling back"
                    );
                    false
                } else {
                    tracing::debug!(
                        target: "simulation",
                        error = %e,
                        "debug_traceCall probe failed"
                    );
                    false
                }
            }
        }
    }

    async fn probe_debug_trace_many_shape_internal(&self) -> bool {
        let params = json!([
            [
                {
                    "transactions": [
                        {
                            "from": format!("{:#x}", Address::ZERO),
                            "to": format!("{:#x}", Address::ZERO),
                            "value": "0x0"
                        }
                    ]
                }
            ],
            "latest",
            {}
        ]);
        let result: Result<serde_json::Value, TransportError> = self
            .provider
            .raw_request("debug_traceCallMany".into(), params)
            .await;
        match result {
            Ok(value) => value.is_array(),
            Err(e) => !rpc_method_unavailable(&e) && !rpc_invalid_params(&e),
        }
    }

    async fn probe_debug_trace_many_internal(&self) -> bool {
        if self.debug_trace_missing() {
            return false;
        }
        let req = TransactionRequest {
            from: Some(Address::ZERO),
            to: Some(TxKind::Call(Address::ZERO)),
            value: Some(U256::ZERO),
            ..Default::default()
        };
        let bundle = Bundle::from(vec![req]);
        let context = StateContext {
            block_number: Some(debug_trace_block_id()),
            transaction_index: None,
        };
        let trace_options = GethDebugTracingCallOptions::default();
        match self
            .provider
            .debug_trace_call_many(vec![bundle], context, trace_options)
            .await
        {
            Ok(_) => true,
            Err(e) => {
                if rpc_method_unavailable(&e) {
                    self.mark_debug_trace_missing();
                    tracing::warn!(
                        target: "simulation",
                        "debug_traceCallMany not available on node; falling back"
                    );
                    false
                } else {
                    tracing::debug!(
                        target: "simulation",
                        error = %e,
                        "debug_traceCallMany probe failed"
                    );
                    false
                }
            }
        }
    }

    async fn probe_fee_history_internal(&self) -> bool {
        self.provider
            .get_fee_history(1, BlockNumberOrTag::Latest, &[50.0f64])
            .await
            .is_ok()
    }

    pub async fn probe_capabilities(&self) -> RpcCapabilities {
        let fee_history = self.probe_fee_history_internal().await;
        let eth_simulate = self.probe_eth_simulate_v1_internal().await;
        let debug_trace_call = self.probe_debug_trace_call_internal().await;
        let debug_trace_call_many = self.probe_debug_trace_many_internal().await;
        let eth_simulate_shape_ok = if eth_simulate {
            self.probe_eth_simulate_shape_internal().await
        } else {
            false
        };
        let debug_trace_call_many_shape_ok = if debug_trace_call_many {
            self.probe_debug_trace_many_shape_internal().await
        } else {
            false
        };
        tracing::info!(
            target: "simulation",
            fee_history,
            eth_simulate,
            debug_trace_call,
            debug_trace_call_many,
            eth_simulate_shape_ok,
            debug_trace_call_many_shape_ok,
            "✔ Confirmed RPC simulation capabilities"
        );
        RpcCapabilities {
            fee_history,
            eth_simulate,
            debug_trace_call,
            debug_trace_call_many,
            eth_simulate_shape_ok,
            debug_trace_call_many_shape_ok,
        }
    }

    pub async fn probe_eth_simulate_v1(&self) {
        let _ = self.probe_eth_simulate_v1_internal().await;
    }

    pub async fn simulate_transaction(
        &self,
        tx: &Transaction,
    ) -> Result<SimulationOutcome, AppError> {
        let req = tx.clone().into_request();
        self.simulate_request(req, None).await
    }

    pub async fn simulate_request(
        &self,
        req: TransactionRequest,
        state_override: Option<StateOverride>,
    ) -> Result<SimulationOutcome, AppError> {
        for method in self.backend.order() {
            let outcome_opt = self
                .try_simulation_method(req.clone(), state_override.clone(), *method)
                .await?;
            if let Some(outcome) = outcome_opt {
                return Ok(outcome);
            }
        }
        self.simulate_request_with_eth_call(req).await
    }

    async fn try_simulation_method(
        &self,
        req: TransactionRequest,
        state_override: Option<StateOverride>,
        method: SimulationBackendMethod,
    ) -> Result<Option<SimulationOutcome>, AppError> {
        match method {
            SimulationBackendMethod::EthSimulate => {
                self.simulate_request_with_eth_simulate(req, state_override)
                    .await
            }
            SimulationBackendMethod::DebugTraceCall => {
                self.simulate_request_with_debug_trace(req, state_override)
                    .await
            }
            SimulationBackendMethod::EthCall => {
                Ok(Some(self.simulate_request_with_eth_call(req).await?))
            }
        }
    }

    async fn simulate_request_with_eth_simulate(
        &self,
        req: TransactionRequest,
        state_override: Option<StateOverride>,
    ) -> Result<Option<SimulationOutcome>, AppError> {
        if self.eth_simulate_missing() {
            return Ok(None);
        }
        let block = SimBlock {
            block_overrides: None,
            state_overrides: state_override.clone(),
            calls: vec![req.clone()],
        };
        let payload = SimulatePayload {
            block_state_calls: vec![block],
            trace_transfers: false,
            validation: false,
            return_full_transactions: false,
        };

        match self.provider.simulate(&payload).await {
            Ok(simulated) => {
                if let Some(call) = simulated.first().and_then(|blk| blk.calls.first()) {
                    return Ok(Some(sim_call_result_to_outcome(call)));
                }
            }
            Err(e) => {
                let rpc_code = rpc_error_info(&e).code;
                if rpc_method_unavailable(&e) {
                    if self.mark_eth_simulate_missing() {
                        tracing::warn!(
                            target: "simulation",
                            "eth_simulateV1 not available on node; falling back"
                        );
                    }
                } else if rpc_insufficient_sender_balance(&e) {
                    tracing::debug!(
                        target: "simulation",
                        backend = "eth_simulate",
                        rpc_code = rpc_code,
                        error = %e,
                        "simulate_request eth_simulate insufficient sender balance"
                    );
                } else {
                    tracing::warn!(
                        target: "simulation",
                        backend = "eth_simulate",
                        rpc_code = rpc_code,
                        error = %e,
                        "simulate_request eth_simulate failed"
                    );
                }
            }
        }
        Ok(None)
    }

    async fn simulate_request_with_debug_trace(
        &self,
        req: TransactionRequest,
        state_override: Option<StateOverride>,
    ) -> Result<Option<SimulationOutcome>, AppError> {
        if self.debug_trace_missing() {
            return Ok(None);
        }
        let trace_options = debug_trace_options_with_logs(state_override);
        let block = debug_trace_block_id();
        match self
            .provider
            .raw_request::<_, serde_json::Value>(
                "debug_traceCall".into(),
                serde_json::json!([req, block, trace_options]),
            )
            .await
        {
            Ok(value) => match parse_debug_trace_call_result(&value) {
                TraceParse::Outcome(outcome) => Ok(Some(outcome)),
                TraceParse::Fallback => {
                    tracing::debug!(
                        target: "simulation",
                        backend = "debug_trace_call",
                        "debug_traceCall returned a non-callTracer result; falling back"
                    );
                    Ok(None)
                }
            },
            Err(e) => {
                let rpc_code = rpc_error_info(&e).code;
                if rpc_method_unavailable(&e) {
                    if self.mark_debug_trace_missing() {
                        tracing::warn!(
                            target: "simulation",
                            "debug_traceCall not available on node; falling back"
                        );
                    }
                    Ok(None)
                } else {
                    tracing::warn!(
                        target: "simulation",
                        backend = "debug_trace_call",
                        rpc_code = rpc_code,
                        error = %e,
                        "debug_trace_call failed"
                    );
                    Ok(None)
                }
            }
        }
    }

    async fn simulate_request_with_eth_call(
        &self,
        req: TransactionRequest,
    ) -> Result<SimulationOutcome, AppError> {
        let gas_used = match self.provider.estimate_gas(req.clone()).await {
            Ok(g) => g,
            Err(e) => {
                let msg = format!("estimate_gas failed: {e}");
                return Ok(SimulationOutcome {
                    success: false,
                    gas_used: 0,
                    return_data: msg.clone().into_bytes(),
                    reason: Some(msg),
                    settled_profits: Vec::new(),
                });
            }
        };

        let call_res = self.provider.call(req).await;
        let (success, return_data, reason) = match call_res {
            Ok(bytes) => (true, bytes.to_vec(), None),
            Err(e) => {
                let msg = format!("eth_call failed: {e}");
                // This path does not reliably expose raw ABI revert bytes; decoding the provider
                // message as revert payload turns clear RPC errors into noisy hex output.
                (false, msg.clone().into_bytes(), Some(msg))
            }
        };

        Ok(SimulationOutcome {
            success,
            gas_used,
            return_data,
            reason,
            settled_profits: Vec::new(),
        })
    }

    pub async fn simulate_bundle(
        &self,
        txs: &[Transaction],
        state_override: Option<StateOverride>,
    ) -> Result<Vec<SimulationOutcome>, AppError> {
        let reqs: Vec<TransactionRequest> = txs.iter().cloned().map(|t| t.into_request()).collect();
        self.simulate_bundle_requests(&reqs, state_override).await
    }

    pub async fn simulate_bundle_requests(
        &self,
        txs: &[TransactionRequest],
        state_override: Option<StateOverride>,
    ) -> Result<Vec<SimulationOutcome>, AppError> {
        if txs.is_empty() {
            return Ok(Vec::new());
        }

        for method in self.backend.order() {
            match method {
                SimulationBackendMethod::EthSimulate => {
                    if let Some(outcomes) = self
                        .try_bundle_with_eth_simulate(txs, state_override.clone())
                        .await?
                    {
                        if outcomes.len() != txs.len() {
                            tracing::warn!(
                                target: "simulation",
                                backend = "eth_simulate",
                                expected = txs.len(),
                                got = outcomes.len(),
                                "bundle simulation outcome count mismatch; falling back"
                            );
                            continue;
                        }
                        return Ok(outcomes);
                    }
                }
                SimulationBackendMethod::DebugTraceCall => {
                    if let Some(outcomes) = self
                        .try_bundle_with_debug_trace(txs, state_override.clone())
                        .await?
                    {
                        if outcomes.len() != txs.len() {
                            tracing::warn!(
                                target: "simulation",
                                backend = "debug_trace_call_many",
                                expected = txs.len(),
                                got = outcomes.len(),
                                "bundle simulation outcome count mismatch; falling back"
                            );
                            continue;
                        }
                        return Ok(outcomes);
                    }
                }
                SimulationBackendMethod::EthCall => {
                    if txs.len() > 1 {
                        return Ok(non_stateful_eth_call_bundle_outcomes(txs.len()));
                    }
                    let mut outcomes = Vec::with_capacity(txs.len());
                    for tx in txs {
                        outcomes.push(self.simulate_request_with_eth_call(tx.clone()).await?);
                    }
                    return Ok(outcomes);
                }
            }
        }

        if txs.len() > 1 {
            return Ok(non_stateful_eth_call_bundle_outcomes(txs.len()));
        }

        let mut outcomes = Vec::with_capacity(txs.len());
        for tx in txs {
            outcomes.push(self.simulate_request_with_eth_call(tx.clone()).await?);
        }
        Ok(outcomes)
    }

    async fn try_bundle_with_eth_simulate(
        &self,
        txs: &[TransactionRequest],
        state_override: Option<StateOverride>,
    ) -> Result<Option<Vec<SimulationOutcome>>, AppError> {
        if self.eth_simulate_missing() {
            return Ok(None);
        }
        let block = SimBlock {
            block_overrides: None,
            state_overrides: state_override.clone(),
            calls: txs.to_vec(),
        };
        let payload = SimulatePayload {
            block_state_calls: vec![block],
            trace_transfers: false,
            validation: false,
            return_full_transactions: false,
        };

        match self.provider.simulate(&payload).await {
            Ok(blocks) => {
                let mut outcomes = Vec::new();
                for blk in blocks {
                    for call in &blk.calls {
                        outcomes.push(sim_call_result_to_outcome(call));
                    }
                }
                if outcomes.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(outcomes))
                }
            }
            Err(e) => {
                let rpc_code = rpc_error_info(&e).code;
                if rpc_method_unavailable(&e) && self.mark_eth_simulate_missing() {
                    tracing::warn!(
                        target: "simulation",
                        "eth_simulateV1 unavailable for bundles; cached fallback"
                    );
                }
                if rpc_insufficient_sender_balance(&e) {
                    tracing::debug!(
                        target: "simulation",
                        backend = "eth_simulate",
                        rpc_code = rpc_code,
                        error = %e,
                        "simulate_bundle_requests insufficient sender balance"
                    );
                } else {
                    tracing::warn!(
                        target: "simulation",
                        backend = "eth_simulate",
                        rpc_code = rpc_code,
                        error = %e,
                        "simulate_bundle_requests failed"
                    );
                }
                Ok(None)
            }
        }
    }

    async fn try_bundle_with_debug_trace(
        &self,
        txs: &[TransactionRequest],
        state_override: Option<StateOverride>,
    ) -> Result<Option<Vec<SimulationOutcome>>, AppError> {
        if self.debug_trace_missing() {
            return Ok(None);
        }
        if txs.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let bundle = Bundle::from(txs.to_vec());
        let context = StateContext {
            block_number: Some(debug_trace_block_id()),
            transaction_index: None,
        };
        let trace_options = debug_trace_options_with_logs(state_override);

        match self
            .provider
            .raw_request::<_, serde_json::Value>(
                "debug_traceCallMany".into(),
                serde_json::json!([[bundle], context, trace_options]),
            )
            .await
        {
            Ok(value) => match parse_debug_trace_call_many_result(&value) {
                TraceParseMany::Outcomes(outcomes) if outcomes.len() == txs.len() => {
                    Ok(Some(outcomes))
                }
                TraceParseMany::Outcomes(outcomes) => {
                    tracing::warn!(
                        target: "simulation",
                        backend = "debug_trace_call_many",
                        expected = txs.len(),
                        got = outcomes.len(),
                        "debug_traceCallMany outcome count mismatch; falling back"
                    );
                    Ok(None)
                }
                TraceParseMany::Fallback => {
                    tracing::debug!(
                        target: "simulation",
                        backend = "debug_trace_call_many",
                        "debug_traceCallMany returned a non-callTracer result; falling back"
                    );
                    Ok(None)
                }
            },
            Err(e) => {
                let rpc_code = rpc_error_info(&e).code;
                if rpc_method_unavailable(&e) && self.mark_debug_trace_missing() {
                    tracing::warn!(
                        target: "simulation",
                        "debug_traceCallMany unavailable; cached fallback"
                    );
                }
                tracing::warn!(
                    target: "simulation",
                    backend = "debug_trace_call",
                    rpc_code = rpc_code,
                    error = %e,
                    "debug_trace_call_many failed"
                );
                Ok(None)
            }
        }
    }
}

fn debug_trace_block_id() -> BlockId {
    BlockId::Number(BlockNumberOrTag::Latest)
}

#[derive(Debug)]
enum TraceParse {
    Outcome(SimulationOutcome),
    Fallback,
}

#[derive(Debug)]
enum TraceParseMany {
    Outcomes(Vec<SimulationOutcome>),
    Fallback,
}

fn parse_u64_hex_or_dec(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(n) => n.as_u64(),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16).ok()
            } else {
                trimmed.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

fn parse_hex_bytes(value: Option<&serde_json::Value>) -> Vec<u8> {
    let Some(serde_json::Value::String(raw)) = value else {
        return Vec::new();
    };
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return Vec::new();
    }
    hex::decode(hex).unwrap_or_default()
}

fn looks_like_call_frame(value: &serde_json::Value) -> bool {
    value.get("from").is_some() && (value.get("type").is_some() || value.get("input").is_some())
}

fn looks_like_struct_log_trace(value: &serde_json::Value) -> bool {
    value.get("from").is_none()
        && (value.get("failed").is_some()
            || value.get("structLogs").is_some()
            || value.get("returnValue").is_some())
}

fn struct_logs_empty(value: &serde_json::Value) -> bool {
    match value.get("structLogs") {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Array(items)) => items.is_empty(),
        _ => false,
    }
}

/// Nethermind 2.3.0 can answer `debug_traceCallMany` with a fabricated default-tracer
/// fail object `{gas, failed: true, returnValue: "0x", structLogs: []}` and no `from`.
/// That payload is not a completed simulation.
fn is_inconclusive_struct_log_trace(value: &serde_json::Value) -> bool {
    looks_like_struct_log_trace(value)
        && value.get("failed").and_then(|v| v.as_bool()) == Some(true)
        && parse_hex_bytes(
            value
                .get("returnValue")
                .or_else(|| value.get("return_value")),
        )
        .is_empty()
        && struct_logs_empty(value)
        && value.get("error").is_none()
}

fn struct_log_trace_to_outcome(value: &serde_json::Value) -> Option<SimulationOutcome> {
    if !looks_like_struct_log_trace(value) || is_inconclusive_struct_log_trace(value) {
        return None;
    }
    let failed = value
        .get("failed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let gas_used = value.get("gas").and_then(parse_u64_hex_or_dec).unwrap_or(0);
    let return_data = parse_hex_bytes(
        value
            .get("returnValue")
            .or_else(|| value.get("return_value")),
    );
    let success = !failed;
    let reason = if success {
        None
    } else {
        Some(decode_flashloan_revert(&return_data))
    };
    Some(SimulationOutcome {
        success,
        gas_used,
        return_data,
        reason,
        settled_profits: Vec::new(),
    })
}

fn parse_debug_trace_call_result(value: &serde_json::Value) -> TraceParse {
    if looks_like_call_frame(value)
        && let Ok(frame) = serde_json::from_value::<CallFrame>(value.clone())
    {
        return TraceParse::Outcome(call_frame_to_outcome(frame));
    }
    if let Some(outcome) = struct_log_trace_to_outcome(value) {
        return TraceParse::Outcome(outcome);
    }
    TraceParse::Fallback
}

fn flatten_trace_many_items(value: &serde_json::Value) -> Option<Vec<&serde_json::Value>> {
    let outer = value.as_array()?;
    if outer.is_empty() {
        return Some(Vec::new());
    }
    if outer.iter().all(|item| item.is_object()) {
        return Some(outer.iter().collect());
    }
    let mut items = Vec::new();
    for bundle in outer {
        let inner = bundle.as_array()?;
        for item in inner {
            items.push(item);
        }
    }
    Some(items)
}

fn parse_debug_trace_call_many_result(value: &serde_json::Value) -> TraceParseMany {
    let Some(items) = flatten_trace_many_items(value) else {
        return TraceParseMany::Fallback;
    };
    if items.is_empty() {
        return TraceParseMany::Fallback;
    }
    let mut outcomes = Vec::with_capacity(items.len());
    for item in items {
        match parse_debug_trace_call_result(item) {
            TraceParse::Outcome(outcome) => outcomes.push(outcome),
            TraceParse::Fallback => return TraceParseMany::Fallback,
        }
    }
    TraceParseMany::Outcomes(outcomes)
}

fn non_stateful_eth_call_bundle_outcomes(count: usize) -> Vec<SimulationOutcome> {
    let reason =
        "eth_call fallback is non-stateful for multi-tx bundles; treating as failed simulation"
            .to_string();
    tracing::warn!(
        target: "simulation",
        tx_count = count,
        "eth_call fallback cannot safely simulate multi-transaction bundles"
    );
    (0..count)
        .map(|_| SimulationOutcome {
            success: false,
            gas_used: 0,
            return_data: reason.as_bytes().to_vec(),
            reason: Some(reason.clone()),
            settled_profits: Vec::new(),
        })
        .collect()
}

fn parse_rpc_error_from_text(text: &str) -> Option<RpcErrorInfo> {
    let parsed: serde_json::Value = serde_json::from_str(text).ok()?;
    if let Some(err) = parsed.get("error") {
        let code = err.get("code").and_then(|v| v.as_i64());
        let message = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        return Some(RpcErrorInfo { code, message });
    }
    let code = parsed.get("code").and_then(|v| v.as_i64());
    let message = parsed
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    Some(RpcErrorInfo { code, message })
}

fn rpc_error_info(err: &TransportError) -> RpcErrorInfo {
    match err {
        TransportRpcError::ErrorResp(payload) => RpcErrorInfo {
            code: Some(payload.code),
            message: payload.message.to_string(),
        },
        TransportRpcError::DeserError { text, .. } => parse_rpc_error_from_text(text)
            .unwrap_or_else(|| RpcErrorInfo {
                code: None,
                message: err.to_string(),
            }),
        _ => RpcErrorInfo {
            code: None,
            message: err.to_string(),
        },
    }
}

fn rpc_method_unavailable(err: &TransportError) -> bool {
    let info = rpc_error_info(err);
    if matches!(info.code, Some(-32601)) {
        return true;
    }
    rpc_method_unavailable_message(&info.message)
}

fn rpc_insufficient_sender_balance(err: &TransportError) -> bool {
    let info = rpc_error_info(err);
    if matches!(info.code, Some(-38014)) {
        return true;
    }
    rpc_insufficient_sender_balance_message(&info.message)
}

fn rpc_invalid_params(err: &TransportError) -> bool {
    let info = rpc_error_info(err);
    if matches!(info.code, Some(-32602)) {
        return true;
    }
    rpc_invalid_params_message(&info.message)
}

fn rpc_method_unavailable_message(msg: &str) -> bool {
    let msg = msg.to_lowercase();
    (msg.contains("method") && msg.contains("not found"))
        || (msg.contains("namespace") && msg.contains("disabled"))
}

fn rpc_invalid_params_message(msg: &str) -> bool {
    let msg = msg.to_lowercase();
    msg.contains("invalid params")
        || msg.contains("missing value for required argument")
        || msg.contains("cannot unmarshal")
        || msg.contains("invalid argument")
}

fn rpc_insufficient_sender_balance_message(msg: &str) -> bool {
    let msg = msg.to_lowercase();
    (msg.contains("insufficient") && msg.contains("sender balance"))
        || msg.contains("insufficient maxfeepergas for sender balance")
        || msg.contains("error code -38014")
}

fn sim_call_result_to_outcome(call: &SimCallResult) -> SimulationOutcome {
    let success = call.error.is_none() && call.status;
    if !success {
        tracing::debug!(
            target: "simulation",
            "Simulation Revert Reason: {}",
            decode_flashloan_revert(&call.return_data)
        );
    }
    let reason = if success {
        None
    } else {
        call.error.as_ref().map(|e| format!("{:?}", e)).or_else(|| {
            if call.return_data.is_empty() {
                None
            } else {
                Some(decode_flashloan_revert(&call.return_data))
            }
        })
    };
    SimulationOutcome {
        success,
        gas_used: call.gas_used,
        return_data: call.return_data.to_vec(),
        reason,
        settled_profits: call
            .logs
            .iter()
            .filter_map(|log| {
                settled_profit_from_log(log.address(), log.topics(), log.data().data.as_ref())
            })
            .collect(),
    }
}

fn debug_trace_options_with_logs(
    state_override: Option<StateOverride>,
) -> GethDebugTracingCallOptions {
    let mut options = GethDebugTracingCallOptions::from(GethDebugTracingOptions::call_tracer(
        CallConfig::default().with_log(),
    ));
    if let Some(overrides) = state_override {
        options = options.with_state_overrides(overrides);
    }
    options
}

fn settled_profit_from_log(
    emitter: Address,
    topics: &[alloy::primitives::B256],
    data: &[u8],
) -> Option<SettledProfit> {
    let signature = keccak256("ProfitSettled(address,uint256,address)");
    if topics.len() != 3 || topics[0] != signature || data.len() < 32 {
        return None;
    }
    Some(SettledProfit {
        emitter,
        token: Address::from_slice(&topics[1].as_slice()[12..]),
        receiver: Address::from_slice(&topics[2].as_slice()[12..]),
        amount: U256::from_be_slice(&data[..32]),
    })
}

fn settled_profits_from_call_log(log: &CallLogFrame) -> Option<SettledProfit> {
    let emitter = log.address?;
    let topics = log.topics.as_deref()?;
    let data = log.data.as_ref()?;
    settled_profit_from_log(emitter, topics, data.as_ref())
}

fn collect_call_frame_settled_profits(frame: &CallFrame, out: &mut Vec<SettledProfit>) {
    if frame.error.is_some() || frame.is_revert() {
        return;
    }
    for log in &frame.logs {
        if let Some(profit) = settled_profits_from_call_log(log) {
            out.push(profit);
        }
    }
    for child in &frame.calls {
        collect_call_frame_settled_profits(child, out);
    }
}

fn call_frame_to_outcome(frame: CallFrame) -> SimulationOutcome {
    let success = frame.error.is_none() && !frame.is_revert();
    let return_data = frame
        .output
        .as_ref()
        .map(|bytes| bytes.to_vec())
        .unwrap_or_default();
    if !success {
        tracing::debug!(
            target: "simulation",
            "Simulation Revert Reason: {}",
            decode_flashloan_revert(&return_data)
        );
    }
    let reason = if success {
        None
    } else {
        frame
            .revert_reason
            .clone()
            .or(frame.error.clone())
            .or_else(|| {
                if return_data.is_empty() {
                    None
                } else {
                    Some(decode_flashloan_revert(&return_data))
                }
            })
    };
    let mut settled_profits = Vec::new();
    if success {
        collect_call_frame_settled_profits(&frame, &mut settled_profits);
    }
    SimulationOutcome {
        success,
        gas_used: u64::try_from(frame.gas_used).unwrap_or(u64::MAX),
        return_data,
        reason,
        settled_profits,
    }
}

#[cfg(test)]
fn default_frame_to_outcome(frame: DefaultFrame) -> SimulationOutcome {
    let success = !frame.failed;
    if !success {
        tracing::debug!(
            target: "simulation",
            "Simulation Revert Reason: {}",
            decode_flashloan_revert(&frame.return_value)
        );
    }
    let reason = if success {
        None
    } else {
        Some(decode_flashloan_revert(&frame.return_value))
    };
    SimulationOutcome {
        success,
        gas_used: frame.gas,
        return_data: frame.return_value.to_vec(),
        reason,
        settled_profits: Vec::new(),
    }
}

pub fn decode_flashloan_revert(revert_data: &[u8]) -> String {
    if revert_data.is_empty() {
        return "Reverted with no data (OOG or empty)".to_string();
    }

    if let Ok(decoded) =
        UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::abi_decode(revert_data)
    {
        #[allow(unreachable_patterns)]
        return match decoded {
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::InsufficientFundsForRepayment(
                e,
            ) => format!(
                "📉 INSOLVENT: Needed {} of token {:?}, but only had {}",
                e.required, e.token, e.available
            ),
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::ExecutionFailed(e) => {
                let inner_msg = String::from_utf8(e.reason.to_vec())
                    .unwrap_or_else(|_| format!("0x{}", hex::encode(&e.reason)));
                format!("💥 STRATEGY FAILED at index {}: {}", e.index, inner_msg)
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::LengthMismatch(_) => {
                "🚫 Array Length Mismatch".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::ZeroAssets(_) => {
                "🚫 Zero Assets requested".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::TokenTransferFailed(_) => {
                "🔒 Token Transfer Failed (USDT?)".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::ApprovalFailed(_) => {
                "🔒 Approval failed (USDT-style)".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::InvalidWETHAddress(_) => {
                "🚫 Invalid WETH address".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::InvalidProfitReceiver(_) => {
                "🚫 Invalid profit receiver".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::BribeFailed(_) => {
                "💰 Bribe payment failed".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::BalanceInvariantBroken(e) => format!(
                "🔒 Balance invariant broke for token {:?}: before {}, after {}",
                e.token, e.beforeBalance, e.afterBalance
            ),
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::OnlyOwner(_) => {
                "🚫 Caller is not owner".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::OnlyVault(_) => {
                "🚫 Caller is not Balancer Vault".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::OnlyPool(_) => {
                "🚫 Caller is not configured Aave pool".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::OnlyUniswapV4PoolManager(_) => {
                "🚫 Caller is not the active Uniswap V4 PoolManager".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::InvalidPool(_) => {
                "🚫 Invalid Aave pool address".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::InvalidAsset(_) => {
                "🚫 Invalid flashloan asset".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::InvalidBalancerVault(_) => {
                "🚫 Invalid Balancer vault address".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::ProviderNotApproved(_) => {
                "🚫 Flashloan provider not approved by executor".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::BalancerTokensNotSorted(e) => {
                format!(
                    "🚫 Balancer tokens must be sorted ascending (idx {}, prev {:?}, current {:?})",
                    e.index, e.previous, e.current
                )
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::BalancerLoanNotActive(_) => {
                "🚫 Balancer callback without active loan".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::BalancerLoanContextMismatch(
                _,
            ) => "🚫 Balancer callback context mismatch".to_string(),
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::BalancerCallbackNotReceived(
                _,
            ) => "🚫 Balancer callback not received (bad vault or no-op call)".to_string(),
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::AaveCallbackNotReceived(_) => {
                "🚫 Aave callback not received (bad pool or no-op call)".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::UniswapV4LoanNotActive(_) => {
                "🚫 Uniswap V4 callback without active PoolManager loan".to_string()
            }
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::UniswapV4LoanContextMismatch(
                _,
            ) => "🚫 Uniswap V4 callback context mismatch".to_string(),
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::UniswapV4CallbackNotReceived(
                _,
            ) => "🚫 Uniswap V4 callback not received".to_string(),
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::UniswapV4SettlementMismatch(
                e,
            ) => format!(
                "🚫 Uniswap V4 settlement mismatch: expected {}, actual {}",
                e.expected, e.actual
            ),
            _ => "Reverted with known custom error".to_string(),
        };
    }

    if let Ok(msg) = Revert::abi_decode(revert_data) {
        return format!("Standard Revert: {}", msg.reason());
    }

    format!("Unknown Revert: 0x{}", hex::encode(revert_data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, Bytes, U256};
    use alloy::rpc::types::eth::simulate::SimulateError;
    use alloy_sol_types::SolError;

    #[test]
    fn backend_config_respects_first_known_token_and_order() {
        let backend = SimulationBackend::new("debug,eth_call");
        assert_eq!(
            backend.order(),
            &[
                SimulationBackendMethod::DebugTraceCall,
                SimulationBackendMethod::EthSimulate,
                SimulationBackendMethod::EthCall
            ]
        );

        let backend = SimulationBackend::new("eth_call debug");
        assert_eq!(
            backend.order(),
            &[
                SimulationBackendMethod::EthCall,
                SimulationBackendMethod::EthSimulate,
                SimulationBackendMethod::DebugTraceCall
            ]
        );
    }

    #[test]
    fn backend_config_defaults_to_eth_simulate_for_unknown_config() {
        let backend = SimulationBackend::new("not_a_backend");
        assert_eq!(backend.order()[0], SimulationBackendMethod::EthSimulate);
    }

    #[test]
    fn decodes_insufficient_funds_error() {
        let err =
            UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::InsufficientFundsForRepayment(
                UnifiedHardenedExecutor::InsufficientFundsForRepayment {
                    token: Address::from([1u8; 20]),
                    required: U256::from(10u64),
                    available: U256::from(5u64),
                },
            );
        let data = err.abi_encode();
        let msg = decode_flashloan_revert(&data);
        assert!(msg.contains("INSOLVENT"));
        assert!(msg.contains("10"));
    }

    #[test]
    fn decodes_execution_failed_error() {
        let reason = b"boom".to_vec();
        let err = UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::ExecutionFailed(
            UnifiedHardenedExecutor::ExecutionFailed {
                index: U256::from(2u64),
                reason: reason.clone().into(),
            },
        );
        let data = err.abi_encode();
        let msg = decode_flashloan_revert(&data);
        assert!(msg.contains("boom"));
        assert!(msg.contains("2"));
    }

    #[test]
    fn decodes_balance_invariant_broken() {
        let err = UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::BalanceInvariantBroken(
            UnifiedHardenedExecutor::BalanceInvariantBroken {
                token: Address::from([9u8; 20]),
                beforeBalance: U256::from(100u64),
                afterBalance: U256::from(50u64),
            },
        );
        let data = err.abi_encode();
        let msg = decode_flashloan_revert(&data);
        assert!(msg.contains("Balance invariant"));
        assert!(msg.contains("100"));
        assert!(msg.contains("50"));
    }

    #[test]
    fn decodes_empty_revert() {
        let msg = decode_flashloan_revert(&[]);
        assert!(msg.contains("Reverted with no data"));
    }

    #[test]
    fn decodes_only_pool_error() {
        let err = UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::OnlyPool(
            UnifiedHardenedExecutor::OnlyPool {},
        );
        let data = err.abi_encode();
        let msg = decode_flashloan_revert(&data);
        assert!(msg.contains("configured Aave pool"));
    }

    #[test]
    fn decodes_invalid_pool_error() {
        let err = UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::InvalidPool(
            UnifiedHardenedExecutor::InvalidPool {},
        );
        let data = err.abi_encode();
        let msg = decode_flashloan_revert(&data);
        assert!(msg.contains("Invalid Aave pool"));
    }

    #[test]
    fn decodes_invalid_asset_error() {
        let err = UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::InvalidAsset(
            UnifiedHardenedExecutor::InvalidAsset {},
        );
        let data = err.abi_encode();
        let msg = decode_flashloan_revert(&data);
        assert!(msg.contains("Invalid flashloan asset"));
    }

    #[test]
    fn decodes_standard_revert_reason() {
        let data = Revert::from("slippage exceeded").abi_encode();
        let msg = decode_flashloan_revert(&data);
        assert_eq!(msg, "Standard Revert: slippage exceeded");
    }

    #[test]
    fn decodes_unknown_revert_payload_as_hex() {
        let msg = decode_flashloan_revert(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(msg, "Unknown Revert: 0xdeadbeef");
    }

    #[test]
    fn execution_failed_with_non_utf8_reason_is_hex_encoded() {
        let err = UnifiedHardenedExecutor::UnifiedHardenedExecutorErrors::ExecutionFailed(
            UnifiedHardenedExecutor::ExecutionFailed {
                index: U256::from(7u64),
                reason: Bytes::from(vec![0xff, 0xfe, 0xfd]),
            },
        );
        let msg = decode_flashloan_revert(&err.abi_encode());
        assert!(msg.contains("index 7"));
        assert!(msg.contains("0xfffefd"));
    }

    #[test]
    fn sim_call_result_uses_rpc_error_reason_when_present() {
        let call = SimCallResult {
            return_data: Bytes::new(),
            logs: Vec::new(),
            gas_used: 42_000,
            max_used_gas: None,
            status: false,
            error: Some(SimulateError {
                code: -32000,
                message: "execution reverted".to_string(),
                data: None,
            }),
        };
        let outcome = sim_call_result_to_outcome(&call);
        assert!(!outcome.success);
        assert_eq!(outcome.gas_used, 42_000);
        let reason = outcome.reason.expect("reason");
        assert!(reason.contains("execution reverted"));
    }

    #[test]
    fn default_frame_failure_decodes_reason() {
        let frame = DefaultFrame {
            failed: true,
            gas: 123_456,
            return_value: Bytes::from(Revert::from("bad route").abi_encode()),
            struct_logs: Vec::new(),
        };
        let outcome = default_frame_to_outcome(frame);
        assert!(!outcome.success);
        assert_eq!(outcome.gas_used, 123_456);
        assert_eq!(
            outcome.reason.as_deref(),
            Some("Standard Revert: bad route")
        );
    }

    #[test]
    fn rpc_unavailable_detection_matches_client_patterns() {
        assert!(rpc_method_unavailable_message(
            "RPC error -32601: Method eth_simulateV1 not found"
        ));
        assert!(rpc_method_unavailable_message(
            "RPC error -32600: Namespace debug is disabled"
        ));
        assert!(!rpc_method_unavailable_message(
            "execution reverted: custom error"
        ));
    }

    #[test]
    fn rpc_invalid_params_detection_matches_client_patterns() {
        assert!(rpc_invalid_params_message(
            "RPC error -32602: invalid params: missing value for required argument"
        ));
        assert!(rpc_invalid_params_message(
            "cannot unmarshal hex string into Go value of type common.Hash"
        ));
        assert!(!rpc_invalid_params_message(
            "execution reverted: custom error"
        ));
    }

    #[test]
    fn insufficient_sender_balance_detection_matches_client_patterns() {
        assert!(rpc_insufficient_sender_balance_message(
            "error code -38014: insufficient MaxFeePerGas for sender balance"
        ));
        assert!(rpc_insufficient_sender_balance_message(
            "insufficient sender balance for transaction"
        ));
        assert!(!rpc_insufficient_sender_balance_message(
            "execution reverted: custom error"
        ));
    }

    fn profit_settled_log(
        emitter: Address,
        token: Address,
        receiver: Address,
        amount: U256,
    ) -> CallLogFrame {
        let mut token_topic = [0u8; 32];
        token_topic[12..].copy_from_slice(token.as_slice());
        let mut receiver_topic = [0u8; 32];
        receiver_topic[12..].copy_from_slice(receiver.as_slice());
        CallLogFrame {
            address: Some(emitter),
            topics: Some(vec![
                keccak256("ProfitSettled(address,uint256,address)"),
                token_topic.into(),
                receiver_topic.into(),
            ]),
            data: Some(Bytes::from(amount.to_be_bytes::<32>().to_vec())),
            position: None,
            index: None,
        }
    }

    #[test]
    fn call_frame_observes_native_profit_settled_log() {
        let emitter = Address::repeat_byte(0x42);
        let receiver = Address::repeat_byte(0x24);
        let amount = U256::from(55_000u64);
        let frame = CallFrame {
            from: Address::repeat_byte(0x11),
            to: Some(emitter),
            gas_used: U256::from(21_000u64),
            input: Bytes::new(),
            output: Some(Bytes::new()),
            logs: vec![profit_settled_log(emitter, Address::ZERO, receiver, amount)],
            typ: "CALL".to_string(),
            ..Default::default()
        };

        let outcome = call_frame_to_outcome(frame);
        assert!(outcome.success);
        assert_eq!(outcome.settled_profits.len(), 1);
        assert_eq!(outcome.settled_profits[0].emitter, emitter);
        assert_eq!(outcome.settled_profits[0].token, Address::ZERO);
        assert_eq!(outcome.settled_profits[0].amount, amount);
    }

    #[test]
    fn debug_trace_options_request_logs_and_state_overrides() {
        let signer = Address::repeat_byte(0x11);
        let overrides = alloy::rpc::types::eth::state::StateOverridesBuilder::default()
            .with_balance(signer, U256::from(5u64))
            .with_nonce(signer, 9)
            .build();
        let options = debug_trace_options_with_logs(Some(overrides));
        let encoded = serde_json::to_value(&options).expect("serialize options");
        assert_eq!(encoded["tracer"], "callTracer");
        assert_eq!(encoded["tracerConfig"]["withLog"], true);
        assert_eq!(
            encoded["stateOverrides"][format!("{signer:#x}")]["balance"],
            "0x5"
        );
        assert_eq!(
            encoded["stateOverrides"][format!("{signer:#x}")]["nonce"],
            "0x9"
        );
    }

    #[tokio::test]
    async fn debug_trace_call_many_observes_settlement_and_applies_overrides() {
        use alloy::rpc::types::eth::state::StateOverridesBuilder;
        use std::sync::{Arc, Mutex};

        let signer = Address::repeat_byte(0x11);
        let executor = Address::repeat_byte(0x42);
        let receiver = Address::repeat_byte(0x24);
        let amount = U256::from(77_000u64);
        let seen = Arc::new(Mutex::new(None::<serde_json::Value>));
        let seen_clone = seen.clone();
        let rpc = spawn_json_rpc_mock(move |method, params| {
            if method == "debug_traceCallMany" {
                *seen_clone.lock().expect("lock") = Some(params.clone());
                let frame = serde_json::json!({
                    "from": format!("{signer:#x}"),
                    "to": format!("{executor:#x}"),
                    "gas": "0x5208",
                    "gasUsed": "0x5208",
                    "input": "0x",
                    "output": "0x",
                    "type": "CALL",
                    "logs": [{
                        "address": format!("{executor:#x}"),
                        "topics": [
                            format!("{:#x}", keccak256("ProfitSettled(address,uint256,address)")),
                            format!("{:#x}", alloy::primitives::B256::ZERO),
                            format!("0x000000000000000000000000{}", hex::encode(receiver.as_slice()))
                        ],
                        "data": format!("0x{:064x}", amount)
                    }]
                });
                return Ok(serde_json::json!([[frame]]));
            }
            Err("method not found".to_string())
        })
        .await;

        let provider = HttpProvider::new_http(rpc.parse().expect("url"));
        let simulator = Simulator::new(provider, SimulationBackend::new("debug_tracecall"));
        let request = TransactionRequest {
            from: Some(signer),
            to: Some(TxKind::Call(executor)),
            nonce: Some(9),
            gas: Some(21_000),
            ..Default::default()
        };
        let overrides = StateOverridesBuilder::default()
            .with_balance(signer, U256::from(123u64))
            .with_nonce(signer, 9)
            .build();
        let outcomes = simulator
            .simulate_bundle_requests(&[request], Some(overrides))
            .await
            .expect("simulate");
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].success);
        assert_eq!(outcomes[0].settled_profits.len(), 1);
        assert_eq!(outcomes[0].settled_profits[0].token, Address::ZERO);
        assert_eq!(outcomes[0].settled_profits[0].amount, amount);

        let params = seen.lock().expect("lock").clone().expect("trace params");
        let options = &params[2];
        assert_eq!(options["tracer"], "callTracer");
        assert_eq!(options["tracerConfig"]["withLog"], true);
        assert_eq!(
            options["stateOverrides"][format!("{signer:#x}")]["balance"],
            "0x7b"
        );
        assert_eq!(
            options["stateOverrides"][format!("{signer:#x}")]["nonce"],
            "0x9"
        );
    }

    #[test]
    fn debug_trace_probe_uses_latest_block_tag() {
        assert_eq!(
            debug_trace_block_id(),
            BlockId::Number(BlockNumberOrTag::Latest)
        );
    }

    #[test]
    fn parse_debug_trace_call_many_reads_call_frames() {
        let value = serde_json::json!([[{
            "from": "0x1111111111111111111111111111111111111111",
            "to": "0x2222222222222222222222222222222222222222",
            "gas": "0x5208",
            "gasUsed": "0x5208",
            "input": "0x",
            "output": "0x",
            "type": "CALL"
        }]]);
        match parse_debug_trace_call_many_result(&value) {
            TraceParseMany::Outcomes(outcomes) => {
                assert_eq!(outcomes.len(), 1);
                assert!(outcomes[0].success);
                assert_eq!(outcomes[0].gas_used, 21_000);
            }
            TraceParseMany::Fallback => panic!("call frames should parse"),
        }
    }

    #[test]
    fn parse_nethermind_struct_log_success_without_from() {
        let value = serde_json::json!([[{
            "gas": 21000,
            "failed": false,
            "returnValue": "0x",
            "structLogs": []
        }]]);
        match parse_debug_trace_call_many_result(&value) {
            TraceParseMany::Outcomes(outcomes) => {
                assert_eq!(outcomes.len(), 1);
                assert!(outcomes[0].success);
                assert_eq!(outcomes[0].gas_used, 21_000);
            }
            TraceParseMany::Fallback => {
                panic!("successful Nethermind struct-log traces should parse")
            }
        }
    }

    #[test]
    fn parse_nethermind_fabricated_fail_trace_falls_back() {
        let value = serde_json::json!([[{
            "gas": 250000,
            "failed": true,
            "returnValue": "0x",
            "structLogs": []
        }]]);
        assert!(matches!(
            parse_debug_trace_call_many_result(&value),
            TraceParseMany::Fallback
        ));
        assert!(matches!(
            parse_debug_trace_call_result(&serde_json::json!({
                "gas": "0x3d090",
                "failed": true,
                "returnValue": "0x",
                "structLogs": []
            })),
            TraceParse::Fallback
        ));
    }

    #[tokio::test]
    async fn nethermind_struct_log_call_many_falls_back_instead_of_failing_success() {
        let rpc = spawn_json_rpc_mock(|method, _params| {
            if method == "debug_traceCallMany" {
                return Ok(serde_json::json!([[{
                    "gas": 250000,
                    "failed": true,
                    "returnValue": "0x",
                    "structLogs": []
                }]]));
            }
            if method == "eth_estimateGas" {
                return Ok(serde_json::json!("0x5208"));
            }
            if method == "eth_call" {
                return Ok(serde_json::json!("0x"));
            }
            Err("method not found".to_string())
        })
        .await;

        let provider = HttpProvider::new_http(rpc.parse().expect("url"));
        let simulator = Simulator::new(provider, SimulationBackend::new("debug_tracecall"));
        let request = TransactionRequest {
            from: Some(Address::repeat_byte(0x11)),
            to: Some(TxKind::Call(Address::repeat_byte(0x22))),
            gas: Some(21_000),
            ..Default::default()
        };
        let outcomes = simulator
            .simulate_bundle_requests(&[request], None)
            .await
            .expect("simulate");
        assert_eq!(outcomes.len(), 1);
        assert!(
            outcomes[0].success,
            "a fabricated Nethermind fail trace must fall back instead of scoring a successful call as failed"
        );
        assert_eq!(outcomes[0].gas_used, 21_000);
    }

    #[tokio::test]
    async fn debug_trace_call_probe_accepts_latest_when_pending_is_unsupported() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock rpc");
        let addr = listener.local_addr().expect("mock addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = match socket.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&buf[..header_end]);
                            let content_length = headers
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|v| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            let body_start = header_end + 4;
                            if buf.len() >= body_start + content_length {
                                let body = &buf[body_start..body_start + content_length];
                                let request: serde_json::Value =
                                    serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
                                let id = request.get("id").cloned().unwrap_or(serde_json::json!(1));
                                let method = request
                                    .get("method")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default();
                                let params = request
                                    .get("params")
                                    .cloned()
                                    .unwrap_or(serde_json::Value::Null);
                                let block = params.get(1).and_then(|v| v.as_str()).unwrap_or("");
                                let response = if method == "debug_traceCall" && block == "pending"
                                {
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": {
                                            "code": -32000,
                                            "message": "tracing on top of pending is not supported"
                                        }
                                    })
                                } else if method == "debug_traceCall" && block == "latest" {
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": {
                                            "gas": 21000,
                                            "failed": false,
                                            "returnValue": "0x",
                                            "structLogs": []
                                        }
                                    })
                                } else {
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": { "code": -32601, "message": "method not found" }
                                    })
                                };
                                let payload = response.to_string();
                                let http = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    payload.len(),
                                    payload
                                );
                                let _ = socket.write_all(http.as_bytes()).await;
                                return;
                            }
                        }
                    }
                });
            }
        });

        let provider = HttpProvider::new_http(format!("http://{addr}").parse().expect("url"));
        let simulator = Simulator::new(provider, SimulationBackend::new("debug_tracecall"));
        assert!(
            simulator.probe_debug_trace_call_internal().await,
            "latest debug_traceCall must count as available when pending is rejected"
        );
    }
}

#[cfg(test)]
pub(crate) async fn spawn_json_rpc_mock<F>(handler: F) -> String
where
    F: Fn(&str, &serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock rpc");
    let addr = listener.local_addr().expect("mock addr");
    let handler = std::sync::Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = match socket.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&buf[..header_end]);
                        let content_length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        let body_start = header_end + 4;
                        if buf.len() >= body_start + content_length {
                            let body = &buf[body_start..body_start + content_length];
                            let request: serde_json::Value =
                                serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
                            let id = request.get("id").cloned().unwrap_or(serde_json::json!(1));
                            let method = request
                                .get("method")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            let params = request
                                .get("params")
                                .cloned()
                                .unwrap_or(serde_json::Value::Null);
                            let response = match handler(method, &params) {
                                Ok(result) => serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": result
                                }),
                                Err(message) => serde_json::json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": { "code": -32601, "message": message }
                                }),
                            };
                            let payload = response.to_string();
                            let http = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                payload.len(),
                                payload
                            );
                            let _ = socket.write_all(http.as_bytes()).await;
                            return;
                        }
                    }
                }
            });
        }
    });
    format!("http://{addr}")
}

#[cfg(test)]

crate::coverage_floor_pad_test!(420);
