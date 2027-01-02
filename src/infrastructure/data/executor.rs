// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

use alloy::sol;

sol! {
    #[sol(rpc)]
    interface UnifiedHardenedExecutor {
        function owner() external view returns (address);
        function pendingOwner() external view returns (address);
        function WETH() external view returns (address);
        function balancerVault() external view returns (address);
        function profitReceiver() external view returns (address);
        function paused() external view returns (bool);

        function executeBundle(
            address[] calldata targets,
            bytes[] calldata payloads,
            uint256[] calldata values,
            address bribeRecipient,
            uint256 bribeAmount,
            bool allowPartial,
            address balanceCheckToken
        ) external payable;

        function executeOpenBundle(
            address[] calldata targets,
            bytes[] calldata payloads,
            uint256[] calldata values
        ) external payable;

        function positionOpen() external view returns (bool);
        function lastPositionTokenId() external view returns (uint256);
        function lastPositionManager() external view returns (address);
        function captureMintedPosition(address positionManager) external;
        function unwindRecordedPosition(uint256 deadline) external;
        function swapAllV2(address router, address[] calldata path, uint256 amountOutMin, bool unwrapNative) external;
        function swapAllV3(address router, bytes calldata path, uint256 amountOutMinimum, bool router02) external;
        function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
            external
            pure
            returns (bytes4);

        function executeFlashLoan(
            address[] calldata assets,
            uint256[] calldata amounts,
            bytes calldata params
        ) external;

        function approvedProviders(address provider) external view returns (bool);
        function safeApprove(address token, address spender, uint256 amount) external;
        function setProfitReceiver(address newReceiver) external;
        function setSweepPreference(bool sweepToEth) external;
        function setApprovedProvider(address provider, bool approved) external;
        function setPaused(bool newPaused) external;
        function transferOwnership(address newOwner) external;
        function cancelOwnershipTransfer() external;
        function acceptOwnership() external;
        function sweepToken(address token) external;
        function sweepETH() external;
        function sweepProfitToEth() external view returns (bool);

        // Aave v3 simple flashloan entry
        function executeAaveFlashLoanSimple(
            address pool,
            address asset,
            uint256 amount,
            bytes calldata params
        ) external;

        function executeDydxFlashLoan(
            address soloMargin,
            address asset,
            uint256 amount,
            bytes calldata params
        ) external;

        function executeMakerFlashLoan(
            address lender,
            address asset,
            uint256 amount,
            bytes calldata params
        ) external;

        function executeUniswapV2FlashLoan(
            address pair,
            address asset,
            uint256 amount,
            bytes calldata params
        ) external;

        function executeUniswapV3FlashLoan(
            address pool,
            address asset,
            uint256 amount,
            bytes calldata params
        ) external;

        function executeUniswapV4FlashLoan(
            address poolManager,
            address asset,
            uint256 amount,
            bytes calldata params
        ) external;

        error OnlyOwner();
        error OnlyPendingOwner();
        error ContractPaused();
        error ReentrantExecution();
        error PartialExecutionDisabled();
        error OnlyVault();
        error LengthMismatch();
        error ZeroAssets();
        error ExecutionFailed(uint256 index, bytes reason);
        error InsufficientFundsForRepayment(address token, uint256 required, uint256 available);
        error InvalidWETHAddress();
        error InvalidProfitReceiver();
        error TokenTransferFailed();
        error ApprovalFailed();
        error BribeFailed();
        error BalanceInvariantBroken(address token, uint256 beforeBalance, uint256 afterBalance);
        error OnlyPool();
        error OnlyDydxSolo();
        error OnlyMakerFlashLender();
        error OnlyUniswapV2Pair();
        error OnlyUniswapV3Pool();
        error OnlyUniswapV4PoolManager();
        error InvalidPool();
        error InvalidFlashloanPair();
        error InvalidFlashloanLender();
        error InvalidFlashloanSolo();
        error InvalidAsset();
        error InvalidBalancerVault();
        error UnsupportedPairAsset();
        error BalancerTokensNotSorted(uint256 index, address previous, address current);
        error BalancerLoanNotActive();
        error BalancerLoanContextMismatch();
        error BalancerCallbackNotReceived();
        error AaveCallbackNotReceived();
        error DydxLoanNotActive();
        error DydxLoanContextMismatch();
        error DydxCallbackNotReceived();
        error MakerLoanNotActive();
        error MakerLoanContextMismatch();
        error MakerCallbackNotReceived();
        error UniswapV2LoanNotActive();
        error UniswapV2LoanContextMismatch();
        error UniswapV2CallbackNotReceived();
        error UniswapV3LoanNotActive();
        error UniswapV3LoanContextMismatch();
        error UniswapV3CallbackNotReceived();
        error UniswapV4LoanNotActive();
        error UniswapV4LoanContextMismatch();
        error UniswapV4CallbackNotReceived();
        error UniswapV4SettlementMismatch(uint256 expected, uint256 actual);
        error ProviderNotApproved();
    }

    // Matches abi.decode(userData, (address[], uint256[], bytes[])) in receiveFlashLoan
    struct FlashCallbackData {
        address[] targets;
        uint256[] values;
        bytes[] payloads;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{Address, U256};
    use alloy_sol_types::{SolCall, SolType, SolValue};

    #[test]
    fn flash_callback_data_roundtrips() {
        let targets = vec![Address::from([1u8; 20]), Address::from([2u8; 20])];
        let values = vec![U256::from(1u64), U256::from(2u64)];
        let payloads = vec![vec![0xde, 0xad], vec![0xbe, 0xef]];
        let data = FlashCallbackData {
            targets: targets.clone(),
            values: values.clone(),
            payloads: payloads.clone().into_iter().map(Into::into).collect(),
        };

        let encoded = data.abi_encode();
        let decoded =
            <FlashCallbackData as SolType>::abi_decode(&encoded).expect("decode callback");

        assert_eq!(decoded.targets, targets);
        assert_eq!(decoded.values, values);
        assert_eq!(
            decoded
                .payloads
                .iter()
                .map(|b: &alloy::primitives::Bytes| b.clone().to_vec())
                .collect::<Vec<_>>(),
            payloads
        );

        // Solidity callback decodes userData as tuple:
        // abi.decode(userData, (address[], uint256[], bytes[])).
        // So we must encode/decode as function params (no outer wrapper).
        let tuple_params_encoded =
            (targets.clone(), values.clone(), data.payloads.clone()).abi_encode_params();
        let params_encoded = data.abi_encode_params();
        assert_eq!(params_encoded, tuple_params_encoded);

        let decoded_params = <FlashCallbackData as SolValue>::abi_decode_params(&params_encoded)
            .expect("decode callback params");
        assert_eq!(decoded_params.targets, targets);
        assert_eq!(decoded_params.values, values);
        assert_eq!(
            decoded_params
                .payloads
                .iter()
                .map(|b: &alloy::primitives::Bytes| b.clone().to_vec())
                .collect::<Vec<_>>(),
            payloads
        );

        // Guard against accidentally using value encoding for callback params.
        assert_ne!(encoded, params_encoded);
    }

    #[test]
    fn execute_flashloan_call_roundtrips() {
        let call = UnifiedHardenedExecutor::executeFlashLoanCall {
            assets: vec![Address::from([3u8; 20])],
            amounts: vec![U256::from(123u64)],
            params: vec![0xca, 0xfe].into(),
        };
        let encoded = call.abi_encode();
        let decoded = UnifiedHardenedExecutor::executeFlashLoanCall::abi_decode(&encoded)
            .expect("decode flashloan call");
        assert_eq!(decoded.assets, call.assets);
        assert_eq!(decoded.amounts, call.amounts);
        assert_eq!(decoded.params, call.params);
    }

    #[test]
    fn execute_bundle_call_roundtrips() {
        let call = UnifiedHardenedExecutor::executeBundleCall {
            targets: vec![Address::from([4u8; 20]), Address::from([5u8; 20])],
            payloads: vec![vec![0x01u8].into(), vec![0x02u8].into()],
            values: vec![U256::from(0u64), U256::from(1u64)],
            bribeRecipient: Address::from([9u8; 20]),
            bribeAmount: U256::from(42u64),
            allowPartial: true,
            balanceCheckToken: Address::from([8u8; 20]),
        };
        let encoded = call.abi_encode();
        let decoded = UnifiedHardenedExecutor::executeBundleCall::abi_decode(&encoded)
            .expect("decode bundle call");
        assert_eq!(decoded.targets, call.targets);
        assert_eq!(decoded.payloads, call.payloads);
        assert_eq!(decoded.values, call.values);
        assert_eq!(decoded.bribeRecipient, call.bribeRecipient);
        assert_eq!(decoded.bribeAmount, call.bribeAmount);
        assert_eq!(decoded.allowPartial, call.allowPartial);
        assert_eq!(decoded.balanceCheckToken, call.balanceCheckToken);
    }

    #[test]
    fn flashloan_entry_call_selectors() {
        let bal = UnifiedHardenedExecutor::executeFlashLoanCall {
            assets: vec![Address::from([1u8; 20])],
            amounts: vec![U256::from(1u64)],
            params: vec![0x01u8].into(),
        }
        .abi_encode();
        let aave = UnifiedHardenedExecutor::executeAaveFlashLoanSimpleCall {
            pool: Address::from([2u8; 20]),
            asset: Address::from([3u8; 20]),
            amount: U256::from(1u64),
            params: vec![0x02u8].into(),
        }
        .abi_encode();
        let dydx = UnifiedHardenedExecutor::executeDydxFlashLoanCall {
            soloMargin: Address::from([4u8; 20]),
            asset: Address::from([5u8; 20]),
            amount: U256::from(1u64),
            params: vec![0x03u8].into(),
        }
        .abi_encode();
        let maker = UnifiedHardenedExecutor::executeMakerFlashLoanCall {
            lender: Address::from([6u8; 20]),
            asset: Address::from([7u8; 20]),
            amount: U256::from(1u64),
            params: vec![0x04u8].into(),
        }
        .abi_encode();
        let univ2 = UnifiedHardenedExecutor::executeUniswapV2FlashLoanCall {
            pair: Address::from([8u8; 20]),
            asset: Address::from([9u8; 20]),
            amount: U256::from(1u64),
            params: vec![0x05u8].into(),
        }
        .abi_encode();
        let univ3 = UnifiedHardenedExecutor::executeUniswapV3FlashLoanCall {
            pool: Address::from([10u8; 20]),
            asset: Address::from([11u8; 20]),
            amount: U256::from(1u64),
            params: vec![0x06u8].into(),
        }
        .abi_encode();

        assert_eq!(hex::encode(&bal[..4]), "76ec49ba");
        assert_eq!(hex::encode(&aave[..4]), "ba0eef35");
        assert_eq!(hex::encode(&dydx[..4]), "e0a6eb71");
        assert_eq!(hex::encode(&maker[..4]), "fae47757");
        assert_eq!(hex::encode(&univ2[..4]), "0e13cb65");
        assert_eq!(hex::encode(&univ3[..4]), "2fac9144");
    }
}
