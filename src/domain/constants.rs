// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

#![allow(
    clippy::explicit_iter_loop,
    clippy::match_same_arms,
    clippy::missing_const_for_fn,
    clippy::must_use_candidate,
    clippy::struct_field_names
)]

use crate::common::data_path::resolve_default_data_file;
use crate::common::global_data::parse_global_data_file;
use alloy::primitives::{Address, U256};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;
use std::sync::LazyLock;

// =============================================================================
// NETWORK CONSTANTS
// =============================================================================

pub const CHAIN_ETHEREUM: u64 = 1;
pub const CHAIN_OPTIMISM: u64 = 10;
pub const CHAIN_BSC: u64 = 56;
pub const CHAIN_POLYGON: u64 = 137;
pub const CHAIN_ARBITRUM: u64 = 42161;
pub const CHAIN_SEPOLIA: u64 = 11155111;

pub const FLASHBOTS_MAINNET_RELAY_URL: &str = "https://relay.flashbots.net";
pub const FLASHBOTS_SEPOLIA_RELAY_URL: &str = "https://relay-sepolia.flashbots.net";

// Block times in seconds (approximate)
pub fn get_block_time(chain_id: u64) -> u64 {
    match chain_id {
        CHAIN_ETHEREUM => 12,
        CHAIN_BSC => 3,
        CHAIN_POLYGON | CHAIN_OPTIMISM | CHAIN_ARBITRUM => 2,
        _ => 12,
    }
}

// =============================================================================
// GAS & TRANSACTION CONSTANTS
// =============================================================================

pub const DEFAULT_GAS_LIMIT: u64 = 250_000;
pub const MAX_GAS_LIMIT: u64 = 8_000_000;
pub const DEFAULT_PRIORITY_FEE_GWEI: u64 = 2;

// Flashbots documented limits.
pub const FLASHBOTS_MAX_TXS: usize = 100;
pub const FLASHBOTS_MAX_BYTES: usize = 300_000;

// =============================================================================
// MEV CONSTANTS (Using U256 for precise Wei math)
// =============================================================================

// 0.0009 ETH baseline net profit floor; conservative enough for weak edges while
// still allowing low-fee opportunities to pass.
pub static MIN_PROFIT_THRESHOLD_WEI: LazyLock<U256> =
    LazyLock::new(|| U256::from(900_000_000_000_000u64));

// 0.00002 ETH
pub static LOW_BALANCE_THRESHOLD_WEI: LazyLock<U256> =
    LazyLock::new(|| U256::from(20_000_000_000_000u64));

static GLOBAL_DATA_DEFAULTS: LazyLock<GlobalDataFileRaw> = LazyLock::new(|| {
    let path = resolve_default_data_file("global_data.json", None);
    load_global_data_defaults(path.as_path())
});

static ADDRESS_REGISTRY_DEFAULTS: LazyLock<AddressRegistryDefaults> =
    LazyLock::new(|| load_address_registry_defaults(&GLOBAL_DATA_DEFAULTS.address_registry));

static WRAPPED_NATIVE_BY_CHAIN: LazyLock<HashMap<u64, Address>> = LazyLock::new(|| {
    let mut merged = load_wrapped_native_from_tokenlist(&GLOBAL_DATA_DEFAULTS.tokenlist);
    // If registry provides a wrapped-native address per chain, prefer it.
    for (chain_id, addr) in &ADDRESS_REGISTRY_DEFAULTS.wrapped_native_by_chain {
        merged.insert(*chain_id, *addr);
    }
    merged
});

static NATIVE_SENTINEL_BY_CHAIN: LazyLock<HashMap<u64, Address>> =
    LazyLock::new(|| load_native_sentinel_from_tokenlist(&GLOBAL_DATA_DEFAULTS.tokenlist));

#[derive(Debug, Clone, Default)]
struct AddressRegistryDefaults {
    routers_by_chain: HashMap<u64, HashMap<String, Address>>,
    balancer_vault_by_chain: HashMap<u64, Address>,
    aave_pool_by_chain: HashMap<u64, Address>,
    aave_addresses_provider_by_chain: HashMap<u64, Address>,
    wrapped_native_by_chain: HashMap<u64, Address>,
    chainlink_feeds_by_chain: HashMap<u64, HashMap<String, Address>>,
}

#[derive(Debug, Deserialize, Default, Clone)]
struct AddressRegistryFileRaw {
    #[serde(default)]
    chains: HashMap<String, AddressRegistryChainRaw>,
}

#[derive(Debug, Deserialize, Default, Clone)]
struct AddressRegistryChainRaw {
    #[serde(default)]
    routers: HashMap<String, String>,
    balancer_vault: Option<String>,
    aave_pool: Option<String>,
    aave_addresses_provider: Option<String>,
    #[serde(default)]
    chainlink_feeds: HashMap<String, String>,
}

#[derive(Debug, Deserialize, Default, Clone)]
struct TokenlistEntryRaw {
    symbol: String,
    #[serde(default)]
    addresses: HashMap<String, String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct GlobalDataFileRaw {
    #[serde(default)]
    address_registry: AddressRegistryFileRaw,
    #[serde(default)]
    tokenlist: Vec<TokenlistEntryRaw>,
}

fn parse_address(raw: &str) -> Option<Address> {
    Address::from_str(raw).ok()
}

fn load_global_data_defaults(path: &Path) -> GlobalDataFileRaw {
    parse_global_data_file(path, "global_data defaults").unwrap_or_else(|e| {
        panic!(
            "Failed to load required global_data defaults from {}: {}",
            path.display(),
            e
        )
    })
}

fn load_address_registry_defaults(parsed: &AddressRegistryFileRaw) -> AddressRegistryDefaults {
    let mut out = AddressRegistryDefaults::default();

    for (chain_raw, chain) in parsed.chains.clone() {
        let Ok(chain_id) = chain_raw.parse::<u64>() else {
            continue;
        };

        let mut routers = HashMap::new();
        for (name, addr_raw) in chain.routers {
            let Some(addr) = parse_address(&addr_raw) else {
                continue;
            };
            let key = name.trim().to_ascii_lowercase();
            if key == "wrapped_native" || key == "weth" || key == "weth9" || key == "wbnb" {
                out.wrapped_native_by_chain.insert(chain_id, addr);
            }
            routers.insert(key, addr);
        }

        if let Some(vault) = chain.balancer_vault.as_deref().and_then(parse_address) {
            out.balancer_vault_by_chain.insert(chain_id, vault);
            routers
                .entry("balancer_v2_vault".to_string())
                .or_insert(vault);
        }

        if let Some(pool) = chain.aave_pool.as_deref().and_then(parse_address) {
            out.aave_pool_by_chain.insert(chain_id, pool);
        }

        if let Some(provider) = chain
            .aave_addresses_provider
            .as_deref()
            .and_then(parse_address)
        {
            out.aave_addresses_provider_by_chain
                .insert(chain_id, provider);
        }

        if !routers.is_empty() {
            out.routers_by_chain.insert(chain_id, routers);
        }

        let mut feeds = HashMap::new();
        for (symbol, addr_raw) in chain.chainlink_feeds {
            let Some(addr) = parse_address(&addr_raw) else {
                continue;
            };
            feeds.insert(symbol.trim().to_ascii_uppercase(), addr);
        }
        if !feeds.is_empty() {
            out.chainlink_feeds_by_chain.insert(chain_id, feeds);
        }
    }

    out
}

fn wrapped_symbol_match(chain_id: u64, symbol_upper: &str) -> bool {
    match chain_id {
        CHAIN_BSC => symbol_upper == "WBNB",
        CHAIN_POLYGON => symbol_upper == "WMATIC" || symbol_upper == "WETH",
        _ => symbol_upper == "WETH",
    }
}

fn native_symbol_match(chain_id: u64, symbol_upper: &str) -> bool {
    match chain_id {
        CHAIN_BSC => symbol_upper == "BNB",
        CHAIN_POLYGON => symbol_upper == "MATIC",
        _ => symbol_upper == "ETH",
    }
}

fn load_wrapped_native_from_tokenlist(entries: &[TokenlistEntryRaw]) -> HashMap<u64, Address> {
    let mut out = HashMap::new();
    for entry in entries.iter().cloned() {
        let symbol_upper = entry.symbol.trim().to_ascii_uppercase();
        for (chain_raw, addr_raw) in entry.addresses {
            let Ok(chain_id) = chain_raw.parse::<u64>() else {
                continue;
            };
            if !wrapped_symbol_match(chain_id, &symbol_upper) {
                continue;
            }
            let Some(addr) = parse_address(&addr_raw) else {
                continue;
            };
            out.entry(chain_id).or_insert(addr);
        }
    }

    out
}

fn load_native_sentinel_from_tokenlist(entries: &[TokenlistEntryRaw]) -> HashMap<u64, Address> {
    let mut out = HashMap::new();
    for entry in entries.iter().cloned() {
        let symbol_upper = entry.symbol.trim().to_ascii_uppercase();
        let has_native_tag = entry
            .tags
            .iter()
            .any(|tag| tag.trim().eq_ignore_ascii_case("native"));

        for (chain_raw, addr_raw) in entry.addresses {
            let Ok(chain_id) = chain_raw.parse::<u64>() else {
                continue;
            };
            if !has_native_tag && !native_symbol_match(chain_id, &symbol_upper) {
                continue;
            }
            let Some(addr) = parse_address(&addr_raw) else {
                continue;
            };
            out.entry(chain_id).or_insert(addr);
        }
    }

    out
}

// =============================================================================
// LOGGING DEFAULTS
// =============================================================================

pub const DEFAULT_LOG_LEVEL: &str = "info";
pub const LOG_FILE_NAME: &str = "oxidity_searcher.log";

pub fn default_routers_for_chain(chain_id: u64) -> HashMap<String, Address> {
    ADDRESS_REGISTRY_DEFAULTS
        .routers_by_chain
        .get(&chain_id)
        .cloned()
        .unwrap_or_default()
}

pub fn default_uniswap_v2_router(chain_id: u64) -> Option<Address> {
    let routers = ADDRESS_REGISTRY_DEFAULTS.routers_by_chain.get(&chain_id)?;
    routers
        .get("uniswap_v2_router02")
        .copied()
        .or_else(|| routers.get("uniswap_v2_router").copied())
}

pub fn default_uniswap_v3_router(chain_id: u64) -> Option<Address> {
    let routers = ADDRESS_REGISTRY_DEFAULTS.routers_by_chain.get(&chain_id)?;
    routers
        .get("uniswap_v3_swaprouter02")
        .copied()
        .or_else(|| routers.get("uniswap_v3_router02").copied())
        .or_else(|| routers.get("uniswap_v3_swaprouter").copied())
        .or_else(|| routers.get("uniswap_v3_router").copied())
}

pub fn default_uniswap_universal_router(chain_id: u64) -> Option<Address> {
    let routers = ADDRESS_REGISTRY_DEFAULTS.routers_by_chain.get(&chain_id)?;
    routers
        .get("uniswap_universal_router_v2_1_1")
        .copied()
        .or_else(|| routers.get("uniswap_universal_router_v2_2").copied())
        .or_else(|| routers.get("uniswap_universal_router_v2").copied())
        .or_else(|| routers.get("uniswap_universal_router").copied())
}

pub fn default_uniswap_universal_routers(chain_id: u64) -> Vec<Address> {
    let Some(routers) = ADDRESS_REGISTRY_DEFAULTS.routers_by_chain.get(&chain_id) else {
        return Vec::new();
    };
    let mut out: Vec<Address> = routers
        .iter()
        .filter_map(|(name, addr)| {
            if name.starts_with("uniswap_universal_router") {
                Some(*addr)
            } else {
                None
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn default_address_from_router_keys(chain_id: u64, keys: &[&str]) -> Option<Address> {
    let routers = ADDRESS_REGISTRY_DEFAULTS.routers_by_chain.get(&chain_id)?;
    for key in keys {
        if let Some(addr) = routers.get(*key).copied() {
            return Some(addr);
        }
    }
    None
}

pub fn default_dydx_solo_margin(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(chain_id, &["dydx_solo_margin", "dydx_solo", "solo_margin"])
}

pub fn default_maker_flash_lender(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(
        chain_id,
        &["maker_mcd_flash", "maker_flash_lender", "mcd_flash"],
    )
}

pub fn default_uniswap_v2_factory(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(chain_id, &["uniswap_v2_factory"])
}

pub fn default_sushiswap_v2_factory(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(chain_id, &["sushiswap_v2_factory"])
}

pub fn default_uniswap_v3_factory(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(chain_id, &["uniswap_v3_factory"])
}

pub fn default_uniswap_v3_position_manager(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(chain_id, &["uniswap_v3_position_manager"])
}

pub fn default_uniswap_v4_pool_manager(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(
        chain_id,
        &["uniswap_v4_pool_manager", "uniswap_v4_poolmanager"],
    )
}

pub fn default_uniswap_v4_state_view(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(chain_id, &["uniswap_v4_state_view"])
}

pub fn default_uniswap_v4_quoter(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(chain_id, &["uniswap_v4_quoter"])
}

pub fn default_uniswap_permit2(chain_id: u64) -> Option<Address> {
    default_address_from_router_keys(chain_id, &["uniswap_permit2", "permit2"])
}

pub fn default_oneinch_routers(chain_id: u64) -> Vec<Address> {
    let Some(routers) = ADDRESS_REGISTRY_DEFAULTS.routers_by_chain.get(&chain_id) else {
        return Vec::new();
    };
    let mut out: Vec<Address> = routers
        .iter()
        .filter_map(|(name, addr)| {
            if name.starts_with("oneinch_aggregation_router") {
                Some(*addr)
            } else {
                None
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn default_chainlink_feeds(chain_id: u64) -> HashMap<String, Address> {
    ADDRESS_REGISTRY_DEFAULTS
        .chainlink_feeds_by_chain
        .get(&chain_id)
        .cloned()
        .unwrap_or_default()
}

pub fn try_wrapped_native_for_chain(chain_id: u64) -> Option<Address> {
    WRAPPED_NATIVE_BY_CHAIN.get(&chain_id).copied()
}

pub fn wrapped_native_for_chain(chain_id: u64) -> Address {
    try_wrapped_native_for_chain(chain_id).unwrap_or(Address::ZERO)
}

pub fn try_native_sentinel_for_chain(chain_id: u64) -> Option<Address> {
    NATIVE_SENTINEL_BY_CHAIN.get(&chain_id).copied()
}

pub fn native_sentinel_for_chain(chain_id: u64) -> Address {
    try_native_sentinel_for_chain(chain_id).unwrap_or(Address::ZERO)
}

pub fn default_flashbots_relay_for_chain(chain_id: u64) -> Option<&'static str> {
    match chain_id {
        CHAIN_ETHEREUM => Some(FLASHBOTS_MAINNET_RELAY_URL),
        CHAIN_SEPOLIA => Some(FLASHBOTS_SEPOLIA_RELAY_URL),
        _ => None,
    }
}

pub fn native_symbol_for_chain(chain_id: u64) -> &'static str {
    match chain_id {
        CHAIN_BSC => "BNB",
        CHAIN_POLYGON => "MATIC",
        _ => "ETH",
    }
}

pub fn default_balancer_vault_for_chain(chain_id: u64) -> Option<Address> {
    ADDRESS_REGISTRY_DEFAULTS
        .balancer_vault_by_chain
        .get(&chain_id)
        .copied()
        .or_else(|| {
            ADDRESS_REGISTRY_DEFAULTS
                .routers_by_chain
                .get(&chain_id)
                .and_then(|m| m.get("balancer_v2_vault").copied())
        })
}

pub fn default_aave_pool(chain_id: u64) -> Option<Address> {
    ADDRESS_REGISTRY_DEFAULTS
        .aave_pool_by_chain
        .get(&chain_id)
        .copied()
}

pub fn default_aave_addresses_provider(chain_id: u64) -> Option<Address> {
    ADDRESS_REGISTRY_DEFAULTS
        .aave_addresses_provider_by_chain
        .get(&chain_id)
        .copied()
}

pub fn default_aave_weth_gateway(_chain_id: u64) -> Option<Address> {
    None
}

pub fn default_aave_oracle(_chain_id: u64) -> Option<Address> {
    None
}

pub fn default_aave_data_provider(_chain_id: u64) -> Option<Address> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_symbol_map() {
        assert_eq!(native_symbol_for_chain(CHAIN_ETHEREUM), "ETH");
        assert_eq!(native_symbol_for_chain(CHAIN_SEPOLIA), "ETH");
        assert_eq!(native_symbol_for_chain(CHAIN_BSC), "BNB");
        assert_eq!(native_symbol_for_chain(CHAIN_POLYGON), "MATIC");
    }

    #[test]
    fn unknown_chains_do_not_inherit_mainnet_assets() {
        let unknown_chain = u64::MAX;
        assert_eq!(try_wrapped_native_for_chain(unknown_chain), None);
        assert_eq!(wrapped_native_for_chain(unknown_chain), Address::ZERO);
        assert_eq!(try_native_sentinel_for_chain(unknown_chain), None);
        assert_eq!(native_sentinel_for_chain(unknown_chain), Address::ZERO);
    }

    #[test]
    fn sepolia_defaults_are_explicit() {
        assert_eq!(
            wrapped_native_for_chain(CHAIN_SEPOLIA),
            Address::from_str("0xfff9976782d46cc05630d1f6ebab18b2324d6b14").unwrap()
        );
        assert_eq!(
            default_flashbots_relay_for_chain(CHAIN_SEPOLIA),
            Some(FLASHBOTS_SEPOLIA_RELAY_URL)
        );
        assert!(default_balancer_vault_for_chain(CHAIN_SEPOLIA).is_some());
        assert!(default_aave_pool(CHAIN_SEPOLIA).is_some());
        assert!(default_uniswap_v2_router(CHAIN_SEPOLIA).is_some());
        assert_eq!(
            default_uniswap_v2_factory(CHAIN_SEPOLIA),
            Some(Address::from_str("0xf62c03e08ada871a0beb309762e260a7a6a880e6").unwrap())
        );
        assert!(default_uniswap_v3_router(CHAIN_SEPOLIA).is_some());
        assert_eq!(
            default_uniswap_v4_pool_manager(CHAIN_SEPOLIA),
            Some(Address::from_str("0xe03a1074c86cfedd5c142c4f04f1a1536e203543").unwrap())
        );
    }

    #[test]
    fn mainnet_prefers_current_universal_router() {
        assert_eq!(
            default_uniswap_universal_router(CHAIN_ETHEREUM),
            Some(Address::from_str("0x4c82d1fbfe28c977cbb58d8c7ff8fcf9f70a2cca").unwrap())
        );
    }

    #[test]
    fn flashbots_limits_match_protocol_spec() {
        assert_eq!(FLASHBOTS_MAX_TXS, 100);
        assert_eq!(FLASHBOTS_MAX_BYTES, 300_000);
    }
}
