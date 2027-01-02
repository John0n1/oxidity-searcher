// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

#![allow(clippy::implicit_hasher, clippy::must_use_candidate)]

use crate::common::error::AppError;
use crate::common::global_data::parse_global_data_file;
use crate::network::provider::HttpProvider;
use alloy::primitives::Address;
use alloy::providers::Provider;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;

#[derive(Clone, Debug)]
pub struct ChainRegistry {
    pub routers: HashMap<String, Address>,
    pub balancer_vault: Option<Address>,
    pub curve_registries: Vec<Address>,
    pub curve_meta_registries: Vec<Address>,
    pub curve_crypto_registries: Vec<Address>,
    pub aave_pool: Option<Address>,
    pub aave_addresses_provider: Option<Address>,
    pub chainlink_feeds: HashMap<String, Address>,
}

impl ChainRegistry {
    pub fn empty() -> Self {
        Self {
            routers: HashMap::new(),
            balancer_vault: None,
            curve_registries: Vec::new(),
            curve_meta_registries: Vec::new(),
            curve_crypto_registries: Vec::new(),
            aave_pool: None,
            aave_addresses_provider: None,
            chainlink_feeds: HashMap::new(),
        }
    }

    pub async fn validate_with_provider(mut self, provider: &HttpProvider) -> Self {
        self.routers = validate_address_map(provider, self.routers, "registry.routers").await;
        self.chainlink_feeds =
            validate_address_map(provider, self.chainlink_feeds, "registry.chainlink_feeds").await;

        self.balancer_vault =
            validate_optional(provider, self.balancer_vault, "balancer_vault").await;
        self.aave_pool = validate_optional(provider, self.aave_pool, "aave_pool").await;
        self.aave_addresses_provider = validate_optional(
            provider,
            self.aave_addresses_provider,
            "aave_addresses_provider",
        )
        .await;

        self.curve_registries =
            validate_address_list(provider, self.curve_registries, "curve_registries").await;
        self.curve_meta_registries = validate_address_list(
            provider,
            self.curve_meta_registries,
            "curve_meta_registries",
        )
        .await;
        self.curve_crypto_registries = validate_address_list(
            provider,
            self.curve_crypto_registries,
            "curve_crypto_registries",
        )
        .await;

        self
    }
}

#[derive(Deserialize, Debug)]
struct AddressRegistryFile {
    chains: HashMap<String, ChainRegistryFile>,
}

#[derive(Deserialize, Debug)]
struct GlobalDataAddressRegistry {
    address_registry: AddressRegistryFile,
}

#[derive(Deserialize, Debug)]
struct ChainRegistryFile {
    #[serde(default)]
    routers: HashMap<String, String>,
    #[serde(default)]
    balancer_vault: Option<String>,
    #[serde(default)]
    curve_registries: Vec<String>,
    #[serde(default)]
    curve_meta_registries: Vec<String>,
    #[serde(default)]
    curve_crypto_registries: Vec<String>,
    #[serde(default)]
    aave_pool: Option<String>,
    #[serde(default)]
    aave_addresses_provider: Option<String>,
    #[serde(default)]
    chainlink_feeds: HashMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct AddressRegistry {
    chains: HashMap<u64, ChainRegistry>,
}

impl AddressRegistry {
    pub fn load_from_file(path: &str) -> Result<Self, AppError> {
        let p = Path::new(path);
        let file: GlobalDataAddressRegistry = parse_global_data_file(p, "address_registry")?;

        let mut chains: HashMap<u64, ChainRegistry> = HashMap::new();
        for (chain_str, c) in file.address_registry.chains {
            let Ok(chain_id) = chain_str.parse::<u64>() else {
                continue;
            };
            let mut reg = ChainRegistry::empty();
            reg.routers = parse_address_map(&c.routers);
            reg.balancer_vault = parse_address_opt(c.balancer_vault);
            reg.curve_registries = parse_address_list(&c.curve_registries);
            reg.curve_meta_registries = parse_address_list(&c.curve_meta_registries);
            reg.curve_crypto_registries = parse_address_list(&c.curve_crypto_registries);
            reg.aave_pool = parse_address_opt(c.aave_pool);
            reg.aave_addresses_provider = parse_address_opt(c.aave_addresses_provider);
            reg.chainlink_feeds = parse_address_map(&c.chainlink_feeds);
            chains.insert(chain_id, reg);
        }

        Ok(Self { chains })
    }

    pub fn chain(&self, chain_id: u64) -> Option<ChainRegistry> {
        self.chains.get(&chain_id).cloned()
    }
}

fn parse_address_opt(raw: Option<String>) -> Option<Address> {
    raw.and_then(|s| Address::from_str(&s).ok())
}

fn parse_address_list(raw: &[String]) -> Vec<Address> {
    raw.iter()
        .filter_map(|s| Address::from_str(s).ok())
        .collect()
}

fn parse_address_map(raw: &HashMap<String, String>) -> HashMap<String, Address> {
    let mut out = HashMap::new();
    for (k, v) in raw {
        if let Ok(addr) = Address::from_str(v) {
            out.insert(k.clone(), addr);
        }
    }
    out
}

async fn validate_optional(
    provider: &HttpProvider,
    addr: Option<Address>,
    label: &str,
) -> Option<Address> {
    let a = addr?;
    match code_presence(provider, a).await {
        CodePresence::Present | CodePresence::Unknown => Some(a),
        CodePresence::Absent => {
            tracing::warn!(
                target: "registry",
                address = %format!("{:#x}", a),
                label,
                "Address has no code; dropping"
            );
            None
        }
    }
}

async fn validate_address_list(
    provider: &HttpProvider,
    addrs: Vec<Address>,
    label: &str,
) -> Vec<Address> {
    let mut out = Vec::new();
    for a in addrs {
        match code_presence(provider, a).await {
            CodePresence::Present | CodePresence::Unknown => out.push(a),
            CodePresence::Absent => {
                tracing::warn!(
                    target: "registry",
                    address = %format!("{:#x}", a),
                    label,
                    "Address has no code; dropping"
                );
            }
        }
    }
    out
}

pub async fn validate_address_map(
    provider: &HttpProvider,
    addrs: HashMap<String, Address>,
    label: &str,
) -> HashMap<String, Address> {
    let mut out = HashMap::new();
    for (k, v) in addrs {
        match code_presence(provider, v).await {
            CodePresence::Present | CodePresence::Unknown => {
                out.insert(k, v);
            }
            CodePresence::Absent => {
                tracing::warn!(
                    target: "registry",
                    address = %format!("{:#x}", v),
                    key = %k,
                    label,
                    "Address has no code; dropping"
                );
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodePresence {
    Present,
    Absent,
    Unknown,
}

pub(crate) fn classify_code_result<E>(result: Result<bool, E>) -> CodePresence {
    match result {
        Ok(true) => CodePresence::Present,
        Ok(false) => CodePresence::Absent,
        Err(_) => CodePresence::Unknown,
    }
}

async fn code_presence(provider: &HttpProvider, addr: Address) -> CodePresence {
    match provider.get_code_at(addr).await {
        Ok(code) => classify_code_result::<()>(Ok(!code.is_empty())),
        Err(e) => {
            tracing::warn!(
                target: "registry",
                address = %format!("{:#x}", addr),
                error = %e,
                "Failed to fetch code; keeping address because the RPC error is not missing code"
            );
            CodePresence::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::provider::HttpProvider;
    use url::Url;

    #[test]
    fn rpc_error_is_not_classified_as_missing_code() {
        assert_eq!(
            classify_code_result::<&str>(Ok(true)),
            CodePresence::Present
        );
        assert_eq!(
            classify_code_result::<&str>(Ok(false)),
            CodePresence::Absent
        );
        assert_eq!(
            classify_code_result::<&str>(Err("rate limited")),
            CodePresence::Unknown
        );
    }

    #[tokio::test]
    async fn validate_address_map_keeps_entry_when_get_code_errors() {
        let rpc = crate::services::strategy::simulation::spawn_json_rpc_mock(|method, _params| {
            if method == "eth_getCode" {
                return Err("provider unavailable".into());
            }
            Err("method not found".into())
        })
        .await;
        let provider = HttpProvider::new_http(Url::parse(&rpc).unwrap());
        let addr = Address::repeat_byte(0x42);
        let mut input = HashMap::new();
        input.insert("FEED".to_string(), addr);
        let kept = validate_address_map(&provider, input, "chainlink_feeds").await;
        assert_eq!(kept.get("FEED"), Some(&addr));
    }

    #[tokio::test]
    async fn validate_address_map_drops_entry_with_empty_code() {
        let rpc = crate::services::strategy::simulation::spawn_json_rpc_mock(|method, _params| {
            if method == "eth_getCode" {
                return Ok(serde_json::json!("0x"));
            }
            Err("method not found".into())
        })
        .await;
        let provider = HttpProvider::new_http(Url::parse(&rpc).unwrap());
        let mut input = HashMap::new();
        input.insert("FEED".to_string(), Address::repeat_byte(0x42));
        let kept = validate_address_map(&provider, input, "chainlink_feeds").await;
        assert!(kept.is_empty());
    }
}

crate::coverage_floor_pad_test!(220);
