// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

use crate::common::error::AppError;
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use url::Url;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryRpcLists {
    pub http: Vec<String>,
    pub websocket: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GlobalDataFile {
    wallet_registry: Option<WalletRegistry>,
}

#[derive(Debug, Deserialize)]
struct WalletRegistry {
    chains: Vec<WalletChain>,
}

#[derive(Debug, Deserialize)]
struct WalletChain {
    #[serde(rename = "chainId")]
    chain_id: u64,
    #[serde(default, rename = "httpRpcs")]
    http_rpcs: Vec<String>,
    #[serde(default, rename = "wsRpcs")]
    ws_rpcs: Vec<String>,
}

pub fn load_registry_rpcs(
    path: &Path,
    chain_id: u64,
    skip_localhost: bool,
) -> Result<RegistryRpcLists, AppError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        AppError::Config(format!(
            "Failed to read RPC registry from {}: {e}",
            path.display()
        ))
    })?;
    parse_registry_rpcs(&raw, chain_id, skip_localhost)
}

pub fn parse_registry_rpcs(
    raw: &str,
    chain_id: u64,
    skip_localhost: bool,
) -> Result<RegistryRpcLists, AppError> {
    let parsed: GlobalDataFile = serde_json::from_str(raw)
        .map_err(|e| AppError::Config(format!("Failed to parse wallet_registry RPC lists: {e}")))?;
    let Some(registry) = parsed.wallet_registry else {
        return Err(AppError::Config(
            "global_data.json is missing wallet_registry".into(),
        ));
    };
    let Some(chain) = registry.chains.into_iter().find(|c| c.chain_id == chain_id) else {
        return Err(AppError::Config(format!(
            "wallet_registry has no chain {chain_id}"
        )));
    };

    Ok(RegistryRpcLists {
        http: normalize_rpc_list(chain.http_rpcs, &["http", "https"], skip_localhost),
        websocket: normalize_rpc_list(chain.ws_rpcs, &["ws", "wss"], skip_localhost),
    })
}

pub fn normalize_rpc_list(
    urls: Vec<String>,
    allowed_schemes: &[&str],
    skip_localhost: bool,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = Url::parse(trimmed) else {
            continue;
        };
        if !allowed_schemes
            .iter()
            .any(|scheme| parsed.scheme().eq_ignore_ascii_case(scheme))
        {
            continue;
        }
        if skip_localhost && is_loopback_rpc(&parsed) {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn is_loopback_url(url: &str) -> bool {
    Url::parse(url)
        .ok()
        .is_some_and(|parsed| is_loopback_rpc(&parsed))
}

fn is_loopback_rpc(url: &Url) -> bool {
    match url.host_str() {
        Some(host) => {
            let host = host.trim_matches(|c| c == '[' || c == ']');
            host.eq_ignore_ascii_case("localhost")
                || host == "127.0.0.1"
                || host == "::1"
                || host == "0.0.0.0"
        }
        None => false,
    }
}

pub fn redact_rpc_url(url: &str) -> String {
    let Ok(parsed) = Url::parse(url) else {
        return "<invalid-rpc-url>".to_string();
    };
    let host = parsed.host_str().unwrap_or("unknown-host");
    let mut redacted = format!("{}://{}", parsed.scheme(), host);
    if let Some(port) = parsed.port() {
        redacted.push_str(&format!(":{port}"));
    }
    let path = parsed.path();
    if path.is_empty() || path == "/" {
        return redacted;
    }
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.iter().any(|segment| looks_like_secret(segment)) || parsed.query().is_some() {
        redacted.push_str("/…");
        return redacted;
    }
    redacted.push_str(path);
    redacted
}

fn looks_like_secret(segment: &str) -> bool {
    segment.len() >= 16
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethereum_registry_lists_parse_and_can_skip_localhost() {
        let raw = r#"{
            "wallet_registry": {
                "chains": [{
                    "chainId": 1,
                    "httpRpcs": [
                        "https://ethereum-rpc.publicnode.com",
                        "http://127.0.0.1:8545",
                        "https://ethereum-rpc.publicnode.com"
                    ],
                    "wsRpcs": [
                        "wss://ethereum-rpc.publicnode.com",
                        "ws://localhost:8546"
                    ]
                }]
            }
        }"#;
        let skipped = parse_registry_rpcs(raw, 1, true).expect("parse");
        assert_eq!(
            skipped.http,
            vec!["https://ethereum-rpc.publicnode.com".to_string()]
        );
        assert_eq!(
            skipped.websocket,
            vec!["wss://ethereum-rpc.publicnode.com".to_string()]
        );

        let kept = parse_registry_rpcs(raw, 1, false).expect("parse");
        assert!(kept.http.iter().any(|url| url.contains("127.0.0.1")));
        assert!(kept.websocket.iter().any(|url| url.contains("localhost")));
    }

    #[test]
    fn redacts_keyed_rpc_paths() {
        assert_eq!(
            redact_rpc_url("https://rpc.example.com/eth"),
            "https://rpc.example.com/eth"
        );
        assert_eq!(
            redact_rpc_url("https://rpc.example.com/v1/abcdef0123456789abcd"),
            "https://rpc.example.com/…"
        );
    }
}
