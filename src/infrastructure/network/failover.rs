// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 ® John Hauger Mitander <john@oxidity.io>

use crate::infrastructure::network::registry_rpc::redact_rpc_url;
use alloy_json_rpc::{RequestPacket, ResponsePacket};
use alloy_transport::{TransportError, TransportFut};
use alloy_transport_http::Http;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tower::Service;

#[derive(Clone)]
struct FailoverEndpoint {
    url: String,
    client: Http<reqwest::Client>,
}

/// Sequential HTTP JSON-RPC failover. On transport failure or rate limit, the
/// next registry endpoint is tried, wrapping back to the first. A missing
/// optional method stays on the current endpoint. A missing required method
/// tries the next endpoint without treating the miss as success.
#[derive(Clone)]
pub struct FailoverHttp {
    endpoints: Arc<Vec<FailoverEndpoint>>,
    index: Arc<AtomicUsize>,
}

impl FailoverHttp {
    pub fn new(endpoints: Vec<(String, Http<reqwest::Client>)>) -> Result<Self, String> {
        if endpoints.is_empty() {
            return Err("RPC failover requires at least one HTTP endpoint".into());
        }
        Ok(Self {
            endpoints: Arc::new(
                endpoints
                    .into_iter()
                    .map(|(url, client)| FailoverEndpoint { url, client })
                    .collect(),
            ),
            index: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn current_url(&self) -> String {
        let idx = self.index.load(Ordering::Relaxed) % self.endpoints.len();
        self.endpoints[idx].url.clone()
    }

    async fn dispatch(&self, req: RequestPacket) -> Result<ResponsePacket, TransportError> {
        let len = self.endpoints.len();
        let start = self.index.load(Ordering::Relaxed) % len;
        let methods: Vec<String> = req.method_names().map(ToOwned::to_owned).collect();
        let mut last_transport_error: Option<TransportError> = None;
        let mut last_retryable: Option<ResponsePacket> = None;

        for offset in 0..len {
            let idx = (start + offset) % len;
            let endpoint = &self.endpoints[idx];
            let mut client = endpoint.client.clone();
            match client.call(req.clone()).await {
                Ok(packet) if packet_should_failover(&packet, &methods) => {
                    tracing::warn!(
                        target: "rpc",
                        endpoint = %redact_rpc_url(&endpoint.url),
                        error = %packet_error_summary(&packet),
                        methods = %methods.join(","),
                        "RPC endpoint cannot serve this request; trying next registry endpoint"
                    );
                    last_retryable = Some(packet);
                    self.advance_from(idx);
                }
                Ok(packet) => {
                    if idx != start {
                        tracing::info!(
                            target: "rpc",
                            endpoint = %redact_rpc_url(&endpoint.url),
                            "RPC failover succeeded"
                        );
                    }
                    self.index.store(idx, Ordering::Relaxed);
                    return Ok(packet);
                }
                Err(err) => {
                    tracing::warn!(
                        target: "rpc",
                        endpoint = %redact_rpc_url(&endpoint.url),
                        error = %err,
                        "RPC request failed; trying next registry endpoint"
                    );
                    last_transport_error = Some(err);
                    self.advance_from(idx);
                }
            }
        }

        if let Some(packet) = last_retryable {
            return Ok(packet);
        }
        Err(last_transport_error.unwrap_or_else(|| {
            alloy_transport::TransportErrorKind::custom_str("all registry RPC endpoints failed")
        }))
    }

    fn advance_from(&self, idx: usize) {
        let next = (idx + 1) % self.endpoints.len();
        self.index.store(next, Ordering::Relaxed);
    }
}

impl Service<RequestPacket> for FailoverHttp {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: RequestPacket) -> Self::Future {
        let this = self.clone();
        Box::pin(async move { this.dispatch(req).await })
    }
}

pub fn packet_should_failover(packet: &ResponsePacket, methods: &[String]) -> bool {
    packet
        .iter_errors()
        .any(|err| rpc_error_should_failover_for_methods(err.code, err.message.as_ref(), methods))
}

pub fn rpc_error_should_failover(code: i64, message: &str) -> bool {
    rpc_error_should_failover_for_methods(code, message, &[])
}

pub fn rpc_error_should_failover_for_methods(code: i64, message: &str, methods: &[String]) -> bool {
    if code == 3 {
        return false;
    }
    if rpc_error_is_rate_limited_or_unavailable(code, message) {
        return true;
    }
    if rpc_error_is_method_miss(code, message) {
        return request_requires_method(methods);
    }
    false
}

pub fn method_is_optional(method: &str) -> bool {
    let method = method.to_ascii_lowercase();
    method.starts_with("debug_") || method.starts_with("trace_") || method == "rpc_modules"
}

fn request_requires_method(methods: &[String]) -> bool {
    methods.is_empty() || methods.iter().any(|method| !method_is_optional(method))
}

fn rpc_error_is_rate_limited_or_unavailable(code: i64, message: &str) -> bool {
    if matches!(code, -32005 | 429 | -32016) {
        return true;
    }
    let msg = message.to_ascii_lowercase();
    msg.contains("rate limit")
        || msg.contains("too many requests")
        || msg.contains("limit exceeded")
        || message_has_http_status_429(&msg)
        || msg.contains("timeout")
        || msg.contains("temporarily unavailable")
        || msg.contains("unauthorized")
        || msg.contains("invalid api key")
        || msg.contains("forbidden")
        || msg.contains("api key")
}

fn message_has_http_status_429(message: &str) -> bool {
    let bytes = message.as_bytes();
    let mut index = 0usize;
    while index + 3 <= bytes.len() {
        if bytes[index..].starts_with(b"429") {
            let before_ok = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
            let after = index + 3;
            let after_ok = after == bytes.len() || !bytes[after].is_ascii_alphanumeric();
            if before_ok && after_ok {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn rpc_error_is_method_miss(code: i64, message: &str) -> bool {
    if code == -32601 {
        return true;
    }
    let msg = message.to_ascii_lowercase();
    msg.contains("method not found")
        || msg.contains("does not exist/is not available")
        || msg.contains("not whitelisted")
        || (msg.contains("namespace") && msg.contains("disabled"))
}

fn packet_error_summary(packet: &ResponsePacket) -> String {
    packet
        .as_error()
        .map(|err| format!("code={} message={}", err.code, err.message))
        .unwrap_or_else(|| "unknown rpc error".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_json_rpc::{Id, Response, ResponsePayload};
    use alloy_transport_http::Http;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use url::Url;

    #[test]
    fn classifier_keeps_optional_method_miss_and_moves_required_miss() {
        assert!(!rpc_error_should_failover(3, "execution reverted"));
        assert!(rpc_error_should_failover(
            -32005,
            "Rate limit exceeded. To obtain higher limits, please request a personal token"
        ));
        assert!(rpc_error_should_failover(429, "slow down"));
        assert!(rpc_error_should_failover(
            -32000,
            "HTTP 429 Too Many Requests"
        ));
        assert!(!rpc_error_should_failover(
            -32000,
            "insufficient funds for gas * price + value: tx 0xabc429def0123456789"
        ));
        assert!(!rpc_error_should_failover_for_methods(
            -32601,
            "the method debug_traceCall does not exist/is not available",
            &["debug_traceCall".to_string()]
        ));
        assert!(!rpc_error_should_failover_for_methods(
            -32601,
            "Method not found",
            &["debug_traceCallMany".to_string()]
        ));
        assert!(rpc_error_should_failover_for_methods(
            -32601,
            "rpc method is not whitelisted",
            &["eth_call".to_string()]
        ));
        assert!(rpc_error_should_failover_for_methods(
            -32601,
            "Method not found",
            &["eth_call".to_string()]
        ));
        assert!(method_is_optional("debug_traceCall"));
        assert!(!method_is_optional("eth_call"));
    }

    fn error_packet(code: i64, message: &str) -> ResponsePacket {
        ResponsePacket::Single(Response {
            id: Id::Number(1),
            payload: ResponsePayload::Failure(alloy_json_rpc::ErrorPayload {
                code,
                message: message.to_string().into(),
                data: None,
            }),
        })
    }

    #[test]
    fn packet_classifier_matches_publicnode_rate_limit() {
        let packet = error_packet(-32005, "Rate limit exceeded");
        assert!(packet_should_failover(
            &packet,
            &["eth_chainId".to_string()]
        ));
        let revert = error_packet(3, "execution reverted");
        assert!(!packet_should_failover(&revert, &["eth_call".to_string()]));
        let optional_miss = error_packet(
            -32601,
            "the method debug_traceCall does not exist/is not available",
        );
        assert!(!packet_should_failover(
            &optional_miss,
            &["debug_traceCall".to_string()]
        ));
        let required_miss = error_packet(-32601, "rpc method is not whitelisted");
        assert!(packet_should_failover(
            &required_miss,
            &["eth_call".to_string()]
        ));
    }

    async fn spawn_rpc_server(body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    fn chain_id_request() -> RequestPacket {
        alloy_json_rpc::RequestPacket::Single(
            alloy_json_rpc::Request::new("eth_chainId", Id::Number(1), ())
                .serialize()
                .expect("serialize"),
        )
    }

    fn debug_trace_request() -> RequestPacket {
        alloy_json_rpc::RequestPacket::Single(
            alloy_json_rpc::Request::new("debug_traceCall", Id::Number(1), ())
                .serialize()
                .expect("serialize"),
        )
    }

    #[tokio::test]
    async fn rate_limit_moves_to_next_endpoint_and_wraps() {
        let limited = spawn_rpc_server(
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"Rate limit exceeded"}}"#,
        )
        .await;
        let healthy = spawn_rpc_server(r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#).await;

        let endpoints = vec![
            (
                limited.clone(),
                Http::new(Url::parse(&limited).expect("limited url")),
            ),
            (
                healthy.clone(),
                Http::new(Url::parse(&healthy).expect("healthy url")),
            ),
        ];
        let mut failover = FailoverHttp::new(endpoints).expect("failover");
        let response = failover.call(chain_id_request()).await.expect("response");
        assert!(response.is_success(), "expected healthy endpoint to answer");
        assert_eq!(failover.current_url(), healthy);

        let raw = match response {
            ResponsePacket::Single(resp) => match resp.payload {
                ResponsePayload::Success(value) => value.get().to_string(),
                other => panic!("unexpected payload {other:?}"),
            },
            ResponsePacket::Batch(_) => panic!("unexpected batch"),
        };
        assert_eq!(raw, "\"0x1\"");
    }

    #[tokio::test]
    async fn optional_method_miss_stays_on_current_endpoint() {
        let missing = spawn_rpc_server(
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"the method debug_traceCall does not exist/is not available"}}"#,
        )
        .await;
        let other = spawn_rpc_server(r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#).await;
        let endpoints = vec![
            (
                missing.clone(),
                Http::new(Url::parse(&missing).expect("missing url")),
            ),
            (
                other.clone(),
                Http::new(Url::parse(&other).expect("other url")),
            ),
        ];
        let mut failover = FailoverHttp::new(endpoints).expect("failover");
        let response = failover
            .call(debug_trace_request())
            .await
            .expect("response");
        assert!(!response.is_success());
        assert_eq!(failover.current_url(), missing);
    }

    #[tokio::test]
    async fn required_method_miss_tries_next_endpoint() {
        let blocked = spawn_rpc_server(
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"rpc method is not whitelisted"}}"#,
        )
        .await;
        let healthy = spawn_rpc_server(r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#).await;
        let endpoints = vec![
            (
                blocked.clone(),
                Http::new(Url::parse(&blocked).expect("blocked url")),
            ),
            (
                healthy.clone(),
                Http::new(Url::parse(&healthy).expect("healthy url")),
            ),
        ];
        let mut failover = FailoverHttp::new(endpoints).expect("failover");
        let response = failover.call(chain_id_request()).await.expect("response");
        assert!(response.is_success());
        assert_eq!(failover.current_url(), healthy);
    }
}
