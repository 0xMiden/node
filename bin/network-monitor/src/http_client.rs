//! HTTP response handling for public monitor reports.

use anyhow::{Context, Result, anyhow, ensure};
use miden_node_utils::http::RequestBuilder;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// Returns a successful response body. Public diagnostics retain the HTTP status and omit upstream
/// text and request URLs, which can contain credentials.
pub(crate) async fn read_body(request: RequestBuilder) -> Result<String> {
    let response = request.send().await.map_err(|err| transport_error(&err))?;
    let status = response.status();
    ensure!(status.is_success(), "HTTP {status}");
    response.text().await.map_err(|err| transport_error(&err))
}

fn transport_error(error: &miden_node_utils::http::Error) -> anyhow::Error {
    if error.is_timeout() {
        anyhow!("the HTTP request timed out")
    } else if error.is_connect() {
        anyhow!("failed to connect to the HTTP endpoint")
    } else {
        anyhow!("the HTTP request failed")
    }
}

/// Reports the location of a decoding failure. Serde's error text can contain upstream field names
/// and values.
pub(crate) fn decode_json<T: DeserializeOwned>(body: &str) -> Result<T> {
    serde_json::from_str(body)
        .map_err(|e| anyhow!("invalid JSON response at line {}, column {}", e.line(), e.column()))
}

/// Reads a typed JSON-RPC result. Provider errors are identified by their numeric code.
pub(crate) async fn json_rpc<T: DeserializeOwned>(
    request: RequestBuilder,
    method: &str,
    params: Value,
) -> Result<T> {
    let payload = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let body = read_body(request.json(&payload)).await?;
    let response: JsonRpcResponse<T> = decode_json(&body).context("invalid JSON-RPC response")?;
    if let Some(error) = response.error {
        anyhow::bail!("JSON-RPC error {}", error.code);
    }
    response.result.context("the JSON-RPC response has no result")
}

#[derive(Deserialize)]
struct JsonRpcResponse<T> {
    result: Option<T>,
    error: Option<JsonRpcError>,
}

#[derive(Deserialize)]
struct JsonRpcError {
    code: i64,
}
