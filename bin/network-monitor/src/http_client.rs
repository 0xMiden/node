//! HTTP response handling for public monitor reports.

use anyhow::{Result, anyhow, ensure};
use miden_node_utils::http::RequestBuilder;
use serde::de::DeserializeOwned;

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
