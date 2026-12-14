//! Renders funding account status and native asset metadata.

use std::time::Duration;

use maud::{Markup, html};
use miden_node_utils::clap::HumanDuration;

use super::super::helpers::{copyable_value, metric_row, token_amount};
use crate::status::FundingStatusDetails;

pub(in crate::view) fn render_funding_service(
    details: &FundingStatusDetails,
    healthy: bool,
) -> Markup {
    let metrics_class = if healthy {
        "test-metrics healthy"
    } else {
        "test-metrics unhealthy"
    };
    html! {
        div class="service-details" {
            div class="nested-status" {
                strong { "Funding Service:" }
                div class=(metrics_class) {
                    div class="metric-row" {
                        span class="metric-label" { "URL:" }
                        span class="metric-value" { (copyable_value(&details.url, "URL")) }
                    }
                    @if let Some(status) = &details.status {
                        @let decimals = status.native_asset.decimals;
                        @let symbol = &status.native_asset.symbol;
                        (metric_row("Version:", &status.version))
                        div class="metric-row" {
                            span class="metric-label" { "Account ID:" }
                            span class="metric-value" { (copyable_value(&status.account_id, "Account ID")) }
                        }
                        (metric_row("Chain Tip:", &status.chain_tip.to_string()))
                        (metric_row("Balance:", &token_amount(status.balance, decimals, symbol)))
                        (metric_row("Max Request:", &token_amount(status.max_amount, decimals, symbol)))
                        (metric_row("Verification Base Fee:", &token_amount(u64::from(status.verification_base_fee), decimals, symbol)))
                    }
                }
            }
            @if let Some(status) = &details.status
                && let Some(backlog) = &status.backlog
            {
                div class="nested-status" {
                    strong { "Delivery Backlog:" }
                    div class=(metrics_class) {
                        (metric_row("Pending Requests:", &format!("{} ({} in flight)", backlog.requests, backlog.in_flight)))
                        (metric_row("Pending Amount:", &token_amount(backlog.amount, status.native_asset.decimals, &status.native_asset.symbol)))
                        (metric_row("Oldest Request Waiting:", &backlog.oldest_wait_secs.map_or_else(|| "-".to_owned(), seconds)))
                        (metric_row("Last Delivery:", &status.last_delivery.as_ref().map_or_else(
                            || "none yet".to_owned(),
                            |delivery| format!("block {}, {} ago", delivery.committed_in_block, seconds(delivery.age_secs)),
                        )))
                    }
                }
            }
            @if let Some(status) = &details.status {
                div class="nested-status" {
                    strong { "Native Asset:" }
                    div class=(metrics_class) {
                        (metric_row("Name:", &status.native_asset.name))
                        (metric_row("Symbol:", &status.native_asset.symbol))
                        (metric_row("Decimals:", &status.native_asset.decimals.to_string()))
                        div class="metric-row" {
                            span class="metric-label" { "Asset ID:" }
                            span class="metric-value" { (copyable_value(&status.native_asset.asset_id, "Asset ID")) }
                        }
                    }
                }
            }
        }
    }
}

/// Formats a number of seconds as a human-readable duration, such as `2m 13s`.
fn seconds(secs: u64) -> String {
    HumanDuration::from(Duration::from_secs(secs)).to_string()
}
