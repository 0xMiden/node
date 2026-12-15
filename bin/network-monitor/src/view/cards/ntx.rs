//! Renders the two ntx-builder cards: local-transaction increment rate and on-chain counter
//! tracking.

use maud::{Markup, html};

use super::super::helpers::{
    copyable_value,
    format_count,
    format_success_rate,
    metric_row,
    metric_row_with,
    relative_time,
};
use crate::status::{CounterTrackingDetails, IncrementDetails};

pub(in crate::view) fn render_ntx_increment(details: &IncrementDetails, healthy: bool) -> Markup {
    let metrics_class = if healthy {
        "test-metrics healthy"
    } else {
        "test-metrics unhealthy"
    };
    html! {
        div class="service-details" {
            div class="nested-status" {
                strong { "Local Transactions:" }
                div class=(metrics_class) {
                    (metric_row(
                        "Success Rate:",
                        &format_success_rate(details.success_count, details.failure_count),
                    ))
                    @if let Some(blocks) = details.last_latency_blocks {
                        (metric_row("Latency:", &format!("{blocks} blocks")))
                    }
                    @if let Some(balance) = details.fee_balance {
                        (metric_row("Fee Balance:", &format_count(balance)))
                    }
                    @if let Some(tx) = &details.last_tx_id {
                        div class="metric-row" {
                            span class="metric-label" { "Last TX ID:" }
                            span class="metric-value" {
                                (copyable_value(tx, "TX ID"))
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(in crate::view) fn render_ntx_tracking(
    details: &CounterTrackingDetails,
    healthy: bool,
    now: u64,
) -> Markup {
    let metrics_class = if healthy {
        "test-metrics healthy"
    } else {
        "test-metrics unhealthy"
    };
    html! {
        div class="service-details" {
            div class="nested-status" {
                strong { "Network Transactions:" }
                div class=(metrics_class) {
                    (metric_row(
                        "Current Value:",
                        &details
                            .current_value
                            .map_or_else(|| "-".to_string(), format_count),
                    ))
                    @if let Some(expected) = details.expected_value {
                        (metric_row("Expected Value:", &format_count(expected)))
                    }
                    @if let Some(pending) = details.pending_increments {
                        (metric_row("Pending Notes:", &format_count(pending)))
                    }
                    @if let Some(ts) = details.last_updated {
                        (metric_row_with("Last Updated:", &relative_time(ts, now)))
                    }
                }
            }
        }
    }
}
