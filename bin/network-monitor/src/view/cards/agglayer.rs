//! Renders the Agglayer bridge E2E card: agglayer-monitor runner info plus the latest E2E test
//! results for each bridge direction.

use maud::{Markup, html};

use super::super::helpers::{
    copyable_value,
    format_success_rate,
    metric_row,
    metric_row_with,
    relative_time,
    status_label,
};
use crate::status::{AgglayerDirectionDetails, AgglayerStatusDetails, Status};

pub(in crate::view) fn render_agglayer(details: &AgglayerStatusDetails, now: u64) -> Markup {
    html! {
        div class="service-details" {
            div class="detail-item" {
                strong { "URL: " }
                (copyable_value(&details.url, "URL"))
            }
            div class="detail-item" {
                strong { "Runner: " }
                (or_dash(Some(details.runner_status.as_str())))
            }
            div class="detail-item" {
                strong { "Heartbeat: " }
                (relative_time(details.heartbeat_at, now))
            }
            @if let Some(reason) = &details.reason_code {
                div class="detail-item" {
                    strong { "Reason: " }
                    (reason)
                }
            }
            (render_direction("L1 → Miden:", &details.inbound, now))
            (render_direction("Miden → L1:", &details.outbound, now))
        }
    }
}

fn render_direction(title: &str, direction: &AgglayerDirectionDetails, now: u64) -> Markup {
    let metrics_class = if matches!(direction.status, Status::Healthy) {
        "test-metrics healthy"
    } else {
        "test-metrics unhealthy"
    };
    let last_success = relative_time(direction.last_success_at.unwrap_or_default(), now);
    let last_failure = match (direction.last_failure_at, &direction.last_failure_code) {
        (Some(at), Some(code)) => html! { (relative_time(at, now)) " (" (code) ")" },
        (at, _) => relative_time(at.unwrap_or_default(), now),
    };
    html! {
        div class="nested-status" {
            strong { (title) }
            div class=(metrics_class) {
                (metric_row("Status:", status_label(&direction.status)))
                @if let Some(reason) = &direction.reason_code {
                    (metric_row("Reason:", reason))
                }
                (metric_row_with("Last Success:", &last_success))
                (metric_row_with("Last Failure:", &last_failure))
                @if let Some(phase) = &direction.current_phase {
                    (metric_row("Current Phase:", phase))
                }
                (metric_row(
                    "Success Rate:",
                    &format_success_rate(direction.success_count, direction.failure_count),
                ))
            }
        }
    }
}

fn or_dash(value: Option<&str>) -> &str {
    match value {
        Some(value) if !value.is_empty() => value,
        _ => "-",
    }
}
