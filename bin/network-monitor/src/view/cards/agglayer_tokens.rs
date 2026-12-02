//! Renders the registered faucet supplies and Agglayer balances for Miden.
//!
//! The number of registered tokens has no fixed bound, so the card shows counts by default and
//! keeps the per-token rows in a collapsed list. A collapsed card has the same size for any number
//! of tokens and does not stretch the other cards in its grid row.

use std::collections::BTreeMap;

use maud::{Markup, html};

use super::super::helpers::{copy_button, copyable_value, decimal_amount, metric_row};
use crate::status::{AgglayerTokenDetails, AgglayerTokenOrigin, AgglayerTokensDetails};

pub(in crate::view) fn render_agglayer_tokens(details: &AgglayerTokensDetails) -> Markup {
    html! {
        div class="service-details" {
            div class="nested-status" {
                div class="metric-row" {
                    span class="metric-label" { "Miden Bridge:" }
                    span class="metric-value" {
                        (copyable_value(&details.bridge_account_id, "bridge account ID"))
                    }
                }
                @if let Some(id) = details.agglayer_network_id {
                    (metric_row("Agglayer network ID:", &id.to_string()))
                }
                @if let Some(block_num) = details.block_num {
                    (metric_row("Registry block:", &block_num.to_string()))
                }
            }
            @if details.block_num.is_some() {
                (render_tokens(details))
            }
        }
    }
}

/// Renders the token counts and the collapsed table of tokens, with the tokens that have a problem
/// first.
fn render_tokens(details: &AgglayerTokensDetails) -> Markup {
    let tokens = &details.tokens;
    let imported = tokens.iter().filter(|token| token.origin != AgglayerTokenOrigin::Miden).count();
    let failed = tokens.iter().filter(|token| failed_read(token)).count();
    let mut rows: Vec<_> = tokens.iter().collect();
    rows.sort_by_key(|token| (!failed_read(token), !supply_exceeds_balance(token)));
    html! {
        div class="nested-status" {
            strong { "Tokens:" }
            (metric_row("Registered:", &tokens.len().to_string()))
            (metric_row("Miden-native:", &(tokens.len() - imported).to_string()))
            (metric_row("From other networks:", &imported.to_string()))
            (count_row("Failed Reads:", &failed.to_string(), failed == 0))
            @if !rows.is_empty() {
                details class="token-list" id="agglayer-token-list" {
                    summary {
                        "View " (rows.len()) @if rows.len() == 1 { " token" } @else { " tokens" }
                    }
                    table class="token-table" {
                        thead {
                            tr {
                                th scope="col" { "Token" }
                                th scope="col" { "Miden supply" }
                                th scope="col" { "Agglayer balance for Miden" }
                            }
                        }
                        tbody {
                            @for token in rows {
                                (render_token(token, &details.origin_network_names))
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Renders a registered token. A dash indicates that a required read failed.
fn render_token(token: &AgglayerTokenDetails, names: &BTreeMap<u32, String>) -> Markup {
    let supply = token.supply.as_ref();
    let imported = token.origin != AgglayerTokenOrigin::Miden;
    let supply_amount = supply
        .map_or_else(|| "-".to_string(), |supply| decimal_amount(supply.amount, supply.decimals));
    // The faucet decimals are needed to scale the balance, so a failed supply read hides it too.
    let balance_amount = match (imported, token.miden_agglayer_balance, supply) {
        (false, ..) => "N/A".to_string(),
        (true, Some(balance), Some(supply)) => decimal_amount(balance, supply.decimals),
        (true, ..) => "-".to_string(),
    };
    html! {
        tr {
            th scope="row" {
                div class="token-name" {
                    (supply.map_or("Unknown", |supply| supply.symbol.as_str()))
                    (copy_button(&token.faucet_id, "faucet ID"))
                }
                div class="token-origin" { (origin_label(token.origin, names)) }
            }
            td class=[supply.is_none().then_some("unhealthy")] { (wrappable(&supply_amount)) }
            td class=[(imported && token.miden_agglayer_balance.is_none()).then_some("unhealthy")] {
                (wrappable(&balance_amount))
            }
        }
    }
}

/// Renders an amount that can wrap only after its decimal point.
///
/// Without a break opportunity a long amount widens the table beyond a narrow card, and breaking
/// at any digit makes the amount hard to read.
fn wrappable(amount: &str) -> Markup {
    if let Some((integer, fraction)) = amount.split_once('.') {
        html! { (integer) "." wbr; (fraction) }
    } else {
        html! { (amount) }
    }
}

/// Renders a summary row whose value is highlighted when it points to a problem.
fn count_row(label: &str, value: &str, healthy: bool) -> Markup {
    html! {
        div class="metric-row" {
            span class="metric-label" { (label) }
            span class=(if healthy { "metric-value" } else { "metric-value unhealthy" }) { (value) }
        }
    }
}

/// Returns whether a required supply or balance read failed for this token.
fn failed_read(token: &AgglayerTokenDetails) -> bool {
    token.supply.is_none()
        || (token.origin != AgglayerTokenOrigin::Miden && token.miden_agglayer_balance.is_none())
}

/// Returns whether an imported token's Miden supply exceeds its Agglayer balance.
fn supply_exceeds_balance(token: &AgglayerTokenDetails) -> bool {
    match (&token.supply, token.miden_agglayer_balance) {
        (Some(supply), Some(balance)) => u128::from(supply.amount) > balance,
        _ => false,
    }
}

fn origin_label(origin: AgglayerTokenOrigin, names: &BTreeMap<u32, String>) -> String {
    match origin {
        AgglayerTokenOrigin::L1 => "Origin: Ethereum (L1)".to_string(),
        AgglayerTokenOrigin::Miden => "Origin: Miden".to_string(),
        AgglayerTokenOrigin::Network(id) => names
            .get(&id)
            .map_or_else(|| format!("Network ID: {id}"), |name| format!("Origin: {name}")),
    }
}
