//! Renders the Agglayer tokens card: the bridges, a summary of the registered tokens, and a
//! collapsed table with the supply and L1 balance of each token.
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
                strong { "Bridges:" }
                div class="metric-row" {
                    span class="metric-label" { "Miden Bridge:" }
                    span class="metric-value" {
                        (copyable_value(&details.bridge_account_id, "bridge account ID"))
                    }
                }
                @if let Some(id) = details.agglayer_network_id {
                    (metric_row("Agglayer network ID:", &id.to_string()))
                }
                div class="metric-row" {
                    span class="metric-label" { "L1 Bridge:" }
                    span class="metric-value" {
                        (copyable_value(&details.l1_bridge_address, "contract address"))
                    }
                }
                (metric_row("L1 Chain ID:", &or_dash(details.l1_chain_id)))
                @if let Some(block_num) = details.block_num {
                    (metric_row("Registry block:", &block_num.to_string()))
                }
            }
            @if details.block_num.is_some() {
                (render_tokens(&details.tokens, &details.origin_network_names))
            }
        }
    }
}

/// Renders the token counts and the collapsed table of tokens, with the tokens that have a problem
/// first.
fn render_tokens(tokens: &[AgglayerTokenDetails], names: &BTreeMap<u32, String>) -> Markup {
    let from_l1 = tokens.iter().filter(|token| token.origin == AgglayerTokenOrigin::L1).count();
    let within_balance = tokens
        .iter()
        .filter(|token| token.origin == AgglayerTokenOrigin::L1 && !has_problem(token))
        .count();
    let failed = tokens.iter().filter(|token| failed_read(token)).count();
    let mut rows: Vec<_> = tokens.iter().collect();
    rows.sort_by_key(|token| !has_problem(token));
    html! {
        div class="nested-status" {
            strong { "Tokens:" }
            (metric_row("Registered:", &tokens.len().to_string()))
            (count_row(
                "Supply within L1 bridge balance:",
                &format!("{within_balance} of {from_l1}"),
                within_balance == from_l1,
            ))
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
                                th scope="col" { "L1 bridge balance" }
                            }
                        }
                        tbody {
                            @for token in rows {
                                (render_token(token, names))
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Renders the table row of a token. A failed read shows `-`, and a token that does not come from
/// L1 has no L1 balance to show.
fn render_token(token: &AgglayerTokenDetails, names: &BTreeMap<u32, String>) -> Markup {
    let supply = token.supply.as_ref();
    let from_l1 = token.origin == AgglayerTokenOrigin::L1;
    let supply_amount = supply
        .map_or_else(|| "-".to_string(), |supply| decimal_amount(supply.amount, supply.decimals));
    // The faucet decimals are needed to scale the balance, so a failed supply read hides it too.
    let l1_balance = match (from_l1, token.l1_balance, supply) {
        (false, ..) => "N/A".to_string(),
        (true, Some(balance), Some(supply)) => decimal_amount(balance, supply.decimals),
        (true, ..) => "-".to_string(),
    };
    let l1_balance_class =
        (from_l1 && (token.l1_balance.is_none() || in_deficit(token))).then_some("unhealthy");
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
            td class=[l1_balance_class] { (wrappable(&l1_balance)) }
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

/// Returns whether a read of the token's supply or, for a token from L1, of its L1 balance failed.
fn failed_read(token: &AgglayerTokenDetails) -> bool {
    token.supply.is_none()
        || (token.origin == AgglayerTokenOrigin::L1 && token.l1_balance.is_none())
}

/// Returns whether the Miden supply of a token from L1 exceeds the balance the L1 bridge holds.
fn in_deficit(token: &AgglayerTokenDetails) -> bool {
    match (&token.supply, token.l1_balance) {
        (Some(supply), Some(balance)) => {
            token.origin == AgglayerTokenOrigin::L1 && u128::from(supply.amount) > balance
        },
        _ => false,
    }
}

fn has_problem(token: &AgglayerTokenDetails) -> bool {
    failed_read(token) || in_deficit(token)
}

/// Names a token's origin network, using its registered name when the monitor has read it.
fn origin_label(origin: AgglayerTokenOrigin, names: &BTreeMap<u32, String>) -> String {
    match origin {
        AgglayerTokenOrigin::L1 => "From L1".to_string(),
        AgglayerTokenOrigin::Miden => "Native to Miden".to_string(),
        AgglayerTokenOrigin::Network(network) => match names.get(&network) {
            Some(name) => format!("From {name}"),
            // A no-break space keeps the network ID next to the word "network" when the label
            // wraps.
            None => format!("From network\u{a0}{network}"),
        },
    }
}

fn or_dash(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "-".to_string(), |value| value.to_string())
}
