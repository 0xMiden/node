//! Renders the Agglayer bridge card: the bridges, a summary of the registered tokens, and a
//! collapsed table with the Miden supply of each token.
//!
//! The number of registered tokens has no fixed bound, so the card shows counts by default and
//! keeps the per-token rows in a collapsed list. A collapsed card has the same size for any number
//! of tokens and does not stretch the other cards in its grid row.

use std::collections::BTreeMap;

use maud::{Markup, html};

use super::super::helpers::{
    copy_button,
    copyable_value,
    exact_amount,
    metric_row,
    short_amount,
    short_value,
};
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
                (l1_bridge_state(details.l1_emergency_state))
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

/// Renders whether the L1 bridge accepts deposits and claims, highlighted when it does not.
fn l1_bridge_state(emergency_state: Option<bool>) -> Markup {
    let (value, class) = match emergency_state {
        Some(false) => ("Active", "metric-value"),
        Some(true) => ("Emergency (paused)", "metric-value unhealthy"),
        None => ("-", "metric-value"),
    };
    html! {
        div class="metric-row" {
            span class="metric-label" { "L1 Bridge State:" }
            span class=(class) { (value) }
        }
    }
}

/// Renders the token count and the collapsed table of tokens, with the tokens whose supply could
/// not be read first.
fn render_tokens(tokens: &[AgglayerTokenDetails], names: &BTreeMap<u32, String>) -> Markup {
    let mut rows: Vec<_> = tokens.iter().collect();
    rows.sort_by_key(|token| token.supply.is_some());
    html! {
        div class="nested-status" {
            strong { "Tokens:" }
            (metric_row("Registered:", &tokens.len().to_string()))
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

/// Renders the table row of a token. A failed supply read shows `-`.
fn render_token(token: &AgglayerTokenDetails, names: &BTreeMap<u32, String>) -> Markup {
    let supply = token.supply.as_ref();
    html! {
        tr {
            th scope="row" {
                div class="token-name" {
                    (supply.map_or("Unknown", |supply| supply.symbol.as_str()))
                    (copy_button(&token.faucet_id, "faucet ID"))
                }
                div class="token-origin" { (origin_label(token.origin, names)) }
            }
            @match supply {
                Some(supply) => td {
                    (short_value(
                        &short_amount(supply.amount, supply.decimals),
                        exact_amount(supply.amount, supply.decimals),
                    ))
                },
                None => td class="unhealthy" { "-" },
            }
        }
    }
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
