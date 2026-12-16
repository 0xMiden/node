//! Server-side HTML rendering for the network monitor dashboard.
//!
//! [`page`] returns the full HTML document; [`status_fragment`] returns just the cards grid that
//! htmx swaps into `#status-container` on each poll.

mod cards;
mod helpers;

use helpers::{format_timestamp, relative_time};
use maud::{DOCTYPE, Markup, html};

use crate::frontend::ServerState;
use crate::status::{
    NetworkStatus,
    ServiceDetails,
    ServiceStatus,
    Status,
    current_unix_timestamp_secs,
};

// PUBLIC ENTRYPOINTS
// ================================================================================================

/// Full dashboard page. The `#status-container` is pre-filled with the initial card grid so the
/// page renders without a flash of empty content while htmx fires its first poll.
pub fn page(state: &ServerState) -> Markup {
    let snapshot = snapshot(state);
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="UTF-8";
                meta name="viewport" content="width=device-width, initial-scale=1.0";
                title { "Miden Network Monitor" }
                link rel="stylesheet" href="/assets/index.css";
                link rel="icon" href="/assets/favicon.ico" type="image/x-icon";
                script src="/assets/htmx.min.js" {}
                script src="/assets/probes.js" defer {}
            }
            body {
                div class="container" {
                    div class="header" {
                        div class="logo" {
                            div class="logo-icon" {}
                            div class="logo-text" {
                                "Miden "
                                span class="highlight" { (snapshot.network_name) }
                            }
                        }
                    }
                    div class="main-content" {
                        div class="form-title" { "Network Status Dashboard" }
                        div id="status-container"
                            hx-get="/fragments/status"
                            hx-trigger="every 10s"
                            hx-swap="innerHTML"
                        {
                            (status_fragment(&snapshot))
                        }
                    }
                }
                (footer(&snapshot))
            }
        }
    }
}

/// Card grid + last-updated line. Returned from `/fragments/status` for htmx to swap into
/// `#status-container`.
///
/// The validators share one card, which spans the full width of the grid. It comes after every
/// other card so that it never leaves a partly filled row above it.
pub fn status_fragment(snapshot: &NetworkStatus) -> Markup {
    let rpc_chain_tip = find_rpc_chain_tip(&snapshot.services);
    let now = snapshot.last_updated;
    let validators: Vec<_> = snapshot
        .services
        .iter()
        .filter_map(|service| {
            if let ServiceDetails::ValidatorStatus(details) = &service.details {
                Some((service, details))
            } else {
                None
            }
        })
        .collect();
    html! {
        @for service in &snapshot.services {
            @if !matches!(service.details, ServiceDetails::ValidatorStatus(_)) {
                (service_card(service, rpc_chain_tip, now))
            }
        }
        @if !validators.is_empty() {
            (cards::render_validators(&validators, now))
        }
        div class="refresh-button-container" {
            button class="button"
                hx-get="/fragments/status"
                hx-target="#status-container"
                hx-swap="innerHTML"
            {
                svg class="button-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" {
                    path d="M23 4v6h-6M1 20v-6h6M20.49 9A9 9 0 0 0 5.64 5.64L1 10m22 4l-4.64 4.36A9 9 0 0 1 3.51 15" {}
                }
                " Refresh Status"
            }
        }
        div class="note" {
            "Last updated: " (format_timestamp(snapshot.last_updated))
        }
    }
}

/// Snapshots every service receiver into a single `NetworkStatus` value. Same shape that
/// [`crate::frontend::get_status`] serialises to JSON.
pub fn snapshot(state: &ServerState) -> NetworkStatus {
    let services: Vec<ServiceStatus> =
        state.services.iter().map(|rx| rx.borrow().clone()).collect();
    NetworkStatus {
        services,
        last_updated: current_unix_timestamp_secs(),
        monitor_version: state.monitor_version.clone(),
        network_name: state.network_name.clone(),
    }
}

// CARD CHROME + DISPATCHER
// ================================================================================================

/// Wraps any service in the uniform card chrome (header with status badge, body via
/// [`render_details`], timestamp footer). Timestamps read relative to `now`.
fn service_card(service: &ServiceStatus, rpc_chain_tip: Option<u32>, now: u64) -> Markup {
    let healthy = matches!(service.status, Status::Healthy);
    let card_class = if healthy {
        "service-card healthy"
    } else {
        "service-card unhealthy"
    };
    let (status_icon, status_text) = match service.status {
        Status::Healthy => ("✓", "HEALTHY"),
        Status::Unhealthy => ("✗", "UNHEALTHY"),
        Status::Unknown => ("?", "UNKNOWN"),
    };

    html! {
        div class=(card_class) {
            div class="service-header" {
                div class="service-name" { (service.name) }
                div class={"service-status " (status_text.to_lowercase())} {
                    (status_icon) " " (status_text)
                }
            }
            div class="service-content" {
                (render_details(service, rpc_chain_tip, now))
                @if let Some(err) = &service.error {
                    div class="error-message" { (err) }
                }
            }
            div class="service-timestamp" {
                "Last checked: " (relative_time(service.last_checked, now))
            }
        }
    }
}

/// Dispatches to the per-service renderer in [`cards`] based on the [`ServiceDetails`] variant.
/// Cards may emit `data-grpc-url` / `data-grpc-path` attributes that `probes.js` reads to issue
/// browser-side gRPC-Web probes.
fn render_details(service: &ServiceStatus, rpc_chain_tip: Option<u32>, now: u64) -> Markup {
    let healthy = matches!(service.status, Status::Healthy);
    match &service.details {
        ServiceDetails::RpcStatus(d) => cards::render_rpc_status(d),
        ServiceDetails::RemoteProverStatus(d) => cards::render_remote_prover(d),
        ServiceDetails::FaucetTest(d) => cards::render_faucet_test(d, healthy),
        ServiceDetails::FundingStatus(d) => cards::render_funding_service(d, healthy),
        ServiceDetails::NtxIncrement(d) => cards::render_ntx_increment(d, healthy),
        ServiceDetails::NtxTracking(d) => cards::render_ntx_tracking(d, healthy, now),
        ServiceDetails::ExplorerStatus(d) => cards::render_explorer(d, rpc_chain_tip, healthy, now),
        ServiceDetails::NoteTransportStatus(d) => cards::render_note_transport(d, healthy),
        // Validators share a card rendered by `status_fragment`.
        ServiceDetails::ValidatorStatus(_) => html! {},
        ServiceDetails::AgglayerStatus(d) => cards::render_agglayer(d, now),
        ServiceDetails::UsdcxBridge(d) => cards::render_usdcx_bridge(d, now),
        ServiceDetails::AgglayerTokens(d) => cards::render_agglayer_tokens(d),
        ServiceDetails::Error => html! {},
    }
}

// FOOTER
// ================================================================================================

fn footer(snapshot: &NetworkStatus) -> Markup {
    let total = snapshot.services.len();
    let healthy = snapshot.services.iter().filter(|s| s.status == Status::Healthy).count();
    let all_healthy = total > 0 && healthy == total;
    let overall = if all_healthy {
        "All Systems Operational".to_string()
    } else {
        format!("{healthy}/{total} Services Healthy")
    };
    let overall_class = if all_healthy {
        "footer-value healthy"
    } else {
        "footer-value unhealthy"
    };

    html! {
        div class="footer" {
            div class="footer-content" {
                div class="footer-section" {
                    div class="footer-label" { "Network Status" }
                    div class=(overall_class) { (overall) }
                }
                div class="footer-section footer-center" {
                    div class="footer-value" {
                        @if !snapshot.monitor_version.is_empty() {
                            "Monitor v" (snapshot.monitor_version)
                        }
                    }
                }
                div class="footer-section tokens-section" {
                    div class="footer-label" { "Services" }
                    div class="footer-value" { (total) " Services" }
                }
            }
            div class="footer-line" {}
        }
    }
}

// CROSS-SERVICE LOOKUP
// ================================================================================================

fn find_rpc_chain_tip(services: &[ServiceStatus]) -> Option<u32> {
    for service in services {
        if let ServiceDetails::RpcStatus(rpc) = &service.details {
            return Some(rpc.chain_tip);
        }
    }
    None
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use helpers::truncate;

    use super::*;
    use crate::faucet::{FaucetTestDetails, GetMetadataResponse};
    use crate::remote_prover::{ProofType, ProverTestDetails};
    use crate::status::{
        AgglayerDirectionDetails,
        AgglayerStatusDetails,
        BlockProducerStatusDetails,
        CounterTrackingDetails,
        ExplorerStatusDetails,
        IncrementDetails,
        MempoolStatusDetails,
        NoteTransportStatusDetails,
        ProverTestOutcome,
        RemoteProverDetails,
        RemoteProverStatusDetails,
        RpcStatusDetails,
        ValidatorStatusDetails,
        WorkerStatusDetails,
    };

    // truncate
    // ----------------------------------------------------------------------------------------

    #[test]
    fn truncate_short_string_is_returned_verbatim() {
        assert_eq!(truncate("abc", 10), "abc");
    }

    #[test]
    fn truncate_at_boundary_takes_prefix() {
        assert_eq!(truncate("abcdef", 3), "abc");
    }

    #[test]
    fn truncate_snaps_back_to_char_boundary() {
        // 'é' is 2 bytes (0xC3 0xA9). Asking for 4 bytes lands inside the second 'é'.
        let value = "abéé";
        let out = truncate(value, 4);
        assert_eq!(out, "abé");
        assert!(value.is_char_boundary(out.len()));
    }

    // format_timestamp
    // ----------------------------------------------------------------------------------------

    #[test]
    fn format_timestamp_zero_renders_dash() {
        assert_eq!(format_timestamp(0), "-");
    }

    #[test]
    fn format_timestamp_renders_utc() {
        // 2021-01-01T00:00:00Z
        assert_eq!(format_timestamp(1_609_459_200), "2021-01-01 00:00:00 UTC");
    }

    #[test]
    fn format_timestamp_unrepresentable_renders_dash() {
        assert_eq!(format_timestamp(u64::MAX), "-");
    }

    // status_fragment — one card per ServiceDetails variant
    // ----------------------------------------------------------------------------------------

    fn snapshot_with(services: Vec<ServiceStatus>) -> NetworkStatus {
        NetworkStatus {
            services,
            last_updated: 1_609_459_200,
            monitor_version: "0.0.0".to_string(),
            network_name: "Test".to_string(),
        }
    }

    fn healthy(name: &str, details: ServiceDetails) -> ServiceStatus {
        ServiceStatus {
            name: name.to_string(),
            status: Status::Healthy,
            last_checked: 1_609_459_200,
            error: None,
            details,
        }
    }

    fn rpc_details() -> RpcStatusDetails {
        RpcStatusDetails {
            url: "https://rpc.example".to_string(),
            version: "1.2.3".to_string(),
            genesis_commitment: Some("0xabcdef".to_string()),
            chain_tip: 42,
            block_producer_status: Some(BlockProducerStatusDetails {
                version: "1.2.3".to_string(),
                status: Status::Healthy,
                chain_tip: 42,
                mempool: Some(MempoolStatusDetails {
                    uncommitted_transactions: 4,
                    unbatched_transactions: 1,
                    proposed_batches: 2,
                    proven_batches: 3,
                }),
            }),
        }
    }

    fn render(services: Vec<ServiceStatus>) -> String {
        status_fragment(&snapshot_with(services)).into_string()
    }

    #[test]
    fn renders_rpc_status_card() {
        let html = render(vec![healthy("rpc", ServiceDetails::RpcStatus(rpc_details()))]);
        assert!(html.contains("rpc"));
        assert!(html.contains("Mempool stats"));
        assert!(html.contains("Chain Tip"));
    }

    #[test]
    fn renders_remote_prover_card() {
        let details = RemoteProverDetails {
            status: RemoteProverStatusDetails {
                url: "https://prover.example".to_string(),
                version: "1.0".to_string(),
                supported_proof_type: ProofType::Transaction,
                workers: vec![WorkerStatusDetails {
                    name: "worker-1".to_string(),
                    version: "1.0".to_string(),
                    status: Status::Healthy,
                }],
            },
            test: Some(ProverTestOutcome {
                details: ProverTestDetails {
                    test_duration_ms: 50,
                    proof_size_bytes: 2048,
                    success_count: 9,
                    failure_count: 1,
                    proof_type: ProofType::Transaction,
                },
                status: Status::Healthy,
                error: None,
            }),
        };
        let html = render(vec![healthy("prover", ServiceDetails::RemoteProverStatus(details))]);
        assert!(html.contains("Workers"));
        assert!(html.contains("worker-1"));
        assert!(html.contains("Proof Generation Testing"));
    }

    #[test]
    fn renders_faucet_card() {
        let details = FaucetTestDetails {
            url: "https://faucet.example".to_string(),
            test_duration_ms: 12,
            success_count: 1,
            failure_count: 0,
            last_note_id: Some("deadbeef".to_string()),
            faucet_metadata: Some(GetMetadataResponse {
                version: "1.0".to_string(),
                id: "tokenid".to_string(),
                decimals: 8,
                explorer_url: Some("https://explorer.example".to_string()),
                pow_load_difficulty: 4,
                base_amount: 100,
                token_amounts: vec![100, 500],
                balance: Some(1_000_000),
            }),
        };
        let html = render(vec![healthy("faucet", ServiceDetails::FaucetTest(details))]);
        assert!(html.contains("Faucet:"));
        assert!(html.contains("Faucet Token Info"));
        assert!(html.contains("Last Note ID"));
        assert!(html.contains("0.01 tokens"));
        assert!(html.contains("0.000001 tokens"));
    }

    /// Metadata is fetched independently of the mint test, so an unhealthy faucet (minting failing)
    /// must still display the token info block. See issue #2256.
    #[test]
    fn renders_faucet_metadata_when_unhealthy() {
        let details = FaucetTestDetails {
            url: "https://faucet.example".to_string(),
            test_duration_ms: 12,
            success_count: 0,
            failure_count: 3,
            last_note_id: None,
            faucet_metadata: Some(GetMetadataResponse {
                version: "0.15.0".to_string(),
                id: "tokenid".to_string(),
                decimals: 8,
                explorer_url: None,
                pow_load_difficulty: 4,
                base_amount: 100,
                token_amounts: vec![100, 500],
                balance: None,
            }),
        };
        let status = ServiceStatus {
            name: "faucet".to_string(),
            status: Status::Unhealthy,
            last_checked: 1_609_459_200,
            error: Some("minting failed".to_string()),
            details: ServiceDetails::FaucetTest(details),
        };
        let html = render(vec![status]);
        assert!(html.contains("Faucet Token Info"));
        assert!(html.contains("0.15.0"));
        assert!(html.contains("tokenid"));
        assert!(html.contains("0.000001 tokens"));
        assert!(html.contains(&helpers::metric_row("Balance:", "-").into_string()));
    }

    #[test]
    fn renders_ntx_increment_card() {
        let details = IncrementDetails {
            success_count: 5,
            failure_count: 0,
            last_tx_id: Some("abc123".to_string()),
            last_latency_blocks: Some(2),
            fee_balance: None,
            fee_topup_error: None,
        };
        let html = render(vec![healthy("ntx-inc", ServiceDetails::NtxIncrement(details))]);
        assert!(html.contains("Local Transactions"));
        assert!(html.contains("Latency"));
    }

    #[test]
    fn renders_ntx_tracking_card() {
        let details = CounterTrackingDetails {
            current_value: Some(7),
            expected_value: Some(8),
            last_updated: Some(1_609_459_200),
            pending_increments: Some(1),
        };
        let html = render(vec![healthy("ntx-track", ServiceDetails::NtxTracking(details))]);
        assert!(html.contains("Network Transactions"));
        assert!(html.contains("Pending Notes"));
    }

    #[test]
    fn renders_explorer_card() {
        let details = ExplorerStatusDetails {
            block_number: 100,
            timestamp: 1_609_459_200,
            total_transactions: 1,
            total_nullifiers: 1,
            total_notes: 1,
            total_account_updates: 1,
            block_commitment: "0x".repeat(20),
            chain_commitment: "0x".repeat(20),
            proof_commitment: "0x".repeat(20),
        };
        let html = render(vec![healthy("explorer", ServiceDetails::ExplorerStatus(details))]);
        assert!(html.contains("Explorer:"));
        assert!(html.contains("Block Height"));
    }

    #[test]
    fn renders_note_transport_card() {
        let details = NoteTransportStatusDetails { url: "https://nt.example".to_string() };
        let html =
            render(vec![healthy("note-transport", ServiceDetails::NoteTransportStatus(details))]);
        assert!(html.contains("Note Transport"));
    }

    #[test]
    fn renders_validator_card() {
        let details = ValidatorStatusDetails {
            url: "https://validator.example".to_string(),
            version: "1.0".to_string(),
            chain_tip: 42,
            validated_transactions_count: 10,
            signed_blocks_count: 5,
        };
        let html = render(vec![healthy("validator", ServiceDetails::ValidatorStatus(details))]);
        assert!(html.contains("Validators"));
        assert!(html.contains("1/1 healthy"));
        assert!(html.contains("Version 1.0"));
        assert!(html.contains("Signed Blocks"));
        assert!(!html.contains("https://validator.example"));
        assert!(!html.contains("URL:"));
    }

    #[test]
    fn renders_named_validators_with_independent_health() {
        let services = vec![
            healthy(
                "Validator (Miden)",
                ServiceDetails::ValidatorStatus(ValidatorStatusDetails {
                    url: "https://miden.example".to_string(),
                    chain_tip: 42,
                    validated_transactions_count: 123,
                    signed_blocks_count: 21,
                    ..Default::default()
                }),
            ),
            healthy("rpc", ServiceDetails::RpcStatus(rpc_details())),
            ServiceStatus::unhealthy(
                "Validator (Gateway)",
                "connection refused",
                ServiceDetails::ValidatorStatus(ValidatorStatusDetails {
                    url: "https://gateway.example".to_string(),
                    ..Default::default()
                }),
            ),
        ];
        let html = render(services);
        assert_eq!(html.matches("aria-label=\"Validators\"").count(), 1);
        assert!(html.contains("1/2 healthy"));
        assert!(html.contains("Miden"));
        assert!(html.contains("Gateway"));
        assert!(html.contains("42"));
        assert!(html.contains("123"));
        assert!(html.contains("21"));
        assert!(html.contains("Mempool stats"));
        assert!(html.contains("View error for Gateway"));
        assert!(!html.contains("View error for Miden"));
        assert!(html.contains("connection refused"));
        assert!(html.contains("✓ HEALTHY"));
        assert!(html.contains("✗ UNHEALTHY"));
        assert!(!html.contains("https://miden.example"));
        assert!(!html.contains("https://gateway.example"));
    }

    #[test]
    fn validator_summary_distinguishes_pending_checks_from_failures() {
        let services = vec![
            healthy(
                "Validator (Miden)",
                ServiceDetails::ValidatorStatus(ValidatorStatusDetails::default()),
            ),
            ServiceStatus::unknown(
                "Validator (Gateway)",
                ServiceDetails::ValidatorStatus(ValidatorStatusDetails::default()),
            ),
        ];
        let html = render(services.clone());
        assert!(html.contains("1/2 healthy · 1 unknown"));
        assert!(html.contains("? UNKNOWN"));
        assert!(!html.contains("✗ UNHEALTHY"));
        assert!(html.contains("validator-summary unknown"));

        let mut services = services;
        services[1].status = Status::Healthy;
        let html = render(services);
        assert!(html.contains("2/2 healthy"));
        assert!(html.contains("validator-summary healthy"));
    }

    #[test]
    fn validators_card_comes_after_every_other_card() {
        let services = vec![
            healthy(
                "Validator (Miden)",
                ServiceDetails::ValidatorStatus(ValidatorStatusDetails::default()),
            ),
            healthy("rpc", ServiceDetails::RpcStatus(rpc_details())),
            healthy(
                "note-transport",
                ServiceDetails::NoteTransportStatus(NoteTransportStatusDetails {
                    url: "https://nt.example".to_string(),
                }),
            ),
        ];

        let html = render(services);

        let validators = html.find(r#"aria-label="Validators""#).unwrap();
        assert!(html.find("Mempool stats").unwrap() < validators);
        assert!(html.find("note-transport").unwrap() < validators);
    }

    #[test]
    fn no_validator_card_without_configured_validators() {
        let html = render(vec![healthy("rpc", ServiceDetails::RpcStatus(rpc_details()))]);
        assert!(!html.contains("Validators"));
    }

    #[test]
    fn renders_funding_status_and_unavailable_state() {
        use crate::funding_service::{
            FundingBacklog,
            FundingStatusResponse,
            LastDelivery,
            NativeAsset,
        };
        use crate::status::FundingStatusDetails;

        let details = FundingStatusDetails {
            url: "https://funding.example".to_string(),
            status: Some(FundingStatusResponse {
                version: "1.2.3".to_string(),
                account_id: "0x1234".to_string(),
                native_asset: NativeAsset {
                    asset_id: "0xabcd".to_string(),
                    name: "Miden".to_string(),
                    symbol: "MIDEN".to_string(),
                    decimals: 6,
                },
                balance: 123_456,
                chain_tip: 42,
                max_amount: 1000,
                verification_base_fee: 7,
                backlog: Some(FundingBacklog {
                    requests: 3,
                    in_flight: 2,
                    amount: 2_500_000,
                    oldest_wait_secs: Some(133),
                }),
                last_delivery: Some(LastDelivery { committed_in_block: 40, age_secs: 15 }),
            }),
        };
        let html = render(vec![healthy("Funding Service", ServiceDetails::FundingStatus(details))]);
        for expected in [
            "Delivery Backlog:",
            "3 (2 in flight)",
            "2.5 MIDEN",
            "2m 13s",
            "block 40, 15s ago",
            "Funding Service",
            "https://funding.example",
            "1.2.3",
            "0x1234",
            "0xabcd",
            "MIDEN",
            "0.123456 MIDEN",
            "0.001 MIDEN",
            "0.000007 MIDEN",
            "Balance:",
            "Max Request:",
            "Verification Base Fee:",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        let html = render(vec![ServiceStatus::unhealthy(
            "Funding Service",
            "unreachable",
            ServiceDetails::FundingStatus(FundingStatusDetails {
                url: "https://funding.example".to_string(),
                status: None,
            }),
        )]);
        assert!(html.contains("https://funding.example"));
        assert!(html.contains("unreachable"));
        assert!(!html.contains("Balance:"));
        assert!(!html.contains("Delivery Backlog:"));
    }

    #[test]
    fn renders_agglayer_card() {
        let details = AgglayerStatusDetails {
            url: "https://agglayer-monitor.example".to_string(),
            reason_code: None,
            runner_status: "running".to_string(),
            heartbeat_at: 1_609_459_200,
            inbound: AgglayerDirectionDetails {
                status: Status::Healthy,
                last_success_at: Some(1_609_459_200),
                last_success_duration_ms: Some(1_190_000),
                success_count: 1,
                ..Default::default()
            },
            outbound: AgglayerDirectionDetails {
                status: Status::Unhealthy,
                reason_code: Some("deadline_exceeded".to_string()),
                last_failure_at: Some(1_609_459_200),
                last_failure_code: Some("deadline_exceeded".to_string()),
                current_phase: Some("waiting_claimable".to_string()),
                failure_count: 1,
                ..Default::default()
            },
        };
        let html =
            render(vec![healthy("Agglayer Bridge E2E", ServiceDetails::AgglayerStatus(details))]);
        assert!(html.contains("Agglayer Bridge E2E"));
        assert!(html.contains("L1 → Miden:"));
        assert!(html.contains("Miden → L1:"));
        assert!(html.contains("2021-01-01 00:00:00 UTC"));
        assert!(html.contains("deadline_exceeded"));
        assert!(html.contains("waiting_claimable"));
        // Only the unhealthy outbound direction has a reason.
        assert_eq!(html.matches("Reason:").count(), 1);
    }

    #[test]
    fn renders_usdcx_bridge_card() {
        use crate::status::{
            UsdcxActivityDetails,
            UsdcxBridgeDetails,
            UsdcxBridgeEvent,
            UsdcxBridgeEventKind,
            UsdcxFaucetDetails,
            XReserveDetails,
        };

        let details = UsdcxBridgeDetails {
            xreserve_address: "0x008888878f94C0d87defdf0B07f46B93C1934442".to_string(),
            faucet: Some(UsdcxFaucetDetails {
                faucet_id: "0xfaucet".to_string(),
                block_num: 42,
                symbol: "USDCX".to_string(),
                decimals: 6,
                circulating_supply: 1_500_000,
                paused: false,
                circle_domain: 10_007,
            }),
            xreserve: Some(XReserveDetails {
                chain_id: 5_042_002,
                collateral: 2_000_000,
                collateral_decimals: 6,
                paused: false,
                deposits_paused: true,
                withdrawals_paused: false,
            }),
            activity: Some(UsdcxActivityDetails {
                deposits_24h: 3,
                withdrawals_24h: 1,
                latest: Some(UsdcxBridgeEvent {
                    kind: UsdcxBridgeEventKind::Withdrawal,
                    block_num: 40,
                    timestamp: 1_609_459_200,
                    transaction_id: "0xtransaction".to_string(),
                }),
                synced_to: 30,
                chain_tip: 42,
            }),
            activity_error: Some("failed to sync the faucet transactions".to_string()),
        };
        let html = render(vec![healthy("USDCx Bridge", ServiceDetails::UsdcxBridge(details))]);
        for expected in [
            "USDCx Bridge",
            "0xfaucet",
            "1.5 USDCX",
            "10007",
            "0x008888878f94C0d87defdf0B07f46B93C1934442",
            "5042002",
            "2 USDC",
            "0.5 USDC",
            "Paused",
            r#"Withdrawal <span class="relative-time" title="2021-01-01 00:00:00 UTC">just now</span> (block 40)"#,
            "synced to block 30 of 42",
            "failed to sync the faucet transactions",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
    }

    fn agglayer_tokens_details() -> crate::status::AgglayerTokensDetails {
        use crate::status::{
            AgglayerTokenDetails,
            AgglayerTokenOrigin,
            AgglayerTokenSupply,
            AgglayerTokensDetails,
        };

        fn token(
            faucet_id: &str,
            origin: AgglayerTokenOrigin,
            supply: Option<(&str, u8, u64)>,
        ) -> AgglayerTokenDetails {
            AgglayerTokenDetails {
                faucet_id: faucet_id.to_string(),
                origin,
                origin_token_address: "0x0000000000000000000000000000000000000000".to_string(),
                supply: supply.map(|(symbol, decimals, amount)| AgglayerTokenSupply {
                    symbol: symbol.to_string(),
                    decimals,
                    amount,
                }),
            }
        }

        AgglayerTokensDetails {
            bridge_account_id: "0xbridge".to_string(),
            agglayer_network_id: Some(86),
            l1_bridge_address: "0x528e26b25a34a4a5d0dbda1d57d318153d2ed582".to_string(),
            block_num: Some(42),
            l1_chain_id: Some(11_155_111),
            l1_emergency_state: Some(false),
            origin_network_names: [(7, "Example Rollup".to_owned())].into(),
            tokens: vec![
                token("0xethfaucet", AgglayerTokenOrigin::L1, Some(("ETH", 8, 150_000_000))),
                token(
                    "0xpolfaucet",
                    AgglayerTokenOrigin::Network(3),
                    Some(("POL", 8, 700_000_000)),
                ),
                token(
                    "0xusdcfaucet",
                    AgglayerTokenOrigin::L1,
                    Some(("USDC", 6, 3_250_000_000_000)),
                ),
                token("0xnativefaucet", AgglayerTokenOrigin::Miden, None),
                token("0xotherfaucet", AgglayerTokenOrigin::Network(7), Some(("OTHER", 0, 5))),
            ],
        }
    }

    #[test]
    fn renders_agglayer_tokens_card() {
        let html = render(vec![ServiceStatus::unhealthy(
            "Agglayer Bridge",
            "faucet 0xnativefaucet: failed to load the faucet",
            ServiceDetails::AgglayerTokens(agglayer_tokens_details()),
        )]);

        for expected in [
            "0xbridge".to_string(),
            "0x528e26b25a34a4a5d0dbda1d57d318153d2ed582".to_string(),
            "11155111".to_string(),
            helpers::metric_row("Agglayer network ID:", "86").into_string(),
            helpers::metric_row("L1 Bridge State:", "Active").into_string(),
            helpers::metric_row("Registered:", "5").into_string(),
            "View 5 tokens".to_string(),
            "0xethfaucet".to_string(),
            r#"<td><span class="amount">1.5</span></td>"#.to_string(),
            r#"<td><span class="amount" title="3,250,000">3.3M</span></td>"#.to_string(),
            r#"<td class="unhealthy">-</td>"#.to_string(),
            "From network\u{a0}3".to_string(),
            "From Example Rollup".to_string(),
            "0xnativefaucet".to_string(),
        ] {
            assert!(html.contains(&expected), "missing {expected}");
        }
        assert!(!html.contains("L1 bridge balance"));
        // Tokens whose supply could not be read come before the others.
        let row = |name: &str| html.find(&format!(r#"class="token-name">{name}"#)).unwrap();
        assert!(row("Unknown") < row("ETH"));
        assert!(row("Unknown") < row("POL"));
    }

    #[test]
    fn agglayer_tokens_card_highlights_an_l1_bridge_in_emergency_state() {
        let details = crate::status::AgglayerTokensDetails {
            l1_emergency_state: Some(true),
            ..agglayer_tokens_details()
        };

        let html = render(vec![ServiceStatus::unhealthy(
            "Agglayer Bridge",
            "the L1 bridge is in emergency state; bridging is paused",
            ServiceDetails::AgglayerTokens(details),
        )]);

        assert!(html.contains(
            r#"L1 Bridge State:</span><span class="metric-value unhealthy">Emergency (paused)</span>"#
        ));
    }

    #[test]
    fn renders_usdcx_bridge_deficit_and_missing_reads() {
        use crate::status::{UsdcxBridgeDetails, UsdcxFaucetDetails, XReserveDetails};

        let faucet = UsdcxFaucetDetails {
            faucet_id: "0xfaucet".to_string(),
            block_num: 42,
            symbol: "USDCX".to_string(),
            decimals: 6,
            circulating_supply: 3_000_000,
            paused: false,
            circle_domain: 10_007,
        };
        let xreserve = XReserveDetails {
            chain_id: 5_042_002,
            collateral: 2_000_000,
            collateral_decimals: 6,
            paused: false,
            deposits_paused: false,
            withdrawals_paused: false,
        };
        let deficit = UsdcxBridgeDetails {
            faucet: Some(faucet),
            xreserve: Some(xreserve),
            ..Default::default()
        };
        let html = render(vec![ServiceStatus::unhealthy(
            "USDCx Bridge",
            "supply exceeds collateral",
            ServiceDetails::UsdcxBridge(deficit),
        )]);
        assert!(html.contains(r#"<span class="amount">-1 USDC</span> (deficit)"#));

        let html = render(vec![ServiceStatus::unhealthy(
            "USDCx Bridge",
            "connection refused",
            ServiceDetails::UsdcxBridge(UsdcxBridgeDetails::default()),
        )]);
        assert!(html.contains("connection refused"));
        assert!(html.contains(&helpers::metric_row("Circulating Supply:", "-").into_string()));
        assert!(html.contains(&helpers::metric_row("Collateral:", "-").into_string()));
    }

    #[test]
    fn renders_error_variant_without_panicking() {
        let html = render(vec![ServiceStatus {
            name: "broken".to_string(),
            status: Status::Unhealthy,
            last_checked: 1_609_459_200,
            error: Some("boom".to_string()),
            details: ServiceDetails::Error,
        }]);
        assert!(html.contains("broken"));
        assert!(html.contains("UNHEALTHY"));
        assert!(html.contains("boom"));
    }

    #[test]
    fn fragment_includes_refresh_button_and_last_updated() {
        let html = render(vec![healthy("rpc", ServiceDetails::RpcStatus(rpc_details()))]);
        assert!(html.contains("Refresh Status"));
        assert!(html.contains("Last updated"));
    }

    #[test]
    fn explorer_lag_warning_appears_when_delta_exceeds_tolerance() {
        // RPC chain tip is 42 (see `rpc_details`); explorer at 0 puts it 42 blocks behind, well
        // past the lag tolerance baked into the explorer card.
        let explorer = ExplorerStatusDetails::default();
        let html = render(vec![
            healthy("rpc", ServiceDetails::RpcStatus(rpc_details())),
            healthy("explorer", ServiceDetails::ExplorerStatus(explorer)),
        ]);
        assert!(html.contains("Explorer tip is"));
        assert!(html.contains("behind"));
    }
}
