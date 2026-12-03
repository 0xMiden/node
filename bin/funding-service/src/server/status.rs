use std::time::SystemTime;

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};

use crate::db::{Backlog, Delivery};
use crate::error::StatusError;
use crate::server::FundingState;
use crate::status::NativeAsset;

// STATUS RESPONSE
// ================================================================================================

/// The body of a status response.
#[derive(Debug, Deserialize, Serialize)]
pub(super) struct StatusResponse {
    /// The version of the funding service.
    version: String,
    /// The account which sends the notes, in hexadecimal.
    account_id: String,
    /// The asset ID, the symbol, the decimals and the name of the native asset.
    native_asset: NativeAsset,
    /// The balance of the native asset in the funding account, in base units, at `chain_tip`.
    balance: u64,
    /// The block number which the service is synchronized to.
    chain_tip: u32,
    /// The largest amount which one funding request accepts, in base units.
    max_amount: u64,
    /// The base fee for the verification of a transaction, in base units, at `chain_tip`.
    verification_base_fee: u32,
    /// The requests the service has accepted but not yet delivered.
    backlog: BacklogResponse,
    /// The most recent delivery, or `None` if no request has been delivered.
    last_delivery: Option<LastDeliveryResponse>,
}

/// The undelivered requests.
///
/// Waiting times are measured by the service's clock when it answers, so a client on another host
/// does not need a synchronized clock to interpret them.
#[derive(Debug, Deserialize, Serialize)]
pub(super) struct BacklogResponse {
    /// The number of undelivered requests, including those in the transaction awaiting
    /// confirmation.
    requests: u64,
    /// The number of undelivered requests in the transaction awaiting confirmation.
    in_flight: u64,
    /// The total amount of the undelivered requests, in base units.
    amount: u64,
    /// How long the oldest undelivered request has waited, in seconds, or `None` if there is none.
    oldest_wait_secs: Option<u64>,
}

/// The most recent delivery.
#[derive(Debug, Deserialize, Serialize)]
pub(super) struct LastDeliveryResponse {
    /// The block in which the delivering transaction committed.
    committed_in_block: u32,
    /// How long ago the service recorded the commitment, in seconds.
    age_secs: u64,
}

impl BacklogResponse {
    fn new(backlog: Backlog, now: SystemTime) -> Self {
        Self {
            requests: backlog.requests,
            in_flight: backlog.in_flight,
            amount: backlog.amount,
            oldest_wait_secs: backlog
                .oldest_accepted_at
                .map(|accepted_at| secs_since(accepted_at, now)),
        }
    }
}

impl LastDeliveryResponse {
    fn new(delivery: Delivery, now: SystemTime) -> Self {
        Self {
            committed_in_block: delivery.committed_in_block.as_u32(),
            age_secs: secs_since(delivery.confirmed_at, now),
        }
    }
}

/// Whole seconds from `earlier` to `now`, or zero if the clock has moved backwards since.
fn secs_since(earlier: SystemTime, now: SystemTime) -> u64 {
    now.duration_since(earlier).unwrap_or_default().as_secs()
}

// STATUS HANDLER
// ================================================================================================

/// Returns the status of the funding service.
///
/// The status is served while the service is still synchronizing, so an operator can read the
/// funding account it was configured with.
#[miden_node_tracing::instrument(name = "status", err)]
pub(super) async fn status(
    State(state): State<FundingState>,
) -> Result<Json<StatusResponse>, StatusError> {
    let progress = state.database.delivery_progress().await.map_err(StatusError)?;
    let now = SystemTime::now();
    let status = &state.status;

    Ok(Json(StatusResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        account_id: status.account_id().to_string(),
        native_asset: status.native_asset().clone(),
        balance: status.balance(),
        chain_tip: status.chain_tip().as_u32(),
        max_amount: status.max_amount(),
        verification_base_fee: status.verification_base_fee(),
        backlog: BacklogResponse::new(progress.backlog, now),
        last_delivery: progress
            .last_delivery
            .map(|delivery| LastDeliveryResponse::new(delivery, now)),
    }))
}

#[cfg(test)]
mod tests {
    use miden_protocol::Word;
    use miden_protocol::account::AccountId;
    use miden_protocol::asset::{AssetId, FungibleAsset};
    use miden_protocol::testing::account_id::ACCOUNT_ID_SENDER;
    use miden_protocol::transaction::TransactionId;

    use super::*;
    use crate::db::TransactionAttempt;
    use crate::server::tests::test_state;

    #[tokio::test]
    async fn status_reports_the_configured_account_and_the_published_balance() {
        let (_directory, state) = test_state(500).await;
        state.status.update(1_234, 42.into(), 7);

        let Json(response) = status(State(state)).await.unwrap();

        assert_eq!(
            AccountId::from_hex(&response.account_id).unwrap(),
            FungibleAsset::mock_issuer()
        );

        let mut native_asset = serde_json::to_value(&response.native_asset).unwrap();
        let asset_id = native_asset.as_object_mut().unwrap().remove("asset_id").unwrap();
        let asset_id = Word::try_from(asset_id.as_str().unwrap()).unwrap();
        assert_eq!(
            AssetId::try_from(asset_id).unwrap(),
            AssetId::new_fungible(FungibleAsset::mock_issuer())
        );
        assert_eq!(
            native_asset,
            serde_json::json!({ "symbol": "MIDEN", "decimals": 6, "name": "Miden" })
        );

        assert_eq!(response.balance, 1_234);
        assert_eq!(response.chain_tip, 42);
        assert_eq!(response.max_amount, 500);
        assert_eq!(response.verification_base_fee, 7);
        assert_eq!(response.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            serde_json::to_value(&response.backlog).unwrap(),
            serde_json::json!({ "requests": 0, "in_flight": 0, "amount": 0, "oldest_wait_secs": null })
        );
        assert!(response.last_delivery.is_none());
    }

    #[tokio::test]
    async fn status_reports_the_undelivered_requests_and_the_latest_delivery() {
        let (_directory, state) = test_state(500).await;
        let target = AccountId::try_from(ACCOUNT_ID_SENDER).unwrap();
        let database = &state.database;
        let delivered = database.store_request(target, 100, Word::from([1u32; 4])).await.unwrap();
        let in_flight = database.store_request(target, 200, Word::from([2u32; 4])).await.unwrap();
        database.store_request(target, 300, Word::from([3u32; 4])).await.unwrap();
        database
            .record_delivery(
                vec![delivered.note.id()],
                TransactionId::from_raw(Word::from([1u32; 4])),
                12.into(),
            )
            .await
            .unwrap();
        database
            .start_attempt(TransactionAttempt {
                transaction_id: TransactionId::from_raw(Word::from([2u32; 4])),
                reference_block: 13.into(),
                expiration_block: 20.into(),
                deposit_nullifiers: vec![],
                note_ids: vec![in_flight.note.id()],
            })
            .await
            .unwrap();

        let Json(response) = status(State(state)).await.unwrap();

        assert_eq!(response.backlog.requests, 2);
        assert_eq!(response.backlog.in_flight, 1);
        assert_eq!(response.backlog.amount, 500);
        // The requests were accepted while this test ran.
        assert!(response.backlog.oldest_wait_secs.is_some_and(|wait| wait < 60));
        let last_delivery = response.last_delivery.unwrap();
        assert_eq!(last_delivery.committed_in_block, 12);
        assert!(last_delivery.age_secs < 60);
    }
}
