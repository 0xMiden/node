use std::collections::HashSet;

use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::DatabaseError;
use miden_node_store::read::ReadView;
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamAccountIdLimit;
use miden_protocol::account::{AccountId, AccountStorageHeader};
use miden_protocol::block::BlockNumber;
use miden_protocol::block::account_tree::AccountWitness;
use miden_protocol::crypto::merkle::smt::PartialSmt;
use proto::miden::node::v2;

use super::get_account::GetAccountError;
use super::{RpcService, SyncError};

fn check_witness_target(view: &ReadView<'_>, target: BlockNumber) -> Result<(), DatabaseError> {
    view.snapshot().check_range_within_tip(&(target..=target))?;
    let oldest_retained = view.account_tree().oldest_retained_block();
    if target < oldest_retained {
        return Err(
            miden_node_store::RangeBelowRetention { block_to: target, oldest_retained }.into()
        );
    }
    Ok(())
}

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::GetAccountWitnesses for RpcService {
    type Error = SyncError;
    type Input = (BlockNumber, Vec<AccountId>);
    type Output = v2::GetAccountWitnessesResponse;

    fn decode(request: v2::GetAccountWitnessesRequest) -> Result<Self::Input, Self::Error> {
        let target = request.block_num.into();
        super::check_limit::<QueryParamAccountIdLimit>("account_ids", request.account_ids.len())?;
        let request =
            request.decode_fields().map_err(|_| SyncError::InvalidRequest("account_ids"))?;
        let ids = request
            .account_ids
            .verify()
            .map_err(|_| SyncError::InvalidRequest("account_ids"))?;
        if ids.is_empty() || ids.iter().collect::<HashSet<_>>().len() != ids.len() {
            return Err(SyncError::InvalidRequest("account_ids"));
        }
        Ok((target, ids))
    }

    fn encode(output: Self::Output) -> Result<v2::GetAccountWitnessesResponse, Self::Error> {
        Ok(output)
    }

    #[instrument(name = "get_account_witnesses", err)]
    async fn handle(
        &self,
        (target, ids): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::Output, Self::Error> {
        miden_span_record!(
            block.number = target,
            account.count = ids.len(),
            account.ids = super::trace_sample(&ids),
        );

        let proof = self
            .state
            .read(move |view| {
                check_witness_target(&view, target)?;
                let proofs = ids
                    .into_iter()
                    .map(|id| {
                        view.account_tree()
                            .open_at(id, target)
                            .map(AccountWitness::into_proof)
                            .ok_or_else(|| {
                                DatabaseError::DataCorrupted(
                                    "the account tree is missing a retained witness".into(),
                                )
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                PartialSmt::from_proofs(proofs).map_err(DatabaseError::MerkleError)
            })
            .await?;
        Ok(v2::GetAccountWitnessesResponse {
            block_num: target.as_u32(),
            account_tree: Some(proof.into()),
        })
    }
}

/// Validates a historical witness height and retrieves the account headers visible at that height.
pub(super) fn witness_headers(
    view: &ReadView<'_>,
    account: AccountId,
    target: BlockNumber,
) -> Result<AccountStorageHeader, GetAccountError> {
    check_witness_target(view, target)?;
    view.account_tree().root_at(target).ok_or_else(|| {
        DatabaseError::DataCorrupted("the account tree is missing a retained root".into())
    })?;
    let (_, storage) = view
        .select_account_header_with_storage_header(account, target)?
        .ok_or(GetAccountError::AccountNotFound(account, target))?;
    Ok(storage)
}

#[cfg(test)]
mod tests {
    use miden_node_proto::errors::IntoV2Status;
    use miden_protocol::account::StorageSlotName;
    use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET;

    use super::*;

    fn account() -> AccountId {
        AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap()
    }

    /// Distinguishes missing accounts and slots from slots with the wrong type.
    #[rstest::rstest]
    #[case::missing_account(GetAccountError::AccountNotFound(account(), 1.into()), tonic::Code::NotFound, "ACCOUNT_NOT_FOUND")]
    #[case::unknown_slot(
        GetAccountError::StorageSlotNotFound {
            account_id: account(),
            slot_name: StorageSlotName::mock(0),
            block_num: 1.into(),
        },
        tonic::Code::NotFound, "STORAGE_SLOT_NOT_FOUND"
    )]
    #[case::value_slot(
        GetAccountError::StorageSlotNotMap {
            account_id: account(),
            slot_name: StorageSlotName::mock(0),
            block_num: 1.into(),
        },
        tonic::Code::InvalidArgument, "STORAGE_SLOT_NOT_MAP"
    )]
    fn witness_failures_carry_reasons(
        #[case] err: GetAccountError,
        #[case] code: tonic::Code,
        #[case] reason: &str,
    ) {
        let status = SyncError::from(err).into_v2_status();
        assert_eq!(status.code(), code);
        crate::tests::error_info(&status, reason);
    }
}
