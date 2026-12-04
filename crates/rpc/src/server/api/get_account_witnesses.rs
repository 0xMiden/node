use std::collections::HashSet;

use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::read::ReadView;
use miden_node_store::{DatabaseError, ScopedBlockNum};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamAccountIdLimit;
use miden_protocol::account::{AccountId, AccountStorageHeader};
use miden_protocol::block::BlockNumber;
use miden_protocol::block::account_tree::AccountWitness;
use miden_protocol::crypto::merkle::smt::PartialSmt;
use proto::miden::node::v2;
use tonic::Status;

use super::error_codes::AccountReadErrorCode as ErrorCode;
use super::get_account::GetAccountError;
use super::get_account_infos::account_read_error_to_status;
use super::{RpcService, check};

/// Maps failures of a historical witness read to its status and account-read detail code.
pub(super) fn account_witness_error_to_status(err: GetAccountError) -> Status {
    let message = err.to_string();
    match err {
        GetAccountError::DatabaseError(err) => account_read_error_to_status(&err),
        GetAccountError::DeserializationFailed(err) => {
            ErrorCode::DeserializationFailed.invalid_argument(err)
        },
        GetAccountError::AccountNotFound(..) => {
            ErrorCode::AccountNotFound.invalid_argument(message)
        },
        GetAccountError::UnknownBlock(_) => ErrorCode::FutureTarget.invalid_argument(message),
        GetAccountError::BlockPruned(_) => ErrorCode::HistoryUnavailable.invalid_argument(message),
        GetAccountError::StorageSlotNotFound { .. } => {
            ErrorCode::StorageSlotNotFound.invalid_argument(message)
        },
        GetAccountError::StorageSlotNotMap { .. } => {
            ErrorCode::StorageSlotNotMap.invalid_argument(message)
        },
    }
}

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::GetAccountWitnesses for RpcService {
    type Input = (BlockNumber, Vec<AccountId>);
    type Output = v2::GetAccountWitnessesResponse;

    fn decode(request: v2::GetAccountWitnessesRequest) -> tonic::Result<Self::Input> {
        let target = request.block_num.into();
        check::<QueryParamAccountIdLimit>(request.account_ids.len())?;
        let request = request
            .decode_fields()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        let ids = request
            .account_ids
            .verify()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        if ids.is_empty() || ids.iter().collect::<HashSet<_>>().len() != ids.len() {
            return Err(ErrorCode::DeserializationFailed
                .invalid_argument("expected one or more distinct account IDs"));
        }
        Ok((target, ids))
    }

    fn encode(output: Self::Output) -> tonic::Result<v2::GetAccountWitnessesResponse> {
        Ok(output)
    }

    #[instrument(name = "get_account_witnesses", err)]
    async fn handle(
        &self,
        (target, ids): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        miden_span_record!(
            block.number = target,
            account.count = ids.len(),
            account.ids = super::trace_sample(&ids),
        );

        let proof = self
            .state
            .read(move |view| {
                if target > view.block_num() {
                    return Err(GetAccountError::UnknownBlock(target));
                }
                let proofs = ids
                    .into_iter()
                    .map(|id| {
                        view.account_tree()
                            .open_at(id, target)
                            .map(AccountWitness::into_proof)
                            .ok_or(GetAccountError::BlockPruned(target))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                PartialSmt::from_proofs(proofs)
                    .map_err(|err| DatabaseError::MerkleError(err).into())
            })
            .await
            .map_err(account_witness_error_to_status)?;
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
) -> Result<(ScopedBlockNum, AccountStorageHeader), GetAccountError> {
    let block = view
        .snapshot()
        .scope_block(target)
        .ok_or(GetAccountError::UnknownBlock(target))?;
    view.account_tree()
        .root_at(target)
        .ok_or(GetAccountError::BlockPruned(target))?;
    let (_, storage) = view
        .select_account_headers(account, block)?
        .ok_or(GetAccountError::AccountNotFound(account, target))?;
    Ok((block, storage))
}

#[cfg(test)]
mod tests {
    use miden_protocol::account::StorageSlotName;
    use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET;

    use super::*;

    fn account() -> AccountId {
        AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap()
    }

    /// Clients tell witness failures apart by the detail code, not the message.
    #[rstest::rstest]
    #[case::future_height(GetAccountError::UnknownBlock(2.into()), 3)]
    #[case::pruned_history(GetAccountError::BlockPruned(1.into()), 4)]
    #[case::missing_account(GetAccountError::AccountNotFound(account(), 1.into()), 7)]
    #[case::unknown_slot(
        GetAccountError::StorageSlotNotFound {
            account_id: account(),
            slot_name: StorageSlotName::mock(0),
            block_num: 1.into(),
        },
        8
    )]
    #[case::value_slot(
        GetAccountError::StorageSlotNotMap {
            account_id: account(),
            slot_name: StorageSlotName::mock(0),
            block_num: 1.into(),
        },
        9
    )]
    fn witness_failures_carry_account_read_codes(#[case] err: GetAccountError, #[case] detail: u8) {
        let status = account_witness_error_to_status(err);

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.details(), [detail]);
    }
}
