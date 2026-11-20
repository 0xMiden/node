use std::collections::HashSet;

use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::DatabaseError;
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamAccountInfoLimit;
use miden_protocol::Word;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use proto::miden::node::v2::get_account_infos_response::AccountInfo;
use proto::miden::node::v2::get_account_infos_response::account_info::Result as Info;
use proto::miden::node::v2::{self};

use super::error_codes::AccountReadErrorCode as ErrorCode;
use super::{RpcService, check, database_error_to_status};

pub(super) fn required_height(height: Option<u32>) -> tonic::Result<BlockNumber> {
    height
        .map(Into::into)
        .ok_or_else(|| ErrorCode::MissingTarget.invalid_argument("block_num is required"))
}

pub(super) fn account_id(raw: Option<proto::account::AccountId>) -> tonic::Result<AccountId> {
    raw.ok_or_else(|| ErrorCode::DeserializationFailed.invalid_argument("account_id is required"))?
        .decode_fields()
        .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?
        .verify()
        .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))
}

/// Maps database failures of a historical account read to its status and detail code.
pub(super) fn account_read_error_to_status(err: &DatabaseError) -> tonic::Status {
    match err {
        DatabaseError::RangeBeyondTip(_) => ErrorCode::FutureTarget.invalid_argument(err),
        DatabaseError::RangeBelowRetention(_) => {
            ErrorCode::HistoryUnavailable.invalid_argument(err)
        },
        DatabaseError::AccountNotPublic(_) => ErrorCode::AccountNotPublic.invalid_argument(err),
        _ => database_error_to_status(err),
    }
}

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::GetAccountInfos for RpcService {
    type Input = (BlockNumber, Vec<(AccountId, Option<Word>)>);
    type Output = v2::GetAccountInfosResponse;

    fn decode(request: v2::GetAccountInfosRequest) -> tonic::Result<Self::Input> {
        let target = required_height(request.block_num)?;
        check::<QueryParamAccountInfoLimit>(request.accounts.len())?;
        let mut seen = HashSet::new();
        let accounts = request
            .accounts
            .into_iter()
            .map(|query| {
                let id = account_id(query.account_id)?;
                if !id.is_public() {
                    return Err(ErrorCode::AccountNotPublic
                        .invalid_argument(format!("account {id} is not public")));
                }
                if !seen.insert(id) {
                    return Err(ErrorCode::DeserializationFailed
                        .invalid_argument(format!("account {id} is requested more than once")));
                }
                let known = query
                    .known_commitment
                    .map(DecodeMessage::decode_fields)
                    .transpose()
                    .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
                Ok((id, known))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok((target, accounts))
    }

    fn encode(output: Self::Output) -> tonic::Result<v2::GetAccountInfosResponse> {
        Ok(output)
    }

    #[instrument(name = "get_account_infos", err)]
    async fn handle(
        &self,
        (target, accounts): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        if miden_node_tracing::enabled!(tracing::Level::INFO) {
            miden_span_record!(
                block.number = target,
                account.count = accounts.len(),
                account.queries = format!("{:?}", super::trace_sample(&accounts)) #[nonstandard],
            );
        }

        let accounts = self
            .state
            .read(move |view| {
                let range = target..=target;
                view.snapshot().check_range_within_tip(&range)?;
                view.check_account_history_target(*range.end())?;
                accounts
                    .into_iter()
                    .map(|(id, known)| {
                        let result = match view.account_headers(id, *range.end()) {
                            Ok((header, _)) if Some(header.to_commitment()) == known => {
                                Info::Unchanged(())
                            },
                            Ok((account, storage)) => Info::Headers(v2::AccountHeaders {
                                account_header: Some(account.into()),
                                storage_header: Some(storage.into()),
                            }),
                            Err(DatabaseError::AccountNotFoundInDb(_)) => Info::NotFound(()),
                            Err(err) => return Err(err),
                        };
                        Ok(AccountInfo {
                            account_id: Some(id.into()),
                            result: Some(result),
                        })
                    })
                    .collect::<Result<Vec<_>, DatabaseError>>()
            })
            .await
            .map_err(|err| account_read_error_to_status(&err))?;

        Ok(v2::GetAccountInfosResponse { block_num: target.as_u32(), accounts })
    }
}

#[cfg(test)]
mod tests {
    use miden_node_proto::prost::Message;
    use miden_node_utils::limiter::{
        MAX_RESPONSE_PAYLOAD_BYTES,
        QueryParamAccountInfoLimit,
        QueryParamLimiter,
    };
    use miden_protocol::account::{
        AccountHeader,
        AccountIdVersion,
        AccountStorage,
        AccountStorageHeader,
        AccountType,
        AssetCallbackFlag,
        StorageSlotHeader,
        StorageSlotName,
        StorageSlotType,
    };
    use miden_protocol::{Felt, Word};
    use proto::server::miden_node_v2_node_service::GetAccountInfos;
    use v2::get_account_infos_request::AccountQuery;

    use super::*;

    /// Builds the largest headers result: every storage slot is present and has a maximal name.
    fn largest_account_info() -> AccountInfo {
        let word = Word::from([Felt::MAX; 4]);
        let id = AccountId::dummy(
            [255; 15],
            AccountIdVersion::Version1,
            AccountType::Public,
            AssetCallbackFlag::Disabled,
        );
        let mut slots: Vec<_> = (0..AccountStorage::MAX_NUM_STORAGE_SLOTS)
            .map(|index| {
                let name = StorageSlotName::new(format!("a::{}{index:03}", "b".repeat(249)))
                    .expect("slot name has the maximum length");
                StorageSlotHeader::new(name, StorageSlotType::Map, word)
            })
            .collect();
        slots.sort_by_key(StorageSlotHeader::id);
        let storage = AccountStorageHeader::new(slots).unwrap();
        let account = AccountHeader::new(id, Felt::MAX, word, word, word);
        AccountInfo {
            account_id: Some(id.into()),
            result: Some(Info::Headers(v2::AccountHeaders {
                account_header: Some(account.into()),
                storage_header: Some(storage.into()),
            })),
        }
    }

    #[test]
    fn response_at_the_account_limit_fits_the_message_budget() {
        let response = v2::GetAccountInfosResponse {
            block_num: u32::MAX,
            accounts: vec![largest_account_info(); QueryParamAccountInfoLimit::LIMIT],
        };

        assert!(response.encoded_len() <= MAX_RESPONSE_PAYLOAD_BYTES);
    }

    /// Clients tell a future height from pruned history by the detail code.
    #[rstest::rstest]
    #[case::future_target(
        DatabaseError::RangeBeyondTip(miden_node_store::RangeBeyondTip {
            chain_tip: 1.into(),
            block_to: 2.into(),
        }),
        3
    )]
    #[case::history_unavailable(
        DatabaseError::RangeBelowRetention(miden_node_store::RangeBelowRetention {
            oldest_retained: 2.into(),
            block_to: 1.into(),
        }),
        4
    )]
    fn read_failures_carry_account_read_codes(#[case] err: DatabaseError, #[case] detail: u8) {
        let status = account_read_error_to_status(&err);

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.details(), [detail]);
    }

    #[test]
    fn requests_above_the_account_limit_are_rejected() {
        let request = v2::GetAccountInfosRequest {
            block_num: Some(0),
            accounts: vec![AccountQuery::default(); QueryParamAccountInfoLimit::LIMIT + 1],
        };

        let status = <RpcService as GetAccountInfos>::decode(request).unwrap_err();

        assert_eq!(status.code(), tonic::Code::OutOfRange);
    }
}
