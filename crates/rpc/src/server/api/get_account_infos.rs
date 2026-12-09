use std::collections::HashSet;

use miden_node_proto::{DecodeMessage, DecodeMessageExt, generated as proto};
use miden_node_store::DatabaseError;
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamAccountInfoLimit;
use miden_protocol::Word;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use proto::miden::node::v2::get_account_infos_response::AccountInfo;
use proto::miden::node::v2::get_account_infos_response::account_info::Result as Info;
use proto::miden::node::v2::{self};

use super::{RpcService, v2_error};

pub(super) fn required_height(height: Option<u32>) -> tonic::Result<BlockNumber> {
    height.map(Into::into).ok_or_else(v2_error::missing_target)
}

pub(super) fn account_id(
    raw: Option<proto::account::AccountId>,
    field: &'static str,
) -> tonic::Result<AccountId> {
    raw.ok_or_else(|| v2_error::invalid_request(field))?
        .decode_and_verify()
        .map_err(|_| v2_error::invalid_request(field))
}

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::GetAccountInfos for RpcService {
    type Input = (BlockNumber, Vec<(AccountId, Option<Word>)>);
    type Output = v2::GetAccountInfosResponse;

    fn decode(request: v2::GetAccountInfosRequest) -> tonic::Result<Self::Input> {
        let target = required_height(request.block_num)?;
        v2_error::check::<QueryParamAccountInfoLimit>("accounts", request.accounts.len())?;
        let mut seen = HashSet::new();
        let accounts = request
            .accounts
            .into_iter()
            .map(|query| {
                let id = account_id(query.account_id, "accounts.account_id")?;
                if !id.is_public() {
                    return Err(v2_error::account_not_public(id));
                }
                if !seen.insert(id) {
                    return Err(v2_error::invalid_request("accounts"));
                }
                let known = query
                    .known_commitment
                    .map(DecodeMessage::decode_fields)
                    .transpose()
                    .map_err(|_| v2_error::invalid_request("accounts.known_commitment"))?;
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
                view.check_retained_account_target(target)?;
                accounts
                    .into_iter()
                    .map(|(id, known)| {
                        let result =
                            match view.select_account_header_with_storage_header(id, target)? {
                                Some((header, _)) if Some(header.to_commitment()) == known => {
                                    Info::Unchanged(())
                                },
                                Some((account, storage)) => Info::Headers(v2::AccountHeaders {
                                    account_header: Some(account.into()),
                                    storage_header: Some(storage.into()),
                                }),
                                None => Info::NotFound(()),
                            };
                        Ok(AccountInfo {
                            account_id: Some(id.into()),
                            result: Some(result),
                        })
                    })
                    .collect::<Result<Vec<_>, DatabaseError>>()
            })
            .await
            .map_err(|err| v2_error::database(&err))?;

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

    /// A client can distinguish future targets from pruned history and choose its next action.
    #[rstest::rstest]
    #[case::future_target(
        DatabaseError::RangeBeyondTip(miden_node_store::RangeBeyondTip {
            chain_tip: 1.into(),
            block_to: 2.into(),
        }),
        "FUTURE_TARGET", "chainTip", "1"
    )]
    #[case::history_unavailable(
        DatabaseError::RangeBelowRetention(miden_node_store::RangeBelowRetention {
            oldest_retained: 2.into(),
            block_to: 1.into(),
        }),
        "HISTORY_UNAVAILABLE", "oldestRetainedBlock", "2"
    )]
    fn read_failures_carry_recovery_context(
        #[case] err: DatabaseError,
        #[case] reason: &str,
        #[case] key: &str,
        #[case] value: &str,
    ) {
        let status = v2_error::database(&err);

        assert_eq!(status.code(), tonic::Code::OutOfRange);
        let info = crate::tests::error_info(&status, reason);
        assert_eq!(info.metadata[key], value);
    }

    #[test]
    fn requests_above_the_account_limit_are_rejected() {
        let request = v2::GetAccountInfosRequest {
            block_num: Some(0),
            accounts: vec![AccountQuery::default(); QueryParamAccountInfoLimit::LIMIT + 1],
        };

        let status = <RpcService as GetAccountInfos>::decode(request).unwrap_err();

        assert_eq!(status.code(), tonic::Code::OutOfRange);
        let info = crate::tests::error_info(&status, "REQUEST_LIMIT_EXCEEDED");
        assert_eq!(info.metadata["field"], "accounts");
        assert_eq!(info.metadata["limit"], "50");
        assert_eq!(info.metadata["actualCount"], "51");
    }
}
