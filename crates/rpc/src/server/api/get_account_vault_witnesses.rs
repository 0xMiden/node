use std::collections::BTreeSet;

use miden_node_proto::domain::account::AccountVaultDetails;
use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamVaultAssetLimit;
use miden_protocol::account::AccountId;
use miden_protocol::asset::AssetId;
use miden_protocol::block::BlockNumber;
use proto::miden::node::v2;

use super::error_codes::AccountReadErrorCode as ErrorCode;
use super::get_account::GetAccountError;
use super::get_account_infos::required_height;
use super::get_account_witnesses::account_witness_error_to_status;
use super::{RpcService, check};

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::GetAccountVaultWitnesses for RpcService {
    type Input = (AccountId, BlockNumber, Vec<AssetId>);
    type Output = v2::GetAccountVaultWitnessesResponse;

    fn decode(request: v2::GetAccountVaultWitnessesRequest) -> tonic::Result<Self::Input> {
        let target = required_height(request.block_num)?;
        check::<QueryParamVaultAssetLimit>(request.asset_ids.len())?;
        let request = request
            .decode_fields()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        let account = request
            .account_id
            .verify()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        if !account.is_public() {
            return Err(ErrorCode::AccountNotPublic
                .invalid_argument(format!("account {account} is not public")));
        }
        let entries = request
            .asset_ids
            .verify()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        if entries.iter().collect::<BTreeSet<_>>().len() != entries.len() {
            return Err(
                ErrorCode::DeserializationFailed.invalid_argument("asset IDs must be distinct")
            );
        }

        Ok((account, target, entries))
    }

    fn encode(output: Self::Output) -> tonic::Result<v2::GetAccountVaultWitnessesResponse> {
        Ok(output)
    }

    #[instrument(name = "get_account_vault_witnesses", err)]
    async fn handle(
        &self,
        (account, target, entries): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        miden_span_record!(
            block.number = target,
            account.id = account,
            asset.count = entries.len(),
            asset.ids = super::trace_sample(&entries),
        );

        let details = self
            .state
            .read(move |view| {
                super::get_account_witnesses::witness_headers(&view, account, target)?;
                view.snapshot()
                    .vault_witness(account, target, entries)
                    .map_err(GetAccountError::from)
            })
            .await
            .map_err(account_witness_error_to_status)?;
        let AccountVaultDetails::Partial { vault, .. } = details else {
            return Err(super::error_codes::internal_error("missing requested vault proof"));
        };
        Ok(v2::GetAccountVaultWitnessesResponse {
            block_num: target.as_u32(),
            vault: Some(vault.partial_smt().clone().into()),
        })
    }
}
