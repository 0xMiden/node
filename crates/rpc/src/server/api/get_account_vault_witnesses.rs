use std::collections::BTreeSet;

use miden_node_proto::domain::account::AccountVaultDetails;
use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamVaultAssetLimit;
use miden_protocol::account::AccountId;
use miden_protocol::asset::AssetId;
use miden_protocol::block::BlockNumber;
use proto::miden::node::v2;

use super::get_account::GetAccountError;
use super::{RpcService, SyncError};

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::GetAccountVaultWitnesses for RpcService {
    type Error = SyncError;
    type Input = (AccountId, BlockNumber, Vec<AssetId>);
    type Output = v2::GetAccountVaultWitnessesResponse;

    fn decode(request: v2::GetAccountVaultWitnessesRequest) -> Result<Self::Input, Self::Error> {
        let target = request.block_num.into();
        super::check_limit::<QueryParamVaultAssetLimit>("asset_ids", request.asset_ids.len())?;
        let request = request.decode_fields().map_err(|_| SyncError::InvalidRequest("request"))?;
        let account = request
            .account_id
            .verify()
            .map_err(|_| SyncError::InvalidRequest("account_id"))?;
        if !account.is_public() {
            return Err(SyncError::AccountNotPublic(account));
        }
        let entries =
            request.asset_ids.verify().map_err(|_| SyncError::InvalidRequest("asset_ids"))?;
        if entries.iter().collect::<BTreeSet<_>>().len() != entries.len() {
            return Err(SyncError::InvalidRequest("asset_ids"));
        }

        Ok((account, target, entries))
    }

    fn encode(output: Self::Output) -> Result<v2::GetAccountVaultWitnessesResponse, Self::Error> {
        Ok(output)
    }

    #[instrument(name = "get_account_vault_witnesses", err)]
    async fn handle(
        &self,
        (account, target, entries): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::Output, Self::Error> {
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
            .await?;
        let AccountVaultDetails::Partial { vault, .. } = details else {
            return Err(SyncError::MissingVaultProof);
        };
        Ok(v2::GetAccountVaultWitnessesResponse {
            block_num: target.as_u32(),
            vault: Some(vault.partial_smt().clone().into()),
        })
    }
}
