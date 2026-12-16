use anyhow::{Context, Result, ensure};
use miden_node_utils::limiter::{QueryParamLimiter, QueryParamProcedureRootLimit};
use miden_protocol::block::code_tree::{CodeTreeRoot, CodeWitness, PartialCodeTree};
use miden_protocol::code::ProcedureRoot;

use super::{RpcClient, RpcV2Client};
use crate::DecodeMessageExt;
use crate::generated::miden::node::v2::GetCodeWitnessesRequest;

impl RpcClient {
    /// Fetches code openings in request order and verifies them against the reference block's root.
    pub async fn fetch_code_witnesses(
        &self,
        root: CodeTreeRoot,
        procedures: &[ProcedureRoot],
    ) -> Result<Vec<CodeWitness>> {
        let mut client = RpcV2Client(self.0.clone());
        let mut witnesses = Vec::with_capacity(procedures.len());
        for chunk in procedures.chunks(QueryParamProcedureRootLimit::LIMIT) {
            let response = client
                .get_code_witnesses(GetCodeWitnessesRequest {
                    code_tree_root: Some(root.as_word().into()),
                    procedure_roots: chunk.iter().map(|root| root.as_word().into()).collect(),
                })
                .await?
                .into_inner();
            let smt = response.partial_smt.context("missing code tree")?.decode_and_verify()?;
            let tree = PartialCodeTree::from_partial_smt(smt)?;
            ensure!(tree.root() == root, "code witnesses do not match the requested root");
            for procedure in chunk {
                witnesses.push(tree.open(procedure)?);
            }
        }
        Ok(witnesses)
    }
}
