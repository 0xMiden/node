use miden_node_proto::generated::miden::node::v2;
use miden_node_proto::generated::primitives;
use miden_node_proto::generated::server::miden_node_v2_node_service;
use miden_node_tracing::instrument;
use miden_node_utils::limiter::QueryParamProcedureRootLimit;
use miden_protocol::Word;
use miden_protocol::block::code_tree::CodeTreeRoot;
use miden_protocol::code::ProcedureRoot;
use tonic::Status;

use super::{RpcService, check};

#[tonic::async_trait]
impl miden_node_v2_node_service::GetCodeWitnesses for RpcService {
    type Input = (CodeTreeRoot, Vec<ProcedureRoot>);
    type Output = Vec<primitives::SmtOpening>;

    fn decode(request: v2::GetCodeWitnessesRequest) -> tonic::Result<Self::Input> {
        check::<QueryParamProcedureRootLimit>(request.procedure_roots.len())?;
        let root = request
            .code_tree_root
            .ok_or_else(|| Status::invalid_argument("missing code tree root"))
            .and_then(|root| {
                Word::try_from(root).map_err(|err| Status::invalid_argument(err.to_string()))
            })?;
        let procedures = request
            .procedure_roots
            .into_iter()
            .map(|root| Word::try_from(root).map(ProcedureRoot::from_raw))
            .collect::<Result<_, _>>()
            .map_err(|err| Status::invalid_argument(err.to_string()))?;
        Ok((CodeTreeRoot::from_raw(root), procedures))
    }

    fn encode(openings: Self::Output) -> tonic::Result<v2::GetCodeWitnessesResponse> {
        Ok(v2::GetCodeWitnessesResponse { openings })
    }

    #[instrument(name = "get_code_witnesses")]
    async fn handle(
        &self,
        (root, procedures): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        self.state
            .code_witnesses(root, &procedures)
            .map(|witnesses| {
                witnesses.into_iter().map(|witness| witness.into_proof().into()).collect()
            })
            .map_err(|err| Status::not_found(err.to_string()))
    }
}
