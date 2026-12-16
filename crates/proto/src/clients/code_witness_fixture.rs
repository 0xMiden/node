use std::convert::Infallible;
use std::future::{Ready, ready};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use miden_protocol::Word;
use miden_protocol::block::code_tree::CodeTree;
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::merkle::smt::PartialSmt;
use tonic::body::Body;
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic_prost::ProstCodec;
use tower::Service;

use crate::generated::miden::node::v2::{GetCodeWitnessesRequest, GetCodeWitnessesResponse};

/// Serves code witnesses for a test chain at a fixed block.
#[derive(Clone)]
pub struct CodeWitnessFixture(pub Arc<CodeTree>);

impl NamedService for CodeWitnessFixture {
    const NAME: &'static str = "miden.node.v2.NodeService";
}

impl Service<http::Request<Body>> for CodeWitnessFixture {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        assert_eq!(request.uri().path(), "/miden.node.v2.NodeService/GetCodeWitnesses");
        let service = self.clone();
        Box::pin(async move { Ok(Grpc::new(ProstCodec::default()).unary(service, request).await) })
    }
}

impl UnaryService<GetCodeWitnessesRequest> for CodeWitnessFixture {
    type Response = GetCodeWitnessesResponse;
    type Future = Ready<tonic::Result<tonic::Response<Self::Response>>>;

    fn call(&mut self, request: tonic::Request<GetCodeWitnessesRequest>) -> Self::Future {
        let request = request.into_inner();
        assert_eq!(request.code_tree_root, Some(self.0.root().as_word().into()));
        let mut tree = PartialSmt::new(self.0.root().as_word());
        for root in request.procedure_roots {
            let root = ProcedureRoot::from_raw(Word::try_from(root).unwrap());
            tree.add_proof(self.0.open(&root).into_proof()).unwrap();
        }
        ready(Ok(tonic::Response::new(GetCodeWitnessesResponse {
            partial_smt: Some(tree.into()),
        })))
    }
}
