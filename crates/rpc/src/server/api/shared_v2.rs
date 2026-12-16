//! v2 entry points for methods with shared admission, validation, and backend behavior.
use miden_node_proto::generated::miden::node::v2;
use miden_node_proto::generated::server::{
    miden_node_v1_node_service as legacy,
    miden_node_v2_node_service as current,
};
use miden_node_tracing::instrument;

use super::RpcService;
use super::v2_error::Version;

macro_rules! unary {
    ($name:ident, $request:ident, $response:ident, $span:literal, $input:ident, $decode:expr, $handle:expr $(, $($fields:tt)+)?) => {
        #[tonic::async_trait]
        impl current::$name for RpcService {
            type Input = <Self as legacy::$name>::Input;
            type Output = <Self as legacy::$name>::Output;

            fn decode(request: v2::$request) -> tonic::Result<Self::Input> {
                ($decode)(request.into())
            }
            fn encode(output: Self::Output) -> tonic::Result<v2::$response> {
                <Self as legacy::$name>::encode(output).map(Into::into)
            }
            #[instrument(name = $span $(, fields($($fields)+))?)]
            async fn handle(
                &self,
                $input: Self::Input,
                metadata: &tonic::metadata::MetadataMap,
                extensions: &tonic::codegen::http::Extensions,
            ) -> tonic::Result<Self::Output> {
                ($handle)(self, $input, metadata, extensions).await
            }
        }
    };
}
unary!(
    Status,
    StatusRequest,
    StatusResponse,
    "status_v2",
    input,
    <RpcService as legacy::Status>::decode,
    <RpcService as legacy::Status>::handle
);
unary!(
    GetNetworkNoteStatus,
    GetNetworkNoteStatusRequest,
    GetNetworkNoteStatusResponse,
    "get_network_note_status_v2",
    input,
    |request| RpcService::decode_get_network_note_status(request, Version::V2),
    async |service: &RpcService, input, metadata, _| service
        .handle_get_network_note_status(input, metadata, Version::V2)
        .await,
    note.id = input
);
unary!(
    GetBlockByNumber,
    GetBlockByNumberRequest,
    GetBlockByNumberResponse,
    "get_block_by_number_v2",
    input,
    <RpcService as legacy::GetBlockByNumber>::decode,
    async |service: &RpcService, input, metadata, _| service
        .handle_get_block_by_number(input, metadata, Version::V2)
        .await,
    block.number = input.block_num,
    request.include_proof = input.include_proof
);
unary!(
    GetBlockHeaderByNumber,
    GetBlockHeaderByNumberRequest,
    GetBlockHeaderByNumberResponse,
    "get_block_header_by_number_v2",
    input,
    <RpcService as legacy::GetBlockHeaderByNumber>::decode,
    async |service: &RpcService, input, metadata, _| service
        .handle_get_block_header_by_number(input, metadata, Version::V2)
        .await,
    block.number = input.block_num,
    request.include_mmr_proof = input.include_mmr_proof,
    request.include_protocol_config = input.include_protocol_config
);
unary!(
    GetNotesById,
    GetNotesByIdRequest,
    GetNotesByIdResponse,
    "get_notes_by_id_v2",
    input,
    |request| RpcService::decode_get_notes_by_id(request, Version::V2),
    async |service: &RpcService, input, metadata, _| service
        .handle_get_notes_by_id(input, metadata, Version::V2)
        .await,
    note.count = input.note_ids.as_slice().len()
);
unary!(
    GetNoteScriptByRoot,
    GetNoteScriptByRootRequest,
    GetNoteScriptByRootResponse,
    "get_note_script_by_root_v2",
    input,
    |request| RpcService::decode_get_note_script_by_root(request, Version::V2),
    async |service: &RpcService, input, metadata, _| service
        .handle_get_note_script_by_root(input, metadata, Version::V2)
        .await,
    script.root = input
);
unary!(
    GetTransactionEncryptionKey,
    GetTransactionEncryptionKeyRequest,
    GetTransactionEncryptionKeyResponse,
    "get_transaction_encryption_key_v2",
    input,
    <RpcService as legacy::GetTransactionEncryptionKey>::decode,
    async |service: &RpcService, input, metadata, _| service
        .handle_get_transaction_encryption_key(input, metadata, Version::V2)
        .await
);
unary!(
    SubmitProvenTx,
    SubmitProvenTxRequest,
    SubmitProvenTxResponse,
    "submit_proven_tx_v2",
    input,
    |request| RpcService::decode_submit_proven_tx(request, Version::V2),
    async |service: &RpcService, input, metadata, _| service
        .handle_submit_proven_tx(input, metadata, Version::V2)
        .await,
    transaction.id = input.transaction.id()
);
unary!(
    SubmitProvenTxBatch,
    SubmitProvenTxBatchRequest,
    SubmitProvenTxBatchResponse,
    "submit_proven_tx_batch_v2",
    input,
    |request| RpcService::decode_submit_proven_tx_batch(request, Version::V2),
    async |service: &RpcService, input, metadata, _| service
        .handle_submit_proven_tx_batch(input, metadata, Version::V2)
        .await,
    batch.size = input.sealed_transaction_inputs.len()
);

macro_rules! stream {
    ($name:ident, $request:ident, $response:ident, $span:literal, $input:ident, $encode:expr, $handle:expr $(, $($fields:tt)+)?) => {
        #[tonic::async_trait]
        impl current::$name for RpcService {
            type Input = <Self as legacy::$name>::Input;
            type Item = <Self as legacy::$name>::Item;
            type ItemStream = <Self as legacy::$name>::ItemStream;

            fn decode(request: v2::$request) -> tonic::Result<Self::Input> {
                <Self as legacy::$name>::decode(request.into())
            }
            fn encode(output: Self::Item) -> tonic::Result<v2::$response> {
                ($encode)(output).map(Into::into)
            }
            #[instrument(name = $span $(, fields($($fields)+))?)]
            async fn handle(
                &self,
                $input: Self::Input,
                metadata: &tonic::metadata::MetadataMap,
                extensions: &tonic::codegen::http::Extensions,
            ) -> tonic::Result<Self::ItemStream> {
                ($handle)(self, $input, metadata, extensions).await
            }
        }
    };
}
stream!(
    BlockSubscription,
    BlockSubscriptionRequest,
    BlockSubscriptionResponse,
    "block_subscription_v2",
    input,
    <RpcService as legacy::BlockSubscription>::encode,
    |service: &RpcService, input, _, _| std::future::ready(
        service.subscribe_blocks(input, Version::V2)
    ),
    block.from = input
);
stream!(
    ProofSubscription,
    ProofSubscriptionRequest,
    ProofSubscriptionResponse,
    "proof_subscription_v2",
    input,
    |item| RpcService::encode_subscription_proof(&item, Version::V2),
    |service: &RpcService, input, _, _| std::future::ready(
        service.subscribe_proofs(input, Version::V2)
    ),
    block.from = input
);
