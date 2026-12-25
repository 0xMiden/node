use std::fmt::Write as _;

use futures::{Stream, TryStreamExt};
use miden_node_code_registry::CodeRegistry;
use miden_node_proto::DecodeMessageExt;
use miden_node_proto::prost::Message;
use miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE;
use miden_protocol::block::code_tree::{CodeTree, CodeTreeRoot};
use miden_protocol::testing::assembler::assemble_test_package;

use super::*;

fn request(from: Option<u32>, target: u32) -> v2::SyncCodeRegistryRequest {
    v2::SyncCodeRegistryRequest {
        range: Some(v2::SyncRange {
            from_block_exclusive: from,
            to_block_inclusive: target,
        }),
    }
}

async fn sync(
    client: &mut RpcV2Client,
    from: Option<u32>,
    target: u32,
) -> tonic::Streaming<v2::SyncCodeRegistryResponse> {
    client.sync_code_registry(request(from, target)).await.unwrap().into_inner()
}

async fn apply_stream(
    mut stream: impl Stream<Item = Result<v2::SyncCodeRegistryResponse, tonic::Status>> + Unpin,
    verified: &mut Arc<CodeRegistry>,
    target_root: CodeTreeRoot,
) -> anyhow::Result<(Vec<u32>, usize)> {
    let mut staged = Arc::clone(verified);
    let mut blocks = Vec::new();
    let mut total_size = 0;
    while let Some(item) = stream.try_next().await? {
        total_size += item.encoded_len();
        let patch = item.code_patch.unwrap().decode_and_verify()?;
        let root = CodeTreeRoot::from_raw(item.code_tree_root.unwrap().decode_fields()?);
        staged.apply_patch(item.block_num.into(), &patch, root)?;
        blocks.push(item.block_num);
    }
    anyhow::ensure!(staged.root() == target_root, "authenticated target root mismatch");
    *verified = staged;
    Ok((blocks, total_size))
}

async fn genesis_patch(client: &mut RpcV2Client) -> BlockCodePatch {
    sync(client, None, 0)
        .await
        .message()
        .await
        .unwrap()
        .unwrap()
        .code_patch
        .unwrap()
        .decode_and_verify()
        .unwrap()
}

fn patch(body: &str) -> BlockCodePatch {
    let source = format!("pub proc entry {body} end");
    let package = assemble_test_package("rpc-code-registry", "test::registry", &source);
    BlockCodePatch::new(package.mast_forest().clone()).unwrap()
}

async fn append_block(
    store: &mut TestStore,
    tree: &mut CodeTree,
    update: Option<&BlockCodePatch>,
) -> BlockHeader {
    let previous = store.block_header(None).await;
    let config = store.protocol_config(previous.protocol_config_commitment()).await.unwrap();
    let block = next_block_with_protocol_config(store, &config).await;
    let mut wire = proto::blockchain::SignedBlock::from(block);
    if let Some(update) = update {
        for root in update.created_procedures() {
            tree.insert(root).unwrap();
        }
        wire.header.as_mut().unwrap().code_tree_root = Some(tree.root().as_word().into());
        wire.body.as_mut().unwrap().code_patch = Some(update.into());
    }
    let block = wire.decode_and_build_unchecked().unwrap();
    let header = block.header().clone();
    store.writer.apply_block(block, None).await.unwrap();
    header
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_code_registry_streams_dependent_patches_across_sparse_blocks() {
    let (mut client, _, mut store, _guard) = start_rpc_v2().await;
    let genesis = store.block_header(None).await;
    let mut registry = Arc::new(CodeRegistry::default());
    let (blocks, _) =
        apply_stream(sync(&mut client, None, 0).await, &mut registry, genesis.code_tree_root())
            .await
            .unwrap();
    assert_eq!(blocks, [0]);

    let first = patch("push.123456 drop");
    let dependency = first.created_procedures().into_iter().next().unwrap();
    let second = patch(&format!("call.{dependency}"));
    let initial = genesis_patch(&mut client).await;
    let mut tree = CodeTree::with_entries(initial.created_procedures()).unwrap();
    let first_header = append_block(&mut store, &mut tree, Some(&first)).await;
    append_block(&mut store, &mut tree, None).await;
    let target = append_block(&mut store, &mut tree, Some(&second)).await;

    let mut prefix = Arc::clone(&registry);
    let (blocks, _) = apply_stream(
        sync(&mut client, Some(0), 1).await,
        &mut prefix,
        first_header.code_tree_root(),
    )
    .await
    .unwrap();
    assert_eq!(blocks, [1]);
    assert!(sync(&mut client, Some(1), 2).await.message().await.unwrap().is_none());
    assert!(sync(&mut client, Some(3), 3).await.message().await.unwrap().is_none());

    let (blocks, _) =
        apply_stream(sync(&mut client, Some(0), 3).await, &mut registry, target.code_tree_root())
            .await
            .unwrap();
    assert_eq!(blocks, [1, 3]);

    let mut fresh = Arc::new(CodeRegistry::default());
    let (blocks, _) =
        apply_stream(sync(&mut client, None, 3).await, &mut fresh, target.code_tree_root())
            .await
            .unwrap();
    assert_eq!(blocks, [0, 1, 3]);
    assert_eq!(fresh.root(), registry.root());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_code_registry_exceeds_the_unary_message_budget() {
    let (mut client, _, mut store, _guard) = start_rpc_v2().await;
    let initial = genesis_patch(&mut client).await;
    let mut tree = CodeTree::with_entries(initial.created_procedures()).unwrap();
    let mut patches = Vec::new();
    for block in 0..4 {
        let mut source = String::new();
        for proc in 0..300 {
            let value = (1_u64 << 61) + block * 300 + proc;
            writeln!(source, "pub proc p{proc} repeat.512 push.{value} add end end").unwrap();
        }
        let package = assemble_test_package("rpc-code-registry", "test::registry", &source);
        let patch = BlockCodePatch::new(package.mast_forest().clone()).unwrap();
        append_block(&mut store, &mut tree, Some(&patch)).await;
        patches.push(patch);
    }
    let merged = miden_node_code_registry::merge_code_forests(
        patches.iter().map(|patch| patch.mast().as_ref()),
    );
    assert!(
        matches!(merged, Err(miden_protocol::errors::CodePatchError::SizeLimitExceeded { .. })),
        "unexpected merge result: {merged:?}"
    );
    let target = store.block_header(None).await;
    let mut registry = Arc::new(CodeRegistry::default());
    let (blocks, bytes) =
        apply_stream(sync(&mut client, None, 4).await, &mut registry, target.code_tree_root())
            .await
            .unwrap();
    assert_eq!(blocks, [0, 1, 2, 3, 4]);
    assert!(bytes > DEFAULT_MAX_DECODING_MESSAGE_SIZE, "stream encoded to {bytes} bytes");
}

#[tokio::test]
async fn sync_code_registry_validates_the_range_even_for_an_empty_delta() {
    let (mut client, _, _store, _guard) = start_rpc_v2().await;
    for (request, code, reason) in [
        (
            v2::SyncCodeRegistryRequest { range: None },
            tonic::Code::InvalidArgument,
            "INVALID_REQUEST",
        ),
        (request(Some(1), 0), tonic::Code::InvalidArgument, "INVALID_RANGE"),
        (request(Some(1), 1), tonic::Code::OutOfRange, "FUTURE_TARGET"),
    ] {
        let error = client.sync_code_registry(request).await.unwrap_err();
        assert_eq!(error.code(), code);
        error_info(&error, reason);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_account_infos_reconstructs_code_from_synced_registry() {
    use miden_protocol::account::{AccountCode, AccountHeader, AccountProcedureRoot};
    use v2::get_account_infos_response::account_info::Result as Info;

    let (mut client, _, store, _guard) = start_rpc_v2().await;
    let registry = genesis_patch(&mut client).await;
    let mut response = client
        .get_account_infos(v2::GetAccountInfosRequest {
            block_num: 0,
            accounts: vec![v2::get_account_infos_request::AccountQuery {
                account_id: Some(store.fee_asset_id().await.faucet_id().into()),
                known_commitment: None,
            }],
        })
        .await
        .unwrap()
        .into_inner();
    let Some(Info::Headers(headers)) = response.accounts.pop().unwrap().result else {
        panic!("expected genesis faucet headers");
    };
    let header: AccountHeader = headers.account_header.unwrap().decode_and_verify().unwrap();
    let roots = headers
        .procedure_roots
        .into_iter()
        .map(|root| AccountProcedureRoot::from_raw(root.decode_fields().unwrap()))
        .collect();
    let code = AccountCode::from_parts(registry.mast().clone(), roots).unwrap();
    assert_eq!(code.commitment(), header.code_commitment());
}
