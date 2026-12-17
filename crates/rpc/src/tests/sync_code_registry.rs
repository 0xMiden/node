use miden_node_code_registry::CodeRegistry;
use miden_node_proto::DecodeMessageExt;
use miden_protocol::block::code_tree::CodeTree;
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

async fn sync(client: &mut RpcV2Client, from: Option<u32>, target: u32) -> BlockCodePatch {
    let response = client.sync_code_registry(request(from, target)).await.unwrap().into_inner();
    response.code_patch.unwrap().decode_and_verify().unwrap()
}

fn patch(body: &str) -> BlockCodePatch {
    let source = format!("pub proc entry {body} end");
    let package = assemble_test_package("rpc-code-registry", "test::registry", &source);
    BlockCodePatch::new(package.mast_forest().clone()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_code_registry_merges_dependent_patches_across_sparse_blocks() {
    let (mut client, _, mut store, _guard) = start_rpc_v2().await;
    let genesis = store.block_header(None).await;
    let config = store.protocol_config(genesis.protocol_config_commitment()).await.unwrap();
    let initial = sync(&mut client, None, 0).await;
    let mut registry = Arc::new(CodeRegistry::default());
    registry
        .apply_patch(BlockNumber::GENESIS, &initial, genesis.code_tree_root())
        .unwrap();

    let first = patch("push.123456 drop");
    let dependency = first.created_procedures().into_iter().next().unwrap();
    let second = patch(&format!("call.{dependency}"));
    let mut tree = CodeTree::with_entries(initial.created_procedures()).unwrap();
    for update in [Some(&first), None, Some(&second)] {
        let block = next_block_with_protocol_config(&store, &config).await;
        let mut wire = proto::blockchain::SignedBlock::from(block);
        if let Some(update) = update {
            for root in update.created_procedures() {
                tree.insert(root).unwrap();
            }
            wire.header.as_mut().unwrap().code_tree_root = Some(tree.root().as_word().into());
            wire.body.as_mut().unwrap().code_patch = Some(update.into());
        }
        let block = wire.decode_and_build_unchecked().unwrap();
        store.writer.apply_block(block, None).await.unwrap();
    }

    assert_eq!(sync(&mut client, Some(0), 1).await, first);
    assert!(sync(&mut client, Some(1), 2).await.is_empty());
    assert!(sync(&mut client, Some(3), 3).await.is_empty());
    assert_eq!(sync(&mut client, Some(1), 3).await, second);

    let delta = sync(&mut client, Some(0), 3).await;
    assert!(delta.dependencies().is_empty());
    let target = store.block_header(None).await;
    registry
        .apply_patch(target.block_num(), &delta, target.code_tree_root())
        .unwrap();
    assert_eq!(registry.root(), target.code_tree_root());

    let bootstrap = sync(&mut client, None, 3).await;
    let mut fresh = Arc::new(CodeRegistry::default());
    fresh
        .apply_patch(target.block_num(), &bootstrap, target.code_tree_root())
        .unwrap();
    assert_eq!(fresh.root(), registry.root());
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
    let registry = sync(&mut client, None, 0).await;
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
