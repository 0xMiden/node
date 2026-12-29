use std::collections::BTreeSet;
use std::convert::Infallible;
use std::future::{Ready, ready};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::BoxFuture;
use miden_node_proto::generated::miden::node::v2 as rpc;
use miden_node_proto::{DecodeMessage, Verify};
use miden_node_utils::limiter::{QueryParamLimiter, QueryParamVaultAssetLimit};
use miden_protocol::Word;
use miden_protocol::account::{
    Account,
    AccountHeader,
    AccountType,
    StorageMap,
    StorageMapKey,
    StorageSlotName,
};
use miden_protocol::asset::{
    Asset,
    AssetId,
    AssetVault,
    NonFungibleAsset,
    NonFungibleAssetDetails,
    PartialVault,
};
use miden_protocol::block::account_tree::AccountTree;
use miden_protocol::crypto::merkle::smt::PartialSmt;
use miden_protocol::testing::account_id::AccountIdBuilder;
use rpc::get_account_infos_response::AccountInfo;
use rpc::get_account_infos_response::account_info::Result as InfoResult;
use rpc::get_account_storage_witnesses_response::MapWitness;
use rpc::sync_account_response::Update;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::body::Body;
use tonic::codegen::http;
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic_prost::ProstCodec;
use tower::Service;

use super::{RpcClient, RpcError};
use crate::test_utils::{
    mock_account,
    mock_account_contents,
    mock_network_account_id,
    mock_v2_error,
};

/// Block at which every test reads.
const BLOCK: u32 = 7;

type Reply<T> = Ready<tonic::Result<tonic::Response<T>>>;

/// A defect the mock service injects into its responses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Fault {
    #[default]
    None,
    /// The response omits the last requested key.
    MissingKey,
    /// The response is for another block.
    WrongBlock,
    /// The response opens to another root, or lists the procedures of other code.
    WrongRoot,
    /// The response is for another account or storage slot.
    WrongTarget,
    /// The account has more entries than one response holds.
    TooLarge,
}

/// A mock node service that answers account reads from one account and one storage map.
#[derive(Clone)]
struct AccountRpc {
    account: Account,
    slot_name: StorageSlotName,
    map: StorageMap,
    vault_requests: Arc<Mutex<Vec<Vec<AssetId>>>>,
    fault: Fault,
}

impl AccountRpc {
    fn new(account: Account, fault: Fault) -> Self {
        let map = StorageMap::with_entries(
            (1u32..4).map(|i| (StorageMapKey::new(Word::from([i, 0, 0, 0])), Word::from([i; 4]))),
        )
        .unwrap();
        Self {
            account,
            slot_name: StorageSlotName::new("miden::test::map").unwrap(),
            map,
            vault_requests: Arc::default(),
            fault,
        }
    }

    fn block_num(&self) -> u32 {
        if self.fault == Fault::WrongBlock {
            BLOCK + 1
        } else {
            BLOCK
        }
    }
}

impl UnaryService<rpc::GetAccountInfosRequest> for AccountRpc {
    type Response = rpc::GetAccountInfosResponse;
    type Future = Reply<Self::Response>;

    fn call(&mut self, request: tonic::Request<rpc::GetAccountInfosRequest>) -> Self::Future {
        assert_eq!(request.get_ref().block_num, BLOCK);
        let mut header = AccountHeader::from(&self.account);
        if self.fault == Fault::WrongTarget {
            header = AccountHeader::new(
                other_account_id(),
                header.nonce(),
                header.vault_root(),
                header.storage_commitment(),
                header.code_commitment(),
            );
        }
        let account_id = header.id();
        let mut procedure_roots: Vec<_> =
            self.account.code().procedure_roots().map(Into::into).collect();
        if self.fault == Fault::WrongRoot {
            procedure_roots.pop();
        }
        let headers = rpc::AccountHeaders {
            account_header: Some(header.into()),
            storage_header: Some(self.account.storage().to_header().into()),
            procedure_roots,
        };
        ready(Ok(tonic::Response::new(rpc::GetAccountInfosResponse {
            block_num: self.block_num(),
            accounts: vec![AccountInfo {
                account_id: Some(account_id.into()),
                result: Some(InfoResult::Headers(headers)),
            }],
        })))
    }
}

impl UnaryService<rpc::GetAccountWitnessesRequest> for AccountRpc {
    type Response = rpc::GetAccountWitnessesResponse;
    type Future = Reply<Self::Response>;

    fn call(&mut self, request: tonic::Request<rpc::GetAccountWitnessesRequest>) -> Self::Future {
        assert_eq!(request.get_ref().block_num, BLOCK);
        let witness = account_tree(&self.account).open(self.account.id());
        let account_tree = PartialSmt::from_proofs([witness.into_proof()]).unwrap();
        ready(Ok(tonic::Response::new(rpc::GetAccountWitnessesResponse {
            block_num: self.block_num(),
            account_tree: Some(account_tree.into()),
        })))
    }
}

impl UnaryService<rpc::GetAccountVaultWitnessesRequest> for AccountRpc {
    type Response = rpc::GetAccountVaultWitnessesResponse;
    type Future = Reply<Self::Response>;

    fn call(
        &mut self,
        request: tonic::Request<rpc::GetAccountVaultWitnessesRequest>,
    ) -> Self::Future {
        assert_eq!(request.get_ref().block_num, BLOCK);
        let request = request.into_inner().decode_fields().unwrap();
        assert_eq!(request.account_id.verify().unwrap(), self.account.id());
        let mut asset_ids: Vec<AssetId> = request.asset_ids.verify().unwrap();
        assert!(asset_ids.len() <= QueryParamVaultAssetLimit::LIMIT);
        self.vault_requests.lock().unwrap().push(asset_ids.clone());

        if self.fault == Fault::MissingKey {
            asset_ids.pop();
        }
        let vault = if self.fault == Fault::WrongRoot {
            AssetVault::default()
        } else {
            self.account.vault().clone()
        };
        let partial = if asset_ids.is_empty() {
            PartialVault::new(vault.root())
        } else {
            PartialVault::with_witnesses(asset_ids.iter().map(|id| vault.open(*id))).unwrap()
        };
        ready(Ok(tonic::Response::new(rpc::GetAccountVaultWitnessesResponse {
            block_num: self.block_num(),
            vault: Some(partial.partial_smt().clone().into()),
        })))
    }
}

impl UnaryService<rpc::GetAccountStorageWitnessesRequest> for AccountRpc {
    type Response = rpc::GetAccountStorageWitnessesResponse;
    type Future = Reply<Self::Response>;

    fn call(
        &mut self,
        request: tonic::Request<rpc::GetAccountStorageWitnessesRequest>,
    ) -> Self::Future {
        assert_eq!(request.get_ref().block_num, BLOCK);
        let request = request.into_inner().decode_fields().unwrap();
        assert_eq!(request.account_id.verify().unwrap(), self.account.id());
        let [query] = <[_; 1]>::try_from(request.maps.into_inner()).unwrap();
        assert_eq!(query.slot_name, self.slot_name.as_str());

        let map = if self.fault == Fault::WrongRoot {
            StorageMap::new()
        } else {
            self.map.clone()
        };
        let proofs = query.keys.into_inner().into_iter().map(|key| {
            let witness = map.open(&StorageMapKey::new(key));
            witness.into()
        });
        let slot_name = if self.fault == Fault::WrongTarget {
            "miden::test::other".to_owned()
        } else {
            self.slot_name.to_string()
        };
        ready(Ok(tonic::Response::new(rpc::GetAccountStorageWitnessesResponse {
            block_num: self.block_num(),
            maps: vec![MapWitness {
                slot_name,
                map: Some(PartialSmt::from_proofs(proofs).unwrap().into()),
            }],
        })))
    }
}

impl UnaryService<rpc::SyncAccountRequest> for AccountRpc {
    type Response = rpc::SyncAccountResponse;
    type Future = Reply<Self::Response>;

    fn call(&mut self, request: tonic::Request<rpc::SyncAccountRequest>) -> Self::Future {
        let range = request.get_ref().range.unwrap();
        assert_eq!((range.from_block_exclusive, range.to_block_inclusive), (None, BLOCK));
        if self.fault == Fault::TooLarge {
            return ready(Err(mock_v2_error(
                tonic::Code::ResourceExhausted,
                rpc::ErrorReason::AccountTooLarge,
            )));
        }
        let contents = mock_account_contents(&self.account).try_into().unwrap();
        ready(Ok(tonic::Response::new(rpc::SyncAccountResponse {
            block_num: self.block_num(),
            update: Some(Update::Snapshot(contents)),
        })))
    }
}

impl NamedService for AccountRpc {
    const NAME: &'static str = "miden.node.v2.NodeService";
}

impl Service<http::Request<Body>> for AccountRpc {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let service = self.clone();
        Box::pin(async move {
            let response = match request.uri().path() {
                "/miden.node.v2.NodeService/GetAccountInfos" => {
                    let mut grpc = Grpc::new(ProstCodec::<
                        rpc::GetAccountInfosResponse,
                        rpc::GetAccountInfosRequest,
                    >::default());
                    grpc.unary(service, request).await
                },
                "/miden.node.v2.NodeService/GetAccountWitnesses" => {
                    let mut grpc = Grpc::new(ProstCodec::<
                        rpc::GetAccountWitnessesResponse,
                        rpc::GetAccountWitnessesRequest,
                    >::default());
                    grpc.unary(service, request).await
                },
                "/miden.node.v2.NodeService/GetAccountVaultWitnesses" => {
                    let mut grpc = Grpc::new(ProstCodec::<
                        rpc::GetAccountVaultWitnessesResponse,
                        rpc::GetAccountVaultWitnessesRequest,
                    >::default());
                    grpc.unary(service, request).await
                },
                "/miden.node.v2.NodeService/GetAccountStorageWitnesses" => {
                    let mut grpc = Grpc::new(ProstCodec::<
                        rpc::GetAccountStorageWitnessesResponse,
                        rpc::GetAccountStorageWitnessesRequest,
                    >::default());
                    grpc.unary(service, request).await
                },
                "/miden.node.v2.NodeService/SyncAccount" => {
                    let mut grpc = Grpc::new(ProstCodec::<
                        rpc::SyncAccountResponse,
                        rpc::SyncAccountRequest,
                    >::default());
                    grpc.unary(service, request).await
                },
                path => panic!("unexpected request to {path}"),
            };
            Ok(response)
        })
    }
}

struct TestServer {
    client: RpcClient,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(service: AccountRpc) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let client = RpcClient::new(
            format!("http://{address}").parse().unwrap(),
            Word::default(),
            vec![],
            Duration::from_secs(10),
            Duration::from_millis(10),
            Duration::from_millis(100),
            miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
        )
        .unwrap();
        Self { client, task }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Asserts that the client rejected the content of a response, rather than failing the request.
fn assert_rejected<T: std::fmt::Debug>(result: &Result<T, RpcError>) {
    assert!(
        matches!(result, Err(RpcError::InvalidResponse(_) | RpcError::Conversion(_))),
        "expected a rejected response, got {result:?}"
    );
}

fn other_account_id() -> miden_protocol::account::AccountId {
    AccountIdBuilder::new()
        .account_type(AccountType::Public)
        .build_with_seed([99; 32])
}

fn account_tree(account: &Account) -> AccountTree {
    AccountTree::with_entries([(account.id(), account.to_commitment())]).unwrap()
}

/// Returns an account with `num_assets` assets, and the IDs of up to one batch of its assets plus
/// one absent asset.
fn account_with_vault(num_assets: usize) -> (Account, Vec<AssetId>) {
    let faucet = AccountIdBuilder::new()
        .account_type(AccountType::Public)
        .build_with_seed([7; 32]);
    let assets = (0..num_assets)
        .map(|i| {
            Asset::from(NonFungibleAsset::new(&NonFungibleAssetDetails::new(
                faucet,
                (i as u64).to_le_bytes().to_vec(),
            )))
        })
        .collect::<Vec<_>>();
    let account = mock_account(mock_network_account_id());
    let account = Account::new(
        account.id(),
        AssetVault::new(&assets).unwrap(),
        account.storage().clone(),
        account.code().clone(),
        account.nonce(),
        None,
    )
    .unwrap();
    let absent = NonFungibleAsset::new(&NonFungibleAssetDetails::new(faucet, vec![255]));
    let mut ids = assets
        .iter()
        .take(QueryParamVaultAssetLimit::LIMIT)
        .map(Asset::id)
        .collect::<Vec<_>>();
    ids.push(Asset::from(absent).id());
    (account, ids)
}

// ACCOUNT HEADERS AND WITNESS
// ================================================================================================

#[tokio::test]
async fn account_headers_and_witness_describe_the_account() {
    let (account, _) = account_with_vault(3);
    let server = TestServer::start(AccountRpc::new(account.clone(), Fault::None)).await;

    let headers = server
        .client
        .get_account_headers(account.id(), BLOCK.into())
        .await
        .unwrap()
        .expect("the account exists");
    let witness = server.client.get_account_witness(account.id(), BLOCK.into()).await.unwrap();

    assert_eq!(headers.account_header, AccountHeader::from(&account));
    assert_eq!(headers.storage_header, account.storage().to_header());
    assert_eq!(headers.code, account.code().to_minimal());
    assert_eq!(witness, account_tree(&account).open(account.id()));
}

#[rstest::rstest]
#[case::wrong_block(Fault::WrongBlock)]
#[case::wrong_code(Fault::WrongRoot)]
#[case::wrong_account(Fault::WrongTarget)]
#[tokio::test]
async fn account_headers_reject_mismatched_responses(#[case] fault: Fault) {
    let (account, _) = account_with_vault(3);
    let server = TestServer::start(AccountRpc::new(account.clone(), fault)).await;

    let result = server.client.get_account_headers(account.id(), BLOCK.into()).await;

    assert_rejected(&result);
}

#[tokio::test]
async fn account_witness_rejects_a_response_for_another_block() {
    let (account, _) = account_with_vault(3);
    let server = TestServer::start(AccountRpc::new(account.clone(), Fault::WrongBlock)).await;

    let result = server.client.get_account_witness(account.id(), BLOCK.into()).await;

    assert_rejected(&result);
}

// ACCOUNT CONTENTS
// ================================================================================================

#[rstest::rstest]
#[case::small_account(Fault::None, true)]
#[case::too_large_account(Fault::TooLarge, false)]
#[tokio::test]
async fn account_contents_are_read_unless_the_account_is_too_large(
    #[case] fault: Fault,
    #[case] returned: bool,
) {
    let (account, _) = account_with_vault(3);
    let server = TestServer::start(AccountRpc::new(account.clone(), fault)).await;

    let contents = server.client.get_account_contents(account.id(), BLOCK.into()).await.unwrap();

    assert_eq!(contents, returned.then(|| mock_account_contents(&account)));
}

#[tokio::test]
async fn account_contents_reject_a_response_for_another_block() {
    let (account, _) = account_with_vault(3);
    let server = TestServer::start(AccountRpc::new(account.clone(), Fault::WrongBlock)).await;

    let result = server.client.get_account_contents(account.id(), BLOCK.into()).await;

    assert_rejected(&result);
}

// VAULT WITNESSES
// ================================================================================================

#[tokio::test]
async fn vault_witnesses_are_fetched_in_bounded_batches() {
    let (account, ids) = account_with_vault(QueryParamVaultAssetLimit::LIMIT + 1);
    let requested = ids.into_iter().collect::<BTreeSet<_>>();
    let service = AccountRpc::new(account.clone(), Fault::None);
    let requests = Arc::clone(&service.vault_requests);
    let server = TestServer::start(service).await;

    let witnesses = server
        .client
        .get_vault_asset_witnesses(
            account.id(),
            account.vault().root(),
            requested.clone(),
            BLOCK.into(),
        )
        .await
        .unwrap();

    assert_eq!(
        witnesses,
        requested.iter().map(|id| account.vault().open(*id)).collect::<Vec<_>>()
    );
    assert_eq!(requests.lock().unwrap().len(), 2);
    assert_eq!(
        requests.lock().unwrap().iter().flatten().copied().collect::<BTreeSet<_>>(),
        requested
    );

    let empty = server
        .client
        .get_vault_asset_witnesses(
            account.id(),
            account.vault().root(),
            BTreeSet::new(),
            BLOCK.into(),
        )
        .await
        .unwrap();
    assert_eq!(empty, []);
    assert_eq!(requests.lock().unwrap().len(), 2);
}

#[rstest::rstest]
#[case::missing_asset(Fault::MissingKey)]
#[case::wrong_block(Fault::WrongBlock)]
#[case::wrong_root(Fault::WrongRoot)]
#[tokio::test]
async fn vault_witnesses_reject_incomplete_or_mismatched_responses(#[case] fault: Fault) {
    let (account, ids) = account_with_vault(10);
    let server = TestServer::start(AccountRpc::new(account.clone(), fault)).await;

    let result = server
        .client
        .get_vault_asset_witnesses(
            account.id(),
            account.vault().root(),
            BTreeSet::from([ids[0], ids[1]]),
            BLOCK.into(),
        )
        .await;

    assert_rejected(&result);
}

// STORAGE MAP WITNESSES
// ================================================================================================

#[rstest::rstest]
#[case::present_key(StorageMapKey::new(Word::from([2u32, 0, 0, 0])))]
#[case::absent_key(StorageMapKey::new(Word::from([9u32, 0, 0, 0])))]
#[tokio::test]
async fn storage_map_witness_opens_the_requested_key(#[case] key: StorageMapKey) {
    let (account, _) = account_with_vault(0);
    let service = AccountRpc::new(account.clone(), Fault::None);
    let (slot_name, map) = (service.slot_name.clone(), service.map.clone());
    let server = TestServer::start(service).await;

    let witness = server
        .client
        .get_storage_map_witness(account.id(), slot_name, map.root(), key, BLOCK.into())
        .await
        .unwrap();

    assert_eq!(witness, map.open(&key));
}

#[rstest::rstest]
#[case::wrong_block(Fault::WrongBlock)]
#[case::wrong_root(Fault::WrongRoot)]
#[case::wrong_slot(Fault::WrongTarget)]
#[tokio::test]
async fn storage_map_witness_rejects_mismatched_responses(#[case] fault: Fault) {
    let (account, _) = account_with_vault(0);
    let service = AccountRpc::new(account.clone(), fault);
    let (slot_name, map) = (service.slot_name.clone(), service.map.clone());
    let server = TestServer::start(service).await;

    let result = server
        .client
        .get_storage_map_witness(
            account.id(),
            slot_name,
            map.root(),
            StorageMapKey::new(Word::from([1u32, 0, 0, 0])),
            BLOCK.into(),
        )
        .await;

    assert_rejected(&result);
}
