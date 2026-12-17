use std::convert::Infallible;
use std::future::{Ready, ready};
use std::sync::Mutex as StdMutex;
use std::task::{Context as TaskContext, Poll};

use futures::future::BoxFuture;
use miden_node_proto::domain::account::AccountVaultDetails;
use miden_node_proto::generated::miden::node::v1 as rpc;
use miden_node_proto::generated::miden::node::v1::{
    GetNotesByIdRequest,
    SyncNotesRequest,
    SyncNullifiersRequest,
};
use miden_node_proto::generated::{note, transaction};
use miden_node_proto::prost::Message;
use miden_protocol::account::Account;
use miden_protocol::asset::{AssetId, FungibleAsset};
use miden_protocol::block::account_tree::AccountWitness;
use miden_protocol::block::code_tree::CodeTree;
use miden_protocol::note::{Note, NoteType, Nullifier};
use miden_standards::note::P2idNote;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tonic::body::Body;
use tonic::codegen::http;
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic_prost::ProstCodec;
use tower::Service;

use super::*;

// RPC FIXTURE
// ================================================================================================

pub(crate) struct TestChain {
    genesis_response: Option<rpc::GetBlockHeaderByNumberResponse>,
    status_version_bytes: usize,
    pub tip: u32,
    pub code_tree: CodeTree,
    pub account: Option<(Account, AccountWitness)>,
    pub chain_mmr: Option<rpc::SyncChainMmrResponse>,
    pub notes: Vec<(u32, Note)>,
    pub transactions: Vec<(u32, AccountId, TransactionId)>,
    pub spent: Vec<(u32, Nullifier)>,
    pub unavailable: Option<&'static str>,
    pub unavailable_for: Option<(&'static str, usize)>,
    pub traceparents: Vec<String>,
    pub(crate) invalid_checked: Option<u32>,
}

impl TestChain {
    pub(crate) fn new(tip: u32) -> Self {
        Self {
            genesis_response: None,
            status_version_bytes: 0,
            tip,
            code_tree: CodeTree::default(),
            account: None,
            chain_mmr: None,
            notes: vec![],
            transactions: vec![],
            spent: vec![],
            unavailable: None,
            unavailable_for: None,
            traceparents: Vec::new(),
            invalid_checked: None,
        }
    }

    fn get_account(&self, request: &rpc::GetAccountRequest) -> rpc::GetAccountResponse {
        use miden_node_proto::domain::account::{
            AccountDetails,
            AccountStorageDetails,
            AccountStorageMapDetails,
            AccountStorageRequest,
            GetAccountResponse,
            SlotData,
        };
        use miden_protocol::account::StorageSlotContent;

        let request = request.clone().decode_and_verify().unwrap();
        let (account, witness) = self.account.as_ref().unwrap();
        let requested = request.details.unwrap();
        let maps = account
            .storage()
            .slots()
            .iter()
            .filter_map(|slot| {
                let StorageSlotContent::Map(map) = slot.content() else {
                    return None;
                };
                let slot_data = match &requested.storage_request {
                    AccountStorageRequest::None => return None,
                    AccountStorageRequest::AllStorageMaps => SlotData::All,
                    AccountStorageRequest::Explicit(requests) => requests
                        .iter()
                        .find(|request| &request.slot_name == slot.name())?
                        .slot_data
                        .clone(),
                };
                Some(match slot_data {
                    SlotData::All => {
                        AccountStorageMapDetails::from_all_entries(slot.name().clone(), map)
                    },
                    SlotData::MapKeys(keys) => {
                        let proofs = keys.iter().map(|key| map.open(key).into()).collect();
                        AccountStorageMapDetails::from_proofs(
                            slot.name().clone(),
                            map.root(),
                            keys,
                            proofs,
                        )
                        .unwrap()
                    },
                })
            })
            .collect();
        GetAccountResponse {
            block_num: request.block_num.unwrap_or(self.tip.into()),
            witness: witness.clone(),
            details: Some(AccountDetails {
                account_header: account.into(),
                account_code: requested
                    .code_commitment
                    .filter(|commitment| *commitment != account.code().commitment())
                    .map(|_| account.code().clone()),
                vault_details: if matches!(
                    requested.vault_request,
                    miden_node_proto::domain::account::AccountVaultRequest::All(_)
                ) {
                    AccountVaultDetails::from_assets(account.vault().assets().collect())
                } else {
                    AccountVaultDetails::empty()
                },
                storage_details: AccountStorageDetails {
                    header: account.storage().to_header(),
                    map_details: maps,
                },
            }),
        }
        .into()
    }

    fn page(&self, range: BlockRange) -> rpc::PaginationInfo {
        rpc::PaginationInfo {
            chain_tip: self.tip,
            block_num: self.invalid_checked.unwrap_or_else(|| {
                range.block_to.min(self.tip).min(range.block_from.saturating_add(4))
            }),
        }
    }

    fn sync_transactions(
        &self,
        request: &SyncTransactionsRequest,
    ) -> rpc::SyncTransactionsResponse {
        let range = request.block_range.unwrap();
        let page = self.page(range);
        rpc::SyncTransactionsResponse {
            transactions: self
                .transactions
                .iter()
                .filter(|(block, account, _)| {
                    (range.block_from..=page.block_num).contains(block)
                        && request.account_ids.contains(&(*account).into())
                })
                .map(|(block, _, id)| rpc::TransactionRecord {
                    block_num: *block,
                    header: Some(transaction::TransactionHeader {
                        transaction_id: Some((*id).into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .collect(),
            pagination_info: Some(page),
        }
    }

    fn sync_notes(&self, request: &SyncNotesRequest) -> rpc::SyncNotesResponse {
        let range = request.block_range.unwrap();
        let page = self.page(range);
        rpc::SyncNotesResponse {
            blocks: self
                .notes
                .iter()
                .filter(|(block, note)| {
                    (range.block_from..=page.block_num).contains(block)
                        && request.note_tags.contains(&note.metadata().tag().as_u32())
                })
                .map(|(_, note)| rpc::sync_notes_response::NoteSyncBlock {
                    notes: vec![rpc::NoteSyncRecord {
                        inclusion_proof: Some(note::NoteInclusionProof {
                            note_id: Some(note.id().as_word().into()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                })
                .collect(),
            pagination_info: Some(page),
        }
    }

    fn notes_by_id(&self, request: &GetNotesByIdRequest) -> rpc::GetNotesByIdResponse {
        rpc::GetNotesByIdResponse {
            notes: request
                .note_ids
                .iter()
                .filter_map(|id| {
                    self.notes
                        .iter()
                        .find(|(_, note)| note::NoteId::from(note.id().as_word()) == *id)
                })
                .map(|(_, note)| rpc::CommittedNote {
                    note: Some(note.clone().into()),
                    inclusion_proof: None,
                    details_commitment: Some(note.details_commitment().as_word().into()),
                })
                .collect(),
        }
    }

    fn sync_nullifiers(&self, request: &SyncNullifiersRequest) -> rpc::SyncNullifiersResponse {
        let range = request.block_range.unwrap();
        let page = self.page(range);
        rpc::SyncNullifiersResponse {
            nullifiers: self
                .spent
                .iter()
                .filter(|(block, nullifier)| {
                    (range.block_from..=page.block_num).contains(block)
                        && request.nullifiers.contains(&u32::from(nullifier.prefix()))
                })
                .map(|(block, nullifier)| rpc::sync_nullifiers_response::NullifierUpdate {
                    nullifier: Some(nullifier.as_word().into()),
                    block_num: *block,
                })
                .collect(),
            pagination_info: Some(page),
        }
    }

    pub(crate) fn account_id() -> AccountId {
        FungibleAsset::mock_issuer()
    }

    fn transaction_id(serial: u32) -> TransactionId {
        TransactionId::from_raw(Word::from([serial; 4]))
    }

    pub(crate) fn deposit(serial: u32) -> Note {
        P2idNote::builder()
            .sender(Self::account_id())
            .target(Self::account_id())
            .asset(FungibleAsset::new(Self::account_id(), 1_000).unwrap())
            .note_type(NoteType::Public)
            .serial_number(Word::from([serial; 4]))
            .build()
            .unwrap()
            .into()
    }
}

type RpcResponse = BoxFuture<'static, Result<http::Response<Body>, Infallible>>;

#[derive(Clone)]
struct RpcFixture(Arc<StdMutex<TestChain>>);

impl RpcFixture {
    fn respond<Req, Resp>(
        &self,
        request: http::Request<Body>,
        respond: fn(&TestChain, &Req) -> Resp,
    ) -> RpcResponse
    where
        Req: Message + Default + Send + 'static,
        Resp: Message + Default + Send + 'static,
    {
        let reply = Reply { chain: self.0.clone(), respond };
        Box::pin(async move {
            Ok(Grpc::new(ProstCodec::<Resp, Req>::default()).unary(reply, request).await)
        })
    }
}

struct Reply<Req, Resp> {
    chain: Arc<StdMutex<TestChain>>,
    respond: fn(&TestChain, &Req) -> Resp,
}

impl<Req, Resp> UnaryService<Req> for Reply<Req, Resp> {
    type Response = Resp;
    type Future = Ready<tonic::Result<tonic::Response<Resp>>>;

    fn call(&mut self, request: tonic::Request<Req>) -> Self::Future {
        ready(Ok(tonic::Response::new((self.respond)(
            &self.chain.lock().unwrap(),
            request.get_ref(),
        ))))
    }
}

impl NamedService for RpcFixture {
    const NAME: &'static str = "miden.node.v1.NodeService";
}

impl Service<http::Request<Body>> for RpcFixture {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = RpcResponse;

    fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        if let Some(value) = request.headers().get("traceparent") {
            self.0.lock().unwrap().traceparents.push(value.to_str().unwrap().to_owned());
        }
        let method = request.uri().path().rsplit('/').next().unwrap();
        let unavailable = {
            let mut chain = self.0.lock().unwrap();
            let transient = chain.unavailable_for.as_mut().is_some_and(|(name, remaining)| {
                if *name == method && *remaining > 0 {
                    *remaining -= 1;
                    true
                } else {
                    false
                }
            });
            transient || chain.unavailable == Some(method)
        };
        if unavailable {
            return Box::pin(async { Ok(tonic::Status::unavailable("retry").into_http()) });
        }
        match method {
            "GetBlockHeaderByNumber" => {
                self.respond(request, |chain, _: &rpc::GetBlockHeaderByNumberRequest| {
                    chain.genesis_response.clone().unwrap_or_default()
                })
            },
            "Status" => {
                self.respond(request, |chain, _: &rpc::StatusRequest| rpc::StatusResponse {
                    chain_tip: chain.tip,
                    version: "x".repeat(chain.status_version_bytes),
                    ..Default::default()
                })
            },
            "SyncChainMmr" if self.0.lock().unwrap().chain_mmr.is_some() => self
                .respond(request, |chain, _: &rpc::SyncChainMmrRequest| {
                    chain.chain_mmr.clone().unwrap()
                }),
            "GetAccount" => self.respond(request, TestChain::get_account),
            "SyncTransactions" => self.respond(request, TestChain::sync_transactions),
            "SyncNotes" => self.respond(request, TestChain::sync_notes),
            "GetNotesById" => self.respond(request, TestChain::notes_by_id),
            "SyncNullifiers" => self.respond(request, TestChain::sync_nullifiers),
            _ => {
                Box::pin(async { Ok(tonic::Status::unimplemented("unused endpoint").into_http()) })
            },
        }
    }
}

pub(crate) struct TestServer {
    pub(crate) node: RpcNodeClient,
    pub(crate) url: Url,
    pub(crate) chain: Arc<StdMutex<TestChain>>,
    task: JoinHandle<tonic::Result<()>>,
}

impl TestServer {
    pub(crate) async fn start(chain: TestChain) -> Self {
        let witnesses =
            miden_node_proto::clients::CodeWitnessFixture(Arc::new(chain.code_tree.clone()));
        let chain = Arc::new(StdMutex::new(chain));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            Some((listener.accept().await.map(|(stream, _)| stream), listener))
        });
        let service = RpcFixture(chain.clone());
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(service)
                .add_service(witnesses)
                .serve_with_incoming(incoming)
                .await
                .map_err(|err| tonic::Status::internal(err.to_string()))
        });
        let rpc_client = Builder::new(url.clone())
            .without_tls()
            .with_timeout(Duration::from_secs(5))
            .without_metadata_version()
            .without_metadata_genesis()
            .without_auth_header()
            .with_otel_context_injection()
            .connect::<RpcClient>()
            .await
            .unwrap();
        let node = RpcNodeClient {
            rpc_client,
            genesis_commitment: Word::empty(),
            protocol_config: ProtocolConfig::current(
                AssetId::new_fungible(TestChain::account_id()),
            )
            .unwrap(),
            trusted_validator_signing_keys: Arc::from([]),
            sealer: Arc::new(Mutex::new(None)),
        };
        Self { node, url, chain, task }
    }

    async fn status(&self) -> Result<TransactionStatus> {
        self.node
            .transaction_status(
                TestChain::account_id(),
                TestChain::transaction_id(1),
                10.into(),
                20.into(),
            )
            .await
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// TRANSACTION RESOLUTION
// ================================================================================================

#[rstest::rstest]
#[case::state_conflict(tonic::Status::with_details(
    tonic::Code::InvalidArgument, "conflict", vec![2].into()
))]
#[case::node_error(tonic::Status::with_details(
    tonic::Code::Internal, "node error", vec![0].into()
))]
#[case::encryption_key(tonic::Status::failed_precondition("refresh the encryption key"))]
#[case::validator_busy(tonic::Status::resource_exhausted("validator busy"))]
fn submission_errors_from_the_node_are_rejected(#[case] status: tonic::Status) {
    assert!(matches!(SubmissionOutcome::from_status(status), SubmissionOutcome::Rejected(_)));
}

#[rstest::rstest]
#[case::connection_lost(tonic::Status::unavailable("connection lost"))]
#[case::timeout(tonic::Status::deadline_exceeded("response timed out"))]
#[case::broken_response(tonic::Status::internal("broken response"))]
#[case::connection_reset(tonic::Status::from_error(Box::new(std::io::Error::from(
    std::io::ErrorKind::ConnectionReset,
))))]
fn submission_errors_from_transport_leave_the_outcome_unknown(#[case] status: tonic::Status) {
    assert!(matches!(SubmissionOutcome::from_status(status), SubmissionOutcome::Unknown(_)));
}

#[tokio::test]
async fn commitment_on_a_later_page_takes_precedence_over_expiration() {
    let mut chain = TestChain::new(30);
    chain.transactions = vec![
        (12, TestChain::account_id(), TestChain::transaction_id(2)),
        (19, TestChain::account_id(), TestChain::transaction_id(1)),
    ];
    let server = TestServer::start(chain).await;

    assert_eq!(server.status().await.unwrap(), TransactionStatus::Committed(19.into()));
}

#[tokio::test]
async fn an_absent_transaction_is_pending_until_expiration() {
    let server = TestServer::start(TestChain::new(19)).await;

    assert_eq!(server.status().await.unwrap(), TransactionStatus::Pending);
    server.chain.lock().unwrap().tip = 20;
    assert_eq!(server.status().await.unwrap(), TransactionStatus::Expired);
}

#[tokio::test]
async fn a_failed_scan_leaves_the_outcome_unknown_and_can_be_retried() {
    let mut chain = TestChain::new(30);
    chain.transactions = vec![(19, TestChain::account_id(), TestChain::transaction_id(1))];
    chain.unavailable = Some("SyncTransactions");
    let server = TestServer::start(chain).await;

    assert!(server.status().await.is_err());
    server.chain.lock().unwrap().unavailable = None;
    assert_eq!(server.status().await.unwrap(), TransactionStatus::Committed(19.into()));
}

#[tokio::test]
async fn invalid_pagination_does_not_establish_expiration() {
    for checked in [10, 21] {
        let mut chain = TestChain::new(30);
        chain.invalid_checked = Some(checked);
        let server = TestServer::start(chain).await;
        assert!(server.status().await.is_err());
    }
}

/// Serves a committed faucet whose maps are too large to return in full.
pub(crate) async fn large_faucet_server(fixture: &crate::test_utils::Fixture) -> TestServer {
    use miden_node_proto::domain::account::AccountStorageMapDetails;
    use miden_protocol::account::{StorageMapKey, StorageSlotContent};
    use miden_testing::MockChain;

    let mut chain = fixture.chain.lock().await;
    let mut faucet = fixture.faucet.clone();
    let maps: Vec<_> = faucet
        .storage()
        .slots()
        .iter()
        .filter(|slot| matches!(slot.content(), StorageSlotContent::Map(_)))
        .map(|slot| slot.name().clone())
        .collect();
    assert_ne!(maps, []);
    for slot in maps {
        for index in 0..=AccountStorageMapDetails::MAX_RETURN_ENTRIES {
            let key = StorageMapKey::from_array([u32::try_from(index).unwrap(), 123, 456, 789]);
            faucet.storage_mut().set_map_item(&slot, key, Word::from([42u32; 4])).unwrap();
        }
    }
    let mut builder = MockChain::builder()
        .fee_faucet_id(fixture.fee_faucet_id)
        .verification_base_fee(crate::test_utils::TEST_BASE_FEE);
    builder.add_account(faucet.clone()).unwrap();
    builder.add_account(fixture.funder.clone()).unwrap();
    *chain = builder.build().unwrap();
    let witness = chain.account_witnesses([faucet.id()]).remove(&faucet.id()).unwrap();
    let mut state = TestChain::new(chain.latest_block_header().block_num().as_u32());
    state.code_tree = chain.code_tree().clone();
    state.account = Some((faucet, witness));
    TestServer::start(state).await
}

#[tokio::test]
async fn decoding_limit_survives_genesis_discovery_and_client_reconstruction() {
    let chain = miden_testing::MockChain::builder().build().unwrap();
    for limit in [4_194_304, 16_777_216] {
        let mut fixture = TestChain::new(0);
        fixture.status_version_bytes = 4_194_305;
        let mut genesis = rpc::GetBlockHeaderByNumberResponse {
            block_header: Some(chain.genesis_block_header().into()),
            protocol_config: Some(chain.protocol_config().into()),
            ..Default::default()
        };
        if limit == 16_777_216 {
            // An unused optional proof makes discovery itself exercise the larger wire ceiling.
            genesis.mmr_path = Some(miden_node_proto::generated::primitives::MerklePath {
                siblings: vec![miden_node_proto::generated::primitives::Word {
                    encoded: vec![0; 4_194_305],
                }],
            });
            assert!(genesis.encoded_len() > 4_194_304);
        }
        fixture.genesis_response = Some(genesis);
        let server = TestServer::start(fixture).await;
        let (mut client, commitment, protocol_config) = tokio::time::timeout(
            Duration::from_secs(5),
            create_genesis_aware_rpc_client(&server.url, Duration::from_secs(2), limit),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(commitment, chain.genesis_block_header().commitment());
        assert_eq!(protocol_config, *chain.protocol_config());
        let status = client.status(rpc::StatusRequest {}).await;
        if limit == 4_194_304 {
            assert_eq!(status.unwrap_err().code(), tonic::Code::OutOfRange);
        } else {
            assert_eq!(status.unwrap().into_inner().version.len(), 4_194_305);
        }
    }
}
