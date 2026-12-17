pub mod account;
pub mod block;
pub mod encryption;
pub mod note;
pub mod proof_request;
pub mod protocol_config;
pub mod remote_prover;
pub mod sequencer;
pub mod sign_block_request;
pub mod submission;
pub mod sync;
pub mod transaction_code;
pub mod transaction_logs;
pub mod validator;

use miden_node_tracing::{RecordAttribute, Value};

impl RecordAttribute for crate::generated::miden::node::v1::FinalityLevel {
    const FIELD_NAMES: &'static [&'static str] = &["finality_level"];

    fn record_attribute(&self) -> impl Value + '_ {
        self.as_str_name()
    }
}

impl RecordAttribute for crate::generated::miden::node::v2::FinalityLevel {
    const FIELD_NAMES: &'static [&'static str] = &["finality_level"];

    fn record_attribute(&self) -> impl Value + '_ {
        self.as_str_name()
    }
}

mod rpc_versions;
