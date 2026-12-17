//! Golden private records and transaction replay shared by validators and private processors.

extern crate miden_node_tracing as tracing;

miden_node_tracing::declare_targets! {
    default: "miden::validation::transactions",
}

mod decrypter;
mod private_record;
mod signed_record;
mod storage_key;
mod tx_validation;

pub use decrypter::LocalX25519TransactionInputDecrypter;
#[cfg(feature = "testing")]
pub use decrypter::test_round_trip_inputs;
#[cfg(feature = "testing")]
pub use private_record::test_private_record_sealer;
pub use private_record::{
    PrivateRecordChainId,
    PrivateRecordCombiner,
    PrivateRecordContext,
    PrivateRecordError,
    PrivateRecordFormatVersion,
    PrivateRecordId,
    PrivateRecordSealer,
    PrivateRecordShareRequest,
    PrivateRecordStorageFields,
    StoredPrivateRecord,
};
#[cfg(feature = "testing")]
pub use signed_record::test_signed_record;
pub use signed_record::{RecordVerificationError, SignedPrivateRecord};
#[cfg(feature = "testing")]
pub use storage_key::fixtures::other_shares as test_operator_with_other_shares;
#[cfg(feature = "testing")]
pub use storage_key::reshare::testing::reshare_to_one;
pub use storage_key::{
    DkgOutputCommitment,
    EncodedGoldenOperatorKey,
    EncodedGoldenSealingBundle,
    GoldenOperatorKey,
    GoldenOperatorKeyError,
    GoldenSealingBundle,
    StorageKeyEpoch,
    StorageKeyHistoryError,
    StorageKeyPublicState,
    UnverifiedBundleCommitment,
};
pub use tx_validation::{TransactionValidationError, ValidatedTransaction, validate_transaction};
