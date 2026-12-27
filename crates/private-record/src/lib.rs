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
pub use signed_record::{RecordVerificationError, SignedPrivateRecord};
#[cfg(feature = "testing")]
pub use storage_key::fixtures::{
    operator_keys as test_operator_keys,
    other_shares as test_operator_with_other_shares,
};
#[cfg(feature = "testing")]
pub use storage_key::reshare::testing::{ROTATION_BUNDLE, ROTATION_PUBLIC, reshare_to_one};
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
