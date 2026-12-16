use std::time::{SystemTime, UNIX_EPOCH};

use miden_node_tracing::{ErrorReport, instrument, miden_span_record};
use miden_protocol::batch::ProvenBatch;
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::transaction::TransactionHeader;

use super::batch_notes::PromotedInputNote;
use super::{ValidatorError, ValidatorService};
use crate::db::BlockTransactionData;

/// Maximum time a proposal may lead the validator's clock to allow for operator clock skew.
const MAX_BLOCK_FUTURE_SKEW_SECS: u64 = 60;

/// Rejects proposals beyond the local clock-skew allowance before signing or catch-up.
pub(super) fn validate_timestamp(timestamp: u32) -> Result<(), ValidatorError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(ValidatorError::ClockBeforeUnixEpoch)?
        .as_secs();
    let latest_timestamp = now + MAX_BLOCK_FUTURE_SKEW_SECS;
    if u64::from(timestamp) > latest_timestamp {
        return Err(ValidatorError::BlockTimestampTooFarInFuture { timestamp, latest_timestamp });
    }

    Ok(())
}

impl ValidatorService {
    /// Verifies the parent, signing key, transaction metadata, and any batch-promoted input notes
    /// against local state. Returns whether accepting this block confirms a validator quorum change
    /// in its parent.
    #[instrument(err)]
    pub(super) async fn validate_block(
        &self,
        proposed_header: &BlockHeader,
        batches: &[ProvenBatch],
        promoted_notes: &[PromotedInputNote],
        chain: &crate::db::ChainState,
    ) -> Result<bool, ValidatorError> {
        let latest = chain.pending.as_ref().unwrap_or(&chain.tip);
        miden_span_record!(
            tip.number = chain.tip.block_num(),
            block.number = proposed_header.block_num(),
            block.batch.count = batches.len(),
            block.promoted_note.count = promoted_notes.len(),
            block.commitment = proposed_header.commitment()
        );

        let prev = if proposed_header.block_num() == latest.block_num() {
            if chain.pending.is_none() {
                return Err(ValidatorError::CannotReplaceGenesis);
            }
            &chain.tip
        } else {
            // Proposed block is a new block. Block number must be sequential.
            let expected_block_num = latest.block_num().child();
            if proposed_header.block_num() != expected_block_num {
                return Err(ValidatorError::BlockNumberMismatch {
                    expected: expected_block_num,
                    actual: proposed_header.block_num(),
                });
            }
            latest
        };

        // A proposal must reference the confirmed tip when replacing the pending block, or the
        // pending block when extending it.
        if proposed_header.prev_block_commitment() != prev.commitment() {
            return Err(ValidatorError::PrevBlockCommitmentMismatch);
        }

        if proposed_header.validator_config().keys() != prev.validator_config().keys() {
            return Err(ValidatorError::ValidatorKeySetChange);
        }

        let parent_quorum = prev.validator_config().quorum();
        let confirms_quorum_change = parent_quorum != chain.tip.validator_config().quorum();
        if proposed_header.validator_config().quorum() != parent_quorum {
            // A registration applies to the confirmed quorum. The child confirming its parent's
            // transition cannot use that registration to authorize a second transition.
            if confirms_quorum_change {
                return Err(ValidatorError::UnregisteredValidatorQuorum);
            }
            let pending = self
                .db
                .read("pending_validator_quorum", |tx| tx.select_pending_validator_quorum())
                .await
                .map_err(ValidatorError::DatabaseError)?;
            if pending != Some(proposed_header.validator_config().quorum()) {
                return Err(ValidatorError::UnregisteredValidatorQuorum);
            }
        }

        // Check that our key is a member of the validator set authorized to sign this block,
        // which is the set committed to by the parent's header.
        //
        // Otherwise we would be producing a signature that cannot be placed in the block's
        // signature set.
        let signing_key = self.signer.public_key();
        if !prev.validator_config().keys().contains(&signing_key) {
            return Err(ValidatorError::ValidatorKeyNotInSet { actual: signing_key });
        }

        self.validate_block_transactions(proposed_header, batches).await?;
        self.validate_promoted_input_notes(promoted_notes, prev.block_num()).await?;

        Ok(confirms_quorum_change)
    }

    /// Checks that every proposed transaction was validated locally and is eligible for its batch.
    async fn validate_block_transactions(
        &self,
        proposed_header: &BlockHeader,
        batches: &[ProvenBatch],
    ) -> Result<(), ValidatorError> {
        if batches.is_empty() {
            return Ok(());
        }
        let headers = batches.iter().flat_map(|batch| batch.transactions().as_slice());
        let tx_ids = headers.clone().map(TransactionHeader::id).collect();
        let data = self
            .db
            .load_block_transaction_data(tx_ids)
            .await
            .map_err(ValidatorError::DatabaseError)?;

        let unvalidated: Vec<_> = headers
            .map(TransactionHeader::id)
            .filter(|id| !data.transactions.contains_key(id))
            .collect();
        if !unvalidated.is_empty() {
            return Err(ValidatorError::UnvalidatedTransactions(unvalidated));
        }

        for batch in batches {
            let batch_ref_block_num = batch.reference_block_num();
            for header in batch.transactions().as_slice() {
                data.validate_transaction(
                    header,
                    proposed_header.block_num(),
                    batch_ref_block_num,
                )?;
            }
        }
        Ok(())
    }

    /// Verifies that every unauthenticated transaction input note promoted to authenticated in a
    /// batch actually exists in `block_notes` at or before both the batch reference block and
    /// `max_block_num`.
    async fn validate_promoted_input_notes(
        &self,
        promoted_notes: &[PromotedInputNote],
        max_block_num: BlockNumber,
    ) -> Result<(), ValidatorError> {
        if promoted_notes.is_empty() {
            return Ok(());
        }
        let note_ids = promoted_notes.iter().map(|note| note.note_id).collect();
        let creation_blocks = self
            .db
            .load_note_creation_blocks(note_ids, max_block_num)
            .await
            .map_err(ValidatorError::DatabaseError)?;
        for promoted in promoted_notes {
            let Some(&created_at) = creation_blocks.get(&promoted.note_id) else {
                return Err(ValidatorError::UnknownPromotedInputNote { note_id: promoted.note_id });
            };
            if created_at > promoted.batch_ref_block_num || created_at > max_block_num {
                return Err(ValidatorError::PromotedInputNoteCreatedAfterReferenceBlock {
                    note_id: promoted.note_id,
                    created_at,
                    batch_ref_block_num: promoted.batch_ref_block_num,
                });
            }
        }
        Ok(())
    }
}

impl BlockTransactionData {
    /// Checks whether the batch can include this transaction at the proposed block height.
    ///
    /// The transaction ID omits the reference block and expiration height. Both must come from
    /// the same submission to avoid accepting a combination the validator never verified.
    fn validate_transaction(
        &self,
        header: &TransactionHeader,
        proposed_block_num: BlockNumber,
        batch_ref_block_num: BlockNumber,
    ) -> Result<(), ValidatorError> {
        let transaction_id = header.id();
        let variants = &self.transactions[&transaction_id];

        if variants.iter().any(|meta| {
            meta.account_id == header.account_id()
                && meta.expiration_block_num >= proposed_block_num
                && meta.ref_block_num <= batch_ref_block_num
                && self.commitments.get(&meta.ref_block_num) == Some(&meta.ref_block_commitment)
        }) {
            return Ok(());
        }

        // The transaction has expired only if every submission for this account has expired.
        let Some(latest) = variants
            .iter()
            .filter(|meta| meta.account_id == header.account_id())
            .max_by_key(|meta| meta.expiration_block_num)
        else {
            return Err(ValidatorError::TransactionAccountIdMismatch {
                transaction_id,
                expected: variants[0].account_id,
                actual: header.account_id(),
            });
        };
        if latest.expiration_block_num < proposed_block_num {
            return Err(ValidatorError::ExpiredTransaction {
                transaction_id,
                expiration_block_num: latest.expiration_block_num,
                proposed_block_num,
            });
        }
        Err(ValidatorError::InvalidTransactionReferenceBlock {
            transaction_id,
            ref_block_num: latest.ref_block_num,
        })
    }
}

impl ValidatorError {
    pub(super) fn into_validation_status(self) -> tonic::Status {
        let message = self.as_report_context("Failed to validate block");
        match self {
            Self::UnvalidatedTransactions(_)
            | Self::ExpiredTransaction { .. }
            | Self::InvalidTransactionReferenceBlock { .. }
            | Self::TransactionAccountIdMismatch { .. }
            | Self::UnknownPromotedInputNote { .. }
            | Self::PromotedInputNoteCreatedAfterReferenceBlock { .. }
            | Self::BlockTimestampTooFarInFuture { .. }
            | Self::BlockNumberMismatch { .. }
            | Self::UnregisteredValidatorQuorum
            | Self::ValidatorKeySetChange
            | Self::CannotReplaceGenesis
            | Self::PrevBlockCommitmentMismatch
            | Self::ValidatorKeyNotInSet { .. } => tonic::Status::invalid_argument(message),
            _ => tonic::Status::internal(message),
        }
    }
}
