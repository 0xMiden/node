use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use miden_node_tracing::{ErrorReport, instrument, miden_span_record};
use miden_protocol::block::{BlockBody, BlockHeader, BlockNumber};
use miden_protocol::transaction::{OrderedTransactionHeaders, TransactionHeader};

use super::batch_notes::PromotedInputNote;
use super::index::CommitmentLookup;
use super::{ValidatorError, ValidatorService};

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
        proposed_body: &BlockBody,
        promoted_notes: &[PromotedInputNote],
        chain: &crate::db::ChainState,
    ) -> Result<bool, ValidatorError> {
        let latest = chain.pending.as_ref().unwrap_or(&chain.tip);
        miden_span_record!(
            tip.number = chain.tip.block_num(),
            block.number = proposed_header.block_num(),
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

        self.validate_block_transactions(proposed_header, proposed_body, prev.block_num())
            .await?;
        self.validate_promoted_input_notes(promoted_notes, prev.block_num()).await?;

        Ok(confirms_quorum_change)
    }

    /// Resolves each transaction header against the in-memory metadata index, falling back to
    /// SQLite in one query on a cold miss.
    async fn resolve_transaction_metadata<'a>(
        &self,
        tx_headers: &[&'a TransactionHeader],
    ) -> Result<
        Vec<(&'a TransactionHeader, std::sync::Arc<[crate::db::ValidatedTransactionMetadata]>)>,
        ValidatorError,
    > {
        let mut resolved: Vec<(&'a TransactionHeader, Option<std::sync::Arc<[_]>>)> =
            Vec::with_capacity(tx_headers.len());
        let mut cold_tx_ids = Vec::new();
        for tx_header in tx_headers {
            let tx_id = tx_header.id();
            if let Some(variants) = self.index.get_tx_metadata(&tx_id) {
                resolved.push((*tx_header, Some(variants)));
            } else {
                cold_tx_ids.push(tx_id);
                resolved.push((*tx_header, None));
            }
        }

        if !cold_tx_ids.is_empty() {
            let db_rows = self
                .db
                .load_validated_transactions(cold_tx_ids)
                .await
                .map_err(ValidatorError::DatabaseError)?;
            let mut unvalidated = Vec::new();
            for (tx_header, slot) in &mut resolved {
                if slot.is_some() {
                    continue;
                }
                match db_rows.get(&tx_header.id()) {
                    Some(variants) => *slot = Some(std::sync::Arc::from(variants.as_slice())),
                    None => unvalidated.push(tx_header.id()),
                }
            }
            if !unvalidated.is_empty() {
                return Err(ValidatorError::UnvalidatedTransactions(unvalidated));
            }
        }

        resolved
            .into_iter()
            .map(|(header, variants)| {
                let variants = variants
                    .ok_or_else(|| ValidatorError::UnvalidatedTransactions(vec![header.id()]))?;
                Ok((header, variants))
            })
            .collect()
    }

    /// Evaluates one transaction's stored metadata variants against the in-memory chain window.
    ///
    /// Returns `Ok(None)` when a variant passes in memory, `Ok(Some(candidates))` when one or more
    /// account- and expiration-matching variants require a SQLite reference-block lookup, or the
    /// most specific [`ValidatorError`] when no variant can satisfy the proposal.
    fn evaluate_transaction_variants(
        &self,
        tx_header: &TransactionHeader,
        variants: &[crate::db::ValidatedTransactionMetadata],
        proposed_block_num: BlockNumber,
        max_ref_block_num: BlockNumber,
    ) -> Result<Option<Vec<(BlockNumber, miden_protocol::Word)>>, ValidatorError> {
        let tx_id = tx_header.id();
        let mut account_matched = false;
        let mut max_expiration: Option<BlockNumber> = None;
        let mut first_bad_ref: Option<BlockNumber> = None;
        let mut cold_candidates = Vec::new();

        for meta in variants {
            if tx_header.account_id() != meta.account_id {
                continue;
            }
            account_matched = true;
            max_expiration = Some(max_expiration.map_or(meta.expiration_block_num, |current| {
                current.max(meta.expiration_block_num)
            }));
            if meta.expiration_block_num < proposed_block_num {
                continue;
            }
            match self.index.lookup_commitment(meta.ref_block_num, max_ref_block_num) {
                CommitmentLookup::Found(commitment) if commitment == meta.ref_block_commitment => {
                    return Ok(None);
                },
                CommitmentLookup::ColdMiss => {
                    cold_candidates.push((meta.ref_block_num, meta.ref_block_commitment));
                },
                CommitmentLookup::AboveMax | CommitmentLookup::Found(_) => {
                    first_bad_ref.get_or_insert(meta.ref_block_num);
                },
            }
        }

        if !cold_candidates.is_empty() {
            return Ok(Some(cold_candidates));
        }
        if !account_matched {
            return Err(ValidatorError::TransactionAccountIdMismatch {
                transaction_id: tx_id,
                expected: variants[0].account_id,
                actual: tx_header.account_id(),
            });
        }
        if let Some(expiration_block_num) = max_expiration
            && expiration_block_num < proposed_block_num
        {
            return Err(ValidatorError::ExpiredTransaction {
                transaction_id: tx_id,
                expiration_block_num,
                proposed_block_num,
            });
        }
        let ref_block_num = first_bad_ref.unwrap_or(variants[0].ref_block_num);
        Err(ValidatorError::InvalidTransactionReferenceBlock {
            transaction_id: tx_id,
            ref_block_num,
        })
    }

    /// Checks every proposed transaction against the in-memory metadata index, falling back to
    /// SQLite only on a cold miss.
    pub(super) async fn validate_block_transactions(
        &self,
        proposed_header: &BlockHeader,
        proposed_body: &BlockBody,
        max_ref_block_num: BlockNumber,
    ) -> Result<(), ValidatorError> {
        let tx_headers: Vec<&TransactionHeader> = proposed_body
            .transactions()
            .iter()
            .flat_map(OrderedTransactionHeaders::as_slice)
            .collect();
        if tx_headers.is_empty() {
            return Ok(());
        }

        let resolved = self.resolve_transaction_metadata(&tx_headers).await?;

        // Validate expiration, account binding, and reference block against all stored metadata
        // variants. Rows inserted before migration 010 carry an empty variant list and pass.
        let mut cold_ref_blocks = BTreeSet::new();
        let mut pending_cold_checks = Vec::new();
        for (tx_header, variants) in resolved {
            if variants.is_empty() {
                continue;
            }
            if let Some(cold_candidates) = self.evaluate_transaction_variants(
                tx_header,
                &variants,
                proposed_header.block_num(),
                max_ref_block_num,
            )? {
                for &(ref_block_num, _) in &cold_candidates {
                    cold_ref_blocks.insert(ref_block_num);
                }
                pending_cold_checks.push((tx_header.id(), cold_candidates));
            }
        }

        if !cold_ref_blocks.is_empty() {
            let commitments = self
                .db
                .load_block_commitments(cold_ref_blocks.into_iter().collect())
                .await
                .map_err(ValidatorError::DatabaseError)?;
            for (tx_id, candidates) in pending_cold_checks {
                let matched = candidates.iter().any(|(ref_block_num, expected_commitment)| {
                    commitments.get(ref_block_num) == Some(expected_commitment)
                });
                if !matched {
                    return Err(ValidatorError::InvalidTransactionReferenceBlock {
                        transaction_id: tx_id,
                        ref_block_num: candidates[0].0,
                    });
                }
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
