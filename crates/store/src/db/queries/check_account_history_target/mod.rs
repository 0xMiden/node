//! Checks retention in the same SQLite snapshot as the following page query.

use miden_node_db::sqlite::ReadTx;
use miden_protocol::block::BlockNumber;

use super::HISTORICAL_BLOCK_RETENTION;
use crate::errors::{DatabaseError, RangeBelowRetention};

/// Checks that account history at `target` remains inside the retention window.
///
/// The store deletes account history rows that stop being valid at or below
/// `chain_tip - HISTORICAL_BLOCK_RETENTION`, so a read at an older block can miss state. Run this
/// check in the same read transaction as the account history query, so pruning cannot change the
/// data between validation and selection.
pub fn check_account_history_target(
    tx: &ReadTx<'_>,
    target: BlockNumber,
) -> Result<(), DatabaseError> {
    let chain_tip = tx
        .query(include_str!("select_chain_tip.sql"), &[], |row| row.get::<BlockNumber>(0))?
        .into_iter()
        .next()
        .ok_or_else(|| DatabaseError::DataCorrupted("block headers table is empty".to_owned()))?;
    let oldest_retained = chain_tip
        .checked_sub(HISTORICAL_BLOCK_RETENTION)
        .unwrap_or(BlockNumber::GENESIS);
    if target < oldest_retained {
        return Err(RangeBelowRetention { oldest_retained, block_to: target }.into());
    }
    Ok(())
}
