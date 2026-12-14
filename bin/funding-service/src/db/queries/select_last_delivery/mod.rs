use miden_node_db::DatabaseError;
use miden_node_db::sqlite::ReadTx;

use super::read_timestamp;
use crate::db::Delivery;

/// Reads the delivery record of the most recently delivered request.
///
/// The worker delivers requests in acceptance order, so the delivered request with the highest
/// sequence belongs to the latest delivery. Scanning back from the newest request only passes the
/// undelivered tail instead of the whole audit history.
pub fn select_last_delivery(tx: &ReadTx<'_>) -> Result<Option<Delivery>, DatabaseError> {
    Ok(tx
        .query(include_str!("select_last_delivery.sql"), &[], |row| {
            Ok(Delivery {
                transaction_id: row.get(0)?,
                committed_in_block: row.get(1)?,
                confirmed_at: read_timestamp(row, 2)?,
            })
        })?
        .into_iter()
        .next())
}
