use miden_node_db::DatabaseError;
use miden_node_db::sqlite::{ReadTx, Row};

use super::read_optional_timestamp;
use crate::db::Backlog;

/// Summarizes the undelivered requests, including those in the transaction awaiting confirmation.
pub fn select_backlog(tx: &ReadTx<'_>) -> Result<Backlog, DatabaseError> {
    Ok(tx
        .query(include_str!("select_backlog.sql"), &[], |row| {
            Ok(Backlog {
                requests: read_count(row, 0, "backlog request count")?,
                in_flight: read_count(row, 1, "in-flight request count")?,
                amount: read_count(row, 2, "backlog amount")?,
                oldest_accepted_at: read_optional_timestamp(row, 3)?,
            })
        })?
        .into_iter()
        .next()
        .unwrap_or_default())
}

/// Reads an aggregate that SQLite returns as a signed integer but cannot be negative.
fn read_count(row: &Row<'_>, column: usize, name: &'static str) -> Result<u64, DatabaseError> {
    u64::try_from(row.get::<i64>(column)?).map_err(|err| DatabaseError::deserialization(name, err))
}
