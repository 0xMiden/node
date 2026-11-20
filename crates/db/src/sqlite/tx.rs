//! Read/write transaction wrappers and the [`Row`] accessor.
//!
//! [`ReadTx`] and [`WriteTx`] are the only handles callers ever touch; the underlying
//! `rusqlite::Connection` is private. They borrow a connection on which a transaction has already
//! been opened (by the pool's `read`/`write` or by a held transaction handle) — they do not begin
//! or end the transaction themselves.
//!
//! A write transaction is a read transaction with the extra ability to mutate: [`WriteTx`] wraps a
//! [`ReadTx`] and derefs to it, so it inherits [`query`](ReadTx::query) and adds
//! [`execute`](WriteTx::execute) and [`execute_returning`](WriteTx::execute_returning). Statements
//! are prepared with `prepare_cached`, so prepared statements are always cached.

use std::ops::Deref;
use std::time::{Duration, Instant};

use rusqlite::{Connection, Statement, StatementStatus};

use crate::DatabaseError;
use crate::sqlite::codec::{DbValue, DbValueRef, FromSqlValue, ToSqlValue};

// ROW
// =================================================================================================

/// A single result row. Wraps `rusqlite::Row` so callers read columns through the codec via
/// [`Row::get`] without naming `rusqlite`.
pub struct Row<'a>(&'a rusqlite::Row<'a>);

impl<'a> Row<'a> {
    fn new(row: &'a rusqlite::Row<'a>) -> Self {
        Self(row)
    }

    /// Reads column `idx` (zero-based) decoded through [`FromSqlValue`], e.g.
    /// `row.get::<BlockHeader>(0)`.
    pub fn get<T: FromSqlValue>(&self, idx: usize) -> Result<T, DatabaseError> {
        let value = self.0.get_ref(idx)?;
        T::from_sql_value(DbValueRef::new(value))
    }
}

// TRANSACTION WRAPPERS
// =================================================================================================

/// A read-only transaction. Borrows a connection on which a `DEFERRED` transaction is open; the
/// transaction is never committed (changes roll back when it ends).
pub struct ReadTx<'t>(&'t Connection);

impl<'t> ReadTx<'t> {
    pub(crate) fn new(conn: &'t Connection) -> Self {
        Self(conn)
    }

    /// Runs a query and maps every row, collecting the results.
    ///
    /// This is the single read primitive: a caller expecting at most one row takes
    /// `.into_iter().next()`, and `SELECT EXISTS(...)` / `SELECT COUNT(*)` map the single row's
    /// first column.
    pub fn query<T>(
        &self,
        sql: &'static str,
        params: &[&dyn ToSqlValue],
        mut map: impl FnMut(&Row<'_>) -> Result<T, DatabaseError>,
    ) -> Result<Vec<T>, DatabaseError> {
        let values = to_values(params);
        run_statement(self.0, sql, |stmt, row_count| {
            let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                *row_count += 1;
                out.push(map(&Row::new(row))?);
            }
            Ok(out)
        })
    }
}

/// A read-write transaction. Borrows a connection on which an `IMMEDIATE` transaction is open; the
/// transaction is committed by the owner when the work returns `Ok`. Derefs to [`ReadTx`] for all
/// read queries and adds [`execute`](Self::execute) and
/// [`execute_returning`](Self::execute_returning).
pub struct WriteTx<'t>(ReadTx<'t>);

impl<'t> WriteTx<'t> {
    pub(crate) fn new(conn: &'t Connection) -> Self {
        Self(ReadTx::new(conn))
    }

    /// Executes an `INSERT`/`UPDATE`/`DELETE`/`REPLACE` and returns the affected row count.
    pub fn execute(
        &self,
        sql: &'static str,
        params: &[&dyn ToSqlValue],
    ) -> Result<usize, DatabaseError> {
        let values = to_values(params);
        run_statement(self.0.0, sql, |stmt, row_count| {
            *row_count = stmt.execute(rusqlite::params_from_iter(values))?;
            Ok(*row_count)
        })
    }

    /// Executes a mutation with a `RETURNING` clause and collects the returned rows.
    pub fn execute_returning<T>(
        &self,
        sql: &'static str,
        params: &[&dyn ToSqlValue],
        map: impl FnMut(&Row<'_>) -> Result<T, DatabaseError>,
    ) -> Result<Vec<T>, DatabaseError> {
        self.0.query(sql, params, map)
    }
}

impl<'t> Deref for WriteTx<'t> {
    type Target = ReadTx<'t>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

// SHARED HELPERS
// =================================================================================================

const SLOW_STATEMENT_THRESHOLD: Duration = Duration::from_millis(50);

/// Measures statement preparation and execution, including row decoding for reads.
///
/// A slow statement gets its own root span so operators can alert on it with transaction spans
/// disabled. The SQL template identifies the statement across executions and omits bound values.
fn run_statement<T>(
    conn: &Connection,
    sql: &'static str,
    run: impl FnOnce(&mut Statement<'_>, &mut usize) -> Result<T, DatabaseError>,
) -> Result<T, DatabaseError> {
    debug_assert_no_dynamic_in(sql);
    let start = Instant::now();
    let mut rows = 0;
    let mut vm_steps = 0;
    let result = conn.prepare_cached(sql).map_err(DatabaseError::from).and_then(|mut stmt| {
        let result = run(&mut stmt, &mut rows);
        vm_steps = stmt.reset_status(StatementStatus::VmStep);
        result
    });

    let elapsed = start.elapsed();
    if elapsed >= SLOW_STATEMENT_THRESHOLD {
        let _warning = miden_node_tracing::warn_span!(
            parent: None,
            "sqlite.slow_statement",
            db.query.text = sql.trim(),
            elapsed_ms = elapsed.as_secs_f64() * 1000.0,
            sqlite.vm_steps = vm_steps,
            rows = i64::try_from(rows).unwrap_or(i64::MAX),
            success = result.is_ok(),
        );
    }
    result
}

fn to_values(params: &[&dyn ToSqlValue]) -> Vec<DbValue> {
    params.iter().map(ToSqlValue::to_sql_value).collect()
}

fn debug_assert_no_dynamic_in(sql: &str) {
    debug_assert!(
        !(sql.contains(" IN (?") || sql.contains(" IN (:")),
        "use in_list() instead of a variable-length `IN (?, ...)` placeholder list to keep the \
         statement cacheable: {sql}"
    );
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::{Duration, Instant};

    use opentelemetry::Value;
    use opentelemetry::trace::{SpanId, TracerProvider};
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
    use rusqlite::{Connection, ErrorCode};
    use tracing_subscriber::filter::{LevelFilter, Targets};
    use tracing_subscriber::prelude::*;

    use super::*;
    use crate::sqlite::InList;

    /// Opens a connection to a fresh, file-backed database in a temporary directory.
    fn temp_db() -> (tempfile::TempDir, Connection) {
        let dir = tempfile::tempdir().expect("create temp dir");
        let conn = Connection::open(dir.path().join("test.sqlite3")).expect("open db");
        // `rarray()` is provided by rusqlite's `array` extension, which must be loaded per
        // connection (the pool does this in `configure_connection`).
        rusqlite::vtab::array::load_module(&conn).expect("load array module");
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, payload BLOB, label TEXT);",
        )
        .expect("create table");
        (dir, conn)
    }

    #[test]
    fn write_then_read_roundtrips_through_the_codec() {
        let (_dir, mut conn) = temp_db();
        let tx = conn.transaction().unwrap();
        let w = WriteTx::new(&tx);

        let payload = vec![1u8, 2, 3];
        let inserted = w
            .execute(
                "INSERT INTO items (id, payload, label) VALUES (?1, ?2, ?3)",
                &[&1i64, &payload, &"hello".to_string()],
            )
            .unwrap();
        assert_eq!(inserted, 1);

        let got: (i64, Vec<u8>, String) = w
            .query("SELECT id, payload, label FROM items WHERE id = ?1", &[&1i64], |row| {
                Ok((row.get::<i64>(0)?, row.get::<Vec<u8>>(1)?, row.get::<String>(2)?))
            })
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(got, (1, vec![1, 2, 3], "hello".to_string()));
    }

    #[test]
    fn null_column_reads_as_none() {
        let (_dir, mut conn) = temp_db();
        let tx = conn.transaction().unwrap();
        let w = WriteTx::new(&tx);

        w.execute("INSERT INTO items (id, payload) VALUES (?1, NULL)", &[&1i64])
            .unwrap();
        let payload: Option<Vec<u8>> = w
            .query("SELECT payload FROM items WHERE id = ?1", &[&1i64], |row| {
                row.get::<Option<Vec<u8>>>(0)
            })
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(payload, None);
    }

    #[test]
    fn query_returns_empty_for_missing_row() {
        let (_dir, mut conn) = temp_db();
        let tx = conn.transaction().unwrap();
        let r = ReadTx::new(&tx);

        let got = r
            .query("SELECT id FROM items WHERE id = ?1", &[&404i64], |row| row.get::<i64>(0))
            .unwrap();
        assert_eq!(got, [] as [i64; 0]);
    }

    // Regression guard for the cacheable IN-list idiom: the rarray form must run through `query`
    // without tripping `debug_assert_no_dynamic_in` (tests run with debug assertions on).
    #[test]
    fn in_list_i64_rarray_runs_and_matches() {
        let (_dir, mut conn) = temp_db();
        let tx = conn.transaction().unwrap();
        let w = WriteTx::new(&tx);
        for id in [1i64, 2, 3, 4] {
            w.execute("INSERT INTO items (id) VALUES (?1)", &[&id]).unwrap();
        }

        let wanted = InList::from_i64s([1, 3]);
        let mut ids = w
            .query(
                "SELECT id FROM items WHERE id IN (SELECT value FROM rarray(?1))",
                &[&wanted],
                |row| row.get::<i64>(0),
            )
            .unwrap();
        ids.sort_unstable();
        assert_eq!(ids, vec![1, 3]);
    }

    #[test]
    fn in_list_blob_matches_blob_column() {
        let (_dir, mut conn) = temp_db();
        let tx = conn.transaction().unwrap();
        let w = WriteTx::new(&tx);
        let a = vec![0xAAu8, 0xBB];
        let b = vec![0x01u8];
        w.execute("INSERT INTO items (id, payload) VALUES (1, ?1)", &[&a]).unwrap();
        w.execute("INSERT INTO items (id, payload) VALUES (2, ?1)", &[&b]).unwrap();

        let wanted = InList::from_blobs([a.as_slice()]);
        let ids = w
            .query(
                "SELECT id FROM items WHERE payload IN (SELECT value FROM rarray(?1))",
                &[&wanted],
                |row| row.get::<i64>(0),
            )
            .unwrap();
        assert_eq!(ids, vec![1]);
    }

    fn attribute<'a>(span: &'a SpanData, key: &str) -> &'a Value {
        &span.attributes.iter().find(|kv| kv.key.as_str() == key).unwrap().value
    }

    #[test]
    fn slow_statements_export_independent_warnings_at_warn_level() {
        const READ: &str = "SELECT ?1";
        const WRITE: &str = "INSERT INTO items VALUES (?1)";

        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder().with_simple_exporter(exporter.clone()).build();
        let layer = tracing_opentelemetry::OpenTelemetryLayer::new(provider.tracer("test"));
        let _subscriber = tracing_subscriber::registry()
            .with(layer.with_filter(
                Targets::new().with_target("miden::storage::sqlite", LevelFilter::WARN),
            ))
            .set_default();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sqlite3");
        let mut conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE items(value TEXT)").unwrap();
        let reader = ReadTx::new(&conn);
        let _transaction = miden_node_tracing::debug_span!("transaction").entered();

        let read = |slow| {
            reader
                .query(READ, &[&"private value".to_owned()], |row| {
                    if slow {
                        thread::sleep(Duration::from_millis(55));
                    }
                    row.get::<String>(0)
                })
                .unwrap()
        };
        let start = Instant::now();
        assert_eq!(read(false), ["private value"]);
        if start.elapsed() < Duration::from_millis(50) {
            assert_eq!(exporter.get_finished_spans().unwrap().len(), 0);
        }
        exporter.reset();
        assert_eq!(read(true), ["private value"]);
        assert_eq!(read(true), ["private value"]);

        // Hold the writer lock while a second connection attempts its insert.
        let mut lock_conn = Connection::open(path).unwrap();
        let _lock = lock_conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        conn.busy_handler(Some(|_| {
            thread::sleep(Duration::from_millis(55));
            false
        }))
        .unwrap();
        let _outer = miden_node_tracing::warn_span!("outer").entered();
        let result = WriteTx::new(&conn).execute(WRITE, &[&42i64]);
        assert!(
            matches!(result, Err(DatabaseError::Rusqlite(e)) if e.sqlite_error_code() == Some(ErrorCode::DatabaseBusy))
        );

        provider.force_flush().unwrap();
        let spans = exporter.get_finished_spans().unwrap();
        assert_eq!(spans.len(), 3);
        for span in &spans {
            assert_eq!(span.name, "sqlite.slow_statement");
            assert_eq!(span.parent_span_id, SpanId::INVALID);
            assert!(matches!(attribute(span, "elapsed_ms"), Value::F64(ms) if *ms >= 50.0));
        }
        for span in &spans[..2] {
            assert_eq!(attribute(span, "db.query.text"), &Value::from(READ));
            assert_eq!(attribute(span, "success"), &Value::Bool(true));
            assert_eq!(attribute(span, "rows"), &Value::I64(1));
            assert!(matches!(attribute(span, "sqlite.vm_steps"), Value::I64(n) if *n > 0));
        }
        assert_eq!(
            attribute(&spans[0], "sqlite.vm_steps"),
            attribute(&spans[1], "sqlite.vm_steps")
        );
        assert_eq!(attribute(&spans[2], "db.query.text"), &Value::from(WRITE));
        assert_eq!(attribute(&spans[2], "success"), &Value::Bool(false));
        assert_eq!(attribute(&spans[2], "rows"), &Value::I64(0));
    }
}
