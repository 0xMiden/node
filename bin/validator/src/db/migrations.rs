use std::path::Path;

use miden_node_db::DatabaseError;
use miden_node_tracing::{info, instrument};

include!(concat!(env!("OUT_DIR"), "/db_migrator.rs"));

#[instrument(level = "debug", err)]
pub fn bootstrap_database(database_filepath: &Path) -> std::result::Result<(), DatabaseError> {
    let migrator = migrator().map_err(DatabaseError::migration)?;
    info!(
        "Bootstrapping database schema",
        migration.count = migrator.schema_hashes().len()
    );

    migrator
        .create_database(database_filepath)
        .and_then(|mut database| database.migrate_to(migrator.latest_version()))
        .map_err(DatabaseError::migration)?;
    Ok(())
}

#[instrument(level = "debug", err)]
pub fn migrate_database(database_filepath: &Path) -> std::result::Result<(), DatabaseError> {
    let migrator = migrator().map_err(DatabaseError::migration)?;
    info!("Applying database migrations", migration.count = migrator.schema_hashes().len());

    migrator
        .open_database(database_filepath)
        .and_then(|mut database| database.migrate_to(migrator.latest_version()))
        .map_err(DatabaseError::migration)?;
    info!("Database migrations completed");
    Ok(())
}

#[instrument(level = "debug", err)]
pub fn verify_latest_schema(database_filepath: &Path) -> std::result::Result<(), DatabaseError> {
    let migrator = migrator().map_err(DatabaseError::migration)?;
    info!("Verifying database schema", migration.count = migrator.schema_hashes().len());

    migrator
        .verify_latest_schema(database_filepath)
        .map_err(DatabaseError::migration)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use miden_node_db::migration::{SchemaHash, SchemaHashes};

    use super::*;

    const EXPECTED_SCHEMA_HASHES: [SchemaHash; 10] = [
        SchemaHash::from_hex("616c6ea4220985e67cda942f28f6e16b8b7d0f9eb25f772544c28ab8561f995c"),
        SchemaHash::from_hex("b515225768eeb647a456a6e13f6d4f449b25218bf385ab5f30a4d9f43550e459"),
        SchemaHash::from_hex("c4893a9f1e4702bd1ed68d76ffeabfd9daef9b31f922c83373e50e14dd10b579"),
        SchemaHash::from_hex("0cd30601af887ad6baf71ad793fa5a08bdaeb34ea5113e6bc5d506530d486047"),
        SchemaHash::from_hex("027a6c42055bc813284d2a710e972fe240ec5f50cfc9fc21d498b8109d9dfe65"),
        SchemaHash::from_hex("51523df2f2017f137b96becb9111673798594b2af214a8d447c2ae97f69e5873"),
        SchemaHash::from_hex("9ffe4ff90d1c7bfb26ea0d8472e06534c8ea4079e1ef66da85dc069ecfa40c0a"),
        SchemaHash::from_hex("f98c0d9dc9ea89f115cb54b0416369714b5d7d2a6655c6ceb58e80d2e15b015f"),
        SchemaHash::from_hex("e5bfcb987e7353cdf316a89a3adadab5a78bf2cd4895123dcf616808de88c40e"),
        SchemaHash::from_hex("384a56f5cad1a6ff7d4c9bf46294dd36c34f8e7bcca55f0628614639793010a6"),
    ];

    #[test]
    fn migration_schema_hashes_are_stable() -> Result<()> {
        let migrator = migrator()?;

        assert_eq!(migrator.schema_hashes(), SchemaHashes(&EXPECTED_SCHEMA_HASHES));
        Ok(())
    }
}
