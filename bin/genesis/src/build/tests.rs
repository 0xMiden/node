//! The genesis block `build` writes and the directories it refuses.

use std::path::Path;

use miden_node_utils::genesis::read_genesis_block;
use miden_protocol::asset::AssetId;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_testing::{Auth, MockChainBuilder};
use rstest::rstest;

use super::*;

/// Writes a native faucet and a funding wallet under `root` and returns a command that builds the
/// genesis block from them into `root/genesis` and `root/accounts`.
fn command(root: &Path, validator_keys: Vec<PublicKey>) -> anyhow::Result<BuildCommand> {
    let mut builder = MockChainBuilder::new();
    let funding_account = builder.add_existing_wallet(Auth::basic_ecdsa())?;
    let native_faucet =
        builder.add_existing_basic_faucet(Auth::basic_ecdsa(), "USDCX", 1_000_000, Some(1_000))?;
    let funding_path = root.join("funding.mac");
    let faucet_path = root.join("native.mac");
    AccountFile::new(funding_account, vec![]).write(&funding_path)?;
    AccountFile::new(native_faucet, vec![]).write(&faucet_path)?;
    Ok(BuildCommand {
        genesis_block_directory: root.join("genesis"),
        accounts_directory: root.join("accounts"),
        accounts_config: None,
        native_faucet: faucet_path,
        funding_account: funding_path,
        verification_base_fee: 7,
        timestamp: 1_717_344_256,
        validator_keys,
        validator_quorum: None,
    })
}

fn genesis_file(root: &Path) -> PathBuf {
    root.join("genesis").join(GENESIS_BLOCK_FILE_NAME)
}

#[rstest]
#[case::all_by_default(None, 3)]
#[case::explicit_quorum(Some(2), 2)]
fn build_commits_the_initial_validator_quorum(
    #[case] quorum: Option<u16>,
    #[case] expected: u16,
) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let keys = (0..3).map(|_| SigningKey::new().public_key()).collect();
    let mut command = command(root.path(), keys)?;
    command.validator_quorum = quorum;
    command.execute()?;

    let block = read_genesis_block(&genesis_file(root.path()))?;
    let config = block.inner().header().validator_config();
    assert_eq!(config.len(), 3);
    assert_eq!(config.quorum(), expected);
    Ok(())
}

#[rstest]
#[case::zero(0)]
#[case::exceeds_validator_count(2)]
fn build_rejects_an_out_of_range_quorum(#[case] quorum: u16) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let mut command = command(root.path(), vec![SigningKey::new().public_key()])?;
    command.validator_quorum = Some(quorum);

    let error = command.execute().expect_err("an invalid quorum must be rejected");
    assert!(
        format!("{error:#}").contains("must be between 1 and the validator count"),
        "{error:#}"
    );
    assert!(!genesis_file(root.path()).exists());
    Ok(())
}

#[test]
fn genesis_publishes_the_native_faucet_code() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let command = command(root.path(), vec![SigningKey::new().public_key()])?;
    let faucet = crate::test_utils::genesis_faucet();
    AccountFile::new(faucet.clone(), vec![]).write(&command.native_faucet)?;
    command.execute()?;

    let genesis = read_genesis_block(&genesis_file(root.path()))?;
    let patch = genesis.inner().body().code_patch();
    for root in faucet.code().procedure_roots() {
        assert!(patch.mast().local_procedure_digests().any(|digest| digest == root));
    }
    assert!(patch.dependencies().is_empty());
    Ok(())
}

#[test]
fn build_imports_required_accounts_and_exports_additional_wallets() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let key = SigningKey::new().public_key();
    let mut command = command(root.path(), vec![key])?;
    let native_id = AccountFile::read(&command.native_faucet)?.account().id();
    let funding = AccountFile::read(&command.funding_account)?.account().clone();
    let config = root.path().join("extra.toml");
    fs_err::write(
        &config,
        "[[wallet]]\nname = 'extra'\naccount_type = 'public'\nassets = [{ symbol = 'USDCX', amount = 40 }]\n",
    )?;
    command.accounts_config = Some(config);
    command.execute()?;

    let genesis = read_genesis_block(&genesis_file(root.path()))?;
    assert_eq!(genesis.protocol_config().fee_asset_id().faucet_id(), native_id);
    assert_eq!(genesis.inner().header().fee_parameters().verification_base_fee(), 7);
    assert_eq!(genesis.inner().header().timestamp(), 1_717_344_256);
    assert!(genesis.inner().body().updated_accounts().iter().any(|update| {
        update.account_id() == funding.id()
            && update.final_state_commitment() == funding.to_commitment()
    }));
    let extra = AccountFile::read(root.path().join("accounts/extra.mac"))?;
    assert_eq!(
        extra.account().vault().get_balance(AssetId::new_fungible(native_id))?.as_u64(),
        40
    );
    assert_eq!(extra.auth_secret_keys().len(), 1);
    Ok(())
}

#[test]
fn build_refuses_a_non_empty_genesis_directory() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let key = SigningKey::new().public_key();
    let command = command(root.path(), vec![key])?;
    fs_err::create_dir(&command.genesis_block_directory)?;
    fs_err::write(command.genesis_block_directory.join("stale"), b"")?;

    let error = command.execute().expect_err("a non-empty genesis directory must be rejected");
    assert!(format!("{error:#}").contains("is not empty"), "{error:#}");
    assert!(!genesis_file(root.path()).exists());
    Ok(())
}
