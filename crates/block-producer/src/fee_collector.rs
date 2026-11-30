use miden_node_proto::domain::account::GetAccountRequest;
use miden_node_store::state::State;
use miden_objects::account_file::AccountFile;
use miden_protocol::ONE;
use miden_protocol::account::Account;

#[cfg(test)]
mod tests;

mod deployment;
pub use deployment::deploy_fee_collector;

mod transaction;
pub(crate) use transaction::FeeCollectorTransactionBuilder;

mod faucet;

/// Checks the collector's committed state and loads its deployed nonce.
pub(crate) async fn load_deployed_collector(
    state: &State,
    account_file: AccountFile,
) -> anyhow::Result<AccountFile> {
    let (mut account, auth_secret_keys) = account_file.into_parts();
    account.set_nonce(ONE)?;
    anyhow::ensure!(
        collector_is_deployed(state, &account).await?,
        "fee collector is not deployed; use miden-node fee-collector deploy",
    );
    Ok(AccountFile::new(account, auth_secret_keys))
}

async fn collector_is_deployed(state: &State, account: &Account) -> anyhow::Result<bool> {
    let response = state
        .view()
        .get_account(GetAccountRequest {
            account_id: account.id(),
            block_num: None,
            details: None,
        })
        .await?;
    if response.witness.state_commitment().is_empty() {
        return Ok(false);
    }
    anyhow::ensure!(
        response.witness.state_commitment() == account.to_commitment(),
        "fee collector account file does not match the deployed account",
    );
    Ok(true)
}
