//! Rolling spending-limit policy for StealthBridge passkey accounts.
//!
//! This is OpenZeppelin's `examples/multisig-smart-account/spending-limit-policy`
//! contract from stellar-contracts v0.8.0 (commit ddc327eb, MIT), unchanged
//! apart from this header. The logic is the audited library module
//! `stellar_accounts::policies::spending_limit` (v0.8.0 audit scope:
//! `packages/accounts/src/policies/spending_limit.rs`).
//!
//! Per (account, context rule) it keeps a rolling window of `transfer`
//! amounts and refuses a transfer that would take the window total over the
//! limit. It only accepts `CallContract` rules, and every state change needs
//! the account's own authorisation, so a limit set at account construction
//! can only change if the account authorises it.
#![no_std]

use soroban_sdk::{auth::Context, contract, contractimpl, Address, Env, Vec};
use stellar_accounts::{
    policies::{spending_limit, Policy},
    smart_account::{ContextRule, Signer},
};

#[contract]
pub struct SpendingLimitPolicyContract;

#[contractimpl]
impl Policy for SpendingLimitPolicyContract {
    type AccountParams = spending_limit::SpendingLimitAccountParams;

    fn enforce(
        e: &Env,
        context: Context,
        authenticated_signers: Vec<Signer>,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        spending_limit::enforce(
            e,
            &context,
            &authenticated_signers,
            &context_rule,
            &smart_account,
        )
    }

    fn install(
        e: &Env,
        install_params: Self::AccountParams,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        spending_limit::install(e, &install_params, &context_rule, &smart_account)
    }

    fn uninstall(e: &Env, context_rule: ContextRule, smart_account: Address) {
        spending_limit::uninstall(e, &context_rule, &smart_account)
    }
}

#[contractimpl]
impl SpendingLimitPolicyContract {
    /// Limit, period and the spending history for an account's rule.
    pub fn get_spending_limit_data(
        e: Env,
        context_rule_id: u32,
        smart_account: Address,
    ) -> spending_limit::SpendingLimitData {
        spending_limit::get_spending_limit_data(&e, context_rule_id, &smart_account)
    }

    /// Changes the limit; needs the account's own authorisation.
    pub fn set_spending_limit(
        e: Env,
        spending_limit: i128,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        spending_limit::set_spending_limit(&e, spending_limit, &context_rule, &smart_account)
    }
}
