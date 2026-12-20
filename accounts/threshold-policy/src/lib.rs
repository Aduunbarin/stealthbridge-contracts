//! N-of-M approval policy for StealthBridge treasury accounts.
//!
//! A thin contract around the audited library module
//! `stellar_accounts::policies::simple_threshold` (OpenZeppelin
//! stellar-contracts v0.8.0, commit ddc327eb), in the same shape as our
//! `spending-limit-policy`. No logic of its own.
//!
//! Per (account, context rule) it keeps how many of the rule's signers must
//! sign. Every state change needs the account's own authorisation.
#![no_std]

use soroban_sdk::{auth::Context, contract, contractimpl, Address, Env, Vec};
use stellar_accounts::{
    policies::{simple_threshold, Policy},
    smart_account::{ContextRule, Signer},
};

#[contract]
pub struct ThresholdPolicyContract;

#[contractimpl]
impl Policy for ThresholdPolicyContract {
    type AccountParams = simple_threshold::SimpleThresholdAccountParams;

    fn enforce(
        e: &Env,
        context: Context,
        authenticated_signers: Vec<Signer>,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        simple_threshold::enforce(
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
        simple_threshold::install(e, &install_params, &context_rule, &smart_account)
    }

    fn uninstall(e: &Env, context_rule: ContextRule, smart_account: Address) {
        simple_threshold::uninstall(e, &context_rule, &smart_account)
    }
}

#[contractimpl]
impl ThresholdPolicyContract {
    /// How many signers an account's rule needs.
    pub fn get_threshold(e: Env, context_rule_id: u32, smart_account: Address) -> u32 {
        simple_threshold::get_threshold(&e, context_rule_id, &smart_account)
    }

    /// Changes the threshold; needs the account's own authorisation.
    pub fn set_threshold(
        e: Env,
        threshold: u32,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        simple_threshold::set_threshold(&e, threshold, &context_rule, &smart_account)
    }
}
