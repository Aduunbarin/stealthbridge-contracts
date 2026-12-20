//! StealthBridge business treasury account (profile `treasury-v1`).
//!
//! An OpenZeppelin `stellar-accounts` v0.8.0 smart account for a team. Its
//! shape is fixed at construction and narrowed to one job: let several
//! approvers together put the treasury's money into, and move it within, the
//! locked Stellar Private Payments pools.
//!
//! Two roles, each with its own signers and its own threshold, never below 2:
//!
//! * **Approvers** authorise payments. One `CallContract(pool)` rule per
//!   locked pool and one `CallContract(token)` rule per pool token, all with
//!   OpenZeppelin's threshold policy; token rules also carry its rolling
//!   spending limit.
//! * **Admins** change who the signers are, the thresholds and the limits. One
//!   `CallContract(self)` rule with the threshold policy. Admins can't spend
//!   as admins, but enough of them can appoint approvers.
//!
//! A person who only prepares payments ("maker") is not a signer and does not
//! appear on the ledger: requests are kept off-chain, and nothing moves
//! without the approvers.
//!
//! A signer is a member's passkey (through the bound WebAuthn verifier) or
//! their Stellar wallet (G account). On top of OpenZeppelin's rule matching,
//! `__check_auth` refuses any other shape before a signature is checked. One
//! approval covers exactly one of:
//!
//! * `transact` on a locked pool, alone;
//! * `transact` on a locked pool with the `transfer(self, pool, amount)` it
//!   pulls, `amount` up to the per-payment limit;
//! * one of this account's own admin functions.
//!
//! There is no upgrade, no generic rule management and no `execute`. If fewer
//! admins than their threshold still have their keys, the members can't be
//! changed any more; if fewer approvers do, the treasury can't pay until the
//! admins appoint new ones.
//!
//! The account hides nothing by itself: its address, its signers, who
//! approved, its deposits and withdrawals are public. Privacy comes only from
//! the shielded pool.
#![no_std]

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contractclient, contracterror, contractimpl, contracttype,
    crypto::Hash,
    panic_with_error, symbol_short, Address, BytesN, Env, Executable, IntoVal, Map, String, Symbol,
    TryFromVal, Val, Vec,
};
use stellar_accounts::{
    policies::{
        simple_threshold::SimpleThresholdAccountParams, spending_limit::SpendingLimitAccountParams,
    },
    smart_account::{
        add_context_rule, add_signer, do_check_auth, get_context_rule, get_context_rules_count,
        get_signer_id, remove_signer, AuthDigestPreimage, AuthPayload, ContextRule,
        ContextRuleType, Signer, SmartAccountError,
    },
};

/// ~1 day at 5 s per ledger (OpenZeppelin's `DAY_IN_LEDGERS`).
pub const DAY_IN_LEDGERS: u32 = 17_280;
const INSTANCE_TTL_THRESHOLD: u32 = 29 * DAY_IN_LEDGERS;
const INSTANCE_TTL_EXTEND: u32 = 30 * DAY_IN_LEDGERS;
/// A passkey's key data: 65-byte uncompressed P-256 point, then the credential id.
const P256_UNCOMPRESSED_LEN: u32 = 65;
/// OpenZeppelin's `MAX_EXTERNAL_KEY_SIZE`.
const MAX_KEY_DATA_LEN: u32 = 256;
const MAX_POOLS: u32 = 8;
/// No role can ever act with a single signature.
pub const MIN_THRESHOLD: u32 = 2;

/// A pool the treasury may use, and the token its deposits pull.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockedPool {
    pub pool: Address,
    pub token: Address,
}

/// Limits for one token, in token units.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most one approved payment can move out of the public balance.
    pub per_payment: i128,
    /// The most that can leave in any `period_ledgers`.
    pub per_period: i128,
}

#[contracttype]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Role {
    Approver = 0,
    Admin = 1,
}

/// A role's signers and how many of them must sign.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Team {
    pub signers: Vec<Signer>,
    pub threshold: u32,
}

/// The contracts the treasury is bound to.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bindings {
    pub passkey_verifier: Address,
    pub threshold_policy: Address,
    pub spending_limit_policy: Address,
    /// Every pool must run this code (the locked pool WASM).
    pub pool_wasm_hash: BytesN<32>,
}

/// What the account was built with, and the rule id for each context.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    pub bindings: Bindings,
    pub period_ledgers: u32,
    pub pools: Vec<LockedPool>,
    /// pool -> its `CallContract(pool)` rule id.
    pub pool_rules: Map<Address, u32>,
    /// token -> its `CallContract(token)` rule id.
    pub token_rules: Map<Address, u32>,
    pub admin_rule: u32,
    /// token -> limits.
    pub limits: Map<Address, Limits>,
}

#[contracttype]
enum DataKey {
    Profile,
}

/// Profile errors. Codes start at 4200, clear of OpenZeppelin's 3000-3299 and
/// the personal profile's 4100s.
#[contracterror]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum TreasuryError {
    /// What is to be authorised is not one of the shapes this profile allows.
    ContextNotAllowed = 4200,
    /// A call on a locked pool other than `transact`.
    PoolFunctionNotAllowed = 4201,
    /// A token call other than the `transfer` from this account that the
    /// `transact` next to it pulls.
    TransferNotAllowed = 4202,
    /// A payment above the per-payment limit.
    PaymentLimitExceeded = 4203,
    /// A call on the account other than its admin functions.
    AccountFunctionNotAllowed = 4204,
    /// Constructor: no pools, too many, or a duplicate.
    InvalidPools = 4205,
    /// Constructor: a pool does not run the locked pool code.
    PoolCodeMismatch = 4206,
    /// Limits are missing, not positive, or per payment above per period.
    InvalidLimits = 4207,
    /// A threshold below 2, or above the number of signers.
    InvalidThreshold = 4208,
    /// A signer that is neither a passkey of the bound verifier nor an
    /// existing Stellar account (G…).
    InvalidSigner = 4209,
    /// `context_rule_ids` does not have one id per context.
    RuleIdsMismatch = 4210,
}

#[contractclient(name = "ThresholdPolicyClient")]
#[allow(dead_code)]
trait ThresholdPolicy {
    fn get_threshold(e: Env, context_rule_id: u32, smart_account: Address) -> u32;
    fn set_threshold(e: Env, threshold: u32, context_rule: ContextRule, smart_account: Address);
}

#[contractclient(name = "SpendingLimitPolicyClient")]
#[allow(dead_code)]
trait SpendingLimitPolicy {
    fn set_spending_limit(
        e: Env,
        spending_limit: i128,
        context_rule: ContextRule,
        smart_account: Address,
    );
}

#[contract]
pub struct TreasuryAccount;

#[contractimpl]
impl TreasuryAccount {
    /// Binds the whole configuration. Later, only the admins together can
    /// change signers, thresholds and limits; pools and bindings never change.
    pub fn __constructor(
        e: Env,
        approvers: Team,
        admins: Team,
        pools: Vec<LockedPool>,
        limits: Map<Address, Limits>,
        period_ledgers: u32,
        bindings: Bindings,
    ) {
        if pools.is_empty() || pools.len() > MAX_POOLS {
            panic_with_error!(&e, TreasuryError::InvalidPools);
        }
        if period_ledgers == 0 {
            panic_with_error!(&e, TreasuryError::InvalidLimits);
        }
        for team in [&approvers, &admins] {
            validate_threshold(&e, team.threshold, team.signers.len());
            for signer in team.signers.iter() {
                validate_signer(&e, &bindings, &signer);
            }
        }

        let approve: Val = SimpleThresholdAccountParams {
            threshold: approvers.threshold,
        }
        .into_val(&e);
        let mut pool_rules: Map<Address, u32> = Map::new(&e);
        let mut token_rules: Map<Address, u32> = Map::new(&e);

        for locked in pools.iter() {
            if pool_rules.contains_key(locked.pool.clone()) {
                panic_with_error!(&e, TreasuryError::InvalidPools);
            }
            if locked.pool.executable() != Some(Executable::Wasm(bindings.pool_wasm_hash.clone())) {
                panic_with_error!(&e, TreasuryError::PoolCodeMismatch);
            }
            let mut policies: Map<Address, Val> = Map::new(&e);
            policies.set(bindings.threshold_policy.clone(), approve);
            let rule = add_context_rule(
                &e,
                &ContextRuleType::CallContract(locked.pool.clone()),
                &String::from_str(&e, "pool-transact"),
                None,
                &approvers.signers,
                &policies,
            );
            pool_rules.set(locked.pool.clone(), rule.id);

            if !token_rules.contains_key(locked.token.clone()) {
                let limit = limits
                    .get(locked.token.clone())
                    .unwrap_or_else(|| panic_with_error!(&e, TreasuryError::InvalidLimits));
                validate_limits(&e, &limit);
                policies.set(
                    bindings.spending_limit_policy.clone(),
                    SpendingLimitAccountParams {
                        spending_limit: limit.per_period,
                        period_ledgers,
                    }
                    .into_val(&e),
                );
                let rule = add_context_rule(
                    &e,
                    &ContextRuleType::CallContract(locked.token.clone()),
                    &String::from_str(&e, "pool-deposit"),
                    None,
                    &approvers.signers,
                    &policies,
                );
                token_rules.set(locked.token.clone(), rule.id);
            }
        }
        if limits.len() != token_rules.len() {
            panic_with_error!(&e, TreasuryError::InvalidLimits);
        }

        let mut policies: Map<Address, Val> = Map::new(&e);
        policies.set(
            bindings.threshold_policy.clone(),
            SimpleThresholdAccountParams {
                threshold: admins.threshold,
            }
            .into_val(&e),
        );
        let admin = add_context_rule(
            &e,
            &ContextRuleType::CallContract(e.current_contract_address()),
            &String::from_str(&e, "admin"),
            None,
            &admins.signers,
            &policies,
        );

        write_profile(
            &e,
            &Profile {
                bindings,
                period_ledgers,
                pools,
                pool_rules,
                token_rules,
                admin_rule: admin.id,
                limits,
            },
        );
        extend_instance(&e);
    }

    /// Adds a signer to a role. The role's threshold stays the same.
    pub fn add_member(e: Env, role: Role, signer: Signer) {
        e.current_contract_address().require_auth();
        let profile = read_profile(&e);
        validate_signer(&e, &profile.bindings, &signer);
        for rule_id in role_rules(&e, &profile, role).iter() {
            add_signer(&e, rule_id, &signer);
        }
    }

    /// Removes a signer from a role, at once: approvals it already signed
    /// stop working. Refused when the threshold could no longer be met.
    pub fn remove_member(e: Env, role: Role, signer: Signer) {
        e.current_contract_address().require_auth();
        let profile = read_profile(&e);
        let rules = role_rules(&e, &profile, role);
        let team = read_team(&e, &profile, role);
        if team.signers.len() <= team.threshold {
            panic_with_error!(&e, TreasuryError::InvalidThreshold);
        }
        let id = get_signer_id(&e, &signer);
        for rule_id in rules.iter() {
            remove_signer(&e, rule_id, id);
        }
    }

    /// Sets how many of a role's signers must sign (at least 2).
    pub fn set_threshold(e: Env, role: Role, threshold: u32) {
        e.current_contract_address().require_auth();
        let profile = read_profile(&e);
        let policy = ThresholdPolicyClient::new(&e, &profile.bindings.threshold_policy);
        for rule_id in role_rules(&e, &profile, role).iter() {
            let rule = get_context_rule(&e, rule_id);
            validate_threshold(&e, threshold, rule.signers.len());
            policy.set_threshold(&threshold, &rule, &e.current_contract_address());
        }
    }

    /// Sets a token's limits. What was already spent in the period still counts.
    pub fn set_limits(e: Env, token: Address, limits: Limits) {
        e.current_contract_address().require_auth();
        validate_limits(&e, &limits);
        let mut profile = read_profile(&e);
        let rule_id = profile
            .token_rules
            .get(token.clone())
            .unwrap_or_else(|| panic_with_error!(&e, TreasuryError::InvalidLimits));
        SpendingLimitPolicyClient::new(&e, &profile.bindings.spending_limit_policy)
            .set_spending_limit(
                &limits.per_period,
                &get_context_rule(&e, rule_id),
                &e.current_contract_address(),
            );
        profile.limits.set(token, limits);
        write_profile(&e, &profile);
    }

    /// The bound configuration, the limits and the rule id for each context.
    pub fn profile(e: Env) -> Profile {
        read_profile(&e)
    }

    /// A role's signers and threshold.
    pub fn team(e: Env, role: Role) -> Team {
        read_team(&e, &read_profile(&e), role)
    }

    pub fn get_context_rule(e: Env, context_rule_id: u32) -> ContextRule {
        get_context_rule(&e, context_rule_id)
    }

    pub fn get_context_rules_count(e: Env) -> u32 {
        get_context_rules_count(&e)
    }

    /// The digest a passkey signs; simulate it to check a client's own
    /// computation.
    pub fn auth_digest(e: Env, preimage: AuthDigestPreimage) -> BytesN<32> {
        preimage.digest(&e)
    }
}

#[contractimpl]
impl CustomAccountInterface for TreasuryAccount {
    type Error = SmartAccountError;
    type Signature = AuthPayload;

    fn __check_auth(
        e: Env,
        signature_payload: Hash<32>,
        signatures: AuthPayload,
        auth_contexts: Vec<Context>,
    ) -> Result<(), SmartAccountError> {
        extend_instance(&e);
        if signatures.context_rule_ids.len() != auth_contexts.len() {
            panic_with_error!(&e, TreasuryError::RuleIdsMismatch);
        }
        check_shape(&e, &read_profile(&e), &auth_contexts);
        do_check_auth(&e, &signature_payload, &signatures, &auth_contexts)
    }
}

fn read_profile(e: &Env) -> Profile {
    e.storage()
        .instance()
        .get(&DataKey::Profile)
        .unwrap_or_else(|| panic_with_error!(e, TreasuryError::ContextNotAllowed))
}

fn write_profile(e: &Env, profile: &Profile) {
    e.storage().instance().set(&DataKey::Profile, profile);
}

fn extend_instance(e: &Env) {
    e.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
}

/// The rules that hold a role's signers. Approver rules always carry the same
/// signers and threshold as each other.
fn role_rules(e: &Env, profile: &Profile, role: Role) -> Vec<u32> {
    match role {
        Role::Admin => Vec::from_array(e, [profile.admin_rule]),
        Role::Approver => {
            let mut ids = profile.pool_rules.values();
            ids.append(&profile.token_rules.values());
            ids
        }
    }
}

fn read_team(e: &Env, profile: &Profile, role: Role) -> Team {
    let rule_id = role_rules(e, profile, role).get_unchecked(0);
    Team {
        signers: get_context_rule(e, rule_id).signers,
        threshold: ThresholdPolicyClient::new(e, &profile.bindings.threshold_policy)
            .get_threshold(&rule_id, &e.current_contract_address()),
    }
}

fn validate_threshold(e: &Env, threshold: u32, signers: u32) {
    if threshold < MIN_THRESHOLD || threshold > signers {
        panic_with_error!(e, TreasuryError::InvalidThreshold);
    }
}

fn validate_limits(e: &Env, limits: &Limits) {
    if limits.per_payment <= 0 || limits.per_payment > limits.per_period {
        panic_with_error!(e, TreasuryError::InvalidLimits);
    }
}

/// OpenZeppelin refuses the same key twice in one role (passkeys by their
/// public key, whatever the credential id).
fn validate_signer(e: &Env, bindings: &Bindings, signer: &Signer) {
    let valid = match signer {
        Signer::External(verifier, key) => {
            *verifier == bindings.passkey_verifier
                && key.len() >= P256_UNCOMPRESSED_LEN
                && key.len() <= MAX_KEY_DATA_LEN
                && key.get(0) == Some(0x04)
        }
        Signer::Delegated(wallet) => wallet.executable() == Some(Executable::Account),
    };
    if !valid {
        panic_with_error!(e, TreasuryError::InvalidSigner);
    }
}

/// Refuses anything but the shapes in the module docs.
fn check_shape(e: &Env, profile: &Profile, contexts: &Vec<Context>) {
    let (contract, fn_name, _) = call(e, contexts.get(0));

    if contract == e.current_contract_address() {
        let admin_function = ["add_member", "remove_member", "set_threshold", "set_limits"]
            .iter()
            .any(|f| fn_name == Symbol::new(e, f));
        if !admin_function {
            panic_with_error!(e, TreasuryError::AccountFunctionNotAllowed);
        }
        if contexts.len() != 1 {
            panic_with_error!(e, TreasuryError::ContextNotAllowed);
        }
        return;
    }

    let locked = profile
        .pools
        .iter()
        .find(|p| p.pool == contract)
        .unwrap_or_else(|| panic_with_error!(e, TreasuryError::ContextNotAllowed));
    if fn_name != symbol_short!("transact") {
        panic_with_error!(e, TreasuryError::PoolFunctionNotAllowed);
    }
    match contexts.len() {
        1 => {}
        2 => check_deposit_transfer(e, profile, &locked, contexts.get(1)),
        _ => panic_with_error!(e, TreasuryError::ContextNotAllowed),
    }
}

fn check_deposit_transfer(
    e: &Env,
    profile: &Profile,
    locked: &LockedPool,
    context: Option<Context>,
) {
    let (contract, fn_name, args) = call(e, context);
    let address = |i: u32| {
        args.get(i)
            .and_then(|v| Address::try_from_val(e, &v).ok())
            .unwrap_or_else(|| panic_with_error!(e, TreasuryError::TransferNotAllowed))
    };
    if contract != locked.token
        || fn_name != symbol_short!("transfer")
        || args.len() != 3
        || address(0) != e.current_contract_address()
        || address(1) != locked.pool
    {
        panic_with_error!(e, TreasuryError::TransferNotAllowed);
    }
    let amount = args
        .get(2)
        .and_then(|v| i128::try_from_val(e, &v).ok())
        .unwrap_or_else(|| panic_with_error!(e, TreasuryError::TransferNotAllowed));
    let limit = profile
        .limits
        .get(locked.token.clone())
        .unwrap_or_else(|| panic_with_error!(e, TreasuryError::InvalidLimits));
    if amount > limit.per_payment {
        panic_with_error!(e, TreasuryError::PaymentLimitExceeded);
    }
}

fn call(e: &Env, context: Option<Context>) -> (Address, Symbol, Vec<Val>) {
    match context {
        Some(Context::Contract(ContractContext {
            contract,
            fn_name,
            args,
        })) => (contract, fn_name, args),
        _ => panic_with_error!(e, TreasuryError::ContextNotAllowed),
    }
}
