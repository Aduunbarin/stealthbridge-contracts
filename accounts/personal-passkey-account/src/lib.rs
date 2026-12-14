//! StealthBridge personal passkey account (profile `personal-passkey-v1`).
//!
//! An OpenZeppelin `stellar-accounts` v0.8.0 smart account whose rules are
//! fixed at construction and narrowed to one job: let a device passkey put
//! money into, and move it within, the locked Stellar Private Payments pools.
//!
//! Context rules (created in `__constructor`, ids in [`Profile`]):
//!
//! * one `CallContract(pool)` rule per locked pool, signer = the passkey;
//! * one `CallContract(token)` rule per pool token, signer = the passkey, with
//!   OpenZeppelin's spending-limit policy (daily limit per token);
//! * one `CallContract(self)` rule, signer = `Delegated(guardian)`, the user's
//!   own Stellar wallet (G account).
//!
//! On top of OpenZeppelin's rule matching (`do_check_auth`), `__check_auth`
//! refuses any context outside this shape before a signature is checked:
//!
//! * on a locked pool, only `transact`;
//! * on a pool token, only `transfer(self, pool, amount)` to a locked pool of
//!   that token, and only next to that pool's `transact` in the same
//!   authorisation (the nested deposit transfer, never a bare transfer);
//! * on the account itself, only `rotate_passkey`;
//! * nothing else: no other contract, no contract creation.
//!
//! The guardian can only replace the passkey (`rotate_passkey`). It is not a
//! signer of any pool or token rule, so it cannot spend. There is no upgrade,
//! no generic rule management and no `execute` entry point.
//!
//! The account hides nothing by itself: its address, deposits and
//! withdrawals are public. Privacy comes only from the shielded pool.
#![no_std]

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    map, panic_with_error, symbol_short, vec, Address, Bytes, BytesN, Env, Executable, IntoVal,
    Map, String, Symbol, TryFromVal, Val, Vec,
};
use stellar_accounts::{
    policies::spending_limit::SpendingLimitAccountParams,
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

/// A pool the passkey may use, and the token its deposits pull.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockedPool {
    pub pool: Address,
    pub token: Address,
}

/// What the account was built with, and the rule id for each context.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    pub guardian: Address,
    pub passkey_verifier: Address,
    pub spending_limit_policy: Address,
    pub pool_wasm_hash: BytesN<32>,
    pub period_ledgers: u32,
    pub pools: Vec<LockedPool>,
    /// pool -> its `CallContract(pool)` rule id.
    pub pool_rules: Map<Address, u32>,
    /// token -> its `CallContract(token)` rule id (spending limit).
    pub token_rules: Map<Address, u32>,
    pub recovery_rule: u32,
    /// The current passkey signer.
    pub passkey: Signer,
}

#[contracttype]
enum DataKey {
    Profile,
}

/// Profile errors. Codes start at 4100, clear of OpenZeppelin's 3000-3299.
#[contracterror]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ProfileError {
    /// A context is outside what this profile allows.
    ContextNotAllowed = 4100,
    /// A call on a locked pool other than `transact`.
    PoolFunctionNotAllowed = 4101,
    /// A token call other than `transfer` from this account to a locked pool
    /// of that token.
    TransferNotAllowed = 4102,
    /// A token transfer to a pool without that pool's `transact` in the same
    /// authorisation.
    TransferWithoutTransact = 4103,
    /// A call on the account other than `rotate_passkey`.
    AccountFunctionNotAllowed = 4104,
    /// Constructor: no pools, too many, or a duplicate.
    InvalidPools = 4105,
    /// Constructor: a pool does not run the locked pool code.
    PoolCodeMismatch = 4106,
    /// Constructor: the guardian is not an existing Stellar account (G…).
    GuardianNotAccount = 4107,
    /// Constructor: a token has no daily limit, a limit has no pool, or a
    /// limit or period is not positive.
    InvalidLimits = 4108,
    /// Passkey key data is not a 65-byte uncompressed P-256 point (plus an
    /// optional credential id) within the size limit.
    InvalidPasskey = 4109,
    /// `context_rule_ids` does not have one id per context.
    RuleIdsMismatch = 4110,
}

/// Emitted when the guardian replaces the passkey.
#[contractevent]
#[derive(Clone, Debug)]
pub struct PasskeyRotated {
    pub old_key: Bytes,
    pub new_key: Bytes,
}

#[contract]
pub struct PersonalPasskeyAccount;

#[contractimpl]
impl PersonalPasskeyAccount {
    /// Binds the whole configuration. Nothing here can change later except the
    /// passkey (through the guardian).
    ///
    /// * `passkey` - P-256 public key (65 bytes, uncompressed) || credential id.
    /// * `passkey_verifier` - WebAuthn verifier contract for the passkey.
    /// * `guardian` - the user's own Stellar account (G…), recovery only.
    /// * `pools` - the locked pools and their tokens.
    /// * `pool_wasm_hash` - every pool must run this code (the locked pool WASM).
    /// * `spending_limit_policy` - OpenZeppelin spending-limit policy contract.
    /// * `daily_limits` - token -> limit (token units) per `period_ledgers`.
    #[allow(clippy::too_many_arguments)]
    pub fn __constructor(
        e: Env,
        passkey: Bytes,
        passkey_verifier: Address,
        guardian: Address,
        pools: Vec<LockedPool>,
        pool_wasm_hash: BytesN<32>,
        spending_limit_policy: Address,
        daily_limits: Map<Address, i128>,
        period_ledgers: u32,
    ) {
        validate_passkey(&e, &passkey);
        if guardian.executable() != Some(Executable::Account) {
            panic_with_error!(&e, ProfileError::GuardianNotAccount);
        }
        if pools.is_empty() || pools.len() > MAX_POOLS {
            panic_with_error!(&e, ProfileError::InvalidPools);
        }
        if period_ledgers == 0 {
            panic_with_error!(&e, ProfileError::InvalidLimits);
        }

        let passkey_signer = Signer::External(passkey_verifier.clone(), passkey);
        let signers = vec![&e, passkey_signer.clone()];
        let mut pool_rules: Map<Address, u32> = Map::new(&e);
        let mut token_rules: Map<Address, u32> = Map::new(&e);

        for (i, locked) in pools.iter().enumerate() {
            if pool_rules.contains_key(locked.pool.clone()) {
                panic_with_error!(&e, ProfileError::InvalidPools);
            }
            if locked.pool.executable() != Some(Executable::Wasm(pool_wasm_hash.clone())) {
                panic_with_error!(&e, ProfileError::PoolCodeMismatch);
            }
            let rule = add_context_rule(
                &e,
                &ContextRuleType::CallContract(locked.pool.clone()),
                &indexed_name(&e, b"pool-transact-", i as u32),
                None,
                &signers,
                &Map::new(&e),
            );
            pool_rules.set(locked.pool.clone(), rule.id);

            if !token_rules.contains_key(locked.token.clone()) {
                let limit = daily_limits
                    .get(locked.token.clone())
                    .unwrap_or_else(|| panic_with_error!(&e, ProfileError::InvalidLimits));
                if limit <= 0 {
                    panic_with_error!(&e, ProfileError::InvalidLimits);
                }
                let params: Val = SpendingLimitAccountParams {
                    spending_limit: limit,
                    period_ledgers,
                }
                .into_val(&e);
                let rule = add_context_rule(
                    &e,
                    &ContextRuleType::CallContract(locked.token.clone()),
                    &indexed_name(&e, b"pool-deposit-", token_rules.len()),
                    None,
                    &signers,
                    &map![&e, (spending_limit_policy.clone(), params)],
                );
                token_rules.set(locked.token.clone(), rule.id);
            }
        }
        if daily_limits.len() != token_rules.len() {
            panic_with_error!(&e, ProfileError::InvalidLimits);
        }

        let recovery = add_context_rule(
            &e,
            &ContextRuleType::CallContract(e.current_contract_address()),
            &String::from_str(&e, "guardian-recovery"),
            None,
            &vec![&e, Signer::Delegated(guardian.clone())],
            &Map::new(&e),
        );

        let profile = Profile {
            guardian,
            passkey_verifier,
            spending_limit_policy,
            pool_wasm_hash,
            period_ledgers,
            pools,
            pool_rules,
            token_rules,
            recovery_rule: recovery.id,
            passkey: passkey_signer,
        };
        e.storage().instance().set(&DataKey::Profile, &profile);
        e.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
    }

    /// Replaces the passkey on every pool and deposit rule. Only the guardian
    /// rule authorises calls on the account, so only the guardian can call this.
    pub fn rotate_passkey(e: Env, new_passkey: Bytes) {
        e.current_contract_address().require_auth();
        validate_passkey(&e, &new_passkey);

        let mut profile = read_profile(&e);
        let old = profile.passkey.clone();
        let new = Signer::External(profile.passkey_verifier.clone(), new_passkey.clone());
        let old_id = get_signer_id(&e, &old);

        let rules = passkey_rule_ids(&e, &profile);
        for rule_id in rules.iter() {
            // Add first: a pool rule has no policy, so it may never be left
            // without a signer.
            add_signer(&e, rule_id, &new);
        }
        for rule_id in rules.iter() {
            remove_signer(&e, rule_id, old_id);
        }

        let old_key = match old {
            Signer::External(_, key) => key,
            Signer::Delegated(_) => Bytes::new(&e),
        };
        profile.passkey = new;
        e.storage().instance().set(&DataKey::Profile, &profile);
        PasskeyRotated {
            old_key,
            new_key: new_passkey,
        }
        .publish(&e);
    }

    /// The bound configuration and the rule id to use for each context.
    pub fn profile(e: Env) -> Profile {
        read_profile(&e)
    }

    pub fn get_context_rule(e: Env, context_rule_id: u32) -> ContextRule {
        get_context_rule(&e, context_rule_id)
    }

    pub fn get_context_rules_count(e: Env) -> u32 {
        get_context_rules_count(&e)
    }

    /// The digest an `External` signer (the passkey) signs; simulate it to
    /// check a client's own computation.
    pub fn auth_digest(e: Env, preimage: AuthDigestPreimage) -> BytesN<32> {
        preimage.digest(&e)
    }
}

#[contractimpl]
impl CustomAccountInterface for PersonalPasskeyAccount {
    type Error = SmartAccountError;
    type Signature = AuthPayload;

    fn __check_auth(
        e: Env,
        signature_payload: Hash<32>,
        signatures: AuthPayload,
        auth_contexts: Vec<Context>,
    ) -> Result<(), SmartAccountError> {
        let profile = read_profile(&e);
        e.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
        if signatures.context_rule_ids.len() != auth_contexts.len() {
            panic_with_error!(&e, ProfileError::RuleIdsMismatch);
        }
        for context in auth_contexts.iter() {
            check_context_shape(&e, &profile, &context, &auth_contexts);
        }
        do_check_auth(&e, &signature_payload, &signatures, &auth_contexts)
    }
}

fn read_profile(e: &Env) -> Profile {
    e.storage()
        .instance()
        .get(&DataKey::Profile)
        .unwrap_or_else(|| panic_with_error!(e, ProfileError::ContextNotAllowed))
}

fn passkey_rule_ids(e: &Env, profile: &Profile) -> Vec<u32> {
    let mut ids = Vec::new(e);
    for id in profile.pool_rules.values().iter() {
        ids.push_back(id);
    }
    for id in profile.token_rules.values().iter() {
        ids.push_back(id);
    }
    ids
}

fn validate_passkey(e: &Env, key: &Bytes) {
    if key.len() < P256_UNCOMPRESSED_LEN || key.len() > MAX_KEY_DATA_LEN || key.get(0) != Some(0x04)
    {
        panic_with_error!(e, ProfileError::InvalidPasskey);
    }
}

/// `prefix` followed by the decimal `i` (rule names are at most 20 bytes).
fn indexed_name(e: &Env, prefix: &[u8], i: u32) -> String {
    let mut buf = [0u8; 20];
    let n = prefix.len();
    buf[..n].copy_from_slice(prefix);
    let mut digits = [0u8; 10];
    let mut len = 0;
    let mut v = i;
    loop {
        digits[len] = b'0' + (v % 10) as u8;
        len += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for k in 0..len {
        buf[n + k] = digits[len - 1 - k];
    }
    String::from_bytes(e, &buf[..n + len])
}

fn is_locked_pool(profile: &Profile, contract: &Address) -> bool {
    profile.pool_rules.contains_key(contract.clone())
}

fn has_transact_on(auth_contexts: &Vec<Context>, pool: &Address) -> bool {
    auth_contexts.iter().any(|c| match c {
        Context::Contract(ContractContext {
            contract, fn_name, ..
        }) => contract == *pool && fn_name == symbol_short!("transact"),
        _ => false,
    })
}

/// Refuses any context outside the profile's shape (see the module docs).
fn check_context_shape(e: &Env, profile: &Profile, context: &Context, all: &Vec<Context>) {
    let Context::Contract(ContractContext {
        contract,
        fn_name,
        args,
    }) = context
    else {
        panic_with_error!(e, ProfileError::ContextNotAllowed);
    };

    if is_locked_pool(profile, contract) {
        if *fn_name != symbol_short!("transact") {
            panic_with_error!(e, ProfileError::PoolFunctionNotAllowed);
        }
        return;
    }

    if profile.token_rules.contains_key(contract.clone()) {
        if *fn_name != symbol_short!("transfer") || args.len() != 3 {
            panic_with_error!(e, ProfileError::TransferNotAllowed);
        }
        let from = arg_address(e, args, 0);
        let to = arg_address(e, args, 1);
        let to_locked_pool_of_token = profile
            .pools
            .iter()
            .any(|p| p.pool == to && p.token == *contract);
        if from != e.current_contract_address() || !to_locked_pool_of_token {
            panic_with_error!(e, ProfileError::TransferNotAllowed);
        }
        if !has_transact_on(all, &to) {
            panic_with_error!(e, ProfileError::TransferWithoutTransact);
        }
        return;
    }

    if *contract == e.current_contract_address() {
        if *fn_name != Symbol::new(e, "rotate_passkey") {
            panic_with_error!(e, ProfileError::AccountFunctionNotAllowed);
        }
        return;
    }

    panic_with_error!(e, ProfileError::ContextNotAllowed);
}

fn arg_address(e: &Env, args: &Vec<Val>, i: u32) -> Address {
    args.get(i)
        .and_then(|v| Address::try_from_val(e, &v).ok())
        .unwrap_or_else(|| panic_with_error!(e, ProfileError::TransferNotAllowed))
}
