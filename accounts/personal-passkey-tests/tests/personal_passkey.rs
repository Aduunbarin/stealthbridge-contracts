//! Integration tests for the `personal-passkey-v1` account profile.
//!
//! Everything value-bearing runs as WASM: the account, the WebAuthn verifier
//! and the spending-limit policy as built by `stellar contract build` in this
//! repository, and the pinned Stellar Private Payments pool and ASP trees
//! fetched from Testnet (`testdata/`, sha256 checked against the privacy lock
//! before use). The token is a real Stellar Asset Contract.
//!
//! Authorisation is enforced, never mocked, for every auth-critical call:
//! `set_auths` carries real WebAuthn (P-256) assertions over the account's
//! auth digest and real Ed25519 signatures from the guardian's G account.
//! `mock_all_auths` is used only to set the scene (minting, deployment).
//!
//! The one stand-in: the pool's Groth16 verifier is a test contract that
//! accepts any proof, because these tests are about who may authorise a pool
//! call, not about proofs (the live verifier and real proofs are covered by
//! `integrations/evidence/` and the Testnet e2e). It is never deployed.

mod common;
use common::*;
use sha2::{Digest, Sha256};
use soroban_sdk::{
    contracttype,
    testutils::{Address as _, Ledger},
    token::TokenClient,
    vec, Address, Bytes, BytesN, IntoVal, Map, String, Symbol, Vec,
};

// ---- tests ----

#[test]
fn passkey_deposit_into_a_locked_pool_succeeds() {
    let s = scene();
    let before = s.balance(&s.account);
    assert!(s.try_deposit(&s.pool, 300, By::Passkey(&p256_key(&PASSKEY_SECRET))));
    assert_eq!(s.balance(&s.account), before - 300);
    assert_eq!(s.balance(&s.pool), 300);
}

#[test]
fn deposit_tree_without_the_nested_transfer_is_refused() {
    let s = scene();
    let (proof, ext) = s.deposit_call(&s.pool, 100);
    let root = s.transact_root(&s.pool, &proof, &ext, 100, false);
    s.env.set_auths(&s.entries(
        root,
        &[s.pool_rule()],
        By::Passkey(&p256_key(&PASSKEY_SECRET)),
    ));
    assert!(pool::Client::new(&s.env, &s.pool)
        .try_transact(&proof, &ext, &s.account)
        .is_err());
    assert_eq!(s.balance(&s.pool), 0);
}

#[test]
fn passkey_cannot_deposit_into_a_pool_that_is_not_locked() {
    // Same pool code and token, different contract: not in the profile.
    let s = scene();
    assert!(!s.try_deposit(&s.other_pool, 100, By::Passkey(&p256_key(&PASSKEY_SECRET))));
    assert_eq!(s.balance(&s.other_pool), 0);
}

#[test]
fn passkey_cannot_transfer_tokens_anywhere_else() {
    let s = scene();
    let key = p256_key(&PASSKEY_SECRET);
    let thief = Address::generate(&s.env);
    let token = TokenClient::new(&s.env, &s.token);
    let env = &s.env;

    // To an arbitrary address.
    let root = invocation(
        env,
        &s.token,
        "transfer",
        vec![
            env,
            s.account.into_val(env),
            thief.into_val(env),
            5i128.into_val(env),
        ],
        std::vec![],
    );
    env.set_auths(&s.entries(root, &[s.token_rule()], By::Passkey(&key)));
    assert!(token.try_transfer(&s.account, &thief, &5).is_err());

    // A bare transfer to the locked pool (no transact: funds would be lost).
    let root = invocation(
        env,
        &s.token,
        "transfer",
        vec![
            env,
            s.account.into_val(env),
            s.pool.into_val(env),
            5i128.into_val(env),
        ],
        std::vec![],
    );
    env.set_auths(&s.entries(root, &[s.token_rule()], By::Passkey(&key)));
    assert!(token.try_transfer(&s.account, &s.pool, &5).is_err());

    // approve, burn: not a transfer.
    let root = invocation(
        env,
        &s.token,
        "approve",
        vec![
            env,
            s.account.into_val(env),
            thief.into_val(env),
            5i128.into_val(env),
            2_000u32.into_val(env),
        ],
        std::vec![],
    );
    env.set_auths(&s.entries(root, &[s.token_rule()], By::Passkey(&key)));
    assert!(token.try_approve(&s.account, &thief, &5, &2_000).is_err());

    assert_eq!(s.balance(&thief), 0);
    assert_eq!(s.balance(&s.account), 10_000);
}

#[test]
fn passkey_cannot_authorise_any_other_contract_or_function() {
    let s = scene();
    let env = &s.env;
    let key = p256_key(&PASSKEY_SECRET);

    // Another contract asking the account for authorisation, whatever rule is named.
    let probe = env.register(Probe, ());
    for rule in [s.pool_rule(), s.token_rule(), s.profile().recovery_rule] {
        let root = invocation(
            env,
            &probe,
            "ping",
            vec![env, s.account.into_val(env)],
            std::vec![],
        );
        env.set_auths(&s.entries(root, &[rule], By::Passkey(&key)));
        assert!(ProbeClient::new(env, &probe).try_ping(&s.account).is_err());
    }

    // The account's own functions (rotate_passkey is the guardian's).
    let new_key = passkey_data(env, &p256_key(&NEW_PASSKEY_SECRET));
    let root = invocation(
        env,
        &s.account,
        "rotate_passkey",
        vec![env, new_key.into_val(env)],
        std::vec![],
    );
    env.set_auths(&s.entries(root, &[s.profile().recovery_rule], By::Passkey(&key)));
    let rotated = env.try_invoke_contract::<(), soroban_sdk::Error>(
        &s.account,
        &Symbol::new(env, "rotate_passkey"),
        vec![env, new_key.into_val(env)],
    );
    assert!(rotated.is_err());

    // Hand-made contexts through __check_auth with a valid passkey assertion:
    // the shape check refuses them before OpenZeppelin's rule matching.
    let control = vec![env, contract_ctx(env, &s.pool, "transact", vec![env])];
    assert!(
        s.check_auth_with_passkey(control, &[s.pool_rule()]),
        "control: transact passes"
    );
    let pool_admin_fn = vec![
        env,
        contract_ctx(
            env,
            &s.pool,
            "claim_fees",
            vec![env, s.account.into_val(env), 1i128.into_val(env)],
        ),
    ];
    assert!(!s.check_auth_with_passkey(pool_admin_fn, &[s.pool_rule()]));
    let spending_policy = vec![
        env,
        contract_ctx(env, &s.policy, "set_spending_limit", vec![env]),
    ];
    assert!(!s.check_auth_with_passkey(spending_policy, &[s.token_rule()]));
    let upgrade_like = vec![env, contract_ctx(env, &s.account, "upgrade", vec![env])];
    assert!(!s.check_auth_with_passkey(upgrade_like, &[s.profile().recovery_rule]));
}

#[test]
fn malformed_transfer_contexts_are_refused_even_next_to_transact() {
    let s = scene();
    let env = &s.env;
    let malformed = [
        vec![env],
        vec![env, s.account.into_val(env), s.pool.into_val(env)],
        vec![
            env,
            1i128.into_val(env),
            s.pool.into_val(env),
            1i128.into_val(env),
        ],
        vec![
            env,
            s.account.into_val(env),
            1i128.into_val(env),
            1i128.into_val(env),
        ],
        vec![
            env,
            s.guardian.into_val(env),
            s.pool.into_val(env),
            1i128.into_val(env),
        ],
        vec![
            env,
            s.account.into_val(env),
            s.other_pool.into_val(env),
            1i128.into_val(env),
        ],
        vec![
            env,
            s.account.into_val(env),
            s.pool.into_val(env),
            1i128.into_val(env),
            0i128.into_val(env),
        ],
    ];
    for (i, args) in malformed.into_iter().enumerate() {
        let pool = contract_ctx(env, &s.pool, "transact", vec![env]);
        let transfer = contract_ctx(env, &s.token, "transfer", args);
        for (contexts, rules) in [
            (
                vec![env, pool.clone(), transfer.clone()],
                [s.pool_rule(), s.token_rule()],
            ),
            (vec![env, transfer, pool], [s.token_rule(), s.pool_rule()]),
        ] {
            assert!(
                !s.check_auth_with_passkey(contexts, &rules),
                "malformed transfer case {i} must fail in either context order"
            );
        }
    }
    assert_eq!(s.balance(&s.account), 10_000);
    assert_eq!(s.balance(&s.pool), 0);
}

#[test]
fn rule_ids_must_match_context_count_and_order() {
    let s = scene();
    let env = &s.env;
    let pool = contract_ctx(env, &s.pool, "transact", vec![env]);
    let transfer = contract_ctx(
        env,
        &s.token,
        "transfer",
        vec![
            env,
            s.account.into_val(env),
            s.pool.into_val(env),
            1i128.into_val(env),
        ],
    );
    let contexts = vec![env, pool, transfer];
    for rules in [
        std::vec![],
        std::vec![s.pool_rule()],
        std::vec![s.token_rule(), s.pool_rule()],
        std::vec![s.pool_rule(), s.pool_rule()],
        std::vec![s.pool_rule(), s.token_rule(), s.token_rule()],
    ] {
        assert!(
            !s.check_auth_with_passkey(contexts.clone(), &rules),
            "wrong rule ids must fail: {rules:?}"
        );
    }
    assert!(
        s.check_auth_with_passkey(contexts, &[s.pool_rule(), s.token_rule()]),
        "positive control: matched rules and allowed contexts"
    );
}

#[test]
fn deposits_over_the_daily_limit_are_refused_until_the_window_moves() {
    let s = scene();
    let key = p256_key(&PASSKEY_SECRET);
    assert!(s.try_deposit(&s.pool, 600, By::Passkey(&key)));
    assert!(
        !s.try_deposit(&s.pool, 500, By::Passkey(&key)),
        "600 + 500 > 1000 in one day"
    );
    assert!(!s.try_deposit(&s.pool, LIMIT + 1, By::Passkey(&key)));
    assert!(
        s.try_deposit(&s.pool, 400, By::Passkey(&key)),
        "exactly the limit"
    );
    assert_eq!(s.balance(&s.pool), 1_000);

    s.env.ledger().with_mut(|l| l.sequence_number += DAY + 1);
    assert!(
        s.try_deposit(&s.pool, 500, By::Passkey(&key)),
        "a day later the window is clear"
    );
    assert_eq!(s.balance(&s.pool), 1_500);
}

#[test]
fn guardian_rotates_the_passkey_and_the_old_one_stops_working() {
    let s = scene();
    let env = &s.env;
    let old = p256_key(&PASSKEY_SECRET);
    let new = p256_key(&NEW_PASSKEY_SECRET);
    let new_data = passkey_data(env, &new);

    let root = invocation(
        env,
        &s.account,
        "rotate_passkey",
        vec![env, new_data.into_val(env)],
        std::vec![],
    );
    env.set_auths(&s.entries(root, &[s.profile().recovery_rule], By::Guardian));
    env.invoke_contract::<()>(
        &s.account,
        &Symbol::new(env, "rotate_passkey"),
        vec![env, new_data.into_val(env)],
    );

    assert_eq!(s.profile().passkey, s.passkey_signer(&new));
    for rule in [s.pool_rule(), s.token_rule()] {
        let signers = s.profile_rule_signers(rule);
        assert_eq!(
            signers,
            vec![env, s.passkey_signer(&new)],
            "rule {rule} holds only the new passkey"
        );
    }
    assert!(
        !s.try_deposit(&s.pool, 100, By::Passkey(&old)),
        "rotated-out passkey refused"
    );
    assert!(
        s.try_deposit(&s.pool, 100, By::Passkey(&new)),
        "new passkey works"
    );
    assert_eq!(s.balance(&s.pool), 100);
}

#[test]
fn guardian_cannot_spend() {
    let s = scene();
    let env = &s.env;
    assert!(
        !s.try_deposit(&s.pool, 100, By::Guardian),
        "guardian cannot authorise a deposit"
    );

    let root = invocation(
        env,
        &s.token,
        "transfer",
        vec![
            env,
            s.account.into_val(env),
            s.guardian.into_val(env),
            5i128.into_val(env),
        ],
        std::vec![],
    );
    env.set_auths(&s.entries(root, &[s.token_rule()], By::Guardian));
    assert!(TokenClient::new(env, &s.token)
        .try_transfer(&s.account, &s.guardian, &5)
        .is_err());

    // Even naming the recovery rule for a pool context does not help.
    let (proof, ext) = s.deposit_call(&s.pool, 100);
    let root = s.transact_root(&s.pool, &proof, &ext, 100, true);
    let recovery = s.profile().recovery_rule;
    env.set_auths(&s.entries(root, &[recovery, recovery], By::Guardian));
    assert!(pool::Client::new(env, &s.pool)
        .try_transact(&proof, &ext, &s.account)
        .is_err());
    assert_eq!(s.balance(&s.account), 10_000);
}

#[test]
fn an_unknown_passkey_cannot_authorise() {
    let s = scene();
    let stranger = p256_key(&[33u8; 32]);
    assert!(!s.try_deposit(&s.pool, 100, By::Passkey(&stranger)));
}

#[test]
fn rotation_without_the_guardian_signature_is_refused() {
    let s = scene();
    let env = &s.env;
    let new_data = passkey_data(env, &p256_key(&NEW_PASSKEY_SECRET));
    let root = invocation(
        env,
        &s.account,
        "rotate_passkey",
        vec![env, new_data.into_val(env)],
        std::vec![],
    );
    let mut entries = s.entries(root, &[s.profile().recovery_rule], By::Guardian);
    entries.truncate(1); // drop the guardian's own entry
    env.set_auths(&entries);
    let r = env.try_invoke_contract::<(), soroban_sdk::Error>(
        &s.account,
        &Symbol::new(env, "rotate_passkey"),
        vec![env, new_data.into_val(env)],
    );
    assert!(r.is_err());
    assert_eq!(
        s.profile().passkey,
        s.passkey_signer(&p256_key(&PASSKEY_SECRET))
    );
}

/// Deploys an account in a fresh scene with `edit` applied to the control
/// arguments; true when the constructor accepts them.
fn deploys(edit: impl FnOnce(&Scene, &mut DeployArgs)) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let s = scene();
        let env = &s.env;
        let mut a = DeployArgs {
            passkey: passkey_data(env, &p256_key(&PASSKEY_SECRET)),
            guardian: s.guardian.clone(),
            pools: vec![
                env,
                LockedPool {
                    pool: s.pool.clone(),
                    token: s.token.clone(),
                },
            ],
            pool_hash: BytesN::from_array(env, &Sha256::digest(POOL_WASM).into()),
            limits: Map::from_array(env, [(s.token.clone(), LIMIT)]),
        };
        edit(&s, &mut a);
        deploy_account(
            env,
            &a.passkey,
            &s.verifier,
            &a.guardian,
            a.pools,
            a.pool_hash,
            &s.policy,
            a.limits,
        );
    }))
    .is_ok()
}

struct DeployArgs {
    passkey: Bytes,
    guardian: Address,
    pools: Vec<LockedPool>,
    pool_hash: BytesN<32>,
    limits: Map<Address, i128>,
}

#[test]
fn constructor_binds_and_checks_the_configuration() {
    let s = scene();
    let env = &s.env;
    let p = s.profile();
    assert_eq!(p.guardian, s.guardian);
    assert_eq!(
        p.pools,
        vec![
            env,
            LockedPool {
                pool: s.pool.clone(),
                token: s.token.clone()
            }
        ]
    );
    assert_eq!(p.period_ledgers, DAY);
    let count: u32 = env.invoke_contract(
        &s.account,
        &Symbol::new(env, "get_context_rules_count"),
        vec![env],
    );
    assert_eq!(
        count, 3,
        "pool, deposit (spending limit) and recovery rules only"
    );

    assert!(deploys(|_, _| {}), "control deploys");
    assert!(
        !deploys(|s, a| a.guardian = Address::generate(&s.env)),
        "guardian must be a G account"
    );
    assert!(
        !deploys(|s, a| a.pool_hash = BytesN::from_array(&s.env, &[1; 32])),
        "pools must run the locked code"
    );
    assert!(
        !deploys(|s, a| a.pools = vec![
            &s.env,
            LockedPool {
                pool: s.pool.clone(),
                token: s.token.clone()
            },
            LockedPool {
                pool: s.pool.clone(),
                token: s.token.clone()
            }
        ]),
        "no duplicate pools"
    );
    assert!(
        !deploys(|s, a| a.pools = Vec::new(&s.env)),
        "at least one pool"
    );
    assert!(
        !deploys(|s, a| a.limits = Map::new(&s.env)),
        "every token needs a limit"
    );
    assert!(
        !deploys(|s, a| a.limits = Map::from_array(&s.env, [(s.token.clone(), 0i128)])),
        "limit must be positive"
    );
    assert!(
        !deploys(|s, a| a.limits.set(Address::generate(&s.env), 5)),
        "no limit without a pool"
    );
    assert!(
        !deploys(|s, a| a.passkey = Bytes::from_array(&s.env, &[4u8; 64])),
        "passkey must be 65+ bytes"
    );
    assert!(
        !deploys(|s, a| a.passkey = Bytes::from_array(&s.env, &[2u8; 65])),
        "passkey must be an uncompressed point"
    );
}

impl Scene {
    fn profile_rule_signers(&self, rule: u32) -> Vec<Signer> {
        #[contracttype]
        #[derive(Clone)]
        enum ContextRuleType {
            Default,
            CallContract(Address),
            CreateContract(BytesN<32>),
            CreateContractExternalRef(Address, String),
        }
        #[contracttype]
        #[derive(Clone)]
        struct ContextRule {
            id: u32,
            context_type: ContextRuleType,
            name: String,
            signers: Vec<Signer>,
            signer_ids: Vec<u32>,
            policies: Vec<Address>,
            policy_ids: Vec<u32>,
            valid_until: Option<u32>,
        }
        let r: ContextRule = self.env.invoke_contract(
            &self.account,
            &Symbol::new(&self.env, "get_context_rule"),
            vec![&self.env, rule.into_val(&self.env)],
        );
        r.signers
    }
}
