//! Integration tests for the `treasury-v1` account profile: the built WASMs,
//! the locked pool WASM, a real token contract, and real passkey and wallet
//! signatures. Authorisation is enforced, never mocked (see
//! `personal_passkey.rs` for the one stand-in, the proof verifier).

mod common;
use common::*;
use ed25519_dalek::{Signer as _, SigningKey as Ed25519Key};
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use soroban_sdk::{
    auth::Context,
    contracttype,
    testutils::{Address as _, Ledger},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::{
        ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedInvocation,
        SorobanCredentials,
    },
    Address, Bytes, BytesN, IntoVal, Map, Symbol, TryFromVal, Val, Vec,
};

// ---- mirrors of the treasury's contract types ----

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub per_payment: i128,
    pub per_period: i128,
}

#[contracttype]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Role {
    Approver = 0,
    Admin = 1,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct Team {
    pub signers: Vec<Signer>,
    pub threshold: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bindings {
    pub passkey_verifier: Address,
    pub threshold_policy: Address,
    pub spending_limit_policy: Address,
    pub pool_wasm_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct TreasuryProfile {
    pub bindings: Bindings,
    pub period_ledgers: u32,
    pub pools: Vec<LockedPool>,
    pub pool_rules: Map<Address, u32>,
    pub token_rules: Map<Address, u32>,
    pub admin_rule: u32,
    pub limits: Map<Address, Limits>,
}

// ---- scene ----

const PER_PAYMENT: i128 = 600;
const PER_DAY: i128 = 1_000;

enum Key {
    Passkey(SigningKey),
    Wallet(Ed25519Key),
}

/// Approvers: passkeys 1 and 2 and wallet 3, any two. Admins: passkey 4 and wallet 5, both.
struct Treasury {
    s: Scene,
    profile: TreasuryProfile,
}

fn passkey(n: u8) -> Key {
    Key::Passkey(p256_key(&[n; 32]))
}
fn wallet(n: u8) -> Key {
    Key::Wallet(Ed25519Key::from_bytes(&[n; 32]))
}

fn signer(s: &Scene, key: &Key) -> Signer {
    match key {
        Key::Passkey(k) => s.passkey_signer(k),
        Key::Wallet(k) => Signer::Delegated(g_account(&s.env, k)),
    }
}

/// Deploys the treasury with these teams; panics when the constructor refuses.
fn deploy(s: &Scene, approvers: Team, admins: Team, limits: Limits, pool: &Address) -> Address {
    let env = &s.env;
    let threshold_policy = env.register(built_wasm("sb_threshold_policy").as_slice(), ());
    env.register(
        built_wasm("sb_treasury_account").as_slice(),
        (
            approvers,
            admins,
            vec![
                env,
                LockedPool {
                    pool: pool.clone(),
                    token: s.token.clone(),
                },
            ],
            Map::from_array(env, [(s.token.clone(), limits)]),
            DAY,
            Bindings {
                passkey_verifier: s.verifier.clone(),
                threshold_policy,
                spending_limit_policy: s.policy.clone(),
                pool_wasm_hash: BytesN::from_array(env, &Sha256::digest(POOL_WASM).into()),
            },
        ),
    )
}

fn team(s: &Scene, keys: &[Key], threshold: u32) -> Team {
    let mut signers = Vec::new(&s.env);
    for k in keys {
        signers.push_back(signer(s, k));
    }
    Team { signers, threshold }
}

const LIMITS: Limits = Limits {
    per_payment: PER_PAYMENT,
    per_period: PER_DAY,
};

fn treasury() -> Treasury {
    let mut s = scene();
    s.account = deploy(
        &s,
        team(&s, &[passkey(1), passkey(2), wallet(3)], 2),
        team(&s, &[passkey(4), wallet(5)], 2),
        LIMITS,
        &s.pool,
    );
    StellarAssetClient::new(&s.env, &s.token).mint(&s.account, &10_000);
    let profile = s
        .env
        .invoke_contract(&s.account, &Symbol::new(&s.env, "profile"), vec![&s.env]);
    Treasury { s, profile }
}

impl Treasury {
    /// The authorisation entries for `root`, signed by every key in `by`.
    fn entries(
        &self,
        root: SorobanAuthorizedInvocation,
        rule_ids: &[u32],
        by: &[Key],
    ) -> std::vec::Vec<SorobanAuthorizationEntry> {
        let (s, env) = (&self.s, &self.s.env);
        let expiration = env.ledger().sequence() + 100;
        let nonce = s.next_nonce();
        let payload = payload_hash(env, nonce, expiration, &root);
        let ids = Vec::from_slice(env, rule_ids);
        let digest = digest_of(env, &s.account, &payload, &ids);
        let credentials = |address: &Address, nonce: i64, signature: Val| {
            SorobanCredentials::Address(SorobanAddressCredentials {
                address: address.into(),
                nonce,
                signature_expiration_ledger: expiration,
                signature: ScVal::try_from_val(env, &signature).unwrap(),
            })
        };
        let mut out = std::vec![];
        let mut signers = Map::new(env);
        for key in by {
            match key {
                Key::Passkey(k) => signers.set(signer(s, key), webauthn_sig(env, k, &digest)),
                Key::Wallet(k) => {
                    let Signer::Delegated(address) = signer(s, key) else {
                        unreachable!()
                    };
                    signers.set(Signer::Delegated(address.clone()), Bytes::new(env));
                    let preimage = AuthDigestPreimage {
                        account: s.account.clone(),
                        signature_payload: payload.clone(),
                        context_rule_ids: ids.clone(),
                    };
                    let args = vec![env, preimage.into_val(env)];
                    let root = invocation(env, &s.account, "__check_auth", args, std::vec![]);
                    let nonce = s.next_nonce();
                    let sig = k.sign(&payload_hash(env, nonce, expiration, &root).to_array());
                    let sig: Val = vec![
                        env,
                        AccountEd25519Signature {
                            public_key: BytesN::from_array(env, &k.verifying_key().to_bytes()),
                            signature: BytesN::from_array(env, &sig.to_bytes()),
                        },
                    ]
                    .into_val(env);
                    out.push(SorobanAuthorizationEntry {
                        credentials: credentials(&address, nonce, sig),
                        root_invocation: root,
                    });
                }
            }
        }
        let auth: Val = AuthPayload {
            signers,
            context_rule_ids: ids,
        }
        .into_val(env);
        out.insert(
            0,
            SorobanAuthorizationEntry {
                credentials: credentials(&s.account, nonce, auth),
                root_invocation: root,
            },
        );
        out
    }

    fn rules(&self) -> [u32; 2] {
        [
            self.profile.pool_rules.get(self.s.pool.clone()).unwrap(),
            self.profile.token_rules.get(self.s.token.clone()).unwrap(),
        ]
    }

    /// Deposit into the locked pool, approved by `by`. Checks that money moved only on success.
    fn pay(&self, amount: i128, by: &[Key]) -> bool {
        let s = &self.s;
        let (proof, ext) = s.deposit_call(&s.pool, amount);
        let root = s.transact_root(&s.pool, &proof, &ext, amount, true);
        s.env.set_auths(&self.entries(root, &self.rules(), by));
        let before = s.balance(&s.account);
        let ok = pool::Client::new(&s.env, &s.pool)
            .try_transact(&proof, &ext, &s.account)
            .is_ok();
        let moved = if ok { amount } else { 0 };
        assert_eq!(s.balance(&s.account), before - moved);
        ok
    }

    /// Calls one of the account's own functions, approved by `by` under `rule`.
    fn admin_under(&self, rule: u32, fn_name: &str, args: Vec<Val>, by: &[Key]) -> bool {
        let env = &self.s.env;
        let root = invocation(env, &self.s.account, fn_name, args.clone(), std::vec![]);
        env.set_auths(&self.entries(root, &[rule], by));
        env.try_invoke_contract::<(), soroban_sdk::Error>(
            &self.s.account,
            &Symbol::new(env, fn_name),
            args,
        )
        .is_ok()
    }
    fn admin(&self, fn_name: &str, args: Vec<Val>, by: &[Key]) -> bool {
        self.admin_under(self.profile.admin_rule, fn_name, args, by)
    }
    fn member_args(&self, role: Role, key: &Key) -> Vec<Val> {
        let env = &self.s.env;
        vec![env, role.into_val(env), signer(&self.s, key).into_val(env)]
    }

    /// `__check_auth` on hand-made contexts, with two approvers' real signatures over them.
    fn check_auth(&self, contexts: &[Context], rule_ids: &[u32]) -> bool {
        let (s, env) = (&self.s, &self.s.env);
        let payload = BytesN::from_array(env, &[42; 32]);
        let ids = Vec::from_slice(env, rule_ids);
        let digest = digest_of(env, &s.account, &payload, &ids);
        let mut signers = Map::new(env);
        for n in [1, 2] {
            let k = p256_key(&[n; 32]);
            signers.set(s.passkey_signer(&k), webauthn_sig(env, &k, &digest));
        }
        let auth: Val = AuthPayload {
            signers,
            context_rule_ids: ids,
        }
        .into_val(env);
        env.try_invoke_contract_check_auth::<soroban_sdk::Error>(
            &s.account,
            &payload,
            auth,
            &Vec::from_slice(env, contexts),
        )
        .is_ok()
    }
}

// ---- tests ----

#[test]
fn one_approver_cannot_move_funds_and_two_can() {
    let t = treasury();
    for one in [passkey(1), passkey(2), wallet(3)] {
        assert!(!t.pay(100, &[one]));
    }
    assert!(!t.pay(100, &[]));
    // Passkey with passkey, and passkey with wallet.
    assert!(t.pay(100, &[passkey(1), passkey(2)]));
    assert!(t.pay(100, &[passkey(2), wallet(3)]));
    assert_eq!(t.s.balance(&t.s.pool), 200);
}

#[test]
fn others_cannot_stand_in_for_an_approver() {
    let t = treasury();
    // An outsider, and an admin: neither is an approver.
    for other in [passkey(8), wallet(9), passkey(4), wallet(5)] {
        assert!(!t.pay(100, &[passkey(1), other]));
    }
    assert!(!t.pay(100, &[passkey(4), wallet(5)]));
}

#[test]
fn limits_hold_per_payment_and_per_day() {
    let t = treasury();
    let two = || [passkey(1), passkey(2)];
    assert!(!t.pay(PER_PAYMENT + 1, &two()));
    assert!(t.pay(PER_PAYMENT, &two()));
    assert!(!t.pay(PER_DAY - PER_PAYMENT + 1, &two()));
    assert!(t.pay(PER_DAY - PER_PAYMENT, &two()));
    assert!(!t.pay(1, &two()));
    t.s.env.ledger().with_mut(|l| l.sequence_number += DAY + 1);
    assert!(t.pay(1, &two()));
}

#[test]
fn a_removed_approver_stops_working_at_once() {
    let t = treasury();
    let admins = || [passkey(4), wallet(5)];
    // Both approvers signed this payment before one of them was removed.
    let (proof, ext) = t.s.deposit_call(&t.s.pool, 100);
    let root = t.s.transact_root(&t.s.pool, &proof, &ext, 100, true);
    let signed = t.entries(root, &t.rules(), &[passkey(1), passkey(2)]);

    let remove = t.member_args(Role::Approver, &passkey(2));
    assert!(!t.admin("remove_member", remove.clone(), &[passkey(4)]));
    assert!(t.admin("remove_member", remove, &admins()));

    t.s.env.set_auths(&signed);
    assert!(pool::Client::new(&t.s.env, &t.s.pool)
        .try_transact(&proof, &ext, &t.s.account)
        .is_err());
    assert!(!t.pay(100, &[passkey(1), passkey(2)]));
    assert!(!t.pay(100, &[passkey(2), wallet(3)]));
    assert!(t.pay(100, &[passkey(1), wallet(3)]));

    // Two approvers are left: the threshold of 2 must stay reachable.
    let next = t.member_args(Role::Approver, &passkey(1));
    assert!(!t.admin("remove_member", next.clone(), &admins()));
    // A replacement works, and then the other one can go.
    let add = t.member_args(Role::Approver, &passkey(6));
    assert!(t.admin("add_member", add, &admins()));
    assert!(t.pay(100, &[passkey(6), wallet(3)]));
    assert!(t.admin("remove_member", next, &admins()));
    assert!(!t.pay(100, &[passkey(1), wallet(3)]));
}

#[test]
fn only_enough_admins_change_the_account() {
    let t = treasury();
    let env = &t.s.env;
    let add = t.member_args(Role::Approver, &passkey(8));
    let limits = vec![
        env,
        t.s.token.into_val(env),
        Limits {
            per_payment: 2_000,
            per_period: 2_000,
        }
        .into_val(env),
    ];
    let three = vec![env, Role::Approver.into_val(env), 3u32.into_val(env)];
    for (f, args) in [
        ("add_member", &add),
        ("set_limits", &limits),
        ("set_threshold", &three),
    ] {
        assert!(!t.admin(f, args.clone(), &[passkey(4)]), "{f}: one admin");
        // Approvers, under the admin rule and under their own.
        for rule in [t.profile.admin_rule, t.rules()[0]] {
            let approvers = [passkey(1), passkey(2), wallet(3)];
            assert!(!t.admin_under(rule, f, args.clone(), &approvers), "{f}");
        }
    }
    let admins = || [passkey(4), wallet(5)];
    assert!(t.admin("set_limits", limits, &admins()));
    assert!(t.pay(1_500, &[passkey(1), passkey(2)]));
    assert!(t.admin("set_threshold", three, &admins()));
    assert!(!t.pay(100, &[passkey(1), passkey(2)]));
    assert!(t.pay(100, &[passkey(1), passkey(2), wallet(3)]));
    // Never a threshold of one, nor one nobody can meet.
    for n in [0u32, 1, 4] {
        let args = vec![env, Role::Approver.into_val(env), n.into_val(env)];
        assert!(!t.admin("set_threshold", args, &admins()));
    }
}

#[test]
fn one_person_cannot_count_twice_with_one_passkey() {
    let t = treasury();
    // Passkey 1's public key again, under another credential id.
    let env = &t.s.env;
    let Signer::External(verifier, mut data) = signer(&t.s, &passkey(1)) else {
        unreachable!()
    };
    data.append(&Bytes::from_slice(env, b"-other"));
    let args = vec![
        env,
        Role::Approver.into_val(env),
        Signer::External(verifier, data).into_val(env),
    ];
    assert!(!t.admin("add_member", args, &[passkey(4), wallet(5)]));
}

#[test]
fn even_enough_approvers_cannot_leave_the_profile() {
    // Fails if the shape check in `__check_auth` is removed.
    let t = treasury();
    let (s, env) = (&t.s, &t.s.env);
    let [pool_rule, token_rule] = t.rules();
    let thief = Address::generate(env);
    let ctx = |c: &Address, f: &str, args: Vec<Val>| contract_ctx(env, c, f, args);
    let transfer = |to: &Address, amount: i128| {
        ctx(
            &s.token,
            "transfer",
            vec![
                env,
                s.account.into_val(env),
                to.into_val(env),
                amount.into_val(env),
            ],
        )
    };
    let transact = ctx(&s.pool, "transact", vec![env]);

    assert!(t.check_auth(std::slice::from_ref(&transact), &[pool_rule]));
    let pair = [transact.clone(), transfer(&s.pool, 5)];
    assert!(t.check_auth(&pair, &[pool_rule, token_rule]));

    // Money anywhere but with a `transact` into its pool.
    assert!(!t.check_auth(&[transfer(&thief, 5)], &[token_rule]));
    assert!(!t.check_auth(&[transfer(&s.pool, 5)], &[token_rule]));
    for to in [&thief, &s.other_pool] {
        let contexts = [transact.clone(), transfer(to, 5)];
        assert!(!t.check_auth(&contexts, &[pool_rule, token_rule]));
    }
    // A second transfer would get around the per-payment limit.
    let twice = [
        transact.clone(),
        transfer(&s.pool, PER_PAYMENT),
        transfer(&s.pool, 5),
    ];
    assert!(!t.check_auth(&twice, &[pool_rule, token_rule, token_rule]));
    // Other functions and contracts.
    let approve = ctx(
        &s.token,
        "approve",
        vec![
            env,
            s.account.into_val(env),
            thief.into_val(env),
            5i128.into_val(env),
            2_000u32.into_val(env),
        ],
    );
    assert!(!t.check_auth(&[approve], &[token_rule]));
    let admin_call = ctx(&s.pool, "update_admin", vec![env]);
    assert!(!t.check_auth(&[admin_call], &[pool_rule]));
    let other = ctx(&s.other_pool, "transact", vec![env]);
    assert!(!t.check_auth(&[other], &[pool_rule]));
    assert_eq!(TokenClient::new(env, &s.token).balance(&thief), 0);
}

#[test]
fn the_constructor_refuses_unsafe_teams_and_limits() {
    let s = scene();
    let good = || team(&s, &[passkey(1), wallet(3)], 2);
    let refused = |approvers: Team, admins: Team, limits: Limits| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            deploy(&s, approvers, admins, limits, &s.pool)
        }))
        .is_err()
    };
    assert!(!refused(good(), good(), LIMITS));
    let single = || team(&s, &[passkey(1), wallet(3)], 1);
    assert!(refused(single(), good(), LIMITS));
    assert!(refused(good(), single(), LIMITS));
    assert!(refused(team(&s, &[passkey(1)], 2), good(), LIMITS));
    assert!(refused(
        team(&s, &[passkey(1), passkey(1)], 2),
        good(),
        LIMITS
    ));
    // A contract as a "wallet", and a passkey of another verifier.
    for bad in [
        Signer::Delegated(s.other_pool.clone()),
        Signer::External(s.policy.clone(), passkey_data(&s.env, &p256_key(&[2; 32]))),
    ] {
        let mut t = good();
        t.signers.push_back(bad);
        assert!(refused(t, good(), LIMITS));
    }
    for (per_payment, per_period) in [(0, 10), (11, 10)] {
        let limits = Limits {
            per_payment,
            per_period,
        };
        assert!(refused(good(), good(), limits));
    }
}
