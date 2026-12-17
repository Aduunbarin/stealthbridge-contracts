//! Property tests for the passkey account's `__check_auth` (issue #62).
//!
//! The account, the WebAuthn verifier and the spending-limit policy run as the
//! WASM built by `stellar contract build`; the pools are the locked pool WASM.
//! Every case carries real signatures: a WebAuthn (P-256) assertion over the
//! account's auth digest for the passkey, and a real Ed25519 signature from
//! the guardian's G account (enforced auth, `set_auths`, never mocked).
//!
//! The generators build authorisation contexts the way an attacker would:
//! valid shapes (a deposit, two deposits, a rotation) with a few mutations
//! (other contract, other function, changed or reordered arguments, dropped,
//! duplicated, reordered or extra contexts, contract creation), plus fully
//! random context lists, random rule-id lists and different signer sets.
//! Calling `__check_auth` directly with an arbitrary context list covers every
//! nesting and order of sub-invocations: the host flattens the signed
//! invocation tree into exactly such a list before calling the account.
//!
//! Properties:
//!
//! * `check_auth_accepts_exactly_the_profile` - the account accepts a case if
//!   and only if an independent model of the profile does: only `transact` on
//!   a locked pool, only `transfer(account, pool, amount)` on that pool's
//!   token next to that pool's `transact`, within the daily limit, signed by
//!   the passkey; only `rotate_passkey` on the account, signed by the
//!   guardian; nothing else. On top of that equivalence each accepted case is
//!   checked against the plain safety statements (`assert_safe`).
//! * `daily_limit_holds_over_any_sequence` - over random sequences of
//!   deposits and ledger advances, every deposit is accepted exactly when the
//!   rolling window (period 17 280 ledgers) stays within the limit, and the
//!   window total never exceeds it.
//! * `real_deposits_never_exceed_the_daily_limit` - the same through real
//!   pool `transact` calls and token balances (fewer cases: each step runs the
//!   whole pool).
//!
//! CI runs a fixed seed and a bounded case count. A longer run:
//!
//! ```sh
//! PROPTEST_CASES=20000 PROPTEST_RNG_SEED=$RANDOM \
//!   cargo test --release --manifest-path accounts/personal-passkey-tests/Cargo.toml \
//!   --test check_auth_properties -- --nocapture
//! ```
//!
//! A failure prints the seed and the shrunk case; rerun with that seed to
//! reproduce it. cargo-fuzz is not used: the code under test runs as WASM
//! inside the Soroban host, so libFuzzer's coverage instrumentation sees the
//! host, not the account, and coverage guidance would not reach our checks.

mod common;
use common::*;

use ed25519_dalek::{Signer as _, SigningKey as Ed25519Key};
use p256::ecdsa::SigningKey;
use proptest::{
    prelude::*,
    sample::{select, Index},
    test_runner::{Config, RngSeed, TestCaseError, TestRunner},
};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    auth::{
        Context, ContractContext, ContractExecutable, CreateContractHostFnContext,
        CreateContractWithConstructorHostFnContext,
    },
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    xdr::{ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanCredentials},
    Address, Bytes, BytesN, Env, IntoVal, Map, Symbol, TryFromVal, Val, Vec,
};
use std::cell::Cell;

/// Daily limits of the two locked pools' tokens.
const LIMITS: [i128; 2] = [1_000, 250_000];
const STRANGERS: usize = 3;
const MAX_CONTEXTS: usize = 6;

fn config(default_cases: u32) -> (Config, u64) {
    let env_u = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok());
    let seed = env_u("PROPTEST_RNG_SEED").unwrap_or(0x5b_c4_62);
    let cases = env_u("PROPTEST_CASES").map_or(default_cases, |c| c as u32);
    (
        Config {
            cases,
            rng_seed: RngSeed::Fixed(seed),
            failure_persistence: None,
            max_shrink_iters: 2_000,
            ..Config::default()
        },
        seed,
    )
}

fn run<S: Strategy>(
    name: &str,
    default_cases: u32,
    strategy: S,
    test: impl Fn(S::Value) -> Result<(), TestCaseError>,
) {
    let (config, seed) = config(default_cases);
    let cases = config.cases;
    let mut runner = TestRunner::new(config);
    if let Err(e) = runner.run(&strategy, test) {
        panic!("{name} failed (PROPTEST_RNG_SEED={seed}, {cases} cases): {e}");
    }
    eprintln!("{name}: {cases} cases passed (seed {seed})");
}

// ---- what a case is made of (plain data, so a shrunk case reads well) ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// Locked pool `i`; its deposits pull token `i`.
    Pool(usize),
    /// Same pool code and token as pool 0, not locked in the account.
    UnlockedPool,
    /// Token `i` (a Stellar Asset Contract with a daily limit).
    Token(usize),
    /// A Stellar Asset Contract the account has no rule for.
    OtherToken,
    Account,
    Verifier,
    Policy,
    Guardian,
    Stranger(usize),
}

#[derive(Clone, Debug, PartialEq)]
enum Arg {
    Addr(Target),
    I128(i128),
    U32(u32),
    Bool(bool),
    Bytes(u8),
}

#[derive(Clone, Debug)]
enum Ctx {
    Call {
        contract: Target,
        func: &'static str,
        args: std::vec::Vec<Arg>,
    },
    Create {
        with_constructor: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signers {
    Passkey,
    /// A valid assertion from a passkey that is not the account's.
    StrangerPasskey,
    Guardian,
    /// `Delegated(guardian)` named, but no guardian signature.
    GuardianUnsigned,
    PasskeyAndGuardian,
    Nobody,
}

#[derive(Clone, Copy, Debug)]
enum RuleRef {
    Pool(usize),
    Token(usize),
    Recovery,
    /// One past the last rule id.
    Missing,
    Max,
}

#[derive(Clone, Debug)]
enum RuleIds {
    /// The right rule for each context.
    Matching,
    MatchingSwapped(Index, Index),
    MatchingReplaced(Index, RuleRef),
    MatchingPlusOne(RuleRef),
    MatchingMinusLast,
    Explicit(std::vec::Vec<RuleRef>),
}

#[derive(Clone, Debug)]
struct Case {
    contexts: std::vec::Vec<Ctx>,
    rule_ids: RuleIds,
    signers: Signers,
}

fn call(contract: Target, func: &'static str, args: std::vec::Vec<Arg>) -> Ctx {
    Ctx::Call {
        contract,
        func,
        args,
    }
}

fn deposit(i: usize, amount: i128) -> std::vec::Vec<Ctx> {
    std::vec![
        call(
            Target::Pool(i),
            "transact",
            std::vec![Arg::Addr(Target::Account)]
        ),
        call(
            Target::Token(i),
            "transfer",
            std::vec![
                Arg::Addr(Target::Account),
                Arg::Addr(Target::Pool(i)),
                Arg::I128(amount)
            ],
        ),
    ]
}

// ---- generators ----

const FUNCTIONS: &[&str] = &[
    "transact",
    "transfer",
    "rotate_passkey",
    "approve",
    "transfer_from",
    "burn",
    "burn_from",
    "mint",
    "set_admin",
    "claim_fees",
    "upgrade",
    "set_spending_limit",
    "verify",
    "__check_auth",
    "deposit",
    "withdraw",
];

fn target() -> impl Strategy<Value = Target> {
    prop_oneof![
        3 => (0..2usize).prop_map(Target::Pool),
        1 => Just(Target::UnlockedPool),
        3 => (0..2usize).prop_map(Target::Token),
        1 => Just(Target::OtherToken),
        2 => Just(Target::Account),
        1 => Just(Target::Verifier),
        1 => Just(Target::Policy),
        1 => Just(Target::Guardian),
        1 => (0..STRANGERS).prop_map(Target::Stranger),
    ]
}

fn amount() -> impl Strategy<Value = i128> {
    prop_oneof![
        6 => 1i128..=2_000,
        2 => Just(0i128),
        1 => Just(-1i128),
        1 => Just(LIMITS[0]),
        1 => Just(LIMITS[0] + 1),
        1 => Just(LIMITS[1]),
        1 => Just(i128::MAX),
        1 => Just(i128::MIN),
        1 => any::<i128>(),
    ]
}

fn arg() -> impl Strategy<Value = Arg> {
    prop_oneof![
        4 => target().prop_map(Arg::Addr),
        3 => amount().prop_map(Arg::I128),
        1 => any::<u32>().prop_map(Arg::U32),
        1 => any::<bool>().prop_map(Arg::Bool),
        1 => prop_oneof![Just(0u8), Just(65), Just(78)].prop_map(Arg::Bytes),
    ]
}

fn function() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        3 => select(&["transact", "transfer", "rotate_passkey"][..]),
        1 => select(FUNCTIONS),
    ]
}

fn random_context() -> impl Strategy<Value = Ctx> {
    prop_oneof![
        12 => (target(), function(), prop::collection::vec(arg(), 0..5))
            .prop_map(|(contract, func, args)| call(contract, func, args)),
        1 => any::<bool>().prop_map(|with_constructor| Ctx::Create { with_constructor }),
    ]
}

/// Valid shapes, and random lists.
fn template() -> impl Strategy<Value = std::vec::Vec<Ctx>> {
    // Mostly in-limit amounts, so that the unmutated shapes are accepted.
    let amt = || prop_oneof![4 => 0..=LIMITS[0], 1 => amount()];
    let rotation = || call(Target::Account, "rotate_passkey", std::vec![Arg::Bytes(78)]);
    prop_oneof![
        6 => (0..2usize, amt()).prop_map(|(i, a)| deposit(i, a)),
        2 => (amt(), amt()).prop_map(|(a, b)| {
            let mut v = deposit(0, a);
            v.extend(deposit(1, b));
            v
        }),
        3 => Just(std::vec![rotation()]),
        1 => (0..2usize, amt()).prop_map(move |(i, a)| {
            let mut v = deposit(i, a);
            v.push(rotation());
            v
        }),
        // Near-valid deposits whose transact pool, token and destination
        // pool may disagree (pool 0 is token 0's, pool 1 token 1's).
        4 => (0..2usize, 0..2usize, 0..3usize, amt()).prop_map(|(p, t, to, a)| {
            let to = if to == 2 { Target::UnlockedPool } else { Target::Pool(to) };
            std::vec![
                call(Target::Pool(p), "transact", std::vec![]),
                call(
                    Target::Token(t),
                    "transfer",
                    std::vec![Arg::Addr(Target::Account), Arg::Addr(to), Arg::I128(a)],
                ),
            ]
        }),
        1 => (0..2usize).prop_map(|i| std::vec![call(Target::Pool(i), "transact", std::vec![])]),
        3 => prop::collection::vec(random_context(), 1..5),
    ]
}

#[derive(Clone, Debug)]
enum Mutation {
    Contract(Index, Target),
    Function(Index, &'static str),
    SetArg(Index, Index, Arg),
    DropArg(Index, Index),
    PushArg(Index, Arg),
    SwapArgs(Index, Index, Index),
    DropContext(Index),
    DuplicateContext(Index),
    SwapContexts(Index, Index),
    InsertContext(Index, Ctx),
    Reverse,
}

fn mutation() -> impl Strategy<Value = Mutation> {
    let i = any::<Index>;
    prop_oneof![
        (i(), target()).prop_map(|(c, t)| Mutation::Contract(c, t)),
        (i(), function()).prop_map(|(c, f)| Mutation::Function(c, f)),
        (i(), i(), arg()).prop_map(|(c, a, v)| Mutation::SetArg(c, a, v)),
        (i(), i()).prop_map(|(c, a)| Mutation::DropArg(c, a)),
        (i(), arg()).prop_map(|(c, v)| Mutation::PushArg(c, v)),
        (i(), i(), i()).prop_map(|(c, a, b)| Mutation::SwapArgs(c, a, b)),
        i().prop_map(Mutation::DropContext),
        i().prop_map(Mutation::DuplicateContext),
        (i(), i()).prop_map(|(a, b)| Mutation::SwapContexts(a, b)),
        (i(), random_context()).prop_map(|(c, x)| Mutation::InsertContext(c, x)),
        Just(Mutation::Reverse),
    ]
}

fn apply(contexts: &mut std::vec::Vec<Ctx>, m: &Mutation) {
    let n = contexts.len();
    match m {
        Mutation::Contract(c, t) => {
            if let Ctx::Call { contract, .. } = &mut contexts[c.index(n)] {
                *contract = *t;
            }
        }
        Mutation::Function(c, f) => {
            if let Ctx::Call { func, .. } = &mut contexts[c.index(n)] {
                *func = f;
            }
        }
        Mutation::SetArg(c, a, v) => {
            if let Ctx::Call { args, .. } = &mut contexts[c.index(n)] {
                if !args.is_empty() {
                    let k = a.index(args.len());
                    args[k] = v.clone();
                }
            }
        }
        Mutation::DropArg(c, a) => {
            if let Ctx::Call { args, .. } = &mut contexts[c.index(n)] {
                if !args.is_empty() {
                    let k = a.index(args.len());
                    args.remove(k);
                }
            }
        }
        Mutation::PushArg(c, v) => {
            if let Ctx::Call { args, .. } = &mut contexts[c.index(n)] {
                args.push(v.clone());
            }
        }
        Mutation::SwapArgs(c, a, b) => {
            if let Ctx::Call { args, .. } = &mut contexts[c.index(n)] {
                if !args.is_empty() {
                    let (x, y) = (a.index(args.len()), b.index(args.len()));
                    args.swap(x, y);
                }
            }
        }
        Mutation::DropContext(c) => {
            if n > 1 {
                contexts.remove(c.index(n));
            }
        }
        Mutation::DuplicateContext(c) => {
            if n < MAX_CONTEXTS {
                let x = contexts[c.index(n)].clone();
                contexts.insert(c.index(n), x);
            }
        }
        Mutation::SwapContexts(a, b) => contexts.swap(a.index(n), b.index(n)),
        Mutation::InsertContext(c, x) => {
            if n < MAX_CONTEXTS {
                contexts.insert(c.index(n + 1), x.clone());
            }
        }
        Mutation::Reverse => contexts.reverse(),
    }
}

fn rule_ref() -> impl Strategy<Value = RuleRef> {
    prop_oneof![
        (0..2usize).prop_map(RuleRef::Pool),
        (0..2usize).prop_map(RuleRef::Token),
        Just(RuleRef::Recovery),
        Just(RuleRef::Missing),
        Just(RuleRef::Max),
    ]
}

fn rule_ids() -> impl Strategy<Value = RuleIds> {
    let i = any::<Index>;
    prop_oneof![
        10 => Just(RuleIds::Matching),
        1 => (i(), i()).prop_map(|(a, b)| RuleIds::MatchingSwapped(a, b)),
        1 => (i(), rule_ref()).prop_map(|(a, r)| RuleIds::MatchingReplaced(a, r)),
        1 => rule_ref().prop_map(RuleIds::MatchingPlusOne),
        1 => Just(RuleIds::MatchingMinusLast),
        1 => prop::collection::vec(rule_ref(), 0..5).prop_map(RuleIds::Explicit),
    ]
}

fn signers() -> impl Strategy<Value = Signers> {
    prop_oneof![
        10 => Just(Signers::Passkey),
        5 => Just(Signers::Guardian),
        3 => Just(Signers::PasskeyAndGuardian),
        1 => Just(Signers::GuardianUnsigned),
        1 => Just(Signers::StrangerPasskey),
        1 => Just(Signers::Nobody),
    ]
}

fn case() -> impl Strategy<Value = Case> {
    let mutations = prop_oneof![
        2 => Just(std::vec::Vec::new()),
        3 => prop::collection::vec(mutation(), 1..=3),
    ];
    (template(), mutations, rule_ids(), signers()).prop_map(
        |(mut contexts, ms, rule_ids, signers)| {
            for m in &ms {
                apply(&mut contexts, m);
            }
            Case {
                contexts,
                rule_ids,
                signers,
            }
        },
    )
}

// ---- the world: two locked pools on two tokens, one unlocked pool ----

struct World {
    env: Env,
    account: Address,
    verifier: Address,
    policy: Address,
    guardian: Address,
    guardian_key: Ed25519Key,
    pools: [Address; 2],
    unlocked_pool: Address,
    tokens: [Address; 2],
    other_token: Address,
    strangers: std::vec::Vec<Address>,
    pool_rules: [u32; 2],
    token_rules: [u32; 2],
    recovery_rule: u32,
    rule_count: u32,
    pool_hash: BytesN<32>,
    passkey: SigningKey,
    stranger_passkey: SigningKey,
    nonce: Cell<i64>,
}

fn world() -> World {
    let env = test_env();
    // Long TTLs: each case moves the ledger a day or more forward.
    env.ledger().with_mut(|l| {
        l.sequence_number = 1_000;
        l.min_temp_entry_ttl = 2_000_000_000;
        l.min_persistent_entry_ttl = 2_000_000_000;
        l.max_entry_ttl = 2_100_000_000;
    });
    env.mock_all_auths(); // scene setup only; every case below enforces auth
    let admin = Address::generate(&env);
    let sac = |env: &Env| {
        env.register_stellar_asset_contract_v2(admin.clone())
            .address()
    };
    let tokens = [sac(&env), sac(&env)];
    let other_token = sac(&env);
    let pools = [
        deploy_pool(&env, &admin, &tokens[0]),
        deploy_pool(&env, &admin, &tokens[1]),
    ];
    let unlocked_pool = deploy_pool(&env, &admin, &tokens[0]);
    let verifier = env.register(built_wasm("sb_webauthn_verifier").as_slice(), ());
    let policy = env.register(built_wasm("sb_spending_limit_policy").as_slice(), ());
    let guardian_key = Ed25519Key::from_bytes(&GUARDIAN_SECRET);
    let guardian = g_account(&env, &guardian_key);
    let passkey = p256_key(&PASSKEY_SECRET);
    let pool_hash = BytesN::from_array(&env, &Sha256::digest(POOL_WASM).into());
    let account = deploy_account(
        &env,
        &passkey_data(&env, &passkey),
        &verifier,
        &guardian,
        soroban_sdk::vec![
            &env,
            LockedPool {
                pool: pools[0].clone(),
                token: tokens[0].clone(),
            },
            LockedPool {
                pool: pools[1].clone(),
                token: tokens[1].clone(),
            },
        ],
        pool_hash.clone(),
        &policy,
        Map::from_array(
            &env,
            [
                (tokens[0].clone(), LIMITS[0]),
                (tokens[1].clone(), LIMITS[1]),
            ],
        ),
    );
    for t in &tokens {
        StellarAssetClient::new(&env, t).mint(&account, &1_000_000_000);
    }
    let profile: Profile = env.invoke_contract(
        &account,
        &Symbol::new(&env, "profile"),
        soroban_sdk::vec![&env],
    );
    let rule_count: u32 = env.invoke_contract(
        &account,
        &Symbol::new(&env, "get_context_rules_count"),
        soroban_sdk::vec![&env],
    );
    let strangers = (0..STRANGERS).map(|_| Address::generate(&env)).collect();
    env.set_auths(&[]); // enforce from here on
    World {
        pool_rules: [
            profile.pool_rules.get(pools[0].clone()).unwrap(),
            profile.pool_rules.get(pools[1].clone()).unwrap(),
        ],
        token_rules: [
            profile.token_rules.get(tokens[0].clone()).unwrap(),
            profile.token_rules.get(tokens[1].clone()).unwrap(),
        ],
        recovery_rule: profile.recovery_rule,
        rule_count,
        env,
        account,
        verifier,
        policy,
        guardian,
        guardian_key,
        pools,
        unlocked_pool,
        tokens,
        other_token,
        strangers,
        pool_hash,
        passkey,
        stranger_passkey: p256_key(&[33u8; 32]),
        nonce: Cell::new(1),
    }
}

impl World {
    fn address(&self, t: Target) -> Address {
        match t {
            Target::Pool(i) => self.pools[i].clone(),
            Target::UnlockedPool => self.unlocked_pool.clone(),
            Target::Token(i) => self.tokens[i].clone(),
            Target::OtherToken => self.other_token.clone(),
            Target::Account => self.account.clone(),
            Target::Verifier => self.verifier.clone(),
            Target::Policy => self.policy.clone(),
            Target::Guardian => self.guardian.clone(),
            Target::Stranger(i) => self.strangers[i].clone(),
        }
    }

    fn val(&self, a: &Arg) -> Val {
        let env = &self.env;
        match a {
            Arg::Addr(t) => self.address(*t).into_val(env),
            Arg::I128(v) => v.into_val(env),
            Arg::U32(v) => v.into_val(env),
            Arg::Bool(v) => v.into_val(env),
            Arg::Bytes(len) => {
                let mut b = std::vec![0x04u8];
                b.resize(*len as usize, 7);
                b.truncate(*len as usize);
                Bytes::from_slice(env, &b).into_val(env)
            }
        }
    }

    fn context(&self, c: &Ctx) -> Context {
        let env = &self.env;
        match c {
            Ctx::Call {
                contract,
                func,
                args,
            } => Context::Contract(ContractContext {
                contract: self.address(*contract),
                fn_name: Symbol::new(env, func),
                args: Vec::from_iter(env, args.iter().map(|a| self.val(a))),
            }),
            Ctx::Create { with_constructor } => {
                let executable = ContractExecutable::Wasm(self.pool_hash.clone());
                let salt = BytesN::from_array(env, &[3; 32]);
                if *with_constructor {
                    Context::CreateContractWithCtorHostFn(
                        CreateContractWithConstructorHostFnContext {
                            executable,
                            salt,
                            constructor_args: soroban_sdk::vec![env],
                        },
                    )
                } else {
                    Context::CreateContractHostFn(CreateContractHostFnContext { executable, salt })
                }
            }
        }
    }

    fn rule(&self, r: RuleRef) -> u32 {
        match r {
            RuleRef::Pool(i) => self.pool_rules[i],
            RuleRef::Token(i) => self.token_rules[i],
            RuleRef::Recovery => self.recovery_rule,
            RuleRef::Missing => self.rule_count,
            RuleRef::Max => u32::MAX,
        }
    }

    /// The rule that governs a context, if any.
    fn rule_for(&self, c: &Ctx) -> Option<u32> {
        match c {
            Ctx::Call {
                contract: Target::Pool(i),
                ..
            } => Some(self.pool_rules[*i]),
            Ctx::Call {
                contract: Target::Token(i),
                ..
            } => Some(self.token_rules[*i]),
            Ctx::Call {
                contract: Target::Account,
                ..
            } => Some(self.recovery_rule),
            _ => None,
        }
    }

    fn rule_ids(&self, contexts: &[Ctx], r: &RuleIds) -> std::vec::Vec<u32> {
        let mut ids: std::vec::Vec<u32> = contexts
            .iter()
            .map(|c| self.rule_for(c).unwrap_or(self.pool_rules[0]))
            .collect();
        let n = ids.len();
        match r {
            RuleIds::Matching => {}
            RuleIds::MatchingSwapped(a, b) => ids.swap(a.index(n), b.index(n)),
            RuleIds::MatchingReplaced(a, x) => ids[a.index(n)] = self.rule(*x),
            RuleIds::MatchingPlusOne(x) => ids.push(self.rule(*x)),
            RuleIds::MatchingMinusLast => {
                ids.pop();
            }
            RuleIds::Explicit(v) => ids = v.iter().map(|x| self.rule(*x)).collect(),
        }
        ids
    }

    fn next_nonce(&self) -> i64 {
        let n = self.nonce.get();
        self.nonce.set(n + 1);
        n
    }

    /// The guardian's own authorisation entry for `__check_auth(preimage)`.
    fn guardian_entry(&self, payload: &BytesN<32>, ids: &Vec<u32>) -> SorobanAuthorizationEntry {
        let env = &self.env;
        let preimage = AuthDigestPreimage {
            account: self.account.clone(),
            signature_payload: payload.clone(),
            context_rule_ids: ids.clone(),
        };
        let root = invocation(
            env,
            &self.account,
            "__check_auth",
            soroban_sdk::vec![env, preimage.into_val(env)],
            std::vec![],
        );
        let nonce = self.next_nonce();
        let expiration = env.ledger().sequence() + 100;
        let hash = payload_hash(env, nonce, expiration, &root);
        let sig = self.guardian_key.sign(&hash.to_array());
        let sig: Val = soroban_sdk::vec![
            env,
            AccountEd25519Signature {
                public_key: BytesN::from_array(env, &self.guardian_key.verifying_key().to_bytes()),
                signature: BytesN::from_array(env, &sig.to_bytes()),
            },
        ]
        .into_val(env);
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: (&self.guardian).into(),
                nonce,
                signature_expiration_ledger: expiration,
                signature: ScVal::try_from_val(env, &sig).unwrap(),
            }),
            root_invocation: root,
        }
    }

    /// Runs the account's `__check_auth` on `contexts` with `ids`, signed by
    /// `who` over a fresh payload. True when the account accepts.
    fn check(&self, contexts: &[Ctx], ids: &[u32], who: Signers) -> bool {
        let env = &self.env;
        let n = self.next_nonce();
        let payload = BytesN::from_array(env, &Sha256::digest(n.to_be_bytes()).into());
        let ids = Vec::from_slice(env, ids);
        let digest = digest_of(env, &self.account, &payload, &ids);
        let mut signers = Map::new(env);
        let mut entries = std::vec::Vec::new();
        let passkey = |signers: &mut Map<Signer, Bytes>, key: &SigningKey| {
            signers.set(
                Signer::External(self.verifier.clone(), passkey_data(env, key)),
                webauthn_sig(env, key, &digest),
            );
        };
        match who {
            Signers::Passkey => passkey(&mut signers, &self.passkey),
            Signers::StrangerPasskey => passkey(&mut signers, &self.stranger_passkey),
            Signers::Guardian | Signers::GuardianUnsigned | Signers::PasskeyAndGuardian => {
                signers.set(Signer::Delegated(self.guardian.clone()), Bytes::new(env));
                if who != Signers::GuardianUnsigned {
                    entries.push(self.guardian_entry(&payload, &ids));
                }
                if who == Signers::PasskeyAndGuardian {
                    passkey(&mut signers, &self.passkey);
                }
            }
            Signers::Nobody => {}
        }
        env.set_auths(&entries);
        let contexts = Vec::from_iter(env, contexts.iter().map(|c| self.context(c)));
        let auth: Val = AuthPayload {
            signers,
            context_rule_ids: ids,
        }
        .into_val(env);
        env.try_invoke_contract_check_auth::<soroban_sdk::Error>(
            &self.account,
            &payload,
            auth,
            &contexts,
        )
        .is_ok()
    }

    fn advance(&self, ledgers: u32) {
        self.env.ledger().with_mut(|l| l.sequence_number += ledgers);
    }
}

// ---- the model: what the profile allows, written independently ----

/// Per-token spending history `(amount, ledger)`, as the policy keeps it.
#[derive(Clone, Default)]
struct Spending([std::vec::Vec<(i128, u32)>; 2]);

impl Spending {
    /// Spent in the rolling window ending at `now` (an entry at ledger `l`
    /// counts while `l > now - DAY`, as OpenZeppelin's `cleanup_old_entries`).
    fn window(&self, token: usize, now: u32) -> i128 {
        let cutoff = now.saturating_sub(DAY);
        self.0[token]
            .iter()
            .filter(|(_, l)| *l > cutoff)
            .map(|(a, _)| a)
            .sum()
    }
}

fn is_call(c: &Ctx, target: Target, name: &str) -> bool {
    matches!(c, Ctx::Call { contract, func, .. } if *contract == target && *func == name)
}

/// `transfer(account, pool i, amount)` on token `i`, next to pool `i`'s
/// `transact`. Returns the amount argument.
fn deposit_transfer(c: &Ctx, all: &[Ctx]) -> Option<(usize, Arg)> {
    let Ctx::Call {
        contract: Target::Token(t),
        func: "transfer",
        args,
    } = c
    else {
        return None;
    };
    match args.as_slice() {
        [Arg::Addr(Target::Account), Arg::Addr(Target::Pool(p)), amount]
            if p == t && all.iter().any(|x| is_call(x, Target::Pool(*p), "transact")) =>
        {
            Some((*t, amount.clone()))
        }
        _ => None,
    }
}

fn shape_allowed(c: &Ctx, all: &[Ctx]) -> bool {
    match c {
        Ctx::Call {
            contract: Target::Pool(_),
            func,
            ..
        } => *func == "transact",
        Ctx::Call {
            contract: Target::Token(_),
            ..
        } => deposit_transfer(c, all).is_some(),
        Ctx::Call {
            contract: Target::Account,
            func,
            ..
        } => *func == "rotate_passkey",
        _ => false,
    }
}

/// The model's verdict: `Ok(spends)` when the profile allows the case.
fn expected(
    w: &World,
    case: &Case,
    ids: &[u32],
    spending: &Spending,
    now: u32,
) -> Result<std::vec::Vec<(usize, i128)>, &'static str> {
    let cs = &case.contexts;
    if ids.len() != cs.len() {
        return Err("one rule id per context");
    }
    if !cs.iter().all(|c| shape_allowed(c, cs)) {
        return Err("context outside the profile's shape");
    }
    if cs.iter().zip(ids).any(|(c, id)| w.rule_for(c) != Some(*id)) {
        return Err("rule id does not govern its context");
    }
    let passkey_rules = cs
        .iter()
        .any(|c| !is_call(c, Target::Account, "rotate_passkey"));
    let recovery_rule = cs
        .iter()
        .any(|c| is_call(c, Target::Account, "rotate_passkey"));
    match case.signers {
        Signers::StrangerPasskey => return Err("signer is not on any selected rule"),
        Signers::Nobody => return Err("no signer"),
        Signers::Passkey if recovery_rule => return Err("recovery needs the guardian"),
        Signers::Guardian | Signers::GuardianUnsigned if passkey_rules => {
            return Err("guardian is not a signer of pool or token rules")
        }
        Signers::GuardianUnsigned => return Err("guardian did not sign"),
        Signers::PasskeyAndGuardian if !(passkey_rules && recovery_rule) => {
            return Err("a signer is on no selected rule")
        }
        _ => {}
    }
    let mut spends = std::vec::Vec::new();
    let mut window = [spending.window(0, now), spending.window(1, now)];
    for c in cs {
        if let Some((t, amount)) = deposit_transfer(c, cs) {
            let Arg::I128(a) = amount else {
                return Err("transfer amount is not an i128");
            };
            if a < 0 {
                return Err("negative amount");
            }
            if a == 0 {
                continue;
            }
            match window[t].checked_add(a) {
                Some(total) if total <= LIMITS[t] => {
                    window[t] = total;
                    spends.push((t, a));
                }
                _ => return Err("over the daily limit"),
            }
        }
    }
    Ok(spends)
}

/// The plain safety statements, checked on every accepted case without the
/// model.
fn assert_safe(w: &World, case: &Case, ids: &[u32]) -> Result<(), TestCaseError> {
    let cs = &case.contexts;
    prop_assert!(
        matches!(
            case.signers,
            Signers::Passkey | Signers::Guardian | Signers::PasskeyAndGuardian
        ),
        "accepted without a valid account signer"
    );
    for (c, id) in cs.iter().zip(ids) {
        let ok = match c {
            Ctx::Call {
                contract: Target::Pool(i),
                func: "transact",
                ..
            } => *id == w.pool_rules[*i] && case.signers != Signers::Guardian,
            Ctx::Call {
                contract: Target::Token(i),
                ..
            } => {
                let in_limit = matches!(
                    deposit_transfer(c, cs),
                    Some((_, Arg::I128(a))) if (0..=LIMITS[*i]).contains(&a)
                );
                in_limit && *id == w.token_rules[*i] && case.signers != Signers::Guardian
            }
            Ctx::Call {
                contract: Target::Account,
                func: "rotate_passkey",
                ..
            } => *id == w.recovery_rule && case.signers != Signers::Passkey,
            _ => false,
        };
        prop_assert!(ok, "accepted a context outside the profile: {c:?}");
    }
    Ok(())
}

#[test]
fn check_auth_accepts_exactly_the_profile() {
    let w = world();
    let accepted = Cell::new([0u32; 3]); // passkey, guardian, both
    let total = Cell::new(0u32);
    let refused = std::cell::RefCell::new(std::collections::BTreeMap::<&str, u32>::new());
    run(
        "check_auth_accepts_exactly_the_profile",
        2_000,
        case(),
        |case| {
            w.advance(DAY + 1); // a fresh spending window per case
            let ids = w.rule_ids(&case.contexts, &case.rule_ids);
            let want = expected(
                &w,
                &case,
                &ids,
                &Spending::default(),
                w.env.ledger().sequence(),
            );
            let got = w.check(&case.contexts, &ids, case.signers);
            prop_assert_eq!(
                got,
                want.is_ok(),
                "account {} but the model says {:?}; rule ids {:?}",
                if got { "accepted" } else { "refused" },
                want,
                ids
            );
            total.set(total.get() + 1);
            if let Err(reason) = want {
                *refused.borrow_mut().entry(reason).or_default() += 1;
            }
            if got {
                assert_safe(&w, &case, &ids)?;
                let mut a = accepted.get();
                a[match case.signers {
                    Signers::Passkey => 0,
                    Signers::Guardian => 1,
                    _ => 2,
                }] += 1;
                accepted.set(a);
            }
            Ok(())
        },
    );
    let [p, g, b] = accepted.get();
    eprintln!(
        "accepted {} of {} cases: passkey {p}, guardian {g}, both {b}",
        p + g + b,
        total.get()
    );
    eprintln!(
        "refused, by the model's first reason: {:?}",
        refused.borrow()
    );
    // Not vacuous: the generators reach every accepting signer class.
    if total.get() >= 500 {
        assert!(
            p > 0 && g > 0 && b > 0,
            "generators must produce accepted cases"
        );
    }
}

#[test]
fn daily_limit_holds_over_any_sequence() {
    let w = world();
    let step = (
        prop_oneof![
            3 => Just(0u32),
            2 => 1u32..=1_000,
            2 => (DAY - 2)..=(DAY + 2),
            1 => 0u32..=(2 * DAY),
        ],
        0..2usize,
        prop_oneof![
            4 => 1i128..=400,
            2 => 1i128..=LIMITS[1],
            1 => amount(),
        ],
    );
    run(
        "daily_limit_holds_over_any_sequence",
        48,
        prop::collection::vec(step, 1..=12),
        |steps| {
            w.advance(DAY + 1);
            let mut spending = Spending::default();
            for (advance, t, amount) in steps {
                w.advance(advance);
                let now = w.env.ledger().sequence();
                let contexts = deposit(t, amount);
                let case = Case {
                    contexts: contexts.clone(),
                    rule_ids: RuleIds::Matching,
                    signers: Signers::Passkey,
                };
                let ids = w.rule_ids(&contexts, &RuleIds::Matching);
                let want = expected(&w, &case, &ids, &spending, now);
                let got = w.check(&contexts, &ids, Signers::Passkey);
                prop_assert_eq!(
                    got,
                    want.is_ok(),
                    "step {:?}: model {:?}",
                    (advance, t, amount),
                    want
                );
                if let Ok(spends) = want {
                    for (t, a) in spends {
                        spending.0[t].push((a, now));
                    }
                }
                for (t, limit) in LIMITS.iter().enumerate() {
                    prop_assert!(spending.window(t, now) <= *limit);
                }
            }
            Ok(())
        },
    );
}

#[test]
fn real_deposits_never_exceed_the_daily_limit() {
    // Through the pool: `transact` pulls the nested transfer, the host builds
    // the contexts from the signed tree, the token moves.
    let step = (
        prop_oneof![2 => Just(0u32), 1 => 1u32..=DAY, 1 => (DAY - 1)..=(DAY + 1)],
        prop_oneof![3 => 1i128..=LIMIT, 1 => (LIMIT - 5)..=(LIMIT + 5)],
    );
    run(
        "real_deposits_never_exceed_the_daily_limit",
        12,
        prop::collection::vec(step, 1..=6),
        |steps| {
            let s = scene();
            let key = p256_key(&PASSKEY_SECRET);
            let mut history: std::vec::Vec<(i128, u32)> = std::vec::Vec::new();
            let mut deposited = 0;
            for (advance, amount) in steps {
                s.env.ledger().with_mut(|l| l.sequence_number += advance);
                let now = s.env.ledger().sequence();
                let cutoff = now.saturating_sub(DAY);
                let window: i128 = history
                    .iter()
                    .filter(|(_, l)| *l > cutoff)
                    .map(|(a, _)| a)
                    .sum();
                let want = window + amount <= LIMIT;
                let got = s.try_deposit(&s.pool, amount, By::Passkey(&key));
                prop_assert_eq!(got, want, "deposit {} at window {}", amount, window);
                if got {
                    history.push((amount, now));
                    deposited += amount;
                }
                prop_assert_eq!(s.balance(&s.pool), deposited);
            }
            Ok(())
        },
    );
}
