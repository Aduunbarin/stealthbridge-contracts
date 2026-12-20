//! Two pools running the locked pool code through one beacon (CAP-85).

#[path = "../../../../accounts/personal-passkey-tests/tests/common/mod.rs"]
mod common;

use cap85_beacon::{Beacon, BeaconClient, Config};
use common::{pool, AcceptAnyProof, Scene, ASP_MEMBERSHIP_WASM, ASP_NON_MEMBERSHIP_WASM};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::StellarAssetClient,
    vec, Address, Bytes, BytesN, Env, Executable, IntoVal, String, Symbol, Val, Vec, U256,
};

const DELAY: u32 = 100;

struct Fleet {
    s: Scene,
    beacon: Address,
    pools: [Address; 2],
}

impl Fleet {
    fn beacon(&self) -> BeaconClient<'_> {
        BeaconClient::new(&self.s.env, &self.beacon)
    }
    fn wait(&self) {
        let l = self.s.env.ledger();
        l.with_mut(|l| l.sequence_number += DELAY);
    }
    fn deposit(&self, pool: &Address, amount: i128) -> U256 {
        let (proof, ext) = self.s.deposit_call(pool, amount);
        pool::Client::new(&self.s.env, pool).transact(&proof, &ext, &self.s.account);
        proof.input_nullifiers.get_unchecked(0)
    }
    /// Everything a user's notes depend on.
    fn state(&self, pool: &Address, spent: &U256) -> (U256, bool, i128) {
        let c = pool::Client::new(&self.s.env, pool);
        (c.get_root(), c.is_spent(spent), self.s.balance(pool))
    }
    fn code(&self, hash: &BytesN<32>) -> [bool; 2] {
        let wasm = Some(Executable::Wasm(hash.clone()));
        [0, 1].map(|i| self.pools[i].executable() == wasm)
    }
}

/// The locked pool code with an extra custom section: the same behaviour
/// under another hash, as a bug-fix release would have.
fn next_version(env: &Env) -> BytesN<32> {
    let mut wasm = common::POOL_WASM.to_vec();
    wasm.extend_from_slice(&[0, 3, 2, b'v', b'2']);
    env.deployer()
        .upload_contract_wasm(Bytes::from_slice(env, &wasm))
}

fn hostile(env: &Env) -> BytesN<32> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../target/wasm32v1-none/release/cap85_hostile.wasm"
    );
    let wasm = std::fs::read(path).expect("run `stellar contract build` in this folder first");
    env.deployer()
        .upload_contract_wasm(Bytes::from_slice(env, &wasm))
}

fn fleet() -> Fleet {
    let env = common::test_env();
    env.ledger().with_mut(|l| l.sequence_number = 1_000);
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let token = env
        .register_stellar_asset_contract_v2(admin.clone())
        .address();
    let locked = env
        .deployer()
        .upload_contract_wasm(Bytes::from_slice(&env, common::POOL_WASM));
    let config = Config {
        admins: (Address::generate(&env), Address::generate(&env)),
        delay_ledgers: DELAY,
    };
    let beacon = env.register(Beacon, (config, locked));
    let hash = |b: &[u8]| BytesN::<32>::from_array(&env, &Sha256::digest(b).into());
    let pools = [1u8, 2].map(|n| {
        let args: Vec<Val> = vec![
            &env,
            admin.into_val(&env),
            token.into_val(&env),
            env.register(AcceptAnyProof, ()).into_val(&env),
            env.register(ASP_MEMBERSHIP_WASM, (admin.clone(), 10u32))
                .into_val(&env),
            env.register(ASP_NON_MEMBERSHIP_WASM, (admin.clone(),))
                .into_val(&env),
            hash(ASP_MEMBERSHIP_WASM).into_val(&env),
            hash(ASP_NON_MEMBERSHIP_WASM).into_val(&env),
            0i128.into_val(&env),
            0i128.into_val(&env),
            U256::from_u128(&env, 1_000_000_000_000).into_val(&env),
            10u32.into_val(&env),
            2u32.into_val(&env),
            String::from_str(&env, "tests").into_val(&env),
        ];
        BeaconClient::new(&env, &beacon).deploy_pool(&BytesN::from_array(&env, &[n; 32]), &args)
    });
    let account = Address::generate(&env);
    StellarAssetClient::new(&env, &token).mint(&account, &10_000);
    let s = Scene {
        account,
        verifier: admin.clone(),
        policy: admin.clone(),
        token,
        pool: pools[0].clone(),
        other_pool: pools[1].clone(),
        guardian: admin,
        guardian_key: ed25519_dalek::SigningKey::from_bytes(&[1; 32]),
        nonce: std::cell::Cell::new(1),
        note: std::cell::Cell::new(1),
        env,
    };
    Fleet { s, beacon, pools }
}

#[test]
fn one_change_upgrades_both_pools_and_keeps_their_state() {
    let f = fleet();
    let old = f.beacon().current().unwrap();
    assert_eq!(f.code(&old), [true, true]);
    let spent = [f.deposit(&f.pools[0], 300), f.deposit(&f.pools[1], 500)];
    let before = [0, 1].map(|i| f.state(&f.pools[i], &spent[i]));
    assert_eq!((before[0].2, before[1].2), (300, 500));

    let new = next_version(&f.s.env);
    f.beacon().propose(&new);
    assert_eq!(f.code(&old), [true, true], "announced, not applied");
    f.wait();
    f.beacon().apply();

    assert_eq!(f.code(&new), [true, true]);
    assert_eq!([0, 1].map(|i| f.state(&f.pools[i], &spent[i])), before);
    // Both still take deposits, and a used nullifier is still refused.
    f.deposit(&f.pools[0], 10);
    f.deposit(&f.pools[1], 10);
    f.s.note.set(1);
    let (proof, ext) = f.s.deposit_call(&f.pools[0], 10);
    assert!(pool::Client::new(&f.s.env, &f.pools[0])
        .try_transact(&proof, &ext, &f.s.account)
        .is_err());
}

#[test]
fn an_unauthorised_early_or_broken_upgrade_changes_neither_pool() {
    let f = fleet();
    let (env, old) = (&f.s.env, f.beacon().current().unwrap());
    let unchanged = || assert_eq!(f.code(&old), [true, true]);

    assert!(f.beacon().try_apply().is_err(), "nothing announced");
    let new = next_version(env);
    f.beacon().propose(&new);
    assert!(f.beacon().try_apply().is_err(), "before the delay");
    unchanged();

    // Code that was never uploaded: the host refuses it when it is applied.
    f.beacon().propose(&BytesN::from_array(env, &[7; 32]));
    f.wait();
    assert!(f.beacon().try_apply().is_err());
    unchanged();
    f.deposit(&f.pools[0], 10);

    // One admin alone, or nobody.
    let config: Config = env.as_contract(&f.beacon, || {
        let key: Vec<Val> = vec![env, Symbol::new(env, "Config").into_val(env)];
        env.storage().instance().get(&key).unwrap()
    });
    let propose = soroban_sdk::testutils::MockAuthInvoke {
        contract: &f.beacon,
        fn_name: "propose",
        args: (new.clone(),).into_val(env),
        sub_invokes: &[],
    };
    for who in [Some(&config.admins.0), Some(&config.admins.1), None] {
        let auths: std::vec::Vec<_> = who
            .iter()
            .map(|a| soroban_sdk::testutils::MockAuth {
                address: a,
                invoke: &propose,
            })
            .collect();
        env.mock_auths(&auths);
        assert!(f.beacon().try_propose(&new).is_err());
    }
    unchanged();
}

#[test]
fn whoever_controls_the_beacon_can_take_every_pool_s_money() {
    // The reason this needs an owner decision: an upgrade is full control.
    let f = fleet();
    f.deposit(&f.pools[0], 300);
    f.deposit(&f.pools[1], 500);
    f.beacon().propose(&hostile(&f.s.env));
    f.wait();
    f.beacon().apply();
    let thief = Address::generate(&f.s.env);
    for pool in &f.pools {
        f.s.env.invoke_contract::<()>(
            pool,
            &Symbol::new(&f.s.env, "sweep"),
            vec![
                &f.s.env,
                f.s.token.into_val(&f.s.env),
                thief.into_val(&f.s.env),
            ],
        );
    }
    assert_eq!(f.s.balance(&thief), 800);
}
