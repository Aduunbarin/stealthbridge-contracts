//! Shared scene and signing helpers for the passkey-account integration tests
//! (real WebAuthn and Ed25519 signatures, the locked pool WASM). Used by
//! `personal_passkey.rs` and `check_auth_properties.rs`; reusable for other
//! account profiles.
#![allow(dead_code)]

use ed25519_dalek::{Signer as _, SigningKey as Ed25519Key};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature as P256Signature, SigningKey};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    auth::{Context, ContractContext},
    contract, contractimpl, contracttype,
    testutils::{Address as _, EnvTestConfig, Ledger},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::{
        self, AccountEntry, AccountEntryExt, AccountId, HashIdPreimage,
        HashIdPreimageSorobanAuthorization, LedgerEntry, LedgerEntryData, LedgerEntryExt,
        LedgerKey, LedgerKeyAccount, Limits, PublicKey, ScAddress, ScVal, SequenceNumber,
        SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, SorobanCredentials, Thresholds, ToXdr, Uint256, WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, Map, String, Symbol, TryFromVal, Val, Vec, I256, U256,
};
use std::rc::Rc;

pub mod pool {
    #![allow(clippy::too_many_arguments)]
    soroban_sdk::contractimport!(file = "testdata/pool.wasm");
}

pub const POOL_WASM: &[u8] = include_bytes!("../../testdata/pool.wasm");
pub const ASP_MEMBERSHIP_WASM: &[u8] = include_bytes!("../../testdata/asp_membership.wasm");
pub const ASP_NON_MEMBERSHIP_WASM: &[u8] = include_bytes!("../../testdata/asp_non_membership.wasm");
pub const LOCK: &str = include_str!("../../../../integrations/privacy-dependency-lock.v2.json");
pub const MANIFEST: &str =
    include_str!("../../../../deployments/testnet/personal-passkey-account.v1.json");

pub const DAY: u32 = 17_280;
pub const LIMIT: i128 = 1_000;
pub const PASSKEY_SECRET: [u8; 32] = [7u8; 32];
pub const NEW_PASSKEY_SECRET: [u8; 32] = [9u8; 32];
pub const GUARDIAN_SECRET: [u8; 32] = [21u8; 32];
/// BN254 scalar field modulus (the pool reduces the ext-data hash by it).
pub const BN254_R: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

pub fn built_wasm(name: &str) -> std::vec::Vec<u8> {
    let path = format!(
        "{}/../../target/wasm32v1-none/release/{name}.wasm",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|_| {
        panic!("{path} missing: run `stellar contract build` at the repository root first")
    })
}

pub fn sha256_hex(bytes: &[u8]) -> std::string::String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

/// The locked plain-pool code hash (lock: every `gvk: off` pool).
pub fn locked_pool_sha256() -> std::string::String {
    let lock = json(LOCK);
    let rail = &lock["rails"]["personal-shielded-pool"];
    let mut hashes: std::vec::Vec<_> = rail["testnetDeployment"]["contracts"]
        .as_array()
        .unwrap()
        .iter()
        .chain(rail["stealthbridgePools"]["contracts"].as_array().unwrap())
        .filter(|c| c["role"] == "pool" && c["gvk"] == "off")
        .map(|c| c["wasmSha256"].as_str().unwrap().to_owned())
        .collect();
    hashes.dedup();
    assert_eq!(hashes.len(), 1, "one plain-pool code hash in the lock");
    hashes.remove(0)
}

pub fn locked_sha256_for_role(role: &str) -> std::string::String {
    let lock = json(LOCK);
    lock["rails"]["personal-shielded-pool"]["testnetDeployment"]["contracts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["role"] == role)
        .unwrap()["wasmSha256"]
        .as_str()
        .unwrap()
        .to_owned()
}

pub fn rp_id() -> std::string::String {
    json(MANIFEST)["webauthn"]["rpId"]
        .as_str()
        .unwrap()
        .to_owned()
}

// ---- mirrors of the account's and OpenZeppelin v0.8.0's contract types ----

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Signer {
    Delegated(Address),
    External(Address, Bytes),
}

#[contracttype]
#[derive(Clone)]
pub struct AuthPayload {
    pub signers: Map<Signer, Bytes>,
    pub context_rule_ids: Vec<u32>,
}

#[contracttype]
#[derive(Clone)]
pub struct AuthDigestPreimage {
    pub account: Address,
    pub signature_payload: BytesN<32>,
    pub context_rule_ids: Vec<u32>,
}

#[contracttype]
#[derive(Clone)]
pub struct WebAuthnSigData {
    pub signature: BytesN<64>,
    pub authenticator_data: Bytes,
    pub client_data: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockedPool {
    pub pool: Address,
    pub token: Address,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub enum ContextRuleType {
    Default,
    CallContract(Address),
    CreateContract(BytesN<32>),
    CreateContractExternalRef(Address, String),
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct ContextRule {
    pub id: u32,
    pub context_type: ContextRuleType,
    pub name: String,
    pub signers: Vec<Signer>,
    pub signer_ids: Vec<u32>,
    pub policies: Vec<Address>,
    pub policy_ids: Vec<u32>,
    pub valid_until: Option<u32>,
}

/// OpenZeppelin v0.8.0 `policies::spending_limit` storage, as the policy returns it.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct SpendingEntry {
    pub amount: i128,
    pub ledger_sequence: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct SpendingLimitData {
    pub spending_limit: i128,
    pub period_ledgers: u32,
    pub spending_history: Vec<SpendingEntry>,
    pub cached_total_spent: i128,
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct Profile {
    pub guardian: Address,
    pub passkey_verifier: Address,
    pub spending_limit_policy: Address,
    pub pool_wasm_hash: BytesN<32>,
    pub period_ledgers: u32,
    pub pools: Vec<LockedPool>,
    pub pool_rules: Map<Address, u32>,
    pub token_rules: Map<Address, u32>,
    pub recovery_rule: u32,
    pub passkey: Signer,
}

#[contracttype]
#[derive(Clone)]
pub struct AccountEd25519Signature {
    pub public_key: BytesN<32>,
    pub signature: BytesN<64>,
}

/// Upstream `pool_core::ext_data::ExtDataDomain` (hashed by the pool).
#[contracttype]
#[derive(Clone)]
pub struct ExtDataDomain {
    pub pool: Address,
    pub token: Address,
    pub recipient: Address,
    pub ext_amount: I256,
    encrypted_output0: Bytes,
    encrypted_output1: Bytes,
}

/// Test-only Groth16 verifier: accepts every proof. Never deployed.
#[contract]
pub struct AcceptAnyProof;

#[contractimpl]
impl AcceptAnyProof {
    pub fn verify(_e: Env, _proof: Val, _public_inputs: Val) -> bool {
        true
    }
}

/// Any other contract that asks the account for authorisation.
#[contract]
pub struct Probe;

#[contractimpl]
impl Probe {
    pub fn ping(_e: Env, caller: Address) {
        caller.require_auth();
    }
}

// ---- scene ----

pub struct Scene {
    pub env: Env,
    pub account: Address,
    pub verifier: Address,
    pub policy: Address,
    pub token: Address,
    pub pool: Address,
    /// Same code and token as `pool`, but not locked in the account.
    pub other_pool: Address,
    pub guardian: Address,
    pub guardian_key: Ed25519Key,
    pub nonce: std::cell::Cell<i64>,
    pub note: std::cell::Cell<u32>,
}

pub fn p256_key(secret: &[u8; 32]) -> SigningKey {
    SigningKey::from_slice(secret).unwrap()
}

pub fn passkey_data(env: &Env, key: &SigningKey) -> Bytes {
    let mut data = key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    data.extend_from_slice(b"credential-id");
    Bytes::from_slice(env, &data)
}

/// A classic G account whose master key is `key`.
pub fn g_account(env: &Env, key: &Ed25519Key) -> Address {
    let id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
        key.verifying_key().to_bytes(),
    )));
    let k = Rc::new(LedgerKey::Account(LedgerKeyAccount {
        account_id: id.clone(),
    }));
    let v = Rc::new(LedgerEntry {
        data: LedgerEntryData::Account(AccountEntry {
            account_id: id.clone(),
            balance: 100_000_000,
            flags: 0,
            home_domain: Default::default(),
            inflation_dest: None,
            num_sub_entries: 0,
            seq_num: SequenceNumber(0),
            thresholds: Thresholds([1, 1, 1, 1]),
            signers: Default::default(),
            ext: AccountEntryExt::V0,
        }),
        last_modified_ledger_seq: 0,
        ext: LedgerEntryExt::V0,
    });
    env.host().add_ledger_entry(&k, &v, None).unwrap();
    Address::try_from_val(env, &ScAddress::Account(id)).unwrap()
}

pub fn deploy_pool(env: &Env, admin: &Address, token: &Address) -> Address {
    let asp_m = env.register(ASP_MEMBERSHIP_WASM, (admin.clone(), 10u32));
    let asp_nm = env.register(ASP_NON_MEMBERSHIP_WASM, (admin.clone(),));
    let verifier = env.register(AcceptAnyProof, ());
    let hash = |b: &[u8]| BytesN::<32>::from_array(env, &Sha256::digest(b).into());
    env.register(
        POOL_WASM,
        (
            admin.clone(),
            token.clone(),
            verifier,
            asp_m,
            asp_nm,
            hash(ASP_MEMBERSHIP_WASM),
            hash(ASP_NON_MEMBERSHIP_WASM),
            0i128,
            0i128,
            U256::from_u128(env, 1_000_000_000_000),
            10u32,
            2u32, // blocklist, as every locked pool
            String::from_str(env, "tests"),
        ),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn deploy_account(
    env: &Env,
    passkey: &Bytes,
    verifier: &Address,
    guardian: &Address,
    pools: Vec<LockedPool>,
    pool_hash: BytesN<32>,
    policy: &Address,
    limits: Map<Address, i128>,
) -> Address {
    env.register(
        built_wasm("sb_personal_passkey_account").as_slice(),
        (
            passkey.clone(),
            verifier.clone(),
            guardian.clone(),
            pools,
            pool_hash,
            policy.clone(),
            limits,
            DAY,
        ),
    )
}

/// A test environment that does not write `test_snapshots/` on drop (the
/// property tests create many).
pub fn test_env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

pub fn scene() -> Scene {
    assert_eq!(
        sha256_hex(POOL_WASM),
        locked_pool_sha256(),
        "pool WASM is the locked code"
    );
    assert_eq!(
        sha256_hex(ASP_MEMBERSHIP_WASM),
        locked_sha256_for_role("asp-membership")
    );
    assert_eq!(
        sha256_hex(ASP_NON_MEMBERSHIP_WASM),
        locked_sha256_for_role("asp-non-membership")
    );

    let env = test_env();
    env.ledger().with_mut(|l| l.sequence_number = 1_000);
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let token = env
        .register_stellar_asset_contract_v2(admin.clone())
        .address();
    let pool = deploy_pool(&env, &admin, &token);
    let other_pool = deploy_pool(&env, &admin, &token);
    let verifier = env.register(built_wasm("sb_webauthn_verifier").as_slice(), ());
    let policy = env.register(built_wasm("sb_spending_limit_policy").as_slice(), ());
    let guardian_key = Ed25519Key::from_bytes(&GUARDIAN_SECRET);
    let guardian = g_account(&env, &guardian_key);

    let pool_hash = BytesN::from_array(&env, &Sha256::digest(POOL_WASM).into());
    let account = deploy_account(
        &env,
        &passkey_data(&env, &p256_key(&PASSKEY_SECRET)),
        &verifier,
        &guardian,
        vec![
            &env,
            LockedPool {
                pool: pool.clone(),
                token: token.clone(),
            },
        ],
        pool_hash,
        &policy,
        Map::from_array(&env, [(token.clone(), LIMIT)]),
    );
    StellarAssetClient::new(&env, &token).mint(&account, &10_000);

    Scene {
        env,
        account,
        verifier,
        policy,
        token,
        pool,
        other_pool,
        guardian,
        guardian_key,
        nonce: std::cell::Cell::new(1),
        note: std::cell::Cell::new(1),
    }
}

// ---- authorisation entries ----

pub fn invocation(
    env: &Env,
    contract: &Address,
    name: &str,
    args: Vec<Val>,
    subs: std::vec::Vec<SorobanAuthorizedInvocation>,
) -> SorobanAuthorizedInvocation {
    let args: std::vec::Vec<ScVal> = args
        .iter()
        .map(|v| ScVal::try_from_val(env, &v).unwrap())
        .collect();
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(xdr::InvokeContractArgs {
            contract_address: contract.into(),
            function_name: name.try_into().unwrap(),
            args: args.try_into().unwrap(),
        }),
        sub_invocations: subs.try_into().unwrap(),
    }
}

pub fn payload_hash(
    env: &Env,
    nonce: i64,
    expiration: u32,
    root: &SorobanAuthorizedInvocation,
) -> BytesN<32> {
    let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: xdr::Hash(env.ledger().network_id().to_array()),
        nonce,
        signature_expiration_ledger: expiration,
        invocation: root.clone(),
    });
    BytesN::from_array(
        env,
        &Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into(),
    )
}

pub fn b64url(data: &[u8]) -> std::string::String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = std::string::String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// A WebAuthn assertion by `key` over `digest`, as a browser would produce it
/// for RP ID `rp_id()` (UP and UV set).
pub fn webauthn_sig(env: &Env, key: &SigningKey, digest: &BytesN<32>) -> Bytes {
    let rp = rp_id();
    let client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{rp}","crossOrigin":false}}"#,
        b64url(&digest.to_array())
    );
    let mut auth_data = Sha256::digest(rp.as_bytes()).to_vec();
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&[0, 0, 0, 1]);
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
    let sig: P256Signature = key.sign_prehash(&Sha256::digest(&signed)).unwrap();
    let sig = sig.normalize_s().unwrap_or(sig);
    let raw: [u8; 64] = sig.to_bytes().into();
    WebAuthnSigData {
        signature: BytesN::from_array(env, &raw),
        authenticator_data: Bytes::from_slice(env, &auth_data),
        client_data: Bytes::from_slice(env, client_data.as_bytes()),
    }
    .to_xdr(env)
}

pub fn digest_of(
    env: &Env,
    account: &Address,
    payload: &BytesN<32>,
    rule_ids: &Vec<u32>,
) -> BytesN<32> {
    let preimage = AuthDigestPreimage {
        account: account.clone(),
        signature_payload: payload.clone(),
        context_rule_ids: rule_ids.clone(),
    };
    // The account computes the same value with env.crypto().sha256.
    env.crypto().sha256(&preimage.to_xdr(env)).into()
}

pub enum By<'a> {
    Passkey(&'a SigningKey),
    Guardian,
}

impl Scene {
    pub fn next_nonce(&self) -> i64 {
        let n = self.nonce.get();
        self.nonce.set(n + 1);
        n
    }

    pub fn profile(&self) -> Profile {
        self.env.invoke_contract(
            &self.account,
            &Symbol::new(&self.env, "profile"),
            vec![&self.env],
        )
    }

    pub fn context_rule(&self, id: u32) -> ContextRule {
        self.env.invoke_contract(
            &self.account,
            &Symbol::new(&self.env, "get_context_rule"),
            vec![&self.env, id.into_val(&self.env)],
        )
    }

    pub fn pool_rule(&self) -> u32 {
        self.profile().pool_rules.get(self.pool.clone()).unwrap()
    }

    pub fn token_rule(&self) -> u32 {
        self.profile().token_rules.get(self.token.clone()).unwrap()
    }

    pub fn passkey_signer(&self, key: &SigningKey) -> Signer {
        Signer::External(self.verifier.clone(), passkey_data(&self.env, key))
    }

    /// The account's authorisation entries for `root`, signed `by`, selecting
    /// `rule_ids` (one per context).
    pub fn entries(
        &self,
        root: SorobanAuthorizedInvocation,
        rule_ids: &[u32],
        by: By,
    ) -> std::vec::Vec<SorobanAuthorizationEntry> {
        let env = &self.env;
        let nonce = self.next_nonce();
        let expiration = env.ledger().sequence() + 100;
        let payload = payload_hash(env, nonce, expiration, &root);
        let ids = Vec::from_slice(env, rule_ids);
        let mut out = std::vec::Vec::new();
        let mut signers = Map::new(env);
        match by {
            By::Passkey(key) => {
                let digest = digest_of(env, &self.account, &payload, &ids);
                signers.set(self.passkey_signer(key), webauthn_sig(env, key, &digest));
            }
            By::Guardian => {
                signers.set(Signer::Delegated(self.guardian.clone()), Bytes::new(env));
                // The guardian's own entry: `__check_auth(preimage)` on the account.
                let preimage = AuthDigestPreimage {
                    account: self.account.clone(),
                    signature_payload: payload.clone(),
                    context_rule_ids: ids.clone(),
                };
                let g_root = invocation(
                    env,
                    &self.account,
                    "__check_auth",
                    vec![env, preimage.into_val(env)],
                    std::vec![],
                );
                let g_nonce = self.next_nonce();
                let g_payload = payload_hash(env, g_nonce, expiration, &g_root);
                let sig = self.guardian_key.sign(&g_payload.to_array());
                let g_sig: Val = vec![
                    env,
                    AccountEd25519Signature {
                        public_key: BytesN::from_array(
                            env,
                            &self.guardian_key.verifying_key().to_bytes(),
                        ),
                        signature: BytesN::from_array(env, &sig.to_bytes()),
                    },
                ]
                .into_val(env);
                out.push(SorobanAuthorizationEntry {
                    credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                        address: (&self.guardian).into(),
                        nonce: g_nonce,
                        signature_expiration_ledger: expiration,
                        signature: ScVal::try_from_val(env, &g_sig).unwrap(),
                    }),
                    root_invocation: g_root,
                });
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
                credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                    address: (&self.account).into(),
                    nonce,
                    signature_expiration_ledger: expiration,
                    signature: ScVal::try_from_val(env, &auth).unwrap(),
                }),
                root_invocation: root,
            },
        );
        out
    }

    /// A deposit of `amount` into `pool`: a proof the stand-in verifier
    /// accepts, with every public input the pool itself checks made right.
    pub fn deposit_call(&self, pool: &Address, amount: i128) -> (pool::Proof, pool::ExtData) {
        let env = &self.env;
        let client = pool::Client::new(env, pool);
        let ext_data = pool::ExtData {
            recipient: self.account.clone(),
            ext_amount: I256::from_i128(env, amount),
            encrypted_output0: Bytes::from_array(env, &[1; 8]),
            encrypted_output1: Bytes::from_array(env, &[2; 8]),
        };
        let domain = ExtDataDomain {
            pool: pool.clone(),
            token: self.token.clone(),
            recipient: ext_data.recipient.clone(),
            ext_amount: ext_data.ext_amount.clone(),
            encrypted_output0: ext_data.encrypted_output0.clone(),
            encrypted_output1: ext_data.encrypted_output1.clone(),
        };
        let digest: BytesN<32> = env.crypto().keccak256(&domain.to_xdr(env)).into();
        let r = U256::from_be_bytes(env, &Bytes::from_array(env, &BN254_R));
        let reduced = U256::from_be_bytes(env, &Bytes::from(digest)).rem_euclid(&r);
        let mut hash = [0u8; 32];
        reduced.to_be_bytes().copy_into_slice(&mut hash);

        let n = self.note.get();
        self.note.set(n + 4);
        let non_membership_root = client.get_asp_non_membership_root();
        let proof = pool::Proof {
            proof: pool::Groth16Proof {
                a: BytesN::from_array(env, &[0; 64]),
                b: BytesN::from_array(env, &[0; 128]),
                c: BytesN::from_array(env, &[0; 64]),
            },
            root: client.get_root(),
            input_nullifiers: vec![env, U256::from_u32(env, n), U256::from_u32(env, n + 1)],
            output_commitment0: U256::from_u32(env, n + 2),
            output_commitment1: U256::from_u32(env, n + 3),
            public_amount: U256::from_u128(env, amount as u128),
            ext_data_hash: BytesN::from_array(env, &hash),
            asp_membership_root: U256::from_u32(env, 0),
            asp_non_membership_root: non_membership_root,
        };
        (proof, ext_data)
    }

    pub fn transact_root(
        &self,
        pool: &Address,
        proof: &pool::Proof,
        ext: &pool::ExtData,
        amount: i128,
        nested: bool,
    ) -> SorobanAuthorizedInvocation {
        let env = &self.env;
        let transfer = invocation(
            env,
            &self.token,
            "transfer",
            vec![
                env,
                self.account.into_val(env),
                pool.into_val(env),
                amount.into_val(env),
            ],
            std::vec![],
        );
        invocation(
            env,
            pool,
            "transact",
            vec![
                env,
                proof.into_val(env),
                ext.into_val(env),
                self.account.into_val(env),
            ],
            if nested {
                std::vec![transfer]
            } else {
                std::vec![]
            },
        )
    }

    /// Passkey-signed deposit into `pool` with the right rule ids.
    pub fn try_deposit(&self, pool: &Address, amount: i128, by: By) -> bool {
        let (proof, ext) = self.deposit_call(pool, amount);
        let root = self.transact_root(pool, &proof, &ext, amount, true);
        let pool_rule = self
            .profile()
            .pool_rules
            .get(pool.clone())
            .unwrap_or(self.pool_rule());
        self.env
            .set_auths(&self.entries(root, &[pool_rule, self.token_rule()], by));
        pool::Client::new(&self.env, pool)
            .try_transact(&proof, &ext, &self.account)
            .is_ok()
    }

    pub fn balance(&self, who: &Address) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(who)
    }

    /// Runs the account's `__check_auth` directly on hand-made contexts, with
    /// a real passkey assertion over them.
    pub fn check_auth_with_passkey(&self, contexts: Vec<Context>, rule_ids: &[u32]) -> bool {
        let env = &self.env;
        let payload = BytesN::from_array(env, &[42; 32]);
        let ids = Vec::from_slice(env, rule_ids);
        let key = p256_key(&PASSKEY_SECRET);
        let digest = digest_of(env, &self.account, &payload, &ids);
        let mut signers = Map::new(env);
        signers.set(self.passkey_signer(&key), webauthn_sig(env, &key, &digest));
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
}

pub fn contract_ctx(env: &Env, contract: &Address, fn_name: &str, args: Vec<Val>) -> Context {
    Context::Contract(ContractContext {
        contract: contract.clone(),
        fn_name: Symbol::new(env, fn_name),
        args,
    })
}
