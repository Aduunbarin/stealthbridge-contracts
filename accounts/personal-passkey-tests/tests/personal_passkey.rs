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

use ed25519_dalek::{Signer as _, SigningKey as Ed25519Key};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature as P256Signature, SigningKey};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    auth::{Context, ContractContext},
    contract, contractimpl, contracttype,
    testutils::{Address as _, Ledger},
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

mod pool {
    #![allow(clippy::too_many_arguments)]
    soroban_sdk::contractimport!(file = "testdata/pool.wasm");
}

const POOL_WASM: &[u8] = include_bytes!("../testdata/pool.wasm");
const ASP_MEMBERSHIP_WASM: &[u8] = include_bytes!("../testdata/asp_membership.wasm");
const ASP_NON_MEMBERSHIP_WASM: &[u8] = include_bytes!("../testdata/asp_non_membership.wasm");
const LOCK: &str = include_str!("../../../integrations/privacy-dependency-lock.v2.json");
const MANIFEST: &str =
    include_str!("../../../deployments/testnet/personal-passkey-account.v1.json");

const DAY: u32 = 17_280;
const LIMIT: i128 = 1_000;
const PASSKEY_SECRET: [u8; 32] = [7u8; 32];
const NEW_PASSKEY_SECRET: [u8; 32] = [9u8; 32];
const GUARDIAN_SECRET: [u8; 32] = [21u8; 32];
/// BN254 scalar field modulus (the pool reduces the ext-data hash by it).
const BN254_R: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

fn built_wasm(name: &str) -> std::vec::Vec<u8> {
    let path = format!(
        "{}/../../target/wasm32v1-none/release/{name}.wasm",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|_| {
        panic!("{path} missing: run `stellar contract build` at the repository root first")
    })
}

fn sha256_hex(bytes: &[u8]) -> std::string::String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

/// The locked plain-pool code hash (lock: every `gvk: off` pool).
fn locked_pool_sha256() -> std::string::String {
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

fn locked_sha256_for_role(role: &str) -> std::string::String {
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

fn rp_id() -> std::string::String {
    json(MANIFEST)["webauthn"]["rpId"]
        .as_str()
        .unwrap()
        .to_owned()
}

// ---- mirrors of the account's and OpenZeppelin v0.8.0's contract types ----

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Signer {
    Delegated(Address),
    External(Address, Bytes),
}

#[contracttype]
#[derive(Clone)]
struct AuthPayload {
    signers: Map<Signer, Bytes>,
    context_rule_ids: Vec<u32>,
}

#[contracttype]
#[derive(Clone)]
struct AuthDigestPreimage {
    account: Address,
    signature_payload: BytesN<32>,
    context_rule_ids: Vec<u32>,
}

#[contracttype]
#[derive(Clone)]
struct WebAuthnSigData {
    signature: BytesN<64>,
    authenticator_data: Bytes,
    client_data: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
struct LockedPool {
    pool: Address,
    token: Address,
}

#[contracttype]
#[derive(Clone, Debug)]
struct Profile {
    guardian: Address,
    passkey_verifier: Address,
    spending_limit_policy: Address,
    pool_wasm_hash: BytesN<32>,
    period_ledgers: u32,
    pools: Vec<LockedPool>,
    pool_rules: Map<Address, u32>,
    token_rules: Map<Address, u32>,
    recovery_rule: u32,
    passkey: Signer,
}

#[contracttype]
#[derive(Clone)]
struct AccountEd25519Signature {
    public_key: BytesN<32>,
    signature: BytesN<64>,
}

/// Upstream `pool_core::ext_data::ExtDataDomain` (hashed by the pool).
#[contracttype]
#[derive(Clone)]
struct ExtDataDomain {
    pool: Address,
    token: Address,
    recipient: Address,
    ext_amount: I256,
    encrypted_output0: Bytes,
    encrypted_output1: Bytes,
}

/// Test-only Groth16 verifier: accepts every proof. Never deployed.
#[contract]
struct AcceptAnyProof;

#[contractimpl]
impl AcceptAnyProof {
    pub fn verify(_e: Env, _proof: Val, _public_inputs: Val) -> bool {
        true
    }
}

/// Any other contract that asks the account for authorisation.
#[contract]
struct Probe;

#[contractimpl]
impl Probe {
    pub fn ping(_e: Env, caller: Address) {
        caller.require_auth();
    }
}

// ---- scene ----

struct Scene {
    env: Env,
    account: Address,
    verifier: Address,
    policy: Address,
    token: Address,
    pool: Address,
    /// Same code and token as `pool`, but not locked in the account.
    other_pool: Address,
    guardian: Address,
    guardian_key: Ed25519Key,
    nonce: std::cell::Cell<i64>,
    note: std::cell::Cell<u32>,
}

fn p256_key(secret: &[u8; 32]) -> SigningKey {
    SigningKey::from_slice(secret).unwrap()
}

fn passkey_data(env: &Env, key: &SigningKey) -> Bytes {
    let mut data = key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    data.extend_from_slice(b"credential-id");
    Bytes::from_slice(env, &data)
}

/// A classic G account whose master key is `key`.
fn g_account(env: &Env, key: &Ed25519Key) -> Address {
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

fn deploy_pool(env: &Env, admin: &Address, token: &Address) -> Address {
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
fn deploy_account(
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

fn scene() -> Scene {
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

    let env = Env::default();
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

fn invocation(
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

fn payload_hash(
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

fn b64url(data: &[u8]) -> std::string::String {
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
fn webauthn_sig(env: &Env, key: &SigningKey, digest: &BytesN<32>) -> Bytes {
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

fn digest_of(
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

enum By<'a> {
    Passkey(&'a SigningKey),
    Guardian,
}

impl Scene {
    fn next_nonce(&self) -> i64 {
        let n = self.nonce.get();
        self.nonce.set(n + 1);
        n
    }

    fn profile(&self) -> Profile {
        self.env.invoke_contract(
            &self.account,
            &Symbol::new(&self.env, "profile"),
            vec![&self.env],
        )
    }

    fn pool_rule(&self) -> u32 {
        self.profile().pool_rules.get(self.pool.clone()).unwrap()
    }

    fn token_rule(&self) -> u32 {
        self.profile().token_rules.get(self.token.clone()).unwrap()
    }

    fn passkey_signer(&self, key: &SigningKey) -> Signer {
        Signer::External(self.verifier.clone(), passkey_data(&self.env, key))
    }

    /// The account's authorisation entries for `root`, signed `by`, selecting
    /// `rule_ids` (one per context).
    fn entries(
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
    fn deposit_call(&self, pool: &Address, amount: i128) -> (pool::Proof, pool::ExtData) {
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

    fn transact_root(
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
    fn try_deposit(&self, pool: &Address, amount: i128, by: By) -> bool {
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

    fn balance(&self, who: &Address) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(who)
    }

    /// Runs the account's `__check_auth` directly on hand-made contexts, with
    /// a real passkey assertion over them.
    fn check_auth_with_passkey(&self, contexts: Vec<Context>, rule_ids: &[u32]) -> bool {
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

fn contract_ctx(env: &Env, contract: &Address, fn_name: &str, args: Vec<Val>) -> Context {
    Context::Contract(ContractContext {
        contract: contract.clone(),
        fn_name: Symbol::new(env, fn_name),
        args,
    })
}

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
            (
                vec![env, transfer, pool],
                [s.token_rule(), s.pool_rule()],
            ),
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
