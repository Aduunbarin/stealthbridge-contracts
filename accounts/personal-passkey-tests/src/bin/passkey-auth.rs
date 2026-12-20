//! `passkey-auth`: Testnet helper for the passkey and treasury accounts.
//!
//! A test P-256 key stands in for a device passkey; this tool produces the
//! WebAuthn assertion a browser would return for the account's auth digest
//! (OpenZeppelin stellar-accounts v0.8.0 `AuthDigestPreimage`). Transactions
//! go in and out as base64 XDR on stdin/stdout, so the Stellar CLI does the
//! simulation, envelope signing and submission:
//!
//! ```text
//! passkey-auth keygen KEYFILE            new test key (secret written 0600, never printed)
//! passkey-auth pubkey KEYFILE            account key data: P-256 point || credential id (hex)
//! passkey-auth set-sender C…             transact(proof, ext_data, sender) -> sender = C…, auth and resources cleared
//! passkey-auth sign KEYFILE RULES EXPIRATION PASSPHRASE RP_ID
//!                                        sign every contract-address auth entry; RULES = "0,3";
//!                                        KEYFILE = "a,b" signs with both (a treasury's approvers)
//! ```
//!
//! Never use this with a real passkey or real value: the key sits in a file.

use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use stellar_xdr::{
    Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, HostFunction, Limits, OperationBody,
    ReadXdr, ScAddress, ScBytes, ScMap, ScMapEntry, ScSymbol, ScVal, ScVec, SorobanCredentials,
    TransactionEnvelope, TransactionExt, WriteXdr,
};

const CREDENTIAL_ID: &[u8] = b"sb-testnet-passkey";

fn die(msg: &str) -> ! {
    eprintln!("passkey-auth: {msg}");
    std::process::exit(2)
}

fn read_key(path: &str) -> SigningKey {
    let hex = std::fs::read_to_string(path).unwrap_or_else(|_| die("cannot read key file"));
    let bytes: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex.trim()[i..i + 2], 16).unwrap_or_else(|_| die("bad key")))
        .collect();
    SigningKey::from_slice(&bytes).unwrap_or_else(|_| die("bad key"))
}

fn key_data(key: &SigningKey) -> Vec<u8> {
    let mut d = key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    d.extend_from_slice(CREDENTIAL_ID);
    d
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn stdin_tx() -> TransactionEnvelope {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s).unwrap();
    TransactionEnvelope::from_xdr_base64(s.trim(), Limits::none())
        .unwrap_or_else(|e| die(&format!("stdin is not a transaction envelope: {e}")))
}

fn print_tx(tx: &TransactionEnvelope) {
    println!("{}", tx.to_xdr_base64(Limits::none()).unwrap());
}

fn sym(s: &str) -> ScVal {
    ScVal::Symbol(ScSymbol(s.try_into().unwrap()))
}

fn map(entries: Vec<(&str, ScVal)>) -> ScVal {
    // contracttype structs encode as maps with keys in sorted order.
    let mut entries = entries;
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let v: Vec<ScMapEntry> = entries
        .into_iter()
        .map(|(k, val)| ScMapEntry { key: sym(k), val })
        .collect();
    ScVal::Map(Some(ScMap(v.try_into().unwrap())))
}

fn bytes(b: &[u8]) -> ScVal {
    ScVal::Bytes(ScBytes(b.to_vec().try_into().unwrap()))
}

fn b64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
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

fn keygen(path: &str) {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    let key = SigningKey::from_slice(&seed).unwrap_or_else(|_| die("retry keygen"));
    if std::path::Path::new(path).exists() {
        die("key file exists; refusing to overwrite");
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    writeln!(f, "{}", hex(&seed)).unwrap();
    println!("{}", hex(&key_data(&key)));
}

fn set_sender(account: &str) {
    let account: ScAddress = account.parse().unwrap_or_else(|_| die("not an address"));
    let mut env = stdin_tx();
    let TransactionEnvelope::Tx(ref mut v1) = env else {
        die("expected a v1 envelope")
    };
    v1.signatures = Default::default();
    v1.tx.ext = TransactionExt::V0;
    let mut ops: Vec<_> = v1.tx.operations.to_vec();
    let OperationBody::InvokeHostFunction(ref mut op) = ops[0].body else {
        die("not a contract call")
    };
    let HostFunction::InvokeContract(ref mut call) = op.host_function else {
        die("not a contract call")
    };
    if call.function_name.0.as_slice() != b"transact" || call.args.len() != 3 {
        die("not pool.transact(proof, ext_data, sender)");
    }
    let mut args: Vec<ScVal> = call.args.to_vec();
    args[2] = ScVal::Address(account);
    call.args = args.try_into().unwrap();
    op.auth = Default::default();
    v1.tx.operations = ops.try_into().unwrap();
    print_tx(&env);
}

fn sign(paths: &str, rules: &str, expiration: u32, passphrase: &str, rp_id: &str) {
    let keys: Vec<SigningKey> = paths.split(',').map(read_key).collect();
    let rule_ids: Vec<ScVal> = rules
        .split(',')
        .map(|r| ScVal::U32(r.trim().parse().unwrap_or_else(|_| die("bad rule id"))))
        .collect();
    let network_id = Hash(Sha256::digest(passphrase.as_bytes()).into());
    let mut env = stdin_tx();
    let TransactionEnvelope::Tx(ref mut v1) = env else {
        die("expected a v1 envelope")
    };
    v1.signatures = Default::default();
    let mut ops: Vec<_> = v1.tx.operations.to_vec();
    let OperationBody::InvokeHostFunction(ref mut op) = ops[0].body else {
        die("not a contract call")
    };
    let mut auth: Vec<_> = op.auth.to_vec();
    let mut signed = 0;
    for entry in auth.iter_mut() {
        let SorobanCredentials::Address(ref mut cred) = entry.credentials else {
            continue;
        };
        if !matches!(cred.address, ScAddress::Contract(_)) {
            continue;
        }
        cred.signature_expiration_ledger = expiration;
        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: network_id.clone(),
            nonce: cred.nonce,
            signature_expiration_ledger: expiration,
            invocation: entry.root_invocation.clone(),
        });
        let payload: [u8; 32] = Sha256::digest(preimage.to_xdr(Limits::none()).unwrap()).into();
        // OpenZeppelin v0.8.0 AuthDigestPreimage { account, context_rule_ids, signature_payload }.
        let rule_vec = ScVal::Vec(Some(ScVec(rule_ids.clone().try_into().unwrap())));
        let digest_preimage = map(vec![
            ("account", ScVal::Address(cred.address.clone())),
            ("context_rule_ids", rule_vec.clone()),
            ("signature_payload", bytes(&payload)),
        ]);
        let digest: [u8; 32] =
            Sha256::digest(digest_preimage.to_xdr(Limits::none()).unwrap()).into();

        let mut signers: Vec<ScMapEntry> = keys
            .iter()
            .map(|key| assertion(key, &digest, rp_id))
            .collect();
        signers.sort();
        let signers = ScVal::Map(Some(ScMap(signers.try_into().unwrap())));
        cred.signature = map(vec![("context_rule_ids", rule_vec), ("signers", signers)]);
        signed += 1;
    }
    if signed == 0 {
        die("no contract-address authorisation entry to sign (simulate first)");
    }
    op.auth = auth.try_into().unwrap();
    v1.tx.operations = ops.try_into().unwrap();
    eprintln!(
        "passkey-auth: signed {signed} entr{}",
        if signed == 1 { "y" } else { "ies" }
    );
    print_tx(&env);
}

/// One `signers` entry of the account's AuthPayload: what a browser returns for
/// navigator.credentials.get with this challenge, signed by the test key.
fn assertion(key: &SigningKey, digest: &[u8; 32], rp_id: &str) -> ScMapEntry {
    let client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{rp_id}","crossOrigin":false}}"#,
        b64url(digest)
    );
    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(0x05); // user present + user verified
    auth_data.extend_from_slice(&[0, 0, 0, 1]);
    let mut msg = auth_data.clone();
    msg.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
    let sig: Signature = key.sign_prehash(&Sha256::digest(&msg)).unwrap();
    let sig = sig.normalize_s().unwrap_or(sig);
    let sig_data = map(vec![
        ("signature", bytes(&sig.to_bytes())),
        ("authenticator_data", bytes(&auth_data)),
        ("client_data", bytes(client_data.as_bytes())),
    ]);
    let signer = vec![
        sym("External"),
        ScVal::Address(signer_verifier_from_env()),
        bytes(&key_data(key)),
    ];
    ScMapEntry {
        key: ScVal::Vec(Some(ScVec(signer.try_into().unwrap()))),
        val: bytes(&sig_data.to_xdr(Limits::none()).unwrap()),
    }
}

/// The WebAuthn verifier the account's passkey signer names (PASSKEY_VERIFIER=C…).
fn signer_verifier_from_env() -> ScAddress {
    std::env::var("PASSKEY_VERIFIER")
        .unwrap_or_else(|_| die("set PASSKEY_VERIFIER to the account's WebAuthn verifier (C…)"))
        .parse()
        .unwrap_or_else(|_| die("PASSKEY_VERIFIER is not an address"))
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("keygen") if a.len() == 3 => keygen(&a[2]),
        Some("pubkey") if a.len() == 3 => println!("{}", hex(&key_data(&read_key(&a[2])))),
        Some("set-sender") if a.len() == 3 => set_sender(&a[2]),
        Some("sign") if a.len() == 7 => {
            sign(&a[2], &a[3], a[4].parse().unwrap_or_else(|_| die("bad expiration")), &a[5], &a[6])
        }
        _ => die("usage: keygen KEYFILE | pubkey KEYFILE | set-sender C… | sign KEYFILE RULES EXPIRATION PASSPHRASE RP_ID"),
    }
}
