//! WebAuthn (passkey, secp256r1) verifier for StealthBridge passkey accounts.
//!
//! This is OpenZeppelin's `examples/multisig-smart-account/webauthn-verifier`
//! contract from stellar-contracts v0.8.0 (commit ddc327eb, MIT), unchanged
//! apart from this header. Every check is the audited library function
//! `stellar_accounts::verifiers::webauthn::verify` (v0.8.0 audit scope:
//! `packages/accounts/src/verifiers/webauthn.rs`). It is stateless and has no
//! admin or upgrade path.
//!
//! What it checks: client data type `webauthn.get`, the challenge equals
//! base64url(digest), user-present and user-verified flags, the backup flags
//! are consistent, and the P-256 signature over
//! `authenticatorData || sha256(clientDataJSON)`. What it does not check: the
//! relying-party ID hash or the origin. A passkey is bound to its RP ID by the
//! authenticator, so the public key itself is RP-scoped.
#![no_std]

use soroban_sdk::{contract, contractimpl, xdr::FromXdr, Bytes, BytesN, Env, Vec};
use stellar_accounts::verifiers::{
    utils::extract_from_bytes,
    webauthn::{self, WebAuthnSigData},
    Verifier,
};

#[contract]
pub struct WebauthnVerifierContract;

#[contractimpl]
impl Verifier for WebauthnVerifierContract {
    type KeyData = Bytes;
    type SigData = Bytes;

    /// Verifies a WebAuthn assertion. `key_data` is the 65-byte uncompressed
    /// P-256 public key followed by the credential id; `sig_data` is the XDR of
    /// `WebAuthnSigData`.
    fn verify(
        e: &Env,
        signature_payload: Bytes,
        key_data: Self::KeyData,
        sig_data: Self::SigData,
    ) -> bool {
        let sig_struct =
            WebAuthnSigData::from_xdr(e, &sig_data).expect("WebAuthnSigData with correct format");
        let pub_key: BytesN<65> =
            extract_from_bytes(e, &key_data, 0..65).expect("65-byte public key to be extracted");
        webauthn::verify(e, &signature_payload, &pub_key, &sig_struct)
    }

    /// The 65-byte public key without the credential id suffix.
    fn canonicalize_key(e: &Env, key_data: Bytes) -> Bytes {
        webauthn::canonicalize_key(e, &key_data)
    }

    fn batch_canonicalize_key(e: &Env, keys_data: Vec<Bytes>) -> Vec<Bytes> {
        webauthn::batch_canonicalize_key(e, &keys_data)
    }
}
