# Architecture

## On-chain pieces (Stellar Testnet)

All of these are upstream contracts. StealthBridge does not deploy or administer them; the lock records their ids and code hashes.

| Contract | Role |
| --- | --- |
| Pool (XLM and EURC, `gvk off`; XLM `traceable` and `viewOnly`) | Holds deposits as note commitments; `transact(proof, ext_data, sender)` deposits, transfers privately and withdraws |
| Groth16 verifiers (`B`, `B_gvk_T`, `B_gvk_V`) | Verify `policy_tx_2_2` proofs; the verification key is compiled into each verifier |
| ASP membership / non-membership | Association sets: the blocklist pools require a non-membership proof |
| Public-key registry (+ its verifier) | Optional, permanent binding of a Stellar address to its note and encryption keys, so senders can pay a `G…` address |

Default rail: the EURC pool `CC3ON5MX…` (one pool per asset; a USDC pool is not deployed yet).

## How a payment uses them

1. The user's device derives shielded keys from a SEP-53 wallet signature (or a device-held key).
2. Shield: `transact` with `ext_amount > 0` pulls tokens from the sender into the pool; a nested SAC `transfer` is authorised by the sender.
3. Send: `transact` spends notes and creates notes for the recipient, encrypted to the recipient's key. The proof is generated in the browser.
4. Receive: the recipient's device scans pool events and decrypts its notes.
5. Withdraw: `transact` with `ext_amount < 0` pays a public Stellar address.

Passkey accounts (Phase 1b): the `personal-passkey-v1` profile in `accounts/` is an OpenZeppelin `stellar-accounts` v0.8.0 account whose constructor binds a passkey signer limited to `transact` on the locked pools and the nested deposit transfer (two contexts: pool rule, token rule with a daily spending limit), and a guardian G wallet limited to `rotate_passkey`. Testnet instance and rule ids: `deployments/testnet/personal-passkey-account.v1.json`. Its shielded keys come from a separate design (passkey PRF → local seed → local Ed25519 key used only for SPP key derivation), not from the account itself.

## What this repository guarantees

- The lock names exactly which upstream commit, release assets, circuits and Testnet contracts StealthBridge uses.
- `--live` confirms the Testnet WASM still matches the lock; `reproduce_spp_pool.sh` confirms the pool code is the upstream source built with the pinned toolchain.
- The verifier refuses a mainnet GO while blockers, a single-party setup or unaudited code remain.

## Repositories

| Repo | Role |
| --- | --- |
| contracts (this) | Upstream pinning, reproduction, on-chain verification |
| backend | Accounts, organisations, recipient checks, transaction observation, scoped fee relay, (later) event indexer. Never holds keys, notes, witnesses or proofs. |
| sdk | Wallet signer interface, shielded keys, proving via the upstream client, scanning, typed clients |
| frontend | The app and its BFF |
