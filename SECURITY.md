# Security policy

## Scope

This repository holds the canonical privacy lock, its verifier and the reproduction script. Upstream contracts (Stellar Private Payments, OpenZeppelin) are reported to their maintainers; tell us too if StealthBridge is affected. StealthBridge runs on **Stellar Testnet with test assets only**. The shielded pool it uses is unaudited and has a single-party trusted setup; see the [privacy model](https://github.com/stealthbridge-labs/stealthbridge-contracts/blob/main/PRIVACY-MODEL.md). Never use real funds, mainnet keys, real customer data or production secrets with it.

## Reporting a vulnerability

Do not open a public issue. Use GitHub private vulnerability reporting (**Security → Report a vulnerability**) on this repository, or contact the maintainers privately. Include the affected component, reproduction steps or a test vector, the expected and observed security property, and the impact. Do not include private keys, customer data or exploits against live networks.

## Commitments

- No StealthBridge-authored circuits, verifiers or trusted setups for anything that carries value.
- Deploying, upgrading, extending or any admin call on a Stellar contract needs explicit owner approval. Simulation and RPC reads are fine.
- Keep the lock the single source of truth; a lock change needs a matching evidence or script change.
- Mainnet and real-money movement stay off until an audited pool, a multi-party trusted setup, an independent audit and an explicit owner decision.

## Business treasury: audit scope

`accounts/treasury-account` (all of it: constructor, `check_shape`, the four admin functions) and `accounts/threshold-policy` (a thin wrapper) have **not been audited**. Testnet only. Enough admins together can appoint approvers, so they can in effect move the treasury's public balance, within the limits they also control. The [README](README.md#business-treasury-profile) lists what the treasury doesn't protect.

## Passkey account contracts: audit scope

For an independent auditor, and for anyone judging the risk of a passkey account. **Testnet only. Our code below has not been audited.**

**In scope (our code)**

| Crate | What to review | WASM sha256 |
| --- | --- | --- |
| `accounts/personal-passkey-account` | All of it: constructor, `check_context_shape`, `rotate_passkey` | `a1ee8e73f66539f0f4925f779d302872f4421e95f2836895b1373a97084aa40c` |
| `accounts/webauthn-verifier` | Thin wrapper (OpenZeppelin's v0.8.0 example, unchanged apart from its header) | `f48793705a22abbf50a43e979b433af806be289ffef0a9e00374662d0809ed94` |
| `accounts/spending-limit-policy` | Thin wrapper (OpenZeppelin's v0.8.0 example, unchanged apart from its header) | `97499cca6c5df0f84210a9c8442e29ff504468fc925c65fa16c8ec5c8d00beaf` |

- **Commit:** any commit whose build reproduces these hashes. `stellar contract build && python3 scripts/verify_account_wasms.py` checks them; `--live` compares the deployed Testnet code. CI runs the offline check on every push.
- **Pinned:** `stellar-accounts` 0.8.0 (commit `ddc327eb`), `soroban-sdk` 28.0.0, Rust 1.97.1, Stellar CLI 30.0.1. Deployed instances: [`deployments/testnet/personal-passkey-account.v1.json`](deployments/testnet/personal-passkey-account.v1.json).
- **Out of scope:** the `stellar-accounts` library functions OpenZeppelin had audited (report and files are named in the manifest), the Stellar Private Payments pool, its circuits and verifiers (unaudited upstream), the Soroban host, and the SDK, backend and app.
- **Invariants and their tests:** [ARCHITECTURE.md](ARCHITECTURE.md#passkey-account-invariants).

### Threat model: passkey account

**Assets:** the tokens the account holds, and the right to choose its passkey. Shielded notes are *not* controlled by the account: they belong to separate shielded keys on the user's device.

**Entry points:** `__constructor` (once), `rotate_passkey`, `__check_auth` (called by the host), and the read-only `profile`, `get_context_rule`, `get_context_rules_count`, `auth_digest`. There is no upgrade, admin or `execute`.

| Actor | Can | Cannot |
| --- | --- | --- |
| Holder of a stolen passkey, or a compromised app the user signs in | Deposit the account's tokens into a locked pool as notes *they* own: a loss of up to the daily limit, per token per day, until the guardian rotates | Exceed the limit, send tokens anywhere else, change the limit, the pools or the guardian, or replace the passkey |
| Compromised guardian wallet | Replace the passkey with their own, at once, and then do everything in the row above; also lock the user out. The user can't remove the guardian | Spend directly, change limits or pools |
| Relayer or other submitter | Refuse or delay a transaction, and see the account address and every public deposit or withdrawal | Change a signed call, sign for the user, or replay one (the host checks nonce and expiry) |
| Anyone | Deploy an account with any configuration, read any profile, send tokens to an account | Authorise anything for someone else's account |

**Trusted:** the Soroban host, OpenZeppelin's audited library functions, the authenticator (it scopes a passkey to its site), and the locked pool's code.

### Threat model: WebAuthn verifier

Stateless, with no admin. Its one job is to refuse a signature the named key did not make. If it accepted a forged one, every account bound to it would be open up to its daily limits, because each account fixes its verifier at construction. It doesn't check the relying-party ID or origin (OpenZeppelin's design); it relies on the authenticator for that.

### Threat model: spending-limit policy

One shared contract holds the limit and recent spending for each (account, rule). Changes need that account's authorisation, so one account can't touch another's data. If it failed open, a stolen passkey could deposit a whole balance at once. If it failed closed, deposits would stop, and tokens in the account would be stuck (see below).

### Known risks

1. **Rotation has no delay and no notice to the user** beyond the on-chain `PasskeyRotated` event. A stolen guardian wallet is enough to take the account over.
2. **The guardian and pool list can't be changed.** A compromised guardian or a retired pool means moving to a new account.
3. **Tokens leave the account only by depositing into a locked pool.** If every pool for a token stopped working, or both the passkey and the guardian were lost, those tokens would be stuck. Tokens without a locked pool can't be moved at all.
4. **The limit caps deposits only.** It doesn't limit private sends or withdrawals from the pool, which are controlled by the shielded keys.
5. **The account doesn't read `transact`'s arguments.** The passkey signs them, but a compromised app could get the user to sign a deposit that creates someone else's notes.
6. **Pool code is checked only at construction.** The SDK compares it with the lock again before the first proof of a session; the account itself does not.
7. **At most 815 deposits per token in one window** (a library limit); further ones are refused until the window moves.
8. **An account unused for over 29 days can be archived**; it must then be restored before its next use.

### Open questions for the audit

- Should rotation have a delay that the current passkey can cancel?
- Should the account have an emergency exit to the guardian's own address for tokens whose pool no longer works?
- Should `__check_auth` bind the deposit amount to the `ext_amount` inside `transact`?
- Are the two wrappers equivalent to calling the audited library functions directly?
