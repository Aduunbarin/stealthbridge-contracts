# Architecture

```mermaid
flowchart TB
  subgraph D["User's device"]
    K["Shielded keys, notes, witness"]:::device
    X["Proof built here"]:::device
  end
  subgraph S["Stellar Testnet (public)"]
    T["Asset contract (SAC)<br/>deposits and withdrawals: account and amount"]:::public
    P["Pool, one per asset<br/>transact(proof, ext_data, sender)"]:::public
    E["Pool storage and events<br/>commitments, nullifiers, encrypted notes"]:::public
    V["Groth16 verifier"]:::public
    A["ASP membership and non-membership"]:::public
    R["Public-key registry (optional)<br/>address bound to its public note keys"]:::public
    W["Passkey account (optional)<br/>accounts/personal-passkey-account"]:::public
    WV["accounts/webauthn-verifier"]:::public
    SP["accounts/spending-limit-policy"]:::public
  end
  K --> X
  X -->|"proof"| P
  P -->|verify| V
  P -->|"set roots"| A
  P -->|"money in and out"| T
  P --> E
  E -->|"scan, decrypt own notes"| K
  R -->|"recipient's keys"| X
  W -->|"deposits only"| P
  W -->|"signature"| WV
  W -->|"daily limit"| SP
  classDef device fill:#80f6db,stroke:#031419,color:#031419
  classDef public fill:#ffd9a0,stroke:#031419,color:#031419
  classDef server fill:#dfe9ec,stroke:#031419,color:#031419
```

Green stays on the user's device. Orange is public on Stellar. A private send leaves only a pool transaction: commitments, nullifiers, encrypted notes and the account that sent it. Deposits and withdrawals show the account and the amount.

## On-chain pieces (Stellar Testnet)

The pool code is upstream's. StealthBridge did not deploy and does not administer the XLM and EURC pools; the USDC pool is our own Testnet deployment of the same locked WASM. The lock records their ids and code hashes.

| Contract | Role |
| --- | --- |
| Pool (XLM and EURC, `gvk off`; XLM `traceable` and `viewOnly`) | Holds deposits as note commitments; `transact(proof, ext_data, sender)` deposits, transfers privately and withdraws |
| Groth16 verifiers (`B`, `B_gvk_T`, `B_gvk_V`) | Verify `policy_tx_2_2` proofs; the verification key is compiled into each verifier |
| ASP membership / non-membership | Association sets: the blocklist pools require a non-membership proof |
| Public-key registry (+ its verifier) | Optional, permanent binding of a Stellar address to its note and encryption keys, so senders can pay a `G…` address |

Default rail: the EURC pool `CC3ON5MX…` (one pool per asset; USDC uses our own pool `CAUNYGM7…`).

## How a payment uses them

1. The user's device derives shielded keys from a SEP-53 wallet signature (or a device-held key).
2. Shield: `transact` with `ext_amount > 0` pulls tokens from the sender into the pool; a nested SAC `transfer` is authorised by the sender.
3. Send: `transact` spends notes and creates notes for the recipient, encrypted to the recipient's key. The proof is generated in the browser.
4. Receive: the recipient's device scans pool events and decrypts its notes.
5. Withdraw: `transact` with `ext_amount < 0` pays a public Stellar address.

Passkey accounts (Phase 1b): the `personal-passkey-v1` profile in `accounts/` is an OpenZeppelin `stellar-accounts` v0.8.0 account whose constructor binds a passkey signer limited to `transact` on the locked pools and the nested deposit transfer (two contexts: pool rule, token rule with a daily spending limit), and a guardian G wallet limited to `rotate_passkey`. Testnet instance and rule ids: `deployments/testnet/personal-passkey-account.v1.json`. Its shielded keys come from a separate design (passkey PRF → local seed → local Ed25519 key used only for SPP key derivation), not from the account itself.

## Passkey account invariants

What the three contracts in `accounts/` must always hold, and the test that fails when one is broken. Testnet only; our code is unaudited (scope and threat model: [SECURITY.md](SECURITY.md#passkey-account-contracts-audit-scope)). Tests are in `accounts/personal-passkey-tests/tests/`: **U** = `personal_passkey.rs`, **P** = `check_auth_properties.rs` (generated cases). They run the built WASM with real WebAuthn and Ed25519 signatures; U's policy test mocks authorisation in its last step only, to reach the library calls the account itself always refuses.

Mutation testing backs this up: of 75 small changes to the three contracts that compile, the tests catch 73, and the other two can't change behaviour ([README](README.md#mutation-testing)).

**Account** (`accounts/personal-passkey-account/src/lib.rs`)

| # | Invariant | Code | Checked by |
| --- | --- | --- | --- |
| A1 | On a locked pool the account authorises `transact` and nothing else. | `check_context_shape` | P `check_auth_accepts_exactly_the_profile`; U `passkey_cannot_authorise_any_other_contract_or_function` |
| A2 | On a pool token it authorises only `transfer(this account, pool, amount)`, where `pool` is a locked pool of that same token. | `check_context_shape` | P `check_auth_accepts_exactly_the_profile`; U `passkey_cannot_transfer_tokens_anywhere_else`, `malformed_transfer_contexts_are_refused_even_next_to_transact` |
| A3 | Such a transfer is authorised only together with that pool's `transact`. | `has_transact_on` | P `check_auth_accepts_exactly_the_profile`; U `passkey_cannot_transfer_tokens_anywhere_else` |
| A4 | On itself it authorises only `rotate_passkey`. | `check_context_shape` | P `check_auth_accepts_exactly_the_profile`; U `passkey_cannot_authorise_any_other_contract_or_function` |
| A5 | No other contract, and no contract creation, is ever authorised. | `check_context_shape` | P `check_auth_accepts_exactly_the_profile`; U `passkey_cannot_deposit_into_a_pool_that_is_not_locked` |
| A6 | Pool and token calls need the current passkey's signature; the guardian's does not count. | constructor rules, `do_check_auth` | U `guardian_cannot_spend`, `an_unknown_passkey_cannot_authorise`, `a_forged_assertion_for_the_account_passkey_is_refused` |
| A7 | `rotate_passkey` needs the guardian's signature; the passkey's does not count. | constructor rules, `rotate_passkey` | P `check_auth_accepts_exactly_the_profile`; U `rotation_without_the_guardian_signature_is_refused` |
| A8 | After a rotation only the new passkey is on every pool and token rule. | `rotate_passkey` | U `guardian_rotates_the_passkey_and_the_old_one_stops_working` |
| A9 | Deposits per token never exceed the daily limit in any rolling window of `period_ledgers`. | token rules, S1 | P `daily_limit_holds_over_any_sequence`, `real_deposits_never_exceed_the_daily_limit`; U `deposits_over_the_daily_limit_are_refused_until_the_window_moves` |
| A10 | There is exactly one rule id per context, and each must match its context. | `__check_auth`, `do_check_auth` | U `rule_ids_must_match_context_count_and_order` |
| A11 | Construction fails unless: 1 to 8 distinct pools all run the locked code, each token has one positive limit and no limit lacks a pool, the period is positive, the guardian is an existing G account, and the key is a 65 to 256 byte uncompressed P-256 key. | `__constructor`, `validate_passkey` | U `constructor_binds_and_checks_the_configuration`, `up_to_eight_pools_each_with_its_named_rules`, `passkey_key_data_size_bounds`, `wrong_size_passkeys_are_refused_by_the_account_itself` |
| A12 | Every authorisation keeps the account's instance alive for at least 29 more days. | `__constructor`, `__check_auth` | U `account_keeps_its_instance_alive_for_thirty_days` |

**WebAuthn verifier** (`accounts/webauthn-verifier/src/lib.rs`)

| # | Invariant | Checked by |
| --- | --- | --- |
| V1 | An assertion is accepted only if the named key signed this exact digest. | U `a_forged_assertion_for_the_account_passkey_is_refused`, `an_unknown_passkey_cannot_authorise` |
| V2 | The digest binds the account address, the host's signature payload and the rule ids. | U `auth_digest_is_what_the_client_signs`, `rule_ids_must_match_context_count_and_order` |

**Spending-limit policy** (`accounts/spending-limit-policy/src/lib.rs`)

| # | Invariant | Checked by |
| --- | --- | --- |
| S1 | A transfer that would take the rolling window over the limit is refused. | P `daily_limit_holds_over_any_sequence`; U `deposits_over_the_daily_limit_are_refused_until_the_window_moves` |
| S2 | A limit can be changed or removed only with the account's own authorisation, which A5 never gives. So a deployed account's limits are fixed. | U `spending_limit_policy_state_and_who_may_change_it`, `passkey_cannot_authorise_any_other_contract_or_function` |

## Proposal: upgrading our pools (CAP-85 and CAP-86)

**Status: proposal, nothing adopted.** It changes nothing about the Mainnet gate: the lock's `NO_GO` and its blockers stay.

**The problem.** The locked pool code has no upgrade function, so a fix or a new circuit means a new pool, and every user has to withdraw from the old one and deposit again. Both steps are public.

**What the CAPs allow** (both Final, protocol 28):

- [CAP-85](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0085.md): a contract can take its code from an entry owned by another contract. Changing that entry changes the code of every contract that points to it, at once. The entry can't be deleted and must name uploaded code. The CAP's own warning: the owner of the entry can "get arbitrary access to the contract".
- [CAP-86](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0086.md): contracts can read and write stored structs whose fields were added or removed. An upgraded pool could add a field without breaking on old data.

**What we checked** ([prototype](prototypes/cap85-pool-fleet/README.md), local tests): one change upgraded two pools and kept their tree, nullifiers and balances; an early, half-signed or unsigned change did nothing; a hostile upgrade took both pools' whole balance.

**What it means for users.** Today nobody can change the code that holds their money. With CAP-85, whoever controls the beacon can: they could take every balance or record more than users expect. A delay only helps people who notice and leave in time, and leaving is a public withdrawal. Private keys and past payments aren't exposed by an upgrade itself (assumption: the new code can only see what is already on the ledger).

| Option | For users | Cost |
| --- | --- | --- |
| **A. Fixed pools** (today) | Nobody can change the rules | A fix means a new pool and a public move |
| **B. Beacon with multisig, delay and public notice** | Fixes without moving; trust in the signers | One point of failure for all pools |
| **C. B, then give up control** | Trust ends on an announced date | No fixes afterwards |

**Recommendation: keep A.** On Testnet a redeploy costs little, and a fixed pool is the stronger promise. Consider B only for a production pool, after an audit, with all of these: at least 3 of 5 signers from more than one organisation, a delay of at least 14 days, the new code's hash and source published at the start of the delay, a notice in the app, and no emergency path that skips the delay. The signer count and delay are our judgement, not taken from a CAP.

**What we would ask Stellar for:** a way for a contract to accept a new version only after a delay that the beacon's owner can't shorten. CAP-85 leaves that to the owner contract.

## What this repository guarantees

- The lock names exactly which upstream commit, release assets, circuits and Testnet contracts StealthBridge uses.
- `--live` confirms the Testnet WASM still matches the lock; `reproduce_spp_pool.sh` confirms the pool code is the upstream source built with the pinned toolchain.
- The verifier refuses a mainnet GO while blockers, a single-party setup or unaudited code remain.

## Repositories

| Repo | Role |
| --- | --- |
| contracts (this) | Upstream pinning, reproduction, on-chain verification |
| backend | Accounts, organisations, recipient checks, transaction observation, scoped fee relay, the pool history archive (public chain data). Never holds keys, notes, witnesses or proofs. |
| sdk | Wallet signer interface, shielded keys, proving via the upstream client, scanning, typed clients |
| frontend | The app and its BFF |
