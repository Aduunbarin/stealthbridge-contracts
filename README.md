<div align="center">

<img src="assets/stealthbridge-logo.svg" alt="StealthBridge" width="520" />

# StealthBridge contracts

**We do not write our own privacy contracts. This repository pins, rebuilds and verifies the upstream ones that StealthBridge's private payments run on.**

[Privacy model](PRIVACY-MODEL.md) · [Privacy lock](integrations/privacy-dependency-lock.v2.json) · [Architecture](ARCHITECTURE.md) · [Roadmap](ROADMAP.md)

![Network: Stellar Testnet](https://img.shields.io/badge/network-Stellar%20Testnet-0d7867)
![Mainnet: NO_GO](https://img.shields.io/badge/mainnet-NO__GO-b42820)
![Toolchain: Rust 1.97.1 · CLI 30.0.1](https://img.shields.io/badge/toolchain-Rust%201.97.1%20·%20Stellar%20CLI%2030.0.1-0f1c24)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0f1c24)

</div>

---

## Contents

- [What this is](#what-this-is)
- [Why no contracts of our own](#why-no-contracts-of-our-own)
- [Status](#status)
- [The contracts StealthBridge uses (Testnet)](#the-contracts-stealthbridge-uses-testnet)
- [The privacy lock](#the-privacy-lock)
- [Verification you can run](#verification-you-can-run)
- [Passkey account profile](#passkey-account-profile)
- [Recorded evidence](#recorded-evidence)
- [What a private payment reveals](#what-a-private-payment-reveals)
- [Running the pool locally](#running-the-pool-locally)
- [Repository layout](#repository-layout)
- [Toolchain](#toolchain)
- [Rules for changes](#rules-for-changes)
- [Roadmap](#roadmap)
- [Contributing, security, license](#contributing-security-license)

---

## What this is

StealthBridge is open-source financial infrastructure on Stellar being built for privacy-preserving cross-border stablecoin payments for individuals, businesses and fintech providers. This repository does not implement the application or payment orchestration. It pins, reproduces and verifies the upstream Soroban components that supply the Personal shielded-pool capability and supports later reviewed account integrations.

The on-chain privacy comes from upstream contracts:

- **[Stellar Private Payments](https://github.com/NethermindEth/stellar-private-payments)** (Nethermind):
  - a shielded pool where deposits become note commitments;
  - in-pool transfers are proven with Groth16 zero-knowledge proofs, so who received what is hidden;
  - association-set (ASP) contracts for compliance screening;
  - a public-key registry so senders can pay a Stellar address.
- **[OpenZeppelin `stellar-accounts`](https://github.com/OpenZeppelin/stellar-contracts)** v0.8.0: audited passkey smart accounts, used for seedless onboarding (Phase 1b).
- **OpenZeppelin Confidential Token** v0.8.0: a later, optional rail that hides amounts but not counterparties. Not built.

This repository records exactly which versions StealthBridge uses, proves the deployed code is that version, and states what each rail hides and reveals.

## Why no contracts of our own

Custom circuits, verifiers or trusted setups are the riskiest code a payment system can carry. StealthBridge uses reviewed upstream primitives and keeps its own work to integration and verification.

Contracts that StealthBridge deployed earlier were removed in the confidential-payments reset (2026-11-30):
- governance registries;
- a custom WebAuthn smart account and factory;
- a settlement adapter and fee vault;
- a Groth16 verifier with a forgeable key.

Their source is preserved under the tag `archive/pre-confidential-reset`; their Testnet records stay in `deployments/testnet/` as history.

The one exception is the [passkey account profile](#passkey-account-profile): a configuration of OpenZeppelin's audited `stellar-accounts` v0.8.0 library, not new cryptography.

## Status

| Rail | Upstream | Testnet | Mainnet |
| --- | --- | --- | --- |
| Personal shielded pool (default) | Stellar Private Payments `95f1e45` (cli-v0.5.0) | **Enabled with test assets** | **NO_GO** |
| Business confidential token | OpenZeppelin `stellar-confidential` v0.8.0 | Not built | **NO_GO** |

NO_GO means no mainnet and no real value. It does not mean no Testnet.

Mainnet blockers recorded in the lock:
- the trusted setup is a small, best-effort ceremony (upstream asks for a larger one before mainnet);
- unaudited upstream code;
- pools, admin and association sets operated by a third party;
- no durable event archive beyond the ~7-day RPC window yet;
- upstream test suite not yet re-run at the new pin, and no USDC pool on Testnet.

## The contracts StealthBridge uses (Testnet)

Deployed and administered by Nethermind (redeployed 2026-12-01, deployment ledger 6,008,353, ceremony keys). StealthBridge does not deploy or administer them.

| Role | Contract id | Code (sha256) |
| --- | --- | --- |
| Pool, EURC, no view key (**default**) | [`CC3ON5MXB3BC6GIOUG55XKGZWOI6J7D62FROSO7ELUNPP6R2AQMJHLXZ`](https://stellar.expert/explorer/testnet/contract/CC3ON5MXB3BC6GIOUG55XKGZWOI6J7D62FROSO7ELUNPP6R2AQMJHLXZ) | `12f113fd…8fa1` |
| Pool, XLM, no view key | [`CCVQ542UHTVJ7IMRH4A4X5IPPY5FTOHONQLFXBKRAOTSQBIIBW7RR3ZI`](https://stellar.expert/explorer/testnet/contract/CCVQ542UHTVJ7IMRH4A4X5IPPY5FTOHONQLFXBKRAOTSQBIIBW7RR3ZI) | `12f113fd…8fa1` |
| Pool, XLM, `traceable` view key | [`CAVKVIEFOC4B3AZA5MSU4MJH2V7ULR2BDUJSVKHK7V34YSAOTWH7TOOE`](https://stellar.expert/explorer/testnet/contract/CAVKVIEFOC4B3AZA5MSU4MJH2V7ULR2BDUJSVKHK7V34YSAOTWH7TOOE) | `5085a0c3…7b67` |
| Pool, XLM, `viewOnly` view key | [`CA4S52TVEJPR22FQ7YOMFJGPSHDZA45CI5A6RFODWZZFGQM7MXATP6VP`](https://stellar.expert/explorer/testnet/contract/CA4S52TVEJPR22FQ7YOMFJGPSHDZA45CI5A6RFODWZZFGQM7MXATP6VP) | `5085a0c3…7b67` |
| Groth16 verifier, policy B | [`CAVJXXERGEV7NB2YHCY4JOGMS4XRLTCHMTS4AZ2FRKYGYRDFMPDDK3QN`](https://stellar.expert/explorer/testnet/contract/CAVJXXERGEV7NB2YHCY4JOGMS4XRLTCHMTS4AZ2FRKYGYRDFMPDDK3QN) | `d04e936f…b112` |
| Groth16 verifier, policy B + traceable key | [`CAD62LCTZTK7ASWO3EIP6QPWUDOMZ257UCHCJUTILGWJGEIUW4PJPGVA`](https://stellar.expert/explorer/testnet/contract/CAD62LCTZTK7ASWO3EIP6QPWUDOMZ257UCHCJUTILGWJGEIUW4PJPGVA) | `f9bb458a…6800` |
| Groth16 verifier, policy B + view-only key | [`CCPJXGH6QF2BN4J6HJ5NIEFWLIFTXHVR6NEAD3SQLC2HD54MXDMT7WDW`](https://stellar.expert/explorer/testnet/contract/CCPJXGH6QF2BN4J6HJ5NIEFWLIFTXHVR6NEAD3SQLC2HD54MXDMT7WDW) | `2c2c18f8…ff03` |
| ASP membership (allowlist tree) | [`CC26UWXBC4R4BY6ZYVR4AEMO7B3GFFNACTP4INEFBYY6VBLHC6C5Z2IB`](https://stellar.expert/explorer/testnet/contract/CC26UWXBC4R4BY6ZYVR4AEMO7B3GFFNACTP4INEFBYY6VBLHC6C5Z2IB) | `200de644…cb2c` |
| ASP non-membership (blocklist tree) | [`CBXH44FMBAFG2BDW45PPGNSHDROBB3TBXHIP76VJRM6EOS5RMGPCBERJ`](https://stellar.expert/explorer/testnet/contract/CBXH44FMBAFG2BDW45PPGNSHDROBB3TBXHIP76VJRM6EOS5RMGPCBERJ) | `eefb6151…e9cc` |
| Public-key registry | [`CCBS7EWK4FVHAZ6FFYDHCPCWCWQCXANQFCACVI4R5357KY6NQNWR4EXS`](https://stellar.expert/explorer/testnet/contract/CCBS7EWK4FVHAZ6FFYDHCPCWCWQCXANQFCACVI4R5357KY6NQNWR4EXS) | `10bf90ef…c91d` |
| Public-key registry verifier | [`CDZ42C6UM3H3VKUOHQ5M3GDM65YQYBAQQDPIZPS7NQSBNEXM6QBTKYDT`](https://stellar.expert/explorer/testnet/contract/CDZ42C6UM3H3VKUOHQ5M3GDM65YQYBAQQDPIZPS7NQSBNEXM6QBTKYDT) | `2ba5b3f6…cb20` |

All pools use the `blocklist` policy: a transaction must prove its note key is not in the non-membership tree. StealthBridge defaults to pools **without** a global view key; the `traceable` and `viewOnly` pools let a view-key authority see more.

## The privacy lock

[`integrations/privacy-dependency-lock.v2.json`](integrations/privacy-dependency-lock.v2.json) is the single source of truth. The SDK, backend and app mirror it, and their CI fails on drift. It records, per rail:

| Field | Contents |
| --- | --- |
| `upstream` | Repository, license, deployment commit, CLI release `cli-v0.5.0` (commit and asset sha256, including the Linux `spp` binary), circuits release `circuits-v0.8`, npm client `stellar-private-payments@0.5.0` with integrity and its SLSA provenance commit, git blob hashes of key source files |
| `toolchain` | Rust 1.97.1, soroban-sdk 29.0.1, Stellar CLI 30.0.1, read from the deployed WASM's metadata |
| `cryptography` | Groth16 on BN254, Poseidon2, live circuit `policy_tx_2_2_B`, its R1CS / graph / proving-key hashes, trusted setup `ceremony` |
| `testnetDeployment` | Every contract above, with id, role, asset, policy, view-key mode, WASM sha256 and size |
| `reproduction` | Byte-identical rebuild, proof accepted by the live verifier, upstream test-suite results, integration rules |
| `release` | `{ testnet, mainnet }`. The verifier refuses a bare verdict, a Testnet-enabled rail without a locked deployment, and mainnet `GO` while blockers, a single-party setup or unaudited code remain |
| `blockers` | What stands between this rail and mainnet |

## Verification you can run

```bash
python3 -m unittest discover -s scripts -p 'test_*.py'          # script tests, offline
python3 scripts/verify_privacy_dependency_lock.py              # offline: structure, hashes, StrKey checksums, release rules
python3 scripts/verify_privacy_dependency_lock.py --live       # fetch each Testnet WASM and compare sha256 (read-only)
python3 scripts/verify_privacy_dependency_lock.py --sources    # re-hash pinned upstream source blobs on GitHub
python3 scripts/verify_privacy_dependency_lock.py --live-proof # replay recorded proofs against the live verifier (simulation)
python3 scripts/wasm_report.py                                 # size and simulated cost of every locked contract
python3 scripts/verify_ceremony.py                             # proof keys and beacon against the published ceremony
scripts/reproduce_spp_pool.sh [work-dir]                       # rebuild pool + pool-gvk from upstream, require byte-identical WASM
```

None of these sign, submit or deploy anything. `--live-proof` uses a read-only simulation.

`reproduce_spp_pool.sh`:
1. Fetches upstream at the lock's `deploymentCommit`.
2. Checks for Stellar CLI 30.0.1; Rust comes from upstream's own `rust-toolchain.toml`.
3. Runs `stellar contract build --optimize` for `pool` and `pool-gvk`.
4. Compares sha256 with the locked Testnet code.

CI runs it on every push, installing the CLI from the digest-pinned release asset. Result at `95f1e45`: `pool.wasm` `12f113fd…` and `pool_gvk.wasm` `5085a0c3…`, byte-identical.

### Size and cost

`python3 scripts/wasm_report.py` prints a Markdown table of every contract in the lock: bytes, SHA-256 and the CPU instructions of one simulated read. It fails if any code differs from the lock, and lists an expired contract as archived. Testnet's RPC doesn't report memory use, so that column says "not reported". Proof verifiers have no read call, so only their size is shown.

### The trusted setup

The pool's proof keys come from a ceremony Nethermind ran on 30 November 2026, with four contributors and a coordinator. Upstream calls it small and best-effort. It is safe if at least one contributor was honest, which no script can check.

`python3 scripts/verify_ceremony.py` checks, read-only:

1. **Keys:** the key in each live verifier is the published one, byte for byte.
2. **Beacon:** the ceremony's final randomness is the hash of the Testnet ledger upstream named.
3. **Contributions**, only when you pass the files: every contribution is valid for the locked circuit and the public powers of tau, and leads to the published key.

```bash
npm install -g snarkjs@0.7.5     # iden3's tool, not upstream's ceremony-cli
# <circuit>_final.zkey from the page named in integrations/ceremony.v1.json,
# <circuit>.r1cs from upstream's circuits release, and the powers-of-tau file
python3 scripts/verify_ceremony.py --zkeys DIR --r1cs DIR --ptau FILE --out integrations/ceremony-status.v1.json
```

[`integrations/ceremony-status.v1.json`](integrations/ceremony-status.v1.json) holds the last result for the app's Proof page. Keys and beacon are verified; the contributions are **not checked yet**. The daily Testnet workflow repeats 1 and 2. When upstream publishes a new deployment, it checks that deployment's keys too and puts the result in the issue it opens. After a new ceremony, update `integrations/ceremony.v1.json` and run step 3.

## Passkey account profile

The offline treasury check compares the two Testnet manifests for shared verifier and policy IDs and the pool code hash. It checks the two-person minimum and distinct signer entries separately for approvers and admins. A signer may belong to both teams. This checks recorded configuration only. It cannot establish key ownership or the current membership on chain.

`accounts/` holds `personal-passkey-v1`, the seedless account for Personal users (Roadmap E1): an OpenZeppelin `stellar-accounts` **v0.8.0** smart account (tag commit `ddc327eb`, audited: *Stellar Contracts Library v0.8.0 Audit*, sha256 `52cff315…64d0`). Everything is bound in `__constructor`:

| Rule | Signer | May authorise |
| --- | --- | --- |
| `CallContract(pool)`, one per locked pool (XLM, EURC, our USDC; each must run the locked pool code `12f113fd…`) | the passkey (WebAuthn, P-256) | `transact` only |
| `CallContract(token)`, one per pool token, with OpenZeppelin's spending-limit policy (daily limit per token) | the passkey | `transfer(account, that pool, amount)`, only as the nested deposit transfer of that pool's `transact` |
| `CallContract(account)` | `Delegated(guardian)`: the user's own G wallet | `rotate_passkey` only (recovery) |

Anything else (another contract, another function, a bare token transfer, contract creation) is refused in `__check_auth` before OpenZeppelin's rule matching. The guardian can replace the passkey but cannot spend. There is no upgrade, no generic rule management and no `execute`. The verifier (`accounts/webauthn-verifier`) and policy (`accounts/spending-limit-policy`) are OpenZeppelin's v0.8.0 example contracts around the audited library functions.

The account's address, deposits and withdrawals are public; privacy still comes only from the pool. Shielded keys are not derived from the account (see the SDK's `docs/passkey-prf-support.md`).

```bash
stellar contract build                                              # all account WASMs
python3 scripts/verify_account_wasms.py [--live]                    # sha256 equals the Testnet manifests (and the deployed code)
python3 scripts/verify_treasury_profile.py                          # offline comparison of recorded profiles
cargo test --manifest-path accounts/personal-passkey-tests/Cargo.toml   # locked pool WASM, real WebAuthn and Ed25519 auth
```

`tests/check_auth_properties.rs` adds property tests (proptest, fixed seed and bounded case count in CI): `__check_auth` is fed generated context lists (mutated valid shapes and random ones, reordered, duplicated, extra contexts, random rule ids, different signer sets) and must accept exactly what an independent model of the profile allows, and the daily limit must hold over random deposit sequences. A longer run: `PROPTEST_CASES=20000 PROPTEST_RNG_SEED=<n> cargo test --release --manifest-path accounts/personal-passkey-tests/Cargo.toml --test check_auth_properties -- --nocapture`; a failure prints the seed and the shrunk case.

### Mutation testing

`scripts/mutants_accounts.py` makes one small change at a time to the three contracts (using the list from [cargo-mutants](https://mutants.rs)), rebuilds the WASM and runs the whole passkey test workspace. A change the tests don't notice is a gap in the tests.

```bash
cargo install --locked cargo-mutants@27.1.0
python3 scripts/mutants_accounts.py --work ~/.cache/sb-mutants   # about an hour; --filter <text> for one function
```

It also runs weekly and on demand (`.github/workflows/mutants.yml`, report attached to the run), never on a push. Result on 2026-12-18: 89 changes, 14 of which don't compile; the tests catch 73 of the other 75.

| Surviving change | Why no test can catch it |
| --- | --- |
| `indexed_name`: `n + k` → `n - k`, and `len - 1 - k` → `len - 1 + k` | `k` counts the digits of a pool's index. An account has at most 8 pools, so the index is one digit and `k` is always 0: both versions build the same rule name. |

### Formal verification (Certora Sunbeam): not done

We looked at [Sunbeam](https://docs.certora.com/en/latest/docs/sunbeam/index.html) on 2026-12-20 and stopped before running it. **No property is proved.**

| What we found | Consequence |
| --- | --- |
| The documented setup runs on Certora's service and needs a personal key from a sign-up | We don't create accounts for the project without the owner, so nothing was run |
| Its Soroban library supports soroban-sdk 22 (release 0.4.0 on crates.io), 25.1.1 (a branch) and 30 (main) | Our accounts are pinned to soroban-sdk 28 by OpenZeppelin v0.8.0, so no version matches |
| `certora-cli` 8.22.0 needs Python 3.9 and Java 21 | No problem |

To try again: get a key, then wait for an OpenZeppelin release on an SDK that Sunbeam supports, rather than changing the contract for the tool. Not tried: building the open-source prover locally. First candidates would be "the guardian can only call `rotate_passkey`" and "deposits go only to locked pools", since both are decided in our own `__check_auth` code. The passkey signature and daily limit also depend on OpenZeppelin's code and the host's cryptography. Until then the evidence is the property and mutation tests above.

The tests are a separate Cargo workspace: the locked pool is a protocol-29 WASM that needs soroban-sdk 29, while OpenZeppelin v0.8.0 builds with soroban-sdk 28. Testnet deployment and test instance: [`deployments/testnet/personal-passkey-account.v1.json`](deployments/testnet/personal-passkey-account.v1.json).

## Business treasury profile

`treasury-v1` (`accounts/treasury-account`) is the same idea for a team: an OpenZeppelin `stellar-accounts` v0.8.0 account whose shape is fixed at construction. Signers are members' passkeys or Stellar wallets.

| Role | Signatures needed | May authorise |
| --- | --- | --- |
| Approvers | their threshold, at least 2 | `transact` on a locked pool, alone or with the one deposit transfer it pulls, up to the per-payment and daily limits |
| Admins | their threshold, at least 2 | `add_member`, `remove_member`, `set_threshold`, `set_limits` |

A person who only prepares payments isn't a signer and never appears on the ledger. Pools, verifier and policies can't change, and there is no upgrade and no `execute`. `accounts/threshold-policy` is a thin contract around OpenZeppelin's audited `simple_threshold` module. Our profile code is unaudited.

**What it doesn't do:**

- **It protects the public balance only.** Once money is in the pool it belongs to whoever holds the shielded keys, and the pool asks only for those. The limits don't count private payments made inside the pool either.
- **One person with a passkey and a wallet counts as two signers.** The contract refuses the same passkey twice in a role, but it can't tell that two keys belong to one person.
- **If fewer admins than the threshold keep their keys, the team can't be changed any more.**

Tests: `accounts/personal-passkey-tests/tests/treasury.rs`. Testnet deployment and evidence: [`deployments/testnet/business-treasury.v1.json`](deployments/testnet/business-treasury.v1.json).

## Recorded evidence

| File | Shows |
| --- | --- |
| [`integrations/evidence/nethermind-policy-b-testnet-verifier.v1.json`](integrations/evidence/nethermind-policy-b-testnet-verifier.v1.json) | A Groth16 proof from the released proving key is **accepted by the live Testnet verifier**; tampered input, tampered proof, missing input and the wrong verifier key are rejected. Integration rule: the verifier alone accepts a non-canonical public input that the pool rejects, so never call a verifier directly. |
| [`integrations/evidence/oz-passkey-pool-authorization.v1.json`](integrations/evidence/oz-passkey-pool-authorization.v1.json) | An **OpenZeppelin passkey account authorises a real pool deposit** (exact Testnet WASM, real SAC, real proof, no auth mocking). It also records the exact authorisation tree the backend relay allows, and the refusals: no nested transfer, a corrupted signature, ext_data changed after signing. |

The proof evidence and upstream's end-to-end suite (44 passed, 10 client deposit-flow failures) were recorded at the previous pin `25f64658` and have not been re-run at `95f1e45`; `--live-proof` refuses the old evidence. The Testnet transactions from `spp_e2e.sh` exercise the live verifier instead.

## What a private payment reveals

| Step | Public on the ledger | Hidden |
| --- | --- | --- |
| Shield (deposit) | Depositing account, amount, time, pool | Which note was created for whom |
| Private send | Submitting account, time, fee payer and pool | **Recipient and amount** (and spent-note details) |
| Withdraw | Receiving account, amount, time | Which deposit paid for it |

Also public or linkable:
- registration in the public-key registry (permanent, opt-in);
- RPC request metadata;
- timing and amount correlation in a small anonymity set.

Full statement: [PRIVACY-MODEL.md](PRIVACY-MODEL.md).

## Running the pool locally

A local Stellar network is the place to develop against the pool before touching Testnet.

```bash
docker run -d --rm --name sb-local-stellar -p 8000:8000 docker.io/stellar/quickstart:latest --local --enable rpc
# upstream deploy script, building from the pinned source
git clone https://github.com/NethermindEth/stellar-private-payments && cd stellar-private-payments
git checkout 95f1e4590b3ef0bec5d836d2f51d2b47b42e290e
deployments/scripts/deploy.sh local --help
```

`scripts/spp_e2e.sh local` does all of this: it deploys the pinned contracts to a quickstart on `127.0.0.1:8000` with throwaway keys, then runs register, shield, private send, scan and withdraw with the released `spp` binary and circuits (each verified against the lock) and prints every transaction hash. CI runs it on every push. `scripts/spp_e2e.sh testnet [--asset xlm|eurc]` runs the same flow against the locked Testnet pool with the disposable `sb_customer_test` / `sb_guardian_test` keys.

## Repository layout

```text
accounts/                           passkey account profile (OpenZeppelin stellar-accounts v0.8.0) and its tests
integrations/
  privacy-dependency-lock.v2.json   canonical lock
  evidence/                         recorded proofs and the passkey-deposit test
  stellar-private-payments/         Personal rail notes
  confidential-tokens/              Business rail notes (later)
  ceremony.v1.json, ceremony-status.v1.json   the trusted setup and the last check of it
prototypes/                         local experiments, never deployed
scripts/
  verify_privacy_dependency_lock.py (+ tests)
  verify_ceremony.py, wasm_report.py (+ tests)
  reproduce_spp_pool.sh
deployments/testnet/                passkey account manifest; historical records of removed deployments
PRIVACY-MODEL.md                    canonical privacy model for all repositories
```

## Toolchain

| Tool | Version | Why |
| --- | --- | --- |
| Rust | 1.97.1 (`rust-toolchain.toml`, with `wasm32v1-none`) | What the pinned pool was built with |
| soroban-sdk | 28.0.0 | Pool dependency at the pin |
| Stellar CLI | 30.0.1 (release asset sha256 `48c70074…`) | Builds and deploys the pinned release |
| Python | 3.11+ | Lock verifier |

## Rules for changes

- No StealthBridge-authored circuits, verifiers or trusted setups for anything that carries value.
- Deploying, upgrading, extending, restoring or calling an admin function on any Stellar contract needs an explicit owner decision for that exact operation, except Testnet deployments of new StealthBridge contracts from pinned, tested sources (owner decision D3: log every tx, commit the manifest, verify by fetch-back and sha256). Simulation and RPC reads are fine.
- Testnet user operations (deposit, private transfer, withdraw) use disposable test keys and test assets only, and every transaction hash is recorded.
- A lock change comes with matching evidence or script changes, and passes `--live` and `--sources`.
- Never touch mainnet.

## Roadmap

See [ROADMAP.md](ROADMAP.md):
- **Phase 1:** a scripted local end-to-end run, then the same flow on the Testnet EURC pool with disposable keys.
- **Phase 1b:** lock the OpenZeppelin passkey-account artifacts.
- **Phase 5:** a USDC pool or production partner, a multi-party trusted setup and an independent audit before any mainnet discussion.

## Contributing, security, license

- [CONTRIBUTING.md](CONTRIBUTING.md): checks and rules.
- [SECURITY.md](SECURITY.md): report vulnerabilities privately through GitHub security advisories. Upstream issues go to their maintainers too.
- [Code of Conduct](CODE_OF_CONDUCT.md).
- [Apache-2.0 license](LICENSE).  Upstream: Stellar Private Payments (Apache-2.0; circomlib LGPL-3.0; circuit tooling GPL-3.0 notices), OpenZeppelin Stellar Contracts (MIT).

Related: [Frontend](https://github.com/stealthbridge-labs/stealthbridge-frontend) · [SDK](https://github.com/stealthbridge-labs/stealthbridge-sdk) · [Backend](https://github.com/stealthbridge-labs/stealthbridge-backend) · [Organisation](https://github.com/stealthbridge-labs)
