# Testnet operator runbook

What StealthBridge operates on Stellar Testnet today, and how to check it **read-only**. Every command below was run against Testnet on 2026-12-13 with Stellar CLI 30.0.1; none signs or submits anything (`--send=no` or pure reads). Nothing here needs a secret key.

Anything that changes chain state (deploy, upgrade, `extend`, `restore`, an admin call) needs the owner's explicit approval for that exact operation, recorded in the workspace `TESTNET_OPERATIONS_REQUEST.md`. Never touch Mainnet.

## What we operate

| Part | Where it is pinned | Who controls it |
| --- | --- | --- |
| Stellar Private Payments (SPP) Testnet deployment: XLM and EURC pools, Groth16 verifiers, association-set (ASP) trees, public-key registry | `integrations/privacy-dependency-lock.v2.json`, `rails.personal-shielded-pool.upstream` and `.testnetDeployment` | Nethermind (third party) |
| StealthBridge USDC pool `CAUNYGM7…O2QC` (upstream pool WASM, attached to upstream's verifier and ASP trees) | same file, `.stealthbridgePools` | StealthBridge (`sb_protocol_deployer` is pool admin) |
| Relay channel accounts (hidden sender) | backend `src/private_relay.rs` | StealthBridge backend (fee payer only, no admin rights) |
| History service (bootnode + lake-rpc) | backend `indexer/` | StealthBridge (not yet deployed) |

Toolchain: Stellar CLI **30.0.1** (`stellar --version` must print `30.0.1 (f2a7b74…)`), Rust 1.97.1. The CLI's built-in `testnet` network points to `https://soroban-testnet.stellar.org/` (`stellar network ls -l`).

## 1. First check: the privacy lock against the live chain

```sh
python3 scripts/verify_privacy_dependency_lock.py --live
```

Expected output (2026-12-13):

```text
privacy lock OK: personal-shielded-pool=testnet:enabled-test-assets/mainnet:NO_GO, business-confidential-token=testnet:not-built/mainnet:NO_GO
live Testnet WASM matches for 12 contracts
```

It fetches every locked contract's WASM from Testnet and compares its SHA-256 with the lock (11 upstream contracts plus our USDC pool). Any mismatch fails the run: stop and find out why before anything else. `--sources` also re-hashes the pinned upstream source files on GitHub.

## 2. One contract by hand: WASM, interface, TTL

Using our USDC pool as the example; the same commands work for every ID in the lock.

**WASM bytes.** Fetch and hash, then compare with `wasmSha256` in the lock:

```sh
stellar contract fetch --id CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC \
  --network testnet --out-file usdc-pool.wasm
sha256sum usdc-pool.wasm
# 12f113fd0c65d9270b2b0d1f140228ceaa2534fa2f8da595336aa4db96848fa1  (upstream pool WASM)
```

**Interface.** Read the contract spec from the chain:

```sh
stellar contract info interface --id CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC --network testnet
# fn get_root, is_spent, transact(proof, ext_data, sender), get_fee, get_admin, event_chain, ...
```

**State, by simulation.** `--source-account` may be any public `G…` address: the CLI simulates without signing.

```sh
stellar contract invoke --id CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC \
  --network testnet --source-account GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5 \
  --send=no -- get_root
```

**TTL.** Read the instance entry and the WASM code entry (both use RPC `getLedgerEntries`) and compare `liveUntilLedgerSeq` with `latestLedger`:

```sh
stellar ledger entry fetch contract-data --contract CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC \
  --instance --network testnet
stellar ledger entry fetch contract-code \
  --wasm-hash 12f113fd0c65d9270b2b0d1f140228ceaa2534fa2f8da595336aa4db96848fa1 --network testnet
```

The same read over raw JSON-RPC, if you want to see exactly what the RPC returns:

```sh
K=$(echo '{"contract_data":{"contract":"CAUNYGM7IKHPSSORJ2Z5WJMN27PWDTCXVLOWJIS4PVS7UXX3CF27O2QC","key":"ledger_key_contract_instance","durability":"persistent"}}' \
  | stellar xdr encode --type LedgerKey)
curl -s https://soroban-testnet.stellar.org -H 'content-type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getLedgerEntries\",\"params\":{\"keys\":[\"$K\"]}}"
```

Ledgers close about every 5 seconds, so 17,280 ledgers is about one day. Reading the result:

- `liveUntilLedgerSeq` above `latestLedger`: live. The difference is the time left.
- `liveUntilLedgerSeq: 0`: the entry is **archived** (Protocol 23+ hot archive). Simulations still succeed and a transaction can restore it automatically, at a higher fee, so payments keep working; but treat it as needing attention.
- No entry at all: wrong ID, wrong network, or the contract never existed.

Values on 2026-12-13 (latest ledger ≈ 6,230,600) as an example of what to expect:

| Contract | Instance `liveUntilLedgerSeq` |
| --- | --- |
| USDC pool `CAUNYGM7…` | 6,472,200 (≈ 14 days) |
| XLM pool `CCVQ542U…` | 6,267,553 (≈ 2 days) |
| EURC pool `CC3ON5MX…` | 0 (archived) |
| Verifier B `CAVJXXER…` | 6,613,148 |
| ASP membership `CC26UWXB…` | 0 (archived) |
| ASP non-membership `CBXH44FM…` | 6,647,707 |
| Public-key registry `CCBS7EWK…` | 6,232,992 (≈ 3 hours) |

Extending or restoring any of these is a chain write and needs owner approval. For Nethermind's contracts, prefer telling upstream.

## 3. The RPC event window

The private payment client rebuilds pool history from RPC `getEvents`, and the public RPC keeps only about 7 days:

```sh
curl -s https://soroban-testnet.stellar.org -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}'
# {"status":"healthy","latestLedger":6230590,"oldestLedger":6109631,"ledgerRetentionWindow":120960}
```

When a pool's `deploymentLedger` (in the lock) is below `oldestLedger`, a device that never synced cannot rebuild history from RPC alone. Upstream's pools (deployed at 6,008,353) have been in this state since 2026-12-07, which is why the history service in section 5 exists.

## 4. Relay channel accounts

The hidden-sender relay signs pool transactions from a few channel accounts whose keys are derived from the relayer secret (`src/private_relay.rs` in the backend). Their addresses are not published. Check that the relay is configured:

```sh
curl -s https://stealthbridge-backend.vercel.app/v1/diagnostics/features
# {"schema_version":2,"network":"testnet",...,"features":{...,"relay":"configured","private_payments":"testnet"}}
```

On Testnet the backend funds or tops up a channel from Friendbot when its balance is under 100 XLM, at lease time. Channel balances and the daily budget will appear on the app's `/status` page (no addresses); until then, an operator who holds the relayer key derives the addresses locally and reads them with `stellar ledger entry fetch account`.

## 5. History service (bootnode)

Not deployed yet; see backend `indexer/DEPLOY.md`. Once it is live, check it with:

```sh
curl https://<history-host>/healthz
curl -s https://<history-host> -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getLatestLedger"}'
```

Compare its latest ledger with the RPC's (section 3): a lag of more than a few ledgers means the bootnode is behind.

## 5b. When upstream redeploys (after its trusted-setup ceremony)

The daily upstream watch opens an `upstream` issue when Nethermind's Testnet manifest changes. Then:

1. Plan our USDC pool against the new manifest (read-only; checks every constructor argument against the on-chain spec):

   ```sh
   python3 scripts/deploy_own_pool.py --manifest <new deployments.json> --asset USDC --admin sb_protocol_deployer
   ```

2. Deploy it (Testnet; pre-approved by the owner's D3 rule for this redeploy) with `--send`. The script fetches the new pool back, checks its sha256 against upstream's pool, and prints the `stealthbridgePools` entry.
3. Move today's deployment into `previousDeployments` (schema 3: commit, ledger, why it was retired), add the new one and our new pool, run `verify_privacy_dependency_lock.py --live`, and log every tx in `TESTNET_OPERATIONS_REQUEST.md`. The TTL keeper keeps the previous deployment alive while users move their funds.

## 6. Common errors

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| `verify_privacy_dependency_lock.py --live` reports a WASM hash mismatch | Wrong contract ID, the contract was upgraded, or upstream redeployed and the lock is stale | Fetch and hash it by hand (section 2). If upstream redeployed, re-pin the lock from their `deployments/testnet/deployments.json`; never edit a hash to make the check pass. |
| `liveUntilLedgerSeq: 0`, or a simulation reports an archived entry | The instance or code entry expired into the archive | Payments can still restore it automatically, at a higher fee. A restore or extend is a chain write: ask the owner. Read-only simulation never changes TTL. |
| `stellar contract fetch` finds no contract | Wrong ID or network, or a contract from before the 2026-12-01 upstream redeploy | Check the ID against the lock and `--network testnet`. Missing on one RPC is not proof it never existed: compare with another provider. |
| The app says the history service isn't available (`HISTORY_UNAVAILABLE`), or the client reports `RPC_SYNC_GAP` | The pool's history is older than the RPC event window (section 3) and no bootnode is configured | Deploy the history service and set `NEXT_PUBLIC_STEALTHBRIDGE_BOOTNODE_URL`. |
| Horizon and RPC disagree on the latest ledger or a transaction | Provider lag or a different network | Confirm both use `Test SDF Network ; September 2015`. Use RPC for contract state and TTL (Horizon does not serve contract entries); use Horizon or an explorer for account and transaction history. |
| CLI cannot find the network or an identity | Local CLI config | `stellar network ls -l`, `stellar keys ls`. Never put a secret key in a command, file or chat. |

Thanks to @Mr-Neutr0n (#42) for the original troubleshooting section, which this one updates.

---

## Historical (pre-reset)

Everything below describes contracts StealthBridge deployed before the confidential-payments reset (2026-11-30): the governance registries and gate. Their source and scripts were removed (tag `archive/pre-confidential-reset`); the commands refer to tools that no longer exist in this repo and to Stellar CLI 27.1.0. Kept as a record only.

### Testnet governance-contract deployment ceremony (operator approval required)

> **Release update, 17 October 2026:** This original prospective ceremony
> has been completed for the three public governance contracts with
> `operator_local` as both Testnet signer and administrator. See the
> [on-chain verification and transaction receipts](VERIFIED-GOVERNANCE-RELEASE-2026-10-17.md).
> The older `not-deployed` statements below are a historical runbook baseline,
> not a claim about the live Testnet ledger. Further upgrades or Mainnet
> activity require separate reviews and authorization.

**Status: not deployed.** This is a reviewed sequence for a future, explicit
operator-approved Testnet deployment. The scripts here do **not** perform
uploads, contract deployment, key generation, account funding, signing, or
financial operations. Current manifests and public APIs must remain
`not-deployed` until independent on-chain attestation succeeds.

#### Before using a wallet

Use a dedicated, funded **Stellar Testnet** administration account, with
separate organizational custody approvals. The public account must be a
checksum-valid classic `G...` address. **Never supply or commit** a Stellar
secret (`S...`), seed phrase, key export, Freighter recovery phrase or
hardware-wallet credential to the repository, any API endpoint, CI, Vercel
environment, or chat. Do not confuse website **Connect Freighter** with
authorization to deploy contracts: the frontend is intentionally read-only.

If an approved external signer will be used, configure its identity in the
operator's own Stellar CLI or use [Stellar Lab](https://lab.stellar.org/)
with explicit transaction approval. Signing belongs on the operator's device.

#### Step 1: reproduce and verify the artifacts

Check out the *exact* reviewed source commit whose CI artifact was approved.
Use the pinned Rust 1.91.0, Soroban SDK 27.0.6 and Stellar CLI 27.1.0
toolchain recorded in the repository CI. Do not silently upgrade the protocol
toolchain immediately before an irreversible deployment.

```sh
python3 scripts/artifacts.py
python3 scripts/verify_artifacts.py
python3 scripts/validate_manifest.py
python3 scripts/preflight_testnet.py
```

The artifact verifier expects three WASM files and their three extracted
interfaces, complete SHA-256 checksums and clean-tree provenance. A valid local
hash is **not** proof of an on-chain deployment. Preserve the CI artifact
archive before funding or signing anything.

#### Step 2: check the actual Testnet (read-only)

Set `STELLAR_RPC_URL` securely as an environment variable. Use a newly
rotated provider credential; avoid placing secret-bearing RPC URLs in shell
history or command arguments. For an operator whose public address is stored
in `TESTNET_ADMIN_PUBLIC`, verify:

```sh
python3 scripts/preflight_testnet.py \
  --operator "$TESTNET_ADMIN_PUBLIC" \
  --rpc-url-env STELLAR_RPC_URL
```

This checks RPC `getNetwork`, `getLatestLedger`, the exact Stellar
Testnet network passphrase, minimum contract protocol, ledger hash and
maximum age. It performs **no wallet request** and does not establish
account funding or contract authenticity.

#### Step 3: explicit signing/deployment (not automated here)

Only after written operator approval and security review, deploy in this
dependency order with a locally controlled signer and **review each
transaction envelope before approval**:

1. `corridor-registry` — constructor `admin` set to the reviewed
   Testnet administrator G-address; record the returned contract C-address
   and transaction hash from the actual network
2. `policy-registry` — constructor `admin` set to the reviewed
   administrator; record real chain evidence
3. `governance-gate` — constructor `admin`, `corridor_registry`,
   `policy_registry`; both references must exactly match the *already
   attested* deployed registry instances

The official Stellar CLI supports `stellar contract deploy --wasm ...`,
`--source-account <locally-configured-signer>`, `--network testnet`,
and `-- <constructor-args>`. Check the exact pinned CLI
`stellar contract deploy --help` before executing. A connected webpage
Freighter account is **not** passed as an authorized source.

**Deploying an immutable-address gate with the wrong dependency address
requires a new gate deployment.** Do not use test-only C-addresses in
the constructor.

#### Step 4: independently attest each deployment

Use a separate reviewer, RPC source and/or Stellar Lab contract explorer to
verify the Testnet network passphrase, successful deployment transactions,
contract StrKey checksum, actual WASM bytes/hash, extracted interfaces,
constructor-bound dependency addresses, administrator state, and TTL. Compare
the three WASM and ABI hashes with `artifacts/provenance.json`.

For a signed, already-deployed Testnet installation, create a **local** JSON
file containing the actual three contract addresses under keys
`corridor-registry`, `policy-registry`, and `governance-gate`, then run:

```sh
python3 scripts/verify_onchain_wasm.py --contracts-file YOUR_LOCAL_CONTRACT_IDS.json
```

This command uses read-only `stellar contract fetch --network testnet`
invocations and checks byte-for-byte WASM equality against the pinned
artifacts. It never requests a signer. Confirm your local Stellar CLI
`testnet` network configuration independently before trusting the fetch.
Bytecode equality alone **does not verify** successful deploy transactions,
admin state, or governance-gate constructor bindings; those require separate
independent on-chain reads and reviewed evidence.
The current older `deployments/testnet/manifest.json` validator supports
local consistency checks and does not certify three on-chain deployments.
**Do not** mark it `deployed` until an updated, independently reviewed
three-contract attestation schema is present and verified in contracts,
backend, SDK, and frontend. A successful contract deploy must not
automatically enable corridor flags or payment capabilities.

#### Step 5: gated read-only rollout

After independent on-chain verification, update the canonical manifest and
its pin in backend/SDK, then add RPC-backed contract inspection to backend
and frontend. Verify real `get_admin`, `is_paused`,
`is_enabled`, `get_rule`, and `public_flags_allow` results.

Keep `payment_execution_enabled=false` and fiat payout disabled until
separate audit, privacy proof, issuer/asset, signing authorization,
organization permissions, quote and settlement reviews are complete.

References: [Stellar CLI deployment](https://developers.stellar.org/docs/tools/cli/cookbook/upload-deploy)
and [Stellar Lab contract explorer](https://developers.stellar.org/docs/tools/lab/smart-contracts/contract-explorer).

#### Troubleshooting and read-only verification (Stellar CLI v27.1.0)

These commands are **read-only**. They do not sign, submit, deploy, or mutate
state. Use them to inspect a deployed Testnet contract and compare it with the
pinned release artifacts. Replace contract IDs, output paths, and artifact paths
with values for the release you are verifying.

##### Reproducible `stellar contract fetch` (WASM byte verification)

Fetch deployed WASM bytes from Testnet and compare the SHA-256 digest to the
pinned artifact:

```sh
# Example: CorridorRegistry from VERIFIED-GOVERNANCE-RELEASE-2026-10-17.md
stellar contract fetch \
  --id CDS6HBE6YJSZTRG3VR2HLCNHWJZMKB43BLFFEHEH3Z76WXAF46LW7JOB \
  --network testnet \
  --out-file /tmp/corridor-registry.testnet.wasm

sha256sum /tmp/corridor-registry.testnet.wasm
# Expected for 130c577e release artifact:
# 588d17f99850272f2f18e6ee407d94329b4f8ae415c2f6b71993cf59f4139099
```

Repeat for each contract in the release record. A byte-for-byte/sha256 match
confirms the deployed WASM bytes match the pinned artifact; it does **not** by
itself prove deployment transaction success, admin state, constructor bindings,
or live TTL.

##### Reproducible `stellar contract invoke` (read-only state checks)

Use `--send=no` to simulate read-only contract calls without submitting a
transaction. Configure the Testnet network in Stellar CLI. `--source-account`
accepts a **public** `G...` address for a simulation: Stellar CLI v27.1.0 builds
and simulates the transaction without signing, so **no secret key and no local
signing identity are required** for these calls. The examples below use the
public administrator address from `TESTNET_ADMIN_PUBLIC`; substitute any funded
public Testnet address if you do not hold that one.

```sh
# CorridorRegistry admin (read-only simulation)
stellar contract invoke \
  --id CDS6HBE6YJSZTRG3VR2HLCNHWJZMKB43BLFFEHEH3Z76WXAF46LW7JOB \
  --network testnet \
  --source-account "$TESTNET_ADMIN_PUBLIC" \
  --send=no \
  -- \
  get_admin

# CorridorRegistry pause state
stellar contract invoke \
  --id CDS6HBE6YJSZTRG3VR2HLCNHWJZMKB43BLFFEHEH3Z76WXAF46LW7JOB \
  --network testnet \
  --source-account "$TESTNET_ADMIN_PUBLIC" \
  --send=no \
  -- \
  is_paused

# GovernanceGate constructor-bound dependencies
stellar contract invoke \
  --id CD2KIMDRYJMKGO5SMIBOQP6ADPW5I4THNZFGXWYLIPGSXAI5NRXVAPKV \
  --network testnet \
  --source-account "$TESTNET_ADMIN_PUBLIC" \
  --send=no \
  -- \
  corridor_registry

stellar contract invoke \
  --id CD2KIMDRYJMKGO5SMIBOQP6ADPW5I4THNZFGXWYLIPGSXAI5NRXVAPKV \
  --network testnet \
  --source-account "$TESTNET_ADMIN_PUBLIC" \
  --send=no \
  -- \
  policy_registry
```

Confirm the flag shape against the pinned CLI before relying on it:
`stellar contract invoke --help` on v27.1.0 lists `--source-account`, and a
simulation with a public address returns values without a wallet prompt.

Compare returned values with the reviewed release record (for example,
`deployments/testnet/VERIFIED-GOVERNANCE-RELEASE-2026-10-17.md` and the
machine-readable evidence JSON). If the CLI reports a different function name,
check the contract interface in the pinned artifacts for that release.

##### Common errors and interpretations

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| `stellar contract fetch` fails with contract/code not found, missing ledger entry, or archive-related errors | Contract instance/code TTL expired or entry is not available from the configured RPC/archive | Confirm contract ID and `--network testnet`; check RPC/provider archive retention; restore/extend TTL through an authorized, reviewed operation only if appropriate. Do not treat missing entries as proof the contract was never deployed. |
| `stellar contract invoke` simulation fails with missing/archived storage or TTL errors | Contract instance or relevant storage entries expired | Inspect the entry and its TTL through the configured **Soroban RPC**, not Horizon: Horizon serves transaction and ledger history and does not expose contract instance/storage ledger entries or their live-until ledgers. Query `getLedgerEntries` against `STELLAR_RPC_URL` with the contract instance and storage keys and compare each entry's `liveUntilLedgerSeq` with `getLatestLedger`; that distinguishes an expired entry from an RPC or archive problem. Horizon cannot answer this question. Read-only simulation cannot extend TTL. |
| Horizon and RPC show different ledgers, tx states, or missing results | Horizon/RPC provider mismatch, lag, different network, or stale endpoint | Confirm both endpoints target Stellar Testnet passphrase `Test SDF Network ; September 2015`; compare latest ledger/tx hash on multiple trusted sources; retry after sync. Do not mix Mainnet and Testnet endpoints. Use Horizon/explorers for transaction and contract-ID checks, and the Soroban RPC for contract entry state and TTL. |
| Fetched WASM SHA-256 does not match pinned artifact | Wrong contract ID, wrong network, wrong artifact/release, or unexpected deployed code | Recheck contract ID from the release record; confirm `--network testnet`; verify you are comparing against the exact pinned artifact for that source commit. Treat mismatches as a release-verification failure until explained. |
| `invoke` returns unexpected admin/registry address | Wrong contract ID, wrong release, stale local record, or unreviewed contract state | Compare against the reviewed release evidence and constructor bindings; independently verify with explorer/RPC reads before trusting the deployment. |
| CLI cannot find network or identity | Local Stellar CLI config missing/incorrect | Inspect local CLI config (`stellar network ls`, `stellar keys ls`) and use the pinned CLI version when reproducing a historical release. Never place secret keys in repo files or commands committed to shell history. |
