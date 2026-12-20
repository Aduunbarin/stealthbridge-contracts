# CAP-85 pool fleet (prototype, local only)

Two pools run the locked pool code through one "beacon" contract, so one change upgrades both. Nothing here is deployed or used by the app. The proposal that uses this evidence is in [ARCHITECTURE.md](../../ARCHITECTURE.md#proposal-upgrading-our-pools-cap-85-and-cap-86).

```bash
cd prototypes/cap85-pool-fleet
stellar contract build      # the hostile example the third test loads
cargo test --locked
```

**Protocol 28 features used (CAP-85):** executable tags (`env.executable_refs()`), creating a contract from an external reference (`ContractExecutable::ExternalRef`), and the host's refusal to point a tag at code that was never uploaded.

## Shown by the tests

- One `apply` moves both pools to new code in the same call. Commitment tree root, spent nullifier and balance are unchanged; both pools still take deposits and still refuse a used nullifier.
- An upgrade that is unannounced, too early, signed by one of the two admins or by nobody, or that points at code nobody uploaded changes neither pool.
- **Whoever controls the beacon controls the money.** The third test upgrades both pools to code that pays their whole balance to a stranger.

## Not shown

- A real network: the tests run in the Soroban test host, not on quickstart or Testnet.
- Real proofs: the proof verifier is a stand-in that accepts everything.
- A real new version: the "new" pool code is the locked code with an extra custom section, so its hash differs and its behaviour doesn't. Changing the state layout or the circuit isn't covered.
- Real governance: two admin addresses and a ledger delay stand in for it.
- Moving the pools that exist today. They belong to their own code and admin, and the locked pool code has no upgrade function.
