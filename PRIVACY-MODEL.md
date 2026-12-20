# StealthBridge privacy model

This is the canonical statement of what StealthBridge hides and what it does not. The other repositories link here. If code, UI copy or another document disagrees with this file, this file and the canonical privacy lock (`integrations/privacy-dependency-lock.v2.json`) win.

## Where privacy comes from

Privacy comes from zero-knowledge proofs in an upstream shielded pool on Stellar, not from hiding data in our database. Encrypted off-chain storage is not on-chain privacy and is never described as such.

| Rail | Upstream | Hides | Status |
| --- | --- | --- | --- |
| Personal (default) | Stellar Private Payments (Nethermind), pinned at `95f1e45` (cli-v0.5.0) | Who pays whom and how much, for transfers inside the pool | Testnet with test assets: enabled. Mainnet: NO_GO. |
| Business (later, optional) | OpenZeppelin Confidential Token v0.8.0 | Amounts and balances; counterparties stay public | Not built. Mainnet: NO_GO. |

NO_GO means no mainnet and no real value. It does not mean no Testnet.

## What a private payment reveals

| Step | Public on the ledger | Hidden |
| --- | --- | --- |
| Shield (deposit) | Depositing account, amount, time, pool | Which note was created for whom |
| Private send (in-pool transfer) | That the submitting account made a pool transaction, time, fee payer, pool | Recipient, amount, which notes were spent |
| Withdraw | Receiving account, amount, time | Which deposit funded it |

The pool contract calls `sender.require_auth()` on every `transact`, so some account is always public as the submitter. Who that is depends on how the transaction is sent:

- **Through the StealthBridge relay** (private sends and withdrawals in the app): one of the relay's shared channel accounts, not your address. The relay itself can see which signed-in session asked; it never sees your keys or private amounts.
- **Directly from your wallet** (the SDK without a relay): your address. Then **the fact that your address made a private payment is public**; to whom and how much is not.

Deposits always come from your own account. A withdrawal always shows the receiving account and the amount.

## Limits

- **Edges are public.** Deposits and withdrawals show account and amount.
- **Anonymity set.** With few pool users, timing and amounts can link a deposit to a withdrawal. Keeping balances shielded and paying from the shielded balance reduces this.
- **Public-key registry.** Registering shielded keys binds a Stellar address to its note and encryption keys, permanently and publicly. It is opt-in; keys can be exchanged out of band instead.
- **RPC metadata.** Requests to Stellar RPC or an event archive reveal which keys, notes and tree paths a client asks for, with its IP and timing. Note contents stay encrypted.
- **View-key pools.** Pools in `traceable` or `viewOnly` mode let the view-key authority see more. StealthBridge defaults to the `gvk off` pools.
- **Regulated partners.** An anchor that pays out local currency does KYC and sees identity. StealthBridge gives privacy from the public, not from regulated partners.
- **Unaudited, single-party setup.** The pinned pool is unaudited and every circuit uses a single-party (`local`) trusted setup, whose operator could forge proofs. Testnet only.
- **Third-party operation.** The Testnet pools, their admin and association sets belong to Nethermind, not StealthBridge.

### What a business treasury makes public

A treasury account ([`treasury-v1`](README.md#business-treasury-profile)) adds public data: its address, the public keys or wallet addresses of every approver and admin, who signed each approval, the thresholds and limits, and the amount and time of every deposit. If a member uses their everyday wallet as a signer, anyone can link that wallet to the business. A member passkey made for the treasury has no such history. Who was paid, and how much, stays hidden for payments made inside the pool.

## Keys

Shielded spending and viewing keys are derived on the user's device. With a wallet that supports SEP-53 `signMessage`, they are derived from a deterministic signature, so the same account derives the same keys in any compliant wallet. Wallets without it need a device-held key with an encrypted backup. Losing the keys and the backup loses access to unspent notes. Keys, notes, witnesses and proofs never reach a StealthBridge server.

## Before mainnet

An audited pool or production pool partner, a multi-party trusted setup, an independent audit, a compliance policy and an explicit owner decision. Until then `release.mainnet` stays `NO_GO` and `scripts/verify_privacy_dependency_lock.py` refuses a mainnet GO while any blocker remains.
