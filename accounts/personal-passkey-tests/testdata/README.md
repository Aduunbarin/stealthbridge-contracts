# Test data

Upstream Stellar Private Payments contracts (NethermindEth/stellar-private-payments, Apache-2.0), fetched from Stellar Testnet with `stellar contract fetch` on 2026-12-14. The tests check each sha256 against `integrations/privacy-dependency-lock.v2.json` before use.

| File | Testnet contract | sha256 |
| --- | --- | --- |
| `pool.wasm` | EURC pool `CC3ON5MX…` (same code as the XLM and USDC pools) | `12f113fd0c65d9270b2b0d1f140228ceaa2534fa2f8da595336aa4db96848fa1` |
| `asp_membership.wasm` | `CC26UWXB…` | `200de644766c89997722af58e4aa7aec8ccdd2b3f8416aedd22179c280f2cf2c` |
| `asp_non_membership.wasm` | `CBXH44FM…` | `eefb615178e50dc55931fa4d1bf51bc3ea42176fcca80492f302d2695c91e9cc` |
