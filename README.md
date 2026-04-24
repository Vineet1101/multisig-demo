# multisig-demo

A standalone Rust demo that parses a **2-of-3 P2WSH multisig** descriptor using [BDK](https://bitcoindevkit.org/) and derives deterministic receive/change addresses from it.

Built as a competency submission for the **Summer of Bitcoin 2026** proposal to add multisig support to [Cove](https://github.com/bitcoinppl/cove).

## What it demonstrates

| Test | What it proves |
|------|---------------|
| `parse_multisig_descriptor` | BDK can parse `wsh(sortedmulti(2, ...))` with three BIP-48 xpubs |
| `derive_receive_addresses` | First 5 receive addresses are valid bech32 P2WSH (`bc1q...`) and unique |
| `change_addresses_differ_from_receive` | Internal (change) addresses differ from external (receive) at same index |
| `address_derivation_is_deterministic` | Same index always produces the same address |
| `reveal_advances_index` | `reveal_next_address` correctly increments the derivation index |
| `sortedmulti_is_order_independent` | Keys in any order produce identical addresses (BIP-67) |

## Run

```bash
cargo test -- --nocapture
```

## Key technical choices

- **`wsh(sortedmulti(...))`** — Native SegWit P2WSH with BIP-67 sorted keys
- **BIP-48 derivation** (`m/48'/0'/0'/2'`) — Standard multisig derivation path
- **BDK 2.3** — Same version used by Cove's Rust core
- **No persistence** — Uses `create_wallet_no_persist()` for pure in-memory testing
