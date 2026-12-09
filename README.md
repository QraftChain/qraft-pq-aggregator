# QRAFT PQ Aggregator (beta)

A Solana program for post-quantum swap vaults. It has not been audited by an independent firm yet.

## What it does

- **One vault per user, controlled by a post-quantum root key.** Each vault is a PDA controlled by an SLH-DSA-SHA2-128s key (NIST FIPS 205). The 7,856-byte signature is uploaded in chunks, then verified on-chain in one transaction (about 470k CU).
- **Only the root key can:**
  - withdraw SOL or tokens;
  - close token accounts;
  - set or revoke the session;
  - cancel pending signatures (bump nonce).
- **Every signed action:**
  - is bound to the program, the vault, the network (genesis hash) and the vault nonce;
  - carries a deadline.
- **Fast swaps with a session key.** The root key can authorize a short-lived Ed25519 session key (7 days maximum). The session key can only call `route`, which swaps between the vault's own token accounts:
  - through up to 3 Meteora DAMM v2 / DLMM hops, or one Jupiter v6 exact-in route;
  - only through venues the root key allowlisted;
  - within per-mint budgets;
  - only for (input, output) pairs the root key signed, each with a minimum price:
    `min_out >= amount_in * floor_num / floor_den`.
- **Protocol fee.** The fee is taken on the input and sent to the treasury:
  - 0.10% when both mints are majors (SOL, USDC, USDT);
  - 0.50% otherwise;
  - capped on-chain at 1.00%.

## Checks enforced on every route

- **Token accounts:** every route token account must belong to the vault, and the mints must be distinct.
- **Fee account:** must belong to the treasury and use the input mint.
- **Hidden accounts:** no other vault token account may appear in a venue's accounts.
- **After each hop:** the input spent must be ≤ the hop amount, and the output received must be > 0.
- **After the whole route:**
  - total spent ≤ `amount_in`;
  - final output ≥ `min_out`;
  - the vault's token accounts still have the same owner, no delegate and no close authority.
- **Config:** only the program's upgrade authority can create it. Fees are capped at 100 bps.

## Known limits

- **A stolen session key can still lose money,** at most the session budget × (market price − signed floor). Keep floors tight and sessions short.
- **Token-2022 transfer-hook mints cannot be used as route inputs.** They can be withdrawn by the root key.

## Build

```
docker run --rm -v $PWD:/w -w /w solanafoundation/solana-verifiable-build:4.3.0 cargo build-sbf -- --locked
```

## Instructions

| Tag | Instruction | Signer |
|---|---|---|
| 0 | init_config | upgrade authority |
| 1 | update_config | admin |
| 2 | create_vault (root public key, network) | anyone (pays rent) |
| 3 | init_stage | payer + new stage account |
| 4 | upload | stage payer |
| 5 | verify | stage payer |
| 6 | execute | stage payer |
| 7 | close_stage | stage payer |
| 8 | route | session key |

Root actions (signed message: `QRAFT_PQ_AGG_V1 | program | vault | network | nonce | deadline | action`, SLH-DSA context `QRAFT_AGG_V1`):

| Tag | Action |
|---|---|
| 0 | SetSession |
| 1 | RevokeSession |
| 2 | WithdrawSol |
| 3 | WithdrawToken |
| 4 | CloseTokenAccount |
| 5 | BumpNonce |

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

Copyright 2026 QRAFT.
