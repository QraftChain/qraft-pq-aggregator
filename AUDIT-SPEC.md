# QRAFT PQ Aggregator: technical specification for security review

Status: beta. **No third-party audit has been performed.** This document is derived only from the source at the deployed commit. Every behavioural claim cites `src/lib.rs:LINE` or `src/slh.rs:LINE`. Statements the source does not settle are marked "Not determinable from source".

Source files in scope (commit `96773e5`):

| File | Lines | Role |
|---|---|---|
| `src/lib.rs` | 834 | Entrypoint, all instructions, account layouts, CPI construction |
| `src/slh.rs` | 130 | Incremental FIPS 205 SLH-DSA (SHA2, 128-bit) verifier |
| `Cargo.toml` | 16 | `solana-program = "=2.3.0"`, release profile `overflow-checks = true`, `lto = "fat"`, `codegen-units = 1` |
| `README.md` | 74 | Informal description (cited only where it adds data not derivable from code) |

Because `overflow-checks = true` (Cargo.toml:14), unchecked `+`, `-` and `*` on integers panic (abort the transaction) on overflow instead of wrapping.

---

## 0. Deployment

| Item | Value |
|---|---|
| Cluster | Solana mainnet-beta |
| Program id | `ABuxTFJyNHCoH9cAvGRhz1PJWwAPQKVF4HZ41EtAAkbg` |
| Loader | BPF Upgradeable Loader |
| ProgramData account | `GiWvAmSy5GJXEBZ5hWdw8FASWPG5Vq8JoVdRAdWVUVe6` |
| Public source | `git clone https://qraftchain.com/source/qraft-pq-aggregator.git` |
| Commit | `96773e523cf2308994fe9cc64b47409191689335` |
| Build | `solanafoundation/solana-verifiable-build:4.3.0`, `cargo build-sbf -- --locked` (README.md:47) |
| Executable hash (as stated by the team) | `5e5c37a1675693eb8d3295ae3f5f3dd2fefd14b1199e10ab16ae69b64ae42e6b` |
| Config PDA `["config"]` | `7w2CSCAhPZaPB9nASWANuUWEvpEGgzKQmLMbyDeEYJce` |
| Third-party audit | None |

### 0.1 Read-only on-chain observations (public RPC `api.mainnet-beta.solana.com`, 2026-12-09, slot ~479459030)

- `getAccountInfo(program, jsonParsed)`: type `program`, owner `BPFLoaderUpgradeab1e11111111111111111111111`, executable, `programData = GiWvAmSy5GJXEBZ5hWdw8FASWPG5Vq8JoVdRAdWVUVe6`.
- `getAccountInfo(programData, jsonParsed)`: type `programData`, **`authority = 9TWcJmryn7CxHTMnPwJoinLmooXE5E3UxrZU5hTAA2AW`**, last deploy `slot = 479075500`, account size 164,829 bytes. Raw header: tag `03000000`, option byte `01` (authority present).
- `9TWcJmryn7CxHTMnPwJoinLmooXE5E3UxrZU5hTAA2AW` is off the Ed25519 curve (a PDA), and `getAccountInfo` returns `null` (no account exists at that address). That is consistent with a PDA that signs only through `invoke_signed`. These calls do not show which program derives it or what its signing policy is. The team describes it as a QRAFT PQ multisig PDA (2-of-3 SLH-DSA, 48 h timelock). That description cannot be checked from this program's source.
- Executable hash recomputed: SHA-256 of ProgramData bytes `[45..]` with trailing zero bytes removed (164,769 bytes) = `5e5c37a1675693eb8d3295ae3f5f3dd2fefd14b1199e10ab16ae69b64ae42e6b`. This matches the stated hash.
- Config PDA contents (206 bytes, owner = program, magic `QAGCFG01`):
  - `admin = HiZaqm2ALdAUbejYwn1oBboAVW1MrM6qwp85F5tLq6Yy`
  - `treasury = HiZaqm2ALdAUbejYwn1oBboAVW1MrM6qwp85F5tLq6Yy`
  - `fee_major = 10`, `fee_other = 50`, `paused = 0`, `n = 3`
  - majors: `So11111111111111111111111111111111111111112` (wSOL), `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` (USDC), `Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB` (USDT)
  - **The config admin is an on-curve key owned by the System Program (a single Ed25519 wallet). It is not the PQ multisig PDA that holds the upgrade authority.** The source comment says the admin "is meant to become the PQ governance authority PDA" (lib.rs:264). On mainnet that handover has not happened.

### 0.2 Fee configuration vs. code

- The 100 bps cap is in the code: `MAX_FEE_BPS = 100` (lib.rs:36), enforced on both fee fields at init and on every update (lib.rs:225-227).
- The 10 bps and 50 bps values, and the list of "major" mints, are **configuration**, not code (lib.rs:224, 232, 236). The on-chain config above currently holds 10 / 50 and wSOL / USDC / USDT. A pair uses `fee_major` only when **both** the input mint and the final output mint are in the majors list (lib.rs:727-728).

---

## 1. Overview and purpose

Each vault is a PDA (lib.rs:290) controlled by a post-quantum root key: an SLH-DSA-SHA2-128s public key (lib.rs:3, 35). The root key:

- signs actions that are verified on-chain over several transactions, using a staged flow: `init_stage → upload → verify → execute` (lib.rs:310-565);
- through those actions can move funds out of the vault, close token accounts, set or revoke a session, and bump the nonce (lib.rs:466-562).

The root key can authorize one short-lived Ed25519 **session key** (lib.rs:490), valid for at most 7 days (lib.rs:37, 473). The session key can only call `route` (tag 8). `route` swaps between the vault's own token accounts by CPI into one of two shapes (lib.rs:7, 598-834):

- up to 3 hops through Meteora DAMM v2 (`cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG`, lib.rs:28) and/or Meteora DLMM (`LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo`, lib.rs:29);
- or exactly one Jupiter v6 (`JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4`, lib.rs:30) exact-in instruction.

Every route is limited by:

- a venue allowlist;
- per-mint budgets;
- root-signed (input mint, final output mint) pairs, each with a price floor;
- a protocol fee on the input amount, paid to a treasury token account.

---

## 2. Trust model and roles

| Role | How identified in code | Can | Cannot (as enforced by code) |
|---|---|---|---|
| **Upgrade authority** | ProgramData `authority` field | Replace the program (fully trusted). Call `init_config` exactly once, because `init_config` requires `pd[12]==1 && pd[13..45]==admin` (lib.rs:246-251) and the config PDA must not exist yet (lib.rs:150). | Nothing else at program level. It has no special power over vaults or over `update_config` unless it is also the config admin. |
| **Config admin** | `config[8..40]` (lib.rs:268) | `update_config`: set a new admin (any 32 bytes, no validation, lib.rs:275), the treasury, `fee_major` and `fee_other` (each ≤ 100 bps), the `paused` flag (any byte, lib.rs:233) and up to 4 major mints (lib.rs:263-277). | Touch any vault, session, budget or funds. Raise fees above 100 bps (lib.rs:225). Pausing blocks only `route` (lib.rs:616), not root actions. |
| **Treasury** | `config[40..72]`; owner of the fee token account (lib.rs:667) | Receives route fees. | Has no instruction-level privileges. |
| **Vault root key holder** | SLH-DSA pk stored at `vault[8..40]` (lib.rs:297) | Through a verified stage: SetSession, RevokeSession, WithdrawSol, WithdrawToken, CloseTokenAccount, BumpNonce (lib.rs:466-562). | Act without a fresh nonce and an unexpired deadline (lib.rs:449, 457). Withdraw the vault's rent-exempt minimum (lib.rs:522-523). |
| **Session key holder** | `vault[81..113]`, must sign `route` (lib.rs:674) | Call `route` until `expiry`, within the allowlist, budgets, pairs and floors (lib.rs:671-701). | Call any root action. Move tokens to non-vault accounts except the fee to the treasury (lib.rs:656-659, 666-669). Exceed per-mint budgets (lib.rs:691). Accept less than `amount_in*num/den` (lib.rs:699, 826). Revoke itself (there is no such instruction). |
| **Stage payer / relayer** | `stage[8..40]` written at `init_stage` (lib.rs:326) | Create a stage, upload the signature, verify, execute, and close it (recovering its lamports) (lib.rs:345, 379, 445, 427). Choose the auxiliary accounts of an action (mint, token program, transfer-hook extras), all checked against signed data (lib.rs:532-541). | Change the signed action bytes after verification starts (lib.rs:348). Execute another payer's stage (lib.rs:445). |
| **Route transaction fee payer** | Not referenced | Pays the transaction fees. `route` does not reference a fee payer. | Nothing beyond what the session signature authorizes. |
| **Venues (DAMM v2, DLMM, Jupiter)** | Hard-coded program ids (lib.rs:28-30, 766, 799, 808) | Receive the vault PDA as a signer for one CPI per hop. | Treated as untrusted for balances. Post-checks bound the input debit and require positive output and final `min_out` (lib.rs:811-828). Delegate, close authority and owner on route accounts are checked afterwards (lib.rs:829-831). Other vault token accounts are refused as hop accounts (lib.rs:581-594). |
| **Anyone** | Not referenced | `create_vault` for any (pk, network) and pay its rent (lib.rs:280-301). Create their own stage for any vault (lib.rs:310-331). | Without a valid root signature, nothing that changes vault policy or moves vault funds. |

---

## 3. Accounts and PDAs

The program defines no Anchor discriminators. Each account type starts with an 8-byte ASCII magic. All integers are little-endian unless stated.

### 3.1 Config: PDA `["config"]`, owner = program, 206 bytes

`CONFIG_BYTES = 8+32+32+2+2+1+1+4*32 = 206` (lib.rs:55). `load_config` checks the PDA address, the owner, the exact length and the magic (lib.rs:161-171).

| Offset | Len | Type | Field | Source |
|---|---|---|---|---|
| 0 | 8 | bytes | magic `"QAGCFG01"` | lib.rs:56, 259 |
| 8 | 32 | Pubkey | admin | lib.rs:260, 268, 275 |
| 40 | 32 | Pubkey | treasury (owner of fee token accounts) | lib.rs:231, 667 |
| 72 | 2 | u16 | fee_major (bps, ≤100) | lib.rs:224-225, 232, 728 |
| 74 | 2 | u16 | fee_other (bps, ≤100) | lib.rs:224-225, 232, 728 |
| 76 | 1 | u8 | paused (≠0 means paused) | lib.rs:233, 616 |
| 77 | 1 | u8 | n majors (≤4) | lib.rs:228, 234, 726 |
| 78 | 128 | 4×Pubkey | major mints, zero-filled past n | lib.rs:235-236, 727 |

### 3.2 Vault: PDA `["vault", root_pk(32), network(32), bump]`, owner = program, 1180 bytes

`VAULT_BYTES = 1180` (lib.rs:63). `check_vault` checks the owner, the exact length, the magic, and recomputes the address with `create_program_address` and the stored bump (lib.rs:172-185).

| Offset | Len | Type | Field | Source |
|---|---|---|---|---|
| 0 | 8 | bytes | magic `"QAGVLT03"` | lib.rs:64, 296 |
| 8 | 32 | bytes | SLH-DSA public key (PK.seed 16 ‖ PK.root 16) | lib.rs:65, 297 |
| 40 | 32 | bytes | network (caller-supplied, documented as genesis hash) | lib.rs:66, 281, 298 |
| 72 | 8 | u64 | nonce | lib.rs:67, 448-452 |
| 80 | 1 | u8 | bump | lib.rs:68, 299 |
| 81 | 32 | Pubkey | session key (zero = none) | lib.rs:69, 490 |
| 113 | 8 | i64 | session expiry (unix seconds) | lib.rs:70, 491 |
| 121 | 1 | u8 | n_pools (≤8) | lib.rs:71, 492 |
| 122 | 256 | 8×Pubkey | allowlisted venues: DAMM pool, DLMM lb_pair, or the Jupiter program id | lib.rs:62, 72, 493 |
| 378 | 1 | u8 | n_budgets (≤4) | lib.rs:73, 494 |
| 379 | 160 | 4×(mint 32, remaining u64) | per-input-mint budgets | lib.rs:74, 495, 687-692 |
| 539 | 1 | u8 | n_pairs (≤8) | lib.rs:75, 496 |
| 540 | 640 | 8×(in_mint 32, out_mint 32, floor_num u64, floor_den u64) | allowed pairs with price floors | lib.rs:76, 497, 694-698 |

Bytes 81..1180 (all session state) are zeroed by SetSession before writing (lib.rs:489) and by RevokeSession (lib.rs:505). No instruction closes a vault.

### 3.3 Stage: client-created keypair account, owner = program, 9545 bytes

There is no PDA. The client must create an account of exactly `STAGE_BYTES` owned by the program, and it must sign `init_stage` (lib.rs:313, 305). `STAGE_BYTES = 83 + 1024 + 582 + 7856 = 9545` (lib.rs:79-89, slh.rs:19, slh.rs:11).

| Offset | Len | Type | Field | Source |
|---|---|---|---|---|
| 0 | 8 | bytes | magic `"QAGSTG01"`. Must be all-zero at `init_stage`. | lib.rs:80, 322-325 |
| 8 | 32 | Pubkey | payer | lib.rs:81, 326 |
| 40 | 32 | Pubkey | vault | lib.rs:82, 327 |
| 72 | 1 | u8 | state: 0 open, 1 verifying, 2 verified | lib.rs:83 |
| 73 | 8 | u64 | nonce bound at first `verify` | lib.rs:84, 395 |
| 81 | 2 | u16 | action_len (1..=1024) | lib.rs:85, 318, 328 |
| 83 | 1024 | bytes | action (signed payload; see §5.2) | lib.rs:86, 329 |
| 1107 | 582 | bytes | verifier work buffer | lib.rs:87, slh.rs:18-19 |
| 1689 | 7856 | bytes | SLH-DSA signature | lib.rs:88-89 |

Work buffer layout (slh.rs:18): phase u8 @0, message digest `md` @1..26 (25 bytes reserved, 21 used for 128s), tree u64 LE @26, leaf u32 LE @34, current root 16 B @38, FORS roots `k*16` B @54 (room for k=33).

### 3.4 External accounts parsed by the program

`token_account` (lib.rs:187-199) parses SPL Token or Token-2022 accounts:

- Owner must be `TOKEN` or `TOKEN_2022` (lib.rs:188).
- Length must be exactly 165, or for Token-2022: length >165, ≠355 and `d[165]==2` (AccountType::Account) (lib.rs:194).
- `d[108]` (state) must equal 1 (Initialized). Frozen accounts are rejected (lib.rs:195).
- Returns `(mint @0, owner @32, amount @64)` (lib.rs:198).

`untampered` (lib.rs:573-579) requires:

- `owner @32` == vault;
- delegate COption tag `@72..76` == 0;
- close_authority COption tag `@129..133` == 0.

ProgramData (in `init_config`): the address must equal `find_program_address([program_id], BPFLoaderUpgradeable)`; owner = loader; `len ≥ 45`; `pd[12]==1`; `pd[13..45]==admin` (lib.rs:246-251).

---

## 4. Instructions

Dispatch is on the first data byte (lib.rs:124-136). Empty data or an unknown tag gives `BadData` (2). `next_account_info` returns `NotEnoughAccountKeys` when accounts are missing.

### Tag 0: `init_config` (lib.rs:239-262)

| # | Account | S | W | Checks |
|---|---|---|---|---|
| 0 | admin | ✔ | ✔ (pays rent) | `is_signer` (lib.rs:243). Must equal the ProgramData upgrade authority (lib.rs:249). |
| 1 | config | | ✔ | == PDA `["config"]` (lib.rs:254). Must be system-owned and empty (lib.rs:150). |
| 2 | system program | | | == System Program (lib.rs:150) |
| 3 | ProgramData | | | address, owner, length, authority-present and authority==admin (lib.rs:246-251), otherwise `NotAdmin` |

Data: `treasury 32 | fee_major u16 | fee_other u16 | paused u8 | n u8 | majors n*32`, length exactly `38 + 32n`, `n ≤ 4` (lib.rs:219-237).

Errors: `FeeTooHigh` (13) if either fee >100 (lib.rs:225). `BadData` on length or n (lib.rs:221, 228).

Effects:
- `create_pda` tops up rent-exempt lamports from admin (only the missing amount), then allocates 206 bytes and assigns the account to the program (lib.rs:153-158).
- Writes the magic, admin = signer, and the fields (lib.rs:259-261).

### Tag 1: `update_config` (lib.rs:263-277)

| # | Account | S | W | Checks |
|---|---|---|---|---|
| 0 | admin | ✔ | | `is_signer` and == `config.admin`, otherwise `NotAdmin` (lib.rs:268) |
| 1 | config | | ✔ | `load_config` (lib.rs:267) |

Data: `new_admin 32 | <same fields as init_config>` (lib.rs:271-276). The new admin is not validated: zero or any key is accepted. Bytes 78..206 are zeroed before the new majors are written (lib.rs:235).

### Tag 2: `create_vault` (lib.rs:280-301)

| # | Account | S | W | Checks |
|---|---|---|---|---|
| 0 | payer | ✔ | ✔ | `is_signer` (lib.rs:284) |
| 1 | vault | | ✔ | == `find_program_address(["vault", pk, network])` (lib.rs:290-292). Must be system-owned and empty (lib.rs:150). |
| 2 | system program | | | lib.rs:150 |

Data: `pk 32 | network 32`, exactly 64 bytes (lib.rs:287). The program does not validate the public key or the network.

Effects: allocates 1180 bytes, writes the magic, pk, network and bump. Nonce = 0 and session = zero (fresh zeroed data) (lib.rs:294-299). Anyone may create a vault for any (pk, network).

### Tag 3: `init_stage` (lib.rs:310-331)

| # | Account | S | W | Checks |
|---|---|---|---|---|
| 0 | payer | ✔ | | `is_signer` (lib.rs:313) |
| 1 | stage | ✔ | ✔ | `is_signer` (lib.rs:313). Owner == program, length == 9545, writable (lib.rs:305). Magic bytes must be zero, otherwise `StageState` (lib.rs:322). |
| 2 | vault | | | `check_vault` (lib.rs:317) |

Data: the action bytes, `1 ≤ len ≤ 1024` (lib.rs:318).

Effects: writes the magic, payer, vault, action_len and action (lib.rs:325-329). The state, nonce, work and signature regions are not written. They rely on the account being freshly zeroed.

### Tag 4: `upload` (lib.rs:339-358)

| # | Account | S | W | Checks |
|---|---|---|---|---|
| 0 | payer | ✔ | | `is_signer` and == `stage.payer`, otherwise `MissingRequiredSignature` (lib.rs:345) |
| 1 | stage | | ✔ | `open_stage`: owner, length, writable, magic == `QAGSTG01` (lib.rs:332-338) |

Data: `offset u32 | bytes`.

Checks:
- state == 0 and `data.len() ≥ 4`, otherwise `StageState` (lib.rs:348);
- `offset + len` must not overflow (`Overflow`) and must be ≤ 7856 (`BadData`) (lib.rs:352-355).

Effects: copies the bytes into the signature region at `offset` (lib.rs:356). Chunk size and order are not constrained. Overlapping and repeated writes are allowed while state == 0.

### Tag 5: `verify` (lib.rs:370-411)

| # | Account | S | W | Checks |
|---|---|---|---|---|
| 0 | stage | | ✔ | `open_stage` (lib.rs:375) |
| 1 | vault | | | `check_vault` (lib.rs:376). Must equal `stage.vault`, otherwise `StageState` (lib.rs:382). |
| 2 | payer | ✔ | | `is_signer` and == `stage.payer` (lib.rs:379) |

Data: optional `count u8` (number of phases to run). Default = `phases() = k + d = 21` (lib.rs:398, slh.rs:13).

Checks: state ≠ 2, otherwise `StageState` (lib.rs:382).

Effects:
- If state == 0:
  1. Read the vault's current nonce (lib.rs:388) and build the message (lib.rs:390, §5.2).
  2. `slh::start` hashes the message and initialises the work buffer (lib.rs:391).
  3. Store the nonce in the stage and set state = 1 (lib.rs:395-396). From here on, uploads are frozen (lib.rs:348).
- Then run up to `count` phases with `slh::step` (lib.rs:399-409). On completion set state = 2 (lib.rs:405).
- Any verifier error, including a final-root mismatch, returns `BadSignature` (12) (lib.rs:391-394, 400-403).

### Tag 6: `execute` (lib.rs:433-565)

| # | Account | S | W | Checks |
|---|---|---|---|---|
| 0 | stage | | ✔ | `open_stage` (lib.rs:437). State == 2, `stage.vault` == vault, `stage.payer` == payer, otherwise `StageState` (lib.rs:445). |
| 1 | vault | | ✔ | `check_vault` (lib.rs:438) |
| 2 | payer | ✔ | ✔ (receives stage lamports) | `is_signer` (lib.rs:442) |
| 3.. | action accounts | | | per action (§6) |

Data: ignored (lib.rs:433).

Checks and effects, in order:
1. `stage.nonce` must equal `vault.nonce`, otherwise `StaleNonce` (11) (lib.rs:448-451).
2. `vault.nonce += 1` (lib.rs:452).
3. Deadline: `Clock.unix_timestamp > action[0..8] as i64` gives `ActionExpired` (20) (lib.rs:457).
4. At least one byte after the deadline is required (`BadData`) (lib.rs:460).
5. Dispatch on `action[8]` (§6).
6. Close the stage to the payer last, after any CPI (lib.rs:563-564).

All of this is atomic: a failure reverts the nonce increment.

### Tag 7: `close_stage` (lib.rs:421-432)

| # | Account | S | W | Checks |
|---|---|---|---|---|
| 0 | payer | ✔ | ✔ | `is_signer`, `is_writable`, == `stage.payer` (lib.rs:427) |
| 1 | stage | | ✔ | `stage_of` only (owner, length, writable). Magic is not checked (lib.rs:424). |

Usable in any state. `close_stage_to` moves all lamports to the payer (checked add), zeroes the data, assigns the account to the System Program and resizes it to 0 (lib.rs:412-420).

### Tag 8: `route` (lib.rs:598-834)

See §7.

---

## 5. SLH-DSA verification

### 5.1 Parameter set (slh.rs)

| Item | Value | Source |
|---|---|---|
| Variant used | SLH-DSA-SHA2-128s (FIPS 205) | lib.rs:35, slh.rs:11 |
| n | 16 | slh.rs:6 |
| k, a | 14, 12 | slh.rs:11 |
| d, h' | 7, 9 (h = 63) | slh.rs:11 |
| w, len | 16, 35 (`len1 = 32`, `len2 = 3`) | slh.rs:8, 96-106 |
| Signature | 7856 bytes: `R(16) ‖ FORS 14×13×16 = 2912 ‖ HT 7×(35+9)×16 = 4928` | slh.rs:11, 14-15, 79, 94 |
| Public key | 32 bytes: `PK.seed = pk[0..16]`, `PK.root = pk[16..32]` | slh.rs:68, 126 |
| H_msg digest split | md 21 B, tree 7 B (masked to 54 bits), leaf 2 B (masked to 9 bits) | slh.rs:11, 53-57 |
| Hash | SHA-256 via Solana syscall `hashv` for H_msg (MGF1-SHA-256), F/H/T_l. PK.seed is padded with 48 zero bytes (one SHA-256 block). | slh.rs:2, 21-24, 49-52 |
| Address encoding | 22-byte compressed ADRS: layer u8, tree u64 BE, type u8, keypair u32 BE, chain/height u32 BE, hash/index u32 BE | slh.rs:25-34 |
| Mode | Pure SLH-DSA with context: `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M` | slh.rs:48-49 |

A `SHA2_128F` parameter set is also defined (slh.rs:10) but is not used by the program (lib.rs:35).

### 5.2 Signed message and domain separation

SLH-DSA context string `ctx = "QRAFT_AGG_V1"` (12 bytes, lib.rs:34).

The message `M` (lib.rs:359-369) is:

| Offset | Len | Content | Source |
|---|---|---|---|
| 0 | 15 | `"QRAFT_PQ_AGG_V1"` | lib.rs:33, 362 |
| 15 | 32 | program id | lib.rs:363 |
| 47 | 32 | vault address | lib.rs:364 |
| 79 | 32 | `vault.network` (bytes 40..72 of vault data) | lib.rs:365 |
| 111 | 8 | vault nonce (u64 LE), read at first `verify` | lib.rs:366, 388 |
| 119 | L | stage action bytes (`1 ≤ L ≤ 1024`) | lib.rs:367, 390 |

Stage action bytes, as interpreted at `execute`:

| Offset | Len | Content | Source |
|---|---|---|---|
| 0 | 8 | deadline, i64 LE unix seconds | lib.rs:456-457 |
| 8 | 1 | action tag (0..5) | lib.rs:460, 466 |
| 9 | var | action payload (§6) | lib.rs:467-561 |

What H_msg is computed over (slh.rs:49):

- `digest = SHA256(R ‖ PK.seed ‖ PK.root ‖ 0x00 ‖ 0x0C ‖ ctx ‖ M)`;
- the MGF1 blocks are `SHA256(R ‖ PK.seed ‖ digest ‖ counter_be32)` for counters 0 and 1 (slh.rs:51-52).

### 5.3 Staged flow

1. **Stage creation (client).** The client creates a 9545-byte account owned by the program, for example with System `create_account` signed by a fresh keypair. Not enforced by the program, but required by `stage_of` (lib.rs:305). Rent is supplied by whoever funds that account.
2. **`init_stage`** (tag 3) binds the payer, the vault and the action bytes (lib.rs:325-329).
3. **`upload`** (tag 4), one or more times, only by the payer while state == 0 (lib.rs:345-348). The program sets no chunk size. Chunks are bounded only by transaction size and by `offset+len ≤ 7856`. The number of upload transactions needed is not determinable from the source; it depends on transaction size limits.
4. **`verify`** (tag 5), one or more times, only by the payer:
   - The first call computes H_msg and binds the **current** vault nonce (lib.rs:387-396).
   - Each phase handles one FORS tree (phases 0..13: 1 + 12 hashes, plus the FORS-roots compression at phase 13) or one hypertree layer (phases 14..20: 35 WOTS chains, 1 compression, 9 auth-path hashes) (slh.rs:71-127).
   - Up to `count` phases run per transaction (lib.rs:398-409). The final check `root == PK.root` happens at the last layer (slh.rs:126).
   - CU per phase: not determinable from source. The README states that full verification fits in one transaction at about 470k CU (README.md:7).
5. **`execute`** (tag 6), only by the payer, requires state == 2 (lib.rs:445). It then:
   - checks the nonce matches and increments it (lib.rs:448-452);
   - checks the deadline (lib.rs:457);
   - performs the action (lib.rs:466-562);
   - closes the stage to the payer (lib.rs:564).
6. **`close_stage`** (tag 7) lets the payer abandon a stage in any state and recover its lamports (lib.rs:421-432).

### 5.4 Replay prevention

| Mechanism | Effect | Source |
|---|---|---|
| Nonce in signed message, bound at first `verify`, compared and incremented at `execute` | Each signature is usable at most once per vault. Any other stage verified against the same nonce becomes `StaleNonce` after one executes. | lib.rs:366, 388, 395, 448-452 |
| BumpNonce action | Consumes the current nonce without other effect, cancelling outstanding signatures for that nonce | lib.rs:508-514 |
| Deadline (first 8 action bytes) | `execute` fails after the deadline. `verify` does not check it. | lib.rs:457 |
| Program id, vault address and network in message | Cross-program and cross-vault binding. The network value is whatever was supplied at `create_vault`; it is not checked against the running cluster. | lib.rs:363-365, 281, 298 |
| Stage closed after execute | The stage account is emptied and returned to the System Program | lib.rs:564, 412-420 |

There is no "consumed signature" registry. Single use relies only on the nonce.

### 5.5 Who may do what with a stage

`init_stage`: any signer, for any valid vault. `upload`, `verify`, `execute` and `close_stage`: only the payer recorded in the stage. Anyone who has a valid signature (for example, by observing an upload) can create their own stage carrying the same action and execute it. The resulting vault effect is the same, because all value-relevant parameters are in the signed bytes (§6).

### 5.6 Rent

- Stage rent: supplied by whoever created the account. Returned to the stage payer on `execute` (lib.rs:564) or `close_stage` (lib.rs:431).
- Vault rent: paid by the `create_vault` payer (lib.rs:294). Never recoverable, because no instruction closes a vault and WithdrawSol keeps the rent-exempt minimum (lib.rs:522-523).
- Config rent: paid by the admin. Never recoverable.

---

## 6. Root actions (`execute`, `action[8]` = tag)

`a` = action bytes after the deadline and tag. Lengths below include the tag byte, i.e. `action.len()` in lib.rs after the deadline is stripped (lib.rs:460).

| Tag | Name | Payload (after tag) | Length check | Accounts (from index 3) | Effect |
|---|---|---|---|---|---|
| 0 | SetSession | `session_key 32 \| expiry i64 \| np u8 \| pools np*32 \| nb u8 \| budgets nb*(mint 32, amount u64) \| npr u8 \| pairs npr*(in_mint 32, out_mint 32, num u64, den u64)` | `np≤8, nb≤4, npr≤8`, exact total length (lib.rs:476-483) | none | Checks `now < expiry ≤ now + 604800`, otherwise `BadSession` (lib.rs:471-475). Every pair needs `num≠0 && den≠0`, otherwise `BadData` (lib.rs:485-487). Zeroes vault[81..], then writes the key, expiry and lists (lib.rs:488-497). Budgets are replaced, not added. |
| 1 | RevokeSession | none | len == 1 (lib.rs:502) | none | Zeroes vault[81..1180] (lib.rs:505) |
| 2 | WithdrawSol | `to 32 \| lamports u64` | len == 41, `to` account key == signed `to` (lib.rs:518) | `to` (w) | Requires `vault.lamports − rent_min(1180) ≥ amount`, otherwise `InsufficientFunds` (lib.rs:522-525). Direct lamport move, checked add on `to` (lib.rs:526-527). |
| 3 | WithdrawToken | `source 32 \| destination 32 \| amount u64` | len == 73, account keys == signed keys (lib.rs:533) | source (w), mint, destination (w), token program, extra… | `token_account(source)`: owner == vault, mint == passed mint, `source.owner == token program` (lib.rs:536-539). Then `transfer_checked`: the token program must be Token or Token-2022 and the mint owner must be the token program; decimals are read from `mint[44]` (lib.rs:200-204). TransferChecked (tag 12) is signed by the vault PDA. Extra accounts are forwarded with no signer privilege and their writability preserved (lib.rs:208-215, 540-541). The destination account is not inspected by this program. |
| 4 | CloseTokenAccount | `account 32 \| destination 32` | len == 65, keys == signed keys (lib.rs:547) | account (w), destination (w), token program | `token_account(account)`: owner == vault and `account.owner == token program` (lib.rs:550-553). This transitively restricts the token program to Token/Token-2022 (lib.rs:188). Calls CloseAccount (tag 9) signed by the vault (lib.rs:554-559). This program does not check the balance itself; the source comment at lib.rs:544 says the balance must be zero unless native, which the token program enforces. |
| 5 | BumpNonce | none | len == 1 (lib.rs:510) | none | Nonce consumption only (lib.rs:508-514) |
| other | | | | | `BadData` (lib.rs:561) |

General notes on these actions:

- The `vault` passed to `execute` is used as PDA signer with seeds `["vault", pk, network, bump]` (lib.rs:461-465).
- Trailing accounts beyond those an action consumes are ignored, except for WithdrawToken, which forwards all of them (lib.rs:540).
- SetSession does not validate the session key (a zero key makes `route` impossible, lib.rs:674), the pool addresses, or duplicate mints and pools. Lookups use the first match (lib.rs:683, 687-688, 694-697).

**Encoding capacity.** `init_stage` caps the action at 1024 bytes (lib.rs:318), and 9 bytes of that are the deadline and tag. So a SetSession payload is limited to 1015 bytes, which means `32+8+3 + 32·np + 40·nb + 80·npr ≤ 1015`, i.e. `32·np + 40·nb + 80·npr ≤ 972`. The full nominal capacity (8 pools, 4 budgets, 8 pairs = 1056) cannot be encoded. For example, 8 pools, 4 budgets and 6 pairs (896) fits; 8 pools, 4 budgets and 7 pairs (976) does not.

---

## 7. Session `route` (tag 8)

### 7.1 Instruction data (lib.rs:601, 606-652)

| Offset | Type | Field |
|---|---|---|
| 0 | u64 | `amount_in` (gross, includes the fee). Must be > 0. |
| 8 | u64 | `min_out` (final output) |
| 16 | u8 | `n_hops`, 1..=3 |
| 17.. | per hop | `kind u8 \| n_accounts u8`, and for kind 2 also `len u16 \| ix_data[len]` |

The data must be consumed exactly (`p == data.len()`), and all accounts must be consumed exactly (`a == accounts.len()`), otherwise `BadData` (lib.rs:650).

### 7.2 Accounts (lib.rs:599-600, 613-614)

| # | Account | Checks |
|---|---|---|
| 0 | session | Signer, == `vault.session`, ≠ default pubkey, otherwise `BadSession` (lib.rs:674). `now < expiry`, otherwise `SessionExpired` (lib.rs:677). |
| 1 | vault | `check_vault` (lib.rs:619). Written (budget), so it must be writable at the runtime level. |
| 2 | config | `load_config`. `paused == 0`, otherwise `Paused` (lib.rs:615-618). |
| 3 | fee_to | `token_account`: owner == `config.treasury` and mint == input mint, otherwise `BadTokenAccount` (lib.rs:666-669) |
| 4 | input_mint | key == `mints[0]` (lib.rs:663). Owner == input_tp, checked only if fee > 0 (lib.rs:201, 732). |
| 5 | input_token_program | Token or Token-2022, checked only if fee > 0 (lib.rs:201) |
| 6..6+n | t₀..tₙ (vault token accounts) | Each: `token_account` OK, owner == vault, `is_writable`, mints pairwise distinct (lib.rs:656-662). `t₀.mint == input_mint` (lib.rs:663). |
| 7+n.. | hop accounts, concatenated | per kind (§7.3) |

### 7.3 Hop kinds and accepted shapes (lib.rs:639-647)

| Kind | Venue | n_accounts | Shape check | Allowlist key (lib.rs:682) | Mint check (lib.rs:707-720) |
|---|---|---|---|---|---|
| 0 | DAMM v2 | exactly 10 | `accs[9] == CP_AMM` | `accs[1]` (pool) | `{accs[4], accs[5]} == {mintᵢ, mintᵢ₊₁}` (either order) |
| 1 | DLMM | 12..=17 (11 fixed + 1..6 bin arrays) | `accs[10] == DLMM` | `accs[0]` (lb_pair) | `{accs[4], accs[5]} == {mintᵢ, mintᵢ₊₁}` |
| 2 | Jupiter v6 | ≥1 | `n_hops == 1`, `accs[0] == JUPITER`, `ix_data.len() ≥ 8`, and the discriminator is one of the 4 in `JUP_IXS` (route, shared_accounts_route, route_v2, shared_accounts_route_v2: exact-in only, per comment lib.rs:45-52) | the Jupiter program id itself | none (balance-based checks only) |

Any other shape gives `BadRoute` (17). Consequences of these rules:

- Hop count is limited to 1..3 (lib.rs:610), and Jupiter is limited to a single-hop route.
- Mixed DAMM/DLMM routes are possible.
- Distinct mints across t₀..tₙ (lib.rs:658) exclude cycles and input == output.

**Accounts passed to each venue CPI.**

- **DAMM v2** (lib.rs:740-767), `program_id = CP_AMM`, data `SWAP_IX ‖ amount u64 ‖ 0u64` (minimum_amount_out = 0; slippage is enforced by the program afterwards). Metas in order:
  1. pool_authority (r)
  2. pool (w)
  3. tᵢ (w)
  4. tᵢ₊₁ (w)
  5. vault_a (w)
  6. vault_b (w)
  7. mint_a (r)
  8. mint_b (r)
  9. **vault PDA (r, signer)**
  10. program_a (r)
  11. program_b (r)
  12. CP_AMM as "no referral" (r)
  13. event_authority (r)
  14. CP_AMM (r)
- **DLMM** (lib.rs:768-800), `program_id = DLMM`, the same data layout. Metas in order:
  1. lb_pair (w)
  2. bitmap_ext (w), or DLMM (r) if `accs[1]==DLMM`
  3. reserve_x (w)
  4. reserve_y (w)
  5. tᵢ (w)
  6. tᵢ₊₁ (w)
  7. mint_x (r)
  8. mint_y (r)
  9. oracle (w)
  10. DLMM as "no host fee" (r)
  11. **vault PDA (r, signer)**
  12. program_x (r)
  13. program_y (r)
  14. event_authority (r)
  15. DLMM (r)
  16. bin arrays (w)
- **Jupiter** (lib.rs:801-809), `program_id = JUPITER`, data = client `ix_data` verbatim:
  - Metas = `accs[1..]` in the client's order.
  - `is_signer = (key == vault)`, and `is_writable` copies the outer transaction flag.
  - The vault's signer privilege applies wherever the vault key appears.

The DAMM/DLMM discriminator `SWAP_IX = [248,198,158,145,225,117,135,200]` (lib.rs:44) is used for both venues. The DAMM v2 and DLMM account-order conventions are taken from the code. Whether they match the deployed venue IDLs is not determinable from this source.

### 7.4 Session checks and budget accounting (lib.rs:671-703)

In order, within one mutable borrow of the vault:

1. Session signer, key and expiry (lib.rs:674-679).
2. Venue allowlist: each hop's venue key must be among `vault.pools[0..n_pools]`, otherwise `PoolNotAllowed` (7) (lib.rs:680-686).
3. Budget: find the first budget slot whose mint == `mints[0]`. If there is none, or if `remaining < amount_in`, return `BudgetExceeded` (8). Otherwise `remaining -= amount_in`, written immediately (lib.rs:687-692). The budget is charged the claimed `amount_in`, not the measured debit.
4. Pair: find the first pair with `in_mint == mints[0] && out_mint == mints[n]`. The match is direction-sensitive. If there is none, `PairNotAllowed` (21) (lib.rs:694-697).
5. Price floor: `(min_out as u128) * den < (amount_in as u128) * num` gives `PriceBelowFloor` (22) (lib.rs:698-701). This is exact integer cross-multiplication in u128: no rounding, no overflow possible for u64 inputs. It uses the gross `amount_in` and raw token units, with no decimal normalisation.

### 7.5 Pre-CPI exposure guard (lib.rs:706-723, 581-594)

`guard_hop` runs for each hop. For every hop account other than the vault PDA itself:

- if it is owned by Token or Token-2022, has `data_len ≥ 165`, and is not in the allowed list,
- and `d[108] != 0` and `d[32..64] == vault`,
- then the result is `VaultAccountExposed` (18).

The allowed list is empty for DAMM/DLMM, because tᵢ and tᵢ₊₁ are injected by the program, not taken from hop accounts. For Jupiter it is `{t₀, t₁}` (lib.rs:721).

### 7.6 Fee (lib.rs:725-734)

- `bps = fee_major` if both `mints[0]` and `mints[n]` are in the config majors list, otherwise `fee_other` (lib.rs:727-728).
- `fee = ceil(amount_in · bps / 10000)` = `(amount_in·bps + 9999) / 10000` in u128 (lib.rs:730). The cast to u64 is safe because `bps ≤ 100`.
- `in_start = balance(t₀)` is read **before** the fee transfer (lib.rs:731).
- If `fee > 0`: `transfer_checked(input_tp, t₀ → fee_to, mint = input_mint, authority = vault PDA)`, with no extra accounts (lib.rs:732-734). The fee is paid in the **input mint** to a treasury-owned token account.
- The hop-0 amount is `amount_in − fee` (lib.rs:736). Because `fee ≤ amount_in`, this cannot underflow.

### 7.7 Per-hop and post-route checks

Per hop i, with src = tᵢ and dst = tᵢ₊₁ (lib.rs:737-820):

- Balances of src and dst are recorded before the CPI (lib.rs:739).
- `spent = src_before.saturating_sub(src_after)`. If `spent > amount`, return `InputOverspent` (15) (lib.rs:811-814).
- `got = dst_after − dst_before`. A decrease or `got == 0` returns `SlippageExceeded` (14) (lib.rs:815-818).
- The next hop's amount is `got` (lib.rs:819).
- `bal()` calls `token_account`, so after each CPI src and dst must still be initialized, not frozen, and owned by a token program with a valid shape (lib.rs:568-570).

Post-route (lib.rs:822-831):

- `in_start − balance(t₀) ≤ amount_in` (saturating), otherwise `InputOverspent` (lib.rs:823). This covers fee plus all debits of t₀.
- Final `amount` (output of the last hop) `≥ min_out`, otherwise `SlippageExceeded` (lib.rs:826).
- `untampered` on every t₀..tₙ: owner still the vault, no delegate, no close authority, otherwise `TokenAccountTampered` (19) (lib.rs:829-831).

### 7.8 Reentrancy

The program has no reentrancy guard of its own. Venue program ids are hard-coded constants used as the CPI `program_id` (lib.rs:766, 799, 808). Protection against a venue calling back into this program relies on the Solana runtime's prohibition of indirect reentrancy, which is not visible in this source. The budget is written before the CPIs (lib.rs:692).

---

## 8. Error codes

Custom errors are `ProgramError::Custom(n)` (lib.rs:91-120).

| # | Name | Raised when (examples) |
|---|---|---|
| 1 | BadAccount | Wrong PDA, owner, size or magic for config/vault/stage (lib.rs:150, 163-168, 173-182, 291, 305). Bad token program or mint owner in `transfer_checked` (lib.rs:201-204). |
| 2 | BadData | Malformed or short instruction data; unknown tag; length mismatches; zero floor; route parse errors (lib.rs:124, 135, 221, 228, 287, 318, 354, 460, 481-486, 518, 533, 547, 561, 606-612, 650) |
| 3 | NotAdmin | `init_config` ProgramData authority mismatch; `update_config` signer ≠ admin (lib.rs:249-250, 268) |
| 4 | Paused | `route` while `config.paused ≠ 0` (lib.rs:616) |
| 5 | BadSession | SetSession expiry outside `(now, now+7d]`; route session not signer, mismatched or default (lib.rs:473, 674) |
| 6 | SessionExpired | `now ≥ vault.expiry` in route (lib.rs:677) |
| 7 | PoolNotAllowed | Hop venue not in allowlist (lib.rs:683) |
| 8 | BudgetExceeded | No budget for the input mint, or insufficient remaining (lib.rs:689, 691) |
| 9 | BadTokenAccount | Token account parse/shape/state failure; owner or mint mismatch; route account not writable; duplicate mint; bad fee account (lib.rs:189, 196, 537, 552, 659, 664, 668) |
| 10 | StageState | Stage not empty at init; wrong magic; upload after verify starts; wrong vault/payer/state at verify or execute (lib.rs:323, 335, 349, 383, 446) |
| 11 | StaleNonce | Stage nonce ≠ vault nonce at execute (lib.rs:450) |
| 12 | BadSignature | Any SLH-DSA verifier error (lib.rs:393, 402; slh.rs:46, 65, 67, 126) |
| 13 | FeeTooHigh | fee_major or fee_other > 100 (lib.rs:226) |
| 14 | SlippageExceeded | Hop output decreased or is zero; final output < min_out (lib.rs:815-817, 827) |
| 15 | InputOverspent | Hop spent > hop amount; total t₀ debit > amount_in (lib.rs:813, 824) |
| 16 | Overflow | Upload offset overflow; lamport credit overflow (lib.rs:352, 414, 527) |
| 17 | BadRoute | Hop shape invalid; DAMM/DLMM mint pair mismatch (lib.rs:646, 711, 717) |
| 18 | VaultAccountExposed | A non-allowed vault-owned token account appears in hop accounts (lib.rs:589) |
| 19 | TokenAccountTampered | Post-route owner, delegate or close-authority change on t₀..tₙ (lib.rs:576) |
| 20 | ActionExpired | `now > deadline` at execute (lib.rs:458) |
| 21 | PairNotAllowed | No (input, final output) pair (lib.rs:697) |
| 22 | PriceBelowFloor | `min_out·den < amount_in·num` (lib.rs:700) |

The program also returns built-in errors:

- `MissingRequiredSignature`: lib.rs:244, 285, 314, 346, 380, 428, 443. Note that a stage-payer key mismatch also maps to this.
- `InsufficientFunds`: lib.rs:524.
- `NotEnoughAccountKeys`, from `next_account_info`.
- `InvalidSeeds`, from `create_program_address` in `check_vault` (lib.rs:180).
- Borrow errors.
- Errors propagated from CPI callees.

---

## 9. Intended security invariants (properties to try to break)

**Policy and authority**

- **I1.** Only a valid SLH-DSA-SHA2-128s signature by `vault.pk` can change `vault.session`, `expiry`, pools, budgets or pairs (outside the budget decrement done by `route`), or `vault.nonce`. Code: lib.rs:466-562, 448-452. The only other vault writer is `route`'s budget decrement (lib.rs:692).
- **I2.** Only a root-signed action can move SOL or tokens out of the vault to non-vault accounts. The only exception is the route fee to a treasury-owned account in the input mint (lib.rs:516-560, 666-669, 732-734).
- **I3.** A signed action executes at most once. It must execute against the nonce current at its first `verify`, and before its deadline (lib.rs:388, 448-452, 457).
- **I4.** A signature for vault A, for program P, network N or nonce k cannot be accepted for a different vault, program, network or nonce (lib.rs:360-369).
- **I5.** The signature bytes and action bytes verified are exactly those executed. Uploads are frozen once verification starts (lib.rs:348, 387-396), and the action region is never written after `init_stage` (lib.rs:329).
- **I6.** The verifier accepts only signatures that are valid under FIPS 205 for the stated parameters, context and message (slh.rs:45-130).
- **I7.** Only the upgrade authority can create the config (lib.rs:246-251). Only the current config admin can change it (lib.rs:268). Fees can never exceed 100 bps (lib.rs:225).

**Session limits**

- **I8.** A session key cannot call any instruction other than `route` with effect. No other handler checks for it.
- **I9.** A session key cannot act after `expiry` or after revoke/replace (lib.rs:674-679, 489, 505). Expiry is at most 7 days after the SetSession execution time (lib.rs:473).
- **I10.** Cumulative `amount_in` per input mint cannot exceed the root-signed budget (lib.rs:687-692).
- **I11.** A route's input mint must have a budget. Its (input, final output) must be a signed pair, and `final_out · den ≥ amount_in · num` (lib.rs:694-701, 826).
- **I12.** Only allowlisted DAMM pools, DLMM pairs, or (if allowlisted) Jupiter can be used as venues (lib.rs:680-686).

**Venue containment**

- **I13.** A venue cannot debit t₀ by more than `amount_in` in total, including the fee, nor debit any hop source by more than that hop's amount. Every hop must yield strictly positive output (lib.rs:811-818, 823).
- **I14.** After a route, every route token account is still owned by the vault and has no delegate and no close authority (lib.rs:829-831). Every hop src and dst is still initialized and not frozen (lib.rs:568-570).
- **I15.** No vault-owned token account other than the route's own can be passed to a venue (lib.rs:581-594, 707-723).
- **I16.** Route outputs land only in vault-owned token accounts, because t₀..tₙ must be owned by the vault (lib.rs:656-659).

**Fee and vault state**

- **I17.** The fee is `ceil(amount_in · bps / 10000)` with bps selected per §7.6. Splitting a trade cannot make it round to zero when bps > 0 (lib.rs:729-730).
- **I18.** The vault account always keeps at least its rent-exempt minimum (lib.rs:522-523).

---

## 10. Known limitations, design decisions, out of scope

**Stated in the README**

- A stolen session key can lose up to roughly `budget × (market price − signed floor)` per session (README.md:41). The floor and budget are the only economic bounds.
- Token-2022 transfer-hook mints cannot be used as route inputs (README.md:42). The fee `transfer_checked` passes no extra accounts (lib.rs:733). Venues' handling is outside this program. Root WithdrawToken forwards hook accounts (lib.rs:540-541).

**Design decisions visible in the code**

- `amount_in` is a claimed figure. It is charged in full against the budget (lib.rs:691) and the fee (lib.rs:730), and it is the input to the floor check (lib.rs:699). The measured debit may be smaller (lib.rs:823).
- The floor is in raw base units and uses the gross `amount_in`, before the fee (lib.rs:699). Root signers must account for decimals and fee.
- Venue-internal minimum-out is set to 0 for DAMM and DLMM (lib.rs:745, 772). All slippage protection is the program's post-check.
- Jupiter instruction data is passed through unparsed (lib.rs:808), including Jupiter's own amount, slippage and platform-fee parameters. Containment is only balance-based plus `guard_hop`.
- Allowlisting the Jupiter program id permits any Jupiter route through any underlying AMM (lib.rs:682).
- Token-2022 extensions are not interpreted. That includes permanent delegate, transfer fee, default account state, CPI guard and non-transferable. Only owner, delegate and close-authority tags are checked after routes (lib.rs:573-579).
- Session revocation has no fast path. RevokeSession requires the full staged SLH-DSA flow (lib.rs:501-507), and the session key cannot revoke itself. The only global brake is the config admin's `paused` flag, which affects all vaults (lib.rs:616).
- Compute: CU per verify phase, and route CU for 3 hops with 6 bin arrays each, are not determinable from source. The README claims about 470k CU for full verification (README.md:7).
- No instruction closes a vault or the config.

**Out of scope**

- Correctness of the DAMM v2, DLMM and Jupiter programs.
- The SPL Token and Token-2022 programs.
- The Solana runtime.
- The upgrade-authority multisig program.
- Off-chain clients and SDKs.

### 10.1 Points we would like reviewed

1. **Config admin on mainnet is a single Ed25519 system account**, and it is also the treasury (§0.1). The upgrade authority is a PDA. Please assess the impact of the admin powers (lib.rs:263-277): pause routes, change treasury and fees within the cap, change majors, and replace the admin with an arbitrary key without validation.
2. **Network binding.** `network` is supplied by the caller at `create_vault` and is not compared with the actual cluster (lib.rs:281, 298). Cross-cluster replay protection therefore depends on the network value and the program id differing between clusters.
3. **Permissionless execution of observed signatures.** Anyone with the signature bytes can create their own stage and execute the action (§5.5). We believe the effects are fully fixed by the signed bytes and checked accounts. Please confirm, in particular for WithdrawToken's executor-chosen `mint`, `token program` and forwarded extra accounts (lib.rs:532-541).
4. **Vault signer exposure to venues.** `guard_hop` only recognises SPL Token and Token-2022 accounts with `owner == vault` (lib.rs:586-588). Any other account for which the vault PDA is an authority would receive the vault's signer privilege if listed in hop accounts. This is most relevant for Jupiter, where the account list and data are client-controlled (lib.rs:804-808). Examples are positions in other programs or stake accounts. Please assess whether any such asset type can be held by a vault.
5. **Accounts that already carry delegate or close authority.** A token account whose ownership was transferred to the vault could already carry a close authority or delegate. `route` rejects such accounts afterwards (lib.rs:829-831). Root actions and `guard_hop` do not check for them.
6. **Token-2022 shape heuristic** in `token_account` (lib.rs:194): length >165, ≠355, `d[165]==2`. Please check it, and check `guard_hop`'s looser `data_len ≥ 165 && d[108]≠0` test (lib.rs:586-588), against Token-2022 mint accounts with extensions and other account types.
7. **SetSession capacity.** Because of the 1024-byte action cap (lib.rs:318), the full 8/4/8 lists cannot be encoded (§6). Duplicate pool, budget and pair entries are accepted, and the first match wins (lib.rs:683, 687-688, 694-697).
8. **Per-hop accounting with pre-existing balances.** In intermediate accounts, `spent` uses `saturating_sub`, and pre-existing balances stay in place (lib.rs:811). Please check whether a venue can credit src during a hop to mask an over-pull of value from the same account in a way that still satisfies `spent ≤ amount`.
9. **Fee mint and token program.** `input_mint` and `input_tp` are validated only inside `transfer_checked`, i.e. only when `fee > 0` (lib.rs:201, 732). `t₀.owner == input_tp` is not checked directly. Token-2022 transfer-fee mints make the treasury receive less than `fee` (balance-neutral for the vault).
10. **DAMM and DLMM account wiring.** The program passes client-supplied pool_authority, vaults, reserves, oracle, event_authority and token programs to the venue unchecked, except for the mint-pair keys and the allowlisted pool key (lib.rs:707-720, 746-798). It relies on the venue to validate their relationship to the pool.
11. **Stage edge cases.**
    - `payer == stage` (both signers at `init_stage`, lib.rs:313) makes `close_stage_to` destroy the lamports: the stage's own credit is then zeroed (lib.rs:413-415). This harms only the caller.
    - A created but never-initialised stage is recoverable only by the stage keypair holder (lib.rs:313).
    - `verify` does not check the deadline, so verification work can be spent on an already-expired action (lib.rs:370-411).
12. **Reentrancy.** There is no program-level guard (§7.8). The budget is decremented before the CPIs, and the vault is passed to venues as a signer after its data has been modified in the same instruction (lib.rs:692, 755, 785, 805).
13. **`execute` ignores trailing accounts** for actions 0, 1, 2, 4 and 5 (lib.rs:466-560).
14. **Time source.** Deadlines and session expiry use `Clock::unix_timestamp` (lib.rs:457, 472, 677). The session expiry check is `≥` (lib.rs:677), while the action deadline check is `>` (lib.rs:457).
15. **SLH-DSA implementation conformance.** Please compare `slh.rs` against FIPS 205, in particular:
    - H_msg / MGF1 construction and truncation (slh.rs:49-57);
    - `base_2^b` bit order (slh.rs:73-77);
    - WOTS checksum shift (slh.rs:98-106);
    - ADRS compression and type/keypair clearing for the TREE and FORS_ROOTS types (slh.rs:83, 89, 115, 119);
    - the tree and leaf update between layers (slh.rs:124-125).

---

## 11. Internal testing (not an audit)

The team reports the internal testing below. It is not reproducible from this repository, which contains no tests. **This is not a security audit and gives no assurance comparable to one.**

**Fuzzing on the exact mainnet `.so` in LiteSVM**
- About 400k random attacker transactions.
- 500k session-route cases.
- 195 staged-flow (`init_stage` / `upload` / `verify` / `execute` / `close_stage`) checks.
- 400k fee and arithmetic route cases compared against a reference oracle.

**Malicious mock venue** with 6 behaviours, including over-pull, no output, setting a delegate and re-entry. All 6 were rejected.

**Live swaps:** 5 real swaps on mainnet.
