//! QRAFT PQ Aggregator vault (beta, not independently audited).
//!
//! Each vault is controlled by a post-quantum root key (SLH-DSA-SHA2-128s, NIST FIPS 205).
//! Only a root-key signature, verified on-chain, can move funds out of the vault or change its session.
//! The root key may authorize a short-lived Ed25519 session key that can only swap between the vault's
//! own token accounts, through allowlisted pools, within per-mint budgets, until it expires.
//! Session swaps can route through up to three Meteora DAMM v2 / DLMM pools, or one Jupiter route.
//! A protocol fee is taken on each session swap and sent to the treasury.
#![allow(unexpected_cfgs)]
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    bpf_loader_upgradeable,
    clock::Clock,
    entrypoint,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    msg,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
    sysvar::Sysvar,
};
pub mod slh;

pub const CP_AMM: Pubkey = pubkey!("cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG");
pub const DLMM: Pubkey = pubkey!("LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo");
pub const JUPITER: Pubkey = pubkey!("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4");
pub const TOKEN: Pubkey = pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022: Pubkey = pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
pub const DOMAIN: &[u8] = b"QRAFT_PQ_AGG_V1";
pub const CONTEXT: &[u8] = b"QRAFT_AGG_V1";
const P: &slh::Params = &slh::SHA2_128S;
pub const MAX_FEE_BPS: u16 = 100;
pub const MAX_SESSION_SECONDS: i64 = 7 * 86_400;
const MAX_LIST: usize = 4;
const MAX_POOLS: usize = 8;
const MAX_PAIRS: usize = 8;
const MAX_HOPS: usize = 3;
const MAX_BIN_ARRAYS: usize = 6;
/// Anchor discriminator of `swap` (same name in DAMM v2 and DLMM): exact-in swap.
const SWAP_IX: [u8; 8] = [248, 198, 158, 145, 225, 117, 135, 200];
/// Jupiter v6 exact-in instructions accepted as a single route step: route, shared_accounts_route,
/// route_v2, shared_accounts_route_v2. Exact-out and every other instruction are refused.
const JUP_IXS: [[u8; 8]; 4] = [
    [229, 23, 203, 151, 122, 227, 173, 42],
    [193, 32, 155, 51, 65, 214, 156, 129],
    [187, 100, 250, 204, 49, 196, 175, 20],
    [209, 152, 83, 147, 124, 254, 216, 233],
];

// Config PDA ["config"]: magic 8 | admin 32 | treasury 32 | fee_major u16 | fee_other u16 | paused u8 | n u8 | majors 4*32
pub const CONFIG_BYTES: usize = 8 + 32 + 32 + 2 + 2 + 1 + 1 + MAX_LIST * 32;
const CONFIG_MAGIC: &[u8; 8] = b"QAGCFG01";
// Vault PDA ["vault", pk, network]: magic 8 | pk 32 | network 32 | nonce u64 | bump u8 | session 32 | expiry i64 |
// n_pools u8 | pools 8*32 | n_budgets u8 | budgets 4*(mint 32, remaining u64) |
// n_pairs u8 | pairs 8*(input mint 32, output mint 32, floor_num u64, floor_den u64)
// A route is only allowed for a root-signed (input, final output) pair, with min_out >= amount_in * num / den,
// so a stolen session key cannot dump the budget into a worthless token or a manipulated pool.
// A "pool" entry is a DAMM v2 pool or DLMM pair address, or the Jupiter program id to allow Jupiter routes.
pub const VAULT_BYTES: usize = 8 + 32 + 32 + 8 + 1 + 32 + 8 + 1 + MAX_POOLS * 32 + 1 + MAX_LIST * 40 + 1 + MAX_PAIRS * 80;
const VAULT_MAGIC: &[u8; 8] = b"QAGVLT03";
const V_PK: usize = 8;
const V_NET: usize = 40;
const V_NONCE: usize = 72;
const V_BUMP: usize = 80;
const V_SESSION: usize = 81;
const V_EXPIRY: usize = 113;
const V_NPOOLS: usize = 121;
const V_POOLS: usize = 122;
const V_NBUDGETS: usize = V_POOLS + MAX_POOLS * 32;
const V_BUDGETS: usize = V_NBUDGETS + 1;
const V_NPAIRS: usize = V_BUDGETS + MAX_LIST * 40;
const V_PAIRS: usize = V_NPAIRS + 1;
// Stage (client-created, program-owned): magic 8 | payer 32 | vault 32 | state u8 | nonce u64 | action_len u16 |
// action 1024 | work | signature
pub const ACTION_MAX: usize = 1024;
const STAGE_MAGIC: &[u8; 8] = b"QAGSTG01";
const S_PAYER: usize = 8;
const S_VAULT: usize = 40;
const S_STATE: usize = 72; // 0 open (uploads allowed), 1 verifying, 2 verified
const S_NONCE: usize = 73;
const S_ALEN: usize = 81;
const S_ACTION: usize = 83;
const S_WORK: usize = S_ACTION + ACTION_MAX;
const S_SIG: usize = S_WORK + slh::WORK_BYTES;
pub const STAGE_BYTES: usize = S_SIG + slh::SHA2_128S.sig_bytes;

#[repr(u32)]
pub enum E {
    BadAccount = 1,
    BadData,
    NotAdmin,
    Paused,
    BadSession,
    SessionExpired,
    PoolNotAllowed,
    BudgetExceeded,
    BadTokenAccount,
    StageState,
    StaleNonce,
    BadSignature,
    FeeTooHigh,
    SlippageExceeded,
    InputOverspent,
    Overflow,
    BadRoute,
    VaultAccountExposed,
    TokenAccountTampered,
    ActionExpired,
    PairNotAllowed,
    PriceBelowFloor,
}
impl From<E> for ProgramError {
    fn from(e: E) -> Self {
        ProgramError::Custom(e as u32)
    }
}

entrypoint!(process_instruction);
pub fn process_instruction(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let (tag, rest) = data.split_first().ok_or(E::BadData)?;
    match tag {
        0 => init_config(program, accounts, rest),
        1 => update_config(program, accounts, rest),
        2 => create_vault(program, accounts, rest),
        3 => init_stage(program, accounts, rest),
        4 => upload(program, accounts, rest),
        5 => verify(program, accounts, rest),
        6 => execute(program, accounts, rest),
        7 => close_stage(program, accounts),
        8 => route(program, accounts, rest),
        _ => Err(E::BadData.into()),
    }
}

// ---------- helpers ----------
fn key32(d: &[u8], o: usize) -> Result<Pubkey, ProgramError> {
    Ok(Pubkey::new_from_array(d.get(o..o + 32).ok_or(E::BadData)?.try_into().unwrap()))
}
fn u64_at(d: &[u8], o: usize) -> Result<u64, ProgramError> {
    Ok(u64::from_le_bytes(d.get(o..o + 8).ok_or(E::BadData)?.try_into().unwrap()))
}
fn i64_at(d: &[u8], o: usize) -> Result<i64, ProgramError> {
    Ok(i64::from_le_bytes(d.get(o..o + 8).ok_or(E::BadData)?.try_into().unwrap()))
}
fn create_pda<'a>(payer: &AccountInfo<'a>, target: &AccountInfo<'a>, system: &AccountInfo<'a>, program: &Pubkey, size: usize, seeds: &[&[u8]]) -> ProgramResult {
    if *system.key != system_program::ID || !target.data_is_empty() || *target.owner != system_program::ID {
        return Err(E::BadAccount.into());
    }
    let need = Rent::get()?.minimum_balance(size).saturating_sub(target.lamports());
    if need > 0 {
        invoke(&system_instruction::transfer(payer.key, target.key, need), &[payer.clone(), target.clone(), system.clone()])?;
    }
    invoke_signed(&system_instruction::allocate(target.key, size as u64), &[target.clone(), system.clone()], &[seeds])?;
    invoke_signed(&system_instruction::assign(target.key, program), &[target.clone(), system.clone()], &[seeds])?;
    Ok(())
}
fn load_config(program: &Pubkey, cfg: &AccountInfo) -> Result<Vec<u8>, ProgramError> {
    let (expected, _) = Pubkey::find_program_address(&[b"config"], program);
    if *cfg.key != expected || cfg.owner != program {
        return Err(E::BadAccount.into());
    }
    let d = cfg.try_borrow_data()?;
    if d.len() != CONFIG_BYTES || &d[..8] != CONFIG_MAGIC {
        return Err(E::BadAccount.into());
    }
    Ok(d.to_vec())
}
fn check_vault(program: &Pubkey, vault: &AccountInfo) -> ProgramResult {
    if vault.owner != program {
        return Err(E::BadAccount.into());
    }
    let d = vault.try_borrow_data()?;
    if d.len() != VAULT_BYTES || &d[..8] != VAULT_MAGIC {
        return Err(E::BadAccount.into());
    }
    let expected = Pubkey::create_program_address(&[b"vault", &d[V_PK..V_PK + 32], &d[V_NET..V_NET + 32], &[d[V_BUMP]]], program)?;
    if expected != *vault.key {
        return Err(E::BadAccount.into());
    }
    Ok(())
}
/// Parses an SPL Token / Token-2022 account: (mint, owner, amount).
fn token_account(a: &AccountInfo) -> Result<(Pubkey, Pubkey, u64), ProgramError> {
    if *a.owner != TOKEN && *a.owner != TOKEN_2022 {
        return Err(E::BadTokenAccount.into());
    }
    let d = a.try_borrow_data()?;
    // SPL Token accounts are exactly 165 bytes; Token-2022 accounts with extensions carry AccountType = 2 at byte 165.
    // 355 bytes is a multisig account, which Token-2022 never uses for padded token accounts.
    let shape_ok = d.len() == 165 || (*a.owner == TOKEN_2022 && d.len() > 165 && d.len() != 355 && d[165] == 2);
    if !shape_ok || d[108] != 1 {
        return Err(E::BadTokenAccount.into()); // must be initialized (state = 1), not frozen
    }
    Ok((key32(&d, 0)?, key32(&d, 32)?, u64_at(&d, 64)?))
}
fn transfer_checked<'a>(token_program: &AccountInfo<'a>, from: &AccountInfo<'a>, mint: &AccountInfo<'a>, to: &AccountInfo<'a>, authority: &AccountInfo<'a>, amount: u64, seeds: &[&[u8]], extra: &[AccountInfo<'a>]) -> ProgramResult {
    if *token_program.key != TOKEN && *token_program.key != TOKEN_2022 || mint.owner != token_program.key {
        return Err(E::BadAccount.into());
    }
    let decimals = *mint.try_borrow_data()?.get(44).ok_or(E::BadAccount)?;
    let mut data = vec![12u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    // Extra accounts (Token-2022 transfer hook program and its accounts) are forwarded without signer privilege.
    let mut metas = vec![AccountMeta::new(*from.key, false), AccountMeta::new_readonly(*mint.key, false), AccountMeta::new(*to.key, false), AccountMeta::new_readonly(*authority.key, true)];
    let mut infos = vec![from.clone(), mint.clone(), to.clone(), authority.clone(), token_program.clone()];
    for x in extra {
        metas.push(AccountMeta { pubkey: *x.key, is_signer: false, is_writable: x.is_writable });
        infos.push(x.clone());
    }
    invoke_signed(&Instruction { program_id: *token_program.key, accounts: metas, data }, &infos, &[seeds])
}

// ---------- config ----------
fn write_config_fields(d: &mut [u8], f: &[u8]) -> ProgramResult {
    // f: treasury 32 | fee_major u16 | fee_other u16 | paused u8 | n u8 | majors n*32
    if f.len() < 38 {
        return Err(E::BadData.into());
    }
    let (fm, fo, n) = (u16::from_le_bytes([f[32], f[33]]), u16::from_le_bytes([f[34], f[35]]), f[37] as usize);
    if fm > MAX_FEE_BPS || fo > MAX_FEE_BPS {
        return Err(E::FeeTooHigh.into());
    }
    if n > MAX_LIST || f.len() != 38 + n * 32 {
        return Err(E::BadData.into());
    }
    d[40..72].copy_from_slice(&f[..32]);
    d[72..76].copy_from_slice(&f[32..36]);
    d[76] = f[36];
    d[77] = n as u8;
    d[78..].fill(0);
    d[78..78 + n * 32].copy_from_slice(&f[38..]);
    Ok(())
}
fn init_config(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let it = &mut accounts.iter();
    // accounts: admin (s, w), config (w), system program, this program's ProgramData. Only the upgrade authority may init.
    let (admin, cfg, system, pdata) = (next_account_info(it)?, next_account_info(it)?, next_account_info(it)?, next_account_info(it)?);
    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let (pdata_key, _) = Pubkey::find_program_address(&[program.as_ref()], &bpf_loader_upgradeable::ID);
    {
        let pd = pdata.try_borrow_data()?;
        if *pdata.key != pdata_key || *pdata.owner != bpf_loader_upgradeable::ID || pd.len() < 45 || pd[12] != 1 || pd[13..45] != admin.key.to_bytes() {
            return Err(E::NotAdmin.into());
        }
    }
    let (expected, bump) = Pubkey::find_program_address(&[b"config"], program);
    if *cfg.key != expected {
        return Err(E::BadAccount.into());
    }
    create_pda(admin, cfg, system, program, CONFIG_BYTES, &[b"config", &[bump]])?;
    let mut d = cfg.try_borrow_mut_data()?;
    d[..8].copy_from_slice(CONFIG_MAGIC);
    d[8..40].copy_from_slice(admin.key.as_ref());
    write_config_fields(&mut d, data)
}
fn update_config(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    // data: new_admin 32 | config fields. The admin is meant to become the PQ governance authority PDA.
    let it = &mut accounts.iter();
    let (admin, cfg) = (next_account_info(it)?, next_account_info(it)?);
    let c = load_config(program, cfg)?;
    if !admin.is_signer || key32(&c, 8)? != *admin.key {
        return Err(E::NotAdmin.into());
    }
    if data.len() < 32 {
        return Err(E::BadData.into());
    }
    let mut d = cfg.try_borrow_mut_data()?;
    d[8..40].copy_from_slice(&data[..32]);
    write_config_fields(&mut d, &data[32..])
}

// ---------- vault ----------
fn create_vault(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    // data: SLH-DSA public key 32 | network (genesis hash) 32
    let it = &mut accounts.iter();
    let (payer, vault, system) = (next_account_info(it)?, next_account_info(it)?, next_account_info(it)?);
    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if data.len() != 64 {
        return Err(E::BadData.into());
    }
    let (expected, bump) = Pubkey::find_program_address(&[b"vault", &data[..32], &data[32..]], program);
    if *vault.key != expected {
        return Err(E::BadAccount.into());
    }
    create_pda(payer, vault, system, program, VAULT_BYTES, &[b"vault", &data[..32], &data[32..], &[bump]])?;
    let mut d = vault.try_borrow_mut_data()?;
    d[..8].copy_from_slice(VAULT_MAGIC);
    d[V_PK..V_PK + 32].copy_from_slice(&data[..32]);
    d[V_NET..V_NET + 32].copy_from_slice(&data[32..]);
    d[V_BUMP] = bump;
    Ok(())
}

// ---------- root-key actions (SLH-DSA staged verification) ----------
fn stage_of<'a>(program: &Pubkey, stage: &'a AccountInfo) -> ProgramResult {
    if stage.owner != program || stage.data_len() != STAGE_BYTES || !stage.is_writable {
        return Err(E::BadAccount.into());
    }
    Ok(())
}
fn init_stage(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let it = &mut accounts.iter();
    let (payer, stage, vault) = (next_account_info(it)?, next_account_info(it)?, next_account_info(it)?);
    if !payer.is_signer || !stage.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    stage_of(program, stage)?;
    check_vault(program, vault)?;
    if data.is_empty() || data.len() > ACTION_MAX {
        return Err(E::BadData.into());
    }
    let mut d = stage.try_borrow_mut_data()?;
    if d[..8] != [0u8; 8] {
        return Err(E::StageState.into());
    }
    d[..8].copy_from_slice(STAGE_MAGIC);
    d[S_PAYER..S_PAYER + 32].copy_from_slice(payer.key.as_ref());
    d[S_VAULT..S_VAULT + 32].copy_from_slice(vault.key.as_ref());
    d[S_ALEN..S_ALEN + 2].copy_from_slice(&(data.len() as u16).to_le_bytes());
    d[S_ACTION..S_ACTION + data.len()].copy_from_slice(data);
    Ok(())
}
fn open_stage(program: &Pubkey, stage: &AccountInfo) -> ProgramResult {
    stage_of(program, stage)?;
    if &stage.try_borrow_data()?[..8] != STAGE_MAGIC {
        return Err(E::StageState.into());
    }
    Ok(())
}
fn upload(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    // data: offset u32 | bytes. Only the stage payer may write, and only before verification starts.
    let it = &mut accounts.iter();
    let (payer, stage) = (next_account_info(it)?, next_account_info(it)?);
    open_stage(program, stage)?;
    let mut d = stage.try_borrow_mut_data()?;
    if !payer.is_signer || key32(&d, S_PAYER)? != *payer.key {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if d[S_STATE] != 0 || data.len() < 4 {
        return Err(E::StageState.into());
    }
    let off = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    let end = off.checked_add(data.len() - 4).ok_or(E::Overflow)?;
    if end > P.sig_bytes {
        return Err(E::BadData.into());
    }
    d[S_SIG + off..S_SIG + end].copy_from_slice(&data[4..]);
    Ok(())
}
/// Signed message: DOMAIN | program | vault | network | nonce (LE) | action.
fn message(program: &Pubkey, vault: &Pubkey, v: &[u8], nonce: u64, action: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 104 + action.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(program.as_ref());
    m.extend_from_slice(vault.as_ref());
    m.extend_from_slice(&v[V_NET..V_NET + 32]);
    m.extend_from_slice(&nonce.to_le_bytes());
    m.extend_from_slice(action);
    m
}
fn verify(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    // data: max phases to run. The first call binds the vault's current nonce and freezes uploads.
    // accounts: stage (w), vault, stage payer (s). Only the payer may verify, so nobody can freeze a half-uploaded stage.
    let it = &mut accounts.iter();
    let (stage, vault, payer) = (next_account_info(it)?, next_account_info(it)?, next_account_info(it)?);
    open_stage(program, stage)?;
    check_vault(program, vault)?;
    let v = vault.try_borrow_data()?;
    let mut d = stage.try_borrow_mut_data()?;
    if !payer.is_signer || key32(&d, S_PAYER)? != *payer.key {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if key32(&d, S_VAULT)? != *vault.key || d[S_STATE] == 2 {
        return Err(E::StageState.into());
    }
    let pk: [u8; 32] = v[V_PK..V_PK + 32].try_into().unwrap();
    let sig = d[S_SIG..S_SIG + P.sig_bytes].to_vec();
    if d[S_STATE] == 0 {
        let nonce = u64_at(&v, V_NONCE)?;
        let alen = u16::from_le_bytes([d[S_ALEN], d[S_ALEN + 1]]) as usize;
        let m = message(program, vault.key, &v, nonce, &d[S_ACTION..S_ACTION + alen]);
        slh::start(P, &mut d[S_WORK..S_SIG], &pk, &sig, CONTEXT, &m).map_err(|e| {
            msg!(e);
            ProgramError::from(E::BadSignature)
        })?;
        d[S_NONCE..S_NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        d[S_STATE] = 1;
    }
    let count = *data.first().unwrap_or(&(P.phases() as u8));
    for _ in 0..count {
        let done = slh::step(P, &mut d[S_WORK..S_SIG], &pk, &sig).map_err(|e| {
            msg!(e);
            ProgramError::from(E::BadSignature)
        })?;
        if done {
            d[S_STATE] = 2;
            msg!("SLH-DSA-SHA2-128s signature verified");
            break;
        }
    }
    Ok(())
}
fn close_stage_to(stage: &AccountInfo, payer: &AccountInfo) -> ProgramResult {
    let lamports = stage.lamports();
    **payer.try_borrow_mut_lamports()? = payer.lamports().checked_add(lamports).ok_or(E::Overflow)?;
    **stage.try_borrow_mut_lamports()? = 0;
    stage.try_borrow_mut_data()?.fill(0);
    stage.assign(&system_program::ID);
    stage.resize(0)?;
    Ok(())
}
fn close_stage(program: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let it = &mut accounts.iter();
    let (payer, stage) = (next_account_info(it)?, next_account_info(it)?);
    stage_of(program, stage)?;
    {
        let d = stage.try_borrow_data()?;
        if !payer.is_signer || !payer.is_writable || key32(&d, S_PAYER)? != *payer.key {
            return Err(ProgramError::MissingRequiredSignature);
        }
    }
    close_stage_to(stage, payer)
}
fn execute(program: &Pubkey, accounts: &[AccountInfo], _data: &[u8]) -> ProgramResult {
    // accounts: stage (w), vault (w), stage payer (s, w; receives the stage rent), then action accounts.
    let it = &mut accounts.iter();
    let (stage, vault, payer) = (next_account_info(it)?, next_account_info(it)?, next_account_info(it)?);
    open_stage(program, stage)?;
    check_vault(program, vault)?;
    let action = {
        let d = stage.try_borrow_data()?;
        let mut v = vault.try_borrow_mut_data()?;
        if !payer.is_signer {
            return Err(ProgramError::MissingRequiredSignature);
        }
        if d[S_STATE] != 2 || key32(&d, S_VAULT)? != *vault.key || key32(&d, S_PAYER)? != *payer.key {
            return Err(E::StageState.into());
        }
        let nonce = u64_at(&v, V_NONCE)?;
        if u64_at(&d, S_NONCE)? != nonce {
            return Err(E::StaleNonce.into());
        }
        v[V_NONCE..V_NONCE + 8].copy_from_slice(&(nonce + 1).to_le_bytes());
        let alen = u16::from_le_bytes([d[S_ALEN], d[S_ALEN + 1]]) as usize;
        d[S_ACTION..S_ACTION + alen].to_vec()
    };
    // Every signed action starts with a deadline (unix seconds); an abandoned signature cannot be replayed later.
    if Clock::get()?.unix_timestamp > i64_at(&action, 0)? {
        return Err(E::ActionExpired.into());
    }
    let action = action.get(8..).filter(|a| !a.is_empty()).ok_or(E::BadData)?.to_vec();
    let (pk, net, bump) = {
        let v = vault.try_borrow_data()?;
        (v[V_PK..V_PK + 32].to_vec(), v[V_NET..V_NET + 32].to_vec(), v[V_BUMP])
    };
    let seeds: &[&[u8]] = &[b"vault", &pk, &net, &[bump]];
    match action[0] {
        // 0 SetSession: key 32 | expiry i64 | n_pools u8 | pools | n_budgets u8 | (mint 32, amount u64)* |
        //   n_pairs u8 | (input mint 32, output mint 32, floor_num u64, floor_den u64)*
        0 => {
            let a = &action[1..];
            let expiry = i64_at(a, 32)?;
            let now = Clock::get()?.unix_timestamp;
            if expiry <= now || expiry - now > MAX_SESSION_SECONDS {
                return Err(E::BadSession.into());
            }
            let np = *a.get(40).ok_or(E::BadData)? as usize;
            let nb_at = 41 + np * 32;
            let nb = *a.get(nb_at).ok_or(E::BadData)? as usize;
            let npr_at = nb_at + 1 + nb * 40;
            let npr = *a.get(npr_at).ok_or(E::BadData)? as usize;
            if np > MAX_POOLS || nb > MAX_LIST || npr > MAX_PAIRS || a.len() != npr_at + 1 + npr * 80 {
                return Err(E::BadData.into());
            }
            // Every pair needs a real floor: numerator and denominator both non-zero.
            if (0..npr).any(|i| u64_at(a, npr_at + 1 + i * 80 + 64).map_or(true, |num| num == 0) || u64_at(a, npr_at + 1 + i * 80 + 72).map_or(true, |den| den == 0)) {
                return Err(E::BadData.into());
            }
            let mut v = vault.try_borrow_mut_data()?;
            v[V_SESSION..].fill(0);
            v[V_SESSION..V_SESSION + 32].copy_from_slice(&a[..32]);
            v[V_EXPIRY..V_EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
            v[V_NPOOLS] = np as u8;
            v[V_POOLS..V_POOLS + np * 32].copy_from_slice(&a[41..nb_at]);
            v[V_NBUDGETS] = nb as u8;
            v[V_BUDGETS..V_BUDGETS + nb * 40].copy_from_slice(&a[nb_at + 1..npr_at]);
            v[V_NPAIRS] = npr as u8;
            v[V_PAIRS..V_PAIRS + npr * 80].copy_from_slice(&a[npr_at + 1..]);
            msg!("session set");
        }
        // 1 RevokeSession
        1 => {
            if action.len() != 1 {
                return Err(E::BadData.into());
            }
            vault.try_borrow_mut_data()?[V_SESSION..].fill(0);
            msg!("session revoked");
        }
        // 5 BumpNonce: does nothing except consume the nonce, cancelling any other signature made for it.
        5 => {
            if action.len() != 1 {
                return Err(E::BadData.into());
            }
            msg!("nonce bumped");
        }
        // 2 WithdrawSol: to 32 | lamports u64. accounts: to (w)
        2 => {
            let to = next_account_info(it)?;
            if action.len() != 41 || key32(&action, 1)? != *to.key {
                return Err(E::BadData.into());
            }
            let amount = u64_at(&action, 33)?;
            let keep = Rent::get()?.minimum_balance(VAULT_BYTES);
            if vault.lamports().saturating_sub(keep) < amount {
                return Err(ProgramError::InsufficientFunds);
            }
            **vault.try_borrow_mut_lamports()? -= amount;
            **to.try_borrow_mut_lamports()? = to.lamports().checked_add(amount).ok_or(E::Overflow)?;
        }
        // 3 WithdrawToken: source 32 | destination 32 | amount u64. accounts: source (w), mint, destination (w), token program,
        //   then any Token-2022 transfer-hook accounts
        3 => {
            let (src, mint, dst, tp) = (next_account_info(it)?, next_account_info(it)?, next_account_info(it)?, next_account_info(it)?);
            if action.len() != 73 || key32(&action, 1)? != *src.key || key32(&action, 33)? != *dst.key {
                return Err(E::BadData.into());
            }
            let (m, owner, _) = token_account(src)?;
            if owner != *vault.key || m != *mint.key || src.owner != tp.key {
                return Err(E::BadTokenAccount.into());
            }
            let extra: Vec<AccountInfo> = it.cloned().collect();
            transfer_checked(tp, src, mint, dst, vault, u64_at(&action, 65)?, seeds, &extra)?;
        }
        // 4 CloseTokenAccount: account 32 | destination 32. accounts: account (w), destination (w), token program.
        // Returns the rent (and, for wrapped SOL, the SOL) to the destination. The balance must be zero unless native.
        4 => {
            let (acc, dst, tp) = (next_account_info(it)?, next_account_info(it)?, next_account_info(it)?);
            if action.len() != 65 || key32(&action, 1)? != *acc.key || key32(&action, 33)? != *dst.key {
                return Err(E::BadData.into());
            }
            let (_, owner, _) = token_account(acc)?;
            if owner != *vault.key || acc.owner != tp.key {
                return Err(E::BadTokenAccount.into());
            }
            let ix = Instruction {
                program_id: *tp.key,
                accounts: vec![AccountMeta::new(*acc.key, false), AccountMeta::new(*dst.key, false), AccountMeta::new_readonly(*vault.key, true)],
                data: vec![9],
            };
            invoke_signed(&ix, &[acc.clone(), dst.clone(), vault.clone(), tp.clone()], &[seeds])?;
        }
        _ => return Err(E::BadData.into()),
    }
    // The stage is closed last, after any CPI, so the payer may also be the action's destination account.
    close_stage_to(stage, payer)
}

// ---------- session route: up to 3 swaps between the vault's own token accounts ----------
fn bal(a: &AccountInfo) -> Result<u64, ProgramError> {
    Ok(token_account(a)?.2)
}
/// After any route, every vault token account touched must still belong to the vault with no delegate and no
/// close authority, so a pool program can never leave an allowance behind.
fn untampered(a: &AccountInfo, vault: &Pubkey) -> ProgramResult {
    let d = a.try_borrow_data()?;
    if key32(&d, 32)? != *vault || d[72..76] != [0; 4] || d[129..133] != [0; 4] {
        return Err(E::TokenAccountTampered.into());
    }
    Ok(())
}
/// Refuses any account in a hop that is a token account controlled by the vault, except the two allowed ones.
fn guard_hop(accs: &[AccountInfo], vault: &Pubkey, allowed: &[&Pubkey]) -> ProgramResult {
    for a in accs {
        if a.key == vault {
            continue;
        }
        if (*a.owner == TOKEN || *a.owner == TOKEN_2022) && a.data_len() >= 165 && !allowed.contains(&a.key) {
            let d = a.try_borrow_data()?;
            if d[108] != 0 && d[32..64] == vault.to_bytes() {
                return Err(E::VaultAccountExposed.into());
            }
        }
    }
    Ok(())
}
fn pair_matches(a: &Pubkey, b: &Pubkey, x: &Pubkey, y: &Pubkey) -> bool {
    a == x && b == y || a == y && b == x
}
fn route<'a>(program: &Pubkey, accounts: &[AccountInfo<'a>], data: &[u8]) -> ProgramResult {
    // accounts: session (s), vault (w), config, treasury fee token (w), input mint, input token program,
    // then the route's vault token accounts t0 (input) .. tn (output), then each hop's accounts.
    // data: amount_in u64 | minimum_out u64 | n_hops u8 | per hop: kind u8 | n_accounts u8 [| kind 2: len u16 | data]
    //   kind 0 DAMM v2 (10): pool_authority, pool, vault_a, vault_b, mint_a, mint_b, program_a, program_b, event_authority, cp-amm
    //   kind 1 DLMM (11 + bin arrays): lb_pair, bitmap_extension|DLMM, reserve_x, reserve_y, mint_x, mint_y, oracle,
    //          program_x, program_y, event_authority, DLMM, bin arrays...
    //   kind 2 Jupiter (single-step routes only): Jupiter program, then the instruction's accounts in order.
    if data.len() < 17 {
        return Err(E::BadData.into());
    }
    let (amount_in, min_out, n) = (u64_at(data, 0)?, u64_at(data, 8)?, data[16] as usize);
    if amount_in == 0 || n == 0 || n > MAX_HOPS || accounts.len() < 6 + n + 1 {
        return Err(E::BadData.into());
    }
    let (session, vault, cfg, fee_to, input_mint, input_tp) = (&accounts[0], &accounts[1], &accounts[2], &accounts[3], &accounts[4], &accounts[5]);
    let t = &accounts[6..7 + n];
    let c = load_config(program, cfg)?;
    if c[76] != 0 {
        return Err(E::Paused.into());
    }
    check_vault(program, vault)?;

    // Parse hops.
    struct Hop<'x, 'y> { kind: u8, accs: &'x [AccountInfo<'y>], data: &'x [u8] }
    let mut hops: Vec<Hop<'_, 'a>> = Vec::with_capacity(n);
    let (mut p, mut a) = (17usize, 7 + n);
    for _ in 0..n {
        let kind = *data.get(p).ok_or(E::BadData)?;
        let na = *data.get(p + 1).ok_or(E::BadData)? as usize;
        p += 2;
        let accs = accounts.get(a..a + na).ok_or(E::BadData)?;
        a += na;
        let hd: &[u8] = if kind == 2 {
            let len = u16::from_le_bytes([*data.get(p).ok_or(E::BadData)?, *data.get(p + 1).ok_or(E::BadData)?]) as usize;
            let d = data.get(p + 2..p + 2 + len).ok_or(E::BadData)?;
            p += 2 + len;
            d
        } else {
            &[]
        };
        let ok = match kind {
            0 => na == 10 && *accs[9].key == CP_AMM,
            1 => (12..=11 + MAX_BIN_ARRAYS).contains(&na) && *accs[10].key == DLMM,
            2 => n == 1 && na >= 1 && *accs[0].key == JUPITER && hd.len() >= 8 && JUP_IXS.iter().any(|x| hd[..8] == *x),
            _ => false,
        };
        if !ok {
            return Err(E::BadRoute.into());
        }
        hops.push(Hop { kind, accs, data: hd });
    }
    if p != data.len() || a != accounts.len() {
        return Err(E::BadData.into());
    }

    // Route token accounts: all owned by the vault, all mints distinct, first one matches the budgeted input mint.
    let mut mints = Vec::with_capacity(n + 1);
    for acc in t {
        let (m, owner, _) = token_account(acc)?;
        if owner != *vault.key || !acc.is_writable || mints.contains(&m) {
            return Err(E::BadTokenAccount.into());
        }
        mints.push(m);
    }
    if mints[0] != *input_mint.key {
        return Err(E::BadTokenAccount.into());
    }
    let (fee_mint, fee_owner, _) = token_account(fee_to)?;
    if fee_owner != key32(&c, 40)? || fee_mint != mints[0] {
        return Err(E::BadTokenAccount.into());
    }

    // Session rules: signer, expiry, venue allowlist, budget on the input mint.
    let (pk, net, bump) = {
        let mut v = vault.try_borrow_mut_data()?;
        if !session.is_signer || key32(&v, V_SESSION)? != *session.key || *session.key == Pubkey::default() {
            return Err(E::BadSession.into());
        }
        if Clock::get()?.unix_timestamp >= i64_at(&v, V_EXPIRY)? {
            return Err(E::SessionExpired.into());
        }
        let np = v[V_NPOOLS] as usize;
        for h in &hops {
            let venue = if h.kind == 2 { JUPITER } else { *h.accs[if h.kind == 0 { 1 } else { 0 }].key };
            if !(0..np).any(|i| v[V_POOLS + i * 32..V_POOLS + i * 32 + 32] == venue.to_bytes()) {
                return Err(E::PoolNotAllowed.into());
            }
        }
        let slot = (0..v[V_NBUDGETS] as usize)
            .find(|i| v[V_BUDGETS + i * 40..V_BUDGETS + i * 40 + 32] == mints[0].to_bytes())
            .ok_or(E::BudgetExceeded)?;
        let at = V_BUDGETS + slot * 40 + 32;
        let left = u64_at(&v, at)?.checked_sub(amount_in).ok_or(E::BudgetExceeded)?;
        v[at..at + 8].copy_from_slice(&left.to_le_bytes());
        // Root-signed price floor for this (input, final output) pair.
        let pair = (0..v[V_NPAIRS] as usize)
            .map(|i| V_PAIRS + i * 80)
            .find(|&o| v[o..o + 32] == mints[0].to_bytes() && v[o + 32..o + 64] == mints[n].to_bytes())
            .ok_or(E::PairNotAllowed)?;
        let (num, den) = (u64_at(&v, pair + 64)? as u128, u64_at(&v, pair + 72)? as u128);
        if (min_out as u128) * den < (amount_in as u128) * num {
            return Err(E::PriceBelowFloor.into());
        }
        (v[V_PK..V_PK + 32].to_vec(), v[V_NET..V_NET + 32].to_vec(), v[V_BUMP])
    };
    let seeds: &[&[u8]] = &[b"vault", &pk, &net, &[bump]];

    // Pair checks and exposure guard, before any funds move.
    for (i, h) in hops.iter().enumerate() {
        match h.kind {
            0 => {
                if !pair_matches(h.accs[4].key, h.accs[5].key, &mints[i], &mints[i + 1]) {
                    return Err(E::BadRoute.into());
                }
                guard_hop(h.accs, vault.key, &[])?;
            }
            1 => {
                if !pair_matches(h.accs[4].key, h.accs[5].key, &mints[i], &mints[i + 1]) {
                    return Err(E::BadRoute.into());
                }
                guard_hop(h.accs, vault.key, &[])?;
            }
            _ => guard_hop(h.accs, vault.key, &[t[0].key, t[1].key])?,
        }
    }

    // Protocol fee on the input: major pairs (input and final output both in the config list) pay fee_major.
    let nm = c[77] as usize;
    let major = |m: &Pubkey| (0..nm).any(|i| c[78 + i * 32..110 + i * 32] == m.to_bytes());
    let bps = if major(&mints[0]) && major(&mints[n]) { u16::from_le_bytes([c[72], c[73]]) } else { u16::from_le_bytes([c[74], c[75]]) };
    // Rounded up, so splitting a trade into dust cannot avoid the fee.
    let fee = ((amount_in as u128 * bps as u128 + 9_999) / 10_000) as u64;
    let in_start = bal(&t[0])?;
    if fee > 0 {
        transfer_checked(input_tp, &t[0], input_mint, fee_to, vault, fee, seeds, &[])?;
    }

    let mut amount = amount_in - fee;
    for (i, h) in hops.iter().enumerate() {
        let (src, dst) = (&t[i], &t[i + 1]);
        let (src_before, dst_before) = (bal(src)?, bal(dst)?);
        match h.kind {
            0 => {
                let d = &h.accs;
                let mut ixd = SWAP_IX.to_vec();
                ixd.extend_from_slice(&amount.to_le_bytes());
                ixd.extend_from_slice(&0u64.to_le_bytes()); // slippage is enforced below, on the whole route
                let metas = vec![
                    AccountMeta::new_readonly(*d[0].key, false),
                    AccountMeta::new(*d[1].key, false),
                    AccountMeta::new(*src.key, false),
                    AccountMeta::new(*dst.key, false),
                    AccountMeta::new(*d[2].key, false),
                    AccountMeta::new(*d[3].key, false),
                    AccountMeta::new_readonly(*d[4].key, false),
                    AccountMeta::new_readonly(*d[5].key, false),
                    AccountMeta::new_readonly(*vault.key, true),
                    AccountMeta::new_readonly(*d[6].key, false),
                    AccountMeta::new_readonly(*d[7].key, false),
                    AccountMeta::new_readonly(CP_AMM, false), // no referral account
                    AccountMeta::new_readonly(*d[8].key, false),
                    AccountMeta::new_readonly(CP_AMM, false),
                ];
                let infos = [
                    d[0].clone(), d[1].clone(), src.clone(), dst.clone(), d[2].clone(), d[3].clone(), d[4].clone(), d[5].clone(),
                    vault.clone(), d[6].clone(), d[7].clone(), d[9].clone(), d[8].clone(),
                ];
                invoke_signed(&Instruction { program_id: CP_AMM, accounts: metas, data: ixd }, &infos, &[seeds])?;
            }
            1 => {
                let d = &h.accs;
                let mut ixd = SWAP_IX.to_vec();
                ixd.extend_from_slice(&amount.to_le_bytes());
                ixd.extend_from_slice(&0u64.to_le_bytes());
                let ext = if *d[1].key == DLMM { AccountMeta::new_readonly(DLMM, false) } else { AccountMeta::new(*d[1].key, false) };
                let mut metas = vec![
                    AccountMeta::new(*d[0].key, false),
                    ext,
                    AccountMeta::new(*d[2].key, false),
                    AccountMeta::new(*d[3].key, false),
                    AccountMeta::new(*src.key, false),
                    AccountMeta::new(*dst.key, false),
                    AccountMeta::new_readonly(*d[4].key, false),
                    AccountMeta::new_readonly(*d[5].key, false),
                    AccountMeta::new(*d[6].key, false),
                    AccountMeta::new_readonly(DLMM, false), // no host fee account
                    AccountMeta::new_readonly(*vault.key, true),
                    AccountMeta::new_readonly(*d[7].key, false),
                    AccountMeta::new_readonly(*d[8].key, false),
                    AccountMeta::new_readonly(*d[9].key, false),
                    AccountMeta::new_readonly(DLMM, false),
                ];
                let mut infos = vec![
                    d[0].clone(), d[1].clone(), d[2].clone(), d[3].clone(), src.clone(), dst.clone(), d[4].clone(), d[5].clone(),
                    d[6].clone(), vault.clone(), d[7].clone(), d[8].clone(), d[9].clone(), d[10].clone(),
                ];
                for b in &d[11..] {
                    metas.push(AccountMeta::new(*b.key, false));
                    infos.push(b.clone());
                }
                invoke_signed(&Instruction { program_id: DLMM, accounts: metas, data: ixd }, &infos, &[seeds])?;
            }
            _ => {
                // The instruction comes from the client (e.g. Jupiter's API). Only the vault may sign; its exposed token
                // accounts are limited to this route's input and output by guard_hop; balances are checked below.
                let accs = &h.accs[1..];
                let metas = accs.iter().map(|x| AccountMeta { pubkey: *x.key, is_signer: x.key == vault.key, is_writable: x.is_writable }).collect();
                let mut infos: Vec<AccountInfo> = accs.to_vec();
                infos.push(h.accs[0].clone());
                invoke_signed(&Instruction { program_id: JUPITER, accounts: metas, data: h.data.to_vec() }, &infos, &[seeds])?;
            }
        }
        let spent = src_before.saturating_sub(bal(src)?);
        if spent > amount {
            return Err(E::InputOverspent.into());
        }
        let got = bal(dst)?.checked_sub(dst_before).ok_or(E::SlippageExceeded)?;
        if got == 0 {
            return Err(E::SlippageExceeded.into());
        }
        amount = got;
    }

    // Post-conditions on the whole route, independent of the pool programs.
    if in_start.saturating_sub(bal(&t[0])?) > amount_in {
        return Err(E::InputOverspent.into());
    }
    if amount < min_out {
        return Err(E::SlippageExceeded.into());
    }
    for acc in t {
        untampered(acc, vault.key)?;
    }
    msg!("route hops {} in {} fee {} out {}", n, amount_in, fee, amount);
    Ok(())
}
