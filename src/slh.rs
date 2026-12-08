//! Incremental FIPS 205 SLH-DSA verifier, SHA2 128-bit parameter sets ("f" and "s").
//! SHA256 is delegated to Solana's syscall on SBF. No secret material is handled.
//! Each phase computes one FORS tree or one XMSS layer, so work per transaction is bounded.
use solana_program::hash::hashv;

const N: usize = 16;

/// FIPS 205 table 2 parameters (n = 16, w = 16, len = 35 for both).
pub struct Params { pub k: usize, pub a: usize, pub d: usize, pub hp: usize, pub sig_bytes: usize, md_bytes: usize, tree_bytes: usize, leaf_bytes: usize }
pub const SHA2_128F: Params = Params { k: 33, a: 6, d: 22, hp: 3, sig_bytes: 17088, md_bytes: 25, tree_bytes: 8, leaf_bytes: 1 };
pub const SHA2_128S: Params = Params { k: 14, a: 12, d: 7, hp: 9, sig_bytes: 7856, md_bytes: 21, tree_bytes: 7, leaf_bytes: 2 };
impl Params {
    pub const fn phases(&self) -> usize { self.k + self.d }
    const fn fors_bytes(&self) -> usize { self.k * (self.a + 1) * N }
    const fn layer_bytes(&self) -> usize { (35 + self.hp) * N }
}

/// Work layout: phase (1), md (25), tree (8 LE), leaf (4 LE), current root (16), FORS roots (k*16).
pub const WORK_BYTES: usize = 54 + 33 * N;

fn t_hash(seed: &[u8], address: &[u8; 22], data: &[u8]) -> [u8; N] {
    // FIPS 205 section 11.2.1: PK.seed is padded to a full SHA256 block.
    hashv(&[seed, &[0u8; 48], address, data]).to_bytes()[..N].try_into().unwrap()
}
fn address(layer: u8, tree: u64, kind: u8, keypair: u32, height: u32, index: u32) -> [u8; 22] {
    let mut a = [0; 22];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = kind;
    a[10..14].copy_from_slice(&keypair.to_be_bytes());
    a[14..18].copy_from_slice(&height.to_be_bytes());
    a[18..22].copy_from_slice(&index.to_be_bytes());
    a
}
fn node(bytes: &[u8], offset: usize) -> [u8; N] { bytes[offset..offset + N].try_into().unwrap() }
fn parent(seed: &[u8], addr: &[u8; 22], left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    let mut both = [0; 32];
    both[..16].copy_from_slice(left);
    both[16..].copy_from_slice(right);
    t_hash(seed, addr, &both)
}
fn be(bytes: &[u8]) -> u64 { bytes.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64) }

/// Hashes the message (pure SLH-DSA with context) and initialises the work buffer.
pub fn start(p: &Params, work: &mut [u8], pk: &[u8; 32], sig: &[u8], context: &[u8], message: &[u8]) -> Result<(), &'static str> {
    if work.len() != WORK_BYTES || sig.len() != p.sig_bytes || context.len() > 255 { return Err("Invalid verifier buffer"); }
    work.fill(0);
    let ctx_prefix = [0, context.len() as u8];
    let digest = hashv(&[&sig[..N], pk, &ctx_prefix, context, message]).to_bytes();
    let mut m = [0u8; 64];
    m[..32].copy_from_slice(&hashv(&[&sig[..N], &pk[..N], &digest, &0u32.to_be_bytes()]).to_bytes());
    m[32..].copy_from_slice(&hashv(&[&sig[..N], &pk[..N], &digest, &1u32.to_be_bytes()]).to_bytes());
    work[1..1 + p.md_bytes].copy_from_slice(&m[..p.md_bytes]);
    let t0 = p.md_bytes;
    let tree_bits = p.hp * (p.d - 1);
    let tree = be(&m[t0..t0 + p.tree_bytes]) & ((1u64 << tree_bits) - 1);
    let leaf = be(&m[t0 + p.tree_bytes..t0 + p.tree_bytes + p.leaf_bytes]) & ((1u64 << p.hp) - 1);
    work[26..34].copy_from_slice(&tree.to_le_bytes());
    work[34..38].copy_from_slice(&(leaf as u32).to_le_bytes());
    Ok(())
}

/// Runs one phase. Returns true only after every FORS tree and hypertree layer matches PK.root.
pub fn step(p: &Params, work: &mut [u8], pk: &[u8; 32], sig: &[u8]) -> Result<bool, &'static str> {
    if work.len() != WORK_BYTES || sig.len() != p.sig_bytes { return Err("Invalid verifier buffer"); }
    let phase = work[0] as usize;
    if phase >= p.phases() { return Err("Verifier already complete"); }
    let seed = &pk[..N];
    let tree = u64::from_le_bytes(work[26..34].try_into().unwrap());
    let leaf = u32::from_le_bytes(work[34..38].try_into().unwrap());
    if phase < p.k {
        // Algorithm 4 base_2^a over the message digest, most significant bit first.
        let mut idx = 0u32;
        for bit in 0..p.a {
            let pos = phase * p.a + bit;
            idx = (idx << 1) | (((work[1 + pos / 8] >> (7 - pos % 8)) & 1) as u32);
        }
        let mut index = ((phase as u32) << p.a) + idx;
        let offset = N + phase * (p.a + 1) * N;
        let mut root = t_hash(seed, &address(0, tree, 3, leaf, 0, index), &sig[offset..offset + N]);
        for height in 1..=p.a {
            let sibling = node(sig, offset + height * N);
            let addr = address(0, tree, 3, leaf, height as u32, index >> 1);
            root = if index & 1 == 0 { parent(seed, &addr, &root, &sibling) } else { parent(seed, &addr, &sibling, &root) };
            index >>= 1;
        }
        work[54 + phase * N..54 + (phase + 1) * N].copy_from_slice(&root);
        if phase == p.k - 1 {
            let root = t_hash(seed, &address(0, tree, 4, leaf, 0, 0), &work[54..54 + p.k * N]);
            work[38..54].copy_from_slice(&root);
        }
    } else {
        let layer = (phase - p.k) as u8;
        let offset = N + p.fors_bytes() + (layer as usize) * p.layer_bytes();
        let message = node(work, 38);
        let mut digits = [0u8; 35];
        let mut checksum = 0u16;
        for i in 0..32 {
            digits[i] = (message[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 15;
            checksum += 15 - digits[i] as u16;
        }
        checksum <<= 4;
        let c = checksum.to_be_bytes();
        digits[32] = c[0] >> 4;
        digits[33] = c[0] & 15;
        digits[34] = c[1] >> 4;
        let mut endpoints = [0u8; 560];
        for chain in 0..35 {
            let mut value = node(sig, offset + chain * N);
            for j in digits[chain]..15 {
                value = t_hash(seed, &address(layer, tree, 0, leaf, chain as u32, j as u32), &value);
            }
            endpoints[chain * N..(chain + 1) * N].copy_from_slice(&value);
        }
        let mut root = t_hash(seed, &address(layer, tree, 1, leaf, 0, 0), &endpoints);
        let mut index = leaf;
        for height in 1..=p.hp {
            let sibling = node(sig, offset + 560 + (height - 1) * N);
            let addr = address(layer, tree, 2, 0, height as u32, index >> 1);
            root = if index & 1 == 0 { parent(seed, &addr, &root, &sibling) } else { parent(seed, &addr, &sibling, &root) };
            index >>= 1;
        }
        work[38..54].copy_from_slice(&root);
        work[34..38].copy_from_slice(&((tree & ((1u64 << p.hp) - 1)) as u32).to_le_bytes());
        work[26..34].copy_from_slice(&(tree >> p.hp).to_le_bytes());
        if layer as usize == p.d - 1 && root != pk[16..32] { return Err("Invalid SLH-DSA signature"); }
    }
    work[0] += 1;
    Ok(work[0] as usize == p.phases())
}
