//! # V-KAGE Stateless Hash-Tree Signature (`VKAGE-HTSS`)
//!
//! Komplett eigenständige, zustandslose Post-Quanten-Hashsignatur auf Basis des
//! 1024-Bit-4D-Tesserakts (`src/vkage.rs`) – ohne Gitter- oder Kurvenannahmen.
//!
//! ## Mathematischer Aufbau (FORS + 6-Schichten-WOTS+-Hypertree)
//!
//! - **Tweakable Hash `TH(pk_seed, adrs, M)`:** Domänen- und adressgetrennte
//!   256-Bit-Schwammfunktion über den bijektiven 1024-Bit-4D-Tesserakt (512 Bit Capacity).
//! - **FORS (*Forest of Random Subsets*):** `k = 16` Bäume der Höhe `a = 4` (je 16 Blätter)
//!   signieren einen 64-Bit-Teil-Digest.
//! - **Hypertree (`d = 6` Schichten × Höhe `h' = 3` = Gesamthöhe `H = 18`):**
//!   `2^18 = 262.144` virtuelle FORS-Instanzen, zertifiziert durch Base-16-**WOTS+**
//!   (`w = 16`, `64` Daten-Ketten + `3` Prüfsummen-Ketten = `67` Ketten der Länge `15`).
//! - **Eigenschaften:** 100 % zustandslos, `64` Byte Public Key, `128` Byte Secret Key,
//!   `16.032` Byte Signatur, Constant-Time-Wurzelprüfung via `subtle::ConstantTimeEq`.

#![forbid(unsafe_code)]

use rand::{rngs::OsRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::vkage::tesseract_permute;

/// 256-Bit-Sicherheitsbreite in Bytes.
pub const N: usize = 32;
pub const FORS_TREES: usize = 16;
pub const FORS_HEIGHT: usize = 4;
const FORS_LEAVES: usize = 1 << FORS_HEIGHT;

const WOTS_MSG_CHAINS: usize = 64;
const WOTS_CSUM_CHAINS: usize = 3;
const WOTS_LEN: usize = WOTS_MSG_CHAINS + WOTS_CSUM_CHAINS; // 67
const WOTS_MAX_STEP: usize = 15; // w - 1 für w = 16

const HT_LAYERS: usize = 6;
const SUBTREE_HEIGHT: usize = 3;
const SUBTREE_LEAVES: usize = 1 << SUBTREE_HEIGHT; // 8

pub const VKSIG_PK_LEN: usize = 2 * N; // 64 B
pub const VKSIG_SK_LEN: usize = 4 * N; // 128 B
const FORS_SIG_LEN: usize = FORS_TREES * (1 + FORS_HEIGHT) * N; // 2560 B
const HT_LAYER_SIG_LEN: usize = (WOTS_LEN + SUBTREE_HEIGHT) * N; // 2240 B
pub const VKSIG_SIG_LEN: usize = N + FORS_SIG_LEN + HT_LAYERS * HT_LAYER_SIG_LEN; // 16032 B

const ADRS_TYPE_WOTS_HASH: u64 = 1;
const ADRS_TYPE_WOTS_PK: u64 = 2;
const ADRS_TYPE_HT_TREE: u64 = 3;
const ADRS_TYPE_FORS_LEAF: u64 = 4;
const ADRS_TYPE_FORS_TREE: u64 = 5;
const ADRS_TYPE_FORS_ROOTS: u64 = 6;
const ADRS_TYPE_PRF: u64 = 7;

/// Öffentlicher 64-Byte-Schlüssel der V-KAGE-Tesserakt-Signatur.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VkageSigPublic {
    pub pk_seed: [u8; N],
    pub pk_root: [u8; N],
}

/// Geheimer 128-Byte-Schlüssel der V-KAGE-Tesserakt-Signatur (`ZeroizeOnDrop`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VkageSigSecret {
    sk_seed: [u8; N],
    sk_prf: [u8; N],
    pk_seed: [u8; N],
    pk_root: [u8; N],
}

#[inline]
fn read_u64_le_8(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline]
fn squeeze_32(st: &[u64; 16]) -> [u8; N] {
    let mut out = [0u8; N];
    for i in 0..4 {
        let w = st[i]
            .wrapping_add(st[8 + i].rotate_left(23))
            ^ st[4 + i]
            ^ st[12 + i].rotate_left(41);
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// 512-Bit-Sponge-Hash über eine beliebig lange Nachricht auf Basis des 4D-Tesserakts.
pub fn tesseract_hash_512(domain: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut st = [0x564B_4147_455F_4835u64; 16]; // "VKAGE_H5"
    st[14] ^= domain.len() as u64;
    st[15] ^= msg.len() as u64;
    tesseract_permute(&mut st, 6);

    for slice in [domain, msg] {
        for chunk in slice.chunks(64) {
            let mut blk = [0u8; 64];
            blk[..chunk.len()].copy_from_slice(chunk);
            if chunk.len() < 64 {
                blk[chunk.len()] = 0x80;
            }
            for i in 0..8 {
                st[i] ^= read_u64_le_8(&blk[i * 8..(i + 1) * 8]);
            }
            blk.zeroize();
            tesseract_permute(&mut st, 6);
        }
    }
    tesseract_permute(&mut st, 8);
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(&squeeze_32(&st));
    tesseract_permute(&mut st, 6);
    out[32..64].copy_from_slice(&squeeze_32(&st));
    st.zeroize();
    out
}

/// Adressierter 256-Bit-Tweakable-Hash auf dem 1024-Bit-4D-Tesserakt.
#[inline]
fn thash(pk_seed: &[u8; N], adrs: &[u64; 4], input: &[u8]) -> [u8; N] {
    let mut st = [0u64; 16];
    for i in 0..4 {
        st[i] = read_u64_le_8(&pk_seed[i * 8..(i + 1) * 8]);
        st[4 + i] = adrs[i];
    }
    st[14] = input.len() as u64;
    st[15] = 0x564B_5349_475F_5448; // "VKSIG_TH"
    tesseract_permute(&mut st, 4);

    for chunk in input.chunks(64) {
        let mut blk = [0u8; 64];
        blk[..chunk.len()].copy_from_slice(chunk);
        if chunk.len() < 64 {
            blk[chunk.len()] = 0x80;
        }
        for i in 0..8 {
            st[8 + i] ^= read_u64_le_8(&blk[i * 8..(i + 1) * 8]);
        }
        tesseract_permute(&mut st, 6);
    }
    let out = squeeze_32(&st);
    st.zeroize();
    out
}

#[inline]
fn prf_secret(sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &[u64; 4]) -> [u8; N] {
    let mut a = *adrs;
    a[2] ^= ADRS_TYPE_PRF << 48;
    thash(pk_seed, &a, sk_seed)
}

// ─────────────────────────────────────────────────────────────────────────────
// WOTS+ (Base 16, 67 Ketten)
// ─────────────────────────────────────────────────────────────────────────────

fn wots_digits(msg32: &[u8; N]) -> [usize; WOTS_LEN] {
    let mut digits = [0usize; WOTS_LEN];
    let mut csum: usize = 0;
    for i in 0..N {
        let hi = ((msg32[i] >> 4) & 0x0F) as usize;
        let lo = (msg32[i] & 0x0F) as usize;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (WOTS_MAX_STEP - hi) + (WOTS_MAX_STEP - lo);
    }
    digits[64] = (csum >> 8) & 0x0F;
    digits[65] = (csum >> 4) & 0x0F;
    digits[66] = csum & 0x0F;
    digits
}

#[inline]
fn wots_chain(
    mut cur: [u8; N],
    start: usize,
    steps: usize,
    pk_seed: &[u8; N],
    layer: u64,
    tree_idx: u64,
    leaf_idx: u64,
    chain_idx: usize,
) -> [u8; N] {
    for step in start..(start + steps) {
        let adrs = [
            layer,
            tree_idx,
            (ADRS_TYPE_WOTS_HASH << 32) | leaf_idx,
            ((chain_idx as u64) << 32) | (step as u64),
        ];
        cur = thash(pk_seed, &adrs, &cur);
    }
    cur
}

fn wots_pk_gen(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    layer: u64,
    tree_idx: u64,
    leaf_idx: u64,
) -> [u8; N] {
    let mut endpoints = [0u8; WOTS_LEN * N];
    for c in 0..WOTS_LEN {
        let sk_adrs = [
            layer,
            tree_idx,
            (ADRS_TYPE_WOTS_HASH << 32) | leaf_idx,
            ((c as u64) << 32) | 0xFFFF,
        ];
        let sk_c = prf_secret(sk_seed, pk_seed, &sk_adrs);
        let end_c = wots_chain(sk_c, 0, WOTS_MAX_STEP, pk_seed, layer, tree_idx, leaf_idx, c);
        endpoints[c * N..(c + 1) * N].copy_from_slice(&end_c);
    }
    let pk_adrs = [layer, tree_idx, (ADRS_TYPE_WOTS_PK << 32) | leaf_idx, 0];
    let pk = thash(pk_seed, &pk_adrs, &endpoints);
    endpoints.zeroize();
    pk
}

fn wots_sign(
    msg32: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    layer: u64,
    tree_idx: u64,
    leaf_idx: u64,
    out_sig: &mut [u8],
) {
    let digits = wots_digits(msg32);
    for c in 0..WOTS_LEN {
        let sk_adrs = [
            layer,
            tree_idx,
            (ADRS_TYPE_WOTS_HASH << 32) | leaf_idx,
            ((c as u64) << 32) | 0xFFFF,
        ];
        let sk_c = prf_secret(sk_seed, pk_seed, &sk_adrs);
        let sig_c = wots_chain(sk_c, 0, digits[c], pk_seed, layer, tree_idx, leaf_idx, c);
        out_sig[c * N..(c + 1) * N].copy_from_slice(&sig_c);
    }
}

fn wots_pk_from_sig(
    sig: &[u8],
    msg32: &[u8; N],
    pk_seed: &[u8; N],
    layer: u64,
    tree_idx: u64,
    leaf_idx: u64,
) -> [u8; N] {
    let digits = wots_digits(msg32);
    let mut endpoints = [0u8; WOTS_LEN * N];
    for c in 0..WOTS_LEN {
        let mut sig_c = [0u8; N];
        sig_c.copy_from_slice(&sig[c * N..(c + 1) * N]);
        let rem_steps = WOTS_MAX_STEP - digits[c];
        let end_c = wots_chain(
            sig_c, digits[c], rem_steps, pk_seed, layer, tree_idx, leaf_idx, c,
        );
        endpoints[c * N..(c + 1) * N].copy_from_slice(&end_c);
    }
    let pk_adrs = [layer, tree_idx, (ADRS_TYPE_WOTS_PK << 32) | leaf_idx, 0];
    thash(pk_seed, &pk_adrs, &endpoints)
}

// ─────────────────────────────────────────────────────────────────────────────
// Merkle-Subtree (Höhe 3 = 8 WOTS+-Blätter)
// ─────────────────────────────────────────────────────────────────────────────

fn subtree_root_and_path(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    layer: u64,
    tree_idx: u64,
    target_leaf: usize,
    mut auth_out: Option<&mut [u8]>,
) -> [u8; N] {
    let mut nodes = [[0u8; N]; SUBTREE_LEAVES];
    for i in 0..SUBTREE_LEAVES {
        nodes[i] = wots_pk_gen(sk_seed, pk_seed, layer, tree_idx, i as u64);
    }

    let mut width = SUBTREE_LEAVES;
    let mut idx = target_leaf;
    for h in 0..SUBTREE_HEIGHT {
        if let Some(out) = auth_out.as_deref_mut() {
            let sibling = nodes[idx ^ 1];
            out[h * N..(h + 1) * N].copy_from_slice(&sibling);
        }
        let next_width = width >> 1;
        for j in 0..next_width {
            let mut pair = [0u8; 2 * N];
            pair[0..N].copy_from_slice(&nodes[2 * j]);
            pair[N..2 * N].copy_from_slice(&nodes[2 * j + 1]);
            let adrs = [
                layer,
                tree_idx,
                ADRS_TYPE_HT_TREE << 32,
                ((h as u64) << 32) | (j as u64),
            ];
            nodes[j] = thash(pk_seed, &adrs, &pair);
        }
        width = next_width;
        idx >>= 1;
    }
    nodes[0]
}

fn verify_merkle_path(
    mut node: [u8; N],
    leaf_idx: usize,
    auth_path: &[u8],
    pk_seed: &[u8; N],
    layer: u64,
    tree_idx: u64,
    height: usize,
    adrs_type: u64,
    tree_sub_id: u64,
) -> [u8; N] {
    let mut idx = leaf_idx;
    for h in 0..height {
        let mut sib = [0u8; N];
        sib.copy_from_slice(&auth_path[h * N..(h + 1) * N]);
        let mut pair = [0u8; 2 * N];
        if (idx & 1) == 0 {
            pair[0..N].copy_from_slice(&node);
            pair[N..2 * N].copy_from_slice(&sib);
        } else {
            pair[0..N].copy_from_slice(&sib);
            pair[N..2 * N].copy_from_slice(&node);
        }
        let adrs = [
            layer,
            tree_idx,
            (adrs_type << 32) | tree_sub_id,
            ((h as u64) << 32) | ((idx >> 1) as u64),
        ];
        node = thash(pk_seed, &adrs, &pair);
        idx >>= 1;
    }
    node
}

// ─────────────────────────────────────────────────────────────────────────────
// FORS (k = 16 Bäume × Höhe a = 4)
// ─────────────────────────────────────────────────────────────────────────────

fn fors_indices(md8: &[u8; 8]) -> [usize; FORS_TREES] {
    let mut out = [0usize; FORS_TREES];
    for i in 0..8 {
        out[2 * i] = ((md8[i] >> 4) & 0x0F) as usize;
        out[2 * i + 1] = (md8[i] & 0x0F) as usize;
    }
    out
}

fn fors_sign_and_pk(
    md8: &[u8; 8],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    fors_tree_addr: u64,
    fors_leaf_addr: u64,
    sig_out: &mut [u8],
) -> [u8; N] {
    let indices = fors_indices(md8);
    let mut roots = [0u8; FORS_TREES * N];
    let per_tree_sig = (1 + FORS_HEIGHT) * N;

    for t in 0..FORS_TREES {
        let target = indices[t];
        let sub_id = (fors_leaf_addr << 16) | (t as u64);

        // Geheimen Blattwert für `target` in die Signatur schreiben
        let sk_target_adrs = [
            0,
            fors_tree_addr,
            (ADRS_TYPE_FORS_LEAF << 32) | sub_id,
            (target as u64) | 0x1_0000,
        ];
        let sk_val = prf_secret(sk_seed, pk_seed, &sk_target_adrs);
        let t_sig = &mut sig_out[t * per_tree_sig..(t + 1) * per_tree_sig];
        t_sig[0..N].copy_from_slice(&sk_val);

        // Alle 16 Blätter dieses FORS-Teilbaums aufbauen
        let mut nodes = [[0u8; N]; FORS_LEAVES];
        for i in 0..FORS_LEAVES {
            let sk_adrs = [
                0,
                fors_tree_addr,
                (ADRS_TYPE_FORS_LEAF << 32) | sub_id,
                (i as u64) | 0x1_0000,
            ];
            let leaf_sk = prf_secret(sk_seed, pk_seed, &sk_adrs);
            let leaf_adrs = [0, fors_tree_addr, (ADRS_TYPE_FORS_LEAF << 32) | sub_id, i as u64];
            nodes[i] = thash(pk_seed, &leaf_adrs, &leaf_sk);
        }

        let mut width = FORS_LEAVES;
        let mut idx = target;
        for h in 0..FORS_HEIGHT {
            t_sig[(1 + h) * N..(2 + h) * N].copy_from_slice(&nodes[idx ^ 1]);
            let next_w = width >> 1;
            for j in 0..next_w {
                let mut pair = [0u8; 2 * N];
                pair[0..N].copy_from_slice(&nodes[2 * j]);
                pair[N..2 * N].copy_from_slice(&nodes[2 * j + 1]);
                let adrs = [
                    0,
                    fors_tree_addr,
                    (ADRS_TYPE_FORS_TREE << 32) | sub_id,
                    ((h as u64) << 32) | (j as u64),
                ];
                nodes[j] = thash(pk_seed, &adrs, &pair);
            }
            width = next_w;
            idx >>= 1;
        }
        roots[t * N..(t + 1) * N].copy_from_slice(&nodes[0]);
    }

    let roots_adrs = [
        0,
        fors_tree_addr,
        (ADRS_TYPE_FORS_ROOTS << 32) | fors_leaf_addr,
        0,
    ];
    thash(pk_seed, &roots_adrs, &roots)
}

fn fors_pk_from_sig(
    sig: &[u8],
    md8: &[u8; 8],
    pk_seed: &[u8; N],
    fors_tree_addr: u64,
    fors_leaf_addr: u64,
) -> [u8; N] {
    let indices = fors_indices(md8);
    let mut roots = [0u8; FORS_TREES * N];
    let per_tree_sig = (1 + FORS_HEIGHT) * N;

    for t in 0..FORS_TREES {
        let target = indices[t];
        let sub_id = (fors_leaf_addr << 16) | (t as u64);
        let t_sig = &sig[t * per_tree_sig..(t + 1) * per_tree_sig];

        let leaf_adrs = [
            0,
            fors_tree_addr,
            (ADRS_TYPE_FORS_LEAF << 32) | sub_id,
            target as u64,
        ];
        let leaf_node = thash(pk_seed, &leaf_adrs, &t_sig[0..N]);
        let root_t = verify_merkle_path(
            leaf_node,
            target,
            &t_sig[N..],
            pk_seed,
            0,
            fors_tree_addr,
            FORS_HEIGHT,
            ADRS_TYPE_FORS_TREE,
            sub_id,
        );
        roots[t * N..(t + 1) * N].copy_from_slice(&root_t);
    }

    let roots_adrs = [
        0,
        fors_tree_addr,
        (ADRS_TYPE_FORS_ROOTS << 32) | fors_leaf_addr,
        0,
    ];
    thash(pk_seed, &roots_adrs, &roots)
}

// ─────────────────────────────────────────────────────────────────────────────
// Öffentliche Schlüssel-, Signier- und Prüf-API
// ─────────────────────────────────────────────────────────────────────────────

fn hash_message_to_indices(
    randomizer: &[u8; N],
    pk_seed: &[u8; N],
    pk_root: &[u8; N],
    msg: &[u8],
) -> ([u8; 8], u64, usize) {
    let mut prefix = Vec::with_capacity(3 * N);
    prefix.extend_from_slice(randomizer);
    prefix.extend_from_slice(pk_seed);
    prefix.extend_from_slice(pk_root);
    let h = tesseract_hash_512(&prefix, msg);

    let mut md8 = [0u8; 8];
    md8.copy_from_slice(&h[0..8]);
    let raw_idx = read_u64_le_8(&h[8..16]);
    let leaf_mask = (1u64 << SUBTREE_HEIGHT) - 1;
    let tree_bits = (HT_LAYERS - 1) * SUBTREE_HEIGHT; // 15 Bit
    let tree_mask = (1u64 << tree_bits) - 1;

    let leaf_idx = (raw_idx & leaf_mask) as usize;
    let tree_idx = (raw_idx >> SUBTREE_HEIGHT) & tree_mask;
    (md8, tree_idx, leaf_idx)
}

impl VkageSigPublic {
    pub fn to_bytes(&self) -> [u8; VKSIG_PK_LEN] {
        let mut out = [0u8; VKSIG_PK_LEN];
        out[0..N].copy_from_slice(&self.pk_seed);
        out[N..2 * N].copy_from_slice(&self.pk_root);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != VKSIG_PK_LEN {
            return None;
        }
        let mut pk_seed = [0u8; N];
        let mut pk_root = [0u8; N];
        pk_seed.copy_from_slice(&b[0..N]);
        pk_root.copy_from_slice(&b[N..2 * N]);
        Some(Self { pk_seed, pk_root })
    }

    /// Prüft eine 16.032-Byte-V-KAGE-Hypertree-Signatur in konstanter Wurzel-Zeit.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != VKSIG_SIG_LEN {
            return false;
        }
        let mut randomizer = [0u8; N];
        randomizer.copy_from_slice(&sig[0..N]);

        let (md8, mut tree_idx, mut leaf_idx) =
            hash_message_to_indices(&randomizer, &self.pk_seed, &self.pk_root, msg);

        let fors_sig = &sig[N..N + FORS_SIG_LEN];
        let mut current_root = fors_pk_from_sig(
            fors_sig,
            &md8,
            &self.pk_seed,
            tree_idx,
            leaf_idx as u64,
        );

        let ht_base = N + FORS_SIG_LEN;
        for layer in 0..HT_LAYERS {
            let layer_sig =
                &sig[ht_base + layer * HT_LAYER_SIG_LEN..ht_base + (layer + 1) * HT_LAYER_SIG_LEN];
            let wots_sig = &layer_sig[..WOTS_LEN * N];
            let auth_path = &layer_sig[WOTS_LEN * N..];

            let wots_leaf = wots_pk_from_sig(
                wots_sig,
                &current_root,
                &self.pk_seed,
                layer as u64,
                tree_idx,
                leaf_idx as u64,
            );
            current_root = verify_merkle_path(
                wots_leaf,
                leaf_idx,
                auth_path,
                &self.pk_seed,
                layer as u64,
                tree_idx,
                SUBTREE_HEIGHT,
                ADRS_TYPE_HT_TREE,
                0,
            );
            leaf_idx = (tree_idx & ((1 << SUBTREE_HEIGHT) - 1)) as usize;
            tree_idx >>= SUBTREE_HEIGHT;
        }

        current_root.ct_eq(&self.pk_root).into()
    }
}

impl VkageSigSecret {
    /// Erzeugt ein neues zustandsloses V-KAGE-Hypertree-Schlüsselpaar.
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let mut sk_seed = [0u8; N];
        let mut sk_prf = [0u8; N];
        let mut pk_seed = [0u8; N];
        rng.fill_bytes(&mut sk_seed);
        rng.fill_bytes(&mut sk_prf);
        rng.fill_bytes(&mut pk_seed);

        let top_layer = (HT_LAYERS - 1) as u64;
        let pk_root = subtree_root_and_path(&sk_seed, &pk_seed, top_layer, 0, 0, None);

        Self {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        }
    }

    pub fn public(&self) -> VkageSigPublic {
        VkageSigPublic {
            pk_seed: self.pk_seed,
            pk_root: self.pk_root,
        }
    }

    pub fn to_bytes(&self) -> [u8; VKSIG_SK_LEN] {
        let mut out = [0u8; VKSIG_SK_LEN];
        out[0..N].copy_from_slice(&self.sk_seed);
        out[N..2 * N].copy_from_slice(&self.sk_prf);
        out[2 * N..3 * N].copy_from_slice(&self.pk_seed);
        out[3 * N..4 * N].copy_from_slice(&self.pk_root);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != VKSIG_SK_LEN {
            return None;
        }
        let mut sk_seed = [0u8; N];
        let mut sk_prf = [0u8; N];
        let mut pk_seed = [0u8; N];
        let mut pk_root = [0u8; N];
        sk_seed.copy_from_slice(&b[0..N]);
        sk_prf.copy_from_slice(&b[N..2 * N]);
        pk_seed.copy_from_slice(&b[2 * N..3 * N]);
        pk_root.copy_from_slice(&b[3 * N..4 * N]);

        let top_layer = (HT_LAYERS - 1) as u64;
        let expected_root = subtree_root_and_path(&sk_seed, &pk_seed, top_layer, 0, 0, None);
        let ok: bool = expected_root.ct_eq(&pk_root).into();
        if !ok {
            sk_seed.zeroize();
            sk_prf.zeroize();
            return None;
        }
        Some(Self {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        })
    }

    /// Erzeugt eine zustandslose 16.032-Byte-Hypertree-Signatur über `msg`.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut opt_rand = [0u8; N];
        OsRng.fill_bytes(&mut opt_rand);

        let mut prf_in = Vec::with_capacity(2 * N + 64);
        prf_in.extend_from_slice(&self.sk_prf);
        prf_in.extend_from_slice(&opt_rand);
        let msg_h = tesseract_hash_512(b"VKSIG_MSG_PRF", msg);
        prf_in.extend_from_slice(&msg_h);
        let r_adrs = [0, 0, ADRS_TYPE_PRF << 32, 0x7777];
        let randomizer = thash(&self.pk_seed, &r_adrs, &prf_in);
        prf_in.zeroize();

        let (md8, mut tree_idx, mut leaf_idx) =
            hash_message_to_indices(&randomizer, &self.pk_seed, &self.pk_root, msg);

        let mut sig = vec![0u8; VKSIG_SIG_LEN];
        sig[0..N].copy_from_slice(&randomizer);

        let mut current_root = fors_sign_and_pk(
            &md8,
            &self.sk_seed,
            &self.pk_seed,
            tree_idx,
            leaf_idx as u64,
            &mut sig[N..N + FORS_SIG_LEN],
        );

        let ht_base = N + FORS_SIG_LEN;
        for layer in 0..HT_LAYERS {
            let layer_out =
                &mut sig[ht_base + layer * HT_LAYER_SIG_LEN..ht_base + (layer + 1) * HT_LAYER_SIG_LEN];
            let (wots_out, auth_out) = layer_out.split_at_mut(WOTS_LEN * N);

            wots_sign(
                &current_root,
                &self.sk_seed,
                &self.pk_seed,
                layer as u64,
                tree_idx,
                leaf_idx as u64,
                wots_out,
            );
            current_root = subtree_root_and_path(
                &self.sk_seed,
                &self.pk_seed,
                layer as u64,
                tree_idx,
                leaf_idx,
                Some(auth_out),
            );
            leaf_idx = (tree_idx & ((1 << SUBTREE_HEIGHT) - 1)) as usize;
            tree_idx >>= SUBTREE_HEIGHT;
        }
        sig
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vksig_stateless_multi_message_roundtrip_and_tamper() {
        let sk = VkageSigSecret::generate();
        let pk = sk.public();

        for i in 0..5u8 {
            let msg = [b'A'.wrapping_add(i); 128];
            let sig = sk.sign(&msg);
            assert_eq!(sig.len(), VKSIG_SIG_LEN);
            assert!(pk.verify(&msg, &sig));
            assert!(!pk.verify(b"falsche nachricht", &sig));

            // 1-Bit-Manipulation in Randomizer, FORS und Hypertree muss scheitern
            for pos in [3usize, 100, 3000, sig.len() - 5] {
                let mut bad = sig.clone();
                bad[pos] ^= 0x01;
                assert!(!pk.verify(&msg, &bad), "Manipulation an Byte {pos} akzeptiert");
            }
        }

        // Serialisierung
        let sk_bytes = sk.to_bytes();
        let pk_bytes = pk.to_bytes();
        let sk2 = VkageSigSecret::from_bytes(&sk_bytes).unwrap();
        let pk2 = VkageSigPublic::from_bytes(&pk_bytes).unwrap();
        let s = sk2.sign(b"Persistenz");
        assert!(pk2.verify(b"Persistenz", &s));
    }
}
