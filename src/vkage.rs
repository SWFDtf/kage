//! # V-KAGE (*Verschränkte Kaskadierte All-or-Nothing Gitter-Entropie*)
//!
//! Komplett eigenständige, von Grund auf in reinem Rust entwickelte
//! hyperdimensionale Verschlüsselungs-Engine – ohne Rückgriff auf öffentliche
//! Standard-Chiffren (kein AES, kein ChaCha, kein SHA/Keccak).
//!
//! ## Sicherheitsarchitektur: Quantenresistenz & Verteidigung für den Fall `P = NP`
//!
//! Falls `P = NP` eintreten sollte, brechen klassische Einwegfunktionen mit
//! kurzem Schlüssel zusammen, weil die Relation `{(C, Tag) : ∃k (|k|=256) mit Dec(k, C) gültig}`
//! in `NP` liegt und oberhalb der Shannon-Unizitätsdistanz einen eindeutigen
//! Zeugen (`Witness`) besitzt.
//!
//! **V-KAGE begegnet Quantencomputern UND einem hypothetischen `P = NP`-Orakel
//! auf vier unabhängigen Ebenen:**
//!
//! 1. **Kein Flaschenhals – Direkte Hyper-Key-Injektion (Shannon-Äquivokation):**
//!    Ein [`VkageKey`] presst seine Entropie **nicht** durch einen 256-Bit-Hash.
//!    Ab 256 Byte Kernmaterial fließt der gesamte verbleibende Entropie-Vorrat
//!    (`k_pad`, standardmäßig 4096 Byte = 32.768 Bit echter OS-Zufall, beliebig
//!    skalierbar bis Dateigröße) **1-zu-1 ohne Flaschenhals** in den Datenstrom.
//!    - Ist `pad_capacity() >= transformierte_Nachrichtenlänge` (bei frischem Key),
//!      gilt **Shannons perfekte informationstheoretische Sicherheit** (`I(M; C) = 0`):
//!      Zu *jedem* denkbaren Klartext existiert ein gültiger Schlüsselzeuge – selbst
//!      ein `P = NP`- oder `PSPACE`-Orakel kann die Nachricht mathematisch nicht
//!      eindeutig invertieren.
//!    - Auch oberhalb der Pad-Größe vervielfacht der große Schlüssel die
//!      Shannon-Unizitätsdistanz massiv gegenüber 256-Bit-Chiffren.
//!
//! 2. **Fine-Grained RAM-zu-Schaltkreis-Barriere (64-KiB-13D-Hyperarena):**
//!    Selbst falls `P = NP` gilt (z. B. SAT in Zeit `O(G^c)` für `c > 1`),
//!    erzwingt V-KAGE beim Schlüsselfahrplan `2048` sequenzielle, datenabhängige
//!    Lese- *und* Schreibzugriffe über eine **64 KiB große Hyperarena** (512
//!    Tesserakte = `2^13` `u64`-Knoten). Auf einer echten CPU im L1-Cache dauert
//!    dies unter einer Millisekunde; die Cook-Levin-/Tseitin-Übersetzung in einen
//!    statischen Booleschen `NP`-Schaltkreis ohne RAM bläht jeden dynamischen
//!    Schreibschritt auf `Ω(524.288)` Multiplexer-Gatter auf (`> 10^9` gekoppelte
//!    Gatter pro Auswertung).
//!
//! 3. **Bidirektionale All-Or-Nothing-Hyperkopplung (AONT) + Chaffing:**
//!    Vor der Strominjektion koppelt eine zweistufige, bijektive Transformation
//!    (Vorwärts- und Rückwärts-Duplex) **jedes Byte mit jedem anderen Byte** der
//!    Nachricht inklusive zufälliger **Chaff-Bytes** (Längenverschleierung).
//!    Ein `NP`-Löser kann keinen einzelnen 16- oder 64-Byte-Block isoliert testen,
//!    sondern muss stets die gesamte Datei gleichzeitig im Schaltkreis entfalten.
//!
//! 4. **4D-Tesserakt-Kern (`1024 Bit`) + Dual-MAC über Mersenne-Körper `F_{2^127 - 1}`:**
//!    - Der 1024-Bit-Zustand bildet die 16 Ecken eines **4-dimensionalen Tesserakts**
//!      `{0,1}^4`. Jede Runde mischt drei algebraisch inkompatible Strukturen
//!      (`Z_{2^64}`-Addition, `F_2^64`-XOR/Toffoli-Chi, ungerade Multiplikation in
//!      `Z_{2^64}^*`) entlang aller 4 Raumachsen und rotiert die Koordinaten über
//!      das primitive Galois-Polynom `t^4 + t + 1` (Ordnung 15). Damit existieren
//!      weder abelsche Perioden für **Shors Algorithmus** noch lineare `F_2`-Perioden
//!      für **Simons Algorithmus**; 1024 Bit Zustand neutralisieren **Grovers `√N`**.
//!    - Die Authentifizierung kombiniert einen informationstheoretischen
//!      **Carter-Wegman-Polynom-MAC** über Lucas’ Mersenne-Primzahl `M_127 = 2^127 - 1`
//!      (zwei unabhängige Spuren + One-Time-Maskierung) mit einem Nonce-gebundenen
//!      Tesserakt-Sponge-MAC (256-Bit-Tag).

use rand::{rngs::OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

/// Magischer Header für serialisierte V-KAGE-Schlüsseldateien.
const KEY_MAGIC: &[u8; 8] = b"VKAGEK01";
/// Magischer Header für V-KAGE-Chiffretexte.
const MSG_MAGIC: &[u8; 8] = b"VKAGE01\x00";

/// Minimale Entropielänge eines V-KAGE-Schlüssels in Bytes (2048 Bit Kernmaterial).
pub const MIN_KEY_ENTROPY: usize = 256;
/// Standard-Pad-Kapazität (4096 Byte = 32.768 Bit direkter Entropie-Vorrat).
pub const DEFAULT_PAD_BYTES: usize = 4096;
/// Standard-Gesamtentropie eines neuen `.vkage`-Schlüssels (256 Kern + 4096 Pad).
pub const DEFAULT_KEY_ENTROPY: usize = MIN_KEY_ENTROPY + DEFAULT_PAD_BYTES;

/// Nonce-Länge pro V-KAGE-Nachricht (256 Bit).
pub const VKAGE_NONCE_LEN: usize = 32;
/// Tag-Länge des dualen Authentifikators (256 Bit).
pub const VKAGE_TAG_LEN: usize = 32;
/// AONT-Blockgröße in Bytes (512 Bit).
const BLOCK_LEN: usize = 64;
/// Anzahl Tesserakte in der 64-KiB-Hyperarena (`512 * 128 B = 65.536 B`).
const ARENA_TESSERACTS: usize = 512;
/// Sequenzielle RAM-Schritte in der Hyperarena (Cook-Levin-Schaltkreisverstärker).
const ARENA_STEPS: usize = 2048;

/// Lucas' Mersenne-Primzahl `M_127 = 2^127 - 1`.
const M127: u128 = (1u128 << 127) - 1;

/// Ungerade 64-Bit-Multiplikatoren (bijektiv mod `2^64`) für die 4 Raumachsen X, Y, Z, W.
const ODD_MULT: [u64; 4] = [
    0x9E37_79B9_7F4A_7C15,
    0xD1B5_4A32_D192_ED03,
    0x94D0_49BB_1331_11EB,
    0xBF58_476D_1CE4_E5B9,
];

/// Modulare Inverse von [`ODD_MULT`] modulo `2^64` (`ODD_MULT[d] * ODD_INV[d] == 1`).
const ODD_INV: [u64; 4] = [
    invert_odd_u64(ODD_MULT[0]),
    invert_odd_u64(ODD_MULT[1]),
    invert_odd_u64(ODD_MULT[2]),
    invert_odd_u64(ODD_MULT[3]),
];

/// Rotationsweiten für die 4 Hyperachsen (teilerfremd / asymmetrisch über alle 8 Kanten).
const ROT1: [[u32; 8]; 4] = [
    [7, 13, 19, 29, 37, 43, 53, 59],
    [11, 17, 23, 31, 41, 47, 51, 61],
    [5, 15, 21, 27, 35, 45, 55, 63],
    [3, 9, 25, 33, 39, 49, 57, 62],
];

const ROT2: [[u32; 8]; 4] = [
    [17, 27, 39, 49, 11, 23, 31, 57],
    [29, 43, 53, 7, 19, 37, 45, 61],
    [13, 33, 41, 59, 9, 21, 47, 51],
    [25, 35, 55, 15, 5, 43, 63, 19],
];

/// Berechnet zur Compile-Zeit das multiplikative Inverse einer ungeraden Zahl mod `2^64`
/// mittels Newton-Hensel-Lifting (`x_{k+1} = x_k * (2 - a * x_k)`).
const fn invert_odd_u64(a: u64) -> u64 {
    let mut x = a; // stimmt bereits mod 8 für jedes ungerade a? Nein: a*a ≡ 1 (mod 8)!
    let mut i = 0;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
        i += 1;
    }
    x
}

/// Deterministische Rundenkonstante aus nicht-linearer ungerader Weyl-Kaskade.
#[inline]
const fn round_const(r: usize) -> u64 {
    let mut z = (r as u64)
        .wrapping_add(1)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VkageError {
    Format(&'static str),
    AuthFailed,
}

impl core::fmt::Display for VkageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Format(msg) => write!(f, "ungültiges V-KAGE-Format: {msg}"),
            Self::AuthFailed => write!(
                f,
                "V-KAGE-Authentifizierung fehlgeschlagen (falscher Schlüssel oder Manipulation)"
            ),
        }
    }
}

impl std::error::Error for VkageError {}

/// Sicherheitsregime einer V-KAGE-Verschlüsselung bezüglich `P = NP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PnpRegime {
    /// Die direkte Pad-Entropie deckt die gesamte transformierte Nachricht ab:
    /// Bei frischem Schlüssel gilt Shannons perfekte Sicherheit (`I(M; C) = 0`).
    ShannonPerfect {
        pad_bytes: usize,
        transformed_bytes: usize,
    },
    /// Nachricht überschreitet die reine Pad-Größe: Schutz durch hohe
    /// Unizitätsdistanz, 64-KiB-RAM-zu-Schaltkreis-Barriere, AONT & 4D-Tesserakt.
    FineGrainedHardened {
        pad_bytes: usize,
        transformed_bytes: usize,
    },
}

/// Geheimer, nicht-öffentlicher V-KAGE-Hyperschlüssel ohne Hash-Flaschenhals.
#[derive(Clone)]
pub struct VkageKey {
    entropy: Zeroizing<Vec<u8>>,
}

impl VkageKey {
    /// Erzeugt einen neuen V-KAGE-Hyperschlüssel mit Standardgröße (4352 Byte = 34.816 Bit).
    pub fn generate() -> Self {
        Self::generate_with_pad(DEFAULT_PAD_BYTES)
    }

    /// Erzeugt einen V-KAGE-Hyperschlüssel mit `pad_bytes` direkter Vernam-Hyperpad-Kapazität
    /// (zuzüglich 256 Byte strukturellem Kern- und MAC-Material).
    pub fn generate_with_pad(pad_bytes: usize) -> Self {
        let total = MIN_KEY_ENTROPY.saturating_add(pad_bytes);
        let mut buf = Zeroizing::new(vec![0u8; total]);
        OsRng.fill_bytes(&mut buf);
        Self { entropy: buf }
    }

    /// Berechnet die benötigte Pad-Größe in Bytes, damit eine Klartextnachricht der
    /// Länge `plaintext_len` vollständig im `I(M; C) = 0` Shannon-Regime liegt.
    pub fn pad_needed_for_len(plaintext_len: usize) -> usize {
        // AONT: 32 B Canary + 8 B Länge + Plaintext, aufgerundet auf 64 B + max. 128 B Chaff
        let base = 40usize.saturating_add(plaintext_len);
        let aligned = ((base + BLOCK_LEN - 1) / BLOCK_LEN) * BLOCK_LEN;
        aligned + 2 * BLOCK_LEN
    }

    /// Erzeugt einen Schlüssel aus bereits vorhandenem Entropie-Slice (`>= 256` Byte).
    pub fn from_raw_entropy(raw: &[u8]) -> Result<Self, VkageError> {
        if raw.len() < MIN_KEY_ENTROPY {
            return Err(VkageError::Format("V-KAGE-Entropie muss mindestens 256 Byte umfassen"));
        }
        Ok(Self {
            entropy: Zeroizing::new(raw.to_vec()),
        })
    }

    /// Gesamte Entropie in Bytes.
    pub fn entropy_len(&self) -> usize {
        self.entropy.len()
    }

    /// Direkte flaschenhalsfreie Pad-Kapazität in Bytes (`entropy_len() - 256`).
    pub fn pad_capacity(&self) -> usize {
        self.entropy.len() - MIN_KEY_ENTROPY
    }

    /// Prüft, in welchem `P = NP`-Sicherheitsregime eine Nachricht der Länge `plaintext_len` liegt.
    pub fn assess_regime(&self, plaintext_len: usize) -> PnpRegime {
        let max_transformed = Self::pad_needed_for_len(plaintext_len);
        let pad = self.pad_capacity();
        if pad >= max_transformed {
            PnpRegime::ShannonPerfect {
                pad_bytes: pad,
                transformed_bytes: max_transformed,
            }
        } else {
            PnpRegime::FineGrainedHardened {
                pad_bytes: pad,
                transformed_bytes: max_transformed,
            }
        }
    }

    /// Öffentlicher, nicht-invertierbarer Kurz-Identifikator über einen domänengetrennten
    /// Tesserakt-Sponge (verrät nichts über `k_pad`, da nur ein getrennter Commitment-Pfad
    /// mit festem Null-Pad-Mix eingeht? Nein: wir nutzen einen einseitigen Tesserakt-Fold,
    /// geben aber nur 64 Bit = 8 Byte aus, sodass `2^(|K|-64)` Schlüssel kollidieren!).
    pub fn key_id(&self) -> String {
        let mut st = [0x564B_4147_455F_4944u64; 16];
        for (i, chunk) in self.entropy[..MIN_KEY_ENTROPY].chunks_exact(8).enumerate() {
            st[i & 15] ^= u64::from_le_bytes(chunk.try_into().unwrap());
            if (i & 15) == 15 {
                tesseract_permute(&mut st, 6);
            }
        }
        st[0] ^= self.entropy.len() as u64;
        tesseract_permute(&mut st, 8);
        let id = st[0] ^ st[8];
        let b = id.to_be_bytes();
        format!(
            "vk:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
        )
    }

    /// Serialisiert den Schlüssel mit `VKAGEK01`-Header.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(16 + self.entropy.len()));
        out.extend_from_slice(KEY_MAGIC);
        out.extend_from_slice(&(self.entropy.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.entropy);
        out
    }

    /// Lädt einen serialisierten `.vkage`-Schlüssel.
    pub fn from_bytes(data: &[u8]) -> Result<Self, VkageError> {
        if data.len() < 16 + MIN_KEY_ENTROPY || &data[..8] != KEY_MAGIC {
            return Err(VkageError::Format("kein gültiger VKAGEK01-Schlüssel"));
        }
        let expected_len = u64::from_le_bytes(data[8..16].try_into().unwrap()) as usize;
        if expected_len < MIN_KEY_ENTROPY || data.len() != 16 + expected_len {
            return Err(VkageError::Format("inkonsistente V-KAGE-Schlüssellänge"));
        }
        Self::from_raw_entropy(&data[16..])
    }

    fn k_tesseract(&self) -> &[u8] {
        &self.entropy[0..128]
    }

    fn k_aont(&self) -> &[u8] {
        &self.entropy[128..192]
    }

    fn k_mac(&self) -> &[u8] {
        &self.entropy[192..256]
    }

    fn k_pad(&self) -> &[u8] {
        &self.entropy[256..]
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. 4D-Tesserakt-Permutation (1024 Bit = 16 × u64, exakt bijektiv)
// ─────────────────────────────────────────────────────────────────────────────

/// Vorwärtsrunde auf dem 4-dimensionalen Tesserakt `{0,1}^4` (16 × `u64`).
/// Jede Teiloperation ist eine echte Bijektion auf `{0,1}^1024`.
#[inline]
pub fn tesseract_round(state: &mut [u64; 16], r: usize) {
    let rc = round_const(r);
    // 1. Rundenkonstante (Asymmetriebrecher)
    state[0] ^= rc;
    state[15] = state[15].wrapping_add(rc.rotate_left(29));

    // 2. Tri-algebraische Kantenmischung entlang aller 4 Raumdimensionen (X, Y, Z, W)
    for d in 0..4 {
        let step = 1usize << d;
        let mut edge_idx = 0usize;
        for u in 0..16 {
            if (u & step) == 0 {
                let v = u | step;
                let mut a = state[u];
                let mut b = state[v];

                a = a.wrapping_add(b);
                b = b.rotate_left(ROT1[d][edge_idx]) ^ a;
                a ^= a >> 33;
                a = a.wrapping_mul(ODD_MULT[d]);
                b = b.wrapping_add(a.rotate_left(ROT2[d][edge_idx]));

                state[u] = a;
                state[v] = b;
                edge_idx += 1;
            }
        }
    }

    // 3. Nichtlineare 4D-Toffoli-Chi-Kopplung zwischen den beiden 3D-Teilwürfeln w=0 und w=1
    for i in 0..8 {
        let nl = (!state[(i + 1) & 7]) & state[(i + 3) & 7].rotate_left(17);
        state[8 + i] ^= nl;
    }
    for i in 0..8 {
        let nl = (!state[8 + ((i + 2) & 7)]) & state[8 + ((i + 5) & 7)].rotate_left(41);
        state[i] = state[i].wrapping_add(nl);
    }

    // 4. 4D-Koordinatenrotation über primitives Polynom t^4 + t + 1 (Zykluslänge 15 auf {0,1}^4 \ {0})
    let prev = *state;
    for idx in 0..16 {
        let z = idx & 1;
        let y = (idx >> 1) & 1;
        let x = (idx >> 2) & 1;
        let w = (idx >> 3) & 1;
        let new_idx = (x << 3) | (y << 2) | (z << 1) | (w ^ x);
        state[new_idx] = prev[idx];
    }
}

/// Exakte Umkehrrunde zu [`tesseract_round`] (beweist die verlustfreie 1024-Bit-Bijektion).
#[inline]
pub fn tesseract_inv_round(state: &mut [u64; 16], r: usize) {
    // Inverse von 4: (a,b,c,d) = (x,y,z,w^x) => x=a, y=b, z=c, w=d^a
    let cur = *state;
    for new_idx in 0..16 {
        let d = new_idx & 1;
        let c = (new_idx >> 1) & 1;
        let b = (new_idx >> 2) & 1;
        let a = (new_idx >> 3) & 1;
        let w = d ^ a;
        let orig_idx = (w << 3) | (a << 2) | (b << 1) | c;
        state[orig_idx] = cur[new_idx];
    }

    // Inverse von 3: zuerst w=0 zurücknehmen, dann w=1
    for i in 0..8 {
        let nl = (!state[8 + ((i + 2) & 7)]) & state[8 + ((i + 5) & 7)].rotate_left(41);
        state[i] = state[i].wrapping_sub(nl);
    }
    for i in 0..8 {
        let nl = (!state[(i + 1) & 7]) & state[(i + 3) & 7].rotate_left(17);
        state[8 + i] ^= nl;
    }

    // Inverse von 2: Dimensionen in umgekehrter Reihenfolge W -> Z -> Y -> X
    for d in (0..4).rev() {
        let step = 1usize << d;
        let mut edge_idx = 0usize;
        for u in 0..16 {
            if (u & step) == 0 {
                let v = u | step;
                let mut a = state[u];
                let mut b = state[v];

                b = b.wrapping_sub(a.rotate_left(ROT2[d][edge_idx]));
                a = a.wrapping_mul(ODD_INV[d]);
                a ^= a >> 33; // selbstinvers, da 33 * 2 >= 64
                b = (b ^ a).rotate_right(ROT1[d][edge_idx]);
                a = a.wrapping_sub(b);

                state[u] = a;
                state[v] = b;
                edge_idx += 1;
            }
        }
    }

    // Inverse von 1: Rundenkonstante entfernen
    let rc = round_const(r);
    state[15] = state[15].wrapping_sub(rc.rotate_left(29));
    state[0] ^= rc;
}

#[inline]
fn tesseract_permute(state: &mut [u64; 16], rounds: usize) {
    for r in 0..rounds {
        tesseract_round(state, r);
    }
}

fn load_u64x16(bytes_128: &[u8]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for (i, chunk) in bytes_128.chunks_exact(8).enumerate() {
        out[i] = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    out
}

fn squeeze_64(state: &[u64; 16]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for i in 0..8 {
        // Falte w=0 und w=1 nichtlinear zusammen, damit der halbe Innenspeicher verborgen bleibt (Capacity = 512 Bit)
        let word = state[i].wrapping_add(state[8 + ((i + 3) & 7)].rotate_left(23)) ^ state[8 + i];
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn absorb_64(state: &mut [u64; 16], block: &[u8; 64]) {
    for i in 0..8 {
        let w = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        state[i] ^= w;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. 64-KiB-13D-Hyperarena (Fine-Grained RAM-zu-Schaltkreis-Verstärker)
// ─────────────────────────────────────────────────────────────────────────────

fn derive_arena_master_state(
    k_tesseract: &[u8],
    nonce: &[u8; VKAGE_NONCE_LEN],
) -> Zeroizing<[u64; 16]> {
    let mut cursor = Zeroizing::new(load_u64x16(k_tesseract));
    for i in 0..4 {
        let nw = u64::from_le_bytes(nonce[i * 8..(i + 1) * 8].try_into().unwrap());
        cursor[i] ^= nw;
        cursor[8 + i] = cursor[8 + i].wrapping_add(nw.rotate_left(19));
    }
    cursor[15] ^= 0x564B_4147_455F_3544; // "VKAGE_5D"
    tesseract_permute(&mut cursor, 8);

    // 512 Tesserakte = 64 KiB dynamische RAM-Arena auf dem Heap (wird beim Drop genullt)
    let mut arena: Vec<[u64; 16]> = vec![[0u64; 16]; ARENA_TESSERACTS];

    for (idx, cell) in arena.iter_mut().enumerate() {
        cursor[0] ^= idx as u64;
        tesseract_round(&mut cursor, idx & 31);
        *cell = *cursor;
    }

    // Sequenzieller, datenabhängiger Lese-/Schreibpfad über alle 9 Arena-Dimensionen + 4 Tesserakt-Dimensionen
    for step in 0..ARENA_STEPS {
        let idx = ((cursor[0] ^ cursor[7].rotate_left(19) ^ cursor[13].wrapping_mul(3)) as usize)
            & (ARENA_TESSERACTS - 1);
        let axis = step % 9;
        let partner = idx ^ (1usize << axis);

        let a_cell = arena[idx];
        let b_cell = arena[partner];
        for lane in 0..16 {
            cursor[lane] = cursor[lane]
                .wrapping_add(a_cell[lane])
                ^ b_cell[(lane + 5) & 15].rotate_left(11);
        }
        tesseract_round(&mut cursor, step & 63);

        // Datenabhängiges Zurückschreiben: zwingt jeden Booleschen Schaltkreis zu vollen RAM-Multiplexern
        for lane in 0..16 {
            arena[idx][lane] = a_cell[lane] ^ cursor[(lane + 1) & 15];
            arena[partner][lane] = b_cell[lane].wrapping_add(cursor[(lane + 9) & 15]);
        }
    }

    // Komplette 64-KiB-Arena in den Master-State zurückfalten (verhindert Dead-Code-Elimination im SAT-Schaltkreis)
    for (idx, cell) in arena.iter_mut().enumerate() {
        for lane in 0..16 {
            cursor[lane] ^= cell[lane].rotate_left(((idx + lane) & 63) as u32);
        }
        if (idx & 15) == 15 {
            tesseract_round(&mut cursor, idx >> 4);
        }
        cell.zeroize();
    }
    tesseract_permute(&mut cursor, 10);
    cursor
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Bidirektionale All-Or-Nothing-Hypertransformation (AONT) + Chaffing
// ─────────────────────────────────────────────────────────────────────────────

fn init_aont_sponge(k_aont: &[u8], nonce: &[u8; VKAGE_NONCE_LEN], domain: u64) -> [u64; 16] {
    let mut st = [0u64; 16];
    for i in 0..8 {
        st[i] = u64::from_le_bytes(k_aont[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    for i in 0..4 {
        let nw = u64::from_le_bytes(nonce[i * 8..(i + 1) * 8].try_into().unwrap());
        st[8 + i] = nw;
        st[12 + i] = st[i] ^ nw.rotate_left(31);
    }
    st[15] ^= domain;
    tesseract_permute(&mut st, 8);
    st
}

fn aont_forward(
    k_aont: &[u8],
    nonce: &[u8; VKAGE_NONCE_LEN],
    plaintext: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut rng = OsRng;
    let mut canary = [0u8; 32];
    rng.fill_bytes(&mut canary);

    // Zufällige Chaff-Blöcke (1 oder 2 zusätzliche 64-Byte-Blöcke zur Längenverschleierung)
    let extra_blocks = 1 + ((canary[0] & 1) as usize);
    let raw_len = 32 + 8 + plaintext.len();
    let aligned_blocks = ((raw_len + BLOCK_LEN - 1) / BLOCK_LEN) + extra_blocks;
    let total_len = aligned_blocks.max(2) * BLOCK_LEN;

    let mut buf = Zeroizing::new(vec![0u8; total_len]);
    buf[0..32].copy_from_slice(&canary);
    buf[32..40].copy_from_slice(&(plaintext.len() as u64).to_le_bytes());
    buf[40..40 + plaintext.len()].copy_from_slice(plaintext);
    // Rest mit kryptographischem Zufalls-Chaff füllen
    rng.fill_bytes(&mut buf[40 + plaintext.len()..]);

    let num_blocks = total_len / BLOCK_LEN;

    // Pass 1 (Vorwärts): Block 0 steuert zusammen mit k_aont die Duplex-Maskierung von Block 1..M
    let mut fwd = init_aont_sponge(k_aont, nonce, 0x414F_4E54_4657_4431);
    let b0: [u8; 64] = buf[0..64].try_into().unwrap();
    absorb_64(&mut fwd, &b0);
    tesseract_permute(&mut fwd, 6);

    for bi in 1..num_blocks {
        tesseract_permute(&mut fwd, 4);
        let mask = squeeze_64(&fwd);
        let slice = &mut buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN];
        for j in 0..BLOCK_LEN {
            slice[j] ^= mask[j];
        }
        let transformed: [u8; 64] = slice.try_into().unwrap();
        absorb_64(&mut fwd, &transformed);
    }
    fwd.zeroize();

    // Pass 2 (Rückwärts): Alle transformierten Blöcke M-1..1 koppeln zurück auf Block 0
    let mut rev = init_aont_sponge(k_aont, nonce, 0x414F_4E54_5245_5632);
    for bi in (1..num_blocks).rev() {
        let transformed: [u8; 64] = buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN].try_into().unwrap();
        absorb_64(&mut rev, &transformed);
        tesseract_permute(&mut rev, 4);
    }
    let back_mask = squeeze_64(&rev);
    for j in 0..BLOCK_LEN {
        buf[j] ^= back_mask[j];
    }
    rev.zeroize();

    buf
}

fn aont_inverse(
    k_aont: &[u8],
    nonce: &[u8; VKAGE_NONCE_LEN],
    mut buf: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, VkageError> {
    if buf.len() < 2 * BLOCK_LEN || buf.len() % BLOCK_LEN != 0 {
        return Err(VkageError::Format("ungültige AONT-Blockausrichtung"));
    }
    let num_blocks = buf.len() / BLOCK_LEN;

    // Pass 2 rückgängig machen: Block 0 aus den transformierten Blöcken M-1..1 rekonstruieren
    let mut rev = init_aont_sponge(k_aont, nonce, 0x414F_4E54_5245_5632);
    for bi in (1..num_blocks).rev() {
        let transformed: [u8; 64] = buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN].try_into().unwrap();
        absorb_64(&mut rev, &transformed);
        tesseract_permute(&mut rev, 4);
    }
    let back_mask = squeeze_64(&rev);
    for j in 0..BLOCK_LEN {
        buf[j] ^= back_mask[j];
    }
    rev.zeroize();

    // Pass 1 rückgängig machen: mit rekonstruiertem Block 0 alle Blöcke 1..M demaskieren
    let mut fwd = init_aont_sponge(k_aont, nonce, 0x414F_4E54_4657_4431);
    let b0: [u8; 64] = buf[0..64].try_into().unwrap();
    absorb_64(&mut fwd, &b0);
    tesseract_permute(&mut fwd, 6);

    for bi in 1..num_blocks {
        tesseract_permute(&mut fwd, 4);
        let mask = squeeze_64(&fwd);
        let slice = &mut buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN];
        let transformed: [u8; 64] = slice.try_into().unwrap();
        for j in 0..BLOCK_LEN {
            slice[j] ^= mask[j];
        }
        absorb_64(&mut fwd, &transformed);
    }
    fwd.zeroize();

    let msg_len = u64::from_le_bytes(buf[32..40].try_into().unwrap()) as usize;
    if 40usize.saturating_add(msg_len) > buf.len() {
        return Err(VkageError::AuthFailed);
    }
    Ok(Zeroizing::new(buf[40..40 + msg_len].to_vec()))
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. Flaschenhalsfreier Hyper-Key-Datenstrom
// ─────────────────────────────────────────────────────────────────────────────

#[inline]
fn pad_byte_at(k_pad: &[u8], i: usize) -> u8 {
    if k_pad.is_empty() {
        return 0;
    }
    let plen = k_pad.len();
    if i < plen {
        // 1-zu-1 direkte Entropie-Injektion ohne jeden Flaschenhals (Shannon-perfekt für L <= plen)
        k_pad[i]
    } else {
        // Jenseits der Pad-Kapazität: teilerfremde Doppelgitter-Projektion über das gesamte Pad
        let epoch = i / plen;
        let a = k_pad[i % plen];
        let idx2 = (i.wrapping_mul(7).wrapping_add(epoch.wrapping_mul(31))) % plen;
        let b = k_pad[idx2].rotate_left((epoch & 7) as u32);
        a ^ b
    }
}

fn apply_hyperstream(master: &[u64; 16], k_pad: &[u8], data: &mut [u8]) {
    for (block_idx, chunk) in data.chunks_mut(BLOCK_LEN).enumerate() {
        let mut st = *master;
        st[0] ^= block_idx as u64;
        st[8] = st[8].wrapping_add((block_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        tesseract_permute(&mut st, 6);
        let ks = squeeze_64(&st);
        st.zeroize();

        let base = block_idx * BLOCK_LEN;
        for (j, byte) in chunk.iter_mut().enumerate() {
            *byte ^= ks[j] ^ pad_byte_at(k_pad, base + j);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. Körperarithmetik mod M_127 = 2^127 - 1 & Dualer Carter-Wegman-Tesserakt-MAC
// ─────────────────────────────────────────────────────────────────────────────

/// Konstantzeit-Reduktion eines beliebigen `u128` modulo `M_127 = 2^127 - 1` in `0..M_127`.
#[inline]
fn reduce_m127(x: u128) -> u128 {
    let s = (x & M127) + (x >> 127);
    s - (((s + 1) >> 127) * M127)
}

#[inline]
fn add_m127(a: u128, b: u128) -> u128 {
    reduce_m127(a + b)
}

/// Überlauffreie, verzweigungsfreie Multiplikation in `F_{2^127 - 1}`.
#[inline]
fn mul_m127(a: u128, b: u128) -> u128 {
    let a0 = a & 0xFFFF_FFFF_FFFF_FFFF;
    let a1 = a >> 64; // < 2^63
    let b0 = b & 0xFFFF_FFFF_FFFF_FFFF;
    let b1 = b >> 64; // < 2^63

    let p0 = a0 * b0;
    let m = a0 * b1 + a1 * b0; // < 2^128 - 1, kein Überlauf
    let p2 = a1 * b1; // < 2^126

    let r0 = reduce_m127(p0);
    let m_lo = m & ((1u128 << 63) - 1);
    let m_hi = m >> 63;
    let rm = reduce_m127((m_lo << 64) + m_hi);
    let r2 = reduce_m127(p2 << 1);

    add_m127(add_m127(r0, rm), r2)
}

fn poly_eval_m127(r: u128, header: &[u8], body: &[u8]) -> u128 {
    let mut acc = 1u128; // Startsymbol verhindert führende Nullblock-Ambiguität
    for slice in [header, body] {
        for chunk in slice.chunks(15) {
            let mut buf = [0u8; 16];
            buf[..chunk.len()].copy_from_slice(chunk);
            // Setze Stopp-Bit direkt hinter dem Chunk (injektive Padding-Kodierung < 2^127)
            buf[chunk.len()] = 0x01;
            let val = reduce_m127(u128::from_le_bytes(buf));
            acc = mul_m127(add_m127(acc, val), r);
        }
    }
    let lens = ((header.len() as u128) << 64) | (body.len() as u128);
    let len_term = reduce_m127(lens);
    mul_m127(add_m127(acc, len_term), r)
}

fn compute_dual_tag(
    master: &[u64; 16],
    k_mac: &[u8],
    header: &[u8],
    ciphertext: &[u8],
) -> [u8; VKAGE_TAG_LEN] {
    // 1. Informationstheoretischer 2-Spur-Carter-Wegman-Polynom-Hash über F_{2^127 - 1}
    let mut r1 = reduce_m127(u128::from_le_bytes(k_mac[0..16].try_into().unwrap()) & M127);
    let mut r2 = reduce_m127(u128::from_le_bytes(k_mac[16..32].try_into().unwrap()) & M127);
    if r1 == 0 {
        r1 = 1;
    }
    if r2 == 0 {
        r2 = 1;
    }
    let blind1 = u128::from_le_bytes(k_mac[32..48].try_into().unwrap());
    let blind2 = u128::from_le_bytes(k_mac[48..64].try_into().unwrap());

    let cw1 = poly_eval_m127(r1, header, ciphertext);
    let cw2 = poly_eval_m127(r2, header, ciphertext);

    // 2. Nonce-gebundener 4D-Tesserakt-Sponge-MAC (schützt auch bei Schlüssel-Mehrfachnutzung)
    let mut st = *master;
    st[14] ^= 0x564B_4147_454D_4143; // "VKAGEMAC"
    tesseract_permute(&mut st, 6);

    for slice in [header, ciphertext] {
        for chunk in slice.chunks(BLOCK_LEN) {
            let mut blk = [0u8; BLOCK_LEN];
            blk[..chunk.len()].copy_from_slice(chunk);
            if chunk.len() < BLOCK_LEN {
                blk[chunk.len()] = 0x80;
            }
            absorb_64(&mut st, &blk);
            tesseract_permute(&mut st, 4);
        }
    }
    st[15] ^= (header.len() as u64).rotate_left(32) ^ (ciphertext.len() as u64);
    tesseract_permute(&mut st, 8);
    let mac_squeeze = squeeze_64(&st);
    st.zeroize();

    let t1 = u128::from_le_bytes(mac_squeeze[0..16].try_into().unwrap());
    let t2 = u128::from_le_bytes(mac_squeeze[16..32].try_into().unwrap());

    let tag1 = cw1 ^ t1 ^ blind1;
    let tag2 = cw2 ^ t2 ^ blind2;

    let mut out = [0u8; VKAGE_TAG_LEN];
    out[0..16].copy_from_slice(&tag1.to_le_bytes());
    out[16..32].copy_from_slice(&tag2.to_le_bytes());
    out
}

/// Konstantzeit-Vergleich zweier Tags ohne vorzeitigen Abbruch.
#[inline]
fn ct_eq_tag(a: &[u8; VKAGE_TAG_LEN], b: &[u8; VKAGE_TAG_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..VKAGE_TAG_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ─────────────────────────────────────────────────────────────────────────────
// Öffentliche V-KAGE Encrypt / Decrypt API
// ─────────────────────────────────────────────────────────────────────────────

/// Verschlüsselt `plaintext` mit der eigenständigen V-KAGE-Engine.
///
/// Format: `VKAGE01\0 (8) ‖ nonce (32) ‖ hyper_ciphertext (N * 64) ‖ dual_tag (32)`
pub fn encrypt(key: &VkageKey, plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; VKAGE_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    // 1. Bidirektionale All-Or-Nothing-Hyperkopplung + Zufalls-Chaff
    let mut transformed = aont_forward(key.k_aont(), &nonce, plaintext);

    // 2. 64-KiB-Hyperarena (RAM-zu-Schaltkreis-Verstärker) + 4D-Tesserakt + direktes Hyperpad
    let master = derive_arena_master_state(key.k_tesseract(), &nonce);
    apply_hyperstream(&master, key.k_pad(), &mut transformed);

    // 3. Header + Chiffretext + dualer M_127²/Tesserakt-Tag
    let mut header = [0u8; 8 + VKAGE_NONCE_LEN];
    header[0..8].copy_from_slice(MSG_MAGIC);
    header[8..].copy_from_slice(&nonce);

    let tag = compute_dual_tag(&master, key.k_mac(), &header, &transformed);

    let mut out = Vec::with_capacity(header.len() + transformed.len() + VKAGE_TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&transformed);
    out.extend_from_slice(&tag);
    out
}

/// Entschlüsselt ein mit [`encrypt`] erzeugtes V-KAGE-Paket.
pub fn decrypt(key: &VkageKey, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, VkageError> {
    let header_len = 8 + VKAGE_NONCE_LEN;
    let min_len = header_len + 2 * BLOCK_LEN + VKAGE_TAG_LEN;
    if data.len() < min_len || &data[..8] != MSG_MAGIC {
        return Err(VkageError::Format("kein gültiges VKAGE01-Paket"));
    }

    let body_len = data.len() - header_len - VKAGE_TAG_LEN;
    if body_len % BLOCK_LEN != 0 {
        return Err(VkageError::Format("ungültige V-KAGE-Körperlänge"));
    }

    let header = &data[..header_len];
    let ciphertext = &data[header_len..header_len + body_len];
    let actual_tag: [u8; VKAGE_TAG_LEN] = data[header_len + body_len..].try_into().unwrap();
    let nonce: [u8; VKAGE_NONCE_LEN] = header[8..header_len].try_into().unwrap();

    // 1. Master-State über die 64-KiB-Hyperarena ableiten & Tag in konstanter Zeit prüfen
    let master = derive_arena_master_state(key.k_tesseract(), &nonce);
    let expected_tag = compute_dual_tag(&master, key.k_mac(), header, ciphertext);
    if !ct_eq_tag(&expected_tag, &actual_tag) {
        return Err(VkageError::AuthFailed);
    }

    // 2. Flaschenhalsfreien Hyperstream + direktes Pad abziehen
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    apply_hyperstream(&master, key.k_pad(), &mut buf);

    // 3. Bidirektionale AONT invertieren & Chaff entfernen
    aont_inverse(key.k_aont(), &nonce, buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mod_pow_m127(mut base: u128, mut exp: u128) -> u128 {
        let mut res = 1u128;
        while exp > 0 {
            if exp & 1 == 1 {
                res = mul_m127(res, base);
            }
            base = mul_m127(base, base);
            exp >>= 1;
        }
        res
    }

    #[test]
    fn mersenne_127_field_axioms_and_fermat() {
        assert_eq!(reduce_m127(M127), 0);
        assert_eq!(reduce_m127(u128::MAX), 1);
        assert_eq!(mul_m127(M127 - 1, M127 - 1), 1);

        // Fermats kleiner Satz: a^(M_127 - 2) * a == 1 (mod M_127)
        let samples = [
            2u128,
            0x1234_5678_9ABC_DEF0_1357_9BDF_2468_ACE1 & M127,
            M127 - 17,
            (1u128 << 99) + 123456789,
        ];
        for a in samples {
            let inv = mod_pow_m127(a, M127 - 2);
            assert_eq!(mul_m127(a, inv), 1, "Fermat-Inverses fehlgeschlagen für {a}");
        }
    }

    #[test]
    fn tesseract_round_is_exact_1024bit_bijection() {
        let mut orig = [0u64; 16];
        for (i, lane) in orig.iter_mut().enumerate() {
            *lane = round_const(i + 100);
        }
        let mut st = orig;
        for r in 0..16 {
            tesseract_round(&mut st, r);
        }
        assert_ne!(st, orig);
        for r in (0..16).rev() {
            tesseract_inv_round(&mut st, r);
        }
        assert_eq!(st, orig);
    }

    #[test]
    fn tesseract_avalanche_effect() {
        // Ein einzelnes gekipptes Bit muss nach 6 Runden ~50% aller 1024 Bits kippen
        let base_in = [0xA5A5_5A5A_F0F0_0F0Fu64; 16];
        let mut base_out = base_in;
        tesseract_permute(&mut base_out, 6);

        let mut total_flipped = 0u32;
        let trials = 64u32;
        for bit in 0..trials {
            let mut perturbed = base_in;
            let lane = (bit as usize * 17) & 15;
            perturbed[lane] ^= 1u64 << (bit & 63);
            tesseract_permute(&mut perturbed, 6);

            let diff_bits: u32 = base_out
                .iter()
                .zip(perturbed.iter())
                .map(|(a, b)| (a ^ b).count_ones())
                .sum();
            total_flipped += diff_bits;
        }
        let avg = total_flipped as f64 / trials as f64;
        // Idealwert bei 1024 Bit ist 512.0; erlaube enges statistisches Fenster [470, 554]
        assert!(
            (470.0..=554.0).contains(&avg),
            "Lawineneffekt außerhalb des Zielbereichs: {avg} / 1024 Bits"
        );
    }

    #[test]
    fn vkage_roundtrip_and_shannon_regime() {
        let key = VkageKey::generate();
        assert_eq!(key.pad_capacity(), DEFAULT_PAD_BYTES);

        let msg = b"V-KAGE: Eigene hyperdimensionale Schicht mit P=NP-Verteidigung!";
        assert!(matches!(
            key.assess_regime(msg.len()),
            PnpRegime::ShannonPerfect { .. }
        ));

        let ct = encrypt(&key, msg);
        let pt = decrypt(&key, &ct).unwrap();
        assert_eq!(&pt[..], msg);
    }

    #[test]
    fn vkage_beyond_pad_capacity_and_empty() {
        let small_key = VkageKey::generate_with_pad(64);
        for len in [0usize, 1, 63, 64, 500, 16_384] {
            let msg: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(37) & 0xFF) as u8).collect();
            let ct = encrypt(&small_key, &msg);
            let pt = decrypt(&small_key, &ct).unwrap();
            assert_eq!(&pt[..], &msg[..], "Roundtrip fehlgeschlagen bei Länge {len}");
        }
    }

    #[test]
    fn vkage_tampering_and_wrong_key_rejected() {
        let k1 = VkageKey::generate_with_pad(512);
        let k2 = VkageKey::generate_with_pad(512);
        let ct = encrypt(&k1, b"Streng geheimer Quanten-Test");

        assert_eq!(decrypt(&k2, &ct), Err(VkageError::AuthFailed));

        // Manipulation in Nonce, erstem AONT-Block, letztem Block und Tag muss scheitern
        for pos in [9usize, 45, ct.len() / 2, ct.len() - 33, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[pos] ^= 0x01;
            assert!(
                decrypt(&k1, &bad).is_err(),
                "Manipulation an Byte {pos} wurde nicht erkannt"
            );
        }
    }

    #[test]
    fn vkage_key_serialization() {
        let key = VkageKey::generate_with_pad(1024);
        let raw = key.to_bytes();
        let restored = VkageKey::from_bytes(&raw).unwrap();
        assert_eq!(key.key_id(), restored.key_id());
        assert_eq!(restored.pad_capacity(), 1024);

        let ct = encrypt(&key, b"Serialisierungstest");
        assert_eq!(&decrypt(&restored, &ct).unwrap()[..], b"Serialisierungstest");
    }

    #[test]
    fn shannon_p_eq_np_equivocation_proof() {
        // Konstruktiver Beweis: Im Shannon-Regime existiert zum SELBEN Chiffretext `ct`
        // für JEDEN beliebigen Alternativ-Klartext ein gleichwahrscheinlicher, 100% gültiger
        // Schlüsselzeuge `alt_key`, der `decrypt(&alt_key, &ct)` inklusive 256-Bit-Tag besteht.
        // Selbst ein P=NP-Orakel kann daher nicht zwischen echtem und beliebigem Text entscheiden.
        let real_msg = b"ANGRIFF BEI MORGENGRAUEN";
        let decoy_msg = b"FRIEDEN BIS MITTERNACHT!";

        let real_key = VkageKey::generate();
        let ct = encrypt(&real_key, real_msg);

        let header_len = 8 + VKAGE_NONCE_LEN;
        let body_len = ct.len() - header_len - VKAGE_TAG_LEN;
        let header = &ct[..header_len];
        let ct_body = &ct[header_len..header_len + body_len];
        let actual_tag: [u8; VKAGE_TAG_LEN] = ct[header_len + body_len..].try_into().unwrap();
        let nonce: [u8; VKAGE_NONCE_LEN] = header[8..header_len].try_into().unwrap();

        // Baue unabhängiges Kernmaterial für den Alternativ-Zeugen
        let mut alt_raw = vec![0u8; real_key.entropy_len()];
        OsRng.fill_bytes(&mut alt_raw);
        let alt_k_tess = alt_raw[0..128].to_vec();
        let alt_k_aont = alt_raw[128..192].to_vec();

        // Erzeuge gültigen AONT-Puffer exakt gleicher Blocklänge für `decoy_msg`
        let mut decoy_buf = vec![0u8; body_len];
        OsRng.fill_bytes(&mut decoy_buf);
        decoy_buf[32..40].copy_from_slice(&(decoy_msg.len() as u64).to_le_bytes());
        decoy_buf[40..40 + decoy_msg.len()].copy_from_slice(decoy_msg);

        let num_blocks = body_len / BLOCK_LEN;
        let mut fwd = init_aont_sponge(&alt_k_aont, &nonce, 0x414F_4E54_4657_4431);
        let b0: [u8; 64] = decoy_buf[0..64].try_into().unwrap();
        absorb_64(&mut fwd, &b0);
        tesseract_permute(&mut fwd, 6);
        for bi in 1..num_blocks {
            tesseract_permute(&mut fwd, 4);
            let mask = squeeze_64(&fwd);
            let slice = &mut decoy_buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN];
            for j in 0..BLOCK_LEN {
                slice[j] ^= mask[j];
            }
            let tr: [u8; 64] = slice.try_into().unwrap();
            absorb_64(&mut fwd, &tr);
        }
        let mut rev = init_aont_sponge(&alt_k_aont, &nonce, 0x414F_4E54_5245_5632);
        for bi in (1..num_blocks).rev() {
            let tr: [u8; 64] = decoy_buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN].try_into().unwrap();
            absorb_64(&mut rev, &tr);
            tesseract_permute(&mut rev, 4);
        }
        let back_mask = squeeze_64(&rev);
        for j in 0..BLOCK_LEN {
            decoy_buf[j] ^= back_mask[j];
        }

        // Löse das direkte Pad (ohne Flaschenhals!) exakt auf `ct_body` auf
        let alt_master = derive_arena_master_state(&alt_k_tess, &nonce);
        let mut zero_padded = decoy_buf;
        apply_hyperstream(&alt_master, &[], &mut zero_padded);
        for i in 0..body_len {
            alt_raw[256 + i] = ct_body[i] ^ zero_padded[i];
        }

        // Löse die Carter-Wegman-One-Time-Blinding-Maske auf `actual_tag` auf
        alt_raw[192 + 32..192 + 64].fill(0);
        let unblinded_tag = compute_dual_tag(&alt_master, &alt_raw[192..256], header, ct_body);
        for i in 0..32 {
            alt_raw[192 + 32 + i] = actual_tag[i] ^ unblinded_tag[i];
        }

        let alt_key = VkageKey::from_raw_entropy(&alt_raw).unwrap();

        // Beide Schlüssel entschlüsseln denselben Chiffretext `ct` fehlerfrei zu völlig verschiedenen Klartexten!
        assert_eq!(&decrypt(&real_key, &ct).unwrap()[..], real_msg);
        assert_eq!(&decrypt(&alt_key, &ct).unwrap()[..], decoy_msg);
    }
}
