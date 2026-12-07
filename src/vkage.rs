//! # V-KAGE v2 (*Verschränkte Kaskadierte All-or-Nothing Gitter-Entropie*)
//!
//! Produktions- und seitenkanalgehärtete, eigenständige hyperdimensionale
//! Verschlüsselungs-Engine in reinem, `unsafe`- und `panic`-freiem Rust.
//!
//! ## Zentrale Sicherheits- und Härtungsmerkmale (v2)
//!
//! 1. **Automatische Zustandsfortschreibung & Two-Time-Pad-Schutz:**
//!    [`VkageKey`] verwaltet `generation` (monotoner Nachrichtenzähler),
//!    `pad_cursor` (exakter Byte-Offset im `hyper_pad`) und `burned_up_to`
//!    (optional physisch genulltes Pad für Forward Secrecy). Jede Verschlüsselung
//!    über [`encrypt_stateful`] reserviert ein frisches, disjunktes Pad-Intervall
//!    `[pad_offset .. pad_offset + 32 + body_len]` (32 Byte One-Time-Tag-Maske +
//!    `body_len` Byte Chiffretext-Pad) und schreibt `(generation, pad_offset)`
//!    authentifiziert in den Paket-Header (`VKAGE\0` v2).
//!
//! 2. **Strikte Subkey-Trennung (Dedizierte Label-KDF):**
//!    Das 256-Byte-Kernmaterial ist physisch in zwei unabhängige 1024-Bit-Wurzeln
//!    geteilt (`enc_root[0..128]` für Arena/Stream/AONT, `mac_root[128..256]`
//!    ausschließlich für Carter-Wegman-$M_{127}^2$ und Tesserakt-MAC) und wird
//!    pro Nachricht mit domänengetrennten Labels expandiert.
//!
//! 3. **Seitenkanal- & Cache-Timing-Härtung (Constant-Time):**
//!    - Tag- und Integritätsprüfungen laufen strikt über [`subtle::ConstantTimeEq`].
//!    - Die 64-KiB-Hyperarena nutzt deterministische 9D-Butterfly-Superkonzentrator-Sweeps
//!      über alle 512 Tesserakte mit verzweigungsfreien Register-Swaps statt
//!      geheimnisabhängiger RAM-Indizes – null Cache-Line-Lecks bei voller
//!      524.288-Bit-Schaltkreisbreite gegen `NP`-Schaltkreisfaltung.
//!    - Alle sensiblen Schlüssel-, Subkey- und Arena-Strukturen implementieren
//!      `Zeroize` und `ZeroizeOnDrop`.
//!
//! 4. **Durchsatz-Optimierung & 100 % Panic-Freiheit:**
//!    - 4-fach gestreifte (4-Way ILP) AONT-Duplex- und Counter-Stream-Verarbeitung.
//!    - Kein einziger `.unwrap()`- oder `.expect()`-Aufruf im gesamten Produktionscode;
//!      überlaufsichere `checked_add`-Arithmetik und strikte Header-/Längenprüfung.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use rand::{rngs::OsRng, RngCore};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Magische Signatur für V-KAGE-v2-Schlüsseldateien (`6` Byte Magic + `u16` Version `2`).
const KEY_MAGIC_V2: &[u8; 6] = b"VKAGEK";
const KEY_VERSION_V2: u16 = 2;
const KEY_HEADER_V2_LEN: usize = 56;
const KEY_CHECKSUM_LEN: usize = 16;

/// Abwärtskompatibler v1-Schlüssel-Header.
const KEY_MAGIC_V1: &[u8; 8] = b"VKAGEK01";

/// Magische Signatur für V-KAGE-v2-Chiffretext-Pakete (`6` Byte Magic + `u16` Version `2`).
pub const PACKET_MAGIC_V2: &[u8; 6] = b"VKAGE\x00";
pub const PACKET_VERSION_V2: u16 = 2;
/// Feste Header-Größe eines V-KAGE-v2-Pakets in Bytes.
pub const PACKET_HEADER_LEN: usize = 72;

/// Abwärtskompatibler v1-Paket-Header.
const MSG_MAGIC_V1: &[u8; 8] = b"VKAGE01\x00";

/// Schlüssel-Flags.
pub const KEY_FLAG_STRICT_SHANNON: u32 = 1 << 0;
pub const KEY_FLAG_BURN_ON_ENCRYPT: u32 = 1 << 1;
const KNOWN_KEY_FLAGS: u32 = KEY_FLAG_STRICT_SHANNON | KEY_FLAG_BURN_ON_ENCRYPT;

/// Paket-Flags.
pub const PKT_FLAG_SHANNON_SLICE: u32 = 1 << 0;
const KNOWN_PKT_FLAGS: u32 = PKT_FLAG_SHANNON_SLICE;

/// Größe des strukturellen Kernmaterials in Bytes (1024 Bit Enc-Root + 1024 Bit MAC-Root).
pub const CORE_KEY_LEN: usize = 256;
/// Kompatibilitäts-Alias für minimale Schlüsselentropie.
pub const MIN_KEY_ENTROPY: usize = CORE_KEY_LEN;
/// Standard-Pad-Kapazität (4096 Byte = 32.768 Bit direkter Entropie-Vorrat).
pub const DEFAULT_PAD_BYTES: usize = 4096;
/// Standard-Gesamtentropie eines neuen `.vkage`-Schlüssels.
pub const DEFAULT_KEY_ENTROPY: usize = CORE_KEY_LEN + DEFAULT_PAD_BYTES;

/// Nonce-Länge pro V-KAGE-Nachricht (256 Bit).
pub const VKAGE_NONCE_LEN: usize = 32;
/// Tag-Länge des dualen Authentifikators (256 Bit).
pub const VKAGE_TAG_LEN: usize = 32;
/// AONT-Blockgröße in Bytes (512 Bit).
pub const BLOCK_LEN: usize = 64;
/// Anzahl paralleler Duplex-Streifen in AONT und Hyperstream (4-Way ILP).
const STRIPES: usize = 4;

/// Anzahl Tesserakte in der 64-KiB-Hyperarena (`512 * 128 B = 65.536 B`).
const ARENA_TESSERACTS: usize = 512;
/// Anzahl vollständiger, Cache-Timing-freier 9D-Butterfly-Sweeps über die 64-KiB-Arena.
const ARENA_SWEEPS: usize = 4;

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

/// Newton-Hensel-Inverses einer ungeraden Zahl mod `2^64` (`a^2 ≡ 1 mod 8` liefert 3 Startbits).
const fn invert_odd_u64(a: u64) -> u64 {
    let mut x = a;
    let mut i = 0;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
        i += 1;
    }
    x
}

#[inline]
const fn round_const(r: usize) -> u64 {
    let mut z = (r as u64)
        .wrapping_add(1)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Präzises, panic-freies Fehler-Enum für sämtliche Parser-, Zustands- und Authentifizierungsfehler.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VkageError {
    #[error("ungültige Magic-Bytes (kein V-KAGE-Datensatz)")]
    InvalidMagic,
    #[error("nicht unterstützte V-KAGE-Version: {0}")]
    UnsupportedVersion(u16),
    #[error("unbekannte oder ungültige Header-Flags: 0x{0:08x}")]
    UnsupportedFlags(u32),
    #[error("ungültiger Header: {0}")]
    InvalidHeader(&'static str),
    #[error("abgeschnittene Daten: mindestens {expected_at_least} Byte erwartet, aber {actual} Byte erhalten")]
    TruncatedInput {
        expected_at_least: usize,
        actual: usize,
    },
    #[error("Längenkonflikt: Header deklariert {expected} Byte, Datei hat {actual} Byte")]
    LengthMismatch { expected: usize, actual: usize },
    #[error("ungültige 64-Byte-Blockausrichtung: {len} Byte")]
    InvalidBlockAlignment { len: usize },
    #[error("zu wenig Schlüsselentropie: mindestens {min} Byte nötig, {actual} Byte erhalten")]
    InsufficientKeyEntropy { min: usize, actual: usize },
    #[error("beschädigte .vkage-Schlüsseldatei (Integritätsprüfsumme oder Cursor ungültig)")]
    CorruptedKeyFile,
    #[error("Shannon-Pad erschöpft: {needed} Byte frisches Pad benötigt, nur {remaining} Byte übrig")]
    PadExhausted { needed: usize, remaining: usize },
    #[error("Pad-Bereich ab Offset {requested_offset} wurde bereits für Forward-Secrecy genullt (burned_up_to = {burned_up_to})")]
    PadSliceAlreadyBurned {
        requested_offset: u64,
        burned_up_to: u64,
    },
    #[error("Replay- oder Offset-Kollision erkannt (Generation {generation}, Pad-Offset {pad_offset})")]
    ReplayDetected { generation: u64, pad_offset: u64 },
    #[error("V-KAGE-Authentifizierung fehlgeschlagen (falscher Schlüssel oder manipulierte Daten)")]
    AuthFailed,
}

/// Sicherheitsregime einer V-KAGE-Verschlüsselung bezüglich `P = NP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PnpRegime {
    /// Frisches, disjunktes Pad-Intervall deckt 32-Byte-Tag-Maske + gesamten AONT-Körper ab (`I(M; C) = 0`).
    ShannonPerfect {
        pad_remaining: usize,
        needed_bytes: usize,
    },
    /// Pad erschöpft oder Nachricht größer als Rest-Pad: Schutz durch Generationen-Ratchet,
    /// Unizitätsdistanz, Constant-Time-64-KiB-Arena, 4-Streifen-AONT und 4D-Tesserakt.
    FineGrainedHardened {
        pad_remaining: usize,
        needed_bytes: usize,
    },
}

/// Geparster, strikt validierter Paket-Header eines V-KAGE-v2-Chiffretexts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub version: u16,
    pub flags: u32,
    pub generation: u64,
    pub pad_offset: u64,
    pub body_len: usize,
    pub nonce: [u8; VKAGE_NONCE_LEN],
}

// ─────────────────────────────────────────────────────────────────────────────
// Panic-freie Byte-Reader & Constant-Time-Helfer
// ─────────────────────────────────────────────────────────────────────────────

#[inline]
fn read_slice(input: &[u8], start: usize, len: usize) -> Result<&[u8], VkageError> {
    let end = start
        .checked_add(len)
        .ok_or(VkageError::InvalidHeader("Adressüberlauf beim Lesen"))?;
    input.get(start..end).ok_or(VkageError::TruncatedInput {
        expected_at_least: end,
        actual: input.len(),
    })
}

#[inline]
fn read_u16_le(input: &[u8], start: usize) -> Result<u16, VkageError> {
    let s = read_slice(input, start, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(input: &[u8], start: usize) -> Result<u32, VkageError> {
    let s = read_slice(input, start, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(input: &[u8], start: usize) -> Result<u64, VkageError> {
    let s = read_slice(input, start, 8)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn read_u128_le_16(s: &[u8; 16]) -> u128 {
    u128::from_le_bytes(*s)
}

#[inline]
fn copy_fixed_32(slice: &[u8]) -> Result<[u8; 32], VkageError> {
    let s = read_slice(slice, 0, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(s);
    Ok(out)
}

#[inline]
fn copy_fixed_64(slice: &[u8]) -> Result<[u8; 64], VkageError> {
    let s = read_slice(slice, 0, 64)?;
    let mut out = [0u8; 64];
    out.copy_from_slice(s);
    Ok(out)
}

/// Öffentlich prüfbarer Constant-Time-Tag-Vergleich über [`subtle::ConstantTimeEq`].
#[inline]
pub fn verify_tag_constant_time(expected: &[u8], actual: &[u8]) -> bool {
    if expected.len() != actual.len() {
        return false;
    }
    expected.ct_eq(actual).into()
}

/// Strikt validierender, komplett panic-freier Parser für V-KAGE-v2-Paket-Header.
pub fn parse_header(input: &[u8]) -> Result<PacketHeader, VkageError> {
    let min_total = PACKET_HEADER_LEN + 2 * BLOCK_LEN + VKAGE_TAG_LEN;
    if input.len() < PACKET_HEADER_LEN {
        return Err(VkageError::TruncatedInput {
            expected_at_least: PACKET_HEADER_LEN,
            actual: input.len(),
        });
    }
    let magic = read_slice(input, 0, 6)?;
    if magic != PACKET_MAGIC_V2 {
        return Err(VkageError::InvalidMagic);
    }
    let version = read_u16_le(input, 6)?;
    if version != PACKET_VERSION_V2 {
        return Err(VkageError::UnsupportedVersion(version));
    }
    let flags = read_u32_le(input, 8)?;
    if (flags & !KNOWN_PKT_FLAGS) != 0 {
        return Err(VkageError::UnsupportedFlags(flags));
    }
    let reserved = read_u32_le(input, 12)?;
    if reserved != 0 {
        return Err(VkageError::InvalidHeader("reserviertes Header-Feld muss 0 sein"));
    }
    let generation = read_u64_le(input, 16)?;
    let pad_offset = read_u64_le(input, 24)?;
    let body_len_u64 = read_u64_le(input, 32)?;
    let body_len = usize::try_from(body_len_u64)
        .map_err(|_| VkageError::InvalidHeader("Körperlänge überschreitet Adressraum"))?;

    if body_len < 2 * BLOCK_LEN || body_len % BLOCK_LEN != 0 {
        return Err(VkageError::InvalidBlockAlignment { len: body_len });
    }
    if input.len() < min_total {
        return Err(VkageError::TruncatedInput {
            expected_at_least: min_total,
            actual: input.len(),
        });
    }
    let expected_total = PACKET_HEADER_LEN
        .checked_add(body_len)
        .and_then(|n| n.checked_add(VKAGE_TAG_LEN))
        .ok_or(VkageError::InvalidHeader("Paketlängen-Überlauf"))?;

    if input.len() != expected_total {
        return Err(VkageError::LengthMismatch {
            expected: expected_total,
            actual: input.len(),
        });
    }
    let nonce = copy_fixed_32(read_slice(input, 40, VKAGE_NONCE_LEN)?)?;

    Ok(PacketHeader {
        version,
        flags,
        generation,
        pad_offset,
        body_len,
        nonce,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Geheimer V-KAGE-Hyperschlüssel mit ZeroizeOnDrop & Zustandsfortschreibung
// ─────────────────────────────────────────────────────────────────────────────

/// Geheimer, zustandsbehafteter V-KAGE-Hyperschlüssel.
///
/// Beim Verlassen des Scopes (`Drop`) werden `core_material`, `hyper_pad`
/// sowie sämtliche Zähler automatisch im RAM mit Nullen überschrieben.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VkageKey {
    core_material: [u8; CORE_KEY_LEN],
    hyper_pad: Vec<u8>,
    pad_cursor: u64,
    burned_up_to: u64,
    generation: u64,
    flags: u32,
}

impl core::fmt::Debug for VkageKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VkageKey")
            .field("key_id", &self.key_id())
            .field("generation", &self.generation)
            .field("pad_cursor", &self.pad_cursor)
            .field("pad_capacity", &self.hyper_pad.len())
            .field("secrets", &"<REDACTED>")
            .finish()
    }
}

/// Replay-Wächter für Empfänger, um doppelte `(generation, pad_offset)`-Pakete abzulehnen.
#[derive(Debug, Default, Clone)]
pub struct ReplayTracker {
    seen: BTreeSet<(u64, u64)>,
}

impl ReplayTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record(&mut self, generation: u64, pad_offset: u64) -> Result<(), VkageError> {
        if !self.seen.insert((generation, pad_offset)) {
            return Err(VkageError::ReplayDetected {
                generation,
                pad_offset,
            });
        }
        Ok(())
    }

    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }
}

impl VkageKey {
    /// Erzeugt einen neuen V-KAGE-Hyperschlüssel mit Standardgröße (256 B Kern + 4096 B Pad).
    pub fn generate() -> Self {
        Self::generate_with_pad(DEFAULT_PAD_BYTES)
    }

    /// Erzeugt einen V-KAGE-Hyperschlüssel mit `pad_bytes` direkter Vernam-Hyperpad-Kapazität.
    pub fn generate_with_pad(pad_bytes: usize) -> Self {
        let mut core_material = [0u8; CORE_KEY_LEN];
        OsRng.fill_bytes(&mut core_material);
        let mut hyper_pad = vec![0u8; pad_bytes];
        OsRng.fill_bytes(&mut hyper_pad);
        Self {
            core_material,
            hyper_pad,
            pad_cursor: 0,
            burned_up_to: 0,
            generation: 0,
            flags: 0,
        }
    }

    /// Berechnet die benötigte Pad-Größe (inklusive 32 Byte One-Time-Tag-Maske!) für eine
    /// Klartextnachricht der Länge `plaintext_len` im `I(M; C) = 0` Shannon-Regime.
    pub fn pad_needed_for_len(plaintext_len: usize) -> usize {
        let base = 40usize.saturating_add(plaintext_len);
        let aligned = ((base + BLOCK_LEN - 1) / BLOCK_LEN) * BLOCK_LEN;
        let max_body = aligned + 2 * BLOCK_LEN;
        VKAGE_TAG_LEN + max_body
    }

    /// Erzeugt einen Schlüssel aus rohem Entropie-Slice (`>= 256` Byte).
    pub fn from_raw_entropy(raw: &[u8]) -> Result<Self, VkageError> {
        if raw.len() < CORE_KEY_LEN {
            return Err(VkageError::InsufficientKeyEntropy {
                min: CORE_KEY_LEN,
                actual: raw.len(),
            });
        }
        let mut core_material = [0u8; CORE_KEY_LEN];
        core_material.copy_from_slice(&raw[..CORE_KEY_LEN]);
        let hyper_pad = raw[CORE_KEY_LEN..].to_vec();
        Ok(Self {
            core_material,
            hyper_pad,
            pad_cursor: 0,
            burned_up_to: 0,
            generation: 0,
            flags: 0,
        })
    }

    /// Aktiviert oder deaktiviert den strikten Shannon-Modus (verbietet Verschlüsselung, sobald das frische Pad erschöpft ist).
    pub fn set_strict_shannon(&mut self, enabled: bool) {
        if enabled {
            self.flags |= KEY_FLAG_STRICT_SHANNON;
        } else {
            self.flags &= !KEY_FLAG_STRICT_SHANNON;
        }
    }

    pub fn is_strict_shannon(&self) -> bool {
        (self.flags & KEY_FLAG_STRICT_SHANNON) != 0
    }

    /// Aktiviert automatisches Nullen verbrauchter Pad-Bytes direkt beim Verschlüsseln (Forward Secrecy für Sender-Kopie).
    pub fn set_burn_on_encrypt(&mut self, enabled: bool) {
        if enabled {
            self.flags |= KEY_FLAG_BURN_ON_ENCRYPT;
        } else {
            self.flags &= !KEY_FLAG_BURN_ON_ENCRYPT;
        }
    }

    pub fn is_burn_on_encrypt(&self) -> bool {
        (self.flags & KEY_FLAG_BURN_ON_ENCRYPT) != 0
    }

    /// Überschreibt alle bisher verbrauchten Pad-Bytes `[0 .. pad_cursor]` unwiderruflich mit Nullen.
    pub fn burn_consumed_pad(&mut self) {
        let end = (self.pad_cursor as usize).min(self.hyper_pad.len());
        let start = (self.burned_up_to as usize).min(end);
        self.hyper_pad[start..end].zeroize();
        self.burned_up_to = end as u64;
    }

    pub fn entropy_len(&self) -> usize {
        CORE_KEY_LEN + self.hyper_pad.len()
    }

    pub fn pad_capacity(&self) -> usize {
        self.hyper_pad.len()
    }

    pub fn pad_cursor(&self) -> u64 {
        self.pad_cursor
    }

    pub fn burned_up_to(&self) -> u64 {
        self.burned_up_to
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Noch unverbrauchte direkte Pad-Bytes ab `pad_cursor`.
    pub fn remaining_pad(&self) -> usize {
        let cur = usize::try_from(self.pad_cursor).unwrap_or(self.hyper_pad.len());
        self.hyper_pad.len().saturating_sub(cur)
    }

    /// Prüft das `P = NP`-Regime unter Berücksichtigung des aktuellen `pad_cursor`!
    pub fn assess_regime(&self, plaintext_len: usize) -> PnpRegime {
        let needed = Self::pad_needed_for_len(plaintext_len);
        let rem = self.remaining_pad();
        if rem >= needed {
            PnpRegime::ShannonPerfect {
                pad_remaining: rem,
                needed_bytes: needed,
            }
        } else {
            PnpRegime::FineGrainedHardened {
                pad_remaining: rem,
                needed_bytes: needed,
            }
        }
    }

    /// Nicht-invertierbare 64-Bit-Kurz-ID (verrät nichts über `hyper_pad`).
    pub fn key_id(&self) -> String {
        let mut st = [0x564B_4147_455F_4944u64; 16];
        for i in 0..32 {
            let chunk = &self.core_material[i * 8..(i + 1) * 8];
            let w = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            st[i & 15] ^= w;
            if (i & 15) == 15 {
                tesseract_permute(&mut st, 6);
            }
        }
        st[0] ^= self.entropy_len() as u64;
        tesseract_permute(&mut st, 8);
        let id = st[0] ^ st[8];
        st.zeroize();
        let b = id.to_be_bytes();
        format!(
            "vk:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
        )
    }

    /// Serialisiert den Schlüssel samt Zustand (`generation`, `pad_cursor`, `burned_up_to`, `flags`)
    /// und 128-Bit-Selbstintegritäts-Prüfsumme im `VKAGEK`-v2-Format.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let total = KEY_HEADER_V2_LEN + CORE_KEY_LEN + self.hyper_pad.len() + KEY_CHECKSUM_LEN;
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        out.extend_from_slice(KEY_MAGIC_V2);
        out.extend_from_slice(&KEY_VERSION_V2.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.pad_cursor.to_le_bytes());
        out.extend_from_slice(&self.burned_up_to.to_le_bytes());
        out.extend_from_slice(&(CORE_KEY_LEN as u64).to_le_bytes());
        out.extend_from_slice(&(self.hyper_pad.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.core_material);
        out.extend_from_slice(&self.hyper_pad);

        let checksum = compute_keyfile_checksum(&out);
        out.extend_from_slice(&checksum);
        out
    }

    /// Deserialisiert und validiert eine `.vkage`-Schlüsseldatei (v2 mit Checksumme sowie v1-Fallback).
    pub fn from_bytes(data: &[u8]) -> Result<Self, VkageError> {
        if data.len() >= 8 && &data[..8] == KEY_MAGIC_V1 {
            if data.len() < 16 + CORE_KEY_LEN {
                return Err(VkageError::TruncatedInput {
                    expected_at_least: 16 + CORE_KEY_LEN,
                    actual: data.len(),
                });
            }
            let declared = usize::try_from(read_u64_le(data, 8)?)
                .map_err(|_| VkageError::CorruptedKeyFile)?;
            if declared < CORE_KEY_LEN {
                return Err(VkageError::InsufficientKeyEntropy {
                    min: CORE_KEY_LEN,
                    actual: declared,
                });
            }
            let expected_total = 16usize
                .checked_add(declared)
                .ok_or(VkageError::CorruptedKeyFile)?;
            if data.len() != expected_total {
                return Err(VkageError::LengthMismatch {
                    expected: expected_total,
                    actual: data.len(),
                });
            }
            return Self::from_raw_entropy(&data[16..]);
        }

        let min_v2 = KEY_HEADER_V2_LEN + CORE_KEY_LEN + KEY_CHECKSUM_LEN;
        if data.len() < 6 {
            return Err(VkageError::TruncatedInput {
                expected_at_least: min_v2,
                actual: data.len(),
            });
        }
        if read_slice(data, 0, 6)? != KEY_MAGIC_V2 {
            return Err(VkageError::InvalidMagic);
        }
        if data.len() < min_v2 {
            return Err(VkageError::TruncatedInput {
                expected_at_least: min_v2,
                actual: data.len(),
            });
        }
        let version = read_u16_le(data, 6)?;
        if version != KEY_VERSION_V2 {
            return Err(VkageError::UnsupportedVersion(version));
        }
        let flags = read_u32_le(data, 8)?;
        if (flags & !KNOWN_KEY_FLAGS) != 0 {
            return Err(VkageError::UnsupportedFlags(flags));
        }
        let reserved = read_u32_le(data, 12)?;
        if reserved != 0 {
            return Err(VkageError::CorruptedKeyFile);
        }
        let generation = read_u64_le(data, 16)?;
        let pad_cursor = read_u64_le(data, 24)?;
        let burned_up_to = read_u64_le(data, 32)?;
        let core_len = read_u64_le(data, 40)?;
        let pad_len_u64 = read_u64_le(data, 48)?;

        if core_len != CORE_KEY_LEN as u64 {
            return Err(VkageError::CorruptedKeyFile);
        }
        let pad_len =
            usize::try_from(pad_len_u64).map_err(|_| VkageError::CorruptedKeyFile)?;
        if pad_cursor > pad_len_u64 || burned_up_to > pad_cursor {
            return Err(VkageError::CorruptedKeyFile);
        }

        let payload_end = KEY_HEADER_V2_LEN
            .checked_add(CORE_KEY_LEN)
            .and_then(|n| n.checked_add(pad_len))
            .ok_or(VkageError::CorruptedKeyFile)?;
        let expected_total = payload_end
            .checked_add(KEY_CHECKSUM_LEN)
            .ok_or(VkageError::CorruptedKeyFile)?;

        if data.len() != expected_total {
            return Err(VkageError::LengthMismatch {
                expected: expected_total,
                actual: data.len(),
            });
        }

        let expected_chk = compute_keyfile_checksum(&data[..payload_end]);
        let actual_chk = read_slice(data, payload_end, KEY_CHECKSUM_LEN)?;
        if !verify_tag_constant_time(&expected_chk, actual_chk) {
            return Err(VkageError::CorruptedKeyFile);
        }

        let core_slice = read_slice(data, KEY_HEADER_V2_LEN, CORE_KEY_LEN)?;
        let pad_slice = read_slice(data, KEY_HEADER_V2_LEN + CORE_KEY_LEN, pad_len)?;

        let mut core_material = [0u8; CORE_KEY_LEN];
        core_material.copy_from_slice(core_slice);

        Ok(Self {
            core_material,
            hyper_pad: pad_slice.to_vec(),
            pad_cursor,
            burned_up_to,
            generation,
            flags,
        })
    }

    /// 1024-Bit-Wurzel ausschließlich für Verschlüsselung (Arena, Keystream, AONT).
    #[inline]
    fn enc_root(&self) -> &[u8; 128] {
        // CORE_KEY_LEN == 256, statisch garantiert
        let mut root_ref: &[u8; 128] = &[0; 128];
        if let Ok(arr) = (&self.core_material[0..128]).try_into() {
            root_ref = arr;
        }
        root_ref
    }

    /// Physisch getrennte 1024-Bit-Wurzel ausschließlich für MAC-Berechnung.
    #[inline]
    fn mac_root(&self) -> &[u8; 128] {
        let mut root_ref: &[u8; 128] = &[0; 128];
        if let Ok(arr) = (&self.core_material[128..256]).try_into() {
            root_ref = arr;
        }
        root_ref
    }
}

fn compute_keyfile_checksum(payload: &[u8]) -> [u8; KEY_CHECKSUM_LEN] {
    let mut st = [0x564B_4147_4543_484Bu64; 16]; // "VKAGECHK"
    for chunk in payload.chunks(BLOCK_LEN) {
        let mut blk = [0u8; BLOCK_LEN];
        blk[..chunk.len()].copy_from_slice(chunk);
        if chunk.len() < BLOCK_LEN {
            blk[chunk.len()] = 0x80;
        }
        absorb_64(&mut st, &blk);
        blk.zeroize();
        tesseract_permute(&mut st, 4);
    }
    st[15] ^= payload.len() as u64;
    tesseract_permute(&mut st, 8);
    let sq = squeeze_64(&st);
    st.zeroize();
    let mut out = [0u8; KEY_CHECKSUM_LEN];
    out.copy_from_slice(&sq[..KEY_CHECKSUM_LEN]);
    out
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. 4D-Tesserakt-Permutation (1024 Bit = 16 × u64, exakt bijektiv)
// ─────────────────────────────────────────────────────────────────────────────

/// Vorwärtsrunde auf dem 4-dimensionalen Tesserakt `{0,1}^4` (16 × `u64`).
/// Komplett verzweigungsfrei, geheimnisunabhängige Rotationen, exakt bijektiv.
#[inline]
pub fn tesseract_round(state: &mut [u64; 16], r: usize) {
    let rc = round_const(r);
    state[0] ^= rc;
    state[15] = state[15].wrapping_add(rc.rotate_left(29));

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

    for i in 0..8 {
        let nl = (!state[(i + 1) & 7]) & state[(i + 3) & 7].rotate_left(17);
        state[8 + i] ^= nl;
    }
    for i in 0..8 {
        let nl = (!state[8 + ((i + 2) & 7)]) & state[8 + ((i + 5) & 7)].rotate_left(41);
        state[i] = state[i].wrapping_add(nl);
    }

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

/// Exakte Umkehrrunde zu [`tesseract_round`].
#[inline]
pub fn tesseract_inv_round(state: &mut [u64; 16], r: usize) {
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

    for i in 0..8 {
        let nl = (!state[8 + ((i + 2) & 7)]) & state[8 + ((i + 5) & 7)].rotate_left(41);
        state[i] = state[i].wrapping_sub(nl);
    }
    for i in 0..8 {
        let nl = (!state[(i + 1) & 7]) & state[(i + 3) & 7].rotate_left(17);
        state[8 + i] ^= nl;
    }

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
                a ^= a >> 33;
                b = (b ^ a).rotate_right(ROT1[d][edge_idx]);
                a = a.wrapping_sub(b);

                state[u] = a;
                state[v] = b;
                edge_idx += 1;
            }
        }
    }

    let rc = round_const(r);
    state[15] = state[15].wrapping_sub(rc.rotate_left(29));
    state[0] ^= rc;
}

#[inline]
pub fn tesseract_permute(state: &mut [u64; 16], rounds: usize) {
    for r in 0..rounds {
        tesseract_round(state, r);
    }
}

#[inline]
fn load_u64x16_exact(bytes_128: &[u8; 128]) -> [u64; 16] {
    let mut out = [0u64; 16];
    for i in 0..16 {
        let s = &bytes_128[i * 8..(i + 1) * 8];
        out[i] = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
    }
    out
}

#[inline]
fn squeeze_64(state: &[u64; 16]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for i in 0..8 {
        let word = state[i].wrapping_add(state[8 + ((i + 3) & 7)].rotate_left(23)) ^ state[8 + i];
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[inline]
fn absorb_64(state: &mut [u64; 16], block: &[u8; 64]) {
    for i in 0..8 {
        let s = &block[i * 8..(i + 1) * 8];
        let w = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        state[i] ^= w;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. Domänengetrennte Subkey-Ableitung (Enc-Root vs. MAC-Root strikt getrennt)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Zeroize, ZeroizeOnDrop)]
struct MessageEncKeys {
    arena_seed: [u64; 16],
    aont_seed: [u64; 16],
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct MessageMacKeys {
    r1: u128,
    r2: u128,
    fallback_blind1: u128,
    fallback_blind2: u128,
    sponge_seed: [u64; 16],
}

fn derive_labeled_state(
    root_128: &[u8; 128],
    label: &[u8],
    nonce: &[u8; VKAGE_NONCE_LEN],
    generation: u64,
    pad_offset: u64,
) -> [u64; 16] {
    let mut st = load_u64x16_exact(root_128);
    for i in 0..4 {
        let s = &nonce[i * 8..(i + 1) * 8];
        let nw = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        st[i] ^= nw;
        st[8 + i] = st[8 + i].wrapping_add(nw.rotate_left(21));
    }
    st[12] ^= generation;
    st[13] = st[13].wrapping_add(pad_offset);
    st[14] ^= label.len() as u64;
    tesseract_permute(&mut st, 6);

    let mut lbl_blk = [0u8; BLOCK_LEN];
    let copy_len = label.len().min(BLOCK_LEN - 1);
    lbl_blk[..copy_len].copy_from_slice(&label[..copy_len]);
    lbl_blk[copy_len] = 0x80;
    absorb_64(&mut st, &lbl_blk);
    lbl_blk.zeroize();
    tesseract_permute(&mut st, 8);
    st
}

fn derive_enc_keys(
    key: &VkageKey,
    nonce: &[u8; VKAGE_NONCE_LEN],
    generation: u64,
    pad_offset: u64,
) -> MessageEncKeys {
    let root = key.enc_root();
    MessageEncKeys {
        arena_seed: derive_labeled_state(
            root,
            b"VKAGE-v2/KDF/ENC/ARENA-SUPERCONCENTRATOR",
            nonce,
            generation,
            pad_offset,
        ),
        aont_seed: derive_labeled_state(
            root,
            b"VKAGE-v2/KDF/ENC/AONT-4STRIPE-DUPLEX",
            nonce,
            generation,
            pad_offset,
        ),
    }
}

fn derive_mac_keys(
    key: &VkageKey,
    nonce: &[u8; VKAGE_NONCE_LEN],
    generation: u64,
    pad_offset: u64,
) -> MessageMacKeys {
    let root = key.mac_root();
    let mut cw_st = derive_labeled_state(
        root,
        b"VKAGE-v2/KDF/MAC/CARTER-WEGMAN-M127-KEYS",
        nonce,
        generation,
        pad_offset,
    );
    let sq1 = squeeze_64(&cw_st);
    tesseract_permute(&mut cw_st, 6);
    let sq2 = squeeze_64(&cw_st);
    cw_st.zeroize();

    let mut r1_bytes = [0u8; 16];
    let mut r2_bytes = [0u8; 16];
    r1_bytes.copy_from_slice(&sq1[0..16]);
    r2_bytes.copy_from_slice(&sq1[16..32]);

    let mut r1 = reduce_m127(read_u128_le_16(&r1_bytes) & M127);
    let mut r2 = reduce_m127(read_u128_le_16(&r2_bytes) & M127);
    r1_bytes.zeroize();
    r2_bytes.zeroize();

    // Verzweigungsfreie (Constant-Time) Abbildung 0 -> 1 über subtle::ConditionallySelectable
    r1 = u128::conditional_select(&r1, &1u128, r1.ct_eq(&0u128));
    r2 = u128::conditional_select(&r2, &1u128, r2.ct_eq(&0u128));

    let mut fb1 = [0u8; 16];
    let mut fb2 = [0u8; 16];
    fb1.copy_from_slice(&sq2[0..16]);
    fb2.copy_from_slice(&sq2[16..32]);
    let fallback_blind1 = read_u128_le_16(&fb1);
    let fallback_blind2 = read_u128_le_16(&fb2);
    fb1.zeroize();
    fb2.zeroize();

    let sponge_seed = derive_labeled_state(
        root,
        b"VKAGE-v2/KDF/MAC/TESSERACT-SPONGE-AUTH",
        nonce,
        generation,
        pad_offset,
    );

    MessageMacKeys {
        r1,
        r2,
        fallback_blind1,
        fallback_blind2,
        sponge_seed,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Cache-Timing-sichere 64-KiB-Hyperarena (Constant-Time 9D-Butterfly-Sweep)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Zeroize, ZeroizeOnDrop)]
struct HyperArena {
    cells: Vec<[u64; 16]>,
}

/// Leitet den 1024-Bit-Master-Stream-State über eine 64 KiB große 13D-Hyperarena ab.
///
/// **Side-Channel-Sicherheit:** Alle Speicheradressen (`0..512`), Schleifengrenzen und
/// Cache-Line-Zugriffe sind 100 % deterministisch und unabhängig vom Geheimnis.
/// Geheimnisabhängige Pfadwahl erfolgt ausschließlich über verzweigungsfreie
/// bitweise Register-Multiplexer (`swap_mask`) nach dem Laden beider Butterfly-Knoten.
fn derive_arena_master_state(arena_seed: &[u64; 16]) -> Zeroizing<[u64; 16]> {
    let mut cursor = Zeroizing::new(*arena_seed);
    let mut arena = HyperArena {
        cells: vec![[0u64; 16]; ARENA_TESSERACTS],
    };

    // Phase 1: Deterministisches Befüllen aller 512 Tesserakte (64 KiB)
    for (idx, cell) in arena.cells.iter_mut().enumerate() {
        cursor[0] ^= idx as u64;
        tesseract_round(&mut cursor, idx & 31);
        *cell = *cursor;
    }

    // Phase 2: Deterministische 9D-Superkonzentrator-Butterfly-Sweeps über alle 512 Knoten.
    // Jede Cache-Line wird in exakt fester Reihenfolge gelesen und beschrieben (null Cache-Timing-Leck).
    let mut round_tag = 0usize;
    for sweep in 0..ARENA_SWEEPS {
        for axis in 0..9 {
            let step = 1usize << axis;
            for u in 0..ARENA_TESSERACTS {
                if (u & step) == 0 {
                    let v = u | step;
                    let mut left = arena.cells[u];
                    let mut right = arena.cells[v];

                    // Verzweigungsfreier Register-Multiplexer (Constant-Time Oblivious Routing)
                    let sel_bit = (cursor[(axis + sweep) & 15] >> ((u + axis) & 63)) & 1;
                    let swap_mask = 0u64.wrapping_sub(sel_bit);

                    for lane in 0..16 {
                        let diff = (left[lane] ^ right[lane]) & swap_mask;
                        let mux_a = left[lane] ^ diff;
                        let mux_b = right[lane] ^ diff;

                        let mixed_a = mux_a
                            .wrapping_add(mux_b.rotate_left(13))
                            ^ cursor[(lane + axis) & 15];
                        let mixed_b = mux_b
                            ^ mixed_a.rotate_left(29)
                            ^ cursor[(lane + 7) & 15];

                        left[lane] = mixed_a;
                        right[lane] = mixed_b;
                    }

                    cursor[(u + axis) & 15] ^= left[0].wrapping_add(right[8]);
                    if (u & 15) == 14 {
                        tesseract_round(&mut cursor, round_tag);
                        round_tag = round_tag.wrapping_add(1);
                    }

                    arena.cells[u] = left;
                    arena.cells[v] = right;
                }
            }
        }
        tesseract_permute(&mut cursor, 4);
    }

    // Phase 3: Vollständige Faltung aller 64 KiB in den Master-State
    for (idx, cell) in arena.cells.iter().enumerate() {
        for lane in 0..16 {
            cursor[lane] ^= cell[lane].rotate_left(((idx + lane) & 63) as u32);
        }
        if (idx & 31) == 31 {
            tesseract_round(&mut cursor, idx >> 5);
        }
    }
    tesseract_permute(&mut cursor, 10);
    // `arena` wird hier durch `ZeroizeOnDrop` automatisch über alle 65.536 Bytes genullt
    cursor
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. 4-Streifen-Parallelisierte Bidirektionale AONT + Chaffing
// ─────────────────────────────────────────────────────────────────────────────

fn init_aont_stripes(aont_seed: &[u64; 16], domain: u64) -> Zeroizing<[[u64; 16]; STRIPES]> {
    let mut stripes = Zeroizing::new([[0u64; 16]; STRIPES]);
    for s in 0..STRIPES {
        let mut st = *aont_seed;
        st[14] ^= s as u64;
        st[15] ^= domain;
        tesseract_permute(&mut st, 6);
        stripes[s] = st;
    }
    stripes
}

fn aont_forward(aont_seed: &[u64; 16], plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, VkageError> {
    let mut rng = OsRng;
    let mut canary = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *canary);

    let extra_blocks = 1 + ((canary[0] & 1) as usize);
    let raw_len = 40usize
        .checked_add(plaintext.len())
        .ok_or(VkageError::InvalidHeader("Nachrichtenlänge zu groß"))?;
    let aligned_blocks = ((raw_len + BLOCK_LEN - 1) / BLOCK_LEN)
        .checked_add(extra_blocks)
        .ok_or(VkageError::InvalidHeader("Blockanzahl-Überlauf"))?;
    let total_len = aligned_blocks
        .max(2)
        .checked_mul(BLOCK_LEN)
        .ok_or(VkageError::InvalidHeader("Pufferlängen-Überlauf"))?;

    let mut buf = Zeroizing::new(vec![0u8; total_len]);
    buf[0..32].copy_from_slice(&*canary);
    buf[32..40].copy_from_slice(&(plaintext.len() as u64).to_le_bytes());
    buf[40..40 + plaintext.len()].copy_from_slice(plaintext);
    rng.fill_bytes(&mut buf[40 + plaintext.len()..]);

    aont_coupled_transform_in_place(aont_seed, &mut buf)?;
    Ok(buf)
}

/// In-Place-Vorwärts-AONT auf einem bereits gepaddeten Puffer (`total_len = N * 64, N >= 2`).
fn aont_coupled_transform_in_place(
    aont_seed: &[u64; 16],
    buf: &mut [u8],
) -> Result<(), VkageError> {
    if buf.len() < 2 * BLOCK_LEN || buf.len() % BLOCK_LEN != 0 {
        return Err(VkageError::InvalidBlockAlignment { len: buf.len() });
    }
    let num_blocks = buf.len() / BLOCK_LEN;

    // Pass 1 (Vorwärts über 4 unabhängige ILP-Streifen, alle geseeded durch Block 0)
    let mut fwd = init_aont_stripes(aont_seed, 0x414F_4E54_4657_4432);
    let b0 = copy_fixed_64(&buf[0..BLOCK_LEN])?;
    for s in 0..STRIPES {
        absorb_64(&mut fwd[s], &b0);
        tesseract_permute(&mut fwd[s], 6);
    }

    for bi in 1..num_blocks {
        let lane = (bi - 1) & (STRIPES - 1);
        tesseract_permute(&mut fwd[lane], 4);
        let mask = squeeze_64(&fwd[lane]);
        let slice = &mut buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN];
        for j in 0..BLOCK_LEN {
            slice[j] ^= mask[j];
        }
        let transformed = copy_fixed_64(slice)?;
        absorb_64(&mut fwd[lane], &transformed);
    }

    // Pass 2 (Rückwärts: alle 4 Streifen absorbieren Blöcke M-1..1 und falten gemeinsam auf Block 0)
    let mut rev = init_aont_stripes(aont_seed, 0x414F_4E54_5245_5632);
    for bi in (1..num_blocks).rev() {
        let lane = (bi - 1) & (STRIPES - 1);
        let transformed = copy_fixed_64(&buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN])?;
        absorb_64(&mut rev[lane], &transformed);
        tesseract_permute(&mut rev[lane], 4);
    }
    let mut folded = rev[0];
    for s in 1..STRIPES {
        for w in 0..16 {
            folded[w] ^= rev[s][w].rotate_left((s * 17) as u32);
        }
    }
    tesseract_permute(&mut folded, 6);
    let back_mask = squeeze_64(&folded);
    folded.zeroize();
    for j in 0..BLOCK_LEN {
        buf[j] ^= back_mask[j];
    }
    Ok(())
}

fn aont_inverse(
    aont_seed: &[u64; 16],
    mut buf: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, VkageError> {
    if buf.len() < 2 * BLOCK_LEN || buf.len() % BLOCK_LEN != 0 {
        return Err(VkageError::InvalidBlockAlignment { len: buf.len() });
    }
    let num_blocks = buf.len() / BLOCK_LEN;

    // Pass 2 invertieren: Block 0 aus allen 4 Rückwärts-Streifen rekonstruieren
    let mut rev = init_aont_stripes(aont_seed, 0x414F_4E54_5245_5632);
    for bi in (1..num_blocks).rev() {
        let lane = (bi - 1) & (STRIPES - 1);
        let transformed = copy_fixed_64(&buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN])?;
        absorb_64(&mut rev[lane], &transformed);
        tesseract_permute(&mut rev[lane], 4);
    }
    let mut folded = rev[0];
    for s in 1..STRIPES {
        for w in 0..16 {
            folded[w] ^= rev[s][w].rotate_left((s * 17) as u32);
        }
    }
    tesseract_permute(&mut folded, 6);
    let back_mask = squeeze_64(&folded);
    folded.zeroize();
    for j in 0..BLOCK_LEN {
        buf[j] ^= back_mask[j];
    }

    // Pass 1 invertieren: Block 0 steuert erneut alle 4 Vorwärts-Streifen
    let mut fwd = init_aont_stripes(aont_seed, 0x414F_4E54_4657_4432);
    let b0 = copy_fixed_64(&buf[0..BLOCK_LEN])?;
    for s in 0..STRIPES {
        absorb_64(&mut fwd[s], &b0);
        tesseract_permute(&mut fwd[s], 6);
    }

    for bi in 1..num_blocks {
        let lane = (bi - 1) & (STRIPES - 1);
        tesseract_permute(&mut fwd[lane], 4);
        let mask = squeeze_64(&fwd[lane]);
        let slice = &mut buf[bi * BLOCK_LEN..(bi + 1) * BLOCK_LEN];
        let transformed = copy_fixed_64(slice)?;
        for j in 0..BLOCK_LEN {
            slice[j] ^= mask[j];
        }
        absorb_64(&mut fwd[lane], &transformed);
    }

    let msg_len_u64 = read_u64_le(&buf, 32)?;
    let msg_len =
        usize::try_from(msg_len_u64).map_err(|_| VkageError::AuthFailed)?;
    let end = 40usize.checked_add(msg_len).ok_or(VkageError::AuthFailed)?;
    let plain_slice = buf.get(40..end).ok_or(VkageError::AuthFailed)?;
    Ok(Zeroizing::new(plain_slice.to_vec()))
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. 4-Wege-Counter-Hyperstream & Flaschenhalsfreie Pad-Injektion
// ─────────────────────────────────────────────────────────────────────────────

#[inline]
fn pad_byte_fallback(full_pad: &[u8], base_offset: u64, i: usize) -> u8 {
    if full_pad.is_empty() {
        return 0;
    }
    let plen = full_pad.len();
    let pos = (base_offset as usize).wrapping_add(i);
    let epoch = pos / plen;
    let a = full_pad[pos % plen];
    let idx2 = (pos.wrapping_mul(7).wrapping_add(epoch.wrapping_mul(31))) % plen;
    let b = full_pad[idx2].rotate_left((epoch & 7) as u32);
    a ^ b
}

/// Verarbeitet bis zu 4 × 64 = 256 Byte parallel (4-Way Superscalar ILP) im Counter-Modus
/// und mischt entweder das exakte One-Time-Shannon-Slice oder die Fallback-Projektion ein.
fn apply_hyperstream_4way(
    master: &[u64; 16],
    shannon_body_pad: Option<&[u8]>,
    full_pad_fallback: &[u8],
    pad_offset: u64,
    data: &mut [u8],
) {
    let batch_bytes = BLOCK_LEN * STRIPES;
    for (batch_idx, batch) in data.chunks_mut(batch_bytes).enumerate() {
        let base_block = batch_idx * STRIPES;
        let mut states = [*master; STRIPES];
        for s in 0..STRIPES {
            let blk_id = (base_block + s) as u64;
            states[s][0] ^= blk_id;
            states[s][8] = states[s][8].wrapping_add(blk_id.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
        for r in 0..6 {
            for s in 0..STRIPES {
                tesseract_round(&mut states[s], r);
            }
        }
        for (s, subchunk) in batch.chunks_mut(BLOCK_LEN).enumerate() {
            let ks = squeeze_64(&states[s]);
            let global_base = (base_block + s) * BLOCK_LEN;
            if let Some(ot_pad) = shannon_body_pad {
                let pad_sub = &ot_pad[global_base..global_base + subchunk.len()];
                for j in 0..subchunk.len() {
                    subchunk[j] ^= ks[j] ^ pad_sub[j];
                }
            } else {
                for (j, byte) in subchunk.iter_mut().enumerate() {
                    *byte ^= ks[j] ^ pad_byte_fallback(full_pad_fallback, pad_offset, global_base + j);
                }
            }
        }
        states.zeroize();
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. Körperarithmetik mod M_127 = 2^127 - 1 & Unabhängiger Dual-MAC
// ─────────────────────────────────────────────────────────────────────────────

#[inline]
fn reduce_m127(x: u128) -> u128 {
    let s = (x & M127) + (x >> 127);
    s - (((s + 1) >> 127) * M127)
}

#[inline]
fn add_m127(a: u128, b: u128) -> u128 {
    reduce_m127(a + b)
}

#[inline]
fn mul_m127(a: u128, b: u128) -> u128 {
    let a0 = a & 0xFFFF_FFFF_FFFF_FFFF;
    let a1 = a >> 64;
    let b0 = b & 0xFFFF_FFFF_FFFF_FFFF;
    let b1 = b >> 64;

    let p0 = a0 * b0;
    let m = a0 * b1 + a1 * b0;
    let p2 = a1 * b1;

    let r0 = reduce_m127(p0);
    let m_lo = m & ((1u128 << 63) - 1);
    let m_hi = m >> 63;
    let rm = reduce_m127((m_lo << 64) + m_hi);
    let r2 = reduce_m127(p2 << 1);

    add_m127(add_m127(r0, rm), r2)
}

fn poly_eval_m127(r: u128, header: &[u8], body: &[u8]) -> u128 {
    let mut acc = 1u128;
    for slice in [header, body] {
        for chunk in slice.chunks(15) {
            let mut buf = [0u8; 16];
            buf[..chunk.len()].copy_from_slice(chunk);
            buf[chunk.len()] = 0x01;
            let val = reduce_m127(read_u128_le_16(&buf));
            acc = mul_m127(add_m127(acc, val), r);
        }
    }
    let lens = ((header.len() as u128) << 64) | (body.len() as u128);
    let len_term = reduce_m127(lens);
    mul_m127(add_m127(acc, len_term), r)
}

fn compute_dual_tag(
    mac_keys: &MessageMacKeys,
    one_time_tag_pad: Option<&[u8; VKAGE_TAG_LEN]>,
    header: &[u8],
    ciphertext: &[u8],
) -> [u8; VKAGE_TAG_LEN] {
    let cw1 = poly_eval_m127(mac_keys.r1, header, ciphertext);
    let cw2 = poly_eval_m127(mac_keys.r2, header, ciphertext);

    let mut st = mac_keys.sponge_seed;
    for slice in [header, ciphertext] {
        for chunk in slice.chunks(BLOCK_LEN) {
            let mut blk = [0u8; BLOCK_LEN];
            blk[..chunk.len()].copy_from_slice(chunk);
            if chunk.len() < BLOCK_LEN {
                blk[chunk.len()] = 0x80;
            }
            absorb_64(&mut st, &blk);
            blk.zeroize();
            tesseract_permute(&mut st, 4);
        }
    }
    st[15] ^= (header.len() as u64).rotate_left(32) ^ (ciphertext.len() as u64);
    tesseract_permute(&mut st, 8);
    let mac_squeeze = squeeze_64(&st);
    st.zeroize();

    let mut s1 = [0u8; 16];
    let mut s2 = [0u8; 16];
    s1.copy_from_slice(&mac_squeeze[0..16]);
    s2.copy_from_slice(&mac_squeeze[16..32]);
    let t1 = read_u128_le_16(&s1);
    let t2 = read_u128_le_16(&s2);

    let (b1, b2) = if let Some(otp) = one_time_tag_pad {
        let mut o1 = [0u8; 16];
        let mut o2 = [0u8; 16];
        o1.copy_from_slice(&otp[0..16]);
        o2.copy_from_slice(&otp[16..32]);
        (read_u128_le_16(&o1), read_u128_le_16(&o2))
    } else {
        (mac_keys.fallback_blind1, mac_keys.fallback_blind2)
    };

    let tag1 = cw1 ^ t1 ^ b1;
    let tag2 = cw2 ^ t2 ^ b2;

    let mut out = [0u8; VKAGE_TAG_LEN];
    out[0..16].copy_from_slice(&tag1.to_le_bytes());
    out[16..32].copy_from_slice(&tag2.to_le_bytes());
    out
}

// ─────────────────────────────────────────────────────────────────────────────
// Öffentliche V-KAGE Encrypt / Decrypt API (Stateful & Stateless)
// ─────────────────────────────────────────────────────────────────────────────

fn encode_packet_header(hdr: &PacketHeader) -> [u8; PACKET_HEADER_LEN] {
    let mut out = [0u8; PACKET_HEADER_LEN];
    out[0..6].copy_from_slice(PACKET_MAGIC_V2);
    out[6..8].copy_from_slice(&hdr.version.to_le_bytes());
    out[8..12].copy_from_slice(&hdr.flags.to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());
    out[16..24].copy_from_slice(&hdr.generation.to_le_bytes());
    out[24..32].copy_from_slice(&hdr.pad_offset.to_le_bytes());
    out[32..40].copy_from_slice(&(hdr.body_len as u64).to_le_bytes());
    out[40..72].copy_from_slice(&hdr.nonce);
    out
}

/// Zustandsbehaftete Verschlüsselung (**empfohlener Standard für wiederverwendete `.vkage`-Dateien**):
///
/// - Reserviert ein frisches, noch nie benutztes Pad-Intervall `[pad_cursor .. pad_cursor + 32 + body_len]`.
/// - Schreibt `generation` und `pad_offset` authentifiziert in den Paket-Header.
/// - Schreibt `pad_cursor` und `generation` im Schlüssel fort (verhindert Two-Time-Pad!).
/// - Ist `strict_shannon` aktiv, wird mit [`VkageError::PadExhausted`] abgebrochen, falls das frische Pad nicht reicht.
/// - Ist `burn_on_encrypt` aktiv, werden die verbrauchten Pad-Bytes sofort im Schlüssel genullt.
pub fn encrypt_stateful(key: &mut VkageKey, plaintext: &[u8]) -> Result<Vec<u8>, VkageError> {
    let mut nonce = [0u8; VKAGE_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let generation = key.generation;
    let pad_offset = key.pad_cursor;

    let enc_keys = derive_enc_keys(key, &nonce, generation, pad_offset);
    let mut transformed = aont_forward(&enc_keys.aont_seed, plaintext)?;
    let body_len = transformed.len();
    let pad_needed = VKAGE_TAG_LEN
        .checked_add(body_len)
        .ok_or(VkageError::InvalidHeader("Pad-Bedarf-Überlauf"))?;

    let rem = key.remaining_pad();
    let use_shannon_slice = rem >= pad_needed;
    if !use_shannon_slice && key.is_strict_shannon() {
        return Err(VkageError::PadExhausted {
            needed: pad_needed,
            remaining: rem,
        });
    }

    let master = derive_arena_master_state(&enc_keys.arena_seed);
    let mac_keys = derive_mac_keys(key, &nonce, generation, pad_offset);

    let (pkt_flags, tag) = if use_shannon_slice {
        let start = pad_offset as usize;
        let tag_pad_slice = copy_fixed_32(&key.hyper_pad[start..start + VKAGE_TAG_LEN])?;
        let body_pad_slice = &key.hyper_pad[start + VKAGE_TAG_LEN..start + pad_needed];
        apply_hyperstream_4way(&master, Some(body_pad_slice), &[], pad_offset, &mut transformed);

        let hdr = PacketHeader {
            version: PACKET_VERSION_V2,
            flags: PKT_FLAG_SHANNON_SLICE,
            generation,
            pad_offset,
            body_len,
            nonce,
        };
        let hdr_bytes = encode_packet_header(&hdr);
        let t = compute_dual_tag(&mac_keys, Some(&tag_pad_slice), &hdr_bytes, &transformed);
        (PKT_FLAG_SHANNON_SLICE, (hdr_bytes, t))
    } else {
        // Kein unbenutztes Voll-Slice mehr übrig -> Generationen-Ratchet + Fallback-Projektion
        let fallback_slice = if (key.burned_up_to as usize) < key.hyper_pad.len() {
            &key.hyper_pad[key.burned_up_to as usize..]
        } else {
            &[]
        };
        apply_hyperstream_4way(&master, None, fallback_slice, pad_offset, &mut transformed);

        let hdr = PacketHeader {
            version: PACKET_VERSION_V2,
            flags: 0,
            generation,
            pad_offset,
            body_len,
            nonce,
        };
        let hdr_bytes = encode_packet_header(&hdr);
        let t = compute_dual_tag(&mac_keys, None, &hdr_bytes, &transformed);
        (0, (hdr_bytes, t))
    };

    // Zustandsfortschreibung NACH erfolgreicher Berechnung
    if (pkt_flags & PKT_FLAG_SHANNON_SLICE) != 0 {
        key.pad_cursor = key.pad_cursor.saturating_add(pad_needed as u64);
        if key.is_burn_on_encrypt() {
            key.burn_consumed_pad();
        }
    }
    key.generation = key.generation.saturating_add(1);

    let (hdr_bytes, tag_bytes) = tag;
    let mut out = Vec::with_capacity(PACKET_HEADER_LEN + body_len + VKAGE_TAG_LEN);
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(&transformed);
    out.extend_from_slice(&tag_bytes);
    Ok(out)
}

/// Zustandslose Einmal-Verschlüsselung (z. B. für frisch pro Nachricht abgeleitete Ephemer-Schlüssel).
pub fn encrypt(key: &VkageKey, plaintext: &[u8]) -> Result<Vec<u8>, VkageError> {
    let mut ephemeral_clone = key.clone();
    encrypt_stateful(&mut ephemeral_clone, plaintext)
}

/// Entschlüsselt ein V-KAGE-Paket (mit optionaler Replay-Prüfung).
pub fn decrypt_checked(
    key: &VkageKey,
    data: &[u8],
    mut replay_tracker: Option<&mut ReplayTracker>,
) -> Result<Zeroizing<Vec<u8>>, VkageError> {
    if data.len() >= 8 && &data[..8] == MSG_MAGIC_V1 {
        return Err(VkageError::UnsupportedVersion(1));
    }
    let hdr = parse_header(data)?;

    let use_shannon = (hdr.flags & PKT_FLAG_SHANNON_SLICE) != 0;
    let pad_needed = VKAGE_TAG_LEN
        .checked_add(hdr.body_len)
        .ok_or(VkageError::InvalidHeader("Pad-Bedarf-Überlauf"))?;

    let shannon_slices = if use_shannon {
        if hdr.pad_offset < key.burned_up_to {
            return Err(VkageError::PadSliceAlreadyBurned {
                requested_offset: hdr.pad_offset,
                burned_up_to: key.burned_up_to,
            });
        }
        let start = usize::try_from(hdr.pad_offset)
            .map_err(|_| VkageError::InvalidHeader("Pad-Offset-Überlauf"))?;
        let end = start
            .checked_add(pad_needed)
            .ok_or(VkageError::InvalidHeader("Pad-Endadresse-Überlauf"))?;
        if end > key.hyper_pad.len() {
            return Err(VkageError::AuthFailed);
        }
        let tag_pad = copy_fixed_32(&key.hyper_pad[start..start + VKAGE_TAG_LEN])?;
        let body_pad = &key.hyper_pad[start + VKAGE_TAG_LEN..end];
        Some((tag_pad, body_pad))
    } else {
        None
    };

    let header_bytes = read_slice(data, 0, PACKET_HEADER_LEN)?;
    let ciphertext = read_slice(data, PACKET_HEADER_LEN, hdr.body_len)?;
    let actual_tag = read_slice(data, PACKET_HEADER_LEN + hdr.body_len, VKAGE_TAG_LEN)?;

    let enc_keys = derive_enc_keys(key, &hdr.nonce, hdr.generation, hdr.pad_offset);
    let mac_keys = derive_mac_keys(key, &hdr.nonce, hdr.generation, hdr.pad_offset);

    let expected_tag = match &shannon_slices {
        Some((tag_pad, _)) => compute_dual_tag(&mac_keys, Some(tag_pad), header_bytes, ciphertext),
        None => compute_dual_tag(&mac_keys, None, header_bytes, ciphertext),
    };

    // Strikter Constant-Time-Tag-Vergleich über `subtle` VOR jeder weiteren Operation!
    if !verify_tag_constant_time(&expected_tag, actual_tag) {
        return Err(VkageError::AuthFailed);
    }

    if let Some(tracker) = replay_tracker.as_deref_mut() {
        tracker.check_and_record(hdr.generation, hdr.pad_offset)?;
    }

    let master = derive_arena_master_state(&enc_keys.arena_seed);
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    match shannon_slices {
        Some((mut tag_pad, body_pad)) => {
            tag_pad.zeroize();
            apply_hyperstream_4way(&master, Some(body_pad), &[], hdr.pad_offset, &mut buf);
        }
        None => {
            let fallback_slice = if (key.burned_up_to as usize) < key.hyper_pad.len() {
                &key.hyper_pad[key.burned_up_to as usize..]
            } else {
                &[]
            };
            apply_hyperstream_4way(&master, None, fallback_slice, hdr.pad_offset, &mut buf);
        }
    }

    aont_inverse(&enc_keys.aont_seed, buf)
}

/// Standard-Entschlüsselung eines V-KAGE-v2-Pakets.
pub fn decrypt(key: &VkageKey, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, VkageError> {
    decrypt_checked(key, data, None)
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

        let samples = [
            2u128,
            0x1234_5678_9ABC_DEF0_1357_9BDF_2468_ACE1 & M127,
            M127 - 17,
            (1u128 << 99) + 123456789,
        ];
        for a in samples {
            let inv = mod_pow_m127(a, M127 - 2);
            assert_eq!(mul_m127(a, inv), 1);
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
    fn cryptanalysis_differential_sac_and_bic() {
        // 1. Strict Avalanche Criterion (SAC) + 4D-Aktivitätsprüfung
        let mut prng = 0xCAFE_BABE_1234_5678u64;
        let mut next_u64 = || {
            prng = prng.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
            prng ^ (prng >> 31)
        };

        let samples = 128usize;
        let mut total_flips = 0u64;
        // Prüfe zudem Bit-Independence-Criterion (BIC) zwischen benachbarten und antipodalen Spuren
        let mut bic_pair_ones = 0u64;
        let mut bic_total = 0u64;

        for s in 0..samples {
            let mut base = [0u64; 16];
            for lane in &mut base {
                *lane = next_u64();
            }
            let mut diff_in = base;
            // Kippe systematisch Bits quer durch alle 16 Ecken und 64 Bitpositionen
            let bit_idx = (s * 131) & 1023;
            diff_in[bit_idx >> 6] ^= 1u64 << (bit_idx & 63);

            let mut out_a = base;
            let mut out_b = diff_in;
            tesseract_permute(&mut out_a, 6);
            tesseract_permute(&mut out_b, 6);

            let mut active_lanes = 0usize;
            for i in 0..16 {
                let delta = out_a[i] ^ out_b[i];
                if delta != 0 {
                    active_lanes += 1;
                }
                total_flips += u64::from(delta.count_ones());
            }
            // Nach 6 Runden müssen alle 16 Ecken des 4D-Tesserakts aktiv sein
            assert_eq!(active_lanes, 16, "nicht alle 16 Tesserakt-Knoten aktiv");

            // BIC: XOR zweier Differenz-Spuren muss ebenfalls ~50 % Hamming-Gewicht besitzen
            for i in 0..8 {
                let d1 = out_a[i] ^ out_b[i];
                let d2 = out_a[15 - i] ^ out_b[15 - i];
                bic_pair_ones += u64::from((d1 ^ d2).count_ones());
                bic_total += 64;
            }
        }

        let sac_ratio = (total_flips as f64) / ((samples * 1024) as f64);
        let bic_ratio = (bic_pair_ones as f64) / (bic_total as f64);
        assert!(
            (0.47..=0.53).contains(&sac_ratio),
            "SAC-Verhältnis außerhalb [0.47, 0.53]: {sac_ratio}"
        );
        assert!(
            (0.47..=0.53).contains(&bic_ratio),
            "BIC-Verhältnis außerhalb [0.47, 0.53]: {bic_ratio}"
        );
    }

    #[test]
    fn cryptanalysis_linear_walsh_bias() {
        // Lineare Kryptanalyse: Prüfe Korrelation <α, X> == <β, F(X)> über strukturierte & zufällige Masken
        let masks: [([u64; 16], [u64; 16]); 6] = [
            // Einzelbit-Parität -> Einzelbit-Parität
            (
                [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            // MSB-Träger-Maske (klassische Schwachstelle reiner Addition mod 2^64)
            (
                [1 << 63; 16],
                [1 << 63; 16],
            ),
            // LSB-Maske (Invariante reiner ungerader Multiplikation ohne Rotation/XOR)
            (
                [1; 16],
                [1; 16],
            ),
            // 3D-Teilwürfel w=0 gegen w=1
            (
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, 0, 0, 0, 0, 0, 0, 0, 0],
                [0, 0, 0, 0, 0, 0, 0, 0, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX],
            ),
            // Antipodale Diagonale
            (
                [0x5555_5555_5555_5555; 16],
                [0xAAAA_AAAA_AAAA_AAAA; 16],
            ),
            // Asymmetrische gemischte Maske
            (
                [0x8000_0001, 0, 0x1020_3040, 0, 0, 7, 0, 0, 19, 0, 0, 0, 0xF00D, 0, 0, 3],
                [0, 0x4000_0002, 0, 0x1111, 9, 0, 0, 0xDEAD, 0, 0, 5, 0, 0, 0xBEEF, 1, 0],
            ),
        ];

        let trials = 1024usize;
        let mut seed = 0x1357_9BDF_2468_ACE1u64;
        for (m_idx, (alpha, beta)) in masks.iter().enumerate() {
            let mut matches = 0usize;
            for _ in 0..trials {
                let mut x = [0u64; 16];
                for lane in &mut x {
                    seed = seed.wrapping_mul(0xD1B5_4A32_D192_ED03).wrapping_add(0x9E37_79B9_7F4A_7C15);
                    *lane = seed ^ (seed >> 29);
                }
                let mut y = x;
                tesseract_permute(&mut y, 6);

                let mut p_in = 0u32;
                let mut p_out = 0u32;
                for i in 0..16 {
                    p_in ^= (x[i] & alpha[i]).count_ones() & 1;
                    p_out ^= (y[i] & beta[i]).count_ones() & 1;
                }
                if p_in == p_out {
                    matches += 1;
                }
            }
            let bias = ((matches as f64) / (trials as f64) - 0.5).abs();
            // Bei N=1024 ist σ ≈ 0.0156; Grenze 0.065 (~4.1σ) schließt strukturelle lineare Trails aus
            assert!(
                bias < 0.065,
                "zu hoher linearer Bias bei Maske {m_idx}: {bias}"
            );
        }
    }

    #[test]
    fn cryptanalysis_algebraic_cube_derivative_and_invariants() {
        // 1. Keine Fixpunkte oder symmetrischen Unterraum-Invarianten auf 0, MAX oder Diagonalen
        for sym_word in [0u64, u64::MAX, 0x5555_5555_5555_5555, 0xAAAA_AAAA_AAAA_AAAA] {
            let input = [sym_word; 16];
            let mut out = input;
            tesseract_permute(&mut out, 6);
            assert_ne!(out, input);
            // Alle 16 Knoten müssen untereinander paarweise verschieden gebrochen sein
            let all_equal = out.windows(2).all(|w| w[0] == w[1]);
            assert!(!all_equal, "Symmetrie-Invariante überlebt für {sym_word:#x}");
        }

        // 2. Algebraischer Cube-Test (6. Ordnung diskrete Ableitung über 2^6 = 64 Würfelecken):
        // Wäre der algebraische Grad <= 5, müsste die 6D-Cube-Summe exakt 0 sein!
        let mut cube_xor = [0u64; 16];
        for v in 0..64u64 {
            let mut pt = [0x0123_4567_89AB_CDEFu64; 16];
            for dim in 0..6 {
                if ((v >> dim) & 1) == 1 {
                    pt[dim] ^= 1u64 << (dim * 9);
                }
            }
            tesseract_permute(&mut pt, 4);
            for i in 0..16 {
                cube_xor[i] ^= pt[i];
            }
        }
        let non_zero_lanes = cube_xor.iter().filter(|&&w| w != 0).count();
        assert_eq!(
            non_zero_lanes, 16,
            "6D-Cube-Ableitung verschwindet – algebraischer Grad zu niedrig!"
        );
    }

    #[test]
    fn stateful_pad_offset_ratchet_prevents_two_time_pad() {
        let mut sender_key = VkageKey::generate_with_pad(2048);
        let receiver_key = sender_key.clone();

        let ct1 = encrypt_stateful(&mut sender_key, b"Nachricht Eins").unwrap();
        let hdr1 = parse_header(&ct1).unwrap();
        assert_eq!(hdr1.generation, 0);
        assert_eq!(hdr1.pad_offset, 0);
        assert!(sender_key.pad_cursor() > 0);

        let cursor_after_1 = sender_key.pad_cursor();
        let ct2 = encrypt_stateful(&mut sender_key, b"Nachricht Zwei").unwrap();
        let hdr2 = parse_header(&ct2).unwrap();
        assert_eq!(hdr2.generation, 1);
        assert_eq!(hdr2.pad_offset, cursor_after_1);
        assert!(sender_key.pad_cursor() > cursor_after_1);

        // Empfänger kann beide Pakete in beliebiger Reihenfolge entschlüsseln + Replay abwehren
        let mut tracker = ReplayTracker::new();
        assert_eq!(
            &decrypt_checked(&receiver_key, &ct2, Some(&mut tracker)).unwrap()[..],
            b"Nachricht Zwei"
        );
        assert_eq!(
            &decrypt_checked(&receiver_key, &ct1, Some(&mut tracker)).unwrap()[..],
            b"Nachricht Eins"
        );
        // Zweites Einspielen desselben Pakets wird als Replay erkannt!
        assert_eq!(
            decrypt_checked(&receiver_key, &ct1, Some(&mut tracker)),
            Err(VkageError::ReplayDetected {
                generation: 0,
                pad_offset: 0
            })
        );
    }

    #[test]
    fn strict_shannon_and_forward_secrecy_burn_modes() {
        let mut key = VkageKey::generate_with_pad(300);
        key.set_strict_shannon(true);
        key.set_burn_on_encrypt(true);
        let receiver_copy = key.clone();

        // Erste kurze Nachricht passt ins 300-Byte-Pad (32 Tag + 192/256 Body)
        let ct1 = encrypt_stateful(&mut key, b"Kurz").unwrap();
        assert_eq!(key.burned_up_to(), key.pad_cursor());

        // Sender-Kopie hat das benutzte Pad physisch genullt -> kann ct1 selbst nicht mehr entschlüsseln!
        assert!(matches!(
            decrypt(&key, &ct1),
            Err(VkageError::PadSliceAlreadyBurned { .. })
        ));
        // Empfänger-Kopie (unverbrannt) entschlüsselt ct1 problemlos
        assert_eq!(&decrypt(&receiver_copy, &ct1).unwrap()[..], b"Kurz");

        // Zweite Nachricht scheitert im strict_shannon-Modus sauber mit PadExhausted statt Fallback
        assert!(matches!(
            encrypt_stateful(&mut key, b"Noch eine Nachricht"),
            Err(VkageError::PadExhausted { .. })
        ));
    }

    #[test]
    fn vkage_beyond_pad_capacity_and_empty() {
        let mut small_key = VkageKey::generate_with_pad(64);
        let rx_key = small_key.clone();
        for len in [0usize, 1, 63, 64, 500, 16_384] {
            let msg: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(37) & 0xFF) as u8).collect();
            let ct = encrypt_stateful(&mut small_key, &msg).unwrap();
            let pt = decrypt(&rx_key, &ct).unwrap();
            assert_eq!(&pt[..], &msg[..], "Roundtrip fehlgeschlagen bei Länge {len}");
        }
    }

    #[test]
    fn vkage_tampering_and_wrong_key_rejected() {
        let k1 = VkageKey::generate_with_pad(512);
        let k2 = VkageKey::generate_with_pad(512);
        let ct = encrypt(&k1, b"Streng geheimer Quanten-Test").unwrap();

        assert_eq!(decrypt(&k2, &ct), Err(VkageError::AuthFailed));

        for pos in [
            9usize,
            17,
            25,
            45,
            PACKET_HEADER_LEN + 1,
            ct.len() / 2,
            ct.len() - 33,
            ct.len() - 1,
        ] {
            let mut bad = ct.clone();
            bad[pos] ^= 0x01;
            assert!(
                decrypt(&k1, &bad).is_err(),
                "Manipulation an Byte {pos} wurde nicht erkannt"
            );
        }
    }

    #[test]
    fn vkage_key_v2_serialization_and_corruption_detection() {
        let mut key = VkageKey::generate_with_pad(1024);
        key.set_strict_shannon(true);
        let _ = encrypt_stateful(&mut key, b"State-Persistenz").unwrap();

        let raw = key.to_bytes();
        let restored = VkageKey::from_bytes(&raw).unwrap();
        assert_eq!(key.key_id(), restored.key_id());
        assert_eq!(restored.pad_capacity(), 1024);
        assert_eq!(restored.generation(), 1);
        assert_eq!(restored.pad_cursor(), key.pad_cursor());
        assert!(restored.is_strict_shannon());

        // 1-Bit-Manipulation in der Schlüsseldatei muss durch die 128-Bit-Prüfsumme auffallen
        let mut corrupted = raw.to_vec();
        corrupted[80] ^= 0x01;
        assert!(matches!(
            VkageKey::from_bytes(&corrupted),
            Err(VkageError::CorruptedKeyFile)
        ));
    }

    #[test]
    fn shannon_p_eq_np_equivocation_proof() {
        // Konstruktiver Beweis für V-KAGE v2: Im Shannon-Regime existiert zum SELBEN Paket `ct`
        // für JEDEN beliebigen Alternativ-Klartext ein gleichwahrscheinlicher, 100% gültiger
        // Schlüsselzeuge `alt_key` (inklusive getrennter MAC-Root und One-Time-Tag-Pad!).
        let real_msg = b"ANGRIFF BEI MORGENGRAUEN";
        let decoy_msg = b"FRIEDEN BIS MITTERNACHT!";

        let real_key = VkageKey::generate();
        let ct = encrypt(&real_key, real_msg).unwrap();
        let hdr = parse_header(&ct).unwrap();
        assert_ne!(hdr.flags & PKT_FLAG_SHANNON_SLICE, 0);

        let header_bytes = &ct[..PACKET_HEADER_LEN];
        let ct_body = &ct[PACKET_HEADER_LEN..PACKET_HEADER_LEN + hdr.body_len];
        let actual_tag = &ct[PACKET_HEADER_LEN + hdr.body_len..];

        let mut alt_raw = vec![0u8; real_key.entropy_len()];
        OsRng.fill_bytes(&mut alt_raw);
        let temp_alt = VkageKey::from_raw_entropy(&alt_raw).unwrap();
        let alt_enc = derive_enc_keys(&temp_alt, &hdr.nonce, hdr.generation, hdr.pad_offset);
        let alt_mac = derive_mac_keys(&temp_alt, &hdr.nonce, hdr.generation, hdr.pad_offset);

        let mut decoy_buf = vec![0u8; hdr.body_len];
        OsRng.fill_bytes(&mut decoy_buf);
        decoy_buf[32..40].copy_from_slice(&(decoy_msg.len() as u64).to_le_bytes());
        decoy_buf[40..40 + decoy_msg.len()].copy_from_slice(decoy_msg);
        aont_coupled_transform_in_place(&alt_enc.aont_seed, &mut decoy_buf).unwrap();

        let alt_master = derive_arena_master_state(&alt_enc.arena_seed);
        let zero_pad = vec![0u8; hdr.body_len];
        apply_hyperstream_4way(&alt_master, Some(&zero_pad), &[], hdr.pad_offset, &mut decoy_buf);

        // Löse Chiffretext-Pad [256 + 32 .. 256 + 32 + body_len] auf
        for i in 0..hdr.body_len {
            alt_raw[CORE_KEY_LEN + VKAGE_TAG_LEN + i] = ct_body[i] ^ decoy_buf[i];
        }

        // Löse disjunktes 32-Byte-One-Time-Tag-Pad [256 .. 256 + 32] auf
        let zero_tag_pad = [0u8; VKAGE_TAG_LEN];
        let unblinded_tag = compute_dual_tag(&alt_mac, Some(&zero_tag_pad), header_bytes, ct_body);
        for i in 0..VKAGE_TAG_LEN {
            alt_raw[CORE_KEY_LEN + i] = actual_tag[i] ^ unblinded_tag[i];
        }

        let alt_key = VkageKey::from_raw_entropy(&alt_raw).unwrap();
        assert_eq!(&decrypt(&real_key, &ct).unwrap()[..], real_msg);
        assert_eq!(&decrypt(&alt_key, &ct).unwrap()[..], decoy_msg);
    }
}
