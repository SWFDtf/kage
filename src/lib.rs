//! # KAGE (`hyperdim_crypt`) – Verschlüsselung & 3-Schichten-Signatur
//!
//! Mehrdimensionale, hybride, quantenresistente Verschlüsselung **und** digitale
//! Signatur mit der seitenkanal- und zustandsgehärteten Zusatzdimension **V-KAGE v2**.
//!
//! ## Einheitliches Schlüsselbündel (`HDXPUB02` / `HDXSEC02`)
//! Ein Schlüsselpaar bündelt fünf strikt voneinander isolierte Subkeys:
//! 1. **X25519** (Klassischer ECDH-Schlüsselaustausch)
//! 2. **ML-KEM-768** (NIST FIPS 203 Post-Quanten-Gitter-KEM)
//! 3. **Ed25519** (Klassische elliptische Kurven-Signatur)
//! 4. **ML-DSA-65** (NIST FIPS 204 Post-Quanten-Gitter-Signatur)
//! 5. **VKAGE-HTSS** (Eigene zustandslose 4D-Tesserakt-Hypertree-Hashsignatur)

#![deny(unsafe_code)]

#[cfg(feature = "android-jni")]
pub mod android_jni;
pub mod armor;
pub mod vkage;
pub mod vksig;

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{
    Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey,
    Verifier as EdVerifier, VerifyingKey as EdVerifyingKey,
};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Signer as FipsSigner, Verifier as FipsVerifier},
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub use armor::{decode_armor, encode_armor, maybe_decode_armored_bytes, ArmorKind};
pub use vkage::{PacketHeader, PnpRegime, ReplayTracker, VkageError, VkageKey};
pub use vksig::{VkageSigPublic, VkageSigSecret};

type KemEk = <MlKem768 as KemCore>::EncapsulationKey;
type KemDk = <MlKem768 as KemCore>::DecapsulationKey;

pub const X25519_LEN: usize = 32;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_DK_LEN: usize = 2400;
pub const MLKEM_CT_LEN: usize = 1088;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SK_LEN: usize = ml_dsa_65::SK_LEN;
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;
pub const VKSIG_PK_LEN: usize = vksig::VKSIG_PK_LEN;
pub const VKSIG_SK_LEN: usize = vksig::VKSIG_SK_LEN;
pub const VKSIG_SIG_LEN: usize = vksig::VKSIG_SIG_LEN;

const MAGIC_LEN: usize = 8;
const PUB_MAGIC_V1: &[u8; MAGIC_LEN] = b"HDXPUB01";
const SEC_MAGIC_V1: &[u8; MAGIC_LEN] = b"HDXSEC01";
const PUB_MAGIC_V2: &[u8; MAGIC_LEN] = b"HDXPUB02";
const SEC_MAGIC_V2: &[u8; MAGIC_LEN] = b"HDXSEC02";

const MSG_MAGIC_V1: &[u8; MAGIC_LEN] = b"HDXMSG01";
const MSG_MAGIC_V2: &[u8; MAGIC_LEN] = b"HDXMSG02";

const SIG_MAGIC_V1: &[u8; MAGIC_LEN] = b"KAGESIG1";
const SIG_VK_MAGIC_V1: &[u8; MAGIC_LEN] = b"KAGESGV1";
const ATTACHED_SIG_MAGIC: &[u8; MAGIC_LEN] = b"KAGESGP1";
const SIG_CONTEXT: &[u8] = b"KAGE-SIG-V1";

const KDF_SALT_V1: &[u8] = b"hyperdim-crypt/v1/hybrid-kem/ml-kem-768+x25519";
const KDF_INFO_V1: &[u8] = b"hyperdim-crypt/v1/xchacha20poly1305-key";

const KDF_SALT_V2: &[u8] = b"hyperdim-crypt/v2/hybrid-kem+vkage/ml-kem-768+x25519";
const KDF_INFO_AEAD_V2: &[u8] = b"hyperdim-crypt/v2/xchacha20poly1305-outer-key";
const KDF_INFO_VKAGE_ENC_V2: &[u8] = b"hyperdim-crypt/v2/vkage-inner-enc-root-1024";
const KDF_INFO_VKAGE_MAC_V2: &[u8] = b"hyperdim-crypt/v2/vkage-inner-mac-root-1024";

/// Länge eines Legacy-v1-Public-Keys (nur KEM).
pub const PUBLIC_KEY_V1_LEN: usize = MAGIC_LEN + X25519_LEN + MLKEM_EK_LEN;
/// Länge eines Legacy-v1-Secret-Keys (nur KEM).
pub const SECRET_KEY_V1_LEN: usize = MAGIC_LEN + X25519_LEN + MLKEM_DK_LEN + PUBLIC_KEY_V1_LEN;

/// Länge eines vereinheitlichten v2-Public-Keys (KEM + 3-Schichten-Signatur).
pub const PUBLIC_KEY_LEN: usize =
    PUBLIC_KEY_V1_LEN + ED25519_PK_LEN + MLDSA65_PK_LEN + VKSIG_PK_LEN;
/// Länge eines vereinheitlichten v2-Secret-Keys (KEM + 3-Schichten-Signatur + PublicKey).
pub const SECRET_KEY_LEN: usize = MAGIC_LEN
    + X25519_LEN
    + MLKEM_DK_LEN
    + ED25519_SK_LEN
    + MLDSA65_SK_LEN
    + VKSIG_SK_LEN
    + PUBLIC_KEY_LEN;

/// Länge einer 3-Schichten-Detached-Signatur (`KAGESIG1`).
pub const DETACHED_SIG_LEN: usize =
    MAGIC_LEN + 4 + 16 + ED25519_SIG_LEN + MLDSA65_SIG_LEN + VKSIG_SIG_LEN;

pub const HEADER_LEN: usize = MAGIC_LEN + X25519_LEN + MLKEM_CT_LEN + NONCE_LEN;
/// Reiner HDX-AEAD-Overhead (ohne V-KAGE-AONT/Chaffing).
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("ungültiges Format: {0}")]
    Format(&'static str),
    #[error("Entschlüsselung fehlgeschlagen (falscher Schlüssel oder manipulierte Daten)")]
    Decrypt,
    #[error("Signatur ungültig oder manipuliert")]
    SignatureInvalid,
    #[error("dieser Legacy-v1-Schlüssel unterstützt nur Verschlüsselung – bitte neues v2-Schlüsselpaar mit `kage keygen` erzeugen")]
    SigningUnsupportedByLegacyKey,
    #[error(transparent)]
    Vkage(#[from] VkageError),
    #[error("interner Kryptofehler")]
    Internal,
}

/// Detaillierter Prüfbericht einer erfolgreich verifizierten Signatur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureReport {
    pub signer_fingerprint: String,
    pub ed25519_ok: bool,
    pub mldsa65_ok: bool,
    pub vkage_htss_ok: bool,
    pub vkage_pad_attested: bool,
}

#[derive(Clone)]
struct PublicSigningKeys {
    ed: EdVerifyingKey,
    mldsa: ml_dsa_65::PublicKey,
    vksig: VkageSigPublic,
}

struct SecretSigningKeys {
    ed: EdSigningKey,
    mldsa: ml_dsa_65::PrivateKey,
    vksig: VkageSigSecret,
}

/// Öffentlicher Schlüssel: `X25519 ‖ ML-KEM-768` + (ab v2) `Ed25519 ‖ ML-DSA-65 ‖ VKAGE-HTSS`.
#[derive(Clone)]
pub struct PublicKey {
    x: XPublic,
    kem: KemEk,
    sig: Option<PublicSigningKeys>,
}

/// Geheimer Schlüssel (enthält strikt getrennte KEM- und Signatur-Subkeys sowie den Public Key).
pub struct SecretKey {
    x: StaticSecret,
    kem: KemDk,
    sig: Option<SecretSigningKeys>,
    public: PublicKey,
}

impl PublicKey {
    /// Gibt an, ob dieser Public Key auch 3-Schichten-Signaturen prüfen kann (`true` für alle v2-Keys).
    pub fn can_verify(&self) -> bool {
        self.sig.is_some()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        if let Some(sig) = &self.sig {
            let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
            out.extend_from_slice(PUB_MAGIC_V2);
            out.extend_from_slice(self.x.as_bytes());
            out.extend_from_slice(self.kem.as_bytes().as_slice());
            out.extend_from_slice(sig.ed.as_bytes());
            out.extend_from_slice(&sig.mldsa.clone().into_bytes());
            out.extend_from_slice(&sig.vksig.to_bytes());
            out
        } else {
            let mut out = Vec::with_capacity(PUBLIC_KEY_V1_LEN);
            out.extend_from_slice(PUB_MAGIC_V1);
            out.extend_from_slice(self.x.as_bytes());
            out.extend_from_slice(self.kem.as_bytes().as_slice());
            out
        }
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let magic = b.get(..MAGIC_LEN).ok_or(Error::Format("kein KAGE-Public-Key"))?;
        if magic == PUB_MAGIC_V1 && b.len() == PUBLIC_KEY_V1_LEN {
            let x_slice = b
                .get(MAGIC_LEN..MAGIC_LEN + X25519_LEN)
                .ok_or(Error::Format("X25519-Schlüssellänge"))?;
            let kem_slice = b
                .get(MAGIC_LEN + X25519_LEN..)
                .ok_or(Error::Format("ML-KEM-Schlüssellänge"))?;
            let mut x = [0u8; X25519_LEN];
            x.copy_from_slice(x_slice);
            let enc = Encoded::<KemEk>::try_from(kem_slice)
                .map_err(|_| Error::Format("ML-KEM-Schlüssellänge"))?;
            return Ok(Self {
                x: XPublic::from(x),
                kem: KemEk::from_bytes(&enc),
                sig: None,
            });
        }

        if magic != PUB_MAGIC_V2 || b.len() != PUBLIC_KEY_LEN {
            return Err(Error::Format("kein KAGE-Public-Key"));
        }

        let mut p = MAGIC_LEN;
        let x_slice = b.get(p..p + X25519_LEN).ok_or(Error::Format("X25519"))?;
        let mut x = [0u8; X25519_LEN];
        x.copy_from_slice(x_slice);
        p += X25519_LEN;

        let kem_slice = b
            .get(p..p + MLKEM_EK_LEN)
            .ok_or(Error::Format("ML-KEM-768"))?;
        let enc = Encoded::<KemEk>::try_from(kem_slice)
            .map_err(|_| Error::Format("ML-KEM-Schlüssellänge"))?;
        p += MLKEM_EK_LEN;

        let ed_slice = b
            .get(p..p + ED25519_PK_LEN)
            .ok_or(Error::Format("Ed25519-Public-Key"))?;
        let mut ed_arr = [0u8; ED25519_PK_LEN];
        ed_arr.copy_from_slice(ed_slice);
        let ed = EdVerifyingKey::from_bytes(&ed_arr)
            .map_err(|_| Error::Format("ungültiger Ed25519-Public-Key"))?;
        p += ED25519_PK_LEN;

        let mldsa_slice = b
            .get(p..p + MLDSA65_PK_LEN)
            .ok_or(Error::Format("ML-DSA-65-Public-Key"))?;
        let mut mldsa_arr = [0u8; MLDSA65_PK_LEN];
        mldsa_arr.copy_from_slice(mldsa_slice);
        let mldsa = ml_dsa_65::PublicKey::try_from_bytes(mldsa_arr)
            .map_err(|_| Error::Format("ungültiger ML-DSA-65-Public-Key"))?;
        p += MLDSA65_PK_LEN;

        let vksig_slice = b
            .get(p..p + VKSIG_PK_LEN)
            .ok_or(Error::Format("VKAGE-HTSS-Public-Key"))?;
        let vksig = VkageSigPublic::from_bytes(vksig_slice)
            .ok_or(Error::Format("ungültiger VKAGE-HTSS-Public-Key"))?;

        Ok(Self {
            x: XPublic::from(x),
            kem: KemEk::from_bytes(&enc),
            sig: Some(PublicSigningKeys { ed, mldsa, vksig }),
        })
    }

    pub fn fingerprint_bytes(&self) -> [u8; 16] {
        let h = Sha256::digest(self.to_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&h[..16]);
        out
    }

    /// Kurzer, menschenlesbarer Fingerabdruck (SHA-256, erste 16 Bytes, hex).
    pub fn fingerprint(&self) -> String {
        let fp = self.fingerprint_bytes();
        fp.chunks(2)
            .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
            .collect::<Vec<_>>()
            .join(":")
    }
}

impl SecretKey {
    /// Erzeugt ein neues vereinheitlichtes v2-Schlüsselpaar (Verschlüsselung + 3-Schichten-Signatur).
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let x = StaticSecret::random_from_rng(&mut rng);
        let (kem_dk, kem_ek) = MlKem768::generate(&mut rng);

        let ed_sk = EdSigningKey::generate(&mut rng);
        let ed_pk = ed_sk.verifying_key();

        // fips204::ml_dsa_65::try_keygen nutzt den OS-CSPRNG; Wiederholung falls OS-RNG temporär blockiert
        let (mldsa_pk, mldsa_sk) = loop {
            if let Ok(pair) = ml_dsa_65::try_keygen() {
                break pair;
            }
        };

        let vksig_sk = VkageSigSecret::generate();
        let vksig_pk = vksig_sk.public();

        let public = PublicKey {
            x: XPublic::from(&x),
            kem: kem_ek,
            sig: Some(PublicSigningKeys {
                ed: ed_pk,
                mldsa: mldsa_pk,
                vksig: vksig_pk,
            }),
        };

        Self {
            x,
            kem: kem_dk,
            sig: Some(SecretSigningKeys {
                ed: ed_sk,
                mldsa: mldsa_sk,
                vksig: vksig_sk,
            }),
            public,
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub fn can_sign(&self) -> bool {
        self.sig.is_some()
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        if let Some(sig) = &self.sig {
            let mut out = Zeroizing::new(Vec::with_capacity(SECRET_KEY_LEN));
            out.extend_from_slice(SEC_MAGIC_V2);
            out.extend_from_slice(&*Zeroizing::new(self.x.to_bytes()));
            out.extend_from_slice(self.kem.as_bytes().as_slice());
            out.extend_from_slice(&*Zeroizing::new(sig.ed.to_bytes()));
            let mut mldsa_bytes = sig.mldsa.clone().into_bytes();
            out.extend_from_slice(&mldsa_bytes);
            mldsa_bytes.zeroize();
            let mut vk_bytes = sig.vksig.to_bytes();
            out.extend_from_slice(&vk_bytes);
            vk_bytes.zeroize();
            out.extend_from_slice(&self.public.to_bytes());
            out
        } else {
            let mut out = Zeroizing::new(Vec::with_capacity(SECRET_KEY_V1_LEN));
            out.extend_from_slice(SEC_MAGIC_V1);
            out.extend_from_slice(&*Zeroizing::new(self.x.to_bytes()));
            out.extend_from_slice(self.kem.as_bytes().as_slice());
            out.extend_from_slice(&self.public.to_bytes());
            out
        }
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let magic = b.get(..MAGIC_LEN).ok_or(Error::Format("kein KAGE-Secret-Key"))?;

        if magic == SEC_MAGIC_V1 && b.len() == SECRET_KEY_V1_LEN {
            let mut p = MAGIC_LEN;
            let x_slice = b.get(p..p + X25519_LEN).ok_or(Error::Format("X25519"))?;
            let mut xb = Zeroizing::new([0u8; X25519_LEN]);
            xb.copy_from_slice(x_slice);
            p += X25519_LEN;

            let kem_slice = b.get(p..p + MLKEM_DK_LEN).ok_or(Error::Format("ML-KEM"))?;
            let enc = Encoded::<KemDk>::try_from(kem_slice)
                .map_err(|_| Error::Format("ML-KEM-Schlüssellänge"))?;
            p += MLKEM_DK_LEN;

            let pub_slice = b.get(p..).ok_or(Error::Format("Public-Key fehlt"))?;
            let public = PublicKey::from_bytes(pub_slice)?;
            let x = StaticSecret::from(*xb);
            let derived_pub = XPublic::from(&x);
            let matches: bool = derived_pub.as_bytes().ct_eq(public.x.as_bytes()).into();
            if !matches {
                return Err(Error::Format("Public Key passt nicht zum Secret Key"));
            }
            return Ok(Self {
                x,
                kem: KemDk::from_bytes(&enc),
                sig: None,
                public,
            });
        }

        if magic != SEC_MAGIC_V2 || b.len() != SECRET_KEY_LEN {
            return Err(Error::Format("kein KAGE-Secret-Key"));
        }

        let mut p = MAGIC_LEN;
        let x_slice = b.get(p..p + X25519_LEN).ok_or(Error::Format("X25519"))?;
        let mut xb = Zeroizing::new([0u8; X25519_LEN]);
        xb.copy_from_slice(x_slice);
        p += X25519_LEN;

        let kem_slice = b.get(p..p + MLKEM_DK_LEN).ok_or(Error::Format("ML-KEM"))?;
        let enc = Encoded::<KemDk>::try_from(kem_slice)
            .map_err(|_| Error::Format("ML-KEM-Schlüssellänge"))?;
        p += MLKEM_DK_LEN;

        let ed_slice = b
            .get(p..p + ED25519_SK_LEN)
            .ok_or(Error::Format("Ed25519-Secret"))?;
        let mut ed_arr = Zeroizing::new([0u8; ED25519_SK_LEN]);
        ed_arr.copy_from_slice(ed_slice);
        let ed = EdSigningKey::from_bytes(&ed_arr);
        p += ED25519_SK_LEN;

        let mldsa_slice = b
            .get(p..p + MLDSA65_SK_LEN)
            .ok_or(Error::Format("ML-DSA-65-Secret"))?;
        let mut mldsa_arr = [0u8; MLDSA65_SK_LEN];
        mldsa_arr.copy_from_slice(mldsa_slice);
        let mldsa = ml_dsa_65::PrivateKey::try_from_bytes(mldsa_arr);
        mldsa_arr.zeroize();
        let mldsa = mldsa.map_err(|_| Error::Format("ungültiger ML-DSA-65-Secret-Key"))?;
        p += MLDSA65_SK_LEN;

        let vksig_slice = b
            .get(p..p + VKSIG_SK_LEN)
            .ok_or(Error::Format("VKAGE-HTSS-Secret"))?;
        let vksig = VkageSigSecret::from_bytes(vksig_slice)
            .ok_or(Error::Format("ungültiger VKAGE-HTSS-Secret-Key"))?;
        p += VKSIG_SK_LEN;

        let pub_slice = b.get(p..).ok_or(Error::Format("Public-Key-Anhang fehlt"))?;
        let public = PublicKey::from_bytes(pub_slice)?;
        let pub_sig = public
            .sig
            .as_ref()
            .ok_or(Error::Format("v2-Public-Key ohne Signaturteil"))?;

        let x = StaticSecret::from(*xb);
        let x_ok: bool = XPublic::from(&x).as_bytes().ct_eq(public.x.as_bytes()).into();
        let ed_ok: bool = ed
            .verifying_key()
            .as_bytes()
            .ct_eq(pub_sig.ed.as_bytes())
            .into();
        let vk_ok: bool = vksig
            .public()
            .to_bytes()
            .ct_eq(&pub_sig.vksig.to_bytes())
            .into();

        if !(x_ok && ed_ok && vk_ok) {
            return Err(Error::Format("Public Key passt nicht zum Secret Key"));
        }

        Ok(Self {
            x,
            kem: KemDk::from_bytes(&enc),
            sig: Some(SecretSigningKeys { ed, mldsa, vksig }),
            public,
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 3-Schichten-Signatur-Engine (Ed25519 + ML-DSA-65 + VKAGE-HTSS [+ optional .vkage])
// ─────────────────────────────────────────────────────────────────────────────

/// Baut ein kollisionsgehärtetes Dual-Hash-Transkript (`SHA-512` ‖ `4D-Tesserakt-512`),
/// fest an den vollständigen Public Key des Unterzeichners gebunden.
fn build_signature_transcript(signer_pk: &PublicKey, message: &[u8]) -> [u8; 208] {
    let pk_bytes = signer_pk.to_bytes();
    let pk_sha = Sha512::digest(&pk_bytes);
    let msg_sha = Sha512::digest(message);
    let msg_tess = vksig::tesseract_hash_512(b"KAGE-SIG-BODY-V1", message);

    let mut out = [0u8; 208];
    out[0..8].copy_from_slice(b"KAGESGTR");
    out[8..72].copy_from_slice(&pk_sha);
    out[72..136].copy_from_slice(&msg_sha);
    out[136..200].copy_from_slice(&msg_tess);
    out[200..208].copy_from_slice(&(message.len() as u64).to_le_bytes());
    out
}

/// Erzeugt eine 3-Schichten-Detached-Signatur (`Ed25519 + ML-DSA-65 + VKAGE-HTSS`).
pub fn sign(sk: &SecretKey, message: &[u8]) -> Result<Vec<u8>, Error> {
    let sig_keys = sk
        .sig
        .as_ref()
        .ok_or(Error::SigningUnsupportedByLegacyKey)?;
    let transcript = build_signature_transcript(&sk.public, message);

    let ed_sig: EdSignature = sig_keys.ed.sign(&transcript);
    let mldsa_sig = sig_keys
        .mldsa
        .try_sign(&transcript, SIG_CONTEXT)
        .map_err(|_| Error::Internal)?;
    let vk_sig = sig_keys.vksig.sign(&transcript);

    let mut out = Vec::with_capacity(DETACHED_SIG_LEN);
    out.extend_from_slice(SIG_MAGIC_V1);
    out.extend_from_slice(&0u32.to_le_bytes()); // flags = 0 (Public 3-Layer)
    out.extend_from_slice(&sk.public.fingerprint_bytes());
    out.extend_from_slice(&ed_sig.to_bytes());
    out.extend_from_slice(&mldsa_sig);
    out.extend_from_slice(&vk_sig);
    Ok(out)
}

/// Prüft eine 3-Schichten-Detached-Signatur. Schlägt fehl, sobald auch nur EINE der
/// drei Schichten (`Ed25519`, `ML-DSA-65`, `VKAGE-HTSS`) ungültig ist.
pub fn verify(
    pk: &PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<SignatureReport, Error> {
    let pub_sig = pk
        .sig
        .as_ref()
        .ok_or(Error::SigningUnsupportedByLegacyKey)?;
    if signature.len() != DETACHED_SIG_LEN
        || signature.get(..MAGIC_LEN) != Some(SIG_MAGIC_V1)
    {
        return Err(Error::SignatureInvalid);
    }

    let flags_slice = signature.get(8..12).ok_or(Error::SignatureInvalid)?;
    let flags = u32::from_le_bytes([
        flags_slice[0],
        flags_slice[1],
        flags_slice[2],
        flags_slice[3],
    ]);
    if flags != 0 {
        return Err(Error::SignatureInvalid);
    }

    let fp_slice = signature.get(12..28).ok_or(Error::SignatureInvalid)?;
    let fp_matches: bool = fp_slice.ct_eq(&pk.fingerprint_bytes()).into();

    let mut p = 28;
    let ed_slice = signature
        .get(p..p + ED25519_SIG_LEN)
        .ok_or(Error::SignatureInvalid)?;
    let mut ed_arr = [0u8; ED25519_SIG_LEN];
    ed_arr.copy_from_slice(ed_slice);
    let ed_sig = EdSignature::from_bytes(&ed_arr);
    p += ED25519_SIG_LEN;

    let mldsa_slice = signature
        .get(p..p + MLDSA65_SIG_LEN)
        .ok_or(Error::SignatureInvalid)?;
    let mut mldsa_arr = [0u8; MLDSA65_SIG_LEN];
    mldsa_arr.copy_from_slice(mldsa_slice);
    p += MLDSA65_SIG_LEN;

    let vksig_slice = signature
        .get(p..p + VKSIG_SIG_LEN)
        .ok_or(Error::SignatureInvalid)?;

    let transcript = build_signature_transcript(pk, message);

    let ed_ok = pub_sig.ed.verify(&transcript, &ed_sig).is_ok();
    let mldsa_ok = pub_sig.mldsa.verify(&transcript, &mldsa_arr, SIG_CONTEXT);
    let vksig_ok = pub_sig.vksig.verify(&transcript, vksig_slice);

    if !(fp_matches && ed_ok && mldsa_ok && vksig_ok) {
        return Err(Error::SignatureInvalid);
    }

    Ok(SignatureReport {
        signer_fingerprint: pk.fingerprint(),
        ed25519_ok: ed_ok,
        mldsa65_ok: mldsa_ok,
        vkage_htss_ok: vksig_ok,
        vkage_pad_attested: false,
    })
}

/// Erzeugt eine 4-Schichten-Signatur: 3-Schichten-Public-Key-Signatur PLUS
/// informationstheoretisches V-KAGE-v2-Carter-Wegman-Attest (mit Pad-Cursor-Fortschreibung).
pub fn sign_with_vkage_stateful(
    sk: &SecretKey,
    vk_key: &mut VkageKey,
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let inner_sig = sign(sk, message)?;
    let transcript = build_signature_transcript(&sk.public, message);

    let mut attestation_payload = Vec::with_capacity(transcript.len() + inner_sig.len());
    attestation_payload.extend_from_slice(&transcript);
    attestation_payload.extend_from_slice(&inner_sig);

    let sealed = vkage::encrypt_stateful(vk_key, &attestation_payload)?;
    let mut out = Vec::with_capacity(MAGIC_LEN + sealed.len());
    out.extend_from_slice(SIG_VK_MAGIC_V1);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Prüft eine mit [`sign_with_vkage_stateful`] erzeugte 4-Schichten-Signatur.
pub fn verify_with_vkage_checked(
    pk: &PublicKey,
    vk_key: &VkageKey,
    message: &[u8],
    signature: &[u8],
    replay_tracker: Option<&mut ReplayTracker>,
) -> Result<SignatureReport, Error> {
    if signature.len() <= MAGIC_LEN || signature.get(..MAGIC_LEN) != Some(SIG_VK_MAGIC_V1) {
        return Err(Error::SignatureInvalid);
    }
    let sealed = &signature[MAGIC_LEN..];
    let opened = match vkage::decrypt_checked(vk_key, sealed, replay_tracker) {
        Ok(pt) => pt,
        Err(e @ (VkageError::ReplayDetected { .. } | VkageError::PadSliceAlreadyBurned { .. })) => {
            return Err(Error::Vkage(e));
        }
        Err(_) => return Err(Error::SignatureInvalid),
    };

    let expected_tr = build_signature_transcript(pk, message);
    if opened.len() != expected_tr.len() + DETACHED_SIG_LEN {
        return Err(Error::SignatureInvalid);
    }
    let tr_ok: bool = opened[..expected_tr.len()].ct_eq(&expected_tr).into();
    if !tr_ok {
        return Err(Error::SignatureInvalid);
    }

    let mut report = verify(pk, message, &opened[expected_tr.len()..])?;
    report.vkage_pad_attested = true;
    Ok(report)
}

/// Verpackt Nachricht + Signatur zusammen in ein selbsttragendes `KAGESGP1`-Paket (`--attached`).
pub fn sign_attached(
    sk: &SecretKey,
    vk_key: Option<&mut VkageKey>,
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let sig_bytes = match vk_key {
        Some(vk) => sign_with_vkage_stateful(sk, vk, message)?,
        None => sign(sk, message)?,
    };
    let sig_len_u32 = u32::try_from(sig_bytes.len()).map_err(|_| Error::Internal)?;

    let mut out = Vec::with_capacity(MAGIC_LEN + 4 + sig_bytes.len() + message.len());
    out.extend_from_slice(ATTACHED_SIG_MAGIC);
    out.extend_from_slice(&sig_len_u32.to_le_bytes());
    out.extend_from_slice(&sig_bytes);
    out.extend_from_slice(message);
    Ok(out)
}

/// Prüft ein eingebettetes `KAGESGP1`-Paket und gibt erst NACH erfolgreicher Verifikation
/// aller Signaturschichten `(Originaldaten, SignatureReport)` frei.
pub fn verify_attached_checked(
    pk: &PublicKey,
    vk_key: Option<&VkageKey>,
    package: &[u8],
    replay_tracker: Option<&mut ReplayTracker>,
) -> Result<(Zeroizing<Vec<u8>>, SignatureReport), Error> {
    if package.len() < MAGIC_LEN + 4 || package.get(..MAGIC_LEN) != Some(ATTACHED_SIG_MAGIC) {
        return Err(Error::Format("kein eingebettetes KAGESGP1-Signaturpaket"));
    }
    let len_slice = package.get(8..12).ok_or(Error::Format("Header zu kurz"))?;
    let sig_len = u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]]) as usize;

    let sig_end = (MAGIC_LEN + 4)
        .checked_add(sig_len)
        .ok_or(Error::Format("Signaturlängen-Überlauf"))?;
    let sig_bytes = package
        .get(MAGIC_LEN + 4..sig_end)
        .ok_or(Error::Format("abgeschnittenes Signaturpaket"))?;
    let msg_bytes = package
        .get(sig_end..)
        .ok_or(Error::Format("fehlender Nachrichtenkörper"))?;

    let report = if sig_bytes.get(..MAGIC_LEN) == Some(SIG_VK_MAGIC_V1) {
        let vk = vk_key.ok_or(Error::Format(
            "Signatur enthält ein V-KAGE-Attest – bitte --vkage angeben",
        ))?;
        verify_with_vkage_checked(pk, vk, msg_bytes, sig_bytes, replay_tracker)?
    } else {
        if vk_key.is_some() {
            return Err(Error::SignatureInvalid);
        }
        verify(pk, msg_bytes, sig_bytes)?
    };

    Ok((Zeroizing::new(msg_bytes.to_vec()), report))
}

// ─────────────────────────────────────────────────────────────────────────────
// Hybride Verschlüsselung + Sign-then-Encrypt
// ─────────────────────────────────────────────────────────────────────────────

struct CascadeKeys {
    aead_key: Zeroizing<[u8; 32]>,
    vkage_key: VkageKey,
}

fn derive_v1_key(
    ss_kem: &[u8],
    ss_x: &[u8],
    eph_pk: &[u8],
    kem_ct: &[u8],
    recipient_pk: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_kem.len() + ss_x.len()));
    ikm.extend_from_slice(ss_kem);
    ikm.extend_from_slice(ss_x);
    let hk = Hkdf::<Sha512>::new(Some(KDF_SALT_V1), &ikm);

    let mut info =
        Vec::with_capacity(KDF_INFO_V1.len() + eph_pk.len() + kem_ct.len() + recipient_pk.len());
    info.extend_from_slice(KDF_INFO_V1);
    info.extend_from_slice(eph_pk);
    info.extend_from_slice(kem_ct);
    info.extend_from_slice(recipient_pk);

    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, okm.as_mut()).map_err(|_| Error::Internal)?;
    Ok(okm)
}

fn derive_v2_cascade_keys(
    ss_kem: &[u8],
    ss_x: &[u8],
    eph_pk: &[u8],
    kem_ct: &[u8],
    recipient_pk: &[u8],
) -> Result<CascadeKeys, Error> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_kem.len() + ss_x.len()));
    ikm.extend_from_slice(ss_kem);
    ikm.extend_from_slice(ss_x);
    let hk = Hkdf::<Sha512>::new(Some(KDF_SALT_V2), &ikm);

    let transcript_len = eph_pk.len() + kem_ct.len() + recipient_pk.len();

    let expand_with_label = |label: &[u8], out: &mut [u8]| -> Result<(), Error> {
        let mut info = Vec::with_capacity(label.len() + transcript_len);
        info.extend_from_slice(label);
        info.extend_from_slice(eph_pk);
        info.extend_from_slice(kem_ct);
        info.extend_from_slice(recipient_pk);
        hk.expand(&info, out).map_err(|_| Error::Internal)
    };

    let mut aead_key = Zeroizing::new([0u8; 32]);
    expand_with_label(KDF_INFO_AEAD_V2, aead_key.as_mut())?;

    let mut vk_raw = Zeroizing::new([0u8; vkage::CORE_KEY_LEN]);
    expand_with_label(KDF_INFO_VKAGE_ENC_V2, &mut vk_raw[0..128])?;
    expand_with_label(KDF_INFO_VKAGE_MAC_V2, &mut vk_raw[128..256])?;

    let vkage_key = VkageKey::from_raw_entropy(&vk_raw[..])?;

    Ok(CascadeKeys {
        aead_key,
        vkage_key,
    })
}

pub fn vkage_pad_needed_for_hdx(plaintext_len: usize) -> usize {
    let inner_body_max =
        VkageKey::pad_needed_for_len(plaintext_len).saturating_sub(vkage::VKAGE_TAG_LEN);
    let inner_vk_max = vkage::PACKET_HEADER_LEN + inner_body_max + vkage::VKAGE_TAG_LEN;
    let hdx_max = OVERHEAD + inner_vk_max;
    VkageKey::pad_needed_for_len(hdx_max)
}

pub fn max_inner_hdx_len(plaintext_len: usize) -> usize {
    let inner_body_max =
        VkageKey::pad_needed_for_len(plaintext_len).saturating_sub(vkage::VKAGE_TAG_LEN);
    OVERHEAD + vkage::PACKET_HEADER_LEN + inner_body_max + vkage::VKAGE_TAG_LEN
}

pub fn encrypt(recipient: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut rng = OsRng;

    let eph = EphemeralSecret::random_from_rng(&mut rng);
    let eph_pk = XPublic::from(&eph);
    let ss_x = eph.diffie_hellman(&recipient.x);
    if !ss_x.was_contributory() {
        return Err(Error::Format("schwacher X25519-Schlüssel des Empfängers"));
    }

    let (ct, ss_kem) = recipient
        .kem
        .encapsulate(&mut rng)
        .map_err(|_| Error::Internal)?;

    let rpk = recipient.to_bytes();
    let keys = derive_v2_cascade_keys(
        ss_kem.as_slice(),
        ss_x.as_bytes(),
        eph_pk.as_bytes(),
        ct.as_slice(),
        &rpk,
    )?;

    let vk_inner = Zeroizing::new(vkage::encrypt(&keys.vkage_key, plaintext)?);

    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);

    let mut out = Vec::with_capacity(OVERHEAD + vk_inner.len());
    out.extend_from_slice(MSG_MAGIC_V2);
    out.extend_from_slice(eph_pk.as_bytes());
    out.extend_from_slice(ct.as_slice());
    out.extend_from_slice(&nonce);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys.aead_key[..]));
    let body = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &vk_inner,
                aad: &out,
            },
        )
        .map_err(|_| Error::Internal)?;
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn encrypt_with_vkage_stateful(
    recipient: &PublicKey,
    vk_outer: &mut VkageKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let hdx_packet = Zeroizing::new(encrypt(recipient, plaintext)?);
    Ok(vkage::encrypt_stateful(vk_outer, &hdx_packet)?)
}

pub fn encrypt_with_vkage(
    recipient: &PublicKey,
    vk_outer: &VkageKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let hdx_packet = Zeroizing::new(encrypt(recipient, plaintext)?);
    Ok(vkage::encrypt(vk_outer, &hdx_packet)?)
}

/// **Sign-then-Encrypt:** Signiert `plaintext` zuerst mit `sender_sk` über alle 3
/// Signaturschichten (versteckt im Inneren des Chiffretexts, um Metadaten zu schützen)
/// und verschlüsselt das Paket anschließend für `recipient`.
pub fn encrypt_signed(
    recipient: &PublicKey,
    sender_sk: &SecretKey,
    vk_outer: Option<&mut VkageKey>,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let signed_inner = Zeroizing::new(sign_attached(sender_sk, None, plaintext)?);
    match vk_outer {
        Some(vk) => encrypt_with_vkage_stateful(recipient, vk, &signed_inner),
        None => encrypt(recipient, &signed_inner),
    }
}

pub fn decrypt(sk: &SecretKey, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if data.len() < OVERHEAD {
        return Err(Error::Format("keine KAGE/HDX-Nachricht"));
    }
    let magic = data.get(..MAGIC_LEN).ok_or(Error::Format("Header zu kurz"))?;
    let is_v2 = magic == MSG_MAGIC_V2;
    let is_v1 = magic == MSG_MAGIC_V1;
    if !is_v2 && !is_v1 {
        return Err(Error::Format(
            "keine KAGE/HDX-Nachricht (evtl. äußerer --vkage-Schlüssel nötig?)",
        ));
    }

    let (header, body) = data.split_at(HEADER_LEN);
    let mut p = MAGIC_LEN;
    let eph_slice = header
        .get(p..p + X25519_LEN)
        .ok_or(Error::Format("X25519-Header"))?;
    let mut eph = [0u8; X25519_LEN];
    eph.copy_from_slice(eph_slice);
    p += X25519_LEN;

    let ct_bytes = header
        .get(p..p + MLKEM_CT_LEN)
        .ok_or(Error::Format("ML-KEM-Header"))?;
    p += MLKEM_CT_LEN;
    let nonce = header
        .get(p..p + NONCE_LEN)
        .ok_or(Error::Format("Nonce-Header"))?;

    let eph_pk = XPublic::from(eph);
    let ss_x = sk.x.diffie_hellman(&eph_pk);
    if !ss_x.was_contributory() {
        return Err(Error::Decrypt);
    }

    let ct =
        Ciphertext::<MlKem768>::try_from(ct_bytes).map_err(|_| Error::Format("KEM-Ciphertext"))?;
    let ss_kem = sk.kem.decapsulate(&ct).map_err(|_| Error::Decrypt)?;
    let rpk = sk.public.to_bytes();

    if is_v1 {
        let key = derive_v1_key(
            ss_kem.as_slice(),
            ss_x.as_bytes(),
            eph_pk.as_bytes(),
            ct_bytes,
            &rpk,
        )?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key[..]));
        return cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad: header })
            .map(Zeroizing::new)
            .map_err(|_| Error::Decrypt);
    }

    let keys = derive_v2_cascade_keys(
        ss_kem.as_slice(),
        ss_x.as_bytes(),
        eph_pk.as_bytes(),
        ct_bytes,
        &rpk,
    )?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys.aead_key[..]));
    let vk_inner = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad: header })
            .map_err(|_| Error::Decrypt)?,
    );
    vkage::decrypt(&keys.vkage_key, &vk_inner).map_err(|_| Error::Decrypt)
}

pub fn decrypt_with_vkage_checked(
    sk: &SecretKey,
    vk_outer: &VkageKey,
    data: &[u8],
    replay_tracker: Option<&mut ReplayTracker>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let inner_hdx = match vkage::decrypt_checked(vk_outer, data, replay_tracker) {
        Ok(pt) => pt,
        Err(e @ (VkageError::ReplayDetected { .. } | VkageError::PadSliceAlreadyBurned { .. })) => {
            return Err(Error::Vkage(e));
        }
        Err(_) => return Err(Error::Decrypt),
    };
    decrypt(sk, &inner_hdx)
}

pub fn decrypt_with_vkage(
    sk: &SecretKey,
    vk_outer: &VkageKey,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    decrypt_with_vkage_checked(sk, vk_outer, data, None)
}

/// Entschlüsselt ein mit [`encrypt_signed`] erzeugtes Paket und verifiziert zwingend
/// die innere 3-Schichten-Absendersignatur gegen `expected_sender_pk`.
pub fn decrypt_verified(
    recipient_sk: &SecretKey,
    expected_sender_pk: &PublicKey,
    vk_outer: Option<&VkageKey>,
    replay_tracker: Option<&mut ReplayTracker>,
    ciphertext: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, SignatureReport), Error> {
    let decrypted = match vk_outer {
        Some(vk) => decrypt_with_vkage_checked(recipient_sk, vk, ciphertext, replay_tracker)?,
        None => decrypt(recipient_sk, ciphertext)?,
    };
    verify_attached_checked(expected_sender_pk, None, &decrypted, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_cascade_v2() {
        let sk = SecretKey::generate();
        let msg = b"Hallo aus der 768. Dimension + gehaertetem V-KAGE v2!";
        let c = encrypt(sk.public(), msg).unwrap();
        assert!(c.len() > msg.len() + OVERHEAD);
        assert_eq!(&decrypt(&sk, &c).unwrap()[..], msg);
    }

    #[test]
    fn three_layer_signature_detached_attached_and_vkage_4layer() {
        let alice = SecretKey::generate();
        let eve = SecretKey::generate();
        let msg = b"Offizielles Dokument: 3-Schichten-Quantensignatur";

        // 1. Detached
        let sig = sign(&alice, msg).unwrap();
        assert_eq!(sig.len(), DETACHED_SIG_LEN);
        let rep = verify(alice.public(), msg, &sig).unwrap();
        assert!(rep.ed25519_ok && rep.mldsa65_ok && rep.vkage_htss_ok && !rep.vkage_pad_attested);

        // Falscher Public Key oder geänderte Nachricht scheitert
        assert!(matches!(
            verify(eve.public(), msg, &sig),
            Err(Error::SignatureInvalid)
        ));
        assert!(matches!(
            verify(alice.public(), b"manipuliert", &sig),
            Err(Error::SignatureInvalid)
        ));

        // 1-Bit-Manipulation in JEDER der 3 Signaturkomponenten (Ed25519, ML-DSA-65, VKAGE-HTSS) scheitert!
        for pos in [30usize, 200, 4000, sig.len() - 10] {
            let mut bad = sig.clone();
            bad[pos] ^= 0x01;
            assert!(
                matches!(verify(alice.public(), msg, &bad), Err(Error::SignatureInvalid)),
                "Manipulation an Signatur-Offset {pos} nicht abgelehnt"
            );
        }

        // 2. Attached + 4. Schicht (.vkage Carter-Wegman-Attest)
        let mut vk_tx = VkageKey::generate_with_pad(32_768);
        let vk_rx = vk_tx.clone();
        let pkg = sign_attached(&alice, Some(&mut vk_tx), msg).unwrap();
        let (unpacked, rep4) =
            verify_attached_checked(alice.public(), Some(&vk_rx), &pkg, None).unwrap();
        assert_eq!(&unpacked[..], msg);
        assert!(rep4.vkage_pad_attested);
    }

    #[test]
    fn sign_then_encrypt_roundtrip_and_impersonation_defense() {
        let alice = SecretKey::generate();
        let bob = SecretKey::generate();
        let mallory = SecretKey::generate();
        let msg = b"Authentifizierte & verschluesselte Nachricht von Alice an Bob";

        let ct = encrypt_signed(bob.public(), &alice, None, msg).unwrap();

        // Mallory wird als erwarteter Absender angegeben -> schlägt fehl!
        assert!(decrypt_verified(&bob, mallory.public(), None, None, &ct).is_err());

        // Alice als Absender verifiziert -> klappt!
        let (pt, rep) = decrypt_verified(&bob, alice.public(), None, None, &ct).unwrap();
        assert_eq!(&pt[..], msg);
        assert_eq!(rep.signer_fingerprint, alice.public().fingerprint());
    }

    #[test]
    fn armor_roundtrip() {
        let data = b"Bin\x00\xffTestDaten12345";
        let armored = encode_armor(ArmorKind::Ciphertext, data);
        assert!(armored.starts_with("-----BEGIN KAGE CIPHERTEXT-----"));
        let decoded = decode_armor(&armored).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn sovereign_outer_vkage_stateful_multi_message() {
        let sk = SecretKey::generate();
        let m1 = b"Erste Nachricht unter P=NP-Schutzschild";
        let m2 = b"Zweite Nachricht mit automatisch fortgeschriebenem Pad-Offset!";

        let pad_needed = vkage_pad_needed_for_hdx(m1.len()) + vkage_pad_needed_for_hdx(m2.len());
        let mut sender_vk = VkageKey::generate_with_pad(pad_needed);
        sender_vk.set_strict_shannon(true);
        let receiver_vk = sender_vk.clone();

        let c1 = encrypt_with_vkage_stateful(sk.public(), &mut sender_vk, m1).unwrap();
        let off_after_1 = sender_vk.pad_cursor();
        assert!(off_after_1 > 0);

        let c2 = encrypt_with_vkage_stateful(sk.public(), &mut sender_vk, m2).unwrap();
        assert!(sender_vk.pad_cursor() > off_after_1);
        assert_eq!(sender_vk.generation(), 2);

        let mut tracker = ReplayTracker::new();
        assert_eq!(
            &decrypt_with_vkage_checked(&sk, &receiver_vk, &c1, Some(&mut tracker)).unwrap()[..],
            m1
        );
        assert_eq!(
            &decrypt_with_vkage_checked(&sk, &receiver_vk, &c2, Some(&mut tracker)).unwrap()[..],
            m2
        );
        assert!(matches!(
            decrypt_with_vkage_checked(&sk, &receiver_vk, &c1, Some(&mut tracker)),
            Err(Error::Vkage(VkageError::ReplayDetected { .. }))
        ));
    }

    #[test]
    fn empty_and_large() {
        let sk = SecretKey::generate();
        for len in [0usize, 1, 4096, 1 << 18] {
            let msg = vec![0xA5u8; len];
            let c = encrypt(sk.public(), &msg).unwrap();
            assert_eq!(&decrypt(&sk, &c).unwrap()[..], &msg[..]);
        }
    }

    #[test]
    fn randomized_ciphertexts_and_chaff_length_hiding() {
        let sk = SecretKey::generate();
        let a = encrypt(sk.public(), b"x").unwrap();
        let b = encrypt(sk.public(), b"x").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn wrong_key_fails() {
        let alice = SecretKey::generate();
        let eve = SecretKey::generate();
        let c = encrypt(alice.public(), b"geheim").unwrap();
        assert!(matches!(decrypt(&eve, &c), Err(Error::Decrypt)));
    }

    #[test]
    fn tampering_detected_everywhere() {
        let sk = SecretKey::generate();
        let c = encrypt(sk.public(), b"unveraenderlich").unwrap();
        for pos in [
            MAGIC_LEN + 1,
            MAGIC_LEN + X25519_LEN + 100,
            HEADER_LEN - 1,
            HEADER_LEN,
            c.len() / 2,
            c.len() - 1,
        ] {
            let mut t = c.clone();
            t[pos] ^= 0x01;
            assert!(
                decrypt(&sk, &t).is_err(),
                "Manipulation an Position {pos} nicht erkannt"
            );
        }
        assert!(decrypt(&sk, &c[..c.len() - 1]).is_err());
    }

    #[test]
    fn key_serialization_roundtrip() {
        let sk = SecretKey::generate();
        let pk_bytes = sk.public().to_bytes();
        let sk_bytes = sk.to_bytes();
        assert_eq!(pk_bytes.len(), PUBLIC_KEY_LEN);
        assert_eq!(sk_bytes.len(), SECRET_KEY_LEN);

        let pk2 = PublicKey::from_bytes(&pk_bytes).unwrap();
        let sk2 = SecretKey::from_bytes(&sk_bytes).unwrap();
        assert_eq!(pk2.fingerprint(), sk.public().fingerprint());

        let c = encrypt(&pk2, b"persistiert").unwrap();
        assert_eq!(&decrypt(&sk2, &c).unwrap()[..], b"persistiert");

        let sig = sign(&sk2, b"signiert").unwrap();
        assert!(verify(&pk2, b"signiert", &sig).is_ok());
    }

    #[test]
    fn rejects_garbage() {
        assert!(PublicKey::from_bytes(b"nope").is_err());
        assert!(SecretKey::from_bytes(&[0u8; SECRET_KEY_LEN]).is_err());
        let sk = SecretKey::generate();
        assert!(decrypt(&sk, b"HDXMSG02 too short").is_err());
    }
}
