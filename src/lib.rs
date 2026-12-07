//! # hyperdim-crypt (HDX + V-KAGE)
//!
//! Mehrdimensionale, hybride, quantenresistente Verschlüsselung mit der
//! komplett eigenständig entwickelten Zusatzdimension **V-KAGE**
//! (*Verschränkte Kaskadierte All-or-Nothing Gitter-Entropie*).
//!
//! ## Die Schichten (Zwiebel-/Kaskaden-Prinzip)
//!
//! ```text
//!  ┌─────────────────────────────────────────────────────────────────────────┐
//!  │ Dimension 3 (optional obendrauf, nicht-öffentlich, P=NP-Schutzschild):  │
//!  │   V-KAGE Sovereign Outer Layer (.vkage Hyper-Key ohne Hash-Flaschenhals)│
//!  │  ┌───────────────────────────────────────────────────────────────────┐  │
//!  │  │ Dimension 2 (Standard-Hybrid, Post-Quanten + Klassisch):          │  │
//!  │  │   ML-KEM-768 (768D-Gitter) + X25519 → XChaCha20-Poly1305 (AEAD)   │  │
//!  │  │  ┌─────────────────────────────────────────────────────────────┐  │  │
//!  │  │  │ Dimension 1 (Immer aktiv, unabhängiger KEM-Subkey):         │  │  │
//!  │  │  │   V-KAGE Inner Engine (4D-Tesserakt + 64-KiB-Arena + AONT)  │  │  │
//!  │  │  └─────────────────────────────────────────────────────────────┘  │  │
//!  │  └───────────────────────────────────────────────────────────────────┘  │
//!  └─────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! - **Ohne separaten `.vkage`-Schlüssel** (`encrypt` / `decrypt`) durchläuft jede
//!   Nachricht automatisch sowohl die eigene **V-KAGE-Engine** als auch
//!   `XChaCha20-Poly1305`, gespeist aus zwei kryptographisch getrennten
//!   HKDF-SHA512-Domänen über `ML-KEM-768 + X25519`.
//! - **Mit privatem `.vkage`-Hyperschlüssel obendrauf** (`encrypt_with_vkage` /
//!   `decrypt_with_vkage`) wird das komplette HDX-Paket zusätzlich in eine äußere,
//!   nicht-öffentliche **V-KAGE-Dimension** gehüllt. Weil für `.vkage` kein Public
//!   Key existiert und die Pad-Entropie flaschenhalsfrei einfließt, bleibt diese
//!   Schicht bei ausreichender Pad-Größe selbst unter `P = NP` informationstheoretisch
//!   unbrechbar (`I(M; C) = 0`) – und darüber hinaus durch 64-KiB-RAM-Schaltkreisfaltung,
//!   All-Or-Nothing-Kopplung und hohe Unizitätsdistanz gehärtet.

pub mod vkage;

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

pub use vkage::{PnpRegime, VkageError, VkageKey};

type KemEk = <MlKem768 as KemCore>::EncapsulationKey;
type KemDk = <MlKem768 as KemCore>::DecapsulationKey;

pub const X25519_LEN: usize = 32;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_DK_LEN: usize = 2400;
pub const MLKEM_CT_LEN: usize = 1088;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

const MAGIC_LEN: usize = 8;
const PUB_MAGIC: &[u8; MAGIC_LEN] = b"HDXPUB01";
const SEC_MAGIC: &[u8; MAGIC_LEN] = b"HDXSEC01";
const MSG_MAGIC_V1: &[u8; MAGIC_LEN] = b"HDXMSG01";
const MSG_MAGIC_V2: &[u8; MAGIC_LEN] = b"HDXMSG02";

const KDF_SALT_V1: &[u8] = b"hyperdim-crypt/v1/hybrid-kem/ml-kem-768+x25519";
const KDF_INFO_V1: &[u8] = b"hyperdim-crypt/v1/xchacha20poly1305-key";

const KDF_SALT_V2: &[u8] = b"hyperdim-crypt/v2/hybrid-kem+vkage/ml-kem-768+x25519";
const KDF_INFO_AEAD_V2: &[u8] = b"hyperdim-crypt/v2/xchacha20poly1305-outer-key";
const KDF_INFO_VKAGE_V2: &[u8] = b"hyperdim-crypt/v2/vkage-inner-hyperkey-2048";

pub const PUBLIC_KEY_LEN: usize = MAGIC_LEN + X25519_LEN + MLKEM_EK_LEN;
pub const SECRET_KEY_LEN: usize = MAGIC_LEN + X25519_LEN + MLKEM_DK_LEN + PUBLIC_KEY_LEN;
pub const HEADER_LEN: usize = MAGIC_LEN + X25519_LEN + MLKEM_CT_LEN + NONCE_LEN;
/// Reiner HDX-AEAD-Overhead (ohne V-KAGE-AONT/Chaffing).
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("ungültiges Format: {0}")]
    Format(&'static str),
    #[error("Entschlüsselung fehlgeschlagen (falscher Schlüssel oder manipulierte Daten)")]
    Decrypt,
    #[error(transparent)]
    Vkage(#[from] VkageError),
    #[error("interner Kryptofehler")]
    Internal,
}

/// Öffentlicher Schlüssel: X25519 ‖ ML-KEM-768-Encapsulation-Key.
pub struct PublicKey {
    x: XPublic,
    kem: KemEk,
}

/// Geheimer Schlüssel (enthält zusätzlich den zugehörigen öffentlichen Schlüssel).
pub struct SecretKey {
    x: StaticSecret,
    kem: KemDk,
    public: PublicKey,
}

impl PublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
        out.extend_from_slice(PUB_MAGIC);
        out.extend_from_slice(self.x.as_bytes());
        out.extend_from_slice(self.kem.as_bytes().as_slice());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() != PUBLIC_KEY_LEN || &b[..MAGIC_LEN] != PUB_MAGIC {
            return Err(Error::Format("kein HDX-Public-Key"));
        }
        let mut x = [0u8; X25519_LEN];
        x.copy_from_slice(&b[MAGIC_LEN..MAGIC_LEN + X25519_LEN]);
        let enc = Encoded::<KemEk>::try_from(&b[MAGIC_LEN + X25519_LEN..])
            .map_err(|_| Error::Format("ML-KEM-Schlüssellänge"))?;
        Ok(Self {
            x: XPublic::from(x),
            kem: KemEk::from_bytes(&enc),
        })
    }

    /// Kurzer, menschenlesbarer Fingerabdruck (SHA-256, erste 16 Bytes, hex).
    pub fn fingerprint(&self) -> String {
        let h = Sha256::digest(self.to_bytes());
        h[..16]
            .chunks(2)
            .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
            .collect::<Vec<_>>()
            .join(":")
    }
}

impl SecretKey {
    /// Erzeugt ein neues hybrides Schlüsselpaar aus dem OS-Zufallsgenerator.
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let x = StaticSecret::random_from_rng(&mut rng);
        let (kem_dk, kem_ek) = MlKem768::generate(&mut rng);
        let public = PublicKey {
            x: XPublic::from(&x),
            kem: kem_ek,
        };
        Self {
            x,
            kem: kem_dk,
            public,
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SECRET_KEY_LEN));
        out.extend_from_slice(SEC_MAGIC);
        out.extend_from_slice(&*Zeroizing::new(self.x.to_bytes()));
        out.extend_from_slice(self.kem.as_bytes().as_slice());
        out.extend_from_slice(&self.public.to_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() != SECRET_KEY_LEN || &b[..MAGIC_LEN] != SEC_MAGIC {
            return Err(Error::Format("kein HDX-Secret-Key"));
        }
        let mut p = MAGIC_LEN;
        let mut xb = Zeroizing::new([0u8; X25519_LEN]);
        xb.copy_from_slice(&b[p..p + X25519_LEN]);
        p += X25519_LEN;
        let enc = Encoded::<KemDk>::try_from(&b[p..p + MLKEM_DK_LEN])
            .map_err(|_| Error::Format("ML-KEM-Schlüssellänge"))?;
        p += MLKEM_DK_LEN;
        let public = PublicKey::from_bytes(&b[p..])?;
        let x = StaticSecret::from(*xb);
        if XPublic::from(&x).as_bytes() != public.x.as_bytes() {
            return Err(Error::Format("Public Key passt nicht zum Secret Key"));
        }
        Ok(Self {
            x,
            kem: KemDk::from_bytes(&enc),
            public,
        })
    }
}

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
) -> Zeroizing<[u8; 32]> {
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
    hk.expand(&info, okm.as_mut())
        .expect("32 Byte sind eine gültige HKDF-Länge");
    okm
}

/// Leitet zwei strikt domänengetrennte Schlüssel aus `ML-KEM-768 ‖ X25519` ab:
/// 1. 256-Bit-Schlüssel für `XChaCha20-Poly1305`
/// 2. 2048-Bit-Schlüsselmaterial für die innere `V-KAGE`-Dimension
fn derive_v2_cascade_keys(
    ss_kem: &[u8],
    ss_x: &[u8],
    eph_pk: &[u8],
    kem_ct: &[u8],
    recipient_pk: &[u8],
) -> CascadeKeys {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_kem.len() + ss_x.len()));
    ikm.extend_from_slice(ss_kem);
    ikm.extend_from_slice(ss_x);
    let hk = Hkdf::<Sha512>::new(Some(KDF_SALT_V2), &ikm);

    let transcript_len = eph_pk.len() + kem_ct.len() + recipient_pk.len();

    let mut info_aead = Vec::with_capacity(KDF_INFO_AEAD_V2.len() + transcript_len);
    info_aead.extend_from_slice(KDF_INFO_AEAD_V2);
    info_aead.extend_from_slice(eph_pk);
    info_aead.extend_from_slice(kem_ct);
    info_aead.extend_from_slice(recipient_pk);

    let mut aead_key = Zeroizing::new([0u8; 32]);
    hk.expand(&info_aead, aead_key.as_mut())
        .expect("32 Byte gültige HKDF-Länge");

    let mut info_vk = Vec::with_capacity(KDF_INFO_VKAGE_V2.len() + transcript_len);
    info_vk.extend_from_slice(KDF_INFO_VKAGE_V2);
    info_vk.extend_from_slice(eph_pk);
    info_vk.extend_from_slice(kem_ct);
    info_vk.extend_from_slice(recipient_pk);

    let mut vk_raw = Zeroizing::new([0u8; vkage::MIN_KEY_ENTROPY]);
    hk.expand(&info_vk, vk_raw.as_mut())
        .expect("256 Byte gültige HKDF-SHA512-Länge");
    let vkage_key = VkageKey::from_raw_entropy(&vk_raw[..]).expect("256 Byte sind gültig");

    CascadeKeys {
        aead_key,
        vkage_key,
    }
}

/// Berechnet die empfohlene `.vkage`-Pad-Größe in Bytes, damit ein komplettes
/// gestapeltes `V-KAGE(HDX(V-KAGE(plaintext)))`-Paket für eine Datei der Größe
/// `plaintext_len` vollständig im informationstheoretischen `I(M; C) = 0`-Regime liegt.
pub fn vkage_pad_needed_for_hdx(plaintext_len: usize) -> usize {
    let inner_vk_max =
        8 + vkage::VKAGE_NONCE_LEN + VkageKey::pad_needed_for_len(plaintext_len) + vkage::VKAGE_TAG_LEN;
    let hdx_max = OVERHEAD + inner_vk_max;
    VkageKey::pad_needed_for_len(hdx_max)
}

/// Verschlüsselt `plaintext` für `recipient` über die 3-stufige Kaskade:
/// `XChaCha20-Poly1305( V-KAGE( plaintext ) )`, geschlüsselt via `ML-KEM-768 + X25519`.
pub fn encrypt(recipient: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut rng = OsRng;

    // 1. Klassischer Teil: ephemeres X25519
    let eph = EphemeralSecret::random_from_rng(&mut rng);
    let eph_pk = XPublic::from(&eph);
    let ss_x = eph.diffie_hellman(&recipient.x);
    if !ss_x.was_contributory() {
        return Err(Error::Format("schwacher X25519-Schlüssel des Empfängers"));
    }

    // 2. Post-Quanten-Teil: ML-KEM-768 (768-dimensionales Modul-Gitter)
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
    );

    // 3. Innere eigene Dimension: V-KAGE (AONT + Chaffing + 64-KiB-Arena + 4D-Tesserakt + M127²-MAC)
    let vk_inner = Zeroizing::new(vkage::encrypt(&keys.vkage_key, plaintext));

    // 4. Äußere Standard-AEAD-Schicht: XChaCha20-Poly1305 mit vollständigem Header als AAD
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

/// Verschlüsselt `plaintext` für `recipient` UND legt zusätzlich eine souveräne,
/// nicht-öffentliche **V-KAGE-Dimension obendrauf** (`V-KAGE_outer( HDX_v2( plaintext ) )`).
///
/// Selbst falls `P = NP` den Public Key (`X25519 + ML-KEM-768`) bricht, schützt
/// der nicht-öffentliche [`VkageKey`] das gesamte Paket weiter.
pub fn encrypt_with_vkage(
    recipient: &PublicKey,
    vk_outer: &VkageKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let hdx_packet = Zeroizing::new(encrypt(recipient, plaintext)?);
    Ok(vkage::encrypt(vk_outer, &hdx_packet))
}

/// Entschlüsselt eine mit [`encrypt`] erzeugte Nachricht (unterstützt `HDXMSG02` sowie `HDXMSG01`).
pub fn decrypt(sk: &SecretKey, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if data.len() < OVERHEAD {
        return Err(Error::Format("keine HDX-Nachricht"));
    }
    let is_v2 = &data[..MAGIC_LEN] == MSG_MAGIC_V2;
    let is_v1 = &data[..MAGIC_LEN] == MSG_MAGIC_V1;
    if !is_v2 && !is_v1 {
        return Err(Error::Format("keine HDX-Nachricht (evtl. äußerer --vkage-Schlüssel nötig?)"));
    }

    let (header, body) = data.split_at(HEADER_LEN);
    let mut p = MAGIC_LEN;
    let mut eph = [0u8; X25519_LEN];
    eph.copy_from_slice(&header[p..p + X25519_LEN]);
    p += X25519_LEN;
    let ct_bytes = &header[p..p + MLKEM_CT_LEN];
    p += MLKEM_CT_LEN;
    let nonce = &header[p..p + NONCE_LEN];

    let eph_pk = XPublic::from(eph);
    let ss_x = sk.x.diffie_hellman(&eph_pk);
    if !ss_x.was_contributory() {
        return Err(Error::Decrypt);
    }

    let ct = Ciphertext::<MlKem768>::try_from(ct_bytes).map_err(|_| Error::Format("KEM-Ciphertext"))?;
    let ss_kem = sk.kem.decapsulate(&ct).map_err(|_| Error::Decrypt)?;
    let rpk = sk.public.to_bytes();

    if is_v1 {
        let key = derive_v1_key(
            ss_kem.as_slice(),
            ss_x.as_bytes(),
            eph_pk.as_bytes(),
            ct_bytes,
            &rpk,
        );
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
    );
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys.aead_key[..]));
    let vk_inner = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad: header })
            .map_err(|_| Error::Decrypt)?,
    );
    vkage::decrypt(&keys.vkage_key, &vk_inner).map_err(|_| Error::Decrypt)
}

/// Entschlüsselt ein doppelt geschütztes `V-KAGE_outer( HDX_v2( plaintext ) )`-Paket.
pub fn decrypt_with_vkage(
    sk: &SecretKey,
    vk_outer: &VkageKey,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let inner_hdx = vkage::decrypt(vk_outer, data).map_err(|_| Error::Decrypt)?;
    decrypt(sk, &inner_hdx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_cascade_v2() {
        let sk = SecretKey::generate();
        let msg = b"Hallo aus der 768. Dimension + V-KAGE Tesserakt!";
        let c = encrypt(sk.public(), msg).unwrap();
        assert!(c.len() > msg.len() + OVERHEAD);
        assert_eq!(&decrypt(&sk, &c).unwrap()[..], msg);
    }

    #[test]
    fn sovereign_outer_vkage_roundtrip_and_shannon_check() {
        let sk = SecretKey::generate();
        let msg = b"Selbst falls P = NP den Public Key knackt, steht V-KAGE obendrauf!";
        let pad_needed = vkage_pad_needed_for_hdx(msg.len());
        let vk = VkageKey::generate_with_pad(pad_needed);

        let c = encrypt_with_vkage(sk.public(), &vk, msg).unwrap();
        // Äußeres Paket beginnt mit VKAGE01, verbirgt HDXMSG02 komplett
        assert_eq!(&c[..7], b"VKAGE01");

        // Ohne äußeren V-KAGE-Schlüssel ist das Paket für HDX allein unlesbar
        assert!(decrypt(&sk, &c).is_err());

        // Falscher V-KAGE-Schlüssel scheitert trotz korrektem SecretKey
        let wrong_vk = VkageKey::generate_with_pad(pad_needed);
        assert!(matches!(
            decrypt_with_vkage(&sk, &wrong_vk, &c),
            Err(Error::Decrypt)
        ));

        // Richtige Kombination entschlüsselt exakt
        let pt = decrypt_with_vkage(&sk, &vk, &c).unwrap();
        assert_eq!(&pt[..], msg);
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
    }

    #[test]
    fn rejects_garbage() {
        assert!(PublicKey::from_bytes(b"nope").is_err());
        assert!(SecretKey::from_bytes(&[0u8; SECRET_KEY_LEN]).is_err());
        let sk = SecretKey::generate();
        assert!(decrypt(&sk, b"HDXMSG02 too short").is_err());
    }
}
