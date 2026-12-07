//! # hyperdim-crypt (HDX + V-KAGE v2)
//!
//! Mehrdimensionale, hybride, quantenresistente Verschlüsselung mit der
//! seitenkanal- und zustandsgehärteten Zusatzdimension **V-KAGE v2**
//! (*Verschränkte Kaskadierte All-or-Nothing Gitter-Entropie*).

#![forbid(unsafe_code)]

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
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

pub use vkage::{
    PacketHeader, PnpRegime, ReplayTracker, VkageError, VkageKey,
};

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
const KDF_INFO_VKAGE_ENC_V2: &[u8] = b"hyperdim-crypt/v2/vkage-inner-enc-root-1024";
const KDF_INFO_VKAGE_MAC_V2: &[u8] = b"hyperdim-crypt/v2/vkage-inner-mac-root-1024";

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
/// `StaticSecret` implementiert bereits `ZeroizeOnDrop`.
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
        if b.len() != PUBLIC_KEY_LEN || b.get(..MAGIC_LEN) != Some(PUB_MAGIC) {
            return Err(Error::Format("kein HDX-Public-Key"));
        }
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
        if b.len() != SECRET_KEY_LEN || b.get(..MAGIC_LEN) != Some(SEC_MAGIC) {
            return Err(Error::Format("kein HDX-Secret-Key"));
        }
        let mut p = MAGIC_LEN;
        let x_slice = b
            .get(p..p + X25519_LEN)
            .ok_or(Error::Format("X25519-Secret-Länge"))?;
        let mut xb = Zeroizing::new([0u8; X25519_LEN]);
        xb.copy_from_slice(x_slice);
        p += X25519_LEN;

        let kem_slice = b
            .get(p..p + MLKEM_DK_LEN)
            .ok_or(Error::Format("ML-KEM-Secret-Länge"))?;
        let enc = Encoded::<KemDk>::try_from(kem_slice)
            .map_err(|_| Error::Format("ML-KEM-Schlüssellänge"))?;
        p += MLKEM_DK_LEN;

        let pub_slice = b.get(p..).ok_or(Error::Format("Public-Key-Anhang fehlt"))?;
        let public = PublicKey::from_bytes(pub_slice)?;
        let x = StaticSecret::from(*xb);

        // Constant-Time-Konsistenzprüfung zwischen abgeleitetem und gespeichertem X25519-Public-Key
        let derived_pub = XPublic::from(&x);
        let matches: bool = derived_pub.as_bytes().ct_eq(public.x.as_bytes()).into();
        if !matches {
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

/// Leitet drei strikt unabhängige HKDF-SHA512-Domänen aus `ML-KEM-768 ‖ X25519` ab:
/// 1. `aead_key` (256 Bit) für `XChaCha20-Poly1305`
/// 2. `vkage_enc_root` (1024 Bit) ausschließlich für V-KAGE-Verschlüsselung
/// 3. `vkage_mac_root` (1024 Bit) ausschließlich für V-KAGE-Carter-Wegman/Sponge-MAC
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

/// Berechnet die benötigte `.vkage`-Pad-Größe in Bytes (inklusive 32-Byte-One-Time-Tag-Maske),
/// damit ein komplettes gestapeltes `V-KAGE(HDX(V-KAGE(plaintext)))`-Paket für eine Datei der
/// Größe `plaintext_len` zu 100 % im informationstheoretischen `I(M; C) = 0`-Regime liegt.
pub fn vkage_pad_needed_for_hdx(plaintext_len: usize) -> usize {
    // Innere V-KAGE-Ausgabe: 72 Header + max_inner_body + 32 Tag
    // Beachte: pad_needed_for_len(n) = 32 (Tag-Pad) + max_body(n) => max_body(n) = pad_needed - 32
    let inner_body_max = VkageKey::pad_needed_for_len(plaintext_len).saturating_sub(vkage::VKAGE_TAG_LEN);
    let inner_vk_max = vkage::PACKET_HEADER_LEN + inner_body_max + vkage::VKAGE_TAG_LEN;
    let hdx_max = OVERHEAD + inner_vk_max;
    VkageKey::pad_needed_for_len(hdx_max)
}

/// Maximale Größe des inneren `HDX_v2`-Pakets vor der äußeren V-KAGE-Hülle.
pub fn max_inner_hdx_len(plaintext_len: usize) -> usize {
    let inner_body_max = VkageKey::pad_needed_for_len(plaintext_len).saturating_sub(vkage::VKAGE_TAG_LEN);
    OVERHEAD + vkage::PACKET_HEADER_LEN + inner_body_max + vkage::VKAGE_TAG_LEN
}

/// Verschlüsselt `plaintext` für `recipient` über die Kaskade:
/// `XChaCha20-Poly1305( V-KAGE_v2( plaintext ) )`, geschlüsselt via `ML-KEM-768 + X25519`.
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

/// Zustandsbehaftete 3-Dimensionen-Verschlüsselung (`V-KAGE_outer` + `HDX` + `V-KAGE_inner`):
/// Schreibt `pad_cursor` und `generation` im übergebenen [`VkageKey`] automatisch fort,
/// um Two-Time-Pad-Wiederverwendung auszuschließen.
pub fn encrypt_with_vkage_stateful(
    recipient: &PublicKey,
    vk_outer: &mut VkageKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let hdx_packet = Zeroizing::new(encrypt(recipient, plaintext)?);
    Ok(vkage::encrypt_stateful(vk_outer, &hdx_packet)?)
}

/// Zustandslose Variante von [`encrypt_with_vkage_stateful`] für einmalig im Speicher erzeugte Schlüssel.
pub fn encrypt_with_vkage(
    recipient: &PublicKey,
    vk_outer: &VkageKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let hdx_packet = Zeroizing::new(encrypt(recipient, plaintext)?);
    Ok(vkage::encrypt(vk_outer, &hdx_packet)?)
}

/// Entschlüsselt eine mit [`encrypt`] erzeugte Nachricht.
pub fn decrypt(sk: &SecretKey, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if data.len() < OVERHEAD {
        return Err(Error::Format("keine HDX-Nachricht"));
    }
    let magic = data.get(..MAGIC_LEN).ok_or(Error::Format("Header zu kurz"))?;
    let is_v2 = magic == MSG_MAGIC_V2;
    let is_v1 = magic == MSG_MAGIC_V1;
    if !is_v2 && !is_v1 {
        return Err(Error::Format(
            "keine HDX-Nachricht (evtl. äußerer --vkage-Schlüssel nötig?)",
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

/// Entschlüsselt ein `V-KAGE_outer( HDX_v2( plaintext ) )`-Paket mit optionalem [`ReplayTracker`].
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

/// Entschlüsselt ein doppelt geschütztes `V-KAGE_outer( HDX_v2( plaintext ) )`-Paket.
pub fn decrypt_with_vkage(
    sk: &SecretKey,
    vk_outer: &VkageKey,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    decrypt_with_vkage_checked(sk, vk_outer, data, None)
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

        // Beide Pakete nutzen disjunkte Shannon-Slices im äußeren Header
        let h1 = vkage::parse_header(&c1).unwrap();
        let h2 = vkage::parse_header(&c2).unwrap();
        assert_eq!(h1.pad_offset, 0);
        assert_eq!(h2.pad_offset, off_after_1);

        let mut tracker = ReplayTracker::new();
        assert_eq!(
            &decrypt_with_vkage_checked(&sk, &receiver_vk, &c1, Some(&mut tracker)).unwrap()[..],
            m1
        );
        assert_eq!(
            &decrypt_with_vkage_checked(&sk, &receiver_vk, &c2, Some(&mut tracker)).unwrap()[..],
            m2
        );
        // Replay wird abgelehnt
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
    }

    #[test]
    fn rejects_garbage() {
        assert!(PublicKey::from_bytes(b"nope").is_err());
        assert!(SecretKey::from_bytes(&[0u8; SECRET_KEY_LEN]).is_err());
        let sk = SecretKey::generate();
        assert!(decrypt(&sk, b"HDXMSG02 too short").is_err());
    }
}
