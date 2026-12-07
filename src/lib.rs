//! # hyperdim-crypt (HDX)
//!
//! Hybride, quantenresistente Public-Key-Verschlüsselung.
//!
//! **Warum „überdimensional“?** Die Post-Quanten-Komponente ist ML-KEM-768
//! (FIPS 203, ehemals Kyber). Ihre Sicherheit beruht auf dem *Module Learning
//! With Errors*-Problem: Man müsste einen kurzen Vektor in einem Gitter mit
//! **768 Dimensionen** (k = 3 Module × n = 256 Koeffizienten) finden – ein
//! Problem, für das auch Quantencomputer keinen effizienten Algorithmus kennen.
//!
//! **Aufbau (hybrid – „belt and braces“):**
//!
//! ```text
//!  Sender                                         Empfänger (pk = X25519 ‖ ML-KEM-768)
//!  ───────────────────────────────────────────────────────────────────────────────
//!  eph ← X25519 ephemeral          ss_x   = X25519(eph, pk_x)
//!  (ct, ss_kem) ← ML-KEM.Encaps(pk_kem)
//!  key = HKDF-SHA512(salt, ss_kem ‖ ss_x, info = eph_pk ‖ ct ‖ pk)
//!  out = MAGIC ‖ eph_pk ‖ ct ‖ nonce ‖ XChaCha20-Poly1305(key, nonce, m, aad = header)
//! ```
//!
//! Ein Angreifer muss **beide** Verfahren brechen (klassisch X25519 *und*
//! post-quanten ML-KEM), um an den Schlüssel zu kommen. Es werden nur
//! standardisierte, geprüfte Primitive verwendet – keine selbst erfundene
//! Kryptographie.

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
const MSG_MAGIC: &[u8; MAGIC_LEN] = b"HDXMSG01";
const KDF_SALT: &[u8] = b"hyperdim-crypt/v1/hybrid-kem/ml-kem-768+x25519";
const KDF_INFO: &[u8] = b"hyperdim-crypt/v1/xchacha20poly1305-key";

pub const PUBLIC_KEY_LEN: usize = MAGIC_LEN + X25519_LEN + MLKEM_EK_LEN;
pub const SECRET_KEY_LEN: usize = MAGIC_LEN + X25519_LEN + MLKEM_DK_LEN + PUBLIC_KEY_LEN;
pub const HEADER_LEN: usize = MAGIC_LEN + X25519_LEN + MLKEM_CT_LEN + NONCE_LEN;
/// Overhead pro Nachricht in Bytes (Header + Auth-Tag).
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("ungültiges Format: {0}")]
    Format(&'static str),
    #[error("Entschlüsselung fehlgeschlagen (falscher Schlüssel oder manipulierte Daten)")]
    Decrypt,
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
        Self { x, kem: kem_dk, public }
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
        // Konsistenzprüfung: passt der gespeicherte Public Key zum Secret Key?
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

/// Leitet den symmetrischen Schlüssel aus beiden Shared Secrets ab und bindet
/// ihn an das komplette Transkript (ephemerer Key, KEM-Ciphertext, Empfänger).
fn derive_key(
    ss_kem: &[u8],
    ss_x: &[u8],
    eph_pk: &[u8],
    kem_ct: &[u8],
    recipient_pk: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_kem.len() + ss_x.len()));
    ikm.extend_from_slice(ss_kem);
    ikm.extend_from_slice(ss_x);
    let hk = Hkdf::<Sha512>::new(Some(KDF_SALT), &ikm);

    let mut info = Vec::with_capacity(KDF_INFO.len() + eph_pk.len() + kem_ct.len() + recipient_pk.len());
    info.extend_from_slice(KDF_INFO);
    info.extend_from_slice(eph_pk);
    info.extend_from_slice(kem_ct);
    info.extend_from_slice(recipient_pk);

    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, okm.as_mut()).expect("32 Byte sind eine gültige HKDF-Länge");
    okm
}

/// Verschlüsselt `plaintext` für `recipient`.
pub fn encrypt(recipient: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut rng = OsRng;

    // Klassischer Teil: ephemeres X25519
    let eph = EphemeralSecret::random_from_rng(&mut rng);
    let eph_pk = XPublic::from(&eph);
    let ss_x = eph.diffie_hellman(&recipient.x);
    if !ss_x.was_contributory() {
        return Err(Error::Format("schwacher X25519-Schlüssel des Empfängers"));
    }

    // Post-Quanten-Teil: ML-KEM-768 (768-dimensionales Modul-Gitter)
    let (ct, ss_kem) = recipient.kem.encapsulate(&mut rng).map_err(|_| Error::Internal)?;

    let rpk = recipient.to_bytes();
    let key = derive_key(ss_kem.as_slice(), ss_x.as_bytes(), eph_pk.as_bytes(), ct.as_slice(), &rpk);

    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);

    let mut out = Vec::with_capacity(OVERHEAD + plaintext.len());
    out.extend_from_slice(MSG_MAGIC);
    out.extend_from_slice(eph_pk.as_bytes());
    out.extend_from_slice(ct.as_slice());
    out.extend_from_slice(&nonce);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key[..]));
    let body = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: &out })
        .map_err(|_| Error::Internal)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Entschlüsselt eine mit [`encrypt`] erzeugte Nachricht.
pub fn decrypt(sk: &SecretKey, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if data.len() < OVERHEAD || &data[..MAGIC_LEN] != MSG_MAGIC {
        return Err(Error::Format("keine HDX-Nachricht"));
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
    // ML-KEM nutzt „implicit rejection“: bei manipuliertem ct kommt ein
    // pseudozufälliger Schlüssel heraus, und die AEAD-Prüfung schlägt fehl.
    let ss_kem = sk.kem.decapsulate(&ct).map_err(|_| Error::Decrypt)?;

    let rpk = sk.public.to_bytes();
    let key = derive_key(ss_kem.as_slice(), ss_x.as_bytes(), eph_pk.as_bytes(), ct_bytes, &rpk);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key[..]));
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad: header })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let sk = SecretKey::generate();
        let msg = b"Hallo aus der 768. Dimension!";
        let c = encrypt(sk.public(), msg).unwrap();
        assert_eq!(c.len(), msg.len() + OVERHEAD);
        assert_eq!(&decrypt(&sk, &c).unwrap()[..], msg);
    }

    #[test]
    fn empty_and_large() {
        let sk = SecretKey::generate();
        for len in [0usize, 1, 4096, 1 << 20] {
            let msg = vec![0xA5u8; len];
            let c = encrypt(sk.public(), &msg).unwrap();
            assert_eq!(&decrypt(&sk, &c).unwrap()[..], &msg[..]);
        }
    }

    #[test]
    fn randomized_ciphertexts() {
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
        // Ein Bit in jedem Bereich kippen: eph_pk, KEM-ct, Nonce, Body, Tag
        for pos in [MAGIC_LEN + 1, MAGIC_LEN + X25519_LEN + 100, HEADER_LEN - 1, HEADER_LEN, c.len() - 1] {
            let mut t = c.clone();
            t[pos] ^= 0x01;
            assert!(decrypt(&sk, &t).is_err(), "Manipulation an Position {pos} nicht erkannt");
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
        assert!(decrypt(&sk, b"HDXMSG01 too short").is_err());
    }
}
