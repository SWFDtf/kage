//! Struktur-bewusste Fuzzing- und Korruptions-Testsuite (läuft direkt unter `cargo test`).
//!
//! Prüft 10.000 mutierte, abgeschnittene, überlaufprovozierende (`u64::MAX`) und
//! zufällige Eingaben gegen sämtliche Parser-, Entschlüsselungs- und Signaturprüfpfade
//! von KAGE v0.4 (V-KAGE v2, 3-Schichten-Signatur, Attached-Pakete, Armor & HDX).

use hyperdim_crypt::{
    decode_armor, decrypt, decrypt_verified, decrypt_with_vkage, encode_armor, encrypt,
    encrypt_signed, encrypt_with_vkage_stateful, maybe_decode_armored_bytes, sign, sign_attached,
    verify, verify_attached_checked,
    vkage::{self, VkageError, VkageKey},
    ArmorKind, PublicKey, SecretKey,
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

#[test]
fn fuzz_10000_mutations_and_overflow_traps_never_panic() {
    let sk = SecretKey::generate();
    let mut vk_tx = VkageKey::generate_with_pad(4096);
    let vk_rx = vk_tx.clone();

    let valid_vk_ct = vkage::encrypt_stateful(&mut vk_tx, b"Fuzz-Basisnachricht").unwrap();
    let valid_hdx_ct = encrypt(sk.public(), b"HDX-Basis").unwrap();
    let valid_stacked_ct =
        encrypt_with_vkage_stateful(sk.public(), &mut vk_tx, b"Stacked-Basis").unwrap();
    let valid_sig = sign(&sk, b"Signatur-Basis").unwrap();
    let valid_attached = sign_attached(&sk, None, b"Attached-Basis").unwrap();
    let valid_ste = encrypt_signed(sk.public(), &sk, None, b"Sign-then-Encrypt").unwrap();
    let valid_armored = encode_armor(ArmorKind::Signature, &valid_sig);
    let valid_vk_key_bytes = vk_rx.to_bytes();

    // 1. Gezielte Integer-Overflow-Fallen im V-KAGE-v2-Header & Attached-Signatur-Header
    for bad_u64 in [u64::MAX, u64::MAX - 31, (1u64 << 62), 1, 63, 65] {
        let mut crafted = valid_vk_ct.clone();
        crafted[24..32].copy_from_slice(&bad_u64.to_le_bytes());
        assert!(vkage::decrypt(&vk_rx, &crafted).is_err());

        let mut crafted_len = valid_vk_ct.clone();
        crafted_len[32..40].copy_from_slice(&bad_u64.to_le_bytes());
        assert!(vkage::parse_header(&crafted_len).is_err());
        assert!(vkage::decrypt(&vk_rx, &crafted_len).is_err());

        let mut bad_key = valid_vk_key_bytes.to_vec();
        bad_key[24..32].copy_from_slice(&bad_u64.to_le_bytes());
        assert!(VkageKey::from_bytes(&bad_key).is_err());

        let mut bad_key2 = valid_vk_key_bytes.to_vec();
        bad_key2[48..56].copy_from_slice(&bad_u64.to_le_bytes());
        assert!(VkageKey::from_bytes(&bad_key2).is_err());

        let mut bad_att = valid_attached.clone();
        bad_att[8..12].copy_from_slice(&(bad_u64 as u32).to_le_bytes());
        assert!(verify_attached_checked(sk.public(), None, &bad_att, None).is_err());
    }

    // 2. Präfix-Trunkierungen müssen sauber mit Err scheitern
    for cut in (0..valid_vk_ct.len()).step_by(7) {
        assert!(vkage::decrypt(&vk_rx, &valid_vk_ct[..cut]).is_err());
    }
    for cut in (0..valid_sig.len()).step_by(131) {
        assert!(verify(sk.public(), b"Signatur-Basis", &valid_sig[..cut]).is_err());
    }

    // 3. 10.000 deterministische Fuzz-Iterationen über Zufallsdaten & strukturierte Mutationen
    let mut rng = XorShift64(0x564B_4147_455F_465Au64);
    for iter in 0..10_000usize {
        let candidate: Vec<u8> = match iter % 7 {
            0 => {
                let len = rng.next_usize(600);
                let mut b = vec![0u8; len];
                rng.fill(&mut b);
                b
            }
            1 => {
                let mut b = valid_vk_ct.clone();
                let pos = rng.next_usize(b.len());
                b[pos] ^= 1u8 << (rng.next_usize(8) as u32);
                b
            }
            2 => {
                let mut b = valid_hdx_ct.clone();
                let pos = rng.next_usize(b.len());
                b[pos] ^= 0xFF;
                b
            }
            3 => {
                let mut b = valid_stacked_ct.clone();
                let pos = rng.next_usize(b.len());
                b[pos] = b[pos].wrapping_add(1);
                b
            }
            4 => {
                let mut b = valid_sig.clone();
                let pos = rng.next_usize(b.len());
                b[pos] ^= 0x40;
                b
            }
            5 => {
                let mut b = valid_attached.clone();
                let pos = rng.next_usize(b.len());
                b[pos] ^= 0x01;
                b
            }
            _ => {
                let mut b = valid_armored.clone().into_bytes();
                let pos = rng.next_usize(b.len());
                b[pos] ^= 0x07;
                b
            }
        };

        let _ = vkage::parse_header(&candidate);
        let _ = VkageKey::from_bytes(&candidate);
        let _ = PublicKey::from_bytes(&candidate);
        let _ = SecretKey::from_bytes(&candidate);
        let _ = maybe_decode_armored_bytes(&candidate);
        if let Ok(s) = core::str::from_utf8(&candidate) {
            let _ = decode_armor(s);
        }

        if candidate != valid_vk_ct && candidate != valid_stacked_ct {
            assert!(vkage::decrypt(&vk_rx, &candidate).is_err());
            assert!(decrypt_with_vkage(&sk, &vk_rx, &candidate).is_err());
        }
        if candidate != valid_hdx_ct && candidate != valid_ste {
            assert!(decrypt(&sk, &candidate).is_err());
            assert!(decrypt_verified(&sk, sk.public(), None, None, &candidate).is_err());
        }
        if candidate != valid_sig {
            assert!(verify(sk.public(), b"Signatur-Basis", &candidate).is_err());
        }
        if candidate != valid_attached {
            assert!(verify_attached_checked(sk.public(), None, &candidate, None).is_err());
        }
    }

    let mut wrong_ver = valid_vk_ct.clone();
    wrong_ver[6..8].copy_from_slice(&99u16.to_le_bytes());
    assert_eq!(
        vkage::parse_header(&wrong_ver),
        Err(VkageError::UnsupportedVersion(99))
    );

    let mut wrong_flags = valid_vk_ct;
    wrong_flags[8..12].copy_from_slice(&0xDEAD_0000u32.to_le_bytes());
    assert_eq!(
        vkage::parse_header(&wrong_flags),
        Err(VkageError::UnsupportedFlags(0xDEAD_0000))
    );
}
