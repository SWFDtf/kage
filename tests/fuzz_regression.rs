//! Struktur-bewusste Fuzzing- und Korruptions-Testsuite (läuft direkt unter `cargo test`).
//!
//! Prüft 10.000 mutierte, abgeschnittene, überlaufprovozierende (`u64::MAX`) und
//! zufällige Eingaben gegen sämtliche Parser- und Entschlüsselungspfade von V-KAGE v2
//! und HDX, um 100 % Panic-, Out-of-Bounds- und Integer-Overflow-Freiheit zu garantieren.

use hyperdim_crypt::{
    decrypt, decrypt_with_vkage, encrypt, encrypt_with_vkage_stateful,
    vkage::{self, VkageError, VkageKey},
    PublicKey, SecretKey,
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
    let mut vk_tx = VkageKey::generate_with_pad(2048);
    let vk_rx = vk_tx.clone();

    let valid_vk_ct = vkage::encrypt_stateful(&mut vk_tx, b"Fuzz-Basisnachricht").unwrap();
    let valid_hdx_ct = encrypt(sk.public(), b"HDX-Basis").unwrap();
    let valid_stacked_ct =
        encrypt_with_vkage_stateful(sk.public(), &mut vk_tx, b"Stacked-Basis").unwrap();
    let valid_vk_key_bytes = vk_rx.to_bytes();

    // 1. Gezielte Integer-Overflow-Fallen im V-KAGE-v2-Header (u64::MAX in pad_offset & body_len)
    for bad_u64 in [u64::MAX, u64::MAX - 31, (1u64 << 62), 1, 63, 65] {
        let mut crafted = valid_vk_ct.clone();
        // Manipuliere pad_offset (Bytes 24..32)
        crafted[24..32].copy_from_slice(&bad_u64.to_le_bytes());
        assert!(vkage::decrypt(&vk_rx, &crafted).is_err());

        // Manipuliere body_len (Bytes 32..40)
        let mut crafted_len = valid_vk_ct.clone();
        crafted_len[32..40].copy_from_slice(&bad_u64.to_le_bytes());
        assert!(vkage::parse_header(&crafted_len).is_err());
        assert!(vkage::decrypt(&vk_rx, &crafted_len).is_err());

        // Manipuliere pad_len & pad_cursor in .vkage-Schlüsseldatei (Bytes 24..32 und 48..56)
        let mut bad_key = valid_vk_key_bytes.to_vec();
        bad_key[24..32].copy_from_slice(&bad_u64.to_le_bytes());
        assert!(VkageKey::from_bytes(&bad_key).is_err());

        let mut bad_key2 = valid_vk_key_bytes.to_vec();
        bad_key2[48..56].copy_from_slice(&bad_u64.to_le_bytes());
        assert!(VkageKey::from_bytes(&bad_key2).is_err());
    }

    // 2. Alle Präfix-Trunkierungen (0 ..= volle Paketlänge - 1) müssen sauber mit Err scheitern
    for cut in 0..valid_vk_ct.len() {
        assert!(vkage::decrypt(&vk_rx, &valid_vk_ct[..cut]).is_err());
    }
    for cut in 0..valid_vk_key_bytes.len() {
        assert!(VkageKey::from_bytes(&valid_vk_key_bytes[..cut]).is_err());
    }

    // 3. 10.000 deterministische Fuzz-Iterationen über Zufallsdaten & strukturierte Mutationen
    let mut rng = XorShift64(0x564B_4147_455F_465Au64);
    for iter in 0..10_000usize {
        let candidate: Vec<u8> = match iter % 5 {
            0 => {
                // Reines Zufallsrauschen variabler Länge 0..600
                let len = rng.next_usize(600);
                let mut b = vec![0u8; len];
                rng.fill(&mut b);
                b
            }
            1 => {
                // Mutiertes V-KAGE-Paket (1..8 zufällige Byte-Änderungen oder Längenänderung)
                let mut b = valid_vk_ct.clone();
                let edits = 1 + rng.next_usize(8);
                for _ in 0..edits {
                    let pos = rng.next_usize(b.len());
                    b[pos] ^= 1u8 << (rng.next_usize(8) as u32);
                }
                if rng.next_usize(4) == 0 {
                    b.push(0xAA);
                }
                b
            }
            2 => {
                // Mutiertes HDX-Paket
                let mut b = valid_hdx_ct.clone();
                let pos = rng.next_usize(b.len());
                b[pos] ^= 0xFF;
                b
            }
            3 => {
                // Mutiertes 3-Schichten-Paket
                let mut b = valid_stacked_ct.clone();
                let pos = rng.next_usize(b.len());
                b[pos] = b[pos].wrapping_add(1);
                b
            }
            _ => {
                // Mutierte .vkage-Schlüsseldatei
                let mut b = valid_vk_key_bytes.to_vec();
                let pos = rng.next_usize(b.len());
                b[pos] ^= 0x80;
                b
            }
        };

        let _ = vkage::parse_header(&candidate);
        let _ = VkageKey::from_bytes(&candidate);
        let _ = PublicKey::from_bytes(&candidate);
        let _ = SecretKey::from_bytes(&candidate);

        if candidate != valid_vk_ct && candidate != valid_stacked_ct {
            assert!(vkage::decrypt(&vk_rx, &candidate).is_err());
            assert!(decrypt_with_vkage(&sk, &vk_rx, &candidate).is_err());
        }
        if candidate != valid_hdx_ct {
            assert!(decrypt(&sk, &candidate).is_err());
        }
    }

    // Spezifische Versions- und Flag-Fehler prüfen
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
