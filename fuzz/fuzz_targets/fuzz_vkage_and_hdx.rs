#![no_main]

use hyperdim_crypt::{
    decrypt, decrypt_with_vkage,
    vkage::{self, VkageKey},
    PublicKey, SecretKey,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Parser- und Deserialisierungs-Pfade dürfen für KEINE Eingabe jemals panicken
    let _ = vkage::parse_header(data);
    let _ = VkageKey::from_bytes(data);
    let _ = PublicKey::from_bytes(data);
    let _ = SecretKey::from_bytes(data);

    // 2. Entschlüsselungspfade mit deterministischem Testschlüssel dürfen niemals panicken
    let raw_vk = [0x42u8; vkage::CORE_KEY_LEN + 512];
    if let Ok(vk) = VkageKey::from_raw_entropy(&raw_vk) {
        let _ = vkage::decrypt(&vk, data);
    }

    // Für HDX nutzen wir bei Bedarf einen statisch gecachten Schlüssel
    use std::sync::OnceLock;
    static TEST_SK: OnceLock<SecretKey> = OnceLock::new();
    let sk = TEST_SK.get_or_init(SecretKey::generate);

    let _ = decrypt(sk, data);
    if let Ok(vk) = VkageKey::from_raw_entropy(&raw_vk) {
        let _ = decrypt_with_vkage(sk, &vk, data);
    }
});
