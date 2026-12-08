//! JNI-Brücke (`libhyperdim_crypt.so`) für die native Android-App `de.swfdtf.kage`.
//!
//! Verwendet ein einheitliches, binär gerahmtes `jbyteArray`-Antwortprotokoll über das
//! stabile C-JNI-1.2-ABI (`jni::sys`):
//! - Byte `0 == 1` (Erfolg): Gefolgt von längenpräfixierten Feldern (`u32 LE` + Bytes)
//! - Byte `0 == 0` (Fehler): Gefolgt von UTF-8-Fehlermeldung
//!
//! Alle Eingabe-Geheimnisse werden sofort in `Zeroizing<Vec<u8>>` gekapselt und beim
//! Verlassen des Scopes im RAM genullt. Jede FFI-Funktion ist per `catch_unwind` geschützt.

#![allow(unsafe_code)]

use std::panic::{catch_unwind, AssertUnwindSafe};

use jni::sys::{jboolean, jbyte, jbyteArray, jclass, jint, jsize, JNIEnv, JNI_TRUE};
use zeroize::Zeroizing;

use crate::{
    decrypt, decrypt_verified, decrypt_with_vkage, encode_armor, encrypt, encrypt_signed,
    encrypt_with_vkage_stateful, max_inner_hdx_len, maybe_decode_armored_bytes, sign,
    sign_attached, sign_with_vkage_stateful, verify, verify_attached_checked,
    verify_with_vkage_checked, vkage, vkage_pad_needed_for_hdx, ArmorKind, PnpRegime, PublicKey,
    SecretKey, SignatureReport, VkageKey, DETACHED_SIG_LEN,
};

fn pack_ok(fields: &[&[u8]]) -> Vec<u8> {
    let total: usize = 1 + fields.iter().map(|f| 4 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.push(1u8);
    for f in fields {
        let len = u32::try_from(f.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(f);
    }
    out
}

fn pack_err(msg: &str) -> Vec<u8> {
    let b = msg.as_bytes();
    let mut out = Vec::with_capacity(1 + b.len());
    out.push(0u8);
    out.extend_from_slice(b);
    out
}

unsafe fn to_jbytes(env: *mut JNIEnv, data: &[u8]) -> jbyteArray {
    if env.is_null() {
        return core::ptr::null_mut();
    }
    let Some(table) = (*env).as_ref() else {
        return core::ptr::null_mut();
    };
    let v = &table.v1_1;
    let Ok(len) = jsize::try_from(data.len()) else {
        return core::ptr::null_mut();
    };
    let arr = (v.NewByteArray)(env, len);
    if arr.is_null() {
        return core::ptr::null_mut();
    }
    if len > 0 {
        (v.SetByteArrayRegion)(env, arr, 0, len, data.as_ptr() as *const jbyte);
    }
    arr
}

unsafe fn read_jbytes_vec(env: *mut JNIEnv, arr: jbyteArray) -> Result<Vec<u8>, String> {
    if env.is_null() || arr.is_null() {
        return Ok(Vec::new());
    }
    let table = (*env).as_ref().ok_or("Ungültiger JNIEnv-Zeiger")?;
    let v1 = &table.v1_1;
    let v2 = &table.v1_2;
    let len = (v1.GetArrayLength)(env, arr);
    if len <= 0 {
        return Ok(Vec::new());
    }
    let ulen = usize::try_from(len).map_err(|_| "Ungültige Array-Länge")?;
    let mut out = vec![0u8; ulen];
    (v1.GetByteArrayRegion)(env, arr, 0, len, out.as_mut_ptr() as *mut jbyte);
    if (v2.ExceptionCheck)(env) {
        (v1.ExceptionClear)(env);
        return Err("JNI-Ausnahme beim Lesen des Byte-Arrays".into());
    }
    Ok(out)
}

unsafe fn read_secret_bytes(env: *mut JNIEnv, arr: jbyteArray) -> Result<Zeroizing<Vec<u8>>, String> {
    read_jbytes_vec(env, arr).map(Zeroizing::new)
}

fn decode_binary_or_armor(raw: &[u8]) -> Result<Vec<u8>, String> {
    match maybe_decode_armored_bytes(raw) {
        Ok(Some(dec)) => Ok(dec),
        Ok(None) => Ok(raw.to_vec()),
        Err(e) => Err(format!("Armor-Dekodierung fehlgeschlagen: {e}")),
    }
}

fn format_regime(reg: PnpRegime, vk: &VkageKey) -> String {
    let prefix = match reg {
        PnpRegime::ShannonPerfect {
            pad_remaining,
            needed_bytes,
        } => format!("SHANNON-PERFEKT (I(M;C)=0 | {needed_bytes} B <= {pad_remaining} B frei)"),
        PnpRegime::FineGrainedHardened {
            pad_remaining,
            needed_bytes,
        } => format!("FINE-GRAINED + RATCHET ({needed_bytes} B, Rest-Pad {pad_remaining} B)"),
    };
    format!(
        "{prefix} · Gen={} · Cursor={}/{} B",
        vk.generation(),
        vk.pad_cursor(),
        vk.pad_capacity()
    )
}

fn format_sig_badge(rep: &SignatureReport) -> String {
    format!(
        "✓ Ed25519 · ✓ ML-DSA-65 (FIPS 204) · ✓ VKAGE-HTSS{}",
        if rep.vkage_pad_attested {
            " · ✓ V-KAGE Pad-Attest"
        } else {
            ""
        }
    )
}

unsafe fn run_framed<F>(env: *mut JNIEnv, f: F) -> jbyteArray
where
    F: FnOnce() -> Result<Vec<u8>, String>,
{
    let response = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(framed)) => framed,
        Ok(Err(err_msg)) => pack_err(&err_msg),
        Err(_) => pack_err("Interner Schutzfehler in der Rust-Krypto-Engine"),
    };
    to_jbytes(env, &response)
}

#[no_mangle]
pub unsafe extern "system" fn Java_de_swfdtf_kage_KageNative_padNeededForLen(
    _env: *mut JNIEnv,
    _class: jclass,
    plaintext_len: jint,
    with_signature: jboolean,
) -> jint {
    let base = usize::try_from(plaintext_len.max(0)).unwrap_or(0);
    let eff = if with_signature == JNI_TRUE {
        base.saturating_add(DETACHED_SIG_LEN + 32)
    } else {
        base
    };
    let needed = vkage_pad_needed_for_hdx(eff);
    jint::try_from(needed).unwrap_or(jint::MAX)
}

#[no_mangle]
pub unsafe extern "system" fn Java_de_swfdtf_kage_KageNative_generateKeypair(
    env: *mut JNIEnv,
    _class: jclass,
    with_vkage: jboolean,
    pad_bytes: jint,
    strict_shannon: jboolean,
    burn_on_encrypt: jboolean,
) -> jbyteArray {
    run_framed(env, || {
        let sk = SecretKey::generate();
        let pub_b = sk.public().to_bytes();
        let sec_b = sk.to_bytes();
        let fp = sk.public().fingerprint();

        if with_vkage == JNI_TRUE {
            let pad = usize::try_from(pad_bytes.max(256)).unwrap_or(vkage::DEFAULT_PAD_BYTES);
            let mut vk = VkageKey::generate_with_pad(pad);
            vk.set_strict_shannon(strict_shannon == JNI_TRUE);
            vk.set_burn_on_encrypt(burn_on_encrypt == JNI_TRUE);
            let vk_b = vk.to_bytes();
            let vk_id = vk.key_id();
            Ok(pack_ok(&[
                &pub_b,
                &sec_b,
                fp.as_bytes(),
                &vk_b,
                vk_id.as_bytes(),
            ]))
        } else {
            Ok(pack_ok(&[&pub_b, &sec_b, fp.as_bytes(), &[], &[]]))
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_de_swfdtf_kage_KageNative_generateVkageKey(
    env: *mut JNIEnv,
    _class: jclass,
    pad_bytes: jint,
    strict_shannon: jboolean,
    burn_on_encrypt: jboolean,
) -> jbyteArray {
    run_framed(env, || {
        let pad = usize::try_from(pad_bytes.max(256)).unwrap_or(vkage::DEFAULT_PAD_BYTES);
        let mut vk = VkageKey::generate_with_pad(pad);
        vk.set_strict_shannon(strict_shannon == JNI_TRUE);
        vk.set_burn_on_encrypt(burn_on_encrypt == JNI_TRUE);
        let vk_b = vk.to_bytes();
        let vk_id = vk.key_id();
        Ok(pack_ok(&[&vk_b, vk_id.as_bytes()]))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_de_swfdtf_kage_KageNative_inspectKey(
    env: *mut JNIEnv,
    _class: jclass,
    key_bytes: jbyteArray,
) -> jbyteArray {
    run_framed(env, || {
        let raw = read_secret_bytes(env, key_bytes)?;
        if let Ok(pk) = PublicKey::from_bytes(&raw) {
            let fp = pk.fingerprint();
            let mode = if pk.can_verify() { "v2" } else { "v1" };
            Ok(pack_ok(&[b"pub", fp.as_bytes(), mode.as_bytes()]))
        } else if let Ok(sk) = SecretKey::from_bytes(&raw) {
            let fp = sk.public().fingerprint();
            let mode = if sk.can_sign() { "v2" } else { "v1" };
            let pub_b = sk.public().to_bytes();
            Ok(pack_ok(&[b"sec", fp.as_bytes(), mode.as_bytes(), &pub_b]))
        } else if let Ok(vk) = VkageKey::from_bytes(&raw) {
            let id = vk.key_id();
            let meta = format!(
                "{}:{}:{}:{}:{}:{}:{}",
                vk.generation(),
                vk.pad_cursor(),
                vk.pad_capacity(),
                vk.remaining_pad(),
                vk.burned_up_to(),
                u8::from(vk.is_strict_shannon()),
                u8::from(vk.is_burn_on_encrypt())
            );
            Ok(pack_ok(&[b"vkage", id.as_bytes(), meta.as_bytes()]))
        } else {
            Err("Unbekanntes oder beschädigtes Schlüsselformat (erwartet .pub, .sec oder .vkage)".into())
        }
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_de_swfdtf_kage_KageNative_encryptPayload(
    env: *mut JNIEnv,
    _class: jclass,
    recipient_pub: jbyteArray,
    sender_sec: jbyteArray,
    vkage_key: jbyteArray,
    burn_used_pad: jboolean,
    armor: jboolean,
    plaintext: jbyteArray,
) -> jbyteArray {
    run_framed(env, || {
        let pub_raw = read_jbytes_vec(env, recipient_pub)?;
        let sec_raw = read_secret_bytes(env, sender_sec)?;
        let vk_raw = read_secret_bytes(env, vkage_key)?;
        let pt = read_secret_bytes(env, plaintext)?;

        let mut updated_vk_bytes = Zeroizing::new(Vec::new());
        let mut regime_str = String::from("Standard-Hybrid + Innere V-KAGE-v2-Kaskade");

        let ct = if pub_raw.is_empty() {
            if vk_raw.is_empty() {
                return Err("Bitte Empfänger-Public-Key (.pub) oder .vkage-Schlüssel wählen.".into());
            }
            let mut vk = VkageKey::from_bytes(&vk_raw).map_err(|e| e.to_string())?;
            if burn_used_pad == JNI_TRUE {
                vk.set_burn_on_encrypt(true);
            }
            let reg = vk.assess_regime(pt.len());
            let c = vkage::encrypt_stateful(&mut vk, &pt).map_err(|e| e.to_string())?;
            regime_str = format_regime(reg, &vk);
            updated_vk_bytes = vk.to_bytes();
            c
        } else {
            let pk = PublicKey::from_bytes(&pub_raw).map_err(|e| e.to_string())?;
            let s_sk = if !sec_raw.is_empty() {
                Some(SecretKey::from_bytes(&sec_raw).map_err(|e| e.to_string())?)
            } else {
                None
            };

            if !vk_raw.is_empty() {
                let mut vk = VkageKey::from_bytes(&vk_raw).map_err(|e| e.to_string())?;
                if burn_used_pad == JNI_TRUE {
                    vk.set_burn_on_encrypt(true);
                }
                let est = if s_sk.is_some() {
                    pt.len().saturating_add(DETACHED_SIG_LEN + 16)
                } else {
                    pt.len()
                };
                let reg = vk.assess_regime(max_inner_hdx_len(est));
                let c = if let Some(ref sk) = s_sk {
                    encrypt_signed(&pk, sk, Some(&mut vk), &pt).map_err(|e| e.to_string())?
                } else {
                    encrypt_with_vkage_stateful(&pk, &mut vk, &pt).map_err(|e| e.to_string())?
                };
                regime_str = format_regime(reg, &vk);
                updated_vk_bytes = vk.to_bytes();
                c
            } else if let Some(ref sk) = s_sk {
                encrypt_signed(&pk, sk, None, &pt).map_err(|e| e.to_string())?
            } else {
                encrypt(&pk, &pt).map_err(|e| e.to_string())?
            }
        };

        let final_out = if armor == JNI_TRUE {
            encode_armor(ArmorKind::Ciphertext, &ct).into_bytes()
        } else {
            ct
        };

        Ok(pack_ok(&[
            &final_out,
            &updated_vk_bytes,
            regime_str.as_bytes(),
        ]))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_de_swfdtf_kage_KageNative_decryptPayload(
    env: *mut JNIEnv,
    _class: jclass,
    recipient_sec: jbyteArray,
    expected_sender_pub: jbyteArray,
    vkage_key: jbyteArray,
    ciphertext_or_armor: jbyteArray,
) -> jbyteArray {
    run_framed(env, || {
        let sec_raw = read_secret_bytes(env, recipient_sec)?;
        let sender_pub_raw = read_jbytes_vec(env, expected_sender_pub)?;
        let vk_raw = read_secret_bytes(env, vkage_key)?;
        let input_raw = read_jbytes_vec(env, ciphertext_or_armor)?;
        let ct = decode_binary_or_armor(&input_raw)?;

        let mut verified_fp = String::new();
        let mut badge = String::new();

        let pt = if sec_raw.is_empty() {
            if vk_raw.is_empty() {
                return Err("Bitte eigenen Secret Key (.sec) oder .vkage-Schlüssel wählen.".into());
            }
            let vk = VkageKey::from_bytes(&vk_raw).map_err(|e| e.to_string())?;
            vkage::decrypt(&vk, &ct).map_err(|e| e.to_string())?
        } else {
            let sk = SecretKey::from_bytes(&sec_raw).map_err(|e| e.to_string())?;
            let vk_opt = if !vk_raw.is_empty() {
                Some(VkageKey::from_bytes(&vk_raw).map_err(|e| e.to_string())?)
            } else {
                None
            };

            if !sender_pub_raw.is_empty() {
                let s_pk = PublicKey::from_bytes(&sender_pub_raw).map_err(|e| e.to_string())?;
                let (plain, rep) =
                    decrypt_verified(&sk, &s_pk, vk_opt.as_ref(), None, &ct).map_err(|e| e.to_string())?;
                verified_fp = rep.signer_fingerprint.clone();
                badge = format_sig_badge(&rep);
                plain
            } else if let Some(ref vk) = vk_opt {
                decrypt_with_vkage(&sk, vk, &ct).map_err(|e| e.to_string())?
            } else {
                decrypt(&sk, &ct).map_err(|e| e.to_string())?
            }
        };

        Ok(pack_ok(&[
            &pt,
            verified_fp.as_bytes(),
            badge.as_bytes(),
        ]))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_de_swfdtf_kage_KageNative_signPayload(
    env: *mut JNIEnv,
    _class: jclass,
    signer_sec: jbyteArray,
    vkage_key: jbyteArray,
    attached: jboolean,
    armor: jboolean,
    message: jbyteArray,
) -> jbyteArray {
    run_framed(env, || {
        let sec_raw = read_secret_bytes(env, signer_sec)?;
        let vk_raw = read_secret_bytes(env, vkage_key)?;
        let msg = read_jbytes_vec(env, message)?;

        if sec_raw.is_empty() {
            return Err("Bitte eigenen Secret Key (.sec) zum Signieren wählen.".into());
        }
        let sk = SecretKey::from_bytes(&sec_raw).map_err(|e| e.to_string())?;
        let mut updated_vk = Zeroizing::new(Vec::new());

        let is_att = attached == JNI_TRUE;
        let out_raw = if !vk_raw.is_empty() {
            let mut vk = VkageKey::from_bytes(&vk_raw).map_err(|e| e.to_string())?;
            let b = if is_att {
                sign_attached(&sk, Some(&mut vk), &msg).map_err(|e| e.to_string())?
            } else {
                sign_with_vkage_stateful(&sk, &mut vk, &msg).map_err(|e| e.to_string())?
            };
            updated_vk = vk.to_bytes();
            b
        } else if is_att {
            sign_attached(&sk, None, &msg).map_err(|e| e.to_string())?
        } else {
            sign(&sk, &msg).map_err(|e| e.to_string())?
        };

        let final_out = if armor == JNI_TRUE {
            let kind = if is_att {
                ArmorKind::SignedMessage
            } else {
                ArmorKind::Signature
            };
            encode_armor(kind, &out_raw).into_bytes()
        } else {
            out_raw
        };

        let fp = sk.public().fingerprint();
        Ok(pack_ok(&[&final_out, &updated_vk, fp.as_bytes()]))
    })
}

#[no_mangle]
pub unsafe extern "system" fn Java_de_swfdtf_kage_KageNative_verifyPayload(
    env: *mut JNIEnv,
    _class: jclass,
    signer_pub: jbyteArray,
    vkage_key: jbyteArray,
    attached: jboolean,
    message_or_pkg: jbyteArray,
    detached_sig: jbyteArray,
) -> jbyteArray {
    run_framed(env, || {
        let pub_raw = read_jbytes_vec(env, signer_pub)?;
        let vk_raw = read_secret_bytes(env, vkage_key)?;
        let input_raw = read_jbytes_vec(env, message_or_pkg)?;
        let sig_raw = read_jbytes_vec(env, detached_sig)?;

        if pub_raw.is_empty() {
            return Err("Bitte den Public Key (.pub) des Unterzeichners wählen.".into());
        }
        let pk = PublicKey::from_bytes(&pub_raw).map_err(|e| e.to_string())?;
        let vk_opt = if !vk_raw.is_empty() {
            Some(VkageKey::from_bytes(&vk_raw).map_err(|e| e.to_string())?)
        } else {
            None
        };

        if attached == JNI_TRUE {
            let pkg = decode_binary_or_armor(&input_raw)?;
            let (orig, rep) =
                verify_attached_checked(&pk, vk_opt.as_ref(), &pkg, None).map_err(|e| e.to_string())?;
            let badge = format_sig_badge(&rep);
            Ok(pack_ok(&[
                rep.signer_fingerprint.as_bytes(),
                badge.as_bytes(),
                &orig,
            ]))
        } else {
            let sig = decode_binary_or_armor(&sig_raw)?;
            let rep = if let Some(ref vk) = vk_opt {
                verify_with_vkage_checked(&pk, vk, &input_raw, &sig, None).map_err(|e| e.to_string())?
            } else {
                verify(&pk, &input_raw, &sig).map_err(|e| e.to_string())?
            };
            let badge = format_sig_badge(&rep);
            Ok(pack_ok(&[
                rep.signer_fingerprint.as_bytes(),
                badge.as_bytes(),
                &[],
            ]))
        }
    })
}
