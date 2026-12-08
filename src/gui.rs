//! Natives 4-Tab-Desktop-GUI für KAGE (`eframe` / `egui` + `rfd`).
//!
//! Unterstützt Drag & Drop von Dateien und Schlüsseln, native OS-Dateidialoge,
//! Live-Shannon-Pad-Füllstandsanzeige sowie Direkt-Text-Modus mit Zwischenablage.

#![forbid(unsafe_code)]

use std::{
    fs,
    path::{Path, PathBuf},
};

use eframe::egui::{self, Color32, ProgressBar, RichText, ScrollArea, Stroke, TextEdit};
use hyperdim_crypt::{
    decode_armor, decrypt, decrypt_verified, decrypt_with_vkage_checked, encode_armor, encrypt,
    encrypt_signed, encrypt_with_vkage_stateful, max_inner_hdx_len, sign, sign_attached,
    sign_with_vkage_stateful, verify, verify_attached_checked, verify_with_vkage_checked, vkage,
    vkage_pad_needed_for_hdx, ArmorKind, PublicKey, SecretKey, SignatureReport,
    VkageKey,
};
use zeroize::{Zeroize, Zeroizing};

use crate::ops::{
    append_replay_entry, load_replay_tracker, read_binary_or_armored, write_secret_atomic_update,
    write_secret_new,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Keys,
    Encrypt,
    Decrypt,
    SignVerify,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PayloadMode {
    File,
    Text,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignAction {
    Sign,
    Verify,
}

struct StatusBanner {
    is_error: bool,
    title: String,
    details: String,
}

#[derive(Clone)]
enum InspectedKey {
    Public {
        fingerprint: String,
        can_verify: bool,
        bytes_len: usize,
    },
    Vkage {
        key_id: String,
        generation: u64,
        pad_cursor: u64,
        pad_capacity: usize,
        remaining_pad: usize,
        burned_up_to: u64,
        strict_shannon: bool,
        burn_on_encrypt: bool,
    },
}

pub struct KageGuiApp {
    tab: ActiveTab,
    status: Option<StatusBanner>,

    // Tab 1: Schlüssel & V-KAGE Pad
    keygen_base: String,
    keygen_with_vkage: bool,
    last_fingerprint: String,

    vkgen_out: String,
    vkgen_pad_bytes: usize,
    vkgen_strict_shannon: bool,
    vkgen_burn_on_encrypt: bool,

    inspect_path: String,
    inspected: Option<InspectedKey>,

    // Tab 2: Verschlüsseln
    enc_mode: PayloadMode,
    enc_pure_vkage: bool,
    enc_recipient_pub: String,
    enc_vkage_key: String,
    enc_sender_sec: String,
    enc_burn_used_pad: bool,
    enc_armor_file: bool,
    enc_input_file: String,
    enc_output_file: String,
    enc_plain_text: String,
    enc_armored_out: String,

    // Tab 3: Entschlüsseln
    dec_mode: PayloadMode,
    dec_pure_vkage: bool,
    dec_recipient_sec: String,
    dec_vkage_key: String,
    dec_expected_sender_pub: String,
    dec_replay_log: String,
    dec_input_file: String,
    dec_output_file: String,
    dec_armored_in: String,
    dec_plain_out: String,
    dec_verified_report: Option<SignatureReport>,

    // Tab 4: Signieren & Prüfen
    sig_action: SignAction,
    sig_mode: PayloadMode,
    sig_attached: bool,
    sig_armor_file: bool,
    sig_sec_key: String,
    sig_pub_key: String,
    sig_vkage_key: String,
    sig_replay_log: String,
    sig_input_file: String,
    sig_signature_file: String,
    sig_output_file: String,
    sig_text_in: String,
    sig_armored_sig: String,
    sig_text_out: String,
    sig_last_report: Option<SignatureReport>,
}

impl Default for KageGuiApp {
    fn default() -> Self {
        Self {
            tab: ActiveTab::Keys,
            status: None,
            keygen_base: "alice".to_owned(),
            keygen_with_vkage: true,
            last_fingerprint: String::new(),
            vkgen_out: "shield.vkage".to_owned(),
            vkgen_pad_bytes: vkage::DEFAULT_PAD_BYTES,
            vkgen_strict_shannon: true,
            vkgen_burn_on_encrypt: false,
            inspect_path: String::new(),
            inspected: None,

            enc_mode: PayloadMode::File,
            enc_pure_vkage: false,
            enc_recipient_pub: String::new(),
            enc_vkage_key: String::new(),
            enc_sender_sec: String::new(),
            enc_burn_used_pad: false,
            enc_armor_file: false,
            enc_input_file: String::new(),
            enc_output_file: String::new(),
            enc_plain_text: String::new(),
            enc_armored_out: String::new(),

            dec_mode: PayloadMode::File,
            dec_pure_vkage: false,
            dec_recipient_sec: String::new(),
            dec_vkage_key: String::new(),
            dec_expected_sender_pub: String::new(),
            dec_replay_log: String::new(),
            dec_input_file: String::new(),
            dec_output_file: String::new(),
            dec_armored_in: String::new(),
            dec_plain_out: String::new(),
            dec_verified_report: None,

            sig_action: SignAction::Sign,
            sig_mode: PayloadMode::File,
            sig_attached: false,
            sig_armor_file: false,
            sig_sec_key: String::new(),
            sig_pub_key: String::new(),
            sig_vkage_key: String::new(),
            sig_replay_log: String::new(),
            sig_input_file: String::new(),
            sig_signature_file: String::new(),
            sig_output_file: String::new(),
            sig_text_in: String::new(),
            sig_armored_sig: String::new(),
            sig_text_out: String::new(),
            sig_last_report: None,
        }
    }
}

pub fn run_gui() -> Result<(), Box<dyn std::error::Error>> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("KAGE v0.4 — Quantum & Hyperdimensional Security Cockpit")
            .with_inner_size([1020.0, 760.0])
            .with_min_inner_size([840.0, 600.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "kage",
        options,
        Box::new(|cc| {
            configure_theme(&cc.egui_ctx);
            Ok(Box::new(KageGuiApp::default()))
        }),
    )
    .map_err(|e| format!("GUI konnte nicht gestartet werden: {e}").into())
}

fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = Color32::from_rgb(13, 17, 23);
    visuals.window_fill = Color32::from_rgb(22, 27, 34);
    visuals.extreme_bg_color = Color32::from_rgb(9, 12, 17);
    visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(22, 27, 34);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(33, 38, 45);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(48, 54, 61);
    visuals.widgets.active.bg_fill = Color32::from_rgb(56, 139, 253);
    visuals.selection.bg_fill = Color32::from_rgb(31, 111, 235);
    ctx.set_visuals(visuals);
}

fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(Color32::from_rgb(22, 27, 34))
        .stroke(Stroke::new(1.0, Color32::from_rgb(48, 54, 61)))
        .corner_radius(8.0)
        .inner_margin(14.0)
}

fn path_row(ui: &mut egui::Ui, label: &str, value: &mut String, save_dialog: bool, default_name: &str) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).strong());
        let resp = ui.add(TextEdit::singleline(value).desired_width(480.0));
        if resp.changed() {
            changed = true;
        }
        if ui.button("📂 Wählen…").clicked() {
            let picked = if save_dialog {
                let mut dlg = rfd::FileDialog::new();
                if !default_name.is_empty() {
                    dlg = dlg.set_file_name(default_name);
                }
                dlg.save_file()
            } else {
                rfd::FileDialog::new().pick_file()
            };
            if let Some(p) = picked {
                *value = p.display().to_string();
                changed = true;
            }
        }
        if !value.is_empty() && ui.small_button("✖").clicked() {
            value.clear();
            changed = true;
        }
    });
    changed
}

fn render_sig_badge(ui: &mut egui::Ui, rep: &SignatureReport) {
    egui::Frame::new()
        .fill(Color32::from_rgb(16, 42, 27))
        .stroke(Stroke::new(1.0, Color32::from_rgb(46, 160, 67)))
        .corner_radius(6.0)
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!(
                    "✅ 3-Schichten-Signatur verifiziert — Unterzeichner: {}",
                    rep.signer_fingerprint
                ))
                .color(Color32::from_rgb(86, 211, 100))
                .strong(),
            );
            ui.horizontal_wrapped(|ui| {
                if rep.ed25519_ok {
                    ui.label(RichText::new("✓ Ed25519 (Klassisch)").color(Color32::LIGHT_GREEN));
                }
                ui.label("·");
                if rep.mldsa65_ok {
                    ui.label(
                        RichText::new("✓ ML-DSA-65 (NIST FIPS 204 PQ)").color(Color32::LIGHT_GREEN),
                    );
                }
                ui.label("·");
                if rep.vkage_htss_ok {
                    ui.label(
                        RichText::new("✓ VKAGE-HTSS (4D-Tesserakt Hypertree)")
                            .color(Color32::LIGHT_GREEN),
                    );
                }
                if rep.vkage_pad_attested {
                    ui.label("·");
                    ui.label(
                        RichText::new("✓ V-KAGE Carter-Wegman Pad-Attest")
                            .color(Color32::from_rgb(121, 192, 255))
                            .strong(),
                    );
                }
            });
        });
}

impl KageGuiApp {
    fn set_ok(&mut self, title: impl Into<String>, details: impl Into<String>) {
        self.status = Some(StatusBanner {
            is_error: false,
            title: title.into(),
            details: details.into(),
        });
    }

    fn set_err(&mut self, title: impl Into<String>, err: impl core::fmt::Display) {
        self.status = Some(StatusBanner {
            is_error: true,
            title: title.into(),
            details: err.to_string(),
        });
    }

    fn refresh_inspector(&mut self) {
        self.inspected = None;
        let p = Path::new(self.inspect_path.trim());
        if self.inspect_path.trim().is_empty() || !p.exists() {
            return;
        }
        let Ok(raw) = fs::read(p) else {
            return;
        };
        let raw = Zeroizing::new(raw);
        if let Ok(pk) = PublicKey::from_bytes(&raw) {
            self.inspected = Some(InspectedKey::Public {
                fingerprint: pk.fingerprint(),
                can_verify: pk.can_verify(),
                bytes_len: raw.len(),
            });
        } else if let Ok(vk) = VkageKey::from_bytes(&raw) {
            self.inspected = Some(InspectedKey::Vkage {
                key_id: vk.key_id(),
                generation: vk.generation(),
                pad_cursor: vk.pad_cursor(),
                pad_capacity: vk.pad_capacity(),
                remaining_pad: vk.remaining_pad(),
                burned_up_to: vk.burned_up_to(),
                strict_shannon: vk.is_strict_shannon(),
                burn_on_encrypt: vk.is_burn_on_encrypt(),
            });
        } else {
            self.set_err(
                "Schlüssel-Inspektor",
                "Datei ist weder ein gültiger Public Key (.pub) noch ein intakter V-KAGE-Schlüssel (.vkage)",
            );
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for f in dropped {
            let path = f.path().to_path_buf();
            if path.as_os_str().is_empty() {
                continue;
            }
            let s = path.display().to_string();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            match ext.as_str() {
                "pub" => {
                    match self.tab {
                        ActiveTab::Keys => {
                            self.inspect_path = s;
                            self.refresh_inspector();
                        }
                        ActiveTab::Encrypt => self.enc_recipient_pub = s,
                        ActiveTab::Decrypt => self.dec_expected_sender_pub = s,
                        ActiveTab::SignVerify => self.sig_pub_key = s,
                    }
                }
                "sec" => match self.tab {
                    ActiveTab::Encrypt => self.enc_sender_sec = s,
                    ActiveTab::Decrypt => self.dec_recipient_sec = s,
                    ActiveTab::SignVerify | ActiveTab::Keys => self.sig_sec_key = s,
                },
                "vkage" => {
                    self.inspect_path = s.clone();
                    self.refresh_inspector();
                    match self.tab {
                        ActiveTab::Encrypt => self.enc_vkage_key = s,
                        ActiveTab::Decrypt => self.dec_vkage_key = s,
                        ActiveTab::SignVerify => self.sig_vkage_key = s,
                        ActiveTab::Keys => {}
                    }
                }
                "sig" => {
                    self.tab = ActiveTab::SignVerify;
                    self.sig_action = SignAction::Verify;
                    self.sig_signature_file = s;
                }
                _ => match self.tab {
                    ActiveTab::Encrypt => {
                        self.enc_mode = PayloadMode::File;
                        self.enc_output_file = format!("{s}.kage");
                        self.enc_input_file = s;
                    }
                    ActiveTab::Decrypt => {
                        self.dec_mode = PayloadMode::File;
                        let out_guess = s
                            .strip_suffix(".kage")
                            .or_else(|| s.strip_suffix(".vk"))
                            .map(|base| format!("{base}.offen"))
                            .unwrap_or_else(|| format!("{s}.offen"));
                        self.dec_output_file = out_guess;
                        self.dec_input_file = s;
                    }
                    ActiveTab::SignVerify => {
                        self.sig_mode = PayloadMode::File;
                        self.sig_input_file = s.clone();
                        if self.sig_action == SignAction::Sign {
                            let suffix = if self.sig_attached { "ksig" } else { "sig" };
                            self.sig_output_file = format!("{s}.{suffix}");
                        }
                    }
                    ActiveTab::Keys => {
                        if let Ok(meta) = fs::metadata(&path) {
                            let flen = meta.len() as usize;
                            self.vkgen_pad_bytes =
                                vkage_pad_needed_for_hdx(flen + hyperdim_crypt::DETACHED_SIG_LEN + 32);
                            self.set_ok(
                                "Pad-Größe automatisch angepasst",
                                format!(
                                    "Für '{}' ({} Byte) wurden {} Byte frisches Shannon-Pad eingestellt.",
                                    path.display(),
                                    flen,
                                    self.vkgen_pad_bytes
                                ),
                            );
                        }
                    }
                },
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Aktionen: Schlüssel, Verschlüsseln, Entschlüsseln, Signieren & Prüfen
    // ─────────────────────────────────────────────────────────────────────────

    fn action_keygen(&mut self) {
        let base = PathBuf::from(self.keygen_base.trim());
        if self.keygen_base.trim().is_empty() {
            self.set_err("Schlüsselerzeugung", "Bitte einen Basisnamen oder Zielpfad angeben.");
            return;
        }
        let pub_path = base.with_extension("pub");
        let sec_path = base.with_extension("sec");

        let sk = SecretKey::generate();
        if let Err(e) = write_secret_new(&sec_path, &sk.to_bytes()) {
            self.set_err("Fehler beim Schreiben des Secret Keys", e);
            return;
        }
        if let Err(e) = fs::write(&pub_path, sk.public().to_bytes()) {
            self.set_err("Fehler beim Schreiben des Public Keys", e);
            return;
        }

        let fp = sk.public().fingerprint();
        self.last_fingerprint = fp.clone();
        self.enc_recipient_pub = pub_path.display().to_string();
        self.dec_recipient_sec = sec_path.display().to_string();
        self.sig_sec_key = sec_path.display().to_string();
        self.sig_pub_key = pub_path.display().to_string();

        let mut msg = format!(
            "Public: {} | Secret: {} | Fingerprint: {}",
            pub_path.display(),
            sec_path.display(),
            fp
        );

        if self.keygen_with_vkage {
            let vk_path = base.with_extension("vkage");
            let mut vk = VkageKey::generate();
            vk.set_strict_shannon(true);
            if let Err(e) = write_secret_new(&vk_path, &vk.to_bytes()) {
                self.set_err("Fehler beim Schreiben der .vkage-Datei", e);
                return;
            }
            let vks = vk_path.display().to_string();
            self.enc_vkage_key = vks.clone();
            self.dec_vkage_key = vks.clone();
            self.inspect_path = vks.clone();
            self.refresh_inspector();
            msg.push_str(&format!(" | V-KAGE: {} ({})", vks, vk.key_id()));
        } else {
            self.inspect_path = pub_path.display().to_string();
            self.refresh_inspector();
        }

        self.set_ok("Schlüsselpaar erfolgreich erzeugt (und in allen Tabs vorausgewählt)", msg);
    }

    fn action_vkage_keygen(&mut self) {
        let out = PathBuf::from(self.vkgen_out.trim());
        if self.vkgen_out.trim().is_empty() {
            self.set_err("V-KAGE Keygen", "Bitte einen Ausgabepfad für die .vkage-Datei angeben.");
            return;
        }
        let mut vk = VkageKey::generate_with_pad(self.vkgen_pad_bytes);
        vk.set_strict_shannon(self.vkgen_strict_shannon);
        vk.set_burn_on_encrypt(self.vkgen_burn_on_encrypt);
        if let Err(e) = write_secret_new(&out, &vk.to_bytes()) {
            self.set_err("V-KAGE Keygen fehlgeschlagen", e);
            return;
        }
        let s = out.display().to_string();
        self.enc_vkage_key = s.clone();
        self.dec_vkage_key = s.clone();
        self.inspect_path = s.clone();
        self.refresh_inspector();
        self.set_ok(
            "V-KAGE-v2-Hyperschlüssel erzeugt",
            format!(
                "{} | {} | {} Byte frisches Pad ({} Bit Gesamtentropie)",
                s,
                vk.key_id(),
                vk.pad_capacity(),
                vk.entropy_len() * 8
            ),
        );
    }

    fn action_encrypt(&mut self) {
        let res = (|| -> Result<String, Box<dyn std::error::Error>> {
            let plain_bytes: Zeroizing<Vec<u8>> = match self.enc_mode {
                PayloadMode::File => {
                    if self.enc_input_file.trim().is_empty() || self.enc_output_file.trim().is_empty() {
                        return Err("Bitte Eingabe- und Ausgabedatei angeben.".into());
                    }
                    Zeroizing::new(fs::read(self.enc_input_file.trim())?)
                }
                PayloadMode::Text => Zeroizing::new(self.enc_plain_text.as_bytes().to_vec()),
            };

            let mut regime_note = String::new();
            let ct = if self.enc_pure_vkage {
                if self.enc_vkage_key.trim().is_empty() {
                    return Err("Im reinen V-KAGE-Modus muss eine .vkage-Schlüsseldatei gewählt sein.".into());
                }
                let vkp = PathBuf::from(self.enc_vkage_key.trim());
                let mut vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(&vkp)?))?;
                if self.enc_burn_used_pad {
                    vk.set_burn_on_encrypt(true);
                }
                let reg = vk.assess_regime(plain_bytes.len());
                let out_ct = vkage::encrypt_stateful(&mut vk, &plain_bytes)?;
                write_secret_atomic_update(&vkp, &vk.to_bytes())?;
                regime_note = format!(
                    " | {:?} | Gen={}, Cursor={}/{} B",
                    reg,
                    vk.generation(),
                    vk.pad_cursor(),
                    vk.pad_capacity()
                );
                out_ct
            } else {
                if self.enc_recipient_pub.trim().is_empty() {
                    return Err("Bitte den Public Key (.pub) des Empfängers wählen.".into());
                }
                let pk = PublicKey::from_bytes(&fs::read(self.enc_recipient_pub.trim())?)?;
                let sender_sk = if !self.enc_sender_sec.trim().is_empty() {
                    Some(SecretKey::from_bytes(&Zeroizing::new(fs::read(
                        self.enc_sender_sec.trim(),
                    )?))?)
                } else {
                    None
                };

                if !self.enc_vkage_key.trim().is_empty() {
                    let vkp = PathBuf::from(self.enc_vkage_key.trim());
                    let mut vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(&vkp)?))?;
                    if self.enc_burn_used_pad {
                        vk.set_burn_on_encrypt(true);
                    }
                    let est = if sender_sk.is_some() {
                        plain_bytes.len() + hyperdim_crypt::DETACHED_SIG_LEN + 16
                    } else {
                        plain_bytes.len()
                    };
                    let reg = vk.assess_regime(max_inner_hdx_len(est));
                    let out_ct = if let Some(ref s_sk) = sender_sk {
                        encrypt_signed(&pk, s_sk, Some(&mut vk), &plain_bytes)?
                    } else {
                        encrypt_with_vkage_stateful(&pk, &mut vk, &plain_bytes)?
                    };
                    write_secret_atomic_update(&vkp, &vk.to_bytes())?;
                    regime_note = format!(
                        " | {:?} | Gen={}, Cursor={}/{} B",
                        reg,
                        vk.generation(),
                        vk.pad_cursor(),
                        vk.pad_capacity()
                    );
                    out_ct
                } else if let Some(ref s_sk) = sender_sk {
                    encrypt_signed(&pk, s_sk, None, &plain_bytes)?
                } else {
                    encrypt(&pk, &plain_bytes)?
                }
            };

            match self.enc_mode {
                PayloadMode::File => {
                    if self.enc_armor_file {
                        let arm = encode_armor(ArmorKind::Ciphertext, &ct);
                        fs::write(self.enc_output_file.trim(), arm.as_bytes())?;
                    } else {
                        fs::write(self.enc_output_file.trim(), &ct)?;
                    }
                    Ok(format!(
                        "Gespeichert unter {} ({} Byte){}",
                        self.enc_output_file.trim(),
                        ct.len(),
                        regime_note
                    ))
                }
                PayloadMode::Text => {
                    self.enc_armored_out = encode_armor(ArmorKind::Ciphertext, &ct);
                    Ok(format!(
                        "KAGE-ARMOR Chiffretext erzeugt ({} Byte binär){}",
                        ct.len(),
                        regime_note
                    ))
                }
            }
        })();

        if !self.inspect_path.is_empty() {
            self.refresh_inspector();
        }
        match res {
            Ok(msg) => self.set_ok("Verschlüsselung erfolgreich", msg),
            Err(e) => self.set_err("Verschlüsselung fehlgeschlagen", e),
        }
    }

    fn action_decrypt(&mut self) {
        self.dec_verified_report = None;
        let res = (|| -> Result<String, Box<dyn std::error::Error>> {
            let ct_bytes: Vec<u8> = match self.dec_mode {
                PayloadMode::File => {
                    if self.dec_input_file.trim().is_empty() || self.dec_output_file.trim().is_empty() {
                        return Err("Bitte verschlüsselte Eingabedatei und Ausgabepfad angeben.".into());
                    }
                    read_binary_or_armored(Path::new(self.dec_input_file.trim()))?
                }
                PayloadMode::Text => decode_armor(&self.dec_armored_in)?,
            };

            let plain: Zeroizing<Vec<u8>> = if self.dec_pure_vkage {
                if self.dec_vkage_key.trim().is_empty() {
                    return Err("Bitte die .vkage-Schlüsseldatei wählen.".into());
                }
                let vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(self.dec_vkage_key.trim())?))?;
                if !self.dec_replay_log.trim().is_empty() {
                    let hdr = vkage::parse_header(&ct_bytes)?;
                    let lp = PathBuf::from(self.dec_replay_log.trim());
                    let mut tr = load_replay_tracker(&lp)?;
                    let pt = vkage::decrypt_checked(&vk, &ct_bytes, Some(&mut tr))?;
                    append_replay_entry(&lp, hdr.generation, hdr.pad_offset)?;
                    pt
                } else {
                    vkage::decrypt(&vk, &ct_bytes)?
                }
            } else {
                if self.dec_recipient_sec.trim().is_empty() {
                    return Err("Bitte den eigenen Secret Key (.sec) wählen.".into());
                }
                let sk = SecretKey::from_bytes(&Zeroizing::new(fs::read(
                    self.dec_recipient_sec.trim(),
                )?))?;
                let vk_opt = if !self.dec_vkage_key.trim().is_empty() {
                    Some(VkageKey::from_bytes(&Zeroizing::new(fs::read(
                        self.dec_vkage_key.trim(),
                    )?))?)
                } else {
                    None
                };

                if !self.dec_expected_sender_pub.trim().is_empty() {
                    let s_pk = PublicKey::from_bytes(&fs::read(self.dec_expected_sender_pub.trim())?)?;
                    let (pt, rep) = if !self.dec_replay_log.trim().is_empty() && vk_opt.is_some() {
                        let hdr = vkage::parse_header(&ct_bytes)?;
                        let lp = PathBuf::from(self.dec_replay_log.trim());
                        let mut tr = load_replay_tracker(&lp)?;
                        let r = decrypt_verified(&sk, &s_pk, vk_opt.as_ref(), Some(&mut tr), &ct_bytes)?;
                        append_replay_entry(&lp, hdr.generation, hdr.pad_offset)?;
                        r
                    } else {
                        decrypt_verified(&sk, &s_pk, vk_opt.as_ref(), None, &ct_bytes)?
                    };
                    self.dec_verified_report = Some(rep);
                    pt
                } else if let Some(ref vk) = vk_opt {
                    if !self.dec_replay_log.trim().is_empty() {
                        let hdr = vkage::parse_header(&ct_bytes)?;
                        let lp = PathBuf::from(self.dec_replay_log.trim());
                        let mut tr = load_replay_tracker(&lp)?;
                        let pt = decrypt_with_vkage_checked(&sk, vk, &ct_bytes, Some(&mut tr))?;
                        append_replay_entry(&lp, hdr.generation, hdr.pad_offset)?;
                        pt
                    } else {
                        decrypt_with_vkage_checked(&sk, vk, &ct_bytes, None)?
                    }
                } else {
                    decrypt(&sk, &ct_bytes)?
                }
            };

            match self.dec_mode {
                PayloadMode::File => {
                    fs::write(self.dec_output_file.trim(), &plain[..])?;
                    Ok(format!(
                        "Entschlüsselt nach {} ({} Byte)",
                        self.dec_output_file.trim(),
                        plain.len()
                    ))
                }
                PayloadMode::Text => {
                    self.dec_plain_out.zeroize();
                    self.dec_plain_out = String::from_utf8_lossy(&plain).into_owned();
                    Ok(format!("Klartext erfolgreich entschlüsselt ({} Byte)", plain.len()))
                }
            }
        })();

        match res {
            Ok(msg) => self.set_ok("Entschlüsselung erfolgreich", msg),
            Err(e) => self.set_err("Entschlüsselung fehlgeschlagen", e),
        }
    }

    fn action_sign(&mut self) {
        self.sig_last_report = None;
        let res = (|| -> Result<String, Box<dyn std::error::Error>> {
            if self.sig_sec_key.trim().is_empty() {
                return Err("Bitte den eigenen Secret Key (.sec) zum Signieren wählen.".into());
            }
            let sk = SecretKey::from_bytes(&Zeroizing::new(fs::read(self.sig_sec_key.trim())?))?;
            let msg_bytes: Vec<u8> = match self.sig_mode {
                PayloadMode::File => {
                    if self.sig_input_file.trim().is_empty() {
                        return Err("Bitte die zu signierende Datei wählen.".into());
                    }
                    fs::read(self.sig_input_file.trim())?
                }
                PayloadMode::Text => self.sig_text_in.as_bytes().to_vec(),
            };

            let out_bytes = if !self.sig_vkage_key.trim().is_empty() {
                let vkp = PathBuf::from(self.sig_vkage_key.trim());
                let mut vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(&vkp)?))?;
                let res_b = if self.sig_attached {
                    sign_attached(&sk, Some(&mut vk), &msg_bytes)?
                } else {
                    sign_with_vkage_stateful(&sk, &mut vk, &msg_bytes)?
                };
                write_secret_atomic_update(&vkp, &vk.to_bytes())?;
                res_b
            } else if self.sig_attached {
                sign_attached(&sk, None, &msg_bytes)?
            } else {
                sign(&sk, &msg_bytes)?
            };

            let kind = if self.sig_attached {
                ArmorKind::SignedMessage
            } else {
                ArmorKind::Signature
            };

            match self.sig_mode {
                PayloadMode::File => {
                    let out_path = if self.sig_output_file.trim().is_empty() {
                        format!(
                            "{}.{}",
                            self.sig_input_file.trim(),
                            if self.sig_attached { "ksig" } else { "sig" }
                        )
                    } else {
                        self.sig_output_file.trim().to_owned()
                    };
                    if self.sig_armor_file {
                        let arm = encode_armor(kind, &out_bytes);
                        fs::write(&out_path, arm.as_bytes())?;
                    } else {
                        fs::write(&out_path, &out_bytes)?;
                    }
                    Ok(format!(
                        "Signiert mit {} → {} ({} Byte)",
                        sk.public().fingerprint(),
                        out_path,
                        out_bytes.len()
                    ))
                }
                PayloadMode::Text => {
                    self.sig_armored_sig = encode_armor(kind, &out_bytes);
                    Ok(format!(
                        "3-Schichten-Signatur erstellt mit {}",
                        sk.public().fingerprint()
                    ))
                }
            }
        })();

        if !self.inspect_path.is_empty() {
            self.refresh_inspector();
        }
        match res {
            Ok(msg) => self.set_ok("Signatur erfolgreich erstellt", msg),
            Err(e) => self.set_err("Signieren fehlgeschlagen", e),
        }
    }

    fn action_verify(&mut self) {
        self.sig_last_report = None;
        let res = (|| -> Result<String, Box<dyn std::error::Error>> {
            if self.sig_pub_key.trim().is_empty() {
                return Err("Bitte den Public Key (.pub) des Unterzeichners wählen.".into());
            }
            let pk = PublicKey::from_bytes(&fs::read(self.sig_pub_key.trim())?)?;
            let vk_opt = if !self.sig_vkage_key.trim().is_empty() {
                Some(VkageKey::from_bytes(&Zeroizing::new(fs::read(
                    self.sig_vkage_key.trim(),
                )?))?)
            } else {
                None
            };

            if self.sig_attached {
                let pkg = match self.sig_mode {
                    PayloadMode::File => read_binary_or_armored(Path::new(self.sig_input_file.trim()))?,
                    PayloadMode::Text => decode_armor(&self.sig_armored_sig)?,
                };
                let (orig, rep) = if !self.sig_replay_log.trim().is_empty() && vk_opt.is_some() {
                    let lp = PathBuf::from(self.sig_replay_log.trim());
                    let mut tr = load_replay_tracker(&lp)?;
                    verify_attached_checked(&pk, vk_opt.as_ref(), &pkg, Some(&mut tr))?
                } else {
                    verify_attached_checked(&pk, vk_opt.as_ref(), &pkg, None)?
                };
                if self.sig_mode == PayloadMode::File && !self.sig_output_file.trim().is_empty() {
                    fs::write(self.sig_output_file.trim(), &orig[..])?;
                } else if self.sig_mode == PayloadMode::Text {
                    self.sig_text_out = String::from_utf8_lossy(&orig).into_owned();
                }
                let fp = rep.signer_fingerprint.clone();
                self.sig_last_report = Some(rep);
                Ok(format!("Eingebettetes Paket gültig (Unterzeichner: {fp})"))
            } else {
                let (msg_bytes, sig_bytes) = match self.sig_mode {
                    PayloadMode::File => {
                        if self.sig_input_file.trim().is_empty()
                            || self.sig_signature_file.trim().is_empty()
                        {
                            return Err("Bitte sowohl Originaldatei als auch .sig-Datei angeben.".into());
                        }
                        (
                            fs::read(self.sig_input_file.trim())?,
                            read_binary_or_armored(Path::new(self.sig_signature_file.trim()))?,
                        )
                    }
                    PayloadMode::Text => (
                        self.sig_text_in.as_bytes().to_vec(),
                        decode_armor(&self.sig_armored_sig)?,
                    ),
                };

                let rep = if let Some(ref vk) = vk_opt {
                    if !self.sig_replay_log.trim().is_empty() {
                        if sig_bytes.len() <= 8 {
                            return Err("Signatur zu kurz".into());
                        }
                        let hdr = vkage::parse_header(&sig_bytes[8..])?;
                        let lp = PathBuf::from(self.sig_replay_log.trim());
                        let mut tr = load_replay_tracker(&lp)?;
                        let r = verify_with_vkage_checked(&pk, vk, &msg_bytes, &sig_bytes, Some(&mut tr))?;
                        append_replay_entry(&lp, hdr.generation, hdr.pad_offset)?;
                        r
                    } else {
                        verify_with_vkage_checked(&pk, vk, &msg_bytes, &sig_bytes, None)?
                    }
                } else {
                    verify(&pk, &msg_bytes, &sig_bytes)?
                };
                let fp = rep.signer_fingerprint.clone();
                self.sig_last_report = Some(rep);
                Ok(format!("Alle Signaturschichten gültig (Unterzeichner: {fp})"))
            }
        })();

        match res {
            Ok(msg) => self.set_ok("Signaturprüfung bestanden", msg),
            Err(e) => self.set_err("Signatur UNGÜLTIG oder Fehler", e),
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Tab-Views
    // ─────────────────────────────────────────────────────────────────────────

    fn ui_tab_keys(&mut self, ui: &mut egui::Ui) {
        card_frame().show(ui, |ui| {
            ui.heading("1. Einheitliches Post-Quanten-Schlüsselpaar erzeugen (.pub & .sec)");
            ui.label("Enthält 5 isolierte Subkeys: ML-KEM-768 + X25519 (Verschlüsselung) sowie ML-DSA-65 + Ed25519 + VKAGE-HTSS (3x-Signatur).");
            ui.add_space(6.0);
            path_row(ui, "Basisname / Pfad:", &mut self.keygen_base, true, "alice");
            ui.checkbox(
                &mut self.keygen_with_vkage,
                "Zusätzlich sofort einen privaten .vkage-Hyperschlüssel (4096 B Pad, Strict-Shannon) anlegen",
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .button(RichText::new("✨ Neues Schlüsselpaar erzeugen").strong())
                    .clicked()
                {
                    self.action_keygen();
                }
                if !self.last_fingerprint.is_empty() {
                    ui.monospace(&self.last_fingerprint);
                    if ui.button("📋 Fingerprint kopieren").clicked() {
                        ui.ctx().copy_text(self.last_fingerprint.clone());
                    }
                }
            });
        });

        ui.add_space(12.0);

        card_frame().show(ui, |ui| {
            ui.heading("2. Souveräner V-KAGE-v2-Hyperschlüssel (.vkage — P=NP-Schutzschild)");
            ui.label("Nicht-öffentlicher Entropie-Vorrat ohne Hash-Flaschenhals (I(M;C) = 0 im Shannon-Regime). Tipp: Ziehe eine Zieldatei ins Fenster!");
            ui.add_space(6.0);
            path_row(ui, "Ausgabedatei (.vkage):", &mut self.vkgen_out, true, "shield.vkage");

            ui.horizontal(|ui| {
                ui.label(RichText::new("Pad-Größe (Bytes):").strong());
                ui.add(egui::DragValue::new(&mut self.vkgen_pad_bytes).speed(1024).range(256..=67_108_864));
                if ui.small_button("4 KiB").clicked() {
                    self.vkgen_pad_bytes = 4096;
                }
                if ui.small_button("64 KiB").clicked() {
                    self.vkgen_pad_bytes = 65_536;
                }
                if ui.small_button("1 MiB").clicked() {
                    self.vkgen_pad_bytes = 1_048_576;
                }
                if ui.button("📏 An Zieldatei anpassen…").clicked() {
                    if let Some(target) = rfd::FileDialog::new().pick_file() {
                        if let Ok(meta) = fs::metadata(&target) {
                            let flen = meta.len() as usize;
                            self.vkgen_pad_bytes = vkage_pad_needed_for_hdx(
                                flen + hyperdim_crypt::DETACHED_SIG_LEN + 32,
                            );
                        }
                    }
                }
            });

            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut self.vkgen_strict_shannon,
                    "Strict-Shannon (verweigert Verschlüsselung bei erschöpftem Pad)",
                );
                ui.checkbox(
                    &mut self.vkgen_burn_on_encrypt,
                    "Burn-on-Encrypt (Forward Secrecy: verbrauchtes Pad sofort nullen)",
                );
            });
            ui.add_space(6.0);
            if ui
                .button(RichText::new("🌌 V-KAGE-Hyperschlüssel erzeugen").strong())
                .clicked()
            {
                self.action_vkage_keygen();
            }
        });

        ui.add_space(12.0);

        card_frame().show(ui, |ui| {
            ui.heading("3. Schlüssel-Inspektor & Live-Shannon-Pad-Füllstand");
            if path_row(
                ui,
                "Schlüsseldatei (.pub / .vkage):",
                &mut self.inspect_path,
                false,
                "",
            ) {
                self.refresh_inspector();
            }
            if let Some(info) = self.inspected.clone() {
                ui.add_space(6.0);
                match info {
                    InspectedKey::Public {
                        fingerprint,
                        can_verify,
                        bytes_len,
                    } => {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Fingerprint:").strong());
                            ui.monospace(&fingerprint);
                            if ui.small_button("📋 Kopieren").clicked() {
                                ui.ctx().copy_text(fingerprint);
                            }
                        });
                        ui.label(format!(
                            "Typ: {} ({} Byte)",
                            if can_verify {
                                "v2 Unified Public Key (ML-KEM-768 + X25519 + ML-DSA-65 + Ed25519 + VKAGE-HTSS)"
                            } else {
                                "v1 Legacy Public Key (nur Verschlüsselung)"
                            },
                            bytes_len
                        ));
                    }
                    InspectedKey::Vkage {
                        key_id,
                        generation,
                        pad_cursor,
                        pad_capacity,
                        remaining_pad,
                        burned_up_to,
                        strict_shannon,
                        burn_on_encrypt,
                    } => {
                        let frac = if pad_capacity == 0 {
                            0.0
                        } else {
                            (remaining_pad as f32) / (pad_capacity as f32)
                        };
                        ui.label(
                            RichText::new(format!(
                                "Key-ID: {} · Generation: {} · Strict-Shannon: {} · Burn-on-Encrypt: {}",
                                key_id, generation, strict_shannon, burn_on_encrypt
                            ))
                            .strong(),
                        );
                        ui.add(
                            ProgressBar::new(frac)
                                .text(format!(
                                    "Frisches Shannon-One-Time-Pad: {} / {} Byte frei ({:.1} % · burned_up_to={} B, cursor={} B)",
                                    remaining_pad,
                                    pad_capacity,
                                    frac * 100.0,
                                    burned_up_to,
                                    pad_cursor
                                ))
                                .animate(false),
                        );
                    }
                }
            }
        });
    }

    fn ui_tab_encrypt(&mut self, ui: &mut egui::Ui) {
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Verschlüsseln");
                ui.separator();
                ui.selectable_value(&mut self.enc_mode, PayloadMode::File, "📁 Datei-Modus");
                ui.selectable_value(
                    &mut self.enc_mode,
                    PayloadMode::Text,
                    "💬 Direkt-Text / Zwischenablage",
                );
                ui.separator();
                ui.checkbox(
                    &mut self.enc_pure_vkage,
                    "Reiner V-KAGE-Modus (ohne Public Key)",
                );
            });
            ui.add_space(8.0);

            if !self.enc_pure_vkage {
                path_row(
                    ui,
                    "Empfänger Public Key (.pub):",
                    &mut self.enc_recipient_pub,
                    false,
                    "",
                );
                path_row(
                    ui,
                    "Optional Sign-then-Encrypt (.sec):",
                    &mut self.enc_sender_sec,
                    false,
                    "",
                );
            }
            path_row(
                ui,
                "Optionaler .vkage-Schutzschild:",
                &mut self.enc_vkage_key,
                false,
                "",
            );
            if !self.enc_vkage_key.trim().is_empty() {
                ui.checkbox(
                    &mut self.enc_burn_used_pad,
                    "Verbrauchtes Pad-Intervall sofort nach dieser Verschlüsselung physisch nullen (Forward Secrecy)",
                );
            }

            ui.separator();

            match self.enc_mode {
                PayloadMode::File => {
                    if path_row(ui, "Eingabedatei:", &mut self.enc_input_file, false, "")
                        && self.enc_output_file.trim().is_empty()
                        && !self.enc_input_file.trim().is_empty()
                    {
                        self.enc_output_file = format!("{}.kage", self.enc_input_file.trim());
                    }
                    path_row(ui, "Ausgabedatei:", &mut self.enc_output_file, true, "geheim.kage");
                    ui.checkbox(
                        &mut self.enc_armor_file,
                        "Als ASCII-Textblock (KAGE-ARMOR) statt Binärdatei speichern",
                    );
                    ui.add_space(8.0);
                    if ui
                        .button(RichText::new("🔒 Datei jetzt verschlüsseln").strong().size(15.0))
                        .clicked()
                    {
                        self.action_encrypt();
                    }
                }
                PayloadMode::Text => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Geheime Nachricht (Klartext):").strong());
                        if ui.small_button("🧹 Sicher leeren (Zeroize)").clicked() {
                            self.enc_plain_text.zeroize();
                            self.enc_plain_text.clear();
                        }
                    });
                    ui.add(
                        TextEdit::multiline(&mut self.enc_plain_text)
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .hint_text("Hier Nachricht eintippen…"),
                    );
                    ui.add_space(6.0);
                    if ui
                        .button(RichText::new("🔒 Text in KAGE-ARMOR verschlüsseln").strong())
                        .clicked()
                    {
                        self.action_encrypt();
                    }
                    if !self.enc_armored_out.is_empty() {
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Verschlüsselter KAGE-ARMOR-Block:").strong());
                            if ui.button("📋 In Zwischenablage kopieren").clicked() {
                                ui.ctx().copy_text(self.enc_armored_out.clone());
                            }
                        });
                        ui.add(
                            TextEdit::multiline(&mut self.enc_armored_out)
                                .code_editor()
                                .desired_rows(6)
                                .desired_width(f32::INFINITY),
                        );
                    }
                }
            }
        });
    }

    fn ui_tab_decrypt(&mut self, ui: &mut egui::Ui) {
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Entschlüsseln");
                ui.separator();
                ui.selectable_value(&mut self.dec_mode, PayloadMode::File, "📁 Datei-Modus");
                ui.selectable_value(
                    &mut self.dec_mode,
                    PayloadMode::Text,
                    "💬 KAGE-ARMOR Text-Modus",
                );
                ui.separator();
                ui.checkbox(
                    &mut self.dec_pure_vkage,
                    "Reiner V-KAGE-Modus (ohne Secret Key .sec)",
                );
            });
            ui.add_space(8.0);

            if !self.dec_pure_vkage {
                path_row(
                    ui,
                    "Eigener Secret Key (.sec):",
                    &mut self.dec_recipient_sec,
                    false,
                    "",
                );
                path_row(
                    ui,
                    "Optional Absender prüfen (.pub):",
                    &mut self.dec_expected_sender_pub,
                    false,
                    "",
                );
            }
            path_row(
                ui,
                "Optionaler .vkage-Schlüssel:",
                &mut self.dec_vkage_key,
                false,
                "",
            );
            path_row(
                ui,
                "Optionales Replay-Log:",
                &mut self.dec_replay_log,
                true,
                "replay.log",
            );

            ui.separator();

            match self.dec_mode {
                PayloadMode::File => {
                    path_row(ui, "Verschlüsselte Datei:", &mut self.dec_input_file, false, "");
                    path_row(ui, "Zielpfad (Klartext):", &mut self.dec_output_file, true, "offen.bin");
                    ui.add_space(8.0);
                    if ui
                        .button(RichText::new("🔓 Datei jetzt entschlüsseln").strong().size(15.0))
                        .clicked()
                    {
                        self.action_decrypt();
                    }
                }
                PayloadMode::Text => {
                    ui.label(RichText::new("KAGE-ARMOR Chiffretext einfügen:").strong());
                    ui.add(
                        TextEdit::multiline(&mut self.dec_armored_in)
                            .code_editor()
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .hint_text("-----BEGIN KAGE CIPHERTEXT----- …"),
                    );
                    ui.add_space(6.0);
                    if ui
                        .button(RichText::new("🔓 KAGE-ARMOR entschlüsseln").strong())
                        .clicked()
                    {
                        self.action_decrypt();
                    }
                    if !self.dec_plain_out.is_empty() {
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Entschlüsselter Klartext:").strong());
                            if ui.button("📋 Kopieren").clicked() {
                                ui.ctx().copy_text(self.dec_plain_out.clone());
                            }
                            if ui.small_button("🧹 Sicher löschen (Zeroize)").clicked() {
                                self.dec_plain_out.zeroize();
                                self.dec_plain_out.clear();
                            }
                        });
                        ui.add(
                            TextEdit::multiline(&mut self.dec_plain_out)
                                .desired_rows(5)
                                .desired_width(f32::INFINITY),
                        );
                    }
                }
            }

            if let Some(ref rep) = self.dec_verified_report {
                ui.add_space(8.0);
                render_sig_badge(ui, rep);
            }
        });
    }

    fn ui_tab_sign_verify(&mut self, ui: &mut egui::Ui) {
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("3-Schichten-Signatur");
                ui.separator();
                ui.selectable_value(&mut self.sig_action, SignAction::Sign, "✍️ Signieren");
                ui.selectable_value(
                    &mut self.sig_action,
                    SignAction::Verify,
                    "✅ Signatur prüfen",
                );
                ui.separator();
                ui.selectable_value(&mut self.sig_mode, PayloadMode::File, "📁 Datei");
                ui.selectable_value(&mut self.sig_mode, PayloadMode::Text, "💬 Direkt-Text");
            });
            ui.label("Kombiniert Ed25519 (Klassisch) + ML-DSA-65 (NIST FIPS 204 Post-Quanten) + VKAGE-HTSS (4D-Tesserakt-Hypertree).");
            ui.add_space(8.0);

            ui.checkbox(
                &mut self.sig_attached,
                "Eingebettetes All-in-One-Paket (--attached: Nachricht + Signatur zusammen in einer Ausgabe)",
            );

            match self.sig_action {
                SignAction::Sign => {
                    path_row(ui, "Eigener Secret Key (.sec):", &mut self.sig_sec_key, false, "");
                    path_row(
                        ui,
                        "Optional 4. Schicht (.vkage):",
                        &mut self.sig_vkage_key,
                        false,
                        "",
                    );
                    ui.separator();

                    match self.sig_mode {
                        PayloadMode::File => {
                            if path_row(ui, "Zu signierende Datei:", &mut self.sig_input_file, false, "")
                                && !self.sig_input_file.trim().is_empty()
                            {
                                let ext = if self.sig_attached { "ksig" } else { "sig" };
                                self.sig_output_file = format!("{}.{ext}", self.sig_input_file.trim());
                            }
                            path_row(ui, "Signatur-Ausgabe:", &mut self.sig_output_file, true, "datei.sig");
                            ui.checkbox(&mut self.sig_armor_file, "Als ASCII-Textblock (KAGE-ARMOR) speichern");
                            ui.add_space(6.0);
                            if ui
                                .button(RichText::new("✍️ Datei 3-fach signieren").strong().size(15.0))
                                .clicked()
                            {
                                self.action_sign();
                            }
                        }
                        PayloadMode::Text => {
                            ui.label(RichText::new("Zu signierender Text:").strong());
                            ui.add(
                                TextEdit::multiline(&mut self.sig_text_in)
                                    .desired_rows(4)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(6.0);
                            if ui
                                .button(RichText::new("✍️ Text 3-fach signieren").strong())
                                .clicked()
                            {
                                self.action_sign();
                            }
                            if !self.sig_armored_sig.is_empty() {
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("KAGE-ARMOR Signatur:").strong());
                                    if ui.button("📋 In Zwischenablage kopieren").clicked() {
                                        ui.ctx().copy_text(self.sig_armored_sig.clone());
                                    }
                                });
                                ui.add(
                                    TextEdit::multiline(&mut self.sig_armored_sig)
                                        .code_editor()
                                        .desired_rows(5)
                                        .desired_width(f32::INFINITY),
                                );
                            }
                        }
                    }
                }
                SignAction::Verify => {
                    path_row(
                        ui,
                        "Unterzeichner Public Key (.pub):",
                        &mut self.sig_pub_key,
                        false,
                        "",
                    );
                    path_row(
                        ui,
                        "Optional 4. Schicht (.vkage):",
                        &mut self.sig_vkage_key,
                        false,
                        "",
                    );
                    path_row(
                        ui,
                        "Optionales Replay-Log:",
                        &mut self.sig_replay_log,
                        true,
                        "sig_replay.log",
                    );
                    ui.separator();

                    match self.sig_mode {
                        PayloadMode::File => {
                            let in_lbl = if self.sig_attached {
                                "Eingebettetes .ksig-Paket:"
                            } else {
                                "Zu prüfende Originaldatei:"
                            };
                            path_row(ui, in_lbl, &mut self.sig_input_file, false, "");
                            if self.sig_attached {
                                path_row(
                                    ui,
                                    "Optional entpacken nach:",
                                    &mut self.sig_output_file,
                                    true,
                                    "verifiziert.bin",
                                );
                            } else {
                                path_row(
                                    ui,
                                    "Separate Signatur (.sig):",
                                    &mut self.sig_signature_file,
                                    false,
                                    "",
                                );
                            }
                            ui.add_space(6.0);
                            if ui
                                .button(RichText::new("✅ Signatur jetzt prüfen").strong().size(15.0))
                                .clicked()
                            {
                                self.action_verify();
                            }
                        }
                        PayloadMode::Text => {
                            if !self.sig_attached {
                                ui.label(RichText::new("Originaltext:").strong());
                                ui.add(
                                    TextEdit::multiline(&mut self.sig_text_in)
                                        .desired_rows(3)
                                        .desired_width(f32::INFINITY),
                                );
                            }
                            ui.label(RichText::new("KAGE-ARMOR Signatur / Signiertes Paket:").strong());
                            ui.add(
                                TextEdit::multiline(&mut self.sig_armored_sig)
                                    .code_editor()
                                    .desired_rows(5)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(6.0);
                            if ui
                                .button(RichText::new("✅ KAGE-ARMOR Signatur prüfen").strong())
                                .clicked()
                            {
                                self.action_verify();
                            }
                            if self.sig_attached && !self.sig_text_out.is_empty() {
                                ui.add_space(6.0);
                                ui.label(RichText::new("Verifizierter Originaltext:").strong());
                                ui.add(
                                    TextEdit::multiline(&mut self.sig_text_out)
                                        .desired_rows(3)
                                        .desired_width(f32::INFINITY),
                                );
                            }
                        }
                    }

                    if let Some(ref rep) = self.sig_last_report {
                        ui.add_space(10.0);
                        render_sig_badge(ui, rep);
                    }
                }
            }
        });
    }
}

impl eframe::App for KageGuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.handle_dropped_files(ui.ctx());

        egui::CentralPanel::default().show(ui, |ui| {
            // Kopfbereich
            ui.horizontal(|ui| {
                ui.heading(
                    RichText::new("🌌 KAGE v0.4")
                        .size(22.0)
                        .color(Color32::from_rgb(88, 166, 255))
                        .strong(),
                );
                ui.label(
                    RichText::new(
                        "Quantenresistente Verschlüsselung & 3-Schichten-Signatur · ML-KEM-768 · ML-DSA-65 · V-KAGE v2",
                    )
                    .color(Color32::GRAY),
                );
            });
            ui.add_space(6.0);

            // 4-Tab-Leiste
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.tab,
                    ActiveTab::Keys,
                    RichText::new("🔑 Schlüssel & V-KAGE Pad").size(15.0),
                );
                ui.selectable_value(
                    &mut self.tab,
                    ActiveTab::Encrypt,
                    RichText::new("🔒 Verschlüsseln").size(15.0),
                );
                ui.selectable_value(
                    &mut self.tab,
                    ActiveTab::Decrypt,
                    RichText::new("🔓 Entschlüsseln").size(15.0),
                );
                ui.selectable_value(
                    &mut self.tab,
                    ActiveTab::SignVerify,
                    RichText::new("✍️ Signieren & Prüfen").size(15.0),
                );
            });
            ui.separator();

            // Status-Banner (Erfolg / Fehler)
            if let Some(ref banner) = self.status {
                let (bg, border, fg) = if banner.is_error {
                    (
                        Color32::from_rgb(45, 17, 21),
                        Color32::from_rgb(248, 81, 73),
                        Color32::from_rgb(255, 161, 152),
                    )
                } else {
                    (
                        Color32::from_rgb(16, 38, 26),
                        Color32::from_rgb(63, 185, 80),
                        Color32::from_rgb(126, 231, 135),
                    )
                };
                egui::Frame::new()
                    .fill(bg)
                    .stroke(Stroke::new(1.0, border))
                    .corner_radius(6.0)
                    .inner_margin(10.0)
                    .show(ui, |ui| {
                        ui.label(RichText::new(&banner.title).color(fg).strong());
                        ui.label(RichText::new(&banner.details).color(Color32::LIGHT_GRAY));
                    });
                ui.add_space(8.0);
            }

            ScrollArea::vertical().show(ui, |ui| {
                match self.tab {
                    ActiveTab::Keys => self.ui_tab_keys(ui),
                    ActiveTab::Encrypt => self.ui_tab_encrypt(ui),
                    ActiveTab::Decrypt => self.ui_tab_decrypt(ui),
                    ActiveTab::SignVerify => self.ui_tab_sign_verify(ui),
                }
                ui.add_space(12.0);
                ui.label(
                    RichText::new(
                        "💡 Drag & Drop aktiv: Ziehe .pub-, .sec-, .vkage-, .sig- oder beliebige Nutzdateien direkt ins Fenster.",
                    )
                    .small()
                    .color(Color32::DARK_GRAY),
                );
            });
        });
    }
}
