#![forbid(unsafe_code)]

#[cfg(feature = "desktop-gui")]
mod gui;
mod ops;

use std::{
    fs,
    path::PathBuf,
    process::ExitCode,
};

use clap::{CommandFactory, Parser, Subcommand};
use hyperdim_crypt::{
    decrypt, decrypt_verified, decrypt_with_vkage_checked, encode_armor, encrypt, encrypt_signed,
    encrypt_with_vkage_stateful, max_inner_hdx_len, sign, sign_attached, sign_with_vkage_stateful,
    verify, verify_attached_checked, verify_with_vkage_checked, vkage, vkage_pad_needed_for_hdx,
    ArmorKind, PnpRegime, PublicKey, SecretKey, SignatureReport, VkageKey,
};
use zeroize::Zeroizing;

use crate::ops::{
    append_replay_entry, load_replay_tracker, read_binary_or_armored,
    write_secret_atomic_update, write_secret_new,
};

const LONG_ABOUT: &str = "\
KAGE – Mehrdimensionale, quantenresistente Verschlüsselung & 3-Schichten-Signatur (GUI + CLI).

Wird `kage` ohne Argumente aufgerufen, öffnet sich automatisch das native 4-Tab-Desktop-GUI!

Kryptographische Dimensionen:
  • Verschlüsselung : ML-KEM-768 (FIPS 203) + X25519 + XChaCha20-Poly1305 + V-KAGE v2 (4D-Tesserakt,
                      Constant-Time-64-KiB-Arena, 4-Streifen-AONT & One-Time-Pad gegen P=NP)
  • 3x-Signatur     : ML-DSA-65 (FIPS 204) + Ed25519 + VKAGE-HTSS (zustandslose Tesserakt-Hashsignatur)
                      [+ optionales 4. V-KAGE-Carter-Wegman-Pad-Attest]";

const AFTER_HELP: &str = "\
BEISPIELE (SCHNELLSTART):
  0) Grafische Desktop-Oberfläche (GUI) starten:
     kage
     kage gui

  1) Einheitliches Schlüsselpaar (Verschlüsseln + 3x-Signieren) + P=NP-Hyperschlüssel erzeugen:
     kage keygen -o alice
     kage vkage-keygen -o shield.vkage --for-file geheim.pdf --strict-shannon

  2) Datei 3-fach signieren & prüfen (Detached .sig oder All-in-One --attached):
     kage sign -k alice.sec -i vertrag.pdf -o vertrag.pdf.sig
     kage verify -p alice.pub -i vertrag.pdf -s vertrag.pdf.sig

  3) Sign-then-Encrypt (authentifiziert + verschlüsselt in einem Schritt):
     kage encrypt -t bob.pub --sign-with alice.sec --vkage shield.vkage -i geheim.pdf -o geheim.kage
     kage decrypt -k bob.sec --verify-sender alice.pub --vkage shield.vkage -i geheim.kage -o offen.pdf

  4) Fingerabdruck & V-KAGE-Pad-Füllstand anzeigen:
     kage fingerprint alice.pub
     kage fingerprint shield.vkage";

#[derive(Parser)]
#[command(
    name = "kage",
    version,
    about = "KAGE – Quantenresistente Verschlüsselung & 3-Schichten-Signatur (startet ohne Argumente die GUI)",
    long_about = LONG_ABOUT,
    after_help = AFTER_HELP,
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Öffnet das native 4-Tab-Desktop-GUI (Standard, wenn `kage` ohne Argumente gestartet wird)
    Gui,
    /// Einheitliches Post-Quanten-Schlüsselpaar erzeugen (.pub & .sec für Verschlüsseln UND Signieren)
    Keygen {
        /// Basisname der Schlüsseldateien (z. B. 'alice' -> alice.pub, alice.sec)
        #[arg(short, long, default_value = "kage", value_name = "BASISNAME")]
        out: PathBuf,
        /// Erzeugt zusätzlich sofort einen privaten .vkage-Hyperschlüssel (4096 B Pad)
        #[arg(long)]
        with_vkage: bool,
    },
    /// Zustandsbehafteten, nicht-öffentlichen V-KAGE-v2-Hyperschlüssel (.vkage) erzeugen
    VkageKeygen {
        /// Ausgabepfad für die .vkage-Schlüsseldatei (Rechte 0600)
        #[arg(short, long, default_value = "shield.vkage", value_name = "DATEI")]
        out: PathBuf,
        /// Direkte flaschenhalsfreie Pad-Kapazität in Bytes (Standard: 4096 = 32.768 Bit)
        #[arg(short, long, default_value_t = vkage::DEFAULT_PAD_BYTES, value_name = "BYTES")]
        pad_bytes: usize,
        /// Berechnet die Pad-Größe automatisch passend für eine Zieldatei (100 % Shannon I(M;C)=0)
        #[arg(long, value_name = "ZIELDATEI")]
        for_file: Option<PathBuf>,
        /// Verbietet Verschlüsselung, sobald das unverbrauchte One-Time-Pad erschöpft ist
        #[arg(long)]
        strict_shannon: bool,
        /// Nullt verbrauchte Pad-Bytes automatisch nach jeder Verschlüsselung (Forward Secrecy)
        #[arg(long)]
        burn_on_encrypt: bool,
    },
    /// Datei für einen Public Key verschlüsseln (optional mit Sign-then-Encrypt, --vkage & --armor)
    Encrypt {
        /// Öffentlicher Schlüssel des Empfängers (.pub)
        #[arg(short, long, value_name = "PUBKEY")]
        to: PathBuf,
        /// Optional: Eigener Secret Key (.sec) für Sign-then-Encrypt (3-Schichten-Absendersignatur im Inneren)
        #[arg(long, value_name = "ABSENDER_SECKEY")]
        sign_with: Option<PathBuf>,
        /// Optionaler privater V-KAGE-Hyperschlüssel (.vkage) als äußerste P=NP-Dimension
        #[arg(long, value_name = "VKAGE_KEY")]
        vkage: Option<PathBuf>,
        /// Nullt das verbrauchte Pad-Intervall nach dem Verschlüsseln physisch in der .vkage-Datei
        #[arg(long)]
        burn_used_pad: bool,
        /// Gibt das Ergebnis als kopierbaren ASCII-Textblock (KAGE-ARMOR) statt Binärdatei aus
        #[arg(long)]
        armor: bool,
        /// Zu verschlüsselnde Eingabedatei
        #[arg(short, long, value_name = "EINGABE")]
        input: PathBuf,
        /// Pfad für die verschlüsselte Ausgabedatei
        #[arg(short, long, value_name = "AUSGABE")]
        output: PathBuf,
    },
    /// Datei mit eigenem Secret Key entschlüsseln (erkennt Binär- & KAGE-ARMOR-Dateien automatisch)
    Decrypt {
        /// Geheimer Schlüssel des Empfängers (.sec)
        #[arg(short, long, value_name = "SECKEY")]
        key: PathBuf,
        /// Optional: Erwarteter Absender-Public-Key (.pub) zur zwingenden Sign-then-Encrypt-Prüfung
        #[arg(long, value_name = "ABSENDER_PUBKEY")]
        verify_sender: Option<PathBuf>,
        /// Optionaler äußerer V-KAGE-Hyperschlüssel (.vkage)
        #[arg(long, value_name = "VKAGE_KEY")]
        vkage: Option<PathBuf>,
        /// Optionale Replay-Log-Datei, um wiedereingespielte Pakete dauerhaft abzulehnen
        #[arg(long, value_name = "LOGDATEI")]
        replay_log: Option<PathBuf>,
        /// Verschlüsselte Eingabedatei
        #[arg(short, long, value_name = "EINGABE")]
        input: PathBuf,
        /// Zielpfad für die entschlüsselte Ausgabedatei
        #[arg(short, long, value_name = "AUSGABE")]
        output: PathBuf,
    },
    /// Datei mit 3-Schichten-Quantensignatur signieren (ML-DSA-65 + Ed25519 + VKAGE-HTSS)
    Sign {
        /// Eigener geheimer Schlüssel (.sec)
        #[arg(short, long, value_name = "SECKEY")]
        key: PathBuf,
        /// Optionaler .vkage-Hyperschlüssel für ein zusätzliches 4. Carter-Wegman-Pad-Attest
        #[arg(long, value_name = "VKAGE_KEY")]
        vkage: Option<PathBuf>,
        /// Bettet Originaldatei + Signatur zusammen in ein einziges All-in-One-Paket ein (statt separater .sig)
        #[arg(long)]
        attached: bool,
        /// Speichert die Signatur bzw. das Paket als ASCII-Textblock (KAGE-ARMOR)
        #[arg(long)]
        armor: bool,
        /// Zu signierende Eingabedatei
        #[arg(short, long, value_name = "EINGABE")]
        input: PathBuf,
        /// Ausgabepfad (Standard: `<EINGABE>.sig` bzw. `<EINGABE>.ksig` bei `--attached`)
        #[arg(short, long, value_name = "AUSGABE")]
        output: Option<PathBuf>,
    },
    /// 3-Schichten-Signatur einer Datei (Detached .sig oder --attached Paket) verifizieren
    Verify {
        /// Öffentlicher Schlüssel des Unterzeichners (.pub)
        #[arg(short, long = "pubkey", value_name = "PUBKEY")]
        pubkey: PathBuf,
        /// Separate Signaturdatei (.sig); weglassen bei eingebetteten --attached-Paketen
        #[arg(short, long, value_name = "SIGDATEI")]
        signature: Option<PathBuf>,
        /// Optionaler .vkage-Hyperschlüssel, falls die Signatur ein 4. V-KAGE-Pad-Attest trägt
        #[arg(long, value_name = "VKAGE_KEY")]
        vkage: Option<PathBuf>,
        /// Optionale Replay-Log-Datei für V-KAGE-attestierte Signaturen
        #[arg(long, value_name = "LOGDATEI")]
        replay_log: Option<PathBuf>,
        /// Zu prüfende Datei (oder das eingebettete .ksig-Paket)
        #[arg(short, long, value_name = "EINGABE")]
        input: PathBuf,
        /// Optional: Zielpfad zum Entpacken der verifizierten Originaldatei bei --attached-Paketen
        #[arg(short, long, value_name = "AUSGABE")]
        output: Option<PathBuf>,
    },
    /// Datei ausschließlich mit der eigenständigen V-KAGE-v2-Engine verschlüsseln (ohne Public Key)
    VkageEncrypt {
        #[arg(short, long, value_name = "VKAGE_KEY")]
        key: PathBuf,
        #[arg(long)]
        burn_used_pad: bool,
        #[arg(long)]
        armor: bool,
        #[arg(short, long, value_name = "EINGABE")]
        input: PathBuf,
        #[arg(short, long, value_name = "AUSGABE")]
        output: PathBuf,
    },
    /// Reine V-KAGE-v2-Datei entschlüsseln
    VkageDecrypt {
        #[arg(short, long, value_name = "VKAGE_KEY")]
        key: PathBuf,
        #[arg(long, value_name = "LOGDATEI")]
        replay_log: Option<PathBuf>,
        #[arg(short, long, value_name = "EINGABE")]
        input: PathBuf,
        #[arg(short, long, value_name = "AUSGABE")]
        output: PathBuf,
    },
    /// Fingerabdruck eines Public Keys (.pub) oder Status eines .vkage-Hyperschlüssels anzeigen
    Fingerprint {
        #[arg(value_name = "SCHLÜSSELDATEI")]
        key: PathBuf,
    },
}

fn print_regime(regime: PnpRegime, new_cursor: u64, total_pad: usize, gen: u64) {
    match regime {
        PnpRegime::ShannonPerfect {
            pad_remaining,
            needed_bytes,
        } => {
            println!(
                "   🛡️ P=NP-Regime: SHANNON-PERFEKT (I(M;C) = 0 | benötigt {} B <= frisches Pad {} B)",
                needed_bytes, pad_remaining
            );
        }
        PnpRegime::FineGrainedHardened {
            pad_remaining,
            needed_bytes,
        } => {
            println!(
                "   🛡️ P=NP-Regime: FINE-GRAINED + RATCHET (64-KiB-Arena + AONT | benötigt {} B, Rest-Pad {} B)",
                needed_bytes, pad_remaining
            );
        }
    }
    println!(
        "   🔄 Schlüsselzustand aktualisiert: Generation = {}, Pad-Cursor = {} / {} Byte",
        gen, new_cursor, total_pad
    );
}

fn print_sig_report(rep: &SignatureReport) {
    println!("✅ SIGNATUR GÜLTIG (Unterzeichner: {})", rep.signer_fingerprint);
    println!(
        "   ✓ Ed25519 (Klassisch) | ✓ ML-DSA-65 (NIST FIPS 204 PQ) | ✓ VKAGE-HTSS (4D-Tesserakt){}",
        if rep.vkage_pad_attested {
            " | ✓ V-KAGE Carter-Wegman Pad-Attest"
        } else {
            ""
        }
    );
}

fn write_output_maybe_armored(
    path: &PathBuf,
    bytes: &[u8],
    armor: Option<ArmorKind>,
) -> std::io::Result<()> {
    if let Some(kind) = armor {
        let text = encode_armor(kind, bytes);
        fs::write(path, text.as_bytes())
    } else {
        fs::write(path, bytes)
    }
}

fn launch_gui_or_fallback_help() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "desktop-gui")]
    {
        if !crate::ops::has_graphical_display() {
            let mut cmd = Cli::command();
            cmd.print_help()?;
            println!(
                "\n\nℹ️ Kein grafisches Display erkannt (Headless/SSH) – zeige CLI-Hilfe statt GUI."
            );
            return Ok(());
        }
        return gui::run_gui();
    }
    #[cfg(not(feature = "desktop-gui"))]
    {
        let mut cmd = Cli::command();
        cmd.print_help()?;
        println!("\n\nℹ️ Dieses Binary wurde als reines CLI (ohne Desktop-GUI, z. B. für Android/Termux) gebaut.");
        Ok(())
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let Some(cmd) = cli.cmd else {
        return launch_gui_or_fallback_help();
    };

    match cmd {
        Cmd::Gui => launch_gui_or_fallback_help()?,
        Cmd::Keygen { out, with_vkage } => {
            let sk = SecretKey::generate();
            let pub_path = out.with_extension("pub");
            let sec_path = out.with_extension("sec");
            write_secret_new(&sec_path, &sk.to_bytes())?;
            fs::write(&pub_path, sk.public().to_bytes())?;
            println!("🔐 Einheitliches Schlüsselpaar erzeugt (Verschlüsselung + 3-Schichten-Signatur)");
            println!("   Public : {}", pub_path.display());
            println!("   Secret : {}", sec_path.display());
            println!("   Fingerprint: {}", sk.public().fingerprint());

            if with_vkage {
                let vk_path = out.with_extension("vkage");
                let vk = VkageKey::generate();
                write_secret_new(&vk_path, &vk.to_bytes())?;
                println!(
                    "🌌 V-KAGE-v2-Hyperschlüssel: {} ({} Bit Entropie, Key-ID {})",
                    vk_path.display(),
                    vk.entropy_len() * 8,
                    vk.key_id()
                );
            }
        }
        Cmd::VkageKeygen {
            out,
            pad_bytes,
            for_file,
            strict_shannon,
            burn_on_encrypt,
        } => {
            let effective_pad = if let Some(target) = for_file {
                let file_len = usize::try_from(fs::metadata(&target)?.len())?;
                // Berücksichtigt auch optionales Sign-then-Encrypt-Overhead
                vkage_pad_needed_for_hdx(file_len + hyperdim_crypt::DETACHED_SIG_LEN + 32)
                    .max(pad_bytes)
            } else {
                pad_bytes
            };
            let mut vk = VkageKey::generate_with_pad(effective_pad);
            vk.set_strict_shannon(strict_shannon);
            vk.set_burn_on_encrypt(burn_on_encrypt);
            write_secret_new(&out, &vk.to_bytes())?;
            println!("🌌 V-KAGE-v2-Hyperschlüssel erzeugt (mit 128-Bit-Selbstprüfsumme)");
            println!("   Datei         : {}", out.display());
            println!("   Key-ID        : {}", vk.key_id());
            println!(
                "   Gesamtentropie: {} Byte ({} Bit)",
                vk.entropy_len(),
                vk.entropy_len() * 8
            );
            println!(
                "   Frisches Pad  : {} Byte (strict_shannon={}, burn_on_encrypt={})",
                vk.pad_capacity(),
                vk.is_strict_shannon(),
                vk.is_burn_on_encrypt()
            );
        }
        Cmd::Encrypt {
            to,
            sign_with,
            vkage: vk_path,
            burn_used_pad,
            armor,
            input,
            output,
        } => {
            let pk = PublicKey::from_bytes(&fs::read(to)?)?;
            let pt = Zeroizing::new(fs::read(&input)?);
            let sender_sk = match sign_with {
                Some(p) => Some(SecretKey::from_bytes(&Zeroizing::new(fs::read(p)?))?),
                None => None,
            };
            let armor_kind = armor.then_some(ArmorKind::Ciphertext);

            if let Some(vkp) = vk_path {
                let mut vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(&vkp)?))?;
                if burn_used_pad {
                    vk.set_burn_on_encrypt(true);
                }
                let payload_est = if sender_sk.is_some() {
                    pt.len() + hyperdim_crypt::DETACHED_SIG_LEN + 16
                } else {
                    pt.len()
                };
                let regime = vk.assess_regime(max_inner_hdx_len(payload_est));

                let ct = if let Some(ref s_sk) = sender_sk {
                    encrypt_signed(&pk, s_sk, Some(&mut vk), &pt)?
                } else {
                    encrypt_with_vkage_stateful(&pk, &mut vk, &pt)?
                };
                write_secret_atomic_update(&vkp, &vk.to_bytes())?;
                write_output_maybe_armored(&output, &ct, armor_kind)?;

                println!(
                    "✅ 3-Dimensionen-Verschlüsselung{} für {} + {} → {}",
                    if sender_sk.is_some() { " (inkl. 3x-Sign-then-Encrypt)" } else { "" },
                    pk.fingerprint(),
                    vk.key_id(),
                    output.display()
                );
                print_regime(regime, vk.pad_cursor(), vk.pad_capacity(), vk.generation());
            } else {
                let ct = if let Some(ref s_sk) = sender_sk {
                    encrypt_signed(&pk, s_sk, None, &pt)?
                } else {
                    encrypt(&pk, &pt)?
                };
                write_output_maybe_armored(&output, &ct, armor_kind)?;
                println!(
                    "✅ Kaskaden-Verschlüsselung{} für {} → {}",
                    if sender_sk.is_some() { " (inkl. 3x-Sign-then-Encrypt)" } else { "" },
                    pk.fingerprint(),
                    output.display()
                );
            }
        }
        Cmd::Decrypt {
            key,
            verify_sender,
            vkage: vk_path,
            replay_log,
            input,
            output,
        } => {
            let sk = SecretKey::from_bytes(&Zeroizing::new(fs::read(key)?))?;
            let ct = read_binary_or_armored(&input)?;
            let sender_pk = match verify_sender {
                Some(p) => Some(PublicKey::from_bytes(&fs::read(p)?)?),
                None => None,
            };

            if let Some(ref s_pk) = sender_pk {
                let (pt, rep) = if let Some(vkp) = vk_path {
                    let vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(vkp)?))?;
                    let hdr = vkage::parse_header(&ct)?;
                    if let Some(log_path) = replay_log {
                        let mut tracker = load_replay_tracker(&log_path)?;
                        let res = decrypt_verified(&sk, s_pk, Some(&vk), Some(&mut tracker), &ct)?;
                        append_replay_entry(&log_path, hdr.generation, hdr.pad_offset)?;
                        res
                    } else {
                        decrypt_verified(&sk, s_pk, Some(&vk), None, &ct)?
                    }
                } else {
                    decrypt_verified(&sk, s_pk, None, None, &ct)?
                };
                fs::write(&output, &pt[..])?;
                print_sig_report(&rep);
                println!("✅ entschlüsselt → {}", output.display());
            } else {
                let pt = if let Some(vkp) = vk_path {
                    let vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(vkp)?))?;
                    let hdr = vkage::parse_header(&ct)?;
                    if let Some(log_path) = replay_log {
                        let mut tracker = load_replay_tracker(&log_path)?;
                        let plain = decrypt_with_vkage_checked(&sk, &vk, &ct, Some(&mut tracker))?;
                        append_replay_entry(&log_path, hdr.generation, hdr.pad_offset)?;
                        plain
                    } else {
                        decrypt_with_vkage_checked(&sk, &vk, &ct, None)?
                    }
                } else {
                    decrypt(&sk, &ct)?
                };
                fs::write(&output, &pt[..])?;
                println!("✅ entschlüsselt → {}", output.display());
            }
        }
        Cmd::Sign {
            key,
            vkage: vk_path,
            attached,
            armor,
            input,
            output,
        } => {
            let sk = SecretKey::from_bytes(&Zeroizing::new(fs::read(key)?))?;
            let msg = fs::read(&input)?;
            let out_path = output.unwrap_or_else(|| {
                let mut os = input.as_os_str().to_os_string();
                os.push(if attached { ".ksig" } else { ".sig" });
                PathBuf::from(os)
            });

            let bytes = if attached {
                if let Some(vkp) = vk_path {
                    let mut vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(&vkp)?))?;
                    let pkg = sign_attached(&sk, Some(&mut vk), &msg)?;
                    write_secret_atomic_update(&vkp, &vk.to_bytes())?;
                    pkg
                } else {
                    sign_attached(&sk, None, &msg)?
                }
            } else if let Some(vkp) = vk_path {
                let mut vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(&vkp)?))?;
                let sig = sign_with_vkage_stateful(&sk, &mut vk, &msg)?;
                write_secret_atomic_update(&vkp, &vk.to_bytes())?;
                sig
            } else {
                sign(&sk, &msg)?
            };

            let kind = armor.then_some(if attached {
                ArmorKind::SignedMessage
            } else {
                ArmorKind::Signature
            });
            write_output_maybe_armored(&out_path, &bytes, kind)?;
            println!(
                "✍️ Signiert mit {} (Ed25519 + ML-DSA-65 + VKAGE-HTSS) → {}",
                sk.public().fingerprint(),
                out_path.display()
            );
        }
        Cmd::Verify {
            pubkey,
            signature,
            vkage: vk_path,
            replay_log,
            input,
            output,
        } => {
            let pk = PublicKey::from_bytes(&fs::read(pubkey)?)?;
            let vk_opt = match vk_path {
                Some(p) => Some(VkageKey::from_bytes(&Zeroizing::new(fs::read(p)?))?),
                None => None,
            };

            if let Some(sig_path) = signature {
                let msg = fs::read(&input)?;
                let sig_bytes = read_binary_or_armored(&sig_path)?;
                let rep = if let Some(ref vk) = vk_opt {
                    if let Some(log_path) = replay_log {
                        let mut tracker = load_replay_tracker(&log_path)?;
                        let hdr = vkage::parse_header(&sig_bytes[8..])?;
                        let r = verify_with_vkage_checked(&pk, vk, &msg, &sig_bytes, Some(&mut tracker))?;
                        append_replay_entry(&log_path, hdr.generation, hdr.pad_offset)?;
                        r
                    } else {
                        verify_with_vkage_checked(&pk, vk, &msg, &sig_bytes, None)?
                    }
                } else {
                    verify(&pk, &msg, &sig_bytes)?
                };
                print_sig_report(&rep);
            } else {
                // Eingebettetes --attached-Paket
                let pkg = read_binary_or_armored(&input)?;
                let (orig, rep) = if let Some(log_path) = replay_log {
                    let mut tracker = load_replay_tracker(&log_path)?;
                    verify_attached_checked(&pk, vk_opt.as_ref(), &pkg, Some(&mut tracker))?
                } else {
                    verify_attached_checked(&pk, vk_opt.as_ref(), &pkg, None)?
                };
                print_sig_report(&rep);
                if let Some(out_p) = output {
                    fs::write(&out_p, &orig[..])?;
                    println!("📦 Verifizierte Originaldaten entpackt → {}", out_p.display());
                }
            }
        }
        Cmd::VkageEncrypt {
            key,
            burn_used_pad,
            armor,
            input,
            output,
        } => {
            let mut vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(&key)?))?;
            if burn_used_pad {
                vk.set_burn_on_encrypt(true);
            }
            let pt = Zeroizing::new(fs::read(&input)?);
            let regime = vk.assess_regime(pt.len());
            let ct = vkage::encrypt_stateful(&mut vk, &pt)?;
            write_secret_atomic_update(&key, &vk.to_bytes())?;
            write_output_maybe_armored(&output, &ct, armor.then_some(ArmorKind::Ciphertext))?;
            println!(
                "✅ V-KAGE v2 verschlüsselt ({}) → {}",
                vk.key_id(),
                output.display()
            );
            print_regime(regime, vk.pad_cursor(), vk.pad_capacity(), vk.generation());
        }
        Cmd::VkageDecrypt {
            key,
            replay_log,
            input,
            output,
        } => {
            let vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(key)?))?;
            let ct = read_binary_or_armored(&input)?;
            let hdr = vkage::parse_header(&ct)?;
            let pt = if let Some(log_path) = replay_log {
                let mut tracker = load_replay_tracker(&log_path)?;
                let plain = vkage::decrypt_checked(&vk, &ct, Some(&mut tracker))?;
                append_replay_entry(&log_path, hdr.generation, hdr.pad_offset)?;
                plain
            } else {
                vkage::decrypt(&vk, &ct)?
            };
            fs::write(&output, &pt[..])?;
            println!("✅ V-KAGE v2 entschlüsselt → {}", output.display());
        }
        Cmd::Fingerprint { key } => {
            let raw = Zeroizing::new(fs::read(&key)?);
            if let Ok(pk) = PublicKey::from_bytes(&raw) {
                println!(
                    "{} ({})",
                    pk.fingerprint(),
                    if pk.can_verify() {
                        "v2: Verschlüsselung + 3x-Signatur"
                    } else {
                        "v1: nur Verschlüsselung"
                    }
                );
            } else if let Ok(vk) = VkageKey::from_bytes(&raw) {
                println!(
                    "{} | Gen={} | Pad={}..{}/{} B ({} B frei, burned_up_to={} B) | strict_shannon={} | burn_on_encrypt={}",
                    vk.key_id(),
                    vk.generation(),
                    vk.pad_cursor(),
                    vk.pad_capacity(),
                    vk.pad_capacity(),
                    vk.remaining_pad(),
                    vk.burned_up_to(),
                    vk.is_strict_shannon(),
                    vk.is_burn_on_encrypt()
                );
            } else {
                return Err(
                    "weder ein gültiger Public-Key (.pub) noch ein unbeschädigter V-KAGE-Hyperschlüssel (.vkage)"
                        .into(),
                );
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("❌ Fehler: {e}");
            ExitCode::FAILURE
        }
    }
}
