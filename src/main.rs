#![forbid(unsafe_code)]

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Parser, Subcommand};
use hyperdim_crypt::{
    decrypt, decrypt_with_vkage_checked, encrypt, encrypt_with_vkage_stateful, max_inner_hdx_len,
    vkage, vkage_pad_needed_for_hdx, PnpRegime, PublicKey, ReplayTracker, SecretKey, VkageKey,
};
use zeroize::Zeroizing;

/// HDX + V-KAGE v2 – mehrdimensionale, quantenresistente & seitenkanalgehärtete Verschlüsselung
#[derive(Parser)]
#[command(name = "hdx", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Neues hybrides Schlüsselpaar erzeugen (<name>.pub, <name>.sec und optional <name>.vkage)
    Keygen {
        #[arg(short, long, default_value = "hdx")]
        out: PathBuf,
        /// Erzeugt zusätzlich einen privaten .vkage-Hyperschlüssel für die äußere P=NP-Dimension
        #[arg(long)]
        with_vkage: bool,
    },
    /// Zustandsbehafteten, nicht-öffentlichen V-KAGE-v2-Hyperschlüssel (.vkage) erzeugen
    VkageKeygen {
        /// Ausgabedatei für den V-KAGE-Hyperschlüssel (Rechte 0600)
        #[arg(short, long, default_value = "hdx.vkage")]
        out: PathBuf,
        /// Direkte flaschenhalsfreie Pad-Kapazität in Bytes (Standard: 4096 = 32.768 Bit)
        #[arg(short, long, default_value_t = vkage::DEFAULT_PAD_BYTES)]
        pad_bytes: usize,
        /// Passt die Pad-Größe automatisch an eine Zieldatei an (für 100% Shannon I(M;C)=0)
        #[arg(long)]
        for_file: Option<PathBuf>,
        /// Verbietet Verschlüsselung, sobald das frische One-Time-Pad erschöpft ist
        #[arg(long)]
        strict_shannon: bool,
        /// Nullt verbrauchte Pad-Bytes sofort beim Verschlüsseln (Forward Secrecy für Sender-Kopie!)
        #[arg(long)]
        burn_on_encrypt: bool,
    },
    /// Datei für einen Public Key verschlüsseln (optional mit zustandsbehaftetem V-KAGE-Schutzschild obendrauf)
    Encrypt {
        /// Public Key des Empfängers (.pub)
        #[arg(short, long)]
        to: PathBuf,
        /// Optionaler privater V-KAGE-Hyperschlüssel (.vkage) – Offset wird automatisch fortgeschrieben!
        #[arg(long)]
        vkage: Option<PathBuf>,
        /// Nullt das verbrauchte Pad-Slice nach dieser Verschlüsselung physisch in der .vkage-Datei
        #[arg(long)]
        burn_used_pad: bool,
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Datei mit eigenem Secret Key (und optional äußerem V-KAGE-Hyperschlüssel) entschlüsseln
    Decrypt {
        /// Eigener Secret Key (.sec)
        #[arg(short, long)]
        key: PathBuf,
        /// Optionaler äußerer V-KAGE-Hyperschlüssel (.vkage)
        #[arg(long)]
        vkage: Option<PathBuf>,
        /// Optionale Replay-Log-Datei, um doppelte (Generation, Pad-Offset)-Pakete dauerhaft abzulehnen
        #[arg(long)]
        replay_log: Option<PathBuf>,
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Datei ausschließlich mit der eigenständigen V-KAGE-v2-Engine verschlüsseln (mit Offset-Fortschreibung)
    VkageEncrypt {
        /// Privater V-KAGE-Hyperschlüssel (.vkage)
        #[arg(short, long)]
        key: PathBuf,
        /// Nullt das verbrauchte Pad-Slice nach dieser Verschlüsselung physisch in der .vkage-Datei
        #[arg(long)]
        burn_used_pad: bool,
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Reine V-KAGE-Datei entschlüsseln
    VkageDecrypt {
        /// Privater V-KAGE-Hyperschlüssel (.vkage)
        #[arg(short, long)]
        key: PathBuf,
        /// Optionale Replay-Log-Datei gegen Paket-Wiedereinspielung
        #[arg(long)]
        replay_log: Option<PathBuf>,
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Fingerabdruck eines Public Keys oder detaillierten Zustand eines .vkage-Schlüssels anzeigen
    Fingerprint { key: PathBuf },
}

fn write_secret_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)
}

/// Atomare Aktualisierung einer bestehenden `.vkage`-Schlüsseldatei (Temp-Datei + Rename mit 0600),
/// damit `pad_cursor`, `generation` und `burned_up_to` niemals halbgeschrieben zurückbleiben.
fn write_secret_atomic_update(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = PathBuf::from(tmp);
    let _ = fs::remove_file(&tmp_path);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)
}

fn load_replay_tracker(path: &Path) -> std::io::Result<ReplayTracker> {
    let mut tracker = ReplayTracker::new();
    if !path.exists() {
        return Ok(tracker);
    }
    let content = fs::read_to_string(path)?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((g_str, o_str)) = trimmed.split_once(':') {
            if let (Ok(g), Ok(o)) = (g_str.parse::<u64>(), o_str.parse::<u64>()) {
                let _ = tracker.check_and_record(g, o);
            }
        }
    }
    Ok(tracker)
}

fn append_replay_entry(path: &Path, generation: u64, pad_offset: u64) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    writeln!(f, "{generation}:{pad_offset}")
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

fn run() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().cmd {
        Cmd::Keygen { out, with_vkage } => {
            let sk = SecretKey::generate();
            let pub_path = out.with_extension("pub");
            let sec_path = out.with_extension("sec");
            write_secret_new(&sec_path, &sk.to_bytes())?;
            fs::write(&pub_path, sk.public().to_bytes())?;
            println!("🔐 Hybrides Schlüsselpaar erzeugt");
            println!("   Public : {}", pub_path.display());
            println!("   Secret : {} (Rechte 0600)", sec_path.display());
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
                vkage_pad_needed_for_hdx(file_len).max(pad_bytes)
            } else {
                pad_bytes
            };
            let mut vk = VkageKey::generate_with_pad(effective_pad);
            vk.set_strict_shannon(strict_shannon);
            vk.set_burn_on_encrypt(burn_on_encrypt);
            write_secret_new(&out, &vk.to_bytes())?;
            println!("🌌 V-KAGE-v2-Hyperschlüssel erzeugt (Rechte 0600, mit 128-Bit-Selbstprüfsumme)");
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
            vkage: vk_path,
            burn_used_pad,
            input,
            output,
        } => {
            let pk = PublicKey::from_bytes(&fs::read(to)?)?;
            let pt = Zeroizing::new(fs::read(&input)?);
            if let Some(vkp) = vk_path {
                let mut vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(&vkp)?))?;
                if burn_used_pad {
                    vk.set_burn_on_encrypt(true);
                }
                let inner_est = max_inner_hdx_len(pt.len());
                let regime = vk.assess_regime(inner_est);
                let ct = encrypt_with_vkage_stateful(&pk, &mut vk, &pt)?;
                write_secret_atomic_update(&vkp, &vk.to_bytes())?;
                fs::write(&output, ct)?;
                println!(
                    "✅ 3-Dimensionen-Verschlüsselung (V-KAGE v2 außen + HDX + V-KAGE v2 innen) für {} + {} → {}",
                    pk.fingerprint(),
                    vk.key_id(),
                    output.display()
                );
                print_regime(regime, vk.pad_cursor(), vk.pad_capacity(), vk.generation());
            } else {
                let ct = encrypt(&pk, &pt)?;
                fs::write(&output, ct)?;
                println!(
                    "✅ Kaskaden-Verschlüsselung (HDX + innere V-KAGE-v2-Dimension) für {} → {}",
                    pk.fingerprint(),
                    output.display()
                );
            }
        }
        Cmd::Decrypt {
            key,
            vkage: vk_path,
            replay_log,
            input,
            output,
        } => {
            let sk = SecretKey::from_bytes(&Zeroizing::new(fs::read(key)?))?;
            let ct = fs::read(&input)?;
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
        Cmd::VkageEncrypt {
            key,
            burn_used_pad,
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
            fs::write(&output, ct)?;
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
            let ct = fs::read(&input)?;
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
                println!("{}", pk.fingerprint());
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
                    "weder ein gültiger HDX-Public-Key noch ein unbeschädigter V-KAGE-Hyperschlüssel"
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
