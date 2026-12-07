use std::{fs, io::Write, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use hyperdim_crypt::{
    decrypt, decrypt_with_vkage, encrypt, encrypt_with_vkage, vkage, vkage_pad_needed_for_hdx,
    PnpRegime, PublicKey, SecretKey, VkageKey,
};
use zeroize::Zeroizing;

/// HDX + V-KAGE – mehrdimensionale, quantenresistente Verschlüsselung
/// (V-KAGE 4D-Tesserakt/P=NP-Schutzschild + ML-KEM-768 + X25519 + XChaCha20-Poly1305)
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
        /// Basisname der Schlüsseldateien
        #[arg(short, long, default_value = "hdx")]
        out: PathBuf,
        /// Erzeugt zusätzlich einen privaten .vkage-Hyperschlüssel für die äußere P=NP-Dimension
        #[arg(long)]
        with_vkage: bool,
    },
    /// Eigenständigen, nicht-öffentlichen V-KAGE-Hyperschlüssel (.vkage) erzeugen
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
    },
    /// Datei für einen Public Key verschlüsseln (optional mit äußerem V-KAGE-Schutzschild obendrauf)
    Encrypt {
        /// Public Key des Empfängers (.pub)
        #[arg(short, long)]
        to: PathBuf,
        /// Optionaler privater V-KAGE-Hyperschlüssel (.vkage) als äußerste P=NP-Dimension obendrauf
        #[arg(long)]
        vkage: Option<PathBuf>,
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
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Datei ausschließlich mit der eigenständigen V-KAGE-Engine verschlüsseln (ohne Public Key)
    VkageEncrypt {
        /// Privater V-KAGE-Hyperschlüssel (.vkage)
        #[arg(short, long)]
        key: PathBuf,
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
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Fingerabdruck eines Public Keys oder Metadaten eines .vkage-Schlüssels anzeigen
    Fingerprint { key: PathBuf },
}

fn write_secret(path: &PathBuf, data: &[u8]) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)
}

fn print_regime(regime: PnpRegime) {
    match regime {
        PnpRegime::ShannonPerfect {
            pad_bytes,
            transformed_bytes,
        } => {
            println!(
                "   🛡️ P=NP-Regime: SHANNON-PERFEKT (I(M;C) = 0 bei frischem Key | Pad {} B >= Paket {} B)",
                pad_bytes, transformed_bytes
            );
        }
        PnpRegime::FineGrainedHardened {
            pad_bytes,
            transformed_bytes,
        } => {
            println!(
                "   🛡️ P=NP-Regime: FINE-GRAINED + UNICITY-GEHÄRTET (64-KiB-Arena + AONT | Pad {} B, Paket {} B)",
                pad_bytes, transformed_bytes
            );
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().cmd {
        Cmd::Keygen { out, with_vkage } => {
            let sk = SecretKey::generate();
            let pub_path = out.with_extension("pub");
            let sec_path = out.with_extension("sec");
            write_secret(&sec_path, &sk.to_bytes())?;
            fs::write(&pub_path, sk.public().to_bytes())?;
            println!("🔐 Hybrides Schlüsselpaar erzeugt");
            println!("   Public : {}", pub_path.display());
            println!("   Secret : {} (Rechte 0600)", sec_path.display());
            println!("   Fingerprint: {}", sk.public().fingerprint());

            if with_vkage {
                let vk_path = out.with_extension("vkage");
                let vk = VkageKey::generate();
                write_secret(&vk_path, &vk.to_bytes())?;
                println!(
                    "🌌 V-KAGE-Hyperschlüssel: {} ({} Bit Entropie, Key-ID {})",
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
        } => {
            let effective_pad = if let Some(target) = for_file {
                let file_len = fs::metadata(&target)?.len() as usize;
                vkage_pad_needed_for_hdx(file_len).max(pad_bytes)
            } else {
                pad_bytes
            };
            let vk = VkageKey::generate_with_pad(effective_pad);
            write_secret(&out, &vk.to_bytes())?;
            println!("🌌 V-KAGE-Hyperschlüssel erzeugt (nicht-öffentlich, Rechte 0600)");
            println!("   Datei        : {}", out.display());
            println!("   Key-ID       : {}", vk.key_id());
            println!(
                "   Gesamtentropie: {} Byte ({} Bit)",
                vk.entropy_len(),
                vk.entropy_len() * 8
            );
            println!(
                "   Direktes Pad : {} Byte (flaschenhalsfrei für P=NP-Äquivokation)",
                vk.pad_capacity()
            );
        }
        Cmd::Encrypt {
            to,
            vkage: vk_path,
            input,
            output,
        } => {
            let pk = PublicKey::from_bytes(&fs::read(to)?)?;
            let pt = Zeroizing::new(fs::read(&input)?);
            if let Some(vkp) = vk_path {
                let vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(vkp)?))?;
                let inner_est = hyperdim_crypt::OVERHEAD
                    + 8
                    + vkage::VKAGE_NONCE_LEN
                    + VkageKey::pad_needed_for_len(pt.len())
                    + vkage::VKAGE_TAG_LEN;
                let regime = vk.assess_regime(inner_est);
                let ct = encrypt_with_vkage(&pk, &vk, &pt)?;
                fs::write(&output, ct)?;
                println!(
                    "✅ 3-Dimensionen-Verschlüsselung (V-KAGE außen + HDX + V-KAGE innen) für {} + {} → {}",
                    pk.fingerprint(),
                    vk.key_id(),
                    output.display()
                );
                print_regime(regime);
            } else {
                let ct = encrypt(&pk, &pt)?;
                fs::write(&output, ct)?;
                println!(
                    "✅ Kaskaden-Verschlüsselung (HDX + innere V-KAGE-Dimension) für {} → {}",
                    pk.fingerprint(),
                    output.display()
                );
            }
        }
        Cmd::Decrypt {
            key,
            vkage: vk_path,
            input,
            output,
        } => {
            let sk = SecretKey::from_bytes(&Zeroizing::new(fs::read(key)?))?;
            let ct = fs::read(&input)?;
            let pt = if let Some(vkp) = vk_path {
                let vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(vkp)?))?;
                decrypt_with_vkage(&sk, &vk, &ct)?
            } else {
                decrypt(&sk, &ct)?
            };
            fs::write(&output, &pt[..])?;
            println!("✅ entschlüsselt → {}", output.display());
        }
        Cmd::VkageEncrypt { key, input, output } => {
            let vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(key)?))?;
            let pt = Zeroizing::new(fs::read(&input)?);
            let regime = vk.assess_regime(pt.len());
            let ct = vkage::encrypt(&vk, &pt);
            fs::write(&output, ct)?;
            println!(
                "✅ V-KAGE pur verschlüsselt ({}) → {}",
                vk.key_id(),
                output.display()
            );
            print_regime(regime);
        }
        Cmd::VkageDecrypt { key, input, output } => {
            let vk = VkageKey::from_bytes(&Zeroizing::new(fs::read(key)?))?;
            let ct = fs::read(&input)?;
            let pt = vkage::decrypt(&vk, &ct)?;
            fs::write(&output, &pt[..])?;
            println!("✅ V-KAGE entschlüsselt → {}", output.display());
        }
        Cmd::Fingerprint { key } => {
            let raw = Zeroizing::new(fs::read(&key)?);
            if let Ok(pk) = PublicKey::from_bytes(&raw) {
                println!("{}", pk.fingerprint());
            } else if let Ok(vk) = VkageKey::from_bytes(&raw) {
                println!(
                    "{} ({} Bit Entropie, {} Byte direktes Pad)",
                    vk.key_id(),
                    vk.entropy_len() * 8,
                    vk.pad_capacity()
                );
            } else {
                return Err("weder ein gültiger HDX-Public-Key noch ein V-KAGE-Hyperschlüssel".into());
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
