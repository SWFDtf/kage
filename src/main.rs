use std::{fs, io::Write, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use hyperdim_crypt::{decrypt, encrypt, PublicKey, SecretKey};

/// HDX – hybride, quantenresistente Verschlüsselung
/// (ML-KEM-768 über 768-dimensionale Gitter + X25519 + XChaCha20-Poly1305)
#[derive(Parser)]
#[command(name = "hdx", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Neues Schlüsselpaar erzeugen (<name>.pub und <name>.sec)
    Keygen {
        /// Basisname der Schlüsseldateien
        #[arg(short, long, default_value = "hdx")]
        out: PathBuf,
    },
    /// Datei für einen Public Key verschlüsseln
    Encrypt {
        /// Public Key des Empfängers (.pub)
        #[arg(short, long)]
        to: PathBuf,
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Datei mit eigenem Secret Key entschlüsseln
    Decrypt {
        /// Eigener Secret Key (.sec)
        #[arg(short, long)]
        key: PathBuf,
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Fingerabdruck eines Public Keys anzeigen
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

fn run() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().cmd {
        Cmd::Keygen { out } => {
            let sk = SecretKey::generate();
            let pub_path = out.with_extension("pub");
            let sec_path = out.with_extension("sec");
            write_secret(&sec_path, &sk.to_bytes())?;
            fs::write(&pub_path, sk.public().to_bytes())?;
            println!("🔐 Schlüsselpaar erzeugt");
            println!("   Public : {}", pub_path.display());
            println!("   Secret : {} (Rechte 0600)", sec_path.display());
            println!("   Fingerprint: {}", sk.public().fingerprint());
        }
        Cmd::Encrypt { to, input, output } => {
            let pk = PublicKey::from_bytes(&fs::read(to)?)?;
            let pt = fs::read(&input)?;
            fs::write(&output, encrypt(&pk, &pt)?)?;
            println!("✅ verschlüsselt für {} → {}", pk.fingerprint(), output.display());
        }
        Cmd::Decrypt { key, input, output } => {
            let sk = SecretKey::from_bytes(&zeroize::Zeroizing::new(fs::read(key)?))?;
            let ct = fs::read(&input)?;
            let pt = decrypt(&sk, &ct)?;
            fs::write(&output, &pt[..])?;
            println!("✅ entschlüsselt → {}", output.display());
        }
        Cmd::Fingerprint { key } => {
            let pk = PublicKey::from_bytes(&fs::read(key)?)?;
            println!("{}", pk.fingerprint());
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
