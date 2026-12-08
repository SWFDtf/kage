//! Gemeinsame, atomare Datei-, Schlüssel- und Replay-Helfer für CLI und GUI.

#![forbid(unsafe_code)]

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use hyperdim_crypt::{maybe_decode_armored_bytes, ReplayTracker};

/// Schreibt eine neue geheime Schlüsseldatei (`.sec` oder `.vkage`) mit Dateirechten `0600` (unter Unix).
pub fn write_secret_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)
}

/// Überschreibt bzw. aktualisiert eine bestehende `.vkage`- oder `.sec`-Schlüsseldatei atomar
/// über eine temporäre Datei + `sync_all` + `rename` mit Rechten `0600`.
pub fn write_secret_atomic_update(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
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

/// Liest eine Eingabedatei und entpackt transparent ASCII-Armor (`-----BEGIN KAGE ...-----`), falls vorhanden.
pub fn read_binary_or_armored(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let raw = fs::read(path)?;
    if let Some(decoded) = maybe_decode_armored_bytes(&raw)? {
        Ok(decoded)
    } else {
        Ok(raw)
    }
}

pub fn load_replay_tracker(path: &Path) -> std::io::Result<ReplayTracker> {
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

pub fn append_replay_entry(path: &Path, generation: u64, pad_offset: u64) -> std::io::Result<()> {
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

/// Prüft, ob auf dem aktuellen System eine grafische Desktop-Umgebung verfügbar ist
/// (verhindert Abstürze auf Headless-SSH-Linux-Servern und erlaubt sauberen `--help`-Fallback).
pub fn has_graphical_display() -> bool {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        // Auf macOS im reinen SSH ohne WindowServer kann SSH_CONNECTION gesetzt sein, aber
        // lokales Terminal hat immer Zugriff auf Quartz/Aqua.
        true
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
}
