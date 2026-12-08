# KAGE (`kage`) 🔐🌌🖥️

[![CI](https://github.com/SWFDtf/kage/actions/workflows/ci.yml/badge.svg)](https://github.com/SWFDtf/kage/actions/workflows/ci.yml)
[![Release](https://github.com/SWFDtf/kage/actions/workflows/release.yml/badge.svg)](https://github.com/SWFDtf/kage/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**KAGE** ist eine plattformübergreifende (**Windows, macOS, Linux**), mehrdimensionale, **quantenresistente** Sicherheits-Suite (**natives Desktop-GUI + CLI in einem einzigen Binary**) in reinem, `#![forbid(unsafe_code)]`-gehärtetem Rust.

- **Wird `kage` ohne Argumente gestartet**, öffnet sich automatisch das **native 4-Tab-Desktop-Cockpit** (`egui`/`eframe`) mit Drag & Drop, Live-Shannon-Pad-Füllstandsanzeige, Datei-Modus und Direkt-Text-/Zwischenablage-Modus (`KAGE-ARMOR`).
- **Mit Unterbefehlen (`kage encrypt`, `kage sign`, …)** arbeitet `kage` als schnelles, skriptfähiges Kommandozeilen-Tool.

---

## ✨ Highlights in v0.4.0

1. **Natives 4-Tab-Desktop-GUI (`kage` / `kage gui`):**
   - **Schlüssel & V-KAGE Pad:** Ein-Klick-Erzeugung vereinheitlichter v2-Schlüsselpaare + `.vkage`-Hyperschlüssel inklusive visuellem Echtzeit-Balken für das verbleibende frische Shannon-One-Time-Pad.
   - **Verschlüsseln & Entschlüsseln:** Sowohl für große Dateien (per Drag & Drop oder nativem Datei-Dialog) als auch für direkte Textnachrichten mit `KAGE-ARMOR`-Kopierfunktion in die Zwischenablage.
   - **Signieren & Prüfen:** Visuelle 3/4-Schichten-Signaturampel mit Fingerprint-Zertifikat.
2. **3-Schichten-Post-Quanten-Signatur (`sign` / `verify` + Sign-then-Encrypt):**
   - **Ed25519** (klassische elliptische Kurve)
   - **ML-DSA-65** (NIST FIPS 204 Post-Quanten-Modulgitter, ehemals Dilithium)
   - **VKAGE-HTSS** ([`src/vksig.rs`](src/vksig.rs) – komplett eigene, zustandslose `FORS + 6×WOTS+`-Hypertree-Hashsignatur auf dem 1024-Bit-4D-Tesserakt, frei von Gitter- und Kurvenannahmen)
   - **Optional 4. Schicht (`--vkage`):** Informationstheoretisches Carter-Wegman-$M_{127}^2$-Pad-Attest.
   - Eine Signatur wird nur akzeptiert, wenn **alle** Schichten gleichzeitig gültig sind!
3. **3-Dimensionen-Verschlüsselung mit `P = NP`-Schutzschild (`V-KAGE v2`):**
   - **ML-KEM-768** (NIST FIPS 203, 768D-Gitter) + **X25519** + **XChaCha20-Poly1305** + **V-KAGE v2** ([`src/vkage.rs`](src/vkage.rs): flaschenhalsfreier One-Time-Pad-Cursor mit $I(M; C) = 0$ im Shannon-Regime, Constant-Time-64-KiB-Butterfly-Arena, 4-Streifen-All-Or-Nothing-Kopplung).

---

## 📦 Installation (Windows, macOS & Linux)

### 1. Fertige Binaries (GitHub Releases — inkl. Desktop-GUI & CLI)

Auf der [**Releases-Seite**](https://github.com/SWFDtf/kage/releases) stehen vorkompilierte Pakete bereit:

| Plattform | Architektur | Archiv |
|---|---|---|
| **Windows** | x86_64 (`kage.exe`, Doppelklick startet GUI!) | `kage-windows-x86_64.zip` |
| **macOS** | Apple Silicon (M1–M4, ARM64) | `kage-macos-aarch64.tar.gz` |
| **macOS** | Intel (x86_64) | `kage-macos-x86_64.tar.gz` |
| **Linux** | x86_64 (Wayland / X11 + CLI) | `kage-linux-x86_64.tar.gz` |
| **Linux** | ARM64 (`aarch64`, Wayland / X11 + CLI) | `kage-linux-aarch64.tar.gz` |

### 2. Über Cargo installieren

```bash
cargo install --git https://github.com/SWFDtf/kage
kage          # Öffnet sofort das native Desktop-GUI!
kage --help   # Zeigt alle CLI-Befehle
```

---

## 🚀 CLI-Schnellstart

```bash
# 0) Grafische Oberfläche öffnen
kage

# 1) Einheitliches Schlüsselpaar (Verschlüsseln + 3x-Signieren) & P=NP-Pad erzeugen
kage keygen -o alice
kage keygen -o bob
kage vkage-keygen -o shield.vkage --for-file vertrag.pdf --strict-shannon

# 2) Datei 3-fach signieren & prüfen (separate .sig oder eingebettet --attached)
kage sign -k alice.sec -i vertrag.pdf -o vertrag.pdf.sig
kage verify -p alice.pub -i vertrag.pdf -s vertrag.pdf.sig

# 3) Sign-then-Encrypt (3-fach signiert im Inneren + 3-dimensional verschlüsselt)
kage encrypt -t bob.pub --sign-with alice.sec --vkage shield.vkage -i vertrag.pdf -o vertrag.kage
kage decrypt -k bob.sec --verify-sender alice.pub --vkage shield.vkage -i vertrag.kage -o vertrag_offen.pdf

# 4) Fingerabdruck & V-KAGE-Pad-Füllstand prüfen
kage fingerprint alice.pub
kage fingerprint shield.vkage
```

---

## 🧪 Tests & Fuzzing

```bash
cargo test --release   # 23 Unit- & Kryptanalyse-Tests + 10.000-Iterationen-Mutations-Fuzzer
```

## 📄 Lizenz

Dual-lizenziert unter [MIT](LICENSE-MIT) oder [Apache-2.0](LICENSE-APACHE).
