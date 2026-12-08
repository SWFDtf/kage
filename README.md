# KAGE (`kage`) 🔐🌌🖥️📱

[![CI](https://github.com/SWFDtf/kage/actions/workflows/ci.yml/badge.svg)](https://github.com/SWFDtf/kage/actions/workflows/ci.yml)
[![Release](https://github.com/SWFDtf/kage/actions/workflows/release.yml/badge.svg)](https://github.com/SWFDtf/kage/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**KAGE** ist eine plattformübergreifende (**Android, Windows, macOS, Linux**), mehrdimensionale, **quantenresistente** Sicherheits-Suite (**Android-App, natives Desktop-GUI und CLI auf exakt demselben Rust-Kryptokern**).

Alle Schlüssel (`.pub`, `.sec`, `.vkage`), Chiffretexte (`.kage`, `.vk`, `KAGE-ARMOR`) und 3-Schichten-Signaturen (`.sig`, `.ksig`) sind **100 % kompatibel zwischen Android-Smartphone und Desktop (Windows/macOS/Linux)**.

---

## 📦 Downloads & Installation (`v0.5.0`)

Auf der [**Releases-Seite**](https://github.com/SWFDtf/kage/releases) stehen alle vorkompilierten Pakete bereit:

| Plattform | Typ & Architektur | Release-Datei |
|---|---|---|
| **Android (App)** | Signiertes Universal-APK (`de.swfdtf.kage`, `arm64-v8a` + `x86_64`, ab Android 8.0) | **`kage-android-universal.apk`** |
| **Android (Termux CLI)** | Natives ARM64-CLI-Binary (`aarch64-linux-android`) | `kage-android-aarch64.tar.gz` |
| **Windows** | Desktop-GUI + CLI (`kage.exe`, x86_64) | `kage-windows-x86_64.zip` |
| **macOS (Apple Silicon)** | Desktop-GUI + CLI (M1–M4, ARM64) | `kage-macos-aarch64.tar.gz` |
| **macOS (Intel)** | Desktop-GUI + CLI (x86_64) | `kage-macos-x86_64.tar.gz` |
| **Linux (x86_64)** | Desktop-GUI + CLI (Wayland / X11) | `kage-linux-x86_64.tar.gz` |
| **Linux (ARM64)** | Desktop-GUI + CLI (`aarch64`, Wayland / X11) | `kage-linux-aarch64.tar.gz` |

### 📱 Android-App Sicherheitsmerkmale (`de.swfdtf.kage`)
- **Strikt 0 Internet-Rechte:** Im [`AndroidManifest.xml`](android/app/src/main/AndroidManifest.xml) existiert **keine** `INTERNET`-Berechtigung (wird in der CI per `aapt2` erzwungen) – das Android-Betriebssystem blockiert jeden Netzwerkzugriff auf Kernel-Ebene.
- **Privater Schlüssel-Tresor + Biometrie/PIN:** Speichert `.pub`, `.sec` und `.vkage` isoliert im App-Tresor (inkl. Import/Export für Desktop-Schlüssel) und schützt geheime Operationen über Fingerabdruck / Face-Unlock / Geräte-PIN (`BiometricPrompt`).
- **Share-Sheet & Screenshot-Schutz:** Unterstützt *„Teilen mit → KAGE“* aus Signal/WhatsApp/Mail/Dateien heraus sowie schaltbaren `FLAG_SECURE`-Screenshot-Schutz.
- **Offizieller APK-Signatur-Fingerabdruck (SHA-256):**
  `EB:7F:F0:E3:CF:4E:09:96:EC:34:3B:C9:39:52:C5:D9:2B:2F:53:03:17:A8:FA:21:F1:86:86:F2:29:49:BF:65`

### 💻 Desktop-Installation über Cargo

```bash
cargo install --git https://github.com/SWFDtf/kage --force
kage          # Öffnet sofort das native 4-Tab-Desktop-GUI!
kage --help   # Zeigt alle CLI-Befehle
```

---

## 🌌 Kryptographische Architektur

1. **3-Dimensionen-Verschlüsselung mit `P = NP`-Schutzschild (`V-KAGE v2`):**
   - **ML-KEM-768** (NIST FIPS 203, 768D-Modulgitter) + **X25519** + **XChaCha20-Poly1305**
   - **+ V-KAGE v2** ([`src/vkage.rs`](src/vkage.rs)): Eigener bijektiver 1024-Bit-4D-Tesserakt, Cache-Timing-freie 64-KiB-Butterfly-Superkonzentrator-Arena, 4-Streifen-All-Or-Nothing-Kopplung und flaschenhalsfreier One-Time-Pad-Cursor ($I(M; C) = 0$ im Shannon-Regime).
2. **3-Schichten-Post-Quanten-Signatur (`sign` / `verify` + Sign-then-Encrypt):**
   - **Ed25519** (klassisch) + **ML-DSA-65** (NIST FIPS 204 Post-Quanten-Gitter) + **VKAGE-HTSS** ([`src/vksig.rs`](src/vksig.rs): zustandslose `FORS + 6×WOTS+`-Hypertree-Hashsignatur auf dem 4D-Tesserakt) + optionales 4. Carter-Wegman-$M_{127}^2$-Pad-Attest.

---

## 🚀 CLI-Schnellstart

```bash
# Grafische Desktop-Oberfläche starten
kage

# Einheitliches Schlüsselpaar (Verschlüsseln + 3x-Signieren) & P=NP-Pad erzeugen
kage keygen -o alice
kage keygen -o bob
kage vkage-keygen -o shield.vkage --for-file vertrag.pdf --strict-shannon

# Datei 3-fach signieren & prüfen
kage sign -k alice.sec -i vertrag.pdf -o vertrag.pdf.sig
kage verify -p alice.pub -i vertrag.pdf -s vertrag.pdf.sig

# Sign-then-Encrypt (3-fach signiert im Inneren + 3-dimensional verschlüsselt)
kage encrypt -t bob.pub --sign-with alice.sec --vkage shield.vkage -i vertrag.pdf -o vertrag.kage
kage decrypt -k bob.sec --verify-sender alice.pub --vkage shield.vkage -i vertrag.kage -o vertrag_offen.pdf
```

## 📄 Lizenz

Dual-lizenziert unter [MIT](LICENSE-MIT) oder [Apache-2.0](LICENSE-APACHE).
