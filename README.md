# KAGE (`kage`) 🔐🌌

[![CI](https://github.com/SWFDtf/kage/actions/workflows/ci.yml/badge.svg)](https://github.com/SWFDtf/kage/actions/workflows/ci.yml)
[![Release](https://github.com/SWFDtf/kage/actions/workflows/release.yml/badge.svg)](https://github.com/SWFDtf/kage/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**KAGE** ist ein plattformübergreifendes (**Windows, macOS, Linux**), mehrdimensionales, **quantenresistentes** Verschlüsselungs-CLI in reinem, `#![forbid(unsafe_code)]`-gehärtetem Rust.

Es kombiniert standardisierte Post-Quanten-Kryptographie (**ML-KEM-768 / FIPS 203** + **X25519** + **XChaCha20-Poly1305**) mit der komplett eigenständig entwickelten, seitenkanalgehärteten Hyper-Schicht **V-KAGE v2** (*Verschränkte Kaskadierte All-or-Nothing Gitter-Entropie*), die durch flaschenhalsfreie One-Time-Pad-Äquivokation und eine 64-KiB-Superkonzentrator-Arena selbst gegen ein hypothetisches **`P = NP`**-Orakel verteidigt.

---

## 📦 Installation (Windows, macOS & Linux)

### 1. Fertige Binaries (GitHub Releases)

Auf der [**Releases-Seite**](https://github.com/SWFDtf/kage/releases) stehen vorkompilierte, statisch bzw. nativ optimierte Pakete bereit:

| Plattform | Architektur | Archiv |
|---|---|---|
| **Windows** | x86_64 (`kage.exe`) | `kage-windows-x86_64.zip` |
| **macOS** | Apple Silicon (M1–M4, ARM64) | `kage-macos-aarch64.tar.gz` |
| **macOS** | Intel (x86_64) | `kage-macos-x86_64.tar.gz` |
| **Linux** | x86_64 (statisch, `musl`) | `kage-linux-x86_64.tar.gz` |
| **Linux** | ARM64 (`aarch64`) | `kage-linux-aarch64.tar.gz` |

### 2. Über Cargo aus dem Quellcode installieren

```bash
cargo install --git https://github.com/SWFDtf/kage
kage --help
```

---

## 🚀 Schnellstart & `--help`

```bash
# Ausführliche Hilfe & Beispiele anzeigen
kage --help
kage encrypt --help
kage vkage-keygen --help

# 1) Hybrides Post-Quanten-Schlüsselpaar + P=NP-Hyperschlüssel erzeugen
kage keygen -o alice
kage vkage-keygen -o shield.vkage --for-file geheim.pdf --strict-shannon

# 2) Volle 3-Dimensionen-Verschlüsselung (V-KAGE außen + Hybrid-PQ + V-KAGE innen)
kage encrypt -t alice.pub --vkage shield.vkage -i geheim.pdf -o geheim.kage
kage decrypt -k alice.sec --vkage shield.vkage --replay-log rx.log -i geheim.kage -o offen.pdf

# 3) Reine Public-Key-Kaskade (ML-KEM-768 + X25519 + XChaCha20 + inneres V-KAGE)
kage encrypt -t alice.pub -i nachricht.txt -o nachricht.kage
kage decrypt -k alice.sec -i nachricht.kage -o nachricht_offen.txt

# 4) Reine V-KAGE-v2-Verschlüsselung (mit Forward-Secrecy-Pad-Burning auf Senderseite)
cp shield.vkage sender.vkage
kage vkage-encrypt -k sender.vkage --burn-used-pad -i geheim.txt -o geheim.vk
kage vkage-decrypt -k shield.vkage --replay-log rx.log -i geheim.vk -o offen.txt

# 5) Fingerabdruck & verbleibendes Shannon-Pad prüfen
kage fingerprint alice.pub
kage fingerprint shield.vkage
```

---

## 🌌 Die 3-Dimensionen-Architektur

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ Dimension 3 – V-KAGE v2 Sovereign Outer Shield (.vkage, nicht-öffentlich)  │
│   Stateful One-Time-Pad-Cursor + Constant-Time 64-KiB-Arena + 4-Way AONT   │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │ Dimension 2 – Standard-Hybrid-KEM & AEAD                             │  │
│  │   ML-KEM-768 (768D-Modulgitter) + X25519 → XChaCha20-Poly1305        │  │
│  │  ┌────────────────────────────────────────────────────────────────┐  │  │
│  │  │ Dimension 1 – V-KAGE v2 Inner Cascade (getrennte Enc/MAC-KDF)  │  │  │
│  │  │   4D-Tesserakt + 64-KiB-Butterfly-Arena + 4-Streifen-AONT      │  │  │
│  │  └────────────────────────────────────────────────────────────────┘  │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────┘
```

### Zentrale Sicherheitsmerkmale von **V-KAGE v2** ([`src/vkage.rs`](src/vkage.rs))

1. **Flaschenhalsfreie Shannon-Äquivokation gegen `P = NP` (`I(M; C) = 0`) + Zustandsfortschreibung:**
   - Ein `.vkage`-Hyperschlüssel presst sein Pad **nicht** durch einen 256-Bit-Hash. Pro Nachricht reserviert `encrypt_stateful` automatisch ein frisches, disjunktes Pad-Intervall (`32` Byte One-Time-Tag-Maske + `body_len` Byte Chiffretext-Pad) und schreibt `generation` sowie `pad_cursor` atomar in der `.vkage`-Datei fort (**automatischer Two-Time-Pad-Schutz**).
   - Im Shannon-Regime (`--for-file` / `--strict-shannon`) existiert zum selben Chiffretext für **jeden** denkbaren Alternativ-Klartext ein gleichwahrscheinlicher, 100 % gültiger Schlüsselzeuge (konstruktiv bewiesen im Unit-Test `shannon_p_eq_np_equivocation_proof`).
2. **Cache-Timing-freie 64-KiB-Superkonzentrator-Arena (Constant-Time):**
   - Deterministische **9D-Butterfly-Sweeps** über alle 512 Tesserakte (`64 KiB` = $2^{13}$ `u64`-Knoten) mit verzweigungsfreien bitweisen Register-Multiplexern verhindern Cache-Line-Side-Channels und zwingen Boolesche `NP`-Schaltkreise dennoch zur vollen `524.288`-Bit-Breite.
3. **1024-Bit-4D-Tesserakt & Unabhängiger Dual-MAC über $M_{127} = 2^{127} - 1$:**
   - Exakt bijektive 4D-Hyperwürfel-Runde über drei inkompatible Algebren ($\mathbb{Z}_{2^{64}}$, $\mathbb{F}_2^{64}$-Toffoli, ungerade Multiplikation in $\mathbb{Z}_{2^{64}}^\times$) + 4D-Galois-Rotation $t^4 + t + 1$ (geprüft auf SAC/BIC, linearen Walsh-Bias und 6D-Cube-Grad).
   - Physisch getrennte 1024-Bit-Wurzeln für Verschlüsselung vs. Carter-Wegman-Polynom-MAC über Lucas’ Mersenne-Primzahl $2^{127} - 1$, verifiziert in konstanter Zeit via `subtle::ConstantTimeEq`.
4. **Memory-Hygiene & 100 % Panic-Freiheit:**
   - `#![forbid(unsafe_code)]`, `ZeroizeOnDrop` auf allen Schlüssel- und Arena-Strukturen, **null** `.unwrap()`/`.expect()` im Produktionscode und 10.000-Iterationen-Mutations-/Overflow-Fuzzing in `cargo test`.

---

## 🧪 Tests & Fuzzing

```bash
cargo test --release
cargo fuzz run fuzz_vkage_and_hdx   # optional via cargo-fuzz
```

## ⚠️ Kryptographische Einordnung

- Kein reines Public-Key-Verfahren ohne vorab geteilte Entropie kann `P = NP` überleben, da die Relation `Public Key → Secret Key` selbst in `NP` liegt. Der äußere `P = NP`-Modus nutzt daher bewusst einen **nicht-öffentlichen `.vkage`-Hyperschlüssel**.
- Bedingungslose `P = NP`-Immunität ($I(M; C) = 0$) gilt für alle Nachrichten innerhalb des frischen, unverbrauchten Pad-Vorrats (`--strict-shannon`). Darüber hinaus wirken die heuristischen Barrieren (Unizitätsdistanz, 64-KiB-Arena, 4-Streifen-AONT, 4D-Tesserakt) sowie in der Hybrid-Kaskade zusätzlich `ML-KEM-768 + X25519 + XChaCha20-Poly1305`.

## 📄 Lizenz

Dual-lizenziert unter [MIT](LICENSE-MIT) oder [Apache-2.0](LICENSE-APACHE).
