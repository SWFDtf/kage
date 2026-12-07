# hyperdim-crypt (`hdx` + `V-KAGE v2`) 🔐🌌

Mehrdimensionale, **quantenresistente** und **seitenkanalgehärtete** Verschlüsselung in Rust –
erweitert um die eigenständig entwickelte, nicht-öffentliche Hyper-Schicht **V-KAGE v2**
(*Verschränkte Kaskadierte All-or-Nothing Gitter-Entropie*) mit zustandsbehaftetem
Two-Time-Pad-Schutz, Constant-Time-Ausführung und mehrstufiger Verteidigung selbst für den
hypothetischen Fall **`P = NP`**.

---

## Die 3-Dimensionen-Architektur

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

---

## Sicherheits- und Produktions-Härtungen in **V-KAGE v2**

1. **Automatische Zustandsfortschreibung & Two-Time-Pad-Schutz:**
   - Jede `.vkage`-Schlüsseldatei (`VKAGEK` v2) speichert `generation`, `pad_cursor`,
     `burned_up_to`, Policy-Flags und eine **128-Bit-Selbstintegritäts-Prüfsumme**.
   - Beim Verschlüsseln reserviert [`encrypt_stateful`](src/vkage.rs) ein frisches, disjunktes
     Pad-Intervall `[pad_offset .. pad_offset + 32 + body_len]` (**32 Byte** exklusiv für die
     One-Time-Tag-Maske + **`body_len` Byte** exklusiv für den Chiffretext) und schreibt den
     neuen Zustand im CLI **atomar** (Temp-Datei + `fsync` + `rename`, Rechte `0600`) zurück.
   - Optionaler `--strict-shannon`-Modus bricht mit `VkageError::PadExhausted` ab, sobald das
     unverbrauchte One-Time-Pad erschöpft ist.
   - Optionaler `--burn-on-encrypt` / `--burn-used-pad`-Modus überschreibt verbrauchte Pad-Bytes
     sofort physisch mit Nullen (**Forward Secrecy** auf der Sender-Kopie).
   - Empfängerseitiger Replay-Schutz über [`ReplayTracker`](src/vkage.rs) bzw. `--replay-log`.

2. **Strikte Subkey-Trennung (Unabhängige 1024-Bit-Wurzeln für Enc & MAC):**
   - Das 256-Byte-Kernmaterial ist physisch halbiert in `enc_root[0..128]` (nur Arena, Keystream,
     AONT) und `mac_root[128..256]` (nur Carter-Wegman-$M_{127}^2$ und Tesserakt-MAC) und wird
     zusätzlich über domänengetrennte KDF-Labels pro `(nonce, generation, pad_offset)` expandiert.

3. **Side-Channel- & Memory-Hygiene (`ZeroizeOnDrop` + `subtle` + Constant-Time-Arena):**
   - `#![forbid(unsafe_code)]` im gesamten Crate.
   - [`VkageKey`](src/vkage.rs) (mit redigiertem `Debug`-Output), Subkey-Strukturen und die
     64-KiB-Arena implementieren `Zeroize` und `ZeroizeOnDrop`.
   - Alle Tag- und Checksummen-Vergleiche laufen in konstanter Zeit über `subtle::ConstantTimeEq`;
     Körper-Normalisierungen nutzen `subtle::ConditionallySelectable` ohne geheime Branches.
   - **Cache-Timing-freie 64-KiB-Hyperarena:** Statt geheimnisabhängiger Array-Indizes führt
     V-KAGE v2 deterministische **9D-Superkonzentrator-Butterfly-Sweeps** über alle 512 Tesserakte
     aus und wählt Pfade ausschließlich über verzweigungsfreie bitweise Register-Multiplexer –
     null Cache-Line-Lecks bei voller `524.288`-Bit-Schaltkreisbreite gegen `NP`-Schaltkreisfaltung.

4. **4-Wege-Parallelisierung & 100 % Panic-Freiheit + Fuzzing:**
   - **4-Way Superscalar ILP** sowohl in der bidirektionalen AONT (4 gekoppelte Duplex-Streifen)
     als auch im Counter-Hyperstream (`4 × 64 = 256` Byte pro Batch).
   - **Null** `.unwrap()` oder `.expect()` im gesamten Produktionscode von [`src/vkage.rs`](src/vkage.rs)
     und [`src/lib.rs`](src/lib.rs); präzises `thiserror`-Enum [`VkageError`](src/vkage.rs) mit
     strikter Magic-, Versions-, Flag-, Ausrichtungs- und Längenpräfix-Prüfung (`checked_add`).
   - Integrierte **kryptanalytische Selbsttests** (differentielles SAC/BIC, lineare Walsh-Bias-Analyse,
     algebraische 6D-Cube-Ableitung, konstruktiver `P = NP`-Äquivokationsbeweis) sowie
     `cargo-fuzz`-Target in [`fuzz/`](fuzz/fuzz_targets/fuzz_vkage_and_hdx.rs) und 10.000-Iterationen-Fuzz-Regression
     in [`tests/fuzz_regression.rs`](tests/fuzz_regression.rs).

---

## Benutzung

```bash
cargo build --release

# 1) Schlüsselpaar + strenger Shannon-V-KAGE-Hyperschlüssel (z. B. 16 KiB Pad)
hdx keygen -o alice
hdx vkage-keygen -o shared.vkage --pad-bytes 16384 --strict-shannon

# 2) Mehrere Nachrichten nacheinander verschlüsseln (Pad-Offset rückt automatisch vor!)
hdx encrypt -t alice.pub --vkage shared.vkage -i msg1.txt -o msg1.hdx
hdx encrypt -t alice.pub --vkage shared.vkage -i msg2.txt -o msg2.hdx
hdx fingerprint shared.vkage

# 3) Entschlüsseln mit Replay-Schutz
hdx decrypt -k alice.sec --vkage shared.vkage --replay-log rx.log -i msg1.hdx -o out1.txt
hdx decrypt -k alice.sec --vkage shared.vkage --replay-log rx.log -i msg2.hdx -o out2.txt

# 4) Reine V-KAGE-Verschlüsselung mit sofortigem Pad-Burning (Forward Secrecy für Sender)
cp shared.vkage sender.vkage
hdx vkage-encrypt -k sender.vkage --burn-used-pad -i geheim.txt -o geheim.vk
hdx vkage-decrypt -k shared.vkage -i geheim.vk -o offen.txt
```

Fuzzing:

```bash
cargo test --release          # inkl. 10.000-Iterationen-Mutations- & Overflow-Fuzzer
cargo fuzz run fuzz_vkage_and_hdx   # kontinuierliches Coverage-Guided Fuzzing (optional, cargo-fuzz)
```
