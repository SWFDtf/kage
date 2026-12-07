# hyperdim-crypt (`hdx`) 🔐🌌

Hybride, **quantenresistente** Public-Key-Verschlüsselung in Rust.

## Das „Überdimensionale“

Die Post-Quanten-Komponente ist **ML-KEM-768** (NIST FIPS 203, ehemals Kyber).
Ihre Sicherheit beruht auf *Module-LWE*: Ein Angreifer müsste kurze Vektoren in
einem **768-dimensionalen Gitter** finden (3 Module × 256 Koeffizienten). Für
dieses Problem kennt man auch mit Quantencomputern (Shor, Grover) keinen
effizienten Algorithmus.

## Aufbau

| Schicht          | Verfahren                     | Zweck                                |
|------------------|-------------------------------|--------------------------------------|
| Post-Quanten-KEM | ML-KEM-768                    | Schutz gegen Quantencomputer         |
| Klassischer KEM  | X25519 (ephemer)              | Schutz, falls ML-KEM je Schwächen zeigt |
| Kombinierer      | HKDF-SHA512 über beide Secrets + Transkript | Angreifer muss **beide** brechen |
| Daten            | XChaCha20-Poly1305 (AEAD)     | Vertraulichkeit + Manipulationsschutz |

Dateiformat: `HDXMSG01 ‖ eph_x25519 (32) ‖ mlkem_ct (1088) ‖ nonce (24) ‖ ciphertext ‖ tag (16)`
– der gesamte Header ist als AAD authentifiziert. Overhead: 1168 Byte pro Nachricht.

## Benutzung

```bash
cargo build --release
hdx keygen -o alice                                  # alice.pub + alice.sec (0600)
hdx encrypt -t alice.pub -i geheim.txt -o geheim.hdx
hdx decrypt -k alice.sec -i geheim.hdx -o geheim.txt
hdx fingerprint alice.pub
```

Als Bibliothek:

```rust
let sk = hyperdim_crypt::SecretKey::generate();
let c  = hyperdim_crypt::encrypt(sk.public(), b"Hallo")?;
let m  = hyperdim_crypt::decrypt(&sk, &c)?;
```

## Ehrliche Hinweise ⚠️

- Es wird bewusst **keine selbst erfundene Kryptographie** verwendet – nur
  standardisierte Primitive aus RustCrypto/dalek. Neu ist nur die Kombination.
- Die Implementierung ist **nicht auditiert**. Für Produktion: etablierte
  Werkzeuge (z. B. `age` mit PQ-Plugin, OpenSSL 3.5+ mit ML-KEM) bevorzugen.
- Dateien werden komplett im Speicher verarbeitet (kein Streaming für sehr große Dateien).
- Keine Absender-Authentifizierung (wie bei `age`: jeder mit dem Public Key kann verschlüsseln).
- Secret-Key-Dateien sind unverschlüsselt (nur Dateirechte 0600) – keine Passphrase.
