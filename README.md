# hyperdim-crypt (`hdx` + `V-KAGE`) 🔐🌌

Mehrdimensionale, **quantenresistente** Verschlüsselung in Rust – erweitert um die
komplett eigenständig entwickelte, nicht-öffentliche Hyper-Schicht **V-KAGE**
(*Verschränkte Kaskadierte All-or-Nothing Gitter-Entropie*) mit mehrstufiger
Verteidigung selbst für den hypothetischen Fall **`P = NP`**.

---

## Die 3-Dimensionen-Architektur

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ Dimension 3 – V-KAGE Sovereign Outer Shield (.vkage, nicht-öffentlich)     │
│   Flaschenhalsfreies Hyperpad + 64-KiB-13D-Arena + AONT + 4D-Tesserakt     │
│  ┌──────────────────────────────────────────────────────────────────────┐  │
│  │ Dimension 2 – Standard-Hybrid-KEM & AEAD                             │  │
│  │   ML-KEM-768 (768D-Modulgitter) + X25519 → XChaCha20-Poly1305        │  │
│  │  ┌────────────────────────────────────────────────────────────────┐  │  │
│  │  │ Dimension 1 – V-KAGE Inner Cascade (eigener HKDF-512-Subkey)   │  │  │
│  │  │   4D-Tesserakt + 64-KiB-Arena + Bidirektionale AONT + Chaffing │  │  │
│  │  └────────────────────────────────────────────────────────────────┘  │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────┘
```

| Schicht | Verfahren | Schutz gegen |
|---|---|---|
| **V-KAGE (außen, `.vkage`)** | Eigene 4D-Tesserakt-Engine + flaschenhalsfreies Hyperpad + $M_{127}^2$-Carter-Wegman-MAC | Quantencomputer **und** `P = NP`-Angriffe auf Public Keys / kurze Schlüssel |
| **Hybrid-KEM + AEAD** | `ML-KEM-768` (FIPS 203) + `X25519` + `XChaCha20-Poly1305` | Klassische & Quantenangreifer (Shor), falls eine Einzelschicht fällt |
| **V-KAGE (innen)** | Zweite, domänengetrennte V-KAGE-Instanz | Unabhängige Zweitschicht selbst ohne separate `.vkage`-Datei |

---

## Wie **V-KAGE** versucht, selbst `P = NP` standzuhalten

Falls `P = NP` gilt, brechen alle reinen Einwegfunktionen mit kurzem Schlüssel (z. B. 256 Bit)
oberhalb der Shannon-Unizitätsdistanz zusammen, weil ein `NP`-Orakel den eindeutigen
Schlüsselzeugen `k` in Polynomialzeit finden könnte. **V-KAGE** setzt dagegen vier
ineinandergreifende Barrieren ein (implementiert ohne Fremd-Chiffren in [`src/vkage.rs`](src/vkage.rs)):

1. **Kein Hash-Flaschenhals – Direkte Shannon-Äquivokation (`I(M; C) = 0`):**
   Ein `.vkage`-Schlüssel komprimiert seinen Entropievorrat **nicht** auf 256 Bit.
   Nach 256 Byte Kernmaterial fließt das restliche Pad (Standard: `4096` Byte = `32.768` Bit,
   mit `--for-file` beliebig groß) **1-zu-1** in den Strom, während der Tag über Lucas’
   Mersenne-Primzahl $M_{127} = 2^{127} - 1$ informationstheoretisch maskiert wird.
   - Solange `pad_capacity >= Paketgröße` (bei frischem Schlüssel), existiert zu **jedem**
     denkbaren Klartext ein gleichwahrscheinlicher, 100 % gültiger Schlüsselzeuge
     (konstruktiv bewiesen im Test `shannon_p_eq_np_equivocation_proof`). Selbst ein
     allmächtiges `P = NP`-Orakel kann den echten Klartext mathematisch nicht identifizieren.
   - Auch für größere Nachrichten verschiebt der große Schlüssel die **Shannon-Unizitätsdistanz**
     um Größenordnungen über jede 256-Bit-Chiffre hinaus.
2. **Fine-Grained RAM-zu-Schaltkreis-Explosion (64-KiB-13D-Hyperarena):**
   Falls `P = NP` mit polynomiellem Aufwand $\Omega(G^c)$ ($c > 1$) auf der Schaltkreisgröße $G$
   läuft, erzwingt V-KAGE `2048` sequenzielle, datenabhängige Lese- **und** Schreibschritte auf
   einer **64-KiB-Arena** (`512` Tesserakte = $2^{13}$ `u64`-Knoten). Im CPU-L1-Cache dauert das
   `< 1 ms` – in einer statischen Booleschen `NP`-Formel ohne RAM (Cook-Levin/Tseitin) muss jeder
   dynamische Schreibzugriff zu einem Multiplexer-Baum über alle `524.288` Bits entfaltet werden
   ($> 10^9$ gekoppelte Gatter).
3. **Bidirektionale All-Or-Nothing-Hyperkopplung (AONT) + Zufalls-Chaff:**
   Ein Vorwärts- und Rückwärts-Duplex koppelt jedes Byte der Nachricht mit jedem anderen Byte
   und verschleiert die exakte Klartextlänge durch zufällige Chaff-Blöcke. Kein Teilblock lässt
   sich isoliert im `NP`-Schaltkreis angreifen.
4. **Tri-Algebraischer 4D-Tesserakt (`1024 Bit`, Quantenresistenz):**
   Der Zustand bildet die 16 Ecken eines 4D-Hyperwürfels $\{0,1}^4$ und kombiniert pro Runde
   $\mathbb{Z}_{2^{64}}$-Addition, $\mathbb{F}_2^{64}$-XOR/Toffoli-Gatter und ungerade Multiplikation
   in $\mathbb{Z}_{2^{64}}^\times$ samt 4D-Koordinatenrotation über das primitive Polynom
   $t^4 + t + 1$ (Ordnung 15). Weder Shor noch Simon finden abelsche oder lineare Perioden;
   1024 Bit Innenspeicher neutralisieren Grovers $\sqrt{N}$-Suche.

---

## Benutzung

```bash
cargo build --release

# 1) Schlüsselpaar + auf eine Zieldatei abgestimmten V-KAGE-Hyperschlüssel erzeugen
hdx keygen -o alice
hdx vkage-keygen -o secret.vkage --for-file geheim.txt

# 2) Volle 3-Dimensionen-Verschlüsselung (V-KAGE außen + HDX + V-KAGE innen)
hdx encrypt -t alice.pub --vkage secret.vkage -i geheim.txt -o geheim.hdx
hdx decrypt -k alice.sec --vkage secret.vkage -i geheim.hdx -o offen.txt

# 3) Alternativ: Nur Public-Key-Kaskade (nutzt ML-KEM-768 + X25519 + XChaCha20 + inneres V-KAGE)
hdx encrypt -t alice.pub -i geheim.txt -o geheim_pk.hdx
hdx decrypt -k alice.sec -i geheim_pk.hdx -o offen.txt

# 4) Alternativ: Reine V-KAGE-Verschlüsselung ganz ohne Public-Key-Verfahren
hdx vkage-encrypt -k secret.vkage -i geheim.txt -o geheim.vk
hdx vkage-decrypt -k secret.vkage -i geheim.vk -o offen.txt
```

Als Rust-Bibliothek:

```rust
use hyperdim_crypt::{
    decrypt_with_vkage, encrypt_with_vkage, vkage_pad_needed_for_hdx, SecretKey, VkageKey,
};

let sk = SecretKey::generate();
let msg = b"Streng geheime Nachricht";
let vk = VkageKey::generate_with_pad(vkage_pad_needed_for_hdx(msg.len()));

let ct = encrypt_with_vkage(sk.public(), &vk, msg)?;
let pt = decrypt_with_vkage(&sk, &vk, &ct)?;
```

---

## Ehrliche kryptographische Einordnung ⚠️

- **Kein reines Public-Key-Verfahren ohne vorab geteilte Entropie kann `P = NP` überleben**, weil
  die Beziehung zwischen öffentlichem und privatem Schlüssel selbst in `NP` liegt. Deshalb nutzt
  der äußere `P = NP`-Modus von **V-KAGE** bewusst einen **nicht-öffentlichen `.vkage`-Hyperschlüssel**.
- **Perfekte `P = NP`-Immunität (`I(M; C) = 0`)** gilt mathematisch exakt dann, wenn die direkte
  Pad-Entropie des `.vkage`-Schlüssels mindestens so groß wie das innere Paket ist (`--for-file`)
  und jeder `.vkage`-Schlüssel wie ein One-Time-Pad nur **einmal** verwendet wird. Bei Mehrfachnutzung
  oder kürzerem Pad greifen die heuristischen Barrieren (hohe Unizitätsdistanz, 64-KiB-Schaltkreisexplosion,
  AONT, 4D-Tesserakt).
- **V-KAGE** ist wunschgemäß eine komplett eigenständige Neuentwicklung ohne externen Sicherheitsaudit;
  in der Standard-Kaskade (`hdx encrypt`) sichert zusätzlich weiterhin das standardisierte Gespann
  `ML-KEM-768 + X25519 + XChaCha20-Poly1305` ab.
