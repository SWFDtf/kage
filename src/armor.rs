//! # KAGE Text-Armor (RFC-4648-Base64 mit PEM-Rahmen)
//!
//! Ermöglicht in GUI und CLI das direkte Kopieren und Einfügen von Chiffretexten,
//! Signaturen und signierten Nachrichten als reiner ASCII-Textblock.

#![forbid(unsafe_code)]

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmorKind {
    Ciphertext,
    Signature,
    SignedMessage,
}

impl ArmorKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ciphertext => "KAGE CIPHERTEXT",
            Self::Signature => "KAGE SIGNATURE",
            Self::SignedMessage => "KAGE SIGNED MESSAGE",
        }
    }
}

/// Kodiert beliebige Bytes in Base64 (ohne Zeilenumbrüche).
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[inline]
fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Dekodiert Base64 (ignoriert ASCII-Whitespace). Komplett panic-frei.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let filtered: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    if filtered.len() % 4 != 0 {
        return Err("ungültige Base64-Länge");
    }

    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    let num_quads = filtered.len() / 4;
    for (qi, quad) in filtered.chunks_exact(4).enumerate() {
        let is_last = qi + 1 == num_quads;
        let v0 = b64_val(quad[0]).ok_or("ungültiges Base64-Zeichen")?;
        let v1 = b64_val(quad[1]).ok_or("ungültiges Base64-Zeichen")?;

        match (quad[2], quad[3]) {
            (b'=', b'=') if is_last => {
                let triple = (v0 << 18) | (v1 << 12);
                out.push(((triple >> 16) & 0xFF) as u8);
            }
            (c2, b'=') if is_last && c2 != b'=' => {
                let v2 = b64_val(c2).ok_or("ungültiges Base64-Zeichen")?;
                let triple = (v0 << 18) | (v1 << 12) | (v2 << 6);
                out.push(((triple >> 16) & 0xFF) as u8);
                out.push(((triple >> 8) & 0xFF) as u8);
            }
            (c2, c3) if c2 != b'=' && c3 != b'=' => {
                let v2 = b64_val(c2).ok_or("ungültiges Base64-Zeichen")?;
                let v3 = b64_val(c3).ok_or("ungültiges Base64-Zeichen")?;
                let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
                out.push(((triple >> 16) & 0xFF) as u8);
                out.push(((triple >> 8) & 0xFF) as u8);
                out.push((triple & 0xFF) as u8);
            }
            _ => return Err("ungültiges Base64-Padding"),
        }
    }
    Ok(out)
}

/// Verpackt Binärdaten in einen `-----BEGIN KAGE ...-----`-Textblock (64 Zeichen pro Zeile).
pub fn encode_armor(kind: ArmorKind, data: &[u8]) -> String {
    let b64 = base64_encode(data);
    let label = kind.label();
    let mut out = String::with_capacity(b64.len() + 128);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = core::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Entpackt entweder einen `-----BEGIN KAGE ...-----`-Block oder rohes Base64.
pub fn decode_armor(text: &str) -> Result<Vec<u8>, &'static str> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
        let (_, after_header) = rest
            .split_once("-----")
            .ok_or("unvollständiger Armor-Header")?;
        let (body, _) = after_header
            .rsplit_once("-----END ")
            .ok_or("fehlender Armor-Footer")?;
        base64_decode(body)
    } else {
        base64_decode(trimmed)
    }
}

/// Erkennt, ob `raw` wie ein ASCII-Armored-Block beginnt, und dekodiert ihn transparent.
pub fn maybe_decode_armored_bytes(raw: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    let trimmed_start = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &raw[i..])
        .unwrap_or(&[]);
    if trimmed_start.starts_with(b"-----BEGIN KAGE ") {
        let s = core::str::from_utf8(raw).map_err(|_| "ungültiges UTF-8 im Armor-Block")?;
        Ok(Some(decode_armor(s)?))
    } else {
        Ok(None)
    }
}
