#![forbid(unsafe_code)]

use lazy_static::lazy_static;
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

const MAX_CDR_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_IMAGE_DIM: u32 = 8192;
const MAX_IMAGE_PIXELS: u64 = 16_000_000;
const MAX_VAULT_HANDLES: usize = 4096;
const MAX_VAULT_SECRET_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Minimal Zero-Dependency Pure-Rust SHA-256 & IEEE 802.3 CRC32
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_bytes(parts: &[&[u8]]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut block = Zeroizing::new([0u8; 64]);
    let mut block_len = 0usize;
    let mut total_bits = 0u64;

    let compress = |st: &mut [u32; 8], blk: &[u8; 64]| {
        let mut w = Zeroizing::new([0u32; 64]);
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([blk[j], blk[j + 1], blk[j + 2], blk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
        st[4] = st[4].wrapping_add(e);
        st[5] = st[5].wrapping_add(f);
        st[6] = st[6].wrapping_add(g);
        st[7] = st[7].wrapping_add(h);
    };

    for part in parts {
        total_bits = total_bits.saturating_add((part.len() as u64) * 8);
        let mut idx = 0usize;
        while idx < part.len() {
            let take = (64 - block_len).min(part.len() - idx);
            block[block_len..block_len + take].copy_from_slice(&part[idx..idx + take]);
            block_len += take;
            idx += take;
            if block_len == 64 {
                compress(&mut state, &block);
                block.zeroize();
                block_len = 0;
            }
        }
    }

    block[block_len] = 0x80;
    block_len += 1;
    if block_len > 56 {
        compress(&mut state, &block);
        block.zeroize();
    }
    block[56..64].copy_from_slice(&total_bits.to_be_bytes());
    compress(&mut state, &block);
    block.zeroize();

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    state.zeroize();
    out
}

fn crc32_ieee(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), String> {
    if width == 0 || height == 0 {
        return Err("CDR rejected image with zero dimension".to_string());
    }
    if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err(format!(
            "CDR rejected oversized image dimensions: {width}x{height}"
        ));
    }
    let pixels = (width as u64) * (height as u64);
    if pixels > MAX_IMAGE_PIXELS {
        return Err(format!(
            "CDR rejected image exceeding pixel cap ({pixels} > {MAX_IMAGE_PIXELS})"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-Rust Deterministic Image CDR (PNG / JPEG / WebP)
// ---------------------------------------------------------------------------

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

fn cdr_sanitize_png(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() < 8 + 12 + 13 {
        return Err("CDR rejected truncated PNG".to_string());
    }
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&PNG_MAGIC);

    let mut pos = 8usize;
    let mut saw_ihdr = false;
    let mut saw_idat = false;
    let mut saw_iend = false;

    while pos < raw.len() {
        if raw.len() - pos < 12 {
            return Err("CDR rejected truncated PNG chunk header".to_string());
        }
        let len = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
        let ctype: [u8; 4] = [raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]];
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| "CDR rejected PNG length overflow".to_string())?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or_else(|| "CDR rejected PNG CRC overflow".to_string())?;
        if crc_end > raw.len() {
            return Err("CDR rejected PNG chunk extending past EOF".to_string());
        }
        let data = &raw[data_start..data_end];
        let stored_crc = u32::from_be_bytes([
            raw[data_end],
            raw[data_end + 1],
            raw[data_end + 2],
            raw[data_end + 3],
        ]);
        let computed_crc = crc32_ieee(&ctype, data);
        if stored_crc != computed_crc {
            return Err("CDR rejected PNG chunk with invalid CRC32".to_string());
        }

        if !saw_ihdr {
            if &ctype != b"IHDR" || len != 13 {
                return Err("CDR rejected PNG missing leading IHDR".to_string());
            }
            let width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            let height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
            validate_dimensions(width, height)?;
            saw_ihdr = true;
        } else if &ctype == b"IHDR" {
            return Err("CDR rejected PNG duplicate IHDR".to_string());
        }

        if &ctype == b"acTL" || &ctype == b"fcTL" || &ctype == b"fdAT" {
            return Err("CDR rejected animated APNG payload".to_string());
        }

        let keep = matches!(&ctype, b"IHDR" | b"PLTE" | b"IDAT" | b"tRNS" | b"IEND");
        if &ctype == b"IDAT" {
            if data.is_empty() {
                return Err("CDR rejected empty IDAT chunk".to_string());
            }
            saw_idat = true;
        }

        if keep {
            out.extend_from_slice(&(len as u32).to_be_bytes());
            out.extend_from_slice(&ctype);
            out.extend_from_slice(data);
            out.extend_from_slice(&computed_crc.to_be_bytes());
        }

        pos = crc_end;
        if &ctype == b"IEND" {
            if len != 0 {
                return Err("CDR rejected non-empty IEND chunk".to_string());
            }
            saw_iend = true;
            break;
        }
    }

    if !saw_ihdr || !saw_idat || !saw_iend {
        return Err("CDR rejected incomplete PNG structure".to_string());
    }
    if pos != raw.len() {
        return Err("CDR rejected PNG with trailing polyglot bytes".to_string());
    }
    Ok(out)
}

fn is_jpeg_sof_marker(marker: u8) -> bool {
    matches!(
        marker,
        0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF
    )
}

fn cdr_sanitize_jpeg(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
        return Err("CDR rejected invalid JPEG SOI".to_string());
    }
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&[0xFF, 0xD8]);

    let mut pos = 2usize;
    let mut saw_sof = false;
    let mut saw_sos = false;
    let mut saw_eoi = false;

    while pos < raw.len() {
        while pos < raw.len() && raw[pos] == 0xFF {
            pos += 1;
        }
        if pos >= raw.len() {
            return Err("CDR rejected truncated JPEG marker".to_string());
        }
        let marker = raw[pos];
        pos += 1;

        if marker == 0x00 {
            return Err("CDR rejected unexpected byte stuffing outside SOS".to_string());
        }
        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            saw_eoi = true;
            break;
        }
        if marker == 0xD8 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            // Standalone restart/TEM markers only allowed as needed
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }

        if raw.len() - pos < 2 {
            return Err("CDR rejected truncated JPEG segment length".to_string());
        }
        let seg_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > raw.len() {
            return Err("CDR rejected out-of-bounds JPEG segment".to_string());
        }
        let payload = &raw[pos + 2..pos + seg_len];
        pos += seg_len;

        if is_jpeg_sof_marker(marker) {
            if payload.len() < 5 {
                return Err("CDR rejected truncated JPEG SOF".to_string());
            }
            let height = u16::from_be_bytes([payload[1], payload[2]]) as u32;
            let width = u16::from_be_bytes([payload[3], payload[4]]) as u32;
            validate_dimensions(width, height)?;
            saw_sof = true;
        }

        if marker == 0xDA {
            if !saw_sof {
                return Err("CDR rejected JPEG SOS before SOF".to_string());
            }
            saw_sos = true;
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&(seg_len as u16).to_be_bytes());
            out.extend_from_slice(payload);

            // Scan entropy-coded bytes until the next real JPEG marker (not FF 00, not RSTn FF D0..D7)
            let scan_start = pos;
            loop {
                if pos >= raw.len() {
                    return Err("CDR rejected JPEG SOS stream missing EOI".to_string());
                }
                if raw[pos] == 0xFF {
                    let mut ff_end = pos + 1;
                    while ff_end < raw.len() && raw[ff_end] == 0xFF {
                        ff_end += 1;
                    }
                    if ff_end >= raw.len() {
                        return Err("CDR rejected JPEG truncated marker in entropy stream".to_string());
                    }
                    let next_marker = raw[ff_end];
                    if next_marker == 0x00 || (0xD0..=0xD7).contains(&next_marker) {
                        pos = ff_end + 1;
                        continue;
                    }
                    // Found terminating marker for this scan: rewind pos to the FF before marker
                    out.extend_from_slice(&raw[scan_start..pos]);
                    pos = ff_end - 1;
                    break;
                }
                pos += 1;
            }
            continue;
        }

        // Strip APP1..APP15 (0xE1..=0xEF: EXIF, XMP, IPTC, ICC, Adobe) and COM (0xFE).
        // Keep only JFIF APP0 (0xE0) if it carries valid "JFIF\0", DQT (DB), DHT (C4), DRI (DD), DNL (DC), SOF*.
        let keep = if marker == 0xE0 {
            payload.len() >= 5 && &payload[..5] == b"JFIF\0"
        } else if (0xE1..=0xEF).contains(&marker) || marker == 0xFE {
            false
        } else {
            matches!(marker, 0xC4 | 0xCC | 0xDB | 0xDC | 0xDD) || is_jpeg_sof_marker(marker)
        };

        if keep {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&(seg_len as u16).to_be_bytes());
            out.extend_from_slice(payload);
        }
    }

    if !saw_sof || !saw_sos || !saw_eoi {
        return Err("CDR rejected incomplete JPEG structure".to_string());
    }
    if pos != raw.len() {
        return Err("CDR rejected JPEG with trailing polyglot bytes".to_string());
    }
    Ok(out)
}

fn cdr_sanitize_webp(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() < 20 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WEBP" {
        return Err("CDR rejected invalid WebP header".to_string());
    }
    let declared_size = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    if declared_size.checked_add(8) != Some(raw.len()) {
        return Err("CDR rejected WebP RIFF size mismatch / polyglot payload".to_string());
    }

    let mut clean_chunks = Vec::with_capacity(raw.len());
    let mut pos = 12usize;
    let mut saw_image_bitstream = false;
    let mut has_alpha = false;
    let mut vp8x_idx: Option<usize> = None;

    while pos < raw.len() {
        if raw.len() - pos < 8 {
            return Err("CDR rejected truncated WebP chunk".to_string());
        }
        let fourcc: [u8; 4] = [raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]];
        let chunk_size =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start
            .checked_add(chunk_size)
            .ok_or_else(|| "CDR rejected WebP chunk overflow".to_string())?;
        let padded_end = payload_end + (chunk_size & 1);
        if padded_end > raw.len() {
            return Err("CDR rejected WebP chunk extending past EOF".to_string());
        }
        let payload = &raw[payload_start..payload_end];

        if &fourcc == b"ANIM" || &fourcc == b"ANMF" {
            return Err("CDR rejected animated WebP payload".to_string());
        }

        if &fourcc == b"VP8X" {
            if payload.len() < 10 {
                return Err("CDR rejected truncated WebP VP8X".to_string());
            }
            if (payload[0] & 0x02) != 0 {
                return Err("CDR rejected animated WebP VP8X flag".to_string());
            }
            let width =
                1 + (payload[4] as u32 | ((payload[5] as u32) << 8) | ((payload[6] as u32) << 16));
            let height =
                1 + (payload[7] as u32 | ((payload[8] as u32) << 8) | ((payload[9] as u32) << 16));
            validate_dimensions(width, height)?;
            has_alpha = has_alpha || ((payload[0] & 0x10) != 0);

            vp8x_idx = Some(clean_chunks.len());
            clean_chunks.extend_from_slice(&fourcc);
            clean_chunks.extend_from_slice(&(chunk_size as u32).to_le_bytes());
            let mut sanitized_vp8x = payload.to_vec();
            // Keep ONLY alpha bit (0x10); zero out ICCP(0x20), EXIF(0x08), XMP(0x04), ANIM(0x02)
            sanitized_vp8x[0] &= 0x10;
            clean_chunks.extend_from_slice(&sanitized_vp8x);
            if (chunk_size & 1) == 1 {
                clean_chunks.push(0);
            }
        } else if &fourcc == b"VP8 " {
            if payload.len() < 10 {
                return Err("CDR rejected truncated WebP VP8 bitstream".to_string());
            }
            if payload[3] != 0x9D || payload[4] != 0x01 || payload[5] != 0x2A {
                return Err("CDR rejected non-keyframe WebP VP8 header".to_string());
            }
            let width = (u16::from_le_bytes([payload[6], payload[7]]) & 0x3FFF) as u32;
            let height = (u16::from_le_bytes([payload[8], payload[9]]) & 0x3FFF) as u32;
            validate_dimensions(width, height)?;
            saw_image_bitstream = true;

            clean_chunks.extend_from_slice(&fourcc);
            clean_chunks.extend_from_slice(&(chunk_size as u32).to_le_bytes());
            clean_chunks.extend_from_slice(payload);
            if (chunk_size & 1) == 1 {
                clean_chunks.push(0);
            }
        } else if &fourcc == b"VP8L" {
            if payload.len() < 5 || payload[0] != 0x2F {
                return Err("CDR rejected invalid WebP VP8L header".to_string());
            }
            let bits = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
            let width = (bits & 0x3FFF) + 1;
            let height = ((bits >> 14) & 0x3FFF) + 1;
            validate_dimensions(width, height)?;
            saw_image_bitstream = true;

            clean_chunks.extend_from_slice(&fourcc);
            clean_chunks.extend_from_slice(&(chunk_size as u32).to_le_bytes());
            clean_chunks.extend_from_slice(payload);
            if (chunk_size & 1) == 1 {
                clean_chunks.push(0);
            }
        } else if &fourcc == b"ALPH" {
            has_alpha = true;
            clean_chunks.extend_from_slice(&fourcc);
            clean_chunks.extend_from_slice(&(chunk_size as u32).to_le_bytes());
            clean_chunks.extend_from_slice(payload);
            if (chunk_size & 1) == 1 {
                clean_chunks.push(0);
            }
        }
        // All other chunks (EXIF, XMP , ICCP, unknown) are stripped!

        pos = padded_end;
    }

    if !saw_image_bitstream {
        return Err("CDR rejected WebP without VP8/VP8L bitstream".to_string());
    }

    // If VP8X existed solely for EXIF/XMP/ICCP without alpha, drop VP8X too so simple VP8/VP8L remains valid
    let final_chunks = if let Some(idx) = vp8x_idx {
        if !has_alpha {
            let chunk_total = 8 + u32::from_le_bytes([
                clean_chunks[idx + 4],
                clean_chunks[idx + 5],
                clean_chunks[idx + 6],
                clean_chunks[idx + 7],
            ]) as usize;
            let padded = chunk_total + (chunk_total & 1);
            let mut trimmed = Vec::with_capacity(clean_chunks.len() - padded);
            trimmed.extend_from_slice(&clean_chunks[..idx]);
            trimmed.extend_from_slice(&clean_chunks[idx + padded..]);
            trimmed
        } else {
            clean_chunks
        }
    } else {
        clean_chunks
    };

    let mut out = Vec::with_capacity(12 + final_chunks.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((4 + final_chunks.len()) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&final_chunks);
    Ok(out)
}

#[flutter_rust_bridge::frb(sync)]
pub fn cdr_sanitize_image_bytes(raw: Vec<u8>) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Err("CDR rejected empty payload".to_string());
    }
    if raw.len() > MAX_CDR_INPUT_BYTES {
        return Err(format!(
            "CDR rejected payload exceeding {MAX_CDR_INPUT_BYTES} bytes"
        ));
    }
    if raw.starts_with(&PNG_MAGIC) {
        return cdr_sanitize_png(&raw);
    }
    if raw.len() >= 4 && raw[0] == 0xFF && raw[1] == 0xD8 {
        return cdr_sanitize_jpeg(&raw);
    }
    if raw.len() >= 12 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        return cdr_sanitize_webp(&raw);
    }
    Err("CDR rejected unsupported or disguised image container".to_string())
}

// ---------------------------------------------------------------------------
// Opaque KeyHandle(u64) Sovereign Vault
// ---------------------------------------------------------------------------

struct KeyVaultState {
    next_id: u64,
    entries: HashMap<u64, Zeroizing<Vec<u8>>>,
}

impl KeyVaultState {
    fn new() -> Self {
        Self {
            next_id: 1,
            entries: HashMap::new(),
        }
    }
}

lazy_static! {
    static ref SOVEREIGN_KEY_VAULT: Mutex<KeyVaultState> = Mutex::new(KeyVaultState::new());
}

#[flutter_rust_bridge::frb(sync)]
pub fn vault_import_secret(secret: Vec<u8>) -> Result<u64, String> {
    let mut secret_guard = Zeroizing::new(secret);
    if secret_guard.is_empty() {
        return Err("Vault rejected empty secret".to_string());
    }
    if secret_guard.len() > MAX_VAULT_SECRET_BYTES {
        return Err("Vault rejected oversized secret".to_string());
    }
    let mut state = SOVEREIGN_KEY_VAULT
        .lock()
        .map_err(|_| "Vault mutex poisoned".to_string())?;
    if state.entries.len() >= MAX_VAULT_HANDLES {
        return Err("Vault capacity exhausted".to_string());
    }
    let mut handle = state.next_id;
    while handle == 0 || state.entries.contains_key(&handle) {
        handle = handle.wrapping_add(1).max(1);
    }
    state.next_id = handle.wrapping_add(1).max(1);
    let owned = Zeroizing::new(std::mem::take(&mut *secret_guard));
    state.entries.insert(handle, owned);
    Ok(handle)
}

#[flutter_rust_bridge::frb(sync)]
pub fn vault_derive_subkey_sha256(handle: u64, context: Vec<u8>) -> Result<Vec<u8>, String> {
    if handle == 0 {
        return Err("Invalid zero KeyHandle".to_string());
    }
    let state = SOVEREIGN_KEY_VAULT
        .lock()
        .map_err(|_| "Vault mutex poisoned".to_string())?;
    let secret = state
        .entries
        .get(&handle)
        .ok_or_else(|| format!("Unknown or released KeyHandle({handle})"))?;
    let len_be = (secret.len() as u64).to_be_bytes();
    let digest = sha256_bytes(&[b"ARC_VAULT_SUBKEY_V1", &len_be, secret.as_slice(), &context]);
    Ok(digest.to_vec())
}

#[flutter_rust_bridge::frb(sync)]
pub fn vault_release_key_handle(handle: u64) -> bool {
    if handle == 0 {
        return false;
    }
    if let Ok(mut state) = SOVEREIGN_KEY_VAULT.lock() {
        return state.entries.remove(&handle).is_some();
    }
    false
}

#[flutter_rust_bridge::frb(sync)]
pub fn vault_active_key_handle_count() -> u64 {
    SOVEREIGN_KEY_VAULT
        .lock()
        .map(|state| state.entries.len() as u64)
        .unwrap_or(0)
}

#[flutter_rust_bridge::frb(sync)]
pub fn vault_purge_all_key_handles() -> u64 {
    if let Ok(mut state) = SOVEREIGN_KEY_VAULT.lock() {
        let count = state.entries.len() as u64;
        state.entries.clear();
        return count;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_png_chunk(ctype: [u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&ctype);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc32_ieee(&ctype, data).to_be_bytes());
        out
    }

    fn minimal_png_with_extra(extra_chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut png = Vec::from(PNG_MAGIC);
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&16u32.to_be_bytes());
        ihdr[4..8].copy_from_slice(&16u32.to_be_bytes());
        ihdr[8] = 8; // bit depth
        ihdr[9] = 2; // RGB
        png.extend_from_slice(&build_png_chunk(*b"IHDR", &ihdr));
        for extra in extra_chunks {
            png.extend_from_slice(extra);
        }
        png.extend_from_slice(&build_png_chunk(*b"IDAT", &[0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]));
        png.extend_from_slice(&build_png_chunk(*b"IEND", &[]));
        png
    }

    #[test]
    fn cdr_strips_png_text_exif_icc_and_preserves_image() {
        let exif = build_png_chunk(*b"eXIf", b"Exif\0\0secret-gps-location");
        let text = build_png_chunk(*b"tEXt", b"Author\0Leak");
        let icc = build_png_chunk(*b"iCCP", b"ICC\0\0\x00\x00");
        let dirty_png = minimal_png_with_extra(&[exif, text, icc]);
        let clean = cdr_sanitize_image_bytes(dirty_png).expect("PNG should sanitize");
        assert!(clean.starts_with(&PNG_MAGIC));
        assert!(!clean.windows(4).any(|w| w == b"eXIf" || w == b"tEXt" || w == b"iCCP"));
        assert!(clean.windows(4).any(|w| w == b"IHDR"));
        assert!(clean.windows(4).any(|w| w == b"IDAT"));
        assert!(clean.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn cdr_rejects_png_polyglot_trailing_bytes_and_apng() {
        let mut polyglot = minimal_png_with_extra(&[]);
        polyglot.extend_from_slice(b"<script>alert(1)</script>");
        assert!(cdr_sanitize_image_bytes(polyglot).is_err());

        let actl = build_png_chunk(*b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]);
        let apng = minimal_png_with_extra(&[actl]);
        assert!(cdr_sanitize_image_bytes(apng).is_err());
    }

    #[test]
    fn cdr_strips_jpeg_exif_com_and_rejects_trailing_polyglot() {
        let mut jpg = vec![0xFF, 0xD8];
        // APP1 EXIF (strip)
        jpg.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x0A]);
        jpg.extend_from_slice(b"EXIFLEAK");
        // COM comment (strip)
        jpg.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x06]);
        jpg.extend_from_slice(b"NOTE");
        // SOF0 32x24
        jpg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x18, 0x00, 0x20, 0x01]);
        // SOS + entropy + EOI
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0xAA, 0xFF, 0x00, 0x55, 0xFF, 0xD9]);

        let clean = cdr_sanitize_image_bytes(jpg.clone()).expect("JPEG should sanitize");
        assert!(!clean.windows(8).any(|w| w == b"EXIFLEAK"));
        assert!(!clean.windows(4).any(|w| w == b"NOTE"));
        assert!(clean.ends_with(&[0xFF, 0xD9]));

        jpg.extend_from_slice(b"PK\x03\x04ZIP_POLYGLOT");
        assert!(cdr_sanitize_image_bytes(jpg).is_err());
    }

    #[test]
    fn cdr_strips_webp_exif_xmp_and_rejects_animated_webp() {
        let mut chunks = Vec::new();
        chunks.extend_from_slice(b"VP8 ");
        let vp8_payload = [0x00, 0x00, 0x00, 0x9D, 0x01, 0x2A, 0x40, 0x00, 0x30, 0x00]; // 64x48
        chunks.extend_from_slice(&(vp8_payload.len() as u32).to_le_bytes());
        chunks.extend_from_slice(&vp8_payload);

        chunks.extend_from_slice(b"EXIF");
        chunks.extend_from_slice(&4u32.to_le_bytes());
        chunks.extend_from_slice(b"GPS!");

        let mut webp = Vec::new();
        webp.extend_from_slice(b"RIFF");
        webp.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
        webp.extend_from_slice(b"WEBP");
        webp.extend_from_slice(&chunks);

        let clean = cdr_sanitize_image_bytes(webp).expect("WebP should sanitize");
        assert!(!clean.windows(4).any(|w| w == b"EXIF"));
        assert!(clean.windows(4).any(|w| w == b"VP8 "));

        let mut anim = Vec::new();
        anim.extend_from_slice(b"RIFF");
        anim.extend_from_slice(&(12u32).to_le_bytes());
        anim.extend_from_slice(b"WEBP");
        anim.extend_from_slice(b"ANIM");
        anim.extend_from_slice(&0u32.to_le_bytes());
        assert!(cdr_sanitize_image_bytes(anim).is_err());
    }

    #[test]
    fn cdr_rejects_svg_or_oversized_dimensions() {
        assert!(cdr_sanitize_image_bytes(b"<svg onload=alert(1)>".to_vec()).is_err());
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&8193u32.to_be_bytes());
        ihdr[4..8].copy_from_slice(&16u32.to_be_bytes());
        let mut png = Vec::from(PNG_MAGIC);
        png.extend_from_slice(&build_png_chunk(*b"IHDR", &ihdr));
        png.extend_from_slice(&build_png_chunk(*b"IDAT", &[1, 2]));
        png.extend_from_slice(&build_png_chunk(*b"IEND", &[]));
        assert!(cdr_sanitize_image_bytes(png).is_err());
    }

    #[test]
    fn vault_opaque_key_handle_derives_and_purges() {
        let _ = vault_purge_all_key_handles();
        let h1 = vault_import_secret(vec![0x42; 32]).expect("import succeeds");
        assert_ne!(h1, 0);
        let d1 = vault_derive_subkey_sha256(h1, b"ctx-a".to_vec()).expect("derive succeeds");
        let d2 = vault_derive_subkey_sha256(h1, b"ctx-a".to_vec()).expect("deterministic");
        let d3 = vault_derive_subkey_sha256(h1, b"ctx-b".to_vec()).expect("domain separated");
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        assert_ne!(d1, vec![0x42; 32]);
        assert!(vault_active_key_handle_count() >= 1);
        assert!(vault_release_key_handle(h1));
        assert!(!vault_release_key_handle(h1));
        assert!(vault_derive_subkey_sha256(h1, b"ctx-a".to_vec()).is_err());
        let _ = vault_purge_all_key_handles();
        assert_eq!(vault_active_key_handle_count(), 0);
    }
}
