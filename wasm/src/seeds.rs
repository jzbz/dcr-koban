// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Recovery seed generation, validation, derivation (24-word BIP-39, 33-word
//! Decred PGP wordlist, raw hex), and flexible birthday parsing.

use icu_normalizer::DecomposingNormalizerBorrowed;
use pbkdf2::pbkdf2_hmac;
use purse_seed::SecretBytes;
use purse_seed::walletseed::{
    RECOMMENDED_SEED_LEN, decode_user_input, encode_mnemonic_slice, generate_random_seed,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::bip39_english::BIP39_ENGLISH_WORDS;

/// Safety lookback subtracted from user-entered birthday block heights (~24h).
pub const BIRTHDAY_HEIGHT_SAFETY_BLOCKS: u32 = 288;
/// Safety lookback subtracted from user-entered `YYYY-MM-DD` dates (48 hours).
pub const BIRTHDAY_DATE_SAFETY_SECS: i64 = 2 * 86_400;
/// Safety lookback subtracted from current UTC time for newly created wallets (24h).
pub const NEW_WALLET_SAFETY_SECS: i64 = 86_400;
/// Earliest plausible Decred wallet birthday (`2016-02-07 00:00:00 UTC`).
const EARLIEST_DECRED_BIRTHDAY_UNIX: i64 = 1_454_803_200;

/// Supported seed recovery formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeedFormat {
    /// 24-word BIP-39 English mnemonic (256-bit entropy, optional passphrase).
    #[default]
    Bip39Words24,
    /// Classic 33-word Decred PGP wordlist mnemonic.
    PgpWords33,
}

/// Generated recovery seed payload returned to the UI during onboarding.
#[derive(Debug, Clone, Serialize)]
pub struct GeneratedSeedPayload {
    /// Selected seed format.
    pub format: SeedFormat,
    /// Numbered recovery words (`24` or `33`).
    pub words: Vec<String>,
    /// Canonical space-separated mnemonic phrase.
    pub phrase: String,
    /// Lowercase 64-char hex representation of the raw 32-byte entropy.
    pub entropy_hex: String,
}

/// Parsed wallet rescan birthday (already adjusted backward by safety margin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum WalletBirthday {
    /// Scan from this block height (inclusive).
    Height(u32),
    /// Scan from the first block at or after this UTC Unix timestamp.
    Time(i64),
}

/// Generates a fresh 256-bit cryptographic recovery seed using Web Crypto / OS CSPRNG.
///
/// # Errors
/// Returns an error if the platform CSPRNG fails.
pub fn generate_seed(format: SeedFormat) -> Result<GeneratedSeedPayload, String> {
    let raw = generate_random_seed(RECOMMENDED_SEED_LEN)
        .map_err(|e| format!("CSPRNG failed generating seed: {e}"))?;
    let mut entropy_hex = String::with_capacity(raw.len() * 2);
    for b in raw.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut entropy_hex, "{b:02x}");
    }
    let words = match format {
        SeedFormat::Bip39Words24 => entropy_to_bip39_words(raw.as_ref())?,
        SeedFormat::PgpWords33 => encode_mnemonic_slice(raw.as_ref())
            .iter()
            .map(str::to_string)
            .collect(),
    };
    let phrase = words.join(" ");
    Ok(GeneratedSeedPayload {
        format,
        words,
        phrase,
        entropy_hex,
    })
}

/// Encodes `16`, `20`, `24`, `28`, or `32` bytes of entropy into BIP-39 English words.
///
/// # Errors
/// Returns an error for unsupported entropy lengths.
pub fn entropy_to_bip39_words(entropy: &[u8]) -> Result<Vec<String>, String> {
    if !matches!(entropy.len(), 16 | 20 | 24 | 28 | 32) {
        return Err(format!(
            "invalid BIP-39 entropy length {} bytes (expected 16, 20, 24, 28, or 32)",
            entropy.len()
        ));
    }
    let mut hash = Zeroizing::new([0u8; 32]);
    Sha256::new_with_prefix(entropy).finalize_into((&mut *hash).into());

    let cs_bits = entropy.len() / 4;
    let total_bits = entropy.len() * 8 + cs_bits;
    let word_count = total_bits / 11;

    let mut words = Vec::with_capacity(word_count);
    for w_idx in 0..word_count {
        let mut index = 0usize;
        for bit_offset in 0..11 {
            let bit_pos = w_idx * 11 + bit_offset;
            let byte = if bit_pos < entropy.len() * 8 {
                entropy[bit_pos / 8]
            } else {
                hash[0]
            };
            let shift = 7 - (bit_pos % 8);
            let bit = usize::from((byte >> shift) & 1);
            index = (index << 1) | bit;
        }
        words.push(BIP39_ENGLISH_WORDS[index].to_string());
    }
    Ok(words)
}

/// Validates a BIP-39 English mnemonic (`12`/`15`/`18`/`21`/`24` words) and derives the
/// 64-byte master seed via 2,048 rounds of PBKDF2-HMAC-SHA512 over NFKD-normalized inputs.
///
/// # Errors
/// Returns a redacted error message without quoting seed words.
pub fn validate_and_derive_bip39_seed(
    mnemonic: &str,
    passphrase: &str,
) -> Result<SecretBytes, String> {
    let nfkd = DecomposingNormalizerBorrowed::new_nfkd();
    let normalized = Zeroizing::new(nfkd.normalize(mnemonic).into_owned());
    let lowered = Zeroizing::new(normalized.to_lowercase());

    let mut canonical = Zeroizing::new(String::with_capacity(lowered.len()));
    let mut indices: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(24));

    for (pos, word) in lowered.split_whitespace().enumerate() {
        if !canonical.is_empty() {
            canonical.push(' ');
        }
        canonical.push_str(word);
        let idx = BIP39_ENGLISH_WORDS.binary_search(&word).map_err(|_| {
            format!(
                "Word #{} is not in the BIP-39 English wordlist — check spelling",
                pos + 1
            )
        })?;
        indices.push(idx as u16);
    }

    let word_count = indices.len();
    if word_count == 0 {
        return Err("Enter a recovery seed phrase".to_string());
    }
    if !matches!(word_count, 12 | 15 | 18 | 21 | 24) {
        return Err(format!(
            "Invalid BIP-39 word count ({word_count}) — expected 12, 15, 18, 21, or 24 words"
        ));
    }

    let cs_bits = word_count / 3;
    let ent_bits = word_count * 11 - cs_bits;
    let ent_bytes = ent_bits / 8;

    let mut entropy = Zeroizing::new(vec![0u8; ent_bytes]);
    let mut checksum_acc = 0u8;
    let mut bit_cursor = 0usize;

    for &idx in indices.iter() {
        for shift in (0..11).rev() {
            let bit = ((idx >> shift) & 1) as u8;
            if bit_cursor < ent_bits {
                entropy[bit_cursor / 8] |= bit << (7 - (bit_cursor % 8));
            } else {
                checksum_acc = (checksum_acc << 1) | bit;
            }
            bit_cursor += 1;
        }
    }

    let mut hash = Zeroizing::new([0u8; 32]);
    Sha256::new_with_prefix(&entropy).finalize_into((&mut *hash).into());
    let expected_cs = hash[0] >> (8 - cs_bits);
    if checksum_acc != expected_cs {
        return Err(
            "BIP-39 seed checksum mismatch — double-check every word and word order".to_string(),
        );
    }

    let norm_pass = Zeroizing::new(nfkd.normalize(passphrase).into_owned());
    let mut salt = Zeroizing::new(String::with_capacity(8 + norm_pass.len()));
    salt.push_str("mnemonic");
    salt.push_str(&norm_pass);

    let mut seed = [0u8; 64];
    pbkdf2_hmac::<Sha512>(canonical.as_bytes(), salt.as_bytes(), 2048, &mut seed);
    let secret = SecretBytes::from_slice(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    Ok(secret)
}

/// Auto-detects and decodes a recovery seed input:
/// - 12 / 15 / 18 / 21 / 24-word BIP-39 English phrase (with optional BIP-39 passphrase)
/// - 33-word Decred PGP wordlist phrase
/// - Raw 32..=128-character hex seed
///
/// # Errors
/// Returns a clear user-facing error if the format or checksum is invalid.
pub fn decode_restore_seed(
    raw_input: &str,
    bip39_passphrase: &str,
) -> Result<(SecretBytes, &'static str), String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(
            "Enter a 24-word BIP-39 phrase, 33-word Decred PGP phrase, or hex seed".to_string(),
        );
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if matches!(words.len(), 12 | 15 | 18 | 21 | 24) {
        let seed = validate_and_derive_bip39_seed(trimmed, bip39_passphrase)?;
        return Ok((seed, "bip39"));
    }
    if !bip39_passphrase.is_empty() {
        return Err("BIP-39 passphrases only apply to 12–24 word BIP-39 seeds (not 33-word PGP or hex seeds)".to_string());
    }
    let decoded = decode_user_input(trimmed).map_err(|_| {
        if words.len() == 33 {
            "Invalid 33-word Decred PGP seed — check spelling, word order, and final checksum word"
                .to_string()
        } else {
            format!(
                "Unrecognized recovery seed ({} words) — expected 12–24 BIP-39 words, 33 Decred PGP words, or 64-char hex",
                words.len()
            )
        }
    })?;
    let kind = if words.len() > 1 { "pgp33" } else { "hex" };
    Ok((decoded, kind))
}

/// Parses an optional restore birthday (`""`, block height like `"1120000"`, or UTC date
/// `"YYYY-MM-DD"`), applying Koban's safety lookback margins.
///
/// # Errors
/// Returns an error if the input is non-empty and neither a valid height nor `YYYY-MM-DD`.
pub fn parse_birthday_input(
    raw: &str,
    now_unix_secs: i64,
) -> Result<Option<WalletBirthday>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b',' || b == b'_')
    {
        let clean: String = trimmed.chars().filter(char::is_ascii_digit).collect();
        let height: u32 = clean
            .parse()
            .map_err(|_| "Birthday block height is out of range".to_string())?;
        return Ok(Some(WalletBirthday::Height(
            height.saturating_sub(BIRTHDAY_HEIGHT_SAFETY_BLOCKS),
        )));
    }

    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() == 3 {
        let year: i64 = parts[0]
            .parse()
            .map_err(|_| "Birthday date must use YYYY-MM-DD format".to_string())?;
        let month: u32 = parts[1]
            .parse()
            .map_err(|_| "Birthday date must use YYYY-MM-DD format".to_string())?;
        let day: u32 = parts[2]
            .parse()
            .map_err(|_| "Birthday date must use YYYY-MM-DD format".to_string())?;
        let unix = ymd_to_unix_utc(year, month, day)?;
        let safe = unix.saturating_sub(BIRTHDAY_DATE_SAFETY_SECS);
        if unix > now_unix_secs.saturating_add(86_400) {
            return Err("Birthday date cannot be in the future".to_string());
        }
        return Ok(Some(WalletBirthday::Time(
            safe.max(EARLIEST_DECRED_BIRTHDAY_UNIX),
        )));
    }

    Err("Birthday must be blank, a block height (e.g. 1100000), or a YYYY-MM-DD date".to_string())
}

fn ymd_to_unix_utc(year: i64, month: u32, day: u32) -> Result<i64, String> {
    if !(2016..=2100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err("Birthday date out of valid Decred range (2016–2100)".to_string());
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        2 if is_leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > max_day {
        return Err("Invalid calendar day in YYYY-MM-DD birthday".to_string());
    }
    // Howard Hinnant civil-from-days inverse algorithm (UTC 00:00:00).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(days * 86_400)
}
