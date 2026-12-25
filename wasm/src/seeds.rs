// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Recovery seed generation, validation, derivation (24-word BIP-39, 33-word
//! Decred PGP wordlist, raw hex), and flexible birthday parsing.

use std::fmt;

use icu_normalizer::DecomposingNormalizerBorrowed;
use pbkdf2::pbkdf2_hmac;
use purse_seed::SecretBytes;
use purse_seed::walletseed::{
    RECOMMENDED_SEED_LEN, decode_user_input, encode_mnemonic_slice, generate_random_seed,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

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
///
/// Secrets (`words`, `phrase`, `entropy_hex`) are redacted in [`fmt::Debug`]
/// and wiped on [`Drop`].
#[derive(Serialize)]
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

impl fmt::Debug for GeneratedSeedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedSeedPayload")
            .field("format", &self.format)
            .field("word_count", &self.words.len())
            .field("phrase", &"[REDACTED]")
            .field("entropy_hex", &"[REDACTED]")
            .finish()
    }
}

impl Drop for GeneratedSeedPayload {
    fn drop(&mut self) {
        self.phrase.zeroize();
        self.entropy_hex.zeroize();
        for w in &mut self.words {
            w.zeroize();
        }
        self.words.clear();
    }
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

/// Validates a BIP-39 English mnemonic (`12`/`15`/`18`/`21`/`24` words) against the
/// canonical wordlist and SHA-256 checksum without executing PBKDF2-HMAC-SHA512.
///
/// Returns the NFKD-normalized lowercase canonical mnemonic wrapped in [`Zeroizing`].
fn validate_bip39_mnemonic(mnemonic: &str) -> Result<Zeroizing<String>, String> {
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

    Ok(canonical)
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
    let canonical = validate_bip39_mnemonic(mnemonic)?;
    let nfkd = DecomposingNormalizerBorrowed::new_nfkd();
    let norm_pass = Zeroizing::new(nfkd.normalize(passphrase).into_owned());
    let mut salt = Zeroizing::new(String::with_capacity(8 + norm_pass.len()));
    salt.push_str("mnemonic");
    salt.push_str(&norm_pass);

    let mut seed = Zeroizing::new([0u8; 64]);
    pbkdf2_hmac::<Sha512>(canonical.as_bytes(), salt.as_bytes(), 2048, &mut *seed);
    Ok(SecretBytes::from_slice(&*seed))
}

/// Formats a recovery seed and its UTC wallet birthday into a clean 3-column
/// vertical-reading plain-text layout matching the wallet creation screen
/// (`01..08 | 09..16 | 17..24` for 24-word BIP-39, `01..11 | 12..22 | 23..33`
/// for 33-word Decred PGP).
#[must_use]
pub fn format_seed_clipboard_backup(
    format: SeedFormat,
    words: &[String],
    birthday_date: &str,
) -> String {
    let format_label = match format {
        SeedFormat::Bip39Words24 => "24-Word BIP-39",
        SeedFormat::PgpWords33 => "33-Word Decred PGP",
    };
    let mut out = String::new();
    out.push_str(&format!("Decred Koban Recovery Seed ({format_label})\n"));
    let bday = birthday_date.trim();
    if !bday.is_empty() && bday != "—" {
        out.push_str(&format!("Wallet Birthday: {bday}\n"));
    }
    if words.is_empty() {
        return out;
    }
    out.push('\n');

    let per_col = words.len().div_ceil(3);
    let max_word_len = words.iter().map(String::len).max().unwrap_or(8);
    let col_stride = 4 + max_word_len + 3;

    for row in 0..per_col {
        let mut line = String::new();
        for col in 0..3 {
            let idx = col * per_col + row;
            if idx >= words.len() {
                continue;
            }
            let cell = format!("{:02}. {}", idx + 1, words[idx]);
            let is_last_in_row = col == 2 || ((col + 1) * per_col + row) >= words.len();
            line.push_str(&cell);
            if !is_last_in_row {
                let pad = col_stride.saturating_sub(cell.len()).max(2);
                for _ in 0..pad {
                    line.push(' ');
                }
            }
        }
        out.push_str(&line);
        if row + 1 < per_col {
            out.push('\n');
        }
    }
    out
}

/// Attempts to parse a formatted numbered recovery seed backup (including the
/// 3-column layout produced by [`format_seed_clipboard_backup`], whether
/// newlines were preserved, collapsed to spaces, or stripped).
///
/// Returns `Some((canonical_space_separated_phrase, optional_birthday_str))`
/// when numbered words form a complete `1..=N` set (`N ∈ {12, 15, 18, 21, 24, 33}`).
#[must_use]
pub fn parse_formatted_seed_backup(input: &str) -> Option<(String, Option<String>)> {
    parse_formatted_seed_backup_inner(input)
}

fn parse_formatted_seed_backup_zeroizing(
    input: &str,
) -> Option<(Zeroizing<String>, Option<String>)> {
    parse_formatted_seed_backup_inner(input).map(|(phrase, bday)| (Zeroizing::new(phrase), bday))
}

fn parse_formatted_seed_backup_inner(input: &str) -> Option<(String, Option<String>)> {
    let bytes = input.as_bytes();
    let (birthday, bday_range) = extract_backup_birthday_with_range(input);

    let mut pairs: Vec<(usize, &str)> = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if let Some((b_start, b_end)) = bday_range
            && pos >= b_start
            && pos < b_end
        {
            pos = b_end;
            continue;
        }
        if !bytes[pos].is_ascii_digit() {
            pos += 1;
            continue;
        }
        let at_bday_end = bday_range.is_some_and(|(_, b_end)| pos == b_end);
        if !at_bday_end && pos > 0 && (bytes[pos - 1].is_ascii_digit() || bytes[pos - 1] == b'-') {
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
            continue;
        }
        let d_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        let d_end = pos;
        if d_end - d_start == 0 || d_end - d_start > 2 {
            continue;
        }
        if pos >= bytes.len() || !matches!(bytes[pos], b'.' | b')' | b':') {
            continue;
        }
        let Ok(idx) = input[d_start..d_end].parse::<usize>() else {
            continue;
        };
        if !(1..=33).contains(&idx) {
            continue;
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let w_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
            pos += 1;
        }
        let w_end = pos;
        if w_end - w_start < 2 {
            continue;
        }
        pairs.push((idx, &input[w_start..w_end]));
    }

    let n = pairs.len();
    if !matches!(n, 12 | 15 | 18 | 21 | 24 | 33) {
        return None;
    }
    let mut ordered: Vec<Option<&str>> = vec![None; n];
    for (idx, word) in pairs {
        if idx == 0 || idx > n || ordered[idx - 1].is_some() {
            return None;
        }
        ordered[idx - 1] = Some(word);
    }
    let mut phrase = String::new();
    for (i, w) in ordered.into_iter().enumerate() {
        let word = w?;
        if i > 0 {
            phrase.push(' ');
        }
        phrase.push_str(word);
    }
    Some((phrase, birthday))
}

fn extract_backup_birthday_with_range(input: &str) -> (Option<String>, Option<(usize, usize)>) {
    const LABEL: &[u8] = b"birthday:";
    let bytes = input.as_bytes();
    let Some(label_idx) = bytes
        .windows(LABEL.len())
        .position(|w| w.eq_ignore_ascii_case(LABEL))
    else {
        return (None, None);
    };
    let mut pos = label_idx + LABEL.len();
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= bytes.len() {
        return (None, None);
    }
    if pos + 10 <= bytes.len() {
        let s = &bytes[pos..pos + 10];
        let sep = s[4];
        if (sep == b'-' || sep == b'/')
            && s[7] == sep
            && s[0..4].iter().all(u8::is_ascii_digit)
            && s[5..7].iter().all(u8::is_ascii_digit)
            && s[8..10].iter().all(u8::is_ascii_digit)
        {
            return (
                Some(input[pos..pos + 10].to_string()),
                Some((pos, pos + 10)),
            );
        }
    }
    let start = pos;
    if bytes[pos] == b'#' {
        pos += 1;
    }
    let digits_start = pos;
    while pos < bytes.len() && (bytes[pos].is_ascii_digit() || matches!(bytes[pos], b',' | b'_')) {
        pos += 1;
    }
    if pos > digits_start {
        return (Some(input[start..pos].to_string()), Some((start, pos)));
    }
    (None, None)
}

fn pgp_or_hex_kind(word_count: usize) -> &'static str {
    if word_count == 33 {
        "pgp33"
    } else if word_count > 1 {
        "pgp"
    } else {
        "hex"
    }
}

/// Validates a recovery seed input and extracts any embedded formatted-backup
/// birthday WITHOUT executing 2,048 rounds of PBKDF2-HMAC-SHA512.
///
/// # Errors
/// Returns a clear user-facing error if the format or checksum is invalid.
pub fn validate_seed_syntax(
    raw_input: &str,
    bip39_passphrase: &str,
) -> Result<(&'static str, Option<String>), String> {
    let parsed_backup = parse_formatted_seed_backup_zeroizing(raw_input);
    let birthday = parsed_backup.as_ref().and_then(|(_, b)| b.clone());
    let trimmed = parsed_backup
        .as_ref()
        .map_or_else(|| raw_input.trim(), |(p, _)| p.trim());
    if trimmed.is_empty() {
        return Err(
            "Enter a 24-word BIP-39 phrase, 33-word Decred PGP phrase, or hex seed".to_string(),
        );
    }
    let word_count = trimmed.split_whitespace().count();
    if matches!(word_count, 12 | 15 | 18 | 21 | 24) {
        match validate_bip39_mnemonic(trimmed) {
            Ok(_) => return Ok(("bip39", birthday)),
            Err(bip39_err) => {
                if bip39_passphrase.is_empty() && decode_user_input(trimmed).is_ok() {
                    return Ok((pgp_or_hex_kind(word_count), birthday));
                }
                return Err(bip39_err);
            }
        }
    }
    if !bip39_passphrase.is_empty() {
        return Err("BIP-39 passphrases only apply to 12–24 word BIP-39 seeds (not 33-word PGP or hex seeds)".to_string());
    }
    let _decoded = decode_user_input(trimmed).map_err(|_| {
        if word_count == 33 {
            "Invalid 33-word Decred PGP seed — check spelling, word order, and final checksum word"
                .to_string()
        } else {
            format!(
                "Unrecognized recovery seed ({word_count} words) — expected 12–24 BIP-39 words, 33 Decred PGP words, or 64-char hex"
            )
        }
    })?;
    Ok((pgp_or_hex_kind(word_count), birthday))
}

/// Auto-detects and decodes a recovery seed input, also returning any birthday
/// embedded in a formatted numbered backup (parsing the input once and wiping
/// intermediate buffers on drop).
///
/// # Errors
/// Returns a clear user-facing error if the format or checksum is invalid.
pub fn decode_restore_seed_with_birthday(
    raw_input: &str,
    bip39_passphrase: &str,
) -> Result<(SecretBytes, &'static str, Option<String>), String> {
    let parsed_backup = parse_formatted_seed_backup_zeroizing(raw_input);
    let birthday = parsed_backup.as_ref().and_then(|(_, b)| b.clone());
    let trimmed = parsed_backup
        .as_ref()
        .map_or_else(|| raw_input.trim(), |(p, _)| p.trim());
    if trimmed.is_empty() {
        return Err(
            "Enter a 24-word BIP-39 phrase, 33-word Decred PGP phrase, or hex seed".to_string(),
        );
    }
    let word_count = trimmed.split_whitespace().count();
    if matches!(word_count, 12 | 15 | 18 | 21 | 24) {
        match validate_and_derive_bip39_seed(trimmed, bip39_passphrase) {
            Ok(seed) => return Ok((seed, "bip39", birthday)),
            Err(bip39_err) => {
                if bip39_passphrase.is_empty()
                    && let Ok(pgp_seed) = decode_user_input(trimmed)
                {
                    return Ok((pgp_seed, pgp_or_hex_kind(word_count), birthday));
                }
                return Err(bip39_err);
            }
        }
    }
    if !bip39_passphrase.is_empty() {
        return Err("BIP-39 passphrases only apply to 12–24 word BIP-39 seeds (not 33-word PGP or hex seeds)".to_string());
    }
    let decoded = decode_user_input(trimmed).map_err(|_| {
        if word_count == 33 {
            "Invalid 33-word Decred PGP seed — check spelling, word order, and final checksum word"
                .to_string()
        } else {
            format!(
                "Unrecognized recovery seed ({word_count} words) — expected 12–24 BIP-39 words, 33 Decred PGP words, or 64-char hex"
            )
        }
    })?;
    Ok((decoded, pgp_or_hex_kind(word_count), birthday))
}

/// Auto-detects and decodes a recovery seed input:
/// - 12 / 15 / 18 / 21 / 24-word BIP-39 English phrase (with optional BIP-39 passphrase)
/// - 12–24 or 33-word Decred PGP wordlist phrase
/// - Formatted 3-column numbered backup (with optional `Wallet Birthday:` header)
/// - Raw 32..=128-character hex seed
///
/// # Errors
/// Returns a clear user-facing error if the format or checksum is invalid.
pub fn decode_restore_seed(
    raw_input: &str,
    bip39_passphrase: &str,
) -> Result<(SecretBytes, &'static str), String> {
    let (seed, kind, _) = decode_restore_seed_with_birthday(raw_input, bip39_passphrase)?;
    Ok((seed, kind))
}

/// Parses an optional restore birthday (`""`, block height like `"1120000"`,
/// `"1,120,000"`, `"#1120000"`, or UTC date `"YYYY-MM-DD"` / `"YYYY/MM/DD"`),
/// applying Koban's safety lookback margins.
///
/// # Errors
/// Returns an error if the input is non-empty and neither a valid height nor a valid date.
pub fn parse_birthday_input(
    raw: &str,
    now_unix_secs: i64,
) -> Result<Option<WalletBirthday>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    // 1. Block height (digits with optional leading '#' and ',' / '_' separators).
    let height_body = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if !height_body.is_empty()
        && height_body
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b',' || b == b'_')
    {
        let clean: String = height_body.chars().filter(char::is_ascii_digit).collect();
        if clean.is_empty() {
            return Err("Birthday block height must contain digits".to_string());
        }
        let height: u32 = clean
            .parse()
            .map_err(|_| "Birthday block height is out of range".to_string())?;
        return Ok(Some(WalletBirthday::Height(
            height.saturating_sub(BIRTHDAY_HEIGHT_SAFETY_BLOCKS),
        )));
    }

    // 2. Calendar date (`YYYY-MM-DD` or `YYYY/MM/DD`).
    let sep = if trimmed.contains('-') && !trimmed.contains('/') {
        '-'
    } else if trimmed.contains('/') && !trimmed.contains('-') {
        '/'
    } else {
        return Err(
            "Birthday must be blank, a block height (e.g. 1100000 or #1100000), or a YYYY-MM-DD date"
                .to_string(),
        );
    };

    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() == 3 && parts[0].len() == 4 {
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
        if unix > now_unix_secs.saturating_add(86_400) {
            return Err("Birthday date cannot be in the future".to_string());
        }
        let safe = unix.saturating_sub(BIRTHDAY_DATE_SAFETY_SECS);
        return Ok(Some(WalletBirthday::Time(
            safe.max(EARLIEST_DECRED_BIRTHDAY_UNIX),
        )));
    }

    Err(
        "Birthday must be blank, a block height (e.g. 1100000 or #1100000), or a YYYY-MM-DD date"
            .to_string(),
    )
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
