// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Multi-wallet directory registry, network selection, and OS-CSPRNG seed
//! generation over `purse-seed`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use dcroxide_chaincfg::{Params, mainnet_params, simnet_params, testnet3_params};
use koban_hw::HardwareNetwork;
use koban_services::dcrtime::encode_hex_lower;
use purse_seed::walletseed::{
    RECOMMENDED_SEED_LEN, decode_user_input, encode_mnemonic_slice, generate_random_seed,
};
use purse_seed::{SecretBytes, SeedErrorExt};
use purse_store::STORE_FILE_NAME;
use zeroize::{Zeroize, Zeroizing};

use crate::bip39::{
    SeedFormat, derive_bip39_seed_from_canonical, entropy_to_bip39_words,
    validate_and_derive_bip39_seed,
};
use crate::settings::atomic_write_private;
use crate::types::format_utc_iso_date;

/// Safety lookback subtracted from user-entered birthday block heights (~24h at
/// Decred's 5-minute block interval) so slightly earlier transactions are never
/// missed.
pub const BIRTHDAY_HEIGHT_SAFETY_BLOCKS: u32 = 288;

/// Safety lookback subtracted from user-entered `YYYY-MM-DD` birthday dates
/// (48 hours before `00:00:00 UTC`), covering all UTC-12..UTC+14 timezones,
/// header timestamp drift, and off-by-one-day recollection.
pub const BIRTHDAY_DATE_SAFETY_SECS: i64 = 2 * 86_400;

/// Safety lookback subtracted from current UTC time when stamping a brand-new
/// wallet's birthday (24 hours, matching `purse-loader`), preventing local
/// clock skew from skipping fresh blocks.
pub const NEW_WALLET_SAFETY_SECS: i64 = 86_400;

/// Earliest plausible Decred wallet birthday timestamp (`2016-02-07 00:00:00 UTC`,
/// one day before Mainnet genesis).
const EARLIEST_DECRED_BIRTHDAY_UNIX: i64 = 1_454_803_200;

/// Parsed wallet rescan birthday (already adjusted backward by Koban's safety
/// lookback margin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletBirthday {
    /// Scan from this block height (inclusive).
    Height(u32),
    /// Scan from the first block at or before this UTC Unix timestamp.
    Time(i64),
}

/// Supported Decred networks for Koban wallets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NetworkKind {
    /// Decred Mainnet (`mainnet`).
    Mainnet,
    /// Decred Public Testnet3 (`testnet3`).
    Testnet3,
    /// Local developer simulation network (`simnet`).
    Simnet,
}

impl NetworkKind {
    /// Directory slug used under `<data_dir>/wallets/<network>/`.
    #[must_use]
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet3 => "testnet3",
            Self::Simnet => "simnet",
        }
    }

    /// Human-readable display label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Mainnet => "Mainnet",
            Self::Testnet3 => "Testnet3",
            Self::Simnet => "Simnet",
        }
    }

    /// Integer code used by the Slint UI (`0 = Mainnet`, `1 = Testnet3`, `2 = Simnet`).
    #[must_use]
    pub const fn ui_code(self) -> i32 {
        match self {
            Self::Mainnet => 0,
            Self::Testnet3 => 1,
            Self::Simnet => 2,
        }
    }

    /// Converts a Slint UI network code back into [`NetworkKind`].
    #[must_use]
    pub const fn from_ui_code(code: i32) -> Self {
        match code {
            1 => Self::Testnet3,
            2 => Self::Simnet,
            _ => Self::Mainnet,
        }
    }

    /// Returns the consensus [`Params`] for this network.
    #[must_use]
    pub fn chain_params(self) -> Params {
        match self {
            Self::Mainnet => mainnet_params(),
            Self::Testnet3 => testnet3_params(),
            Self::Simnet => simnet_params(),
        }
    }

    /// Maps this wallet network to [`HardwareNetwork`] for Trezor/Ledger derivation.
    #[must_use]
    pub const fn to_hw_network(self) -> HardwareNetwork {
        match self {
            Self::Mainnet => HardwareNetwork::Mainnet,
            Self::Testnet3 => HardwareNetwork::Testnet3,
            Self::Simnet => HardwareNetwork::Simnet,
        }
    }
}

/// Discovered wallet entry shown in the Multi-Wallet Launcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletEntry {
    /// Directory slug (`<network>/<slug>`).
    pub slug: String,
    /// Display name shown in the launcher and sidebar.
    pub name: String,
    /// Network this wallet belongs to.
    pub network: NetworkKind,
    /// Directory holding `wallet.redb`, `peers.json`, and `backups/`.
    pub dir_path: PathBuf,
    /// Whether this wallet is watching-only (`dpub...`).
    pub watch_only: bool,
    /// Whether one-click automatic StakeShuffle privacy is enabled.
    pub auto_mix: bool,
    /// Whether automatic PoS ticket buying is enabled.
    pub auto_stake: bool,
    /// Liquid spendable DCR reserve maintained by Auto-Staking (in atoms).
    pub liquid_reserve_atoms: i64,
    /// Paired hardware wallet vendor (`"trezor"`, `"ledger"`, `"passport"`, `"keystone"`, or `"mock"`), if any.
    pub hardware_vendor: Option<String>,
    /// Paired hardware wallet model label (e.g. `"Trezor Model T"`, `"Keystone 3 Pro"`).
    pub hardware_model: Option<String>,
    /// BIP-44 hardware account index paired into this watch-only wallet (`0..=4`, default `0`).
    pub hardware_account: u32,
    /// Preferred hardware transport (`"usb"`, `"airgap"`, etc.), if any.
    pub hardware_transport: Option<String>,
    /// User-pinned Voting Service Provider URL (`None` = Auto-VSP).
    pub preferred_vsp_url: Option<String>,
}

impl WalletEntry {
    /// Stable `<network>/<slug>` identifier persisted in `settings.toml` as `last_wallet`.
    #[must_use]
    pub fn storage_key(&self) -> String {
        format!("{}/{}", self.network.dir_name(), self.slug)
    }
}

/// Freshly generated 256-bit seed mnemonic (24-word BIP-39 default, or 33-word
/// Decred PGP under Advanced) for wallet creation.
///
/// Underlying seed bytes and word strings are wiped on drop.
pub struct GeneratedSeed {
    /// Selected mnemonic format (`Bip39Words24` default or `PgpWords33`).
    pub format: SeedFormat,
    /// Raw 32-byte CSPRNG entropy (zeroized on drop).
    pub bytes: SecretBytes,
    /// Space-separated recovery mnemonic string (zeroized on drop).
    pub mnemonic: String,
    /// Individual 24 or 33 words for numbered column display and verification quiz.
    pub words: Vec<String>,
    /// Two 1-based word indices selected for quick backup verification.
    pub verify_indices: (usize, usize),
    /// UTC calendar birthday (`YYYY-MM-DD`) stamped when this seed was generated.
    pub birthday_date: String,
}

impl GeneratedSeed {
    /// Generates a new cryptographically secure 24-word BIP-39 seed (256-bit
    /// OS-CSPRNG entropy), the default Decred Koban format.
    ///
    /// # Errors
    /// Returns an error string if the OS random source fails.
    pub fn generate() -> Result<Self, String> {
        Self::generate_with_format(SeedFormat::Bip39Words24)
    }

    /// Generates a new cryptographically secure 256-bit seed in the requested
    /// [`SeedFormat`] (`Bip39Words24` or `PgpWords33`).
    ///
    /// # Errors
    /// Returns an error string if the OS random source fails.
    pub fn generate_with_format(format: SeedFormat) -> Result<Self, String> {
        let bytes = generate_random_seed(RECOMMENDED_SEED_LEN)
            .map_err(|err| format!("failed to generate OS random seed: {err}"))?;
        // Draw independent CSPRNG bytes for the public verification quiz indices
        // so quiz positions never leak bits of the secret wallet entropy.
        let quiz_rand = generate_random_seed(RECOMMENDED_SEED_LEN)
            .map_err(|err| format!("failed to generate quiz randomness: {err}"))?;
        let q0 = usize::from(quiz_rand.as_bytes()[0]);
        let q1 = usize::from(quiz_rand.as_bytes()[1]);
        let (mnemonic, words, verify_indices) = match format {
            SeedFormat::Bip39Words24 => {
                let words = entropy_to_bip39_words(bytes.as_bytes())?;
                let mnemonic = words.join(" ");
                let idx1 = (q0 % 12) + 1;
                let idx2 = (q1 % 12) + 13;
                (mnemonic, words, (idx1, idx2))
            }
            SeedFormat::PgpWords33 => {
                let words: Vec<String> = encode_mnemonic_slice(bytes.as_bytes())
                    .iter()
                    .map(str::to_string)
                    .collect();
                let mnemonic = words.join(" ");
                let idx1 = (q0 % 16) + 1;
                let idx2 = (q1 % 17) + 17;
                (mnemonic, words, (idx1, idx2))
            }
        };
        let birthday_date = current_utc_date();
        Ok(Self {
            format,
            bytes,
            mnemonic,
            words,
            verify_indices,
            birthday_date,
        })
    }

    /// Formats this generated seed and its UTC wallet birthday into a 3-column
    /// vertical-reading plain-text backup matching the on-screen display.
    #[must_use]
    pub fn format_clipboard_backup(&self) -> Zeroizing<String> {
        Zeroizing::new(format_seed_clipboard_backup(
            self.format,
            &self.words,
            &self.birthday_date,
        ))
    }

    /// Derives the final master seed bytes passed to `dcr-purse` for wallet
    /// initialization:
    /// - For [`SeedFormat::Bip39Words24`], computes the 64-byte PBKDF2-HMAC-SHA512
    ///   BIP-39 master seed using `bip39_passphrase` (empty string when unset).
    /// - For [`SeedFormat::PgpWords33`], returns the 32-byte raw seed directly
    ///   (and rejects any non-empty BIP-39 passphrase).
    ///
    /// # Errors
    /// Returns an error if a BIP-39 passphrase is supplied for a 33-word PGP seed
    /// or if BIP-39 derivation fails.
    pub fn derive_wallet_seed(&self, bip39_passphrase: &str) -> Result<SecretBytes, String> {
        match self.format {
            SeedFormat::Bip39Words24 => Ok(derive_bip39_seed_from_canonical(
                &self.mnemonic,
                bip39_passphrase,
            )),
            SeedFormat::PgpWords33 => {
                if !bip39_passphrase.is_empty() {
                    return Err(
                        "33-word Decred PGP seeds do not use a BIP-39 seed passphrase".to_string(),
                    );
                }
                Ok(SecretBytes::from_slice(self.bytes.as_bytes()))
            }
        }
    }
}

fn wipe_generated_seed_strings(mnemonic: &mut String, words: &mut Vec<String>) {
    mnemonic.zeroize();
    for w in words.iter_mut() {
        w.zeroize();
    }
    words.clear();
}

impl Drop for GeneratedSeed {
    fn drop(&mut self) {
        wipe_generated_seed_strings(&mut self.mnemonic, &mut self.words);
    }
}

/// Validates and decodes a user-supplied 33-word PGP mnemonic or hex seed.
///
/// # Errors
/// Returns a redacted/safe error string if the mnemonic or hex checksum fails.
pub fn decode_seed_input(input: &str) -> Result<SecretBytes, String> {
    decode_user_input(input).map_err(|err| {
        let wiped = err.render_zeroizing(": ");
        let msg = wiped.as_str();
        if msg.contains("checksum mismatch") {
            "Seed checksum mismatch — double-check every word".to_string()
        } else if msg.contains("invalid seed length") {
            "Invalid seed length — enter a 24-word BIP-39 phrase, 33-word Decred PGP phrase, or 64-char hex seed".to_string()
        } else {
            "Invalid seed phrase or hex format — check spelling and word count".to_string()
        }
    })
}

/// Returns today's UTC calendar date formatted as `YYYY-MM-DD`.
#[must_use]
pub fn current_utc_date() -> String {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_utc_iso_date(now_secs)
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
    // Cell width = "01. " (4) + max_word_len + 3-space gutter between columns.
    let col_stride = 4 + max_word_len + 3;

    for row in 0..per_col {
        let mut line = Zeroizing::new(String::with_capacity(col_stride * 3));
        for col in 0..3 {
            let idx = col * per_col + row;
            if idx >= words.len() {
                continue;
            }
            let cell = Zeroizing::new(format!("{:02}. {}", idx + 1, words[idx]));
            let is_last_in_row = col == 2 || ((col + 1) * per_col + row) >= words.len();
            line.push_str(cell.as_str());
            if !is_last_in_row {
                let pad = col_stride.saturating_sub(cell.len()).max(2);
                for _ in 0..pad {
                    line.push(' ');
                }
            }
        }
        out.push_str(line.as_str());
        if row + 1 < per_col {
            out.push('\n');
        }
    }
    out
}

/// Attempts to parse a formatted numbered recovery seed backup (including the
/// 3-column layout produced by [`format_seed_clipboard_backup`], whether
/// newlines were preserved, collapsed to spaces, or stripped by a single-line
/// input field).
///
/// Returns `Some((canonical_space_separated_phrase, optional_birthday_str))`
/// when numbered words form a complete `1..=N` set (`N ∈ {12, 15, 18, 21, 24, 33}`).
#[must_use]
pub fn parse_formatted_seed_backup(input: &str) -> Option<(String, Option<String>)> {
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
        pos += 1; // skip '.', ')', or ':'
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

fn find_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return None;
    }
    haystack
        .windows(needle_lower.len())
        .position(|w| w.eq_ignore_ascii_case(needle_lower))
}

fn extract_backup_birthday_with_range(input: &str) -> (Option<String>, Option<(usize, usize)>) {
    let bytes = input.as_bytes();
    let Some(label_idx) = find_ascii_case_insensitive(bytes, b"birthday:") else {
        return (None, None);
    };
    let mut pos = label_idx + b"birthday:".len();
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos >= bytes.len() {
        return (None, None);
    }
    // Check `YYYY-MM-DD` or `YYYY/MM/DD` (10 ASCII bytes).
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
    // Fallback: optional '#' followed by block height digits/separators.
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

/// Auto-detects and decodes a restore seed entered as a `12..=24`-word BIP-39
/// English mnemonic (with optional `bip39_passphrase`), a 33-word Decred PGP
/// mnemonic, a formatted 3-column numbered backup, or a raw hex seed.
///
/// Returns `(master_seed_bytes, is_bip39)` where `is_bip39 == true` indicates
/// the wallet should immediately derive SLIP-0044 (`m/44'/42'/0'`).
///
/// # Errors
/// Returns a redacted error message if validation or checksum fails, or if a
/// BIP-39 passphrase is provided alongside a 33-word PGP or hex seed.
pub fn decode_restore_seed_input(
    input: &str,
    bip39_passphrase: &str,
) -> Result<(SecretBytes, bool), String> {
    let parsed_backup =
        parse_formatted_seed_backup(input).map(|(phrase, _)| Zeroizing::new(phrase));
    let effective = parsed_backup.as_deref().map_or(input, String::as_str);

    let word_count = effective.split_whitespace().count();
    if word_count == 0 {
        return Err("Enter a recovery seed phrase or hex seed".to_string());
    }
    if matches!(word_count, 12 | 15 | 18 | 21 | 24) {
        match validate_and_derive_bip39_seed(effective, bip39_passphrase) {
            Ok(seed) => return Ok((seed, true)),
            Err(bip39_err) => {
                if bip39_passphrase.is_empty()
                    && let Ok(pgp_seed) = decode_seed_input(effective)
                {
                    return Ok((pgp_seed, false));
                }
                return Err(bip39_err);
            }
        }
    }
    if !bip39_passphrase.is_empty() {
        return Err(
            "BIP-39 seed passphrases only apply to 12–24 word BIP-39 seeds (33-word PGP and hex seeds do not use a BIP-39 passphrase)".to_string(),
        );
    }
    decode_seed_input(effective).map(|s| (s, false))
}

/// Parses an optional wallet birthday entered as either a block height (e.g.
/// `950000`, `950,000`, `#950000`) or a calendar date (`YYYY-MM-DD` /
/// `YYYY/MM/DD`), automatically stepping backward by a safety margin
/// ([`BIRTHDAY_HEIGHT_SAFETY_BLOCKS`] for heights, [`BIRTHDAY_DATE_SAFETY_SECS`]
/// for dates) so no early transactions are ever missed.
///
/// # Errors
/// Returns a clear user-facing error if the format is unrecognized, the date is
/// invalid, or the date lies in the future.
pub fn parse_birthday_input(input: &str, now_unix: i64) -> Result<Option<WalletBirthday>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    // 1. Block height (digits with optional leading '#' and ',' / '_' separators).
    let height_clean: String = trimmed
        .strip_prefix('#')
        .unwrap_or(trimmed)
        .chars()
        .filter(|&c| c != ',' && c != '_')
        .collect();
    if !height_clean.is_empty() && height_clean.bytes().all(|b| b.is_ascii_digit()) {
        let raw_height = height_clean
            .parse::<u32>()
            .map_err(|_| "Birthday block height is out of range".to_string())?;
        return Ok(Some(WalletBirthday::Height(
            raw_height.saturating_sub(BIRTHDAY_HEIGHT_SAFETY_BLOCKS),
        )));
    }

    // 2. Calendar date (`YYYY-MM-DD` or `YYYY/MM/DD`).
    let sep = if trimmed.contains('-') {
        '-'
    } else if trimmed.contains('/') {
        '/'
    } else {
        return Err(
            "Enter a block height (e.g. 950,000) or a date as YYYY-MM-DD (e.g. 2025-04-15)"
                .to_string(),
        );
    };
    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 3 || parts[0].len() != 4 {
        return Err(
            "Enter birthday date as YYYY-MM-DD (e.g. 2025-04-15) or a block height".to_string(),
        );
    }
    let year = parts[0]
        .parse::<i32>()
        .map_err(|_| "Invalid birthday year — use YYYY-MM-DD".to_string())?;
    let month = parts[1]
        .parse::<u32>()
        .map_err(|_| "Invalid birthday month — use YYYY-MM-DD".to_string())?;
    let day = parts[2]
        .parse::<u32>()
        .map_err(|_| "Invalid birthday day — use YYYY-MM-DD".to_string())?;

    if year < 2016 {
        return Err(
            "Birthday year must be 2016 or later (Decred launched in Feb 2016)".to_string(),
        );
    }
    if !(1..=12).contains(&month) {
        return Err("Birthday month must be between 01 and 12".to_string());
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(format!(
            "Invalid calendar day {year:04}-{month:02}-{day:02}"
        ));
    }

    let unix_ts = civil_to_unix_secs(year, month, day);
    if unix_ts > now_unix.saturating_add(86_400) {
        return Err("Birthday date cannot be in the future".to_string());
    }
    let safe_ts = unix_ts
        .saturating_sub(BIRTHDAY_DATE_SAFETY_SECS)
        .max(EARLIEST_DECRED_BIRTHDAY_UNIX);
    Ok(Some(WalletBirthday::Time(safe_ts)))
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a Gregorian UTC date (`YYYY-MM-DD 00:00:00 UTC`) to Unix seconds
/// using Howard Hinnant's `days_from_civil` integer formula.
const fn civil_to_unix_secs(year: i32, month: u32, day: u32) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = (month as i64) + if month > 2 { -3 } else { 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + (day as i64) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days = era * 146_097 + doe - 719_468;
    days * 86_400
}

/// Manages the Decred Koban data directory and wallet discovery.
#[derive(Debug, Clone)]
pub struct WalletRegistry {
    root_dir: PathBuf,
}

impl WalletRegistry {
    /// Creates a registry rooted at `root_dir`.
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    /// Resolves the default OS data directory for Decred Koban (honoring
    /// `KOBAN_DATA_DIR` when set so tests and dev runs stay outside the repo).
    #[must_use]
    pub fn default_data_dir() -> PathBuf {
        if let Ok(explicit) = env::var("KOBAN_DATA_DIR") {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        #[cfg(windows)]
        if let Ok(appdata) = env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            return PathBuf::from(appdata).join("dcr-koban");
        }
        if let Ok(xdg) = env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("dcr-koban");
        }
        if let Ok(home) = env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("dcr-koban");
        }
        Self::secure_temp_fallback_dir()
    }

    fn secure_temp_fallback_dir() -> PathBuf {
        let base = env::temp_dir();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

            let current_uid = fs::metadata("/proc/self").ok().map(|m| m.uid());
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);

            if let Some(uid) = current_uid {
                let primary = base.join(format!("dcr-koban-uid-{uid}"));
                let is_safe_existing = |path: &Path| -> bool {
                    let Ok(meta) = fs::symlink_metadata(path) else {
                        return false;
                    };
                    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid {
                        return false;
                    }
                    meta.permissions().mode() & 0o077 == 0
                };
                if builder.create(&primary).is_ok() || is_safe_existing(&primary) {
                    return primary;
                }
            }

            // On platforms without /proc/self or when the primary path is untrusted,
            // create an unpredictable owner-only directory via CSPRNG suffix.
            for _ in 0..32 {
                let suffix = generate_random_seed(RECOMMENDED_SEED_LEN)
                    .map(|s| encode_hex_lower(&s.as_bytes()[..12]))
                    .unwrap_or_else(|_| format!("pid-{}", std::process::id()));
                let candidate = base.join(format!("dcr-koban-{suffix}"));
                if builder.create(&candidate).is_ok() {
                    return candidate;
                }
            }
            let last_suffix = generate_random_seed(RECOMMENDED_SEED_LEN)
                .map(|s| encode_hex_lower(&s.as_bytes()[..16]))
                .unwrap_or_else(|_| format!("pid-{}", std::process::id()));
            base.join(format!("dcr-koban-isolated-{last_suffix}"))
        }
        #[cfg(not(unix))]
        {
            let suffix = generate_random_seed(RECOMMENDED_SEED_LEN)
                .map(|s| encode_hex_lower(&s.as_bytes()[..12]))
                .unwrap_or_else(|_| format!("pid-{}", std::process::id()));
            base.join(format!("dcr-koban-{suffix}"))
        }
    }

    /// Returns the root data directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Re-reads `wallet.meta` from `entry.dir_path` when present so reopening a
    /// wallet never drops persisted settings (such as `auto_mix`, `auto_stake`,
    /// `liquid_reserve`, or `preferred_vsp`) from a stale in-memory `WalletEntry`.
    #[must_use]
    pub fn reload_entry(entry: WalletEntry) -> WalletEntry {
        let Some(meta) = read_wallet_meta_if_present(&entry.dir_path, &entry.slug) else {
            return entry;
        };
        WalletEntry {
            slug: entry.slug,
            name: meta.name,
            network: entry.network,
            dir_path: entry.dir_path,
            watch_only: meta.watch_only,
            auto_mix: meta.auto_mix,
            auto_stake: meta.auto_stake,
            liquid_reserve_atoms: meta.liquid_reserve_atoms,
            hardware_vendor: meta.hardware_vendor,
            hardware_model: meta.hardware_model,
            hardware_account: meta.hardware_account,
            hardware_transport: meta.hardware_transport,
            preferred_vsp_url: meta.preferred_vsp_url,
        }
    }

    /// Lists all existing wallets across Mainnet, Testnet3, and Simnet.
    #[must_use]
    pub fn list_wallets(&self) -> Vec<WalletEntry> {
        let mut entries = Vec::new();
        for net in [
            NetworkKind::Mainnet,
            NetworkKind::Testnet3,
            NetworkKind::Simnet,
        ] {
            let net_dir = self.root_dir.join("wallets").join(net.dir_name());
            let Ok(read_dir) = fs::read_dir(&net_dir) else {
                continue;
            };
            for item in read_dir.flatten() {
                let path = item.path();
                if !path.is_dir() || !path.join(STORE_FILE_NAME).is_file() {
                    continue;
                }
                let slug = item.file_name().to_string_lossy().to_string();
                let meta = read_wallet_meta(&path, &slug);
                entries.push(WalletEntry {
                    slug,
                    name: meta.name,
                    network: net,
                    dir_path: path,
                    watch_only: meta.watch_only,
                    auto_mix: meta.auto_mix,
                    auto_stake: meta.auto_stake,
                    liquid_reserve_atoms: meta.liquid_reserve_atoms,
                    hardware_vendor: meta.hardware_vendor,
                    hardware_model: meta.hardware_model,
                    hardware_account: meta.hardware_account,
                    hardware_transport: meta.hardware_transport,
                    preferred_vsp_url: meta.preferred_vsp_url,
                });
            }
        }
        entries.sort_by(|a, b| {
            a.network
                .cmp(&b.network)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.slug.cmp(&b.slug))
        });
        entries
    }

    /// Selects which discovered wallet (by index into `wallets`) should open
    /// automatically on launch.
    ///
    /// Prefers the persisted `last_wallet` (`<network>/<slug>`), falling back to
    /// the sole wallet on disk when only one exists so upgrading users go
    /// straight into their wallet on first launch.
    #[must_use]
    pub fn resolve_startup_wallet_index(
        wallets: &[WalletEntry],
        last_wallet: &str,
    ) -> Option<usize> {
        if wallets.is_empty() {
            return None;
        }
        let trimmed = last_wallet.trim();
        if !trimmed.is_empty() {
            if let Some(idx) = wallets.iter().position(|w| w.storage_key() == trimmed) {
                return Some(idx);
            }
            let mut slug_matches = wallets
                .iter()
                .enumerate()
                .filter(|(_, w)| w.slug == trimmed);
            if let (Some((idx, _)), None) = (slug_matches.next(), slug_matches.next()) {
                return Some(idx);
            }
        }
        (wallets.len() == 1).then_some(0)
    }

    /// Computes and validates the target directory for a newly created wallet.
    ///
    /// # Errors
    /// Returns an error if the wallet name is empty or a wallet with the same
    /// slug already exists on `network`.
    pub fn prepare_wallet_dir(
        &self,
        name: &str,
        network: NetworkKind,
    ) -> Result<(String, PathBuf), String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("Enter a wallet name".to_string());
        }
        let slug = slugify(trimmed);
        if slug.is_empty() {
            return Err("Wallet name must contain letters or numbers".to_string());
        }
        let dir = self
            .root_dir
            .join("wallets")
            .join(network.dir_name())
            .join(&slug);
        if dir.join(STORE_FILE_NAME).exists() {
            return Err(format!(
                "A wallet named \"{trimmed}\" already exists on {}",
                network.display_name()
            ));
        }
        Ok((slug, dir))
    }

    /// Permanently deletes a wallet directory (`wallet.redb`, metadata, backups,
    /// exports, and tracked timestamps) from this registry.
    ///
    /// Callers must close and drop any active [`crate::PurseSession`] for
    /// `entry` before calling this method so database file locks are released.
    ///
    /// # Errors
    /// Returns an error if `entry` does not resolve to a real wallet directory
    /// inside this registry or if the directory cannot be removed.
    pub fn delete_wallet(&self, entry: &WalletEntry) -> Result<(), String> {
        let slug = entry.slug.as_str();
        if slug.is_empty() || slug == "." || slug == ".." || slug.contains(['/', '\\', ':', '\0']) {
            return Err("Invalid wallet storage identifier".to_string());
        }
        let wallets_dir = self.root_dir.join("wallets");
        let net_dir = wallets_dir.join(entry.network.dir_name());
        let expected_dir = net_dir.join(slug);
        if entry.dir_path != expected_dir {
            return Err("Refusing to delete wallet outside the Koban wallet directory".to_string());
        }
        for ancestor in [&self.root_dir, &wallets_dir, &net_dir, &expected_dir] {
            let meta = fs::symlink_metadata(ancestor)
                .map_err(|_| format!("Wallet \"{}\" was not found on disk", entry.name))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("Refusing to delete non-directory or symlinked wallet path".to_string());
            }
        }
        let store_path = expected_dir.join(STORE_FILE_NAME);
        let store_meta = fs::symlink_metadata(&store_path).map_err(|_| {
            format!(
                "Wallet \"{}\" is missing {STORE_FILE_NAME} and was not removed",
                entry.name
            )
        })?;
        if store_meta.file_type().is_symlink() || !store_meta.is_file() {
            return Err(format!(
                "Wallet \"{}\" has an invalid or symlinked {STORE_FILE_NAME} and was not removed",
                entry.name
            ));
        }

        // Briefly retry on PermissionDenied (e.g. Windows handle release right after unload).
        let mut last_err = None;
        for attempt in 0..4u32 {
            match fs::remove_dir_all(&expected_dir) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied && attempt < 3 => {
                    last_err = Some(err);
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(err) => {
                    last_err = Some(err);
                    break;
                }
            }
        }
        let err = last_err.map_or_else(|| "unknown error".to_string(), |e| e.to_string());
        Err(format!(
            "Failed to delete wallet \"{}\": {err}. Make sure no other Koban window has it open.",
            entry.name
        ))
    }
}

/// Returns `true` when `typed` confirms deletion of `expected_name`.
///
/// Matches case-insensitively after trimming surrounding whitespace and
/// tolerating optional matching surrounding quotation marks copied from the
/// confirmation prompt (e.g. `"Restored Wallet"`, `'restored wallet'`, or
/// curly `“Restored Wallet”`).
#[must_use]
pub fn matches_wallet_delete_confirmation(typed: &str, expected_name: &str) -> bool {
    let expected = expected_name.trim();
    if expected.is_empty() {
        return false;
    }
    let expected_lower = expected.to_lowercase();
    let trimmed = typed.trim();
    if trimmed.to_lowercase() == expected_lower {
        return true;
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| trimmed.strip_prefix('“').and_then(|s| s.strip_suffix('”')))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        });
    unquoted.is_some_and(|inner| inner.trim().to_lowercase() == expected_lower)
}

impl WalletRegistry {
    /// Writes lightweight display & automation metadata (`wallet.meta`) beside `wallet.redb`.
    ///
    /// # Errors
    /// Returns an I/O error message if writing fails.
    pub fn write_wallet_meta(
        dir: &Path,
        name: &str,
        watch_only: bool,
        auto_mix: bool,
        auto_stake: bool,
        liquid_reserve_atoms: i64,
    ) -> Result<(), String> {
        Self::write_wallet_meta_full(
            dir,
            name,
            watch_only,
            auto_mix,
            auto_stake,
            liquid_reserve_atoms,
            None,
            None,
        )
    }

    /// Writes `wallet.meta` including optional hardware wallet pairing metadata.
    ///
    /// # Errors
    /// Returns an I/O error message if writing fails.
    #[allow(clippy::too_many_arguments)]
    pub fn write_wallet_meta_full(
        dir: &Path,
        name: &str,
        watch_only: bool,
        auto_mix: bool,
        auto_stake: bool,
        liquid_reserve_atoms: i64,
        hardware_vendor: Option<&str>,
        hardware_model: Option<&str>,
    ) -> Result<(), String> {
        Self::write_wallet_meta_with_vsp(
            dir,
            name,
            watch_only,
            auto_mix,
            auto_stake,
            liquid_reserve_atoms,
            hardware_vendor,
            hardware_model,
            None,
        )
    }

    /// Writes `wallet.meta` including optional hardware wallet pairing metadata
    /// and an optional user-pinned VSP URL (`None` keeps Auto-VSP enabled).
    ///
    /// # Errors
    /// Returns an I/O error message if writing fails.
    #[allow(clippy::too_many_arguments)]
    pub fn write_wallet_meta_with_vsp(
        dir: &Path,
        name: &str,
        watch_only: bool,
        auto_mix: bool,
        auto_stake: bool,
        liquid_reserve_atoms: i64,
        hardware_vendor: Option<&str>,
        hardware_model: Option<&str>,
        preferred_vsp_url: Option<&str>,
    ) -> Result<(), String> {
        Self::write_wallet_meta_extended(
            dir,
            name,
            watch_only,
            auto_mix,
            auto_stake,
            liquid_reserve_atoms,
            hardware_vendor,
            hardware_model,
            0,
            None,
            preferred_vsp_url,
        )
    }

    /// Writes `wallet.meta` including hardware account index, transport mode,
    /// and optional user-pinned VSP URL.
    ///
    /// # Errors
    /// Returns an I/O error message if writing fails.
    #[allow(clippy::too_many_arguments)]
    pub fn write_wallet_meta_extended(
        dir: &Path,
        name: &str,
        watch_only: bool,
        auto_mix: bool,
        auto_stake: bool,
        liquid_reserve_atoms: i64,
        hardware_vendor: Option<&str>,
        hardware_model: Option<&str>,
        hardware_account: u32,
        hardware_transport: Option<&str>,
        preferred_vsp_url: Option<&str>,
    ) -> Result<(), String> {
        let mut content = format!(
            "name={}\nwatch_only={}\nauto_mix={}\nauto_stake={}\nliquid_reserve={}\n",
            name.trim().replace(['\n', '\r'], " "),
            watch_only,
            auto_mix,
            auto_stake,
            liquid_reserve_atoms,
        );
        if let Some(v) = hardware_vendor
            && !v.trim().is_empty()
        {
            content.push_str(&format!(
                "hardware_vendor={}\n",
                v.trim().replace(['\n', '\r'], " ")
            ));
        }
        if let Some(m) = hardware_model
            && !m.trim().is_empty()
        {
            content.push_str(&format!(
                "hardware_model={}\n",
                m.trim().replace(['\n', '\r'], " ")
            ));
        }
        if hardware_account > 0 {
            content.push_str(&format!("hardware_account={hardware_account}\n"));
        }
        if let Some(t) = hardware_transport
            && !t.trim().is_empty()
        {
            content.push_str(&format!(
                "hardware_transport={}\n",
                t.trim().replace(['\n', '\r'], " ")
            ));
        }
        if let Some(vsp) = preferred_vsp_url
            && !vsp.trim().is_empty()
        {
            content.push_str(&format!(
                "preferred_vsp={}\n",
                vsp.trim().replace(['\n', '\r'], " ")
            ));
        }
        atomic_write_private(&dir.join("wallet.meta"), content.as_bytes())
            .map_err(|err| format!("failed to save wallet metadata: {err}"))
    }
}

const DEFAULT_LIQUID_RESERVE_ATOMS: i64 = 50_000_000_000; // 500 DCR

struct ParsedWalletMeta {
    name: String,
    watch_only: bool,
    auto_mix: bool,
    auto_stake: bool,
    liquid_reserve_atoms: i64,
    hardware_vendor: Option<String>,
    hardware_model: Option<String>,
    hardware_account: u32,
    hardware_transport: Option<String>,
    preferred_vsp_url: Option<String>,
}

fn read_wallet_meta_if_present(dir: &Path, fallback_slug: &str) -> Option<ParsedWalletMeta> {
    let text = fs::read_to_string(dir.join("wallet.meta")).ok()?;
    let mut meta = ParsedWalletMeta {
        name: fallback_slug.to_string(),
        watch_only: false,
        auto_mix: false,
        auto_stake: false,
        liquid_reserve_atoms: DEFAULT_LIQUID_RESERVE_ATOMS,
        hardware_vendor: None,
        hardware_model: None,
        hardware_account: 0,
        hardware_transport: None,
        preferred_vsp_url: None,
    };
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("name=")
            && !v.trim().is_empty()
        {
            meta.name = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("watch_only=") {
            meta.watch_only = v.trim() == "true";
        } else if let Some(v) = line.strip_prefix("auto_mix=") {
            meta.auto_mix = v.trim() == "true";
        } else if let Some(v) = line.strip_prefix("auto_stake=") {
            meta.auto_stake = v.trim() == "true";
        } else if let Some(v) = line.strip_prefix("liquid_reserve=")
            && let Ok(parsed) = v.trim().parse::<i64>()
        {
            meta.liquid_reserve_atoms = parsed.max(0);
        } else if let Some(v) = line.strip_prefix("hardware_vendor=")
            && !v.trim().is_empty()
        {
            meta.hardware_vendor = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("hardware_model=")
            && !v.trim().is_empty()
        {
            meta.hardware_model = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("hardware_account=")
            && let Ok(parsed) = v.trim().parse::<u32>()
        {
            meta.hardware_account = parsed;
        } else if let Some(v) = line.strip_prefix("hardware_transport=")
            && !v.trim().is_empty()
        {
            meta.hardware_transport = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("preferred_vsp=")
            && !v.trim().is_empty()
        {
            meta.preferred_vsp_url = Some(v.trim().to_string());
        }
    }
    Some(meta)
}

fn read_wallet_meta(dir: &Path, fallback_slug: &str) -> ParsedWalletMeta {
    read_wallet_meta_if_present(dir, fallback_slug).unwrap_or_else(|| ParsedWalletMeta {
        name: fallback_slug.to_string(),
        watch_only: false,
        auto_mix: false,
        auto_stake: false,
        liquid_reserve_atoms: DEFAULT_LIQUID_RESERVE_ATOMS,
        hardware_vendor: None,
        hardware_model: None,
        hardware_account: 0,
        hardware_transport: None,
        preferred_vsp_url: None,
    })
}

fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_seed_roundtrips_through_decoder() {
        // Default is 24-word BIP-39 (with optional passphrase).
        let bip39 = GeneratedSeed::generate().unwrap();
        assert_eq!(bip39.format, SeedFormat::Bip39Words24);
        assert_eq!(bip39.words.len(), 24);
        assert!((1..=12).contains(&bip39.verify_indices.0));
        assert!((13..=24).contains(&bip39.verify_indices.1));
        let (decoded_bip39, is_bip39) = decode_restore_seed_input(&bip39.mnemonic, "vault-25th")
            .expect("24-word BIP-39 restore");
        assert!(is_bip39);
        assert_eq!(
            decoded_bip39.as_bytes(),
            bip39.derive_wallet_seed("vault-25th").unwrap().as_bytes()
        );

        // Advanced 33-word Decred PGP format still round-trips cleanly.
        let pgp = GeneratedSeed::generate_with_format(SeedFormat::PgpWords33).unwrap();
        assert_eq!(pgp.format, SeedFormat::PgpWords33);
        assert_eq!(pgp.words.len(), 33);
        let (decoded_pgp, is_bip39_pgp) =
            decode_restore_seed_input(&pgp.mnemonic, "").expect("33-word PGP restore");
        assert!(!is_bip39_pgp);
        assert_eq!(decoded_pgp.as_bytes(), pgp.bytes.as_bytes());
        assert!(
            decode_restore_seed_input(&pgp.mnemonic, "unexpected-pass").is_err(),
            "PGP seed must reject a BIP-39 passphrase"
        );
    }

    #[test]
    fn formatted_3_column_seed_backup_includes_birthday_and_roundtrips() {
        for format in [SeedFormat::Bip39Words24, SeedFormat::PgpWords33] {
            let seed = GeneratedSeed::generate_with_format(format).unwrap();
            let formatted = format_seed_clipboard_backup(format, &seed.words, "2026-12-22");
            assert!(formatted.contains("Wallet Birthday: 2026-12-22"));
            let body_lines: Vec<&str> = formatted.lines().skip(3).collect();
            let expected_rows = if format == SeedFormat::Bip39Words24 {
                8
            } else {
                11
            };
            assert_eq!(body_lines.len(), expected_rows);
            assert!(body_lines[0].starts_with(&format!("01. {}", seed.words[0])));
            assert!(body_lines[0].contains(&format!(
                "{:02}. {}",
                expected_rows + 1,
                seed.words[expected_rows]
            )));
            assert!(body_lines[0].contains(&format!(
                "{:02}. {}",
                expected_rows * 2 + 1,
                seed.words[expected_rows * 2]
            )));
            // Columns align vertically across rows.
            let col2_pos = body_lines[0]
                .find(&format!("{:02}. ", expected_rows + 1))
                .unwrap();
            let col3_pos = body_lines[0]
                .find(&format!("{:02}. ", expected_rows * 2 + 1))
                .unwrap();
            for (r, line) in body_lines.iter().enumerate() {
                assert_eq!(
                    line.find(&format!("{:02}. ", expected_rows + 1 + r)),
                    Some(col2_pos),
                    "column 2 must align on row {r}: {line}"
                );
                assert_eq!(
                    line.find(&format!("{:02}. ", expected_rows * 2 + 1 + r)),
                    Some(col3_pos),
                    "column 3 must align on row {r}: {line}"
                );
                assert!(!line.ends_with(' '), "line must not have trailing spaces");
            }

            // Round-trip: multiline, space-collapsed, and newline-stripped (single-line paste).
            for variant in [
                formatted.clone(),
                formatted.replace('\n', " "),
                formatted.replace('\n', ""),
            ] {
                let (phrase, bday) =
                    parse_formatted_seed_backup(&variant).expect("parse 3-column backup");
                assert_eq!(phrase, seed.mnemonic);
                assert_eq!(bday.as_deref(), Some("2026-12-22"));
                let (decoded, is_bip39) =
                    decode_restore_seed_input(&variant, "").expect("decode formatted backup");
                assert_eq!(is_bip39, format == SeedFormat::Bip39Words24);
                assert_eq!(
                    decoded.as_bytes(),
                    seed.derive_wallet_seed("").unwrap().as_bytes()
                );
            }
        }
    }

    #[test]
    fn wipe_generated_seed_strings_zeroes_mnemonic_and_words() {
        let mut seed = GeneratedSeed::generate().unwrap();
        assert!(!seed.mnemonic.is_empty());
        assert_eq!(seed.words.len(), 24);
        wipe_generated_seed_strings(&mut seed.mnemonic, &mut seed.words);
        assert!(seed.mnemonic.is_empty());
        assert!(seed.words.is_empty());
    }

    #[test]
    fn parse_birthday_supports_heights_and_dates_with_safety_lookback() {
        let now = civil_to_unix_secs(2026, 12, 13);
        assert_eq!(parse_birthday_input("", now).unwrap(), None);
        assert_eq!(
            parse_birthday_input("950,000", now).unwrap(),
            Some(WalletBirthday::Height(
                950_000 - BIRTHDAY_HEIGHT_SAFETY_BLOCKS
            ))
        );
        assert_eq!(
            parse_birthday_input("#100", now).unwrap(),
            Some(WalletBirthday::Height(0))
        );
        assert_eq!(
            parse_birthday_input("2025-04-15", now).unwrap(),
            Some(WalletBirthday::Time(
                civil_to_unix_secs(2025, 4, 15) - BIRTHDAY_DATE_SAFETY_SECS
            ))
        );
        // Leap day 2024-02-29 is valid; 2025-02-29 is rejected.
        assert!(parse_birthday_input("2024-02-29", now).is_ok());
        assert!(parse_birthday_input("2025-02-29", now).is_err());
        // Future date is rejected.
        assert!(parse_birthday_input("2029-01-01", now).is_err());
        // Pre-Decred date is rejected.
        assert!(parse_birthday_input("2015-05-01", now).is_err());
    }

    #[test]
    fn slugify_sanitizes_wallet_names() {
        assert_eq!(slugify("Main Wallet"), "main-wallet");
        assert_eq!(slugify("  Testnet #3 !! "), "testnet-3");
        assert_eq!(slugify("///"), "");
    }

    #[test]
    fn wallet_meta_roundtrips_preferred_vsp() {
        let dir =
            std::env::temp_dir().join(format!("koban-wallet-meta-vsp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        WalletRegistry::write_wallet_meta_with_vsp(
            &dir,
            "Vault",
            false,
            true,
            true,
            50_000_000_000,
            None,
            None,
            Some("https://stakey.net"),
        )
        .unwrap();
        let meta = read_wallet_meta(&dir, "vault");
        assert_eq!(meta.name, "Vault");
        assert_eq!(
            meta.preferred_vsp_url.as_deref(),
            Some("https://stakey.net")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn dummy_wallet_entry(net: NetworkKind, slug: &str, name: &str) -> WalletEntry {
        WalletEntry {
            slug: slug.to_string(),
            name: name.to_string(),
            network: net,
            dir_path: PathBuf::from(format!("/tmp/{}/{slug}", net.dir_name())),
            watch_only: false,
            auto_mix: false,
            auto_stake: false,
            liquid_reserve_atoms: DEFAULT_LIQUID_RESERVE_ATOMS,
            hardware_vendor: None,
            hardware_model: None,
            hardware_account: 0,
            hardware_transport: None,
            preferred_vsp_url: None,
        }
    }

    #[test]
    fn resolve_startup_wallet_index_prefers_last_wallet_and_single_fallback() {
        assert_eq!(WalletRegistry::resolve_startup_wallet_index(&[], ""), None);

        let main = dummy_wallet_entry(NetworkKind::Mainnet, "main-wallet", "Main Wallet");
        assert_eq!(main.storage_key(), "mainnet/main-wallet");
        assert_eq!(
            WalletRegistry::resolve_startup_wallet_index(std::slice::from_ref(&main), ""),
            Some(0),
            "single existing wallet should auto-open even before last_wallet is saved"
        );
        assert_eq!(
            WalletRegistry::resolve_startup_wallet_index(
                std::slice::from_ref(&main),
                "mainnet/deleted-wallet"
            ),
            Some(0),
            "single remaining wallet should still auto-open if last_wallet is stale"
        );

        let test_vault = dummy_wallet_entry(NetworkKind::Testnet3, "test-vault", "Test Vault");
        let two = vec![main, test_vault];
        assert_eq!(
            WalletRegistry::resolve_startup_wallet_index(&two, ""),
            None,
            "multiple wallets without last_wallet should show launcher choice"
        );
        assert_eq!(
            WalletRegistry::resolve_startup_wallet_index(&two, "testnet3/test-vault"),
            Some(1)
        );
        assert_eq!(
            WalletRegistry::resolve_startup_wallet_index(&two, "test-vault"),
            Some(1)
        );
        assert_eq!(
            WalletRegistry::resolve_startup_wallet_index(&two, "mainnet/missing"),
            None,
            "multiple wallets with stale last_wallet should fall back to launcher"
        );
    }

    #[test]
    fn delete_wallet_removes_wallet_dir_and_rejects_foreign_or_traversal_paths() {
        let root = std::env::temp_dir().join(format!("koban-delete-wallet-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let reg = WalletRegistry::new(root.clone());

        let (slug_a, dir_a) = reg
            .prepare_wallet_dir("Wallet Alpha", NetworkKind::Testnet3)
            .unwrap();
        let (slug_b, dir_b) = reg
            .prepare_wallet_dir("Wallet Beta", NetworkKind::Testnet3)
            .unwrap();
        for (dir, name) in [(&dir_a, "Wallet Alpha"), (&dir_b, "Wallet Beta")] {
            fs::create_dir_all(dir.join("exports")).unwrap();
            fs::write(dir.join(STORE_FILE_NAME), b"stub-db").unwrap();
            fs::write(dir.join("timestamps.json"), b"[]").unwrap();
            fs::write(dir.join("exports/history.csv"), b"ts\n").unwrap();
            WalletRegistry::write_wallet_meta(dir, name, false, false, false, 0).unwrap();
        }
        assert_eq!(slug_a, "wallet-alpha");
        assert_eq!(slug_b, "wallet-beta");

        let wallets = reg.list_wallets();
        assert_eq!(wallets.len(), 2);

        // Path traversal and foreign directories must be rejected even if they contain wallet.redb.
        let foreign_dir = root.join("outside-wallet");
        fs::create_dir_all(&foreign_dir).unwrap();
        fs::write(foreign_dir.join(STORE_FILE_NAME), b"foreign").unwrap();
        let mut forged = wallets[0].clone();
        forged.dir_path = foreign_dir.clone();
        assert!(reg.delete_wallet(&forged).is_err());
        assert!(foreign_dir.exists());

        let mut traversal = wallets[0].clone();
        traversal.slug = "../outside-wallet".to_string();
        assert!(reg.delete_wallet(&traversal).is_err());
        assert!(foreign_dir.exists());

        // Legitimate deletion removes the entire wallet directory and leaves siblings intact.
        let alpha = wallets
            .iter()
            .find(|w| w.name == "Wallet Alpha")
            .unwrap()
            .clone();
        reg.delete_wallet(&alpha).expect("delete Wallet Alpha");
        assert!(!dir_a.exists());
        assert!(dir_b.exists());

        let remaining = reg.list_wallets();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name, "Wallet Beta");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wallet_delete_confirmation_is_case_insensitive_and_allows_quotes() {
        assert!(matches_wallet_delete_confirmation(
            "Restored Wallet",
            "Restored Wallet"
        ));
        assert!(matches_wallet_delete_confirmation(
            "restored wallet",
            "Restored Wallet"
        ));
        assert!(matches_wallet_delete_confirmation(
            "RESTORED WALLET",
            "Restored Wallet"
        ));
        assert!(matches_wallet_delete_confirmation(
            "\"Restored Wallet\"",
            "Restored Wallet"
        ));
        assert!(matches_wallet_delete_confirmation(
            "\"restored wallet\"",
            "Restored Wallet"
        ));
        assert!(matches_wallet_delete_confirmation(
            "  \" Restored Wallet \"  ",
            "Restored Wallet"
        ));
        assert!(matches_wallet_delete_confirmation(
            "'restored wallet'",
            "Restored Wallet"
        ));
        assert!(matches_wallet_delete_confirmation(
            "“Restored Wallet”",
            "Restored Wallet"
        ));
        assert!(!matches_wallet_delete_confirmation(
            "\"Restored Wallet",
            "Restored Wallet"
        ));
        assert!(!matches_wallet_delete_confirmation(
            "Restored Wallet 2",
            "Restored Wallet"
        ));
        assert!(!matches_wallet_delete_confirmation("", "Restored Wallet"));
        assert!(!matches_wallet_delete_confirmation("", ""));
    }
}
