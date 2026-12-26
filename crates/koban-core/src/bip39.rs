// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust BIP-39 English mnemonic generation, checksum verification, and
//! PBKDF2-HMAC-SHA512 master seed derivation (with optional BIP-39 passphrase).
//!
//! All intermediate mnemonic strings, entropy buffers, passphrases, and derived
//! 64-byte master seeds are wiped on drop via [`Zeroizing`] and [`SecretBytes`].

use icu_normalizer::DecomposingNormalizerBorrowed;
use pbkdf2::pbkdf2_hmac;
use purse_seed::SecretBytes;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::bip39_english::BIP39_ENGLISH_WORDS;

/// Recovery seed mnemonic format for newly generated wallets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeedFormat {
    /// 24-word BIP-39 English mnemonic (256-bit entropy, optional BIP-39
    /// passphrase, SLIP-0044 `m/44'/42'/0'`, compatible with Trezor & Ledger).
    #[default]
    Bip39Words24,
    /// Classic 33-word Decred PGP wordlist mnemonic (compatible with
    /// `dcrwallet` and Decrediton).
    PgpWords33,
}

impl SeedFormat {
    /// Integer code used by the Slint UI (`0 = 24-Word BIP-39`, `1 = 33-Word PGP`).
    #[must_use]
    pub const fn ui_code(self) -> i32 {
        match self {
            Self::Bip39Words24 => 0,
            Self::PgpWords33 => 1,
        }
    }

    /// Converts a Slint UI seed format code back into [`SeedFormat`].
    #[must_use]
    pub const fn from_ui_code(code: i32) -> Self {
        match code {
            1 => Self::PgpWords33,
            _ => Self::Bip39Words24,
        }
    }
}

/// Encodes `16`, `20`, `24`, `28`, or `32` bytes of raw entropy into a
/// `12`, `15`, `18`, `21`, or `24`-word BIP-39 English mnemonic word list.
///
/// # Errors
/// Returns an error if `entropy.len()` is not a valid BIP-39 entropy length.
pub fn entropy_to_bip39_words(entropy: &[u8]) -> Result<Vec<String>, String> {
    if !matches!(entropy.len(), 16 | 20 | 24 | 28 | 32) {
        return Err(format!(
            "invalid BIP-39 entropy length {} bytes (expected 16, 20, 24, 28, or 32)",
            entropy.len()
        ));
    }
    let mut hash = Zeroizing::new([0u8; 32]);
    Sha256::new_with_prefix(entropy).finalize_into((&mut *hash).into());

    let cs_bits = entropy.len() / 4; // 4..=8 checksum bits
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

/// Validates a BIP-39 English mnemonic (`12`, `15`, `18`, `21`, or `24` words)
/// against the canonical 2,048-word list and SHA-256 checksum, returning its
/// raw entropy bytes (`16`, `20`, `24`, `28`, or `32` bytes).
///
/// # Errors
/// Returns a redacted error string if word count, wordlist membership, or
/// checksum validation fails.
pub fn extract_bip39_entropy(mnemonic: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let (_canonical, entropy) = validate_bip39_mnemonic_inner(mnemonic)?;
    Ok(entropy)
}

/// Derives the 64-byte (`512-bit`) BIP-39 master seed corresponding to a
/// **Foundation Passport Prime** (`passport-decred`) wallet directly from the
/// device's 12- or 24-word Passport master seed backup and optional Decred
/// BIP-39 passphrase.
///
/// Reproduces KeyOS `os/security::GetAppSeed`:
/// 1. Validates the Passport master mnemonic and extracts raw master entropy.
/// 2. Computes `app_entropy = HMAC-SHA256(key = b"Decred Passport\0", msg = master_entropy)`.
/// 3. Encodes `app_entropy` as a 24-word BIP-39 mnemonic and expands with
///    PBKDF2-HMAC-SHA512 using `decred_passphrase`.
///
/// # Errors
/// Returns a redacted error if `master_mnemonic` is not a valid 12- or 24-word
/// BIP-39 phrase.
pub fn derive_passport_recovery_seed(
    master_mnemonic: &str,
    decred_passphrase: &str,
) -> Result<SecretBytes, String> {
    let master_entropy = extract_bip39_entropy(master_mnemonic)?;
    if !matches!(master_entropy.len(), 16 | 32) {
        return Err(
            "Passport Prime master seed must be a 12-word or 24-word BIP-39 phrase".to_string(),
        );
    }
    let app_entropy = Zeroizing::new(koban_hw::passport::derive_passport_app_entropy(
        &master_entropy,
    ));
    let mut words = entropy_to_bip39_words(&*app_entropy)?;
    let canonical = Zeroizing::new(words.join(" "));
    for w in &mut words {
        zeroize::Zeroize::zeroize(w);
    }
    Ok(derive_bip39_seed_from_canonical(
        canonical.as_str(),
        decred_passphrase,
    ))
}

/// Validates a BIP-39 English mnemonic (`12`, `15`, `18`, `21`, or `24` words)
/// against the canonical 2,048-word list and SHA-256 checksum, returning its
/// canonical NFKD-normalized lowercase space-separated phrase.
///
/// Error messages are strictly redacted and never quote user seed words.
///
/// # Errors
/// Returns a redacted error string if word count, wordlist membership, or
/// checksum validation fails.
pub fn validate_bip39_mnemonic(mnemonic: &str) -> Result<Zeroizing<String>, String> {
    let (canonical, _entropy) = validate_bip39_mnemonic_inner(mnemonic)?;
    Ok(canonical)
}

fn validate_bip39_mnemonic_inner(
    mnemonic: &str,
) -> Result<(Zeroizing<String>, Zeroizing<Vec<u8>>), String> {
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

    let cs_bits = word_count / 3; // 4..=8 bits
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

    Ok((canonical, entropy))
}

/// Derives the 64-byte (`512-bit`) BIP-39 master seed from an already-validated
/// canonical lowercase space-separated mnemonic and optional `passphrase` using
/// 2,048 rounds of PBKDF2-HMAC-SHA512.
#[must_use]
pub fn derive_bip39_seed_from_canonical(canonical_mnemonic: &str, passphrase: &str) -> SecretBytes {
    // Per BIP-39, passphrase is NFKD-normalized only (never trimmed or lowercased).
    let nfkd = DecomposingNormalizerBorrowed::new_nfkd();
    let norm_pass = Zeroizing::new(nfkd.normalize(passphrase).into_owned());
    let mut salt = Zeroizing::new(String::with_capacity(8 + norm_pass.len()));
    salt.push_str("mnemonic");
    salt.push_str(&norm_pass);

    let mut raw = Zeroizing::new([0u8; 64]);
    pbkdf2_hmac::<Sha512>(
        canonical_mnemonic.as_bytes(),
        salt.as_bytes(),
        2048,
        &mut *raw,
    );
    SecretBytes::from_slice(&*raw)
}

/// Validates a BIP-39 English mnemonic (`12`, `15`, `18`, `21`, or `24` words)
/// against the canonical 2,048-word list and SHA-256 checksum, then derives the
/// 64-byte (`512-bit`) BIP-39 master seed using 2,048 rounds of PBKDF2-HMAC-SHA512
/// over NFKD-normalized mnemonic and optional `passphrase`.
///
/// Error messages are strictly redacted and never quote user seed words.
///
/// # Errors
/// Returns a redacted error string if word count, wordlist membership, or
/// checksum validation fails.
pub fn validate_and_derive_bip39_seed(
    mnemonic: &str,
    passphrase: &str,
) -> Result<SecretBytes, String> {
    let canonical = validate_bip39_mnemonic(mnemonic)?;
    Ok(derive_bip39_seed_from_canonical(
        canonical.as_str(),
        passphrase,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn bip39_english_wordlist_matches_canonical_sha256() {
        let mut joined = BIP39_ENGLISH_WORDS.join("\n");
        joined.push('\n');
        let digest = Sha256::digest(joined.as_bytes());
        assert_eq!(
            hex_lower(&digest),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
    }

    #[test]
    fn bip39_matches_trezor_and_paper_dcr_pw_vector() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = validate_and_derive_bip39_seed(mnemonic, "TREZOR").expect("valid vector");
        assert_eq!(
            hex_lower(seed.as_bytes()),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );

        // Sloppy uppercase and whitespace must canonicalize to the exact same seed.
        let sloppy = "  ABANDON  abandon\nabandon\tabandon abandon abandon abandon abandon abandon abandon abandon ABOUT ";
        let seed2 = validate_and_derive_bip39_seed(sloppy, "TREZOR").expect("canonical vector");
        assert_eq!(seed.as_bytes(), seed2.as_bytes());
    }

    #[test]
    fn entropy_256_roundtrips_24_words_and_redacts_bad_words() {
        let entropy = [0x42u8; 32];
        let words = entropy_to_bip39_words(&entropy).expect("24 words");
        assert_eq!(words.len(), 24);
        let phrase = words.join(" ");
        let s_plain = validate_and_derive_bip39_seed(&phrase, "").expect("valid 24w");
        let s_pass = validate_and_derive_bip39_seed(&phrase, "my-secret").expect("valid 24w pass");
        assert_eq!(s_plain.len(), 64);
        assert_ne!(s_plain.as_bytes(), s_pass.as_bytes());

        // Bad word error must never echo the unknown token.
        let bad = phrase.replacen(&words[3], "notawordxyz", 1);
        let err = validate_and_derive_bip39_seed(&bad, "").unwrap_err();
        assert!(
            !err.contains("notawordxyz"),
            "error leaked input word: {err}"
        );
        assert!(err.contains("Word #4"));
    }

    #[test]
    fn passport_master_seed_recovery_matches_keyos_get_app_seed() {
        let master_phrase =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let master_entropy = extract_bip39_entropy(master_phrase).unwrap();
        assert_eq!(&*master_entropy, &[0u8; 16]);

        let recovered_seed = derive_passport_recovery_seed(master_phrase, "").unwrap();
        assert_eq!(recovered_seed.len(), 64);

        // Must match deriving directly from the 32-byte KeyOS AppSeed entropy.
        let app_entropy = koban_hw::passport::derive_passport_app_entropy(&master_entropy);
        let app_words = entropy_to_bip39_words(&app_entropy).unwrap();
        let direct_seed = validate_and_derive_bip39_seed(&app_words.join(" "), "").unwrap();
        assert_eq!(recovered_seed.as_bytes(), direct_seed.as_bytes());

        // Hidden wallet passphrase changes the derived seed.
        let hidden_seed = derive_passport_recovery_seed(master_phrase, "vault-42").unwrap();
        assert_ne!(recovered_seed.as_bytes(), hidden_seed.as_bytes());
    }
}
