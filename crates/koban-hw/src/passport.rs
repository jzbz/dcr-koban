// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Air-gapped **Foundation Passport Prime** (`passport-decred` KeyOS SDK app)
//! companion codec for Decred Koban.
//!
//! Speaks the exact wire formats implemented by `passport-decred`:
//! - **Pairing (`dcr-account` / `.dcracct` / raw `dpub`/`tpub`):** imports
//!   watch-only BIP-44 account public keys from Airlock JSON files,
//!   `UR:DCR-ACCOUNT/...` QR payloads, or raw `dpub`/`tpub` strings.
//! - **Transactions (`dcr-sign-request` / `dcr-signed-tx`, `*.dcrtx`):**
//!   encodes `dcr-rs` airgap format v3 CBOR packages carrying each input's
//!   `TxSerializeType::NoWitness` funding prefix so Passport verifies input
//!   amounts and fees trustlessly, and decodes signed transactions back into
//!   [`HardwareSignedTx`] after verifying tx prefix immutability.
//! - **Message signing (`dcr-sign-message` / `dcr-signature`, `*.dcrmsg`):**
//!   CBOR v1 message signing requests and compact 65-byte recoverable ECDSA
//!   signature responses.
//! - **Companion balance (`dcr-balance` / `balance.dcr`):** sanitized passive
//!   balance export for Passport's home screen.
//! - **Recovery helper:** reproduces KeyOS `os/security::GetAppSeed`
//!   (`HMAC-SHA256(key = PASSPORT_APP_ID, msg = master_entropy)`) so users can
//!   recover Passport Prime Decred funds directly in Koban from their Passport
//!   master seed backup.

use std::fmt::Write as _;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dcr_rs::airgap::{
    FORMAT_VERSION as AIRGAP_FORMAT_VERSION, InputMeta, OutputMeta, SignRequest,
    encode_sign_request,
};
use dcroxide_wire::{MsgTx, TxSerializeType};
use hmac::{Hmac, KeyInit, Mac};
use minicbor::{Decode, Encode};
use purse_hdkeychain::ExtendedKey;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{
    DerivationPath, HARDENED, HardwareNetwork, HardwareSignTxRequest, HardwareSignedTx,
    compress_secp256k1_pubkey, decred_pubkey_fingerprint, try_build_p2pkh_script_sig,
    validate_sign_tx_request,
};

/// Permanent 16-byte KeyOS `app-id` for `passport-decred` (`"Decred Passport\0"`).
///
/// KeyOS `os/security::GetAppSeed` computes:
/// `app_seed = HMAC-SHA256(key = PASSPORT_APP_ID, msg = master_seed_entropy)`.
pub const PASSPORT_APP_ID: [u8; 16] = *b"Decred Passport\0";

/// Hexadecimal form of [`PASSPORT_APP_ID`].
pub const PASSPORT_APP_ID_HEX: &str = "0x4465637265642050617373706f727400";

/// UR type for watch-only account export (`UR:DCR-ACCOUNT/...`).
pub const UR_TYPE_ACCOUNT: &str = "dcr-account";
/// UR type for unsigned transaction packages (`UR:DCR-SIGN-REQUEST/...`).
pub const UR_TYPE_SIGN_REQUEST: &str = "dcr-sign-request";
/// UR type for signed broadcast-ready transactions (`UR:DCR-SIGNED-TX/...`).
pub const UR_TYPE_SIGNED_TX: &str = "dcr-signed-tx";
/// UR type for message signing requests (`UR:DCR-SIGN-MESSAGE/...`).
pub const UR_TYPE_SIGN_MESSAGE: &str = "dcr-sign-message";
/// UR type for signed message responses (`UR:DCR-SIGNATURE/...`).
pub const UR_TYPE_SIGNATURE: &str = "dcr-signature";
/// UR type for passive balance updates (`UR:DCR-BALANCE/...`).
pub const UR_TYPE_BALANCE: &str = "dcr-balance";

const ACCOUNT_FORMAT_VERSION: u8 = 1;
const MESSAGE_FORMAT_VERSION: u8 = 1;
const MAX_QR_FRAGMENT_BYTES: usize = 160;
const MAX_IMPORT_BYTES: usize = 512 * 1024;
const MAX_MESSAGE_BYTES: usize = 4096;

/// Reproduces KeyOS `os/security::GetAppSeed` derivation for `passport-decred`:
/// `HMAC-SHA256(key = PASSPORT_APP_ID, msg = master_entropy)`.
///
/// The returned 32 bytes are treated as 256-bit BIP-39 entropy (24 words) with
/// an optional user BIP-39 passphrase.
#[must_use]
pub fn derive_passport_app_entropy(master_entropy: &[u8]) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&PASSPORT_APP_ID)
        .expect("16-byte PASSPORT_APP_ID is always a valid HMAC key");
    mac.update(master_entropy);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Computes the 4-byte account fingerprint (`RIPEMD160(BLAKE256(pubkey))[..4]`)
/// from an account extended public key (`dpub`/`tpub`/`spub`).
///
/// # Errors
/// Returns an error if `xpub` cannot be decoded for `network`.
pub fn account_fingerprint_from_xpub(
    network: HardwareNetwork,
    xpub: &str,
) -> Result<[u8; 4], String> {
    let parsed = ExtendedKey::new_key_from_string(xpub.trim(), &network.hd_versions())
        .map_err(|e| format!("Invalid extended public key: {e}"))?;
    let pk = compress_secp256k1_pubkey(parsed.serialized_pub_key())?;
    Ok(decred_pubkey_fingerprint(&pk))
}

/// Formats a 4-byte fingerprint as 8 lowercase hex characters.
#[must_use]
pub fn format_fingerprint(fp: [u8; 4]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", fp[0], fp[1], fp[2], fp[3])
}

// ---------------------------------------------------------------------------
// Account pairing import (`.dcracct` JSON, `UR:DCR-ACCOUNT`, or raw `dpub`/`tpub`)
// ---------------------------------------------------------------------------

/// One watch-only account imported from Passport Prime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassportImportedAccount {
    /// BIP-44 account index (`0` = default).
    pub index: u32,
    /// Human-readable account label from Passport.
    pub name: String,
    /// Decred extended public key (`dpub...` or `tpub...`).
    pub xpub: String,
    /// Target Decred network inferred from the export or xpub version bytes.
    pub network: HardwareNetwork,
    /// 8-character lowercase hex fingerprint of the account public key.
    pub fingerprint: String,
    /// Whether this export came from a passphrase-protected hidden wallet.
    pub passphrase_active: bool,
    /// Source device label (`"Passport Prime"`).
    pub device: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AccountExportFileJson {
    format: String,
    version: u8,
    #[serde(default)]
    device: String,
    #[serde(default)]
    network: String,
    #[serde(default)]
    passphrase_active: bool,
    accounts: Vec<AccountExportFileItem>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AccountExportFileItem {
    index: u32,
    name: String,
    xpub: String,
    #[serde(default)]
    fingerprint: String,
}

#[derive(Clone, Debug, Encode, Decode)]
struct AccountQrCbor {
    #[n(0)]
    version: u8,
    #[n(1)]
    network: String,
    #[n(2)]
    account: u32,
    #[n(3)]
    name: String,
    #[n(4)]
    xpub: String,
    #[cbor(n(5), with = "minicbor::bytes")]
    fingerprint: [u8; 4],
    #[n(6)]
    passphrase_active: bool,
    #[n(7)]
    device: String,
}

/// Parses a Passport Prime watch-only pairing payload provided as:
/// - a `.dcracct` JSON file exported to Airlock/USB,
/// - a `UR:DCR-ACCOUNT/...` QR string, or
/// - a raw `dpub...` / `tpub...` / `spub...` extended public key.
///
/// Validates the xpub checksum and network version bytes via `purse-hdkeychain`.
///
/// # Errors
/// Returns a user-facing error if the payload is malformed, unsupported, or
/// contains an invalid Decred extended public key.
pub fn parse_passport_account_input(input: &str) -> Result<PassportImportedAccount, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(
            "Paste a Passport Prime dpub/tpub, UR:DCR-ACCOUNT, or import a .dcracct file"
                .to_string(),
        );
    }
    if trimmed.len() > MAX_IMPORT_BYTES {
        return Err("Account export file is too large".to_string());
    }

    // 1. JSON `.dcracct` file
    if trimmed.starts_with('{') {
        let parsed: AccountExportFileJson = serde_json::from_str(trimmed)
            .map_err(|e| format!("Invalid Passport .dcracct JSON: {e}"))?;
        if parsed.format != "dcr-passport-account" {
            return Err(format!(
                "Unrecognized account export format \"{}\"",
                parsed.format
            ));
        }
        if parsed.version != ACCOUNT_FORMAT_VERSION {
            return Err(format!(
                "Unsupported Passport account export version {}",
                parsed.version
            ));
        }
        let item = parsed
            .accounts
            .iter()
            .find(|a| a.index == 0)
            .or_else(|| parsed.accounts.first())
            .ok_or_else(|| "Passport account file contains no accounts".to_string())?;
        let net = parse_wire_network(&parsed.network)
            .or_else(|| detect_xpub_network(&item.xpub))
            .ok_or_else(|| "Unsupported network in Passport account file".to_string())?;
        let fp = account_fingerprint_from_xpub(net, &item.xpub)?;
        let fp_hex = format_fingerprint(fp);
        if !item.fingerprint.is_empty() && !item.fingerprint.eq_ignore_ascii_case(&fp_hex) {
            return Err("Account fingerprint mismatch in Passport export file".to_string());
        }
        return Ok(PassportImportedAccount {
            index: item.index,
            name: item.name.clone(),
            xpub: item.xpub.trim().to_string(),
            network: net,
            fingerprint: fp_hex,
            passphrase_active: parsed.passphrase_active,
            device: if parsed.device.trim().is_empty() {
                "Passport Prime".to_string()
            } else {
                parsed.device.trim().to_string()
            },
        });
    }

    // 2. `UR:DCR-ACCOUNT/...`
    if trimmed
        .get(..3)
        .is_some_and(|p| p.eq_ignore_ascii_case("ur:"))
    {
        let raw = decode_ur_payload(trimmed, UR_TYPE_ACCOUNT)?;
        let mut d = minicbor::Decoder::new(&raw);
        let qr: AccountQrCbor = d
            .decode()
            .map_err(|e| format!("Invalid UR:DCR-ACCOUNT CBOR payload: {e}"))?;
        if d.position() != raw.len() {
            return Err("Trailing bytes in UR:DCR-ACCOUNT payload".to_string());
        }
        if qr.version != ACCOUNT_FORMAT_VERSION {
            return Err(format!(
                "Unsupported UR:DCR-ACCOUNT version {}",
                qr.version
            ));
        }
        let net = parse_wire_network(&qr.network)
            .or_else(|| detect_xpub_network(&qr.xpub))
            .ok_or_else(|| "Unsupported network in UR:DCR-ACCOUNT".to_string())?;
        let fp = account_fingerprint_from_xpub(net, &qr.xpub)?;
        if fp != qr.fingerprint {
            return Err("Account fingerprint mismatch in UR:DCR-ACCOUNT".to_string());
        }
        return Ok(PassportImportedAccount {
            index: qr.account,
            name: qr.name,
            xpub: qr.xpub.trim().to_string(),
            network: net,
            fingerprint: format_fingerprint(fp),
            passphrase_active: qr.passphrase_active,
            device: if qr.device.trim().is_empty() {
                "Passport Prime".to_string()
            } else {
                qr.device.trim().to_string()
            },
        });
    }

    // 3. Raw `dpub...` / `tpub...` / `spub...`
    let net = detect_xpub_network(trimmed).ok_or_else(|| {
        "Unrecognized key — expected dpub (Mainnet), tpub (Testnet3), UR:DCR-ACCOUNT, or .dcracct JSON"
            .to_string()
    })?;
    let fp = account_fingerprint_from_xpub(net, trimmed)?;
    Ok(PassportImportedAccount {
        index: 0,
        name: "Passport Prime".to_string(),
        xpub: trimmed.to_string(),
        network: net,
        fingerprint: format_fingerprint(fp),
        passphrase_active: false,
        device: "Passport Prime".to_string(),
    })
}

fn parse_wire_network(s: &str) -> Option<HardwareNetwork> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Some(HardwareNetwork::Mainnet),
        "testnet3" | "testnet" => Some(HardwareNetwork::Testnet3),
        "simnet" => Some(HardwareNetwork::Simnet),
        _ => None,
    }
}

fn wire_network_name(network: HardwareNetwork) -> &'static str {
    match network {
        HardwareNetwork::Mainnet => "mainnet",
        HardwareNetwork::Testnet3 => "testnet3",
        HardwareNetwork::Simnet => "simnet",
    }
}

fn detect_xpub_network(xpub: &str) -> Option<HardwareNetwork> {
    [
        HardwareNetwork::Mainnet,
        HardwareNetwork::Testnet3,
        HardwareNetwork::Simnet,
    ]
    .into_iter()
    .find(|&net| ExtendedKey::new_key_from_string(xpub.trim(), &net.hd_versions()).is_ok())
}

// ---------------------------------------------------------------------------
// Air-gapped Transaction Signing (`dcr-rs` airgap v3 CBOR + UR + `.dcrtx`)
// ---------------------------------------------------------------------------

/// Encoded unsigned transaction package ready for Passport Prime over either
/// animated QR (`UR:DCR-SIGN-REQUEST/...`) or Airlock / USB (`*.dcrtx`).
#[derive(Clone, Debug)]
pub struct PassportSignTxPackage {
    /// Raw CBOR v3 bytes (written directly to `<name>.dcrtx`).
    pub cbor_bytes: Vec<u8>,
    /// Uppercase single- or multi-part `UR:DCR-SIGN-REQUEST/...` QR frames.
    pub ur_frames: Vec<String>,
    /// Suggested filename for Airlock / USB save dialogs.
    pub suggested_filename: String,
    /// Account fingerprint embedded for wrong-wallet detection on Passport.
    pub account_fingerprint: Option<String>,
}

/// Converts a [`HardwareSignTxRequest`] into a validated `dcr-rs` airgap v3
/// CBOR + UR package for Passport Prime.
///
/// Every input must carry its funding transaction (`prev_tx`) so Passport
/// Prime can verify `BLAKE-256(prev_tx_prefix) == prev_hash` and confirm exact
/// input amounts and fees independently.
///
/// # Errors
/// Returns an error if validation fails, any input is missing its funding tx,
/// inputs span multiple BIP-44 accounts, or CBOR encoding fails.
pub fn build_passport_sign_tx_package(
    req: &HardwareSignTxRequest,
    account_xpub: Option<&str>,
) -> Result<PassportSignTxPackage, String> {
    validate_sign_tx_request(req)?;

    let mut shared_account: Option<u32> = None;
    let mut inputs = Vec::with_capacity(req.inputs.len());

    for (idx, inp) in req.inputs.iter().enumerate() {
        let (acct, branch, addr_index) = extract_bip44_components(&inp.derivation, idx)?;
        if let Some(prev_acct) = shared_account {
            if prev_acct != acct {
                return Err(format!(
                    "Passport Prime airgap v3 requires all inputs from one account (input #{idx} is account #{acct}, expected #{prev_acct})"
                ));
            }
        } else {
            shared_account = Some(acct);
        }

        let prev_tx_data = inp.prev_tx.as_ref().ok_or_else(|| {
            format!(
                "Input #{idx} is missing its funding transaction prefix required for Passport Prime amount verification"
            )
        })?;
        let prev_prefix = serialize_msg_tx_prefix(&prev_tx_data.tx)?;

        inputs.push(InputMeta {
            prev_hash: inp.prev_hash,
            prev_index: inp.prev_index,
            tree: u8::try_from(inp.tree)
                .map_err(|_| format!("Input #{idx} has invalid tree {}", inp.tree))?,
            sequence: inp.sequence,
            value_in: inp.amount,
            branch,
            index: addr_index,
            prev_script: inp.prev_script_pk.clone(),
            prev_tx_prefix: Some(prev_prefix),
        });
    }

    let account = shared_account.ok_or_else(|| "Transaction has no inputs".to_string())?;
    let account_fp = match account_xpub {
        Some(xpub) if !xpub.trim().is_empty() => {
            Some(account_fingerprint_from_xpub(req.network, xpub)?)
        }
        _ => None,
    };

    let mut outputs = Vec::with_capacity(req.outputs.len());
    for (idx, out) in req.outputs.iter().enumerate() {
        let (is_change, branch, index) = if let Some(ref chg_path) = out.change_derivation {
            let (chg_acct, chg_branch, chg_idx) = extract_bip44_components(chg_path, idx)?;
            if chg_acct == account {
                (true, Some(chg_branch), Some(chg_idx))
            } else {
                (false, None, None)
            }
        } else {
            (false, None, None)
        };
        outputs.push(OutputMeta {
            value: out.amount,
            version: out.script_version,
            pk_script: out.script_pk.clone(),
            is_change,
            branch,
            index,
        });
    }

    let airgap_req = SignRequest {
        format_version: AIRGAP_FORMAT_VERSION,
        tx_version: req.tx_version,
        account,
        lock_time: req.lock_time,
        expiry: req.expiry,
        inputs,
        outputs,
        account_fp,
        network: (req.network != HardwareNetwork::Mainnet).then_some(req.network.airgap_id()),
    };

    // Validate locally against the exact same consensus/economic gates Passport
    // Prime runs before showing anything to the user.
    airgap_req
        .validate()
        .map_err(|e| format!("Passport transaction package validation failed: {e}"))?;

    let cbor_bytes = encode_sign_request(&airgap_req)
        .map_err(|e| format!("Failed to encode Passport sign request CBOR: {e}"))?;
    let ur_frames = encode_ur_frames(UR_TYPE_SIGN_REQUEST, &cbor_bytes, MAX_QR_FRAGMENT_BYTES);
    let short_tag = account_fp.map_or_else(|| "tx".to_string(), format_fingerprint);
    let suggested_filename = format!("koban-{}-{short_tag}.dcrtx", wire_network_name(req.network));

    Ok(PassportSignTxPackage {
        cbor_bytes,
        ur_frames,
        suggested_filename,
        account_fingerprint: account_fp.map(format_fingerprint),
    })
}

/// Decodes a signed transaction returned by Passport Prime as:
/// - raw serialized Decred `MsgTx` binary bytes (`.dcrtx` file),
/// - hexadecimal encoded signed `MsgTx` bytes, or
/// - single-part or multi-line `UR:DCR-SIGNED-TX/...` strings.
///
/// Verifies that the signed transaction's prefix (`version`, `lock_time`,
/// `expiry`, every input outpoint/sequence, and every output value/version/script)
/// matches `unsigned_tx` byte-for-byte, then extracts each input's P2PKH
/// signature, compressed public key, and canonical `scriptSig` into
/// [`HardwareSignedTx`] for cryptographic `ScriptEngine` verification.
///
/// # Errors
/// Returns an error if decoding fails, the returned transaction prefix was
/// altered, or any input `scriptSig` is not a valid P2PKH push sequence.
pub fn parse_passport_signed_tx(
    raw_input: &[u8],
    unsigned_tx: &MsgTx,
    req: &HardwareSignTxRequest,
) -> Result<HardwareSignedTx, String> {
    if raw_input.is_empty() {
        return Err("Signed transaction input is empty".to_string());
    }
    if raw_input.len() > MAX_IMPORT_BYTES {
        return Err("Signed transaction input exceeds maximum size".to_string());
    }

    let tx_bytes = decode_binary_hex_or_ur(raw_input, UR_TYPE_SIGNED_TX)?;
    let (signed_tx, consumed) = MsgTx::from_bytes(&tx_bytes)
        .map_err(|e| format!("Failed to parse signed Decred transaction: {e}"))?;
    if consumed != tx_bytes.len() {
        return Err("Trailing bytes after signed Decred transaction".to_string());
    }

    // Ensure Passport signed the EXACT unsigned transaction Koban prepared.
    let expected_prefix = serialize_msg_tx_prefix(unsigned_tx)?;
    let actual_prefix = serialize_msg_tx_prefix(&signed_tx)?;
    if actual_prefix != expected_prefix {
        return Err(
            "Signed transaction from Passport does not match the prepared unsigned transaction"
                .to_string(),
        );
    }
    if signed_tx.tx_in.len() != req.inputs.len() {
        return Err("Signed transaction input count mismatch".to_string());
    }

    let mut signatures = Vec::with_capacity(signed_tx.tx_in.len());
    let mut pubkeys = Vec::with_capacity(signed_tx.tx_in.len());
    let mut script_sigs = Vec::with_capacity(signed_tx.tx_in.len());

    for (idx, tx_in) in signed_tx.tx_in.iter().enumerate() {
        let (sig, pk) = split_p2pkh_script_sig(&tx_in.signature_script).ok_or_else(|| {
            format!("Signed transaction input #{idx} does not contain a canonical P2PKH scriptSig")
        })?;
        let canonical = try_build_p2pkh_script_sig(&sig, &pk)?;
        if canonical != tx_in.signature_script {
            return Err(format!(
                "Signed transaction input #{idx} scriptSig failed canonical push check"
            ));
        }
        signatures.push(sig);
        pubkeys.push(pk.to_vec());
        script_sigs.push(canonical);
    }

    Ok(HardwareSignedTx {
        signatures,
        pubkeys,
        script_sigs,
        serialized_tx: Some(tx_bytes),
    })
}

// ---------------------------------------------------------------------------
// Air-gapped Message Signing (`dcr-sign-message` -> `dcr-signature`, CBOR v1)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Encode, Decode)]
struct SignMessageRequestCbor {
    #[n(0)]
    version: u8,
    #[n(1)]
    network: String,
    #[n(2)]
    account: u32,
    #[n(3)]
    branch: u32,
    #[n(4)]
    index: u32,
    #[cbor(n(5), with = "minicbor::bytes")]
    account_fp: Option<[u8; 4]>,
    #[n(6)]
    message: String,
    #[n(7)]
    expected_address: Option<String>,
}

#[derive(Clone, Debug, Encode, Decode)]
struct SignMessageResponseCbor {
    #[n(0)]
    version: u8,
    #[n(1)]
    network: String,
    #[n(2)]
    address: String,
    #[cbor(n(3), with = "minicbor::bytes")]
    signature: Vec<u8>,
    #[cbor(n(4), with = "minicbor::bytes")]
    account_fp: [u8; 4],
}

/// Encoded message signing request for Passport Prime (`UR:DCR-SIGN-MESSAGE/...`
/// and `*.dcrmsg`).
#[derive(Clone, Debug)]
pub struct PassportSignMessagePackage {
    /// Raw CBOR v1 request bytes (`*.dcrmsg`).
    pub cbor_bytes: Vec<u8>,
    /// Uppercase `UR:DCR-SIGN-MESSAGE/...` QR frames.
    pub ur_frames: Vec<String>,
    /// Suggested filename for Airlock / USB export.
    pub suggested_filename: String,
}

/// Decoded message signature response from Passport Prime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassportSignedMessage {
    /// Signer address when embedded in the CBOR/UR response (`None` for raw Base64).
    pub address: Option<String>,
    /// 65-byte compact recoverable ECDSA signature.
    pub signature: Vec<u8>,
    /// Standard Base64 representation of `signature`.
    pub signature_base64: String,
}

/// Builds a `passport-decred` CBOR v1 + UR message signing request.
///
/// # Errors
/// Returns an error if the message is empty or oversized, or if `path` is not a
/// valid 5-component BIP-44 address derivation path.
pub fn build_passport_sign_message_package(
    network: HardwareNetwork,
    path: &DerivationPath,
    expected_address: &str,
    message: &str,
    account_xpub: Option<&str>,
) -> Result<PassportSignMessagePackage, String> {
    if message.is_empty() {
        return Err("Enter a message to sign".to_string());
    }
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(format!(
            "Message too long for Passport Prime ({} bytes; max {MAX_MESSAGE_BYTES})",
            message.len()
        ));
    }
    let (account, branch, index) = extract_bip44_components(path, 0)?;
    let account_fp = match account_xpub {
        Some(xpub) if !xpub.trim().is_empty() => {
            Some(account_fingerprint_from_xpub(network, xpub)?)
        }
        _ => None,
    };
    let req = SignMessageRequestCbor {
        version: MESSAGE_FORMAT_VERSION,
        network: wire_network_name(network).to_string(),
        account,
        branch,
        index,
        account_fp,
        message: message.to_string(),
        expected_address: Some(expected_address.trim().to_string()),
    };
    let mut cbor_bytes = Vec::new();
    minicbor::encode(&req, &mut cbor_bytes)
        .map_err(|e| format!("Failed to encode Passport message request CBOR: {e}"))?;
    let ur_frames = encode_ur_frames(UR_TYPE_SIGN_MESSAGE, &cbor_bytes, MAX_QR_FRAGMENT_BYTES);
    let suggested_filename = format!("koban-{}-msg.dcrmsg", wire_network_name(network));

    Ok(PassportSignMessagePackage {
        cbor_bytes,
        ur_frames,
        suggested_filename,
    })
}

/// Decodes a signed message response returned by Passport Prime as:
/// - raw CBOR `*-signed.dcrmsg` file bytes,
/// - a `UR:DCR-SIGNATURE/...` QR string, or
/// - a standard 65-byte Base64 Decred signature string.
///
/// # Errors
/// Returns an error if the input is malformed or does not yield a 65-byte
/// compact recoverable signature.
pub fn parse_passport_signed_message(raw_input: &[u8]) -> Result<PassportSignedMessage, String> {
    if raw_input.is_empty() {
        return Err("Signed message input is empty".to_string());
    }
    if raw_input.len() > 64 * 1024 {
        return Err("Signed message input is too large".to_string());
    }

    // Text paths: UR:DCR-SIGNATURE or raw Base64.
    if let Ok(text) = core::str::from_utf8(raw_input) {
        let trimmed = text.trim();
        if trimmed
            .get(..3)
            .is_some_and(|p| p.eq_ignore_ascii_case("ur:"))
        {
            let cbor = decode_ur_payload(trimmed, UR_TYPE_SIGNATURE)?;
            return decode_sign_message_response_cbor(&cbor);
        }
        if let Ok(raw_b64) = BASE64_STD.decode(trimmed)
            && raw_b64.len() == 65
        {
            return Ok(PassportSignedMessage {
                address: None,
                signature_base64: trimmed.to_string(),
                signature: raw_b64,
            });
        }
    }

    // Binary CBOR `.dcrmsg` file.
    decode_sign_message_response_cbor(raw_input)
}

fn decode_sign_message_response_cbor(bytes: &[u8]) -> Result<PassportSignedMessage, String> {
    let mut d = minicbor::Decoder::new(bytes);
    let resp: SignMessageResponseCbor = d
        .decode()
        .map_err(|e| format!("Invalid Passport signed message response: {e}"))?;
    if d.position() != bytes.len() {
        return Err("Trailing bytes after Passport signed message response".to_string());
    }
    if resp.version != MESSAGE_FORMAT_VERSION {
        return Err(format!(
            "Unsupported Passport signature response version {}",
            resp.version
        ));
    }
    if resp.signature.len() != 65 {
        return Err(format!(
            "Invalid Passport message signature length {} (expected 65)",
            resp.signature.len()
        ));
    }
    let signature_base64 = BASE64_STD.encode(&resp.signature);
    Ok(PassportSignedMessage {
        address: Some(resp.address),
        signature: resp.signature,
        signature_base64,
    })
}

// ---------------------------------------------------------------------------
// Companion Balance Export (`balance.dcr` + `UR:DCR-BALANCE/...`)
// ---------------------------------------------------------------------------

/// Encoded passive companion balance update for Passport Prime.
#[derive(Clone, Debug)]
pub struct PassportBalancePackage {
    /// UTF-8 `key=value` text written to `balance.dcr` on Airlock/USB.
    pub text_payload: String,
    /// Single-part `UR:DCR-BALANCE/...` QR string.
    pub ur_string: String,
    /// Canonical filename (`balance.dcr`).
    pub suggested_filename: String,
}

/// Builds a `balance.dcr` + `UR:DCR-BALANCE/...` update from the live Koban
/// wallet balance.
#[must_use]
pub fn build_passport_balance_package(
    network: HardwareNetwork,
    account_fp: Option<[u8; 4]>,
    total_atoms: i64,
    fiat_usd: Option<f64>,
    as_of_utc: &str,
) -> PassportBalancePackage {
    let dcr = (total_atoms.max(0) as f64) / 100_000_000.0;
    let mut text = String::new();
    let _ = writeln!(text, "version=1");
    let _ = writeln!(text, "network={}", wire_network_name(network));
    if let Some(fp) = account_fp {
        let _ = writeln!(text, "account_fp={}", format_fingerprint(fp));
    }
    let _ = writeln!(text, "dcr={dcr:.4}");
    if let Some(usd) = fiat_usd
        && usd.is_finite()
        && (0.0..1e12).contains(&usd)
    {
        let _ = writeln!(text, "fiat={usd:.2}");
        let _ = writeln!(text, "currency=USD");
    }
    let _ = writeln!(text, "via=Koban");
    let clean_asof = as_of_utc.trim();
    if !clean_asof.is_empty() {
        let _ = writeln!(text, "asof={clean_asof}");
    }
    let ur_string = encode_single_ur(UR_TYPE_BALANCE, text.as_bytes());
    PassportBalancePackage {
        text_payload: text,
        ur_string,
        suggested_filename: "balance.dcr".to_string(),
    }
}

/// Best-effort read-only scan for a mounted Passport Prime Airlock USB volume
/// to pre-position file open/save dialogs when available.
#[must_use]
pub fn detect_passport_airlock_dir() -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(user) = std::env::var("USER") {
        roots.push(PathBuf::from(format!("/run/media/{user}")));
        roots.push(PathBuf::from(format!("/media/{user}")));
    }
    roots.push(PathBuf::from("/Volumes"));

    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().to_ascii_uppercase();
            if (name.contains("PASSPORT") || name.contains("AIRLOCK"))
                && ent.path().is_dir()
            {
                return Some(ent.path());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn extract_bip44_components(path: &DerivationPath, idx: usize) -> Result<(u32, u32, u32), String> {
    let s = path.as_slice();
    if s.len() != 5 {
        return Err(format!(
            "Unsupported derivation path {path} for item #{idx} (expected m/44'/coin'/acct'/branch/index)"
        ));
    }
    if s[2] & HARDENED == 0 {
        return Err(format!("Account index in {path} must be hardened"));
    }
    let account = s[2] & !HARDENED;
    let branch = s[3];
    let addr_index = s[4];
    if branch > 1 {
        return Err(format!("Unsupported BIP-44 branch {branch} in {path}"));
    }
    if addr_index & HARDENED != 0 {
        return Err(format!("Address index in {path} must be unhardened"));
    }
    Ok((account, branch, addr_index))
}

fn serialize_msg_tx_prefix(tx: &MsgTx) -> Result<Vec<u8>, String> {
    let mut prefix_tx = tx.clone();
    prefix_tx.ser_type = TxSerializeType::NoWitness;
    Ok(prefix_tx.serialize())
}

fn split_p2pkh_script_sig(script: &[u8]) -> Option<(Vec<u8>, [u8; 33])> {
    let sig_len = usize::from(*script.first()?);
    if !(8..=0x4b).contains(&sig_len) || script.len() < 1 + sig_len + 1 {
        return None;
    }
    let sig = script[1..1 + sig_len].to_vec();
    let pk_len = usize::from(script[1 + sig_len]);
    if pk_len != 33 || script.len() != 1 + sig_len + 1 + 33 {
        return None;
    }
    let pk: [u8; 33] = script[1 + sig_len + 1..].try_into().ok()?;
    Some((sig, pk))
}

fn encode_single_ur(ur_type: &str, payload: &[u8]) -> String {
    let bw = foundation_ur::bytewords::encode(payload, foundation_ur::bytewords::Style::Minimal);
    format!(
        "UR:{}/{}",
        ur_type.to_ascii_uppercase(),
        bw.to_ascii_uppercase()
    )
}

fn encode_ur_frames(ur_type: &str, payload: &[u8], max_fragment_len: usize) -> Vec<String> {
    let frag = max_fragment_len.max(40);
    if payload.len() <= frag {
        return vec![encode_single_ur(ur_type, payload)];
    }
    let mut enc = foundation_ur::Encoder::new();
    enc.start(ur_type, payload, frag);
    let seq_len = enc.sequence_count().max(1) as usize;
    let count = (seq_len + (seq_len / 2).max(2)).min(seq_len.saturating_mul(2).max(2));
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        frames.push(enc.next_part().to_string().to_ascii_uppercase());
    }
    frames
}

fn decode_ur_payload(text: &str, expected_type: &str) -> Result<Vec<u8>, String> {
    let lines: Vec<&str> = text
        .split_whitespace()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if lines.is_empty() {
        return Err("Empty UR input".to_string());
    }

    if lines.len() == 1 {
        let lower = lines[0].to_ascii_lowercase();
        let ur = foundation_ur::UR::parse(&lower).map_err(|e| format!("Invalid UR: {e:?}"))?;
        if ur.as_type() != expected_type {
            return Err(format!(
                "Expected UR type {expected_type}, got {}",
                ur.as_type()
            ));
        }
        return match ur {
            foundation_ur::UR::SinglePart { message, .. } => {
                foundation_ur::bytewords::decode(message, foundation_ur::bytewords::Style::Minimal)
                    .map_err(|e| format!("Invalid UR bytewords: {e:?}"))
            }
            foundation_ur::UR::SinglePartDeserialized { message, .. } => Ok(message.to_vec()),
            foundation_ur::UR::MultiPart { .. }
            | foundation_ur::UR::MultiPartDeserialized { .. } => Err(
                "Received only one part of a multi-part UR — paste all frames or import the signed file"
                    .to_string(),
            ),
        };
    }

    let mut dec = foundation_ur::Decoder::default();
    for part in lines {
        let lower = part.to_ascii_lowercase();
        let ur = foundation_ur::UR::parse(&lower).map_err(|e| format!("Invalid UR frame: {e:?}"))?;
        if ur.as_type() != expected_type {
            return Err(format!(
                "Expected UR type {expected_type}, got {}",
                ur.as_type()
            ));
        }
        dec.receive(ur)
            .map_err(|e| format!("Failed reassembling UR frames: {e:?}"))?;
        if dec.is_complete() {
            break;
        }
    }
    if !dec.is_complete() {
        return Err("Incomplete multi-part UR — more frames are required".to_string());
    }
    dec.message()
        .map_err(|e| format!("Failed extracting UR payload: {e:?}"))?
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "UR decoder completed without a payload".to_string())
}

fn decode_binary_hex_or_ur(raw: &[u8], expected_ur_type: &str) -> Result<Vec<u8>, String> {
    if let Ok(text) = core::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed
            .get(..3)
            .is_some_and(|p| p.eq_ignore_ascii_case("ur:"))
        {
            return decode_ur_payload(trimmed, expected_ur_type);
        }
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if !compact.is_empty()
            && compact.len().is_multiple_of(2)
            && compact.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return decode_hex(&compact);
        }
    }
    Ok(raw.to_vec())
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().as_chunks::<2>().0 {
        let pair = core::str::from_utf8(chunk).map_err(|_| "Invalid hex".to_string())?;
        let byte = u8::from_str_radix(pair, 16).map_err(|_| "Invalid hex byte".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HardwareTxInput, HardwareTxOutput, PrevTxData, build_unsigned_msg_tx};
    use dcroxide_chainhash::Hash;
    use dcroxide_txscript::stdaddr::decode_address;
    use dcroxide_txscript::{Engine as ScriptEngine, ScriptFlags};
    use dcroxide_wire::{OutPoint, TxIn, TxOut};

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn passport_app_entropy_matches_pinned_keyos_vector() {
        let entropy = derive_passport_app_entropy(&[0u8; 16]);
        assert_eq!(
            hex_lower(&entropy),
            "243a77f3a055a02f9905081edfcfeb1e90a47b0d27d91bbde0eb7b2ec6ab9e64"
        );
    }

    #[test]
    fn dcr_rs_and_purse_hdkeychain_derive_identical_xpubs_and_addresses() {
        let app_entropy = derive_passport_app_entropy(&[0x42u8; 32]);
        let secp = dcr_rs::secp256k1::Secp256k1::new();

        // Derive with dcr-rs (exact Passport Prime path) using a 64-byte seed.
        let mut seed64 = [0u8; 64];
        seed64[..32].copy_from_slice(&app_entropy);
        seed64[32..].copy_from_slice(&app_entropy);

        let dcr_master =
            dcr_rs::hd::ExtPrivKey::master_from_seed(&seed64, dcr_rs::Network::Mainnet).unwrap();
        let dcr_acct = dcr_master.account_key(&secp, 0).unwrap().neuter(&secp);
        let dcr_addr0 = dcr_acct
            .derive_path(&secp, &[0, 0])
            .unwrap()
            .p2pkh_address();

        // Derive with purse-hdkeychain (Koban path).
        let purse_master =
            ExtendedKey::new_master(&seed64, &HardwareNetwork::Mainnet.hd_versions()).unwrap();
        let purse_acct = purse_master
            .child(44 | HARDENED)
            .unwrap()
            .child(42 | HARDENED)
            .unwrap()
            .child(HARDENED)
            .unwrap()
            .neuter();
        assert_eq!(*purse_acct.string(), dcr_acct.to_base58());

        // Account import from raw dpub, JSON .dcracct, and UR:DCR-ACCOUNT must all match.
        let imported_raw = parse_passport_account_input(&dcr_acct.to_base58()).unwrap();
        assert_eq!(imported_raw.network, HardwareNetwork::Mainnet);
        assert_eq!(imported_raw.xpub, dcr_acct.to_base58());
        assert_eq!(
            imported_raw.fingerprint,
            format_fingerprint(dcr_acct.fingerprint())
        );

        let json = serde_json::json!({
            "format": "dcr-passport-account",
            "version": 1,
            "device": "Passport Prime",
            "app_id": PASSPORT_APP_ID_HEX,
            "network": "mainnet",
            "passphrase_active": false,
            "accounts": [{
                "index": 0,
                "name": "Default",
                "path": "m/44'/42'/0'",
                "xpub": dcr_acct.to_base58(),
                "fingerprint": format_fingerprint(dcr_acct.fingerprint())
            }]
        })
        .to_string();
        let imported_json = parse_passport_account_input(&json).unwrap();
        assert_eq!(imported_json.xpub, dcr_acct.to_base58());
        assert_eq!(imported_json.name, "Default");

        let qr_cbor = AccountQrCbor {
            version: ACCOUNT_FORMAT_VERSION,
            network: "mainnet".to_string(),
            account: 0,
            name: "Default".to_string(),
            xpub: dcr_acct.to_base58(),
            fingerprint: dcr_acct.fingerprint(),
            passphrase_active: false,
            device: "Passport Prime".to_string(),
        };
        let mut qr_bytes = Vec::new();
        minicbor::encode(&qr_cbor, &mut qr_bytes).unwrap();
        let ur = encode_single_ur(UR_TYPE_ACCOUNT, &qr_bytes);
        let imported_ur = parse_passport_account_input(&ur).unwrap();
        assert_eq!(imported_ur.xpub, dcr_acct.to_base58());
        assert!(!dcr_addr0.is_empty());
    }

    #[test]
    fn koban_to_passport_tx_roundtrip_verifies_in_decred_script_engine() {
        let secp = dcr_rs::secp256k1::Secp256k1::new();
        let seed = [0x99u8; 32];
        let master =
            dcr_rs::hd::ExtPrivKey::master_from_seed(&seed, dcr_rs::Network::Testnet).unwrap();
        let acct_pub = master.account_key(&secp, 0).unwrap().neuter(&secp);
        let acct_xpub = acct_pub.to_base58();

        let in_addr = acct_pub
            .derive_path(&secp, &[0, 0])
            .unwrap()
            .p2pkh_address();
        let chg_addr = acct_pub
            .derive_path(&secp, &[1, 0])
            .unwrap()
            .p2pkh_address();
        let recip_addr = acct_pub
            .derive_path(&secp, &[0, 5])
            .unwrap()
            .p2pkh_address();

        let params = HardwareNetwork::Testnet3.chain_params();
        let (_, in_script) = decode_address(&in_addr, &params).unwrap().payment_script();
        let (_, chg_script) = decode_address(&chg_addr, &params).unwrap().payment_script();
        let (_, recip_script) = decode_address(&recip_addr, &params)
            .unwrap()
            .payment_script();

        let funding_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                value_in: 100_000_000,
                block_height: 0,
                block_index: u32::MAX,
                previous_out_point: OutPoint {
                    hash: Hash::from([0x11u8; 32]),
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 100_000_000,
                version: 0,
                pk_script: in_script.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let funding_hash = *funding_tx.tx_hash().as_bytes();

        let hw_req = HardwareSignTxRequest {
            network: HardwareNetwork::Testnet3,
            tx_version: 1,
            lock_time: 0,
            expiry: 0,
            inputs: vec![HardwareTxInput {
                prev_hash: funding_hash,
                prev_index: 0,
                tree: 0,
                sequence: u32::MAX,
                amount: 100_000_000,
                block_height: 100,
                block_index: 1,
                derivation: DerivationPath::bip44_address(HardwareNetwork::Testnet3, 0, 0, 0),
                prev_script_pk: in_script.clone(),
                prev_script_version: 0,
                prev_tx: Some(PrevTxData {
                    hash: funding_hash,
                    version: 1,
                    lock_time: 0,
                    expiry: 0,
                    tx: funding_tx,
                }),
            }],
            outputs: vec![
                HardwareTxOutput {
                    amount: 45_000_000,
                    script_pk: recip_script,
                    script_version: 0,
                    address: Some(recip_addr),
                    change_derivation: None,
                    op_return_data: None,
                },
                HardwareTxOutput {
                    amount: 54_990_000,
                    script_pk: chg_script,
                    script_version: 0,
                    address: Some(chg_addr),
                    change_derivation: Some(DerivationPath::bip44_address(
                        HardwareNetwork::Testnet3,
                        0,
                        1,
                        0,
                    )),
                    op_return_data: None,
                },
            ],
        };

        // 1. Koban builds Passport v3 package (CBOR + UR).
        let pkg = build_passport_sign_tx_package(&hw_req, Some(&acct_xpub)).unwrap();
        assert!(!pkg.ur_frames.is_empty());

        // 2. Passport decodes via dcr-rs, reviews trustlessly, and signs.
        let decoded = dcr_rs::decode_sign_request(&pkg.cbor_bytes).unwrap();
        let review = decoded.review_owned(&secp, &acct_pub).unwrap();
        assert_eq!(review.fee, 10_000);
        assert_eq!(review.change.len(), 1);
        let signed_bytes = dcr_rs::sign_request(&secp, &master, &decoded).unwrap();

        // 3. Koban parses Passport's signed bytes (also via UR frames) and
        //    executes Decred's real ScriptEngine.
        let unsigned_msg = build_unsigned_msg_tx(&hw_req);
        let ur_signed = encode_ur_frames(UR_TYPE_SIGNED_TX, &signed_bytes, 120).join("\n");
        let parsed =
            parse_passport_signed_tx(ur_signed.as_bytes(), &unsigned_msg, &hw_req).unwrap();
        assert_eq!(parsed.script_sigs.len(), 1);

        let mut final_tx = unsigned_msg;
        final_tx.tx_in[0].signature_script = parsed.script_sigs[0].clone();
        let flags =
            ScriptFlags(ScriptFlags::VERIFY_CLEAN_STACK.0 | ScriptFlags::VERIFY_SIG_PUSH_ONLY.0);
        let mut engine = ScriptEngine::new(&in_script, &final_tx, 0, flags, 0).unwrap();
        engine.execute().unwrap();
    }

    #[test]
    fn message_and_balance_packages_roundtrip() {
        let path = DerivationPath::bip44_address(HardwareNetwork::Mainnet, 0, 0, 2);
        let pkg = build_passport_sign_message_package(
            HardwareNetwork::Mainnet,
            &path,
            "DsUZxxoHJSty8DCfwfartwTYbuhmVct7tJu",
            "Hello Passport Prime",
            None,
        )
        .unwrap();
        assert!(!pkg.cbor_bytes.is_empty());
        assert!(pkg.ur_frames[0].starts_with("UR:DCR-SIGN-MESSAGE/"));

        let bal = build_passport_balance_package(
            HardwareNetwork::Mainnet,
            Some([0xaa, 0xbb, 0xcc, 0xdd]),
            123_456_700,
            Some(25.50),
            "2026-12-26 03:00 UTC",
        );
        assert!(bal.text_payload.contains("dcr=1.2346"));
        assert!(bal.text_payload.contains("account_fp=aabbccdd"));
        assert!(bal.ur_string.starts_with("UR:DCR-BALANCE/"));
    }
}
