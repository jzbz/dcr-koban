// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! **Keystone 3 Pro** hardware wallet protocol and transports for Decred Koban.
//!
//! Supports both **Air-Gapped BC-UR QR / file** workflows and direct **USB
//! EAPDU** communication (VID `0x1209`, PID `0x3001`, vendor interface `0xFF`)
//! across both Multi-Coins and Cypherpunk Keystone 3 Pro firmware builds:
//!
//! - **Pairing (`UR:DCR-ACCOUNTS/...`, raw `dpub`/`tpub`, or USB `CMD_GET_DEVICE_USB_PUBKEY`):**
//!   supports Mainnet accounts `0..4` (`m/44'/42'/a'`) and Testnet3 accounts
//!   `0..4` (`m/44'/1'/a'`).
//! - **Transaction signing (`UR:DCR-SIGN-REQUEST/...` -> `UR:DCR-SIGNED-TX/...`):**
//!   encodes `dcr-rs` air-gap v3 + network pinning CBOR inside Keystone's
//!   `ur-registry` `{ 1: bytes }` wrapper, supporting regular P2PKH sends,
//!   zero-value `OP_RETURN` memos, `SStx` ticket purchases, and mature
//!   stake-tree (`OP_SSTXCHANGE`, `OP_SSGEN`, `OP_SSRTX`) spends.
//! - **Message signing (`UR:DCR-SIGN-MESSAGE/...` -> `UR:DCR-SIGNATURE/...`):**
//!   encodes `dcr-rs` `MessageSignRequest` v1 inside `{ 1: bytes }` and decodes
//!   the 65-byte compact recoverable BLAKE-256 ECDSA signature.

use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dcr_rs::airgap::{
    FORMAT_VERSION as AIRGAP_FORMAT_VERSION, InputMeta, MESSAGE_FORMAT_VERSION, MessageSignRequest,
    OutputMeta, SignRequest, encode_message_sign_request, encode_sign_request,
};
use dcroxide_wire::{MsgTx, TxSerializeType};
use nusb::MaybeFuture as _;
use nusb::descriptors::TransferType;
use nusb::transfer::{Buffer, Bulk, Direction, In, Interrupt, Out, TransferError};
use purse_hdkeychain::ExtendedKey;
use serde::Deserialize;

use crate::{
    DerivationPath, HARDENED, HardwareDeviceInfo, HardwareNetwork, HardwareSignTxRequest,
    HardwareSignedTx, HardwareSigner, HardwareTransportKind, HardwareVendor,
    compress_secp256k1_pubkey, decred_pubkey_fingerprint, try_build_p2pkh_script_sig,
    validate_sign_tx_request,
};

/// Keystone 3 Pro USB Vendor ID (`0x1209`, pid.codes).
pub const KEYSTONE_USB_VID: u16 = 0x1209;
/// Keystone 3 Pro USB Product ID (`0x3001`).
pub const KEYSTONE_USB_PID: u16 = 0x3001;

/// BC-UR type for Keystone Decred transaction sign requests (`UR:DCR-SIGN-REQUEST/...`).
pub const UR_TYPE_DCR_SIGN_REQUEST: &str = "dcr-sign-request";
/// BC-UR type for Keystone Decred signed transactions (`UR:DCR-SIGNED-TX/...`).
pub const UR_TYPE_DCR_SIGNED_TX: &str = "dcr-signed-tx";
/// BC-UR type for Keystone Decred message sign requests (`UR:DCR-SIGN-MESSAGE/...`).
pub const UR_TYPE_DCR_SIGN_MESSAGE: &str = "dcr-sign-message";
/// BC-UR type for Keystone Decred message signatures (`UR:DCR-SIGNATURE/...`).
pub const UR_TYPE_DCR_SIGNATURE: &str = "dcr-signature";
/// BC-UR type for Keystone Decred multi-account pairing exports (`UR:DCR-ACCOUNTS/...`).
pub const UR_TYPE_DCR_ACCOUNTS: &str = "dcr-accounts";

/// Default BC-UR fragment payload length for animated QR display on desktop.
pub const DEFAULT_QR_FRAGMENT_BYTES: usize = 160;
/// Consensus maximum inputs in a Decred `SStx` ticket purchase (`64`).
pub const MAX_SSTX_INPUTS: usize = dcr_rs::airgap::MAX_INPUTS_PER_SSTX;

const MAX_IMPORT_BYTES: usize = 512 * 1024;
const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const MAX_ACCOUNTS_ENTRIES: u64 = 64;
const MAX_UR_LINES: usize = 2048;
/// Minimum non-dust `OP_SSTXCHANGE` output amount (atoms) at default 10,000 atoms/kB relay fee.
const SSTX_CHANGE_DUST_THRESHOLD: i64 = 6_030;

// EAPDU framing constants matching `eapdu_protocol_parser.h`.
const EAPDU_CLA: u8 = 0x00;
const EAPDU_PACKET_SIZE: usize = 64;
const EAPDU_HEADER_SIZE: usize = 9;
const EAPDU_MAX_REQ_DATA: usize = EAPDU_PACKET_SIZE - EAPDU_HEADER_SIZE; // 55
const EAPDU_RSP_STATUS_LEN: usize = 2;
const MAX_EAPDU_REQUEST_PACKETS: usize = 200; // Matches firmware `EAPDU_MAX_PACKETS` (11,000 bytes)
const MAX_EAPDU_RESPONSE_PACKETS: usize = 512;

const CMD_RESOLVE_UR: u16 = 2;
const CMD_CHECK_LOCK_STATUS: u16 = 3;
const CMD_GET_DEVICE_INFO: u16 = 5;
const CMD_GET_DEVICE_USB_PUBKEY: u16 = 6;

const RSP_SUCCESS_CODE: u16 = 0;
const PRS_PARSING_REJECTED: u16 = 4;
const PRS_PARSING_ERROR: u16 = 5;
const PRS_PARSING_DISALLOWED: u16 = 6;
const PRS_PARSING_UNMATCHED: u16 = 7;
const PRS_PARSING_MISMATCHED_WALLET: u16 = 8;
const PRS_PARSING_VERIFY_PASSWORD_ERROR: u16 = 9;

const USB_IO_TIMEOUT: Duration = Duration::from_secs(5);
const USB_USER_APPROVAL_TIMEOUT: Duration = Duration::from_secs(180);

static NEXT_REQUEST_ID: AtomicU16 = AtomicU16::new(1);

/// Allocates the next non-reserved EAPDU request ID in `1..=0xFFFE`
/// (skipping `0x0000` and Keystone's reserved `REQUEST_ID_IDLE = 0xFFFF`).
fn next_eapdu_request_id() -> u16 {
    loop {
        let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 && id != u16::MAX {
            return id;
        }
    }
}

// ---------------------------------------------------------------------------
// CBOR wire helpers matching `keystone3-firmware/rust/apps/decred/src/ur.rs`
// ---------------------------------------------------------------------------

/// Encodes Keystone's `ur-registry` single-field bytes map `{ 1: bytes }`.
fn encode_bytes_map_cbor(payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut enc = minicbor::Encoder::new(Vec::with_capacity(payload.len() + 8));
    enc.map(1)
        .map_err(|e| format!("CBOR map encode error: {e}"))?;
    enc.u8(1)
        .map_err(|e| format!("CBOR key encode error: {e}"))?;
    enc.bytes(payload)
        .map_err(|e| format!("CBOR bytes encode error: {e}"))?;
    Ok(enc.into_writer())
}

/// Decodes Keystone's `{ 1: bytes }` definite map wrapper, rejecting
/// indefinite maps, duplicate/unknown keys, and trailing bytes.
fn decode_bytes_map_cbor(cbor: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = minicbor::Decoder::new(cbor);
    let count = dec
        .map()
        .map_err(|e| format!("Expected Keystone CBOR map: {e}"))?
        .ok_or_else(|| "Indefinite CBOR map not supported in Keystone payload".to_string())?;
    if count != 1 {
        return Err(format!(
            "Expected single-entry Keystone CBOR map, got {count} entries"
        ));
    }
    let key = dec
        .u64()
        .map_err(|e| format!("Invalid CBOR map key: {e}"))?;
    if key != 1 {
        return Err(format!("Unexpected key {key} in Keystone CBOR map"));
    }
    let payload = dec
        .bytes()
        .map_err(|e| format!("Invalid CBOR byte payload: {e}"))?
        .to_vec();
    if dec.position() != cbor.len() {
        return Err("Trailing bytes in Keystone CBOR map".to_string());
    }
    Ok(payload)
}

/// One Decred account exported by Keystone 3 Pro (`UR:DCR-ACCOUNTS/...`, raw
/// `dpub`/`tpub`, or USB `CMD_GET_DEVICE_USB_PUBKEY`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeystoneAccount {
    /// Decred BIP-44 account index (`0..=4`).
    pub account: u32,
    /// Target Decred network (`Mainnet` or `Testnet3`).
    pub network: HardwareNetwork,
    /// Decred extended public key (`dpub...` or `tpub...`).
    pub xpub: String,
    /// Canonical BIP-44 derivation path (e.g. `"m/44'/42'/0'"`).
    pub path: String,
    /// 8-character lowercase hex account fingerprint.
    pub fingerprint: String,
}

/// Parsed pairing export from Keystone 3 Pro containing one or more Decred
/// accounts across Mainnet and Testnet3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeystoneAccountsImport {
    /// 8-character lowercase hex master key fingerprint (`None` for raw `dpub` QR).
    pub master_fingerprint: Option<String>,
    /// Device label (`"Keystone 3 Pro"`).
    pub device: String,
    /// All validated accounts included in the pairing payload.
    pub accounts: Vec<KeystoneAccount>,
}

impl KeystoneAccountsImport {
    /// Selects the account matching `network` and optional `account_index`
    /// (falling back to account `0` or the first account on `network`).
    #[must_use]
    pub fn select_account(
        &self,
        network: HardwareNetwork,
        account_index: Option<u32>,
    ) -> Option<&KeystoneAccount> {
        if let Some(target_idx) = account_index {
            return self
                .accounts
                .iter()
                .find(|a| a.network == network && a.account == target_idx);
        }
        self.accounts
            .iter()
            .find(|a| a.network == network && a.account == 0)
            .or_else(|| self.accounts.iter().find(|a| a.network == network))
    }
}

/// Encodes a `DcrAccounts` CBOR payload matching Keystone's canonical
/// `ur:dcr-accounts` wire format:
/// `{ 1: master_fp, 2: [ { 1: xpub, 2: path, 3: network, 4: account, 5: account_fp }, ... ], ?3: device }`.
///
/// # Errors
/// Returns an error if any account xpub is invalid or CBOR encoding fails.
pub fn encode_dcr_accounts_cbor(
    master_fp: [u8; 4],
    accounts: &[KeystoneAccount],
    device: Option<&str>,
) -> Result<Vec<u8>, String> {
    let mut enc = minicbor::Encoder::new(Vec::new());
    let map_len = if device.is_some() { 3 } else { 2 };
    enc.map(map_len)
        .map_err(|e| format!("CBOR encode error: {e}"))?;
    enc.u8(1)
        .and_then(|e| e.bytes(&master_fp))
        .map_err(|e| format!("CBOR encode error: {e}"))?;
    enc.u8(2)
        .and_then(|e| e.array(accounts.len() as u64))
        .map_err(|e| format!("CBOR encode error: {e}"))?;
    for acct in accounts {
        let fp = account_fingerprint_from_xpub(acct.network, &acct.xpub)?;
        enc.map(5)
            .and_then(|e| e.u8(1))
            .and_then(|e| e.str(&acct.xpub))
            .and_then(|e| e.u8(2))
            .and_then(|e| e.str(&acct.path))
            .and_then(|e| e.u8(3))
            .and_then(|e| e.u8(acct.network.airgap_id()))
            .and_then(|e| e.u8(4))
            .and_then(|e| e.u32(acct.account))
            .and_then(|e| e.u8(5))
            .and_then(|e| e.bytes(&fp))
            .map_err(|e| format!("CBOR encode error: {e}"))?;
    }
    if let Some(label) = device {
        enc.u8(3)
            .and_then(|e| e.str(label))
            .map_err(|e| format!("CBOR encode error: {e}"))?;
    }
    Ok(enc.into_writer())
}

fn validate_imported_account_xpub(
    xpub: &str,
    expected_net: Option<HardwareNetwork>,
    declared_acct: Option<u32>,
    declared_path: Option<&str>,
    declared_fp: Option<[u8; 4]>,
) -> Result<KeystoneAccount, String> {
    let trimmed = xpub.trim();
    let detected_net = detect_xpub_network(trimmed).ok_or_else(|| {
        "Unrecognized Decred extended public key — expected dpub / tpub / spub".to_string()
    })?;
    if let Some(net) = expected_net
        && net != detected_net
    {
        return Err(format!(
            "Account xpub network mismatch ({detected_net:?} vs declared {net:?})"
        ));
    }

    let parsed = ExtendedKey::new_key_from_string(trimmed, &detected_net.hd_versions())
        .map_err(|e| format!("Invalid Decred extended public key: {e}"))?;
    if parsed.is_private() {
        return Err(
            "Private extended keys (dprv/tprv) are not allowed — export a public dpub / tpub key"
                .to_string(),
        );
    }
    if parsed.depth() != 3 {
        return Err(format!(
            "Expected a BIP-44 account-level xpub at depth 3, got depth {}",
            parsed.depth()
        ));
    }
    if parsed.child_num() < HARDENED {
        return Err("Expected a hardened BIP-44 account-level xpub".to_string());
    }
    let derived_acct = parsed.child_num() & !HARDENED;
    if let Some(acct) = declared_acct {
        if acct >= HARDENED {
            return Err("Hardened account index is not allowed in UR:DCR-ACCOUNTS".to_string());
        }
        if acct != derived_acct {
            return Err(format!(
                "Account index mismatch in UR:DCR-ACCOUNTS (xpub is account #{derived_acct}, metadata claims #{acct})"
            ));
        }
    }

    let canonical_path = format!("m/44'/{}'/{}'", detected_net.coin_type(), derived_acct);
    if let Some(path) = declared_path.map(str::trim).filter(|s| !s.is_empty())
        && !path.eq_ignore_ascii_case(&canonical_path)
    {
        return Err(format!(
            "Account path '{path}' does not match expected '{canonical_path}'"
        ));
    }

    let pk = compress_secp256k1_pubkey(parsed.serialized_pub_key())?;
    let derived_fp = decred_pubkey_fingerprint(&pk);
    if let Some(fp) = declared_fp
        && fp != derived_fp
    {
        return Err("Account fingerprint in UR:DCR-ACCOUNTS does not match xpub".to_string());
    }

    Ok(KeystoneAccount {
        account: derived_acct,
        network: detected_net,
        xpub: trimmed.to_string(),
        path: canonical_path,
        fingerprint: format_fp(derived_fp),
    })
}

fn decode_dcr_accounts_cbor(cbor: &[u8]) -> Result<KeystoneAccountsImport, String> {
    let mut dec = minicbor::Decoder::new(cbor);
    let count = dec
        .map()
        .map_err(|e| format!("Invalid UR:DCR-ACCOUNTS CBOR map: {e}"))?
        .ok_or_else(|| "Indefinite CBOR map not supported in UR:DCR-ACCOUNTS".to_string())?;
    if count > 3 {
        return Err("Unexpected extra fields in UR:DCR-ACCOUNTS map".to_string());
    }

    let mut master_fp: Option<[u8; 4]> = None;
    let mut device: Option<String> = None;
    let mut accounts: Option<Vec<KeystoneAccount>> = None;

    for _ in 0..count {
        let key = dec
            .u64()
            .map_err(|e| format!("Invalid key in UR:DCR-ACCOUNTS: {e}"))?;
        match key {
            1 => {
                if master_fp.is_some() {
                    return Err("Duplicate master fingerprint key in UR:DCR-ACCOUNTS".to_string());
                }
                let bytes = dec
                    .bytes()
                    .map_err(|e| format!("Invalid master fingerprint in UR:DCR-ACCOUNTS: {e}"))?;
                let fp: [u8; 4] = bytes.try_into().map_err(|_| {
                    format!(
                        "Invalid master fingerprint length {} (expected 4)",
                        bytes.len()
                    )
                })?;
                master_fp = Some(fp);
            }
            2 => {
                if accounts.is_some() {
                    return Err("Duplicate accounts key in UR:DCR-ACCOUNTS".to_string());
                }
                let arr_len = dec
                    .array()
                    .map_err(|e| format!("Invalid accounts array in UR:DCR-ACCOUNTS: {e}"))?
                    .ok_or_else(|| "Indefinite accounts array not supported".to_string())?;
                if arr_len == 0 || arr_len > MAX_ACCOUNTS_ENTRIES {
                    return Err(format!(
                        "Invalid account count {arr_len} in UR:DCR-ACCOUNTS (expected 1..={MAX_ACCOUNTS_ENTRIES})"
                    ));
                }
                let mut list = Vec::with_capacity(arr_len as usize);
                for _ in 0..arr_len {
                    let fields = dec
                        .map()
                        .map_err(|e| format!("Invalid account entry in UR:DCR-ACCOUNTS: {e}"))?
                        .ok_or_else(|| "Indefinite account map not supported".to_string())?;
                    if fields > 5 {
                        return Err("Unexpected extra fields in UR:DCR-ACCOUNTS entry".to_string());
                    }
                    let mut xpub: Option<String> = None;
                    let mut path: Option<String> = None;
                    let mut network_id: Option<u8> = None;
                    let mut account_idx: Option<u32> = None;
                    let mut account_fp: Option<[u8; 4]> = None;
                    for _ in 0..fields {
                        let fk = dec
                            .u64()
                            .map_err(|e| format!("Invalid account field key: {e}"))?;
                        match fk {
                            1 => {
                                if xpub.is_some() {
                                    return Err("Duplicate xpub field in account entry".to_string());
                                }
                                xpub = Some(
                                    dec.str()
                                        .map_err(|e| format!("Invalid xpub text: {e}"))?
                                        .trim()
                                        .to_string(),
                                );
                            }
                            2 => {
                                if path.is_some() {
                                    return Err("Duplicate path field in account entry".to_string());
                                }
                                path = Some(
                                    dec.str()
                                        .map_err(|e| format!("Invalid path text: {e}"))?
                                        .trim()
                                        .to_string(),
                                );
                            }
                            3 => {
                                if network_id.is_some() {
                                    return Err(
                                        "Duplicate network field in account entry".to_string()
                                    );
                                }
                                network_id =
                                    Some(dec.u8().map_err(|e| format!("Invalid network id: {e}"))?);
                            }
                            4 => {
                                if account_idx.is_some() {
                                    return Err("Duplicate account index field in account entry"
                                        .to_string());
                                }
                                account_idx = Some(
                                    dec.u32()
                                        .map_err(|e| format!("Invalid account index: {e}"))?,
                                );
                            }
                            5 => {
                                if account_fp.is_some() {
                                    return Err(
                                        "Duplicate account fingerprint field in account entry"
                                            .to_string(),
                                    );
                                }
                                let b = dec.bytes().map_err(|e| {
                                    format!("Invalid account fingerprint bytes: {e}")
                                })?;
                                let fp: [u8; 4] = b.try_into().map_err(|_| {
                                    format!(
                                        "Invalid account fingerprint length {} (expected 4)",
                                        b.len()
                                    )
                                })?;
                                account_fp = Some(fp);
                            }
                            other => {
                                return Err(format!(
                                    "Unknown key {other} in UR:DCR-ACCOUNTS account entry"
                                ));
                            }
                        }
                    }
                    let xpub_str = xpub.filter(|s| !s.is_empty()).ok_or_else(|| {
                        "Missing account xpub in UR:DCR-ACCOUNTS entry".to_string()
                    })?;
                    let declared_net = match network_id {
                        Some(0) => Some(HardwareNetwork::Mainnet),
                        Some(1) => Some(HardwareNetwork::Testnet3),
                        Some(2) => Some(HardwareNetwork::Simnet),
                        Some(other) => {
                            return Err(format!(
                                "Unsupported network id {other} in UR:DCR-ACCOUNTS"
                            ));
                        }
                        None => None,
                    };
                    list.push(validate_imported_account_xpub(
                        &xpub_str,
                        declared_net,
                        account_idx,
                        path.as_deref(),
                        account_fp,
                    )?);
                }
                accounts = Some(list);
            }
            3 => {
                if device.is_some() {
                    return Err("Duplicate device label key in UR:DCR-ACCOUNTS".to_string());
                }
                let lbl = dec
                    .str()
                    .map_err(|e| format!("Invalid device label in UR:DCR-ACCOUNTS: {e}"))?
                    .trim();
                device = Some(if lbl.is_empty() {
                    "Keystone 3 Pro".to_string()
                } else {
                    lbl.to_string()
                });
            }
            other => {
                return Err(format!("Unknown key {other} in UR:DCR-ACCOUNTS map"));
            }
        }
    }

    if dec.position() != cbor.len() {
        return Err("Trailing bytes in UR:DCR-ACCOUNTS payload".to_string());
    }

    let accounts = accounts.unwrap_or_default();
    if accounts.is_empty() {
        return Err("UR:DCR-ACCOUNTS payload contains no Decred accounts".to_string());
    }

    Ok(KeystoneAccountsImport {
        master_fingerprint: master_fp.map(format_fp),
        device: device.unwrap_or_else(|| "Keystone 3 Pro".to_string()),
        accounts,
    })
}

/// Parses a Keystone 3 Pro watch-only pairing payload provided as:
/// - a single-part or multi-line `UR:DCR-ACCOUNTS/...` export from **Connect
///   Wallet -> Decred Koban**, or
/// - a raw `dpub...` / `tpub...` / `spub...` string from **Connect Wallet ->
///   Decred (dpub)**.
///
/// # Errors
/// Returns a user-facing error if the payload is empty, malformed, carries a
/// private key (`dprv`/`tprv`), or fails Decred Base58Check / BIP-44 account
/// validation.
pub fn parse_keystone_accounts_input(input: &str) -> Result<KeystoneAccountsImport, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(
            "Scan or paste a Keystone UR:DCR-ACCOUNTS/... QR or raw dpub / tpub key".to_string(),
        );
    }
    if trimmed.len() > MAX_IMPORT_BYTES {
        return Err("Keystone account import payload is too large".to_string());
    }

    if trimmed
        .get(..3)
        .is_some_and(|p| p.eq_ignore_ascii_case("ur:"))
    {
        let cbor = decode_ur_payload(trimmed, UR_TYPE_DCR_ACCOUNTS)?;
        return decode_dcr_accounts_cbor(&cbor);
    }

    let acct = validate_imported_account_xpub(trimmed, None, None, None, None)?;
    Ok(KeystoneAccountsImport {
        master_fingerprint: None,
        device: "Keystone 3 Pro".to_string(),
        accounts: vec![acct],
    })
}

// ---------------------------------------------------------------------------
// Air-Gapped & USB Transaction Signing (`UR:DCR-SIGN-REQUEST` / `UR:DCR-SIGNED-TX`)
// ---------------------------------------------------------------------------

/// Encoded unsigned Decred transaction package ready for Keystone 3 Pro over
/// animated BC-UR QR, `.dcrtx` / `.ur` file export, or USB EAPDU.
#[derive(Clone, Debug)]
pub struct KeystoneSignTxPackage {
    /// Raw `dcr-rs` air-gap `SignRequest` CBOR bytes (for `.dcrtx` export).
    pub cbor_bytes: Vec<u8>,
    /// Uppercase single- or multi-part `UR:DCR-SIGN-REQUEST/...` QR frames.
    pub ur_frames: Vec<String>,
    /// Complete single-part `UR:DCR-SIGN-REQUEST/...` string (for USB `CMD_RESOLVE_UR`
    /// and copy-UR actions).
    pub single_ur: String,
    /// Suggested filename for file export dialogs.
    pub suggested_filename: String,
    /// Account fingerprint embedded for wrong-wallet detection on Keystone.
    pub account_fingerprint: Option<String>,
    /// `true` when this transaction is a Decred `SStx` staking ticket purchase.
    pub is_ticket_purchase: bool,
}

/// Converts a [`HardwareSignTxRequest`] into a validated Keystone 3 Pro
/// transaction signing package (`dcr-rs` CBOR wrapped in Keystone `{ 1: bytes }`
/// `UR:DCR-SIGN-REQUEST/...`).
///
/// Supports regular P2PKH spends, zero-value `OP_RETURN` memos, `SStx` ticket
/// purchases, and mature stake-tree (`OP_SSTXCHANGE`, `OP_SSGEN`, `OP_SSRTX`)
/// P2PKH spends on both Mainnet and Testnet3.
///
/// # Errors
/// Returns an error if validation fails, any input is missing its `prev_tx`
/// funding prefix, inputs span multiple BIP-44 accounts, or encoding fails.
pub fn build_keystone_sign_tx_package(
    req: &HardwareSignTxRequest,
    account_xpub: Option<&str>,
    max_fragment_bytes: usize,
) -> Result<KeystoneSignTxPackage, String> {
    validate_sign_tx_request(req)?;

    let mut shared_account: Option<u32> = None;
    let mut inputs = Vec::with_capacity(req.inputs.len());

    for (idx, inp) in req.inputs.iter().enumerate() {
        let (acct, branch, addr_index) =
            extract_bip44_components(req.network, &inp.derivation, idx)?;
        if let Some(prev_acct) = shared_account {
            if prev_acct != acct {
                return Err(format!(
                    "Keystone Decred signing requires all inputs from one account (input #{idx} is account #{acct}, expected #{prev_acct})"
                ));
            }
        } else {
            shared_account = Some(acct);
        }

        let prev_tx_data = inp.prev_tx.as_ref().ok_or_else(|| {
            format!(
                "Input #{idx} is missing its funding transaction prefix required for trustless Keystone verification"
            )
        })?;
        let prev_prefix = serialize_msg_tx_prefix(&prev_tx_data.tx);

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
            let (chg_acct, chg_branch, chg_idx) =
                extract_bip44_components(req.network, chg_path, idx)?;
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

    let is_ticket_purchase = outputs
        .first()
        .is_some_and(|o| o.pk_script.first().copied() == Some(dcr_rs::address::OP_SSTX));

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

    airgap_req
        .validate()
        .map_err(|e| format!("Keystone transaction validation failed: {e}"))?;

    let cbor_bytes = encode_sign_request(&airgap_req)
        .map_err(|e| format!("Failed to encode Keystone SignRequest CBOR: {e}"))?;
    let ur_cbor = encode_bytes_map_cbor(&cbor_bytes)?;
    let single_ur = encode_single_ur(UR_TYPE_DCR_SIGN_REQUEST, &ur_cbor);
    let ur_frames = encode_ur_frames(UR_TYPE_DCR_SIGN_REQUEST, &ur_cbor, max_fragment_bytes);
    let short_tag = account_fp.map_or_else(|| "tx".to_string(), format_fp);
    let kind_slug = if is_ticket_purchase { "ticket" } else { "tx" };
    let suggested_filename = format!(
        "koban-keystone-{}-{kind_slug}-{short_tag}.ur",
        network_slug(req.network)
    );

    Ok(KeystoneSignTxPackage {
        cbor_bytes,
        ur_frames,
        single_ur,
        suggested_filename,
        account_fingerprint: account_fp.map(format_fp),
        is_ticket_purchase,
    })
}

/// Constructs consensus-valid Decred `SStx` ticket purchase outputs
/// (`1 + 2 * inputs.len()`) for hardware signing (Keystone 3 Pro, Passport
/// Prime, or USB signers):
///
/// - Output `0`: `OP_SSTX` (`0xba`) voting output (`P2PKH` or `P2SH`) carrying `ticket_price`.
/// - Odd outputs `2*i + 1`: zero-value `OP_RETURN` commitment assigning input
///   `i`'s contribution (`input_i - change_i`) to `reward_hash160`. When
///   `reward_derivation` is supplied for a wallet-owned P2PKH reward address,
///   it is attached so `dcr-rs` `0.7+` signers cryptographically prove reward
///   ownership on-device (`reward_is_own = true`).
/// - Even outputs `2*i + 2`: `OP_SSTXCHANGE` (`0xbd`) P2PKH change output back
///   to `change_hash160` with `change_derivation` attached for trustless
///   on-device change verification.
///
/// # Errors
/// Returns an error if inputs are empty/excessive, `ticket_price` is not
/// positive, or `sum(input_amounts) < ticket_price + fee_atoms`.
#[allow(clippy::too_many_arguments)]
pub fn build_sstx_ticket_outputs(
    voting_hash160: &[u8; 20],
    voting_is_p2sh: bool,
    voting_address_str: &str,
    reward_hash160: &[u8; 20],
    reward_is_p2sh: bool,
    reward_derivation: Option<&DerivationPath>,
    change_hash160: &[u8; 20],
    change_address_str: &str,
    change_derivation: &DerivationPath,
    ticket_price: i64,
    input_amounts: &[i64],
    fee_atoms: i64,
) -> Result<Vec<crate::HardwareTxOutput>, String> {
    use dcr_rs::address::{
        AddressKind, StakeTag, build_sstx_commitment_script, stake_p2pkh_script, stake_p2sh_script,
    };

    if input_amounts.is_empty() || input_amounts.len() > dcr_rs::airgap::MAX_INPUTS_PER_SSTX {
        return Err(format!(
            "Invalid ticket purchase input count {} (expected 1..={})",
            input_amounts.len(),
            dcr_rs::airgap::MAX_INPUTS_PER_SSTX
        ));
    }
    if ticket_price <= 0 {
        return Err("Ticket price must be positive".to_string());
    }
    if fee_atoms < 0 {
        return Err("Ticket transaction fee cannot be negative".to_string());
    }
    let total_needed = ticket_price
        .checked_add(fee_atoms)
        .ok_or_else(|| "Ticket cost overflowed i64".to_string())?;
    let total_in: i64 = input_amounts
        .iter()
        .try_fold(0i64, |acc, &v| acc.checked_add(v))
        .ok_or_else(|| "Ticket input sum overflowed i64".to_string())?;
    if total_in < total_needed {
        return Err(format!(
            "Insufficient input funds for ticket purchase (need {total_needed} atoms, have {total_in})"
        ));
    }

    let voting_script = if voting_is_p2sh {
        stake_p2sh_script(StakeTag::Sstx, voting_hash160).to_vec()
    } else {
        stake_p2pkh_script(StakeTag::Sstx, voting_hash160).to_vec()
    };
    let reward_kind = if reward_is_p2sh {
        AddressKind::P2sh
    } else {
        AddressKind::P2pkh
    };
    let change_script = stake_p2pkh_script(StakeTag::SstxChange, change_hash160).to_vec();

    let mut outputs = Vec::with_capacity(1 + input_amounts.len() * 2);
    outputs.push(crate::HardwareTxOutput {
        amount: ticket_price,
        script_pk: voting_script,
        script_version: 0,
        address: Some(voting_address_str.to_string()),
        change_derivation: None,
        op_return_data: None,
    });

    let mut remaining_needed = total_needed;
    for (idx, &in_val) in input_amounts.iter().enumerate() {
        if in_val <= 0 {
            return Err(format!("Ticket input #{idx} must have a positive value"));
        }
        if remaining_needed == 0 {
            return Err(format!(
                "Surplus ticket input #{idx} contributes 0 atoms — remove unneeded inputs"
            ));
        }
        let mut contrib = in_val.min(remaining_needed);
        remaining_needed -= contrib;
        let mut change_val = in_val - contrib;
        // Fold sub-dust OP_SSTXCHANGE into the transaction fee / commitment so
        // every output stays standard and commit.amount == in_val - change_val.
        if change_val > 0 && change_val < SSTX_CHANGE_DUST_THRESHOLD {
            contrib = in_val;
            change_val = 0;
        }
        let commit_script = build_sstx_commitment_script(reward_kind, reward_hash160, contrib, 0)
            .map_err(|e| format!("Failed building SStx commitment script: {e}"))?
            .to_vec();
        outputs.push(crate::HardwareTxOutput {
            amount: 0,
            script_pk: commit_script,
            script_version: 0,
            address: None,
            change_derivation: if reward_is_p2sh {
                None
            } else {
                reward_derivation.cloned()
            },
            op_return_data: None,
        });
        outputs.push(crate::HardwareTxOutput {
            amount: change_val,
            script_pk: change_script.clone(),
            script_version: 0,
            address: Some(change_address_str.to_string()),
            change_derivation: Some(change_derivation.clone()),
            op_return_data: None,
        });
    }

    Ok(outputs)
}

/// Decodes a signed transaction returned by Keystone 3 Pro as:
/// - single-part or multi-line `UR:DCR-SIGNED-TX/...` strings (carrying
///   Keystone's `{ 1: bytes }` CBOR wrapper),
/// - raw serialized Decred `MsgTx` binary bytes, or
/// - hexadecimal encoded signed `MsgTx` bytes.
///
/// Verifies byte-for-byte prefix immutability against `unsigned_tx` and
/// extracts canonical P2PKH `scriptSig`s for consensus `ScriptEngine` checking.
///
/// # Errors
/// Returns an error if decoding fails, the signed transaction prefix differs
/// from `unsigned_tx`, or any input `scriptSig` is invalid.
pub fn parse_keystone_signed_tx(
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

    let tx_bytes = decode_tx_bytes_from_keystone_input(raw_input)?;
    let (signed_tx, consumed) = MsgTx::from_bytes(&tx_bytes)
        .map_err(|e| format!("Failed to parse signed Decred transaction: {e}"))?;
    if consumed != tx_bytes.len() {
        return Err("Trailing bytes after signed Decred transaction".to_string());
    }

    let expected_prefix = serialize_msg_tx_prefix(unsigned_tx);
    let actual_prefix = serialize_msg_tx_prefix(&signed_tx);
    if actual_prefix != expected_prefix {
        return Err(
            "Signed transaction from Keystone does not match the prepared unsigned transaction"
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

fn decode_tx_bytes_from_keystone_input(raw_input: &[u8]) -> Result<Vec<u8>, String> {
    if let Ok(text) = core::str::from_utf8(raw_input) {
        let trimmed = text.trim();
        if trimmed
            .get(..3)
            .is_some_and(|p| p.eq_ignore_ascii_case("ur:"))
        {
            let ur_payload = decode_ur_payload(trimmed, UR_TYPE_DCR_SIGNED_TX)?;
            // Keystone wraps signed tx bytes in `{ 1: bytes }`. Fall back to
            // raw bytes only if not wrapped in a CBOR map.
            if let Ok(inner) = decode_bytes_map_cbor(&ur_payload) {
                return Ok(inner);
            }
            return Ok(ur_payload);
        }
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if !compact.is_empty()
            && compact.len().is_multiple_of(2)
            && compact.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return decode_hex(&compact);
        }
    }
    Ok(raw_input.to_vec())
}

// ---------------------------------------------------------------------------
// Air-Gapped & USB Message Signing (`UR:DCR-SIGN-MESSAGE` / `UR:DCR-SIGNATURE`)
// ---------------------------------------------------------------------------

/// Encoded Decred message signing request for Keystone 3 Pro.
#[derive(Clone, Debug)]
pub struct KeystoneSignMessagePackage {
    /// Raw `dcr-rs` `MessageSignRequest` CBOR bytes.
    pub cbor_bytes: Vec<u8>,
    /// Uppercase `UR:DCR-SIGN-MESSAGE/...` animated QR frames.
    pub ur_frames: Vec<String>,
    /// Single-part `UR:DCR-SIGN-MESSAGE/...` string for USB `CMD_RESOLVE_UR`.
    pub single_ur: String,
    /// Suggested filename for `.ur` export.
    pub suggested_filename: String,
}

/// Decoded Decred message signature from Keystone 3 Pro.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeystoneSignedMessage {
    /// 65-byte compact recoverable BLAKE-256 ECDSA signature.
    pub signature: Vec<u8>,
    /// Standard Base64 representation compatible with `dcrd` / `dcrwallet` / Koban.
    pub signature_base64: String,
}

/// Builds a Keystone 3 Pro `UR:DCR-SIGN-MESSAGE/...` package (`dcr-rs`
/// `MessageSignRequest` v1 wrapped in `{ 1: bytes }`).
///
/// # Errors
/// Returns an error if the message is empty or oversized, or if `path` is not a
/// valid 5-component BIP-44 address derivation path.
pub fn build_keystone_sign_message_package(
    network: HardwareNetwork,
    path: &DerivationPath,
    message: &str,
    account_xpub: Option<&str>,
) -> Result<KeystoneSignMessagePackage, String> {
    if message.is_empty() {
        return Err("Enter a message to sign".to_string());
    }
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(format!(
            "Message too long for Keystone 3 Pro ({} bytes; max {MAX_MESSAGE_BYTES})",
            message.len()
        ));
    }
    let (account, branch, address_index) = extract_bip44_components(network, path, 0)?;
    let account_fp = match account_xpub {
        Some(xpub) if !xpub.trim().is_empty() => {
            Some(account_fingerprint_from_xpub(network, xpub)?)
        }
        _ => None,
    };
    let req = MessageSignRequest {
        format_version: MESSAGE_FORMAT_VERSION,
        network: network.airgap_id(),
        account,
        account_fp,
        branch,
        index: address_index,
        message: message.as_bytes().to_vec(),
    };
    let cbor_bytes = encode_message_sign_request(&req)
        .map_err(|e| format!("Failed to encode Keystone message sign request: {e}"))?;
    let ur_cbor = encode_bytes_map_cbor(&cbor_bytes)?;
    let single_ur = encode_single_ur(UR_TYPE_DCR_SIGN_MESSAGE, &ur_cbor);
    let ur_frames = encode_ur_frames(
        UR_TYPE_DCR_SIGN_MESSAGE,
        &ur_cbor,
        DEFAULT_QR_FRAGMENT_BYTES,
    );
    let suggested_filename = format!("koban-keystone-{}-msg.ur", network_slug(network));
    Ok(KeystoneSignMessagePackage {
        cbor_bytes,
        ur_frames,
        single_ur,
        suggested_filename,
    })
}

/// Decodes a signed message response returned by Keystone 3 Pro as:
/// - `UR:DCR-SIGNATURE/...` (unwrapping `{ 1: bytes }` to the 65-byte compact
///   recoverable signature),
/// - standard Base64 (65 bytes decoded),
/// - 130-character hex string, or
/// - raw 65-byte binary file.
///
/// # Errors
/// Returns an error if decoding fails or does not produce a 65-byte signature.
pub fn parse_keystone_signed_message(raw_input: &[u8]) -> Result<KeystoneSignedMessage, String> {
    if raw_input.is_empty() {
        return Err("Signed message response is empty".to_string());
    }
    if raw_input.len() > 64 * 1024 {
        return Err("Signed message response is too large".to_string());
    }

    let sig = if let Ok(text) = core::str::from_utf8(raw_input) {
        let trimmed = text.trim();
        if trimmed
            .get(..3)
            .is_some_and(|p| p.eq_ignore_ascii_case("ur:"))
        {
            let ur_payload = decode_ur_payload(trimmed, UR_TYPE_DCR_SIGNATURE)?;
            decode_bytes_map_cbor(&ur_payload).unwrap_or(ur_payload)
        } else if let Ok(raw_b64) = BASE64_STD.decode(trimmed)
            && raw_b64.len() == 65
        {
            raw_b64
        } else {
            let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.len() == 130 && compact.bytes().all(|b| b.is_ascii_hexdigit()) {
                decode_hex(&compact)?
            } else {
                return Err(
                    "Unrecognized signature — expected UR:DCR-SIGNATURE/..., Base64, or 65-byte hex"
                        .to_string(),
                );
            }
        }
    } else if raw_input.len() == 65 {
        raw_input.to_vec()
    } else {
        decode_bytes_map_cbor(raw_input)?
    };

    if sig.len() != 65 {
        return Err(format!(
            "Invalid Keystone message signature length {} (expected 65)",
            sig.len()
        ));
    }
    if !(31..=34).contains(&sig[0]) {
        return Err(format!(
            "Invalid Decred compact recoverable signature header byte 0x{:02x} (expected 31..=34)",
            sig[0]
        ));
    }
    let signature_base64 = BASE64_STD.encode(&sig);
    Ok(KeystoneSignedMessage {
        signature: sig,
        signature_base64,
    })
}

// ---------------------------------------------------------------------------
// Keystone 3 Pro USB EAPDU Protocol Framing & Signer (`nusb`)
// ---------------------------------------------------------------------------

/// Splits an EAPDU request payload into 64-byte packets matching Keystone 3 Pro's
/// `eapdu_framing.c` wire layout:
/// `CLA(1)=0x00 | INS(2 BE) | total_packets(2 BE) | packet_index(2 BE) | request_id(2 BE) | data(<=55B)`.
///
/// # Errors
/// Returns an actionable error if `data` exceeds Keystone's 200-packet
/// (`11,000`-byte) USB EAPDU framing limit.
pub fn encode_eapdu_request_packets(
    command: u16,
    request_id: u16,
    data: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(EAPDU_MAX_REQ_DATA).collect()
    };
    if chunks.len() > MAX_EAPDU_REQUEST_PACKETS {
        return Err(format!(
            "Payload too large for Keystone USB EAPDU ({} bytes, {} packets; max {} bytes / {} packets) — use Air-Gapped QR mode instead",
            data.len(),
            chunks.len(),
            MAX_EAPDU_REQUEST_PACKETS * EAPDU_MAX_REQ_DATA,
            MAX_EAPDU_REQUEST_PACKETS,
        ));
    }
    let total = chunks.len() as u16;
    let mut packets = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let mut pkt = Vec::with_capacity(EAPDU_HEADER_SIZE + chunk.len());
        pkt.push(EAPDU_CLA);
        pkt.extend_from_slice(&command.to_be_bytes());
        pkt.extend_from_slice(&total.to_be_bytes());
        pkt.extend_from_slice(&(idx as u16).to_be_bytes());
        pkt.extend_from_slice(&request_id.to_be_bytes());
        pkt.extend_from_slice(chunk);
        packets.push(pkt);
    }
    Ok(packets)
}

/// Builds the binary payload for Keystone USB `CMD_GET_DEVICE_USB_PUBKEY` (6)
/// requesting a Decred BIP-44 account xpub (`m/44'/coin'/account'`).
#[must_use]
pub fn build_usb_pubkey_payload(network: HardwareNetwork, account_index: u32) -> Vec<u8> {
    let coin = network.coin_type();
    let mut buf = Vec::with_capacity(17);
    buf.extend_from_slice(&coin.to_be_bytes());
    buf.push(3u8); // depth = 3 hardened components
    buf.extend_from_slice(&(44u32 | HARDENED).to_be_bytes());
    buf.extend_from_slice(&(coin | HARDENED).to_be_bytes());
    buf.extend_from_slice(&(account_index | HARDENED).to_be_bytes());
    buf
}

/// Reassembles multi-packet Keystone EAPDU USB responses into `(status, payload)`.
pub struct EapduResponseAssembler {
    expected_command: u16,
    expected_request_id: u16,
    total_packets: Option<u16>,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    status: u16,
}

impl EapduResponseAssembler {
    /// Creates a new response assembler expecting `command` and `request_id`.
    #[must_use]
    pub fn new(expected_command: u16, expected_request_id: u16) -> Self {
        Self {
            expected_command,
            expected_request_id,
            total_packets: None,
            parts: Vec::new(),
            received: 0,
            status: RSP_SUCCESS_CODE,
        }
    }

    /// Pushes one raw USB response packet from Keystone.
    ///
    /// Returns `Ok(Some((status, payload)))` once all packets have arrived,
    /// `Ok(None)` while waiting for more packets, or `Err` on framing mismatch.
    ///
    /// # Errors
    /// Returns an error if the packet is truncated or has inconsistent header
    /// metadata.
    pub fn push_packet(&mut self, packet: &[u8]) -> Result<Option<(u16, Vec<u8>)>, String> {
        if packet.len() < EAPDU_HEADER_SIZE + EAPDU_RSP_STATUS_LEN {
            return Err(format!(
                "Keystone USB returned truncated EAPDU packet ({} bytes)",
                packet.len()
            ));
        }
        let cla = packet[0];
        let cmd = u16::from_be_bytes([packet[1], packet[2]]);
        let total = u16::from_be_bytes([packet[3], packet[4]]);
        let index = u16::from_be_bytes([packet[5], packet[6]]);
        let req_id = u16::from_be_bytes([packet[7], packet[8]]);
        let status_off = packet.len() - EAPDU_RSP_STATUS_LEN;
        let status = u16::from_be_bytes([packet[status_off], packet[status_off + 1]]);
        let data = &packet[EAPDU_HEADER_SIZE..status_off];

        if cla != EAPDU_CLA {
            return Err(format!("Unexpected Keystone EAPDU CLA 0x{cla:02x}"));
        }
        if cmd != self.expected_command || req_id != self.expected_request_id {
            // Ignore stale packets belonging to an older request ID if any.
            return Ok(None);
        }
        if total == 0 || usize::from(total) > MAX_EAPDU_RESPONSE_PACKETS || index >= total {
            return Err(format!(
                "Invalid Keystone EAPDU packet index {index}/{total} (max {MAX_EAPDU_RESPONSE_PACKETS})"
            ));
        }

        if let Some(prev_total) = self.total_packets {
            if prev_total != total {
                return Err("Keystone EAPDU total packet count changed mid-response".to_string());
            }
        } else {
            self.total_packets = Some(total);
            self.parts = vec![None; usize::from(total)];
        }

        let slot = usize::from(index);
        if self.parts[slot].is_none() {
            self.parts[slot] = Some(data.to_vec());
            self.received += 1;
        }
        // Preserve the first non-zero error status across packets so a later
        // packet carrying 0 cannot mask a firmware error status.
        if status != RSP_SUCCESS_CODE && self.status == RSP_SUCCESS_CODE {
            self.status = status;
        }

        if self.received == usize::from(total) {
            let mut full = Vec::new();
            for part in self.parts.iter().flatten() {
                full.extend_from_slice(part);
            }
            return Ok(Some((self.status, full)));
        }
        Ok(None)
    }
}

fn describe_eapdu_status(status: u16, body: &str) -> String {
    let payload_msg = serde_json::from_str::<EapduPayloadStr>(body)
        .ok()
        .map(|p| p.payload)
        .filter(|s| !s.trim().is_empty());

    let detail = match status {
        PRS_PARSING_REJECTED => "Cancelled on Keystone 3 Pro",
        PRS_PARSING_MISMATCHED_WALLET => "Keystone 3 Pro holds a different wallet seed",
        PRS_PARSING_DISALLOWED => "Operation not enabled on Keystone 3 Pro",
        PRS_PARSING_UNMATCHED => "Keystone 3 Pro could not match requested key",
        PRS_PARSING_VERIFY_PASSWORD_ERROR => "Passcode verification failed on Keystone 3 Pro",
        PRS_PARSING_ERROR => "Keystone 3 Pro rejected the UR payload",
        _ => "Keystone 3 Pro returned an error",
    };

    match payload_msg {
        Some(msg) => format!("{detail}: {msg}"),
        None => format!("{detail} (status 0x{status:04x})"),
    }
}

#[derive(Deserialize)]
struct EapduPayloadStr {
    payload: String,
}

#[derive(Deserialize)]
struct EapduLockStatus {
    payload: bool,
}

#[derive(Deserialize)]
struct EapduDeviceInfo {
    #[serde(rename = "firmwareVersion", default)]
    firmware_version: String,
    #[serde(rename = "walletMFP", default)]
    wallet_mfp: String,
}

#[derive(Deserialize)]
struct EapduUsbPubkeyResponse {
    #[serde(default)]
    pubkey: String,
    #[serde(default)]
    error: String,
}

enum UsbPipe {
    Bulk {
        out_ep: nusb::Endpoint<Bulk, Out>,
        in_ep: nusb::Endpoint<Bulk, In>,
    },
    Interrupt {
        out_ep: nusb::Endpoint<Interrupt, Out>,
        in_ep: nusb::Endpoint<Interrupt, In>,
    },
}

struct KeystoneUsbTransport {
    _device: nusb::Device,
    _interface: nusb::Interface,
    pipe: UsbPipe,
}

impl KeystoneUsbTransport {
    fn open(bus_id: &str, device_address: u8) -> Result<Self, String> {
        let dev_info = nusb::list_devices()
            .wait()
            .map_err(|e| format!("Failed listing USB devices: {e}"))?
            .find(|d| {
                d.vendor_id() == KEYSTONE_USB_VID
                    && d.product_id() == KEYSTONE_USB_PID
                    && d.bus_id() == bus_id
                    && d.device_address() == device_address
            })
            .ok_or_else(|| {
                "Keystone 3 Pro disconnected — plug it in via USB and unlock it".to_string()
            })?;

        let device = dev_info.open().wait().map_err(|e| {
            format!("Could not open Keystone 3 Pro over USB (check udev permissions): {e}")
        })?;

        let cfg = device
            .active_configuration()
            .map_err(|e| format!("Failed reading Keystone USB configuration: {e}"))?;

        let mut target: Option<(u8, u8, u8, TransferType)> = None;
        for iface in cfg.interfaces() {
            for alt in iface.alt_settings() {
                if alt.class() != 0xFF {
                    continue;
                }
                let mut ep_in: Option<(u8, TransferType)> = None;
                let mut ep_out: Option<(u8, TransferType)> = None;
                for ep in alt.endpoints() {
                    let tt = ep.transfer_type();
                    if !matches!(tt, TransferType::Bulk | TransferType::Interrupt) {
                        continue;
                    }
                    match ep.direction() {
                        Direction::In if ep_in.is_none() => ep_in = Some((ep.address(), tt)),
                        Direction::Out if ep_out.is_none() => ep_out = Some((ep.address(), tt)),
                        _ => {}
                    }
                }
                if let (Some((in_addr, tt_in)), Some((out_addr, tt_out))) = (ep_in, ep_out)
                    && tt_in == tt_out
                {
                    target = Some((alt.interface_number(), out_addr, in_addr, tt_in));
                    break;
                }
            }
            if target.is_some() {
                break;
            }
        }

        let (iface_num, out_addr, in_addr, transfer_type) = target.ok_or_else(|| {
            "Keystone 3 Pro vendor EAPDU USB interface not found — enable USB mode on device"
                .to_string()
        })?;

        let interface = device
            .detach_and_claim_interface(iface_num)
            .wait()
            .map_err(|e| format!("Failed claiming Keystone USB interface #{iface_num}: {e}"))?;

        let pipe = match transfer_type {
            TransferType::Bulk => {
                let out_ep = interface
                    .endpoint::<Bulk, Out>(out_addr)
                    .map_err(|e| format!("Failed opening Keystone bulk OUT ep: {e}"))?;
                let in_ep = interface
                    .endpoint::<Bulk, In>(in_addr)
                    .map_err(|e| format!("Failed opening Keystone bulk IN ep: {e}"))?;
                UsbPipe::Bulk { out_ep, in_ep }
            }
            TransferType::Interrupt => {
                let out_ep = interface
                    .endpoint::<Interrupt, Out>(out_addr)
                    .map_err(|e| format!("Failed opening Keystone interrupt OUT ep: {e}"))?;
                let in_ep = interface
                    .endpoint::<Interrupt, In>(in_addr)
                    .map_err(|e| format!("Failed opening Keystone interrupt IN ep: {e}"))?;
                UsbPipe::Interrupt { out_ep, in_ep }
            }
            _ => {
                return Err("Unsupported Keystone USB endpoint transfer type".to_string());
            }
        };

        Ok(Self {
            _device: device,
            _interface: interface,
            pipe,
        })
    }

    fn write_packet(&mut self, data: &[u8], timeout: Duration) -> Result<(), String> {
        let buf = Buffer::from(data.to_vec());
        let completion = match &mut self.pipe {
            UsbPipe::Bulk { out_ep, .. } => out_ep.transfer_blocking(buf, timeout),
            UsbPipe::Interrupt { out_ep, .. } => out_ep.transfer_blocking(buf, timeout),
        };
        completion
            .into_result()
            .map(|_| ())
            .map_err(|e| format!("Keystone USB write failed: {e}"))
    }

    fn read_packet(&mut self, timeout: Duration) -> Result<Vec<u8>, TransferError> {
        let mut buf = Buffer::new(EAPDU_PACKET_SIZE);
        buf.set_requested_len(EAPDU_PACKET_SIZE);
        let completion = match &mut self.pipe {
            UsbPipe::Bulk { in_ep, .. } => in_ep.transfer_blocking(buf, timeout),
            UsbPipe::Interrupt { in_ep, .. } => in_ep.transfer_blocking(buf, timeout),
        };
        completion.into_result().map(|b| b.to_vec())
    }

    fn exchange(
        &mut self,
        command: u16,
        payload: &[u8],
        response_timeout: Duration,
    ) -> Result<String, String> {
        let req_id = next_eapdu_request_id();
        let packets = encode_eapdu_request_packets(command, req_id, payload)?;
        for pkt in packets {
            self.write_packet(&pkt, USB_IO_TIMEOUT)?;
        }

        let mut assembler = EapduResponseAssembler::new(command, req_id);
        let deadline = std::time::Instant::now() + response_timeout;
        loop {
            let remaining = deadline
                .saturating_duration_since(std::time::Instant::now())
                .min(Duration::from_secs(5));
            if remaining.is_zero() {
                return Err("Timed out waiting for Keystone 3 Pro response".to_string());
            }
            let pkt = match self.read_packet(remaining) {
                Ok(p) => p,
                Err(TransferError::Cancelled) if std::time::Instant::now() < deadline => continue,
                Err(TransferError::Cancelled) => {
                    return Err("Timed out waiting for Keystone 3 Pro response".to_string());
                }
                Err(TransferError::Disconnected) => {
                    return Err(
                        "Keystone 3 Pro was disconnected during USB communication".to_string()
                    );
                }
                Err(e) => return Err(format!("Keystone USB read failed: {e}")),
            };
            if let Some((status, bytes)) = assembler.push_packet(&pkt)? {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if status != RSP_SUCCESS_CODE {
                    return Err(describe_eapdu_status(status, &text));
                }
                return Ok(text);
            }
        }
    }
}

/// Live USB EAPDU [`HardwareSigner`] connected to a physical **Keystone 3 Pro**.
pub struct KeystoneUsbSigner {
    info: HardwareDeviceInfo,
    transport: std::sync::Mutex<KeystoneUsbTransport>,
}

impl KeystoneUsbSigner {
    fn ensure_unlocked(&self, transport: &mut KeystoneUsbTransport) -> Result<(), String> {
        let raw = transport.exchange(CMD_CHECK_LOCK_STATUS, &[], USB_IO_TIMEOUT)?;
        let parsed: EapduLockStatus = serde_json::from_str(&raw).map_err(|e| {
            format!("Could not verify Keystone 3 Pro lock status (unlock device and retry): {e}")
        })?;
        if parsed.payload {
            return Err("Unlock your Keystone 3 Pro screen first, then retry".to_string());
        }
        Ok(())
    }

    fn fetch_account_xpub_locked(
        &self,
        transport: &mut KeystoneUsbTransport,
        network: HardwareNetwork,
        account_index: u32,
    ) -> Result<String, String> {
        self.ensure_unlocked(transport)?;
        let req = build_usb_pubkey_payload(network, account_index);
        let raw = transport.exchange(CMD_GET_DEVICE_USB_PUBKEY, &req, USB_IO_TIMEOUT)?;
        let parsed: EapduUsbPubkeyResponse = serde_json::from_str(&raw)
            .map_err(|e| format!("Invalid Keystone USB pubkey JSON: {e}"))?;
        if !parsed.error.is_empty() {
            return Err(format!("Keystone 3 Pro: {}", parsed.error));
        }
        if parsed.pubkey.is_empty() {
            return Err("Keystone 3 Pro returned an empty Decred public key".to_string());
        }
        // Validate exact Base58Check and target network version bytes.
        ExtendedKey::new_key_from_string(&parsed.pubkey, &network.hd_versions()).map_err(|e| {
            format!(
                "Keystone returned invalid {} xpub: {e}",
                network_slug(network)
            )
        })?;
        Ok(parsed.pubkey)
    }
}

impl HardwareSigner for KeystoneUsbSigner {
    fn device_info(&self) -> HardwareDeviceInfo {
        self.info.clone()
    }

    fn export_xpub(
        &self,
        network: HardwareNetwork,
        account_index: u32,
        _show_on_device: bool,
    ) -> Result<String, String> {
        let mut transport = self
            .transport
            .lock()
            .map_err(|_| "Keystone USB transport mutex poisoned".to_string())?;
        self.fetch_account_xpub_locked(&mut transport, network, account_index)
    }

    /// Cross-verifies the receive address by querying the connected Keystone's
    /// account xpub over USB. Note that Keystone's USB EAPDU protocol does not
    /// have an on-device address-display command, so callers should still direct
    /// the user to inspect `Decred -> Receive` on the Keystone screen.
    fn display_address(
        &self,
        network: HardwareNetwork,
        path: &DerivationPath,
    ) -> Result<String, String> {
        let (account, branch, index) = extract_bip44_components(network, path, 0)?;
        let mut transport = self
            .transport
            .lock()
            .map_err(|_| "Keystone USB transport mutex poisoned".to_string())?;
        let xpub = self.fetch_account_xpub_locked(&mut transport, network, account)?;
        let acct_key = ExtendedKey::new_key_from_string(&xpub, &network.hd_versions())
            .map_err(|e| format!("Invalid Keystone xpub: {e}"))?;
        let child = acct_key
            .child(branch)
            .and_then(|b| b.child(index))
            .map_err(|e| format!("Failed deriving Keystone address {path}: {e}"))?;
        let pk = compress_secp256k1_pubkey(child.serialized_pub_key())?;
        let hash160 = dcroxide_crypto::ripemd160::sum160(&dcroxide_crypto::blake256::sum256(&pk));
        let params = network.chain_params();
        let addr = dcroxide_txscript::stdaddr::new_address_pub_key_hash_ecdsa_secp256k1_v0(
            &hash160, &params,
        )
        .map_err(|e| format!("Failed encoding Keystone address: {e}"))?;
        Ok(addr.to_string())
    }

    fn sign_transaction(&self, req: &HardwareSignTxRequest) -> Result<HardwareSignedTx, String> {
        let account = req
            .inputs
            .first()
            .and_then(|i| i.derivation.as_slice().get(2))
            .map_or(0, |&raw| raw & !HARDENED);

        let mut transport = self
            .transport
            .lock()
            .map_err(|_| "Keystone USB transport mutex poisoned".to_string())?;
        let xpub = self.fetch_account_xpub_locked(&mut transport, req.network, account)?;
        let pkg = build_keystone_sign_tx_package(req, Some(&xpub), DEFAULT_QR_FRAGMENT_BYTES)?;
        let raw_json = transport.exchange(
            CMD_RESOLVE_UR,
            pkg.single_ur.as_bytes(),
            USB_USER_APPROVAL_TIMEOUT,
        )?;
        let resp: EapduPayloadStr = serde_json::from_str(&raw_json)
            .map_err(|e| format!("Invalid Keystone USB sign response JSON: {e}"))?;
        let unsigned_tx = crate::build_unsigned_msg_tx(req);
        parse_keystone_signed_tx(resp.payload.as_bytes(), &unsigned_tx, req)
    }

    fn sign_message(
        &self,
        network: HardwareNetwork,
        path: &DerivationPath,
        message: &str,
    ) -> Result<Vec<u8>, String> {
        let (account, _, _) = extract_bip44_components(network, path, 0)?;
        let mut transport = self
            .transport
            .lock()
            .map_err(|_| "Keystone USB transport mutex poisoned".to_string())?;
        let xpub = self.fetch_account_xpub_locked(&mut transport, network, account)?;
        let pkg = build_keystone_sign_message_package(network, path, message, Some(&xpub))?;
        let raw_json = transport.exchange(
            CMD_RESOLVE_UR,
            pkg.single_ur.as_bytes(),
            USB_USER_APPROVAL_TIMEOUT,
        )?;
        let resp: EapduPayloadStr = serde_json::from_str(&raw_json)
            .map_err(|e| format!("Invalid Keystone USB message signature JSON: {e}"))?;
        let signed = parse_keystone_signed_message(resp.payload.as_bytes())?;
        Ok(signed.signature)
    }
}

/// Discovers connected Keystone 3 Pro USB devices without opening active
/// sessions or querying firmware info.
#[must_use]
pub fn discover_keystone_devices() -> Vec<HardwareDeviceInfo> {
    let Ok(iter) = nusb::list_devices().wait() else {
        return Vec::new();
    };
    iter.filter(|d| d.vendor_id() == KEYSTONE_USB_VID && d.product_id() == KEYSTONE_USB_PID)
        .map(|d| HardwareDeviceInfo {
            id: format!("keystone-usb:{}:{}", d.bus_id(), d.device_address()),
            vendor: HardwareVendor::Keystone,
            transport: HardwareTransportKind::KeystoneUsb,
            model: "Keystone 3 Pro".to_string(),
            label: d
                .product_string()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Keystone 3 Pro")
                .to_string(),
            firmware_version: String::new(),
            initialized: true,
        })
        .collect()
}

/// Enumerates connected Keystone 3 Pro USB devices and probes firmware version
/// and master fingerprint via `CMD_GET_DEVICE_INFO`.
#[must_use]
pub fn enumerate_keystone_devices() -> Vec<HardwareDeviceInfo> {
    let mut devices = discover_keystone_devices();
    for dev in &mut devices {
        if let Some((bus_id, addr)) = parse_keystone_usb_id(&dev.id)
            && let Ok(mut transport) = KeystoneUsbTransport::open(&bus_id, addr)
            && let Ok(raw) = transport.exchange(CMD_GET_DEVICE_INFO, &[], USB_IO_TIMEOUT)
            && let Ok(parsed) = serde_json::from_str::<EapduDeviceInfo>(&raw)
        {
            if !parsed.firmware_version.is_empty() {
                dev.firmware_version = parsed.firmware_version;
            }
            if !parsed.wallet_mfp.is_empty() {
                dev.label = format!("Keystone 3 Pro ({})", parsed.wallet_mfp);
            }
        }
    }
    devices
}

/// Opens a live [`KeystoneUsbSigner`] handle for a discovered Keystone 3 Pro
/// USB device.
///
/// # Errors
/// Returns an error if the device ID is invalid or USB interface claiming fails.
pub fn open_keystone(info: &HardwareDeviceInfo) -> Result<Box<dyn HardwareSigner>, String> {
    let (bus_id, device_address) = parse_keystone_usb_id(&info.id)
        .ok_or_else(|| "Invalid Keystone USB device identifier".to_string())?;
    let transport = KeystoneUsbTransport::open(&bus_id, device_address)?;
    Ok(Box::new(KeystoneUsbSigner {
        info: info.clone(),
        transport: std::sync::Mutex::new(transport),
    }))
}

fn parse_keystone_usb_id(id: &str) -> Option<(String, u8)> {
    let rest = id.strip_prefix("keystone-usb:")?;
    let (bus, addr_str) = rest.rsplit_once(':')?;
    let addr = addr_str.parse::<u8>().ok()?;
    Some((bus.to_string(), addr))
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn format_fp(fp: [u8; 4]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", fp[0], fp[1], fp[2], fp[3])
}

fn network_slug(network: HardwareNetwork) -> &'static str {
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

fn account_fingerprint_from_xpub(network: HardwareNetwork, xpub: &str) -> Result<[u8; 4], String> {
    let parsed = ExtendedKey::new_key_from_string(xpub.trim(), &network.hd_versions())
        .map_err(|e| format!("Invalid Decred extended public key: {e}"))?;
    let pk = compress_secp256k1_pubkey(parsed.serialized_pub_key())?;
    Ok(decred_pubkey_fingerprint(&pk))
}

fn extract_bip44_components(
    network: HardwareNetwork,
    path: &DerivationPath,
    idx: usize,
) -> Result<(u32, u32, u32), String> {
    let s = path.as_slice();
    if s.len() != 5 {
        return Err(format!(
            "Unsupported derivation path {path} for item #{idx} (expected m/44'/coin'/acct'/branch/index)"
        ));
    }
    if s[0] != (44 | HARDENED) {
        return Err(format!(
            "Derivation path {path} for item #{idx} must start with purpose 44'"
        ));
    }
    let expected_coin = network.coin_type() | HARDENED;
    if s[1] != expected_coin {
        return Err(format!(
            "Derivation path {path} for item #{idx} coin type does not match {}",
            network_slug(network)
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

fn serialize_msg_tx_prefix(tx: &MsgTx) -> Vec<u8> {
    let mut prefix_tx = tx.clone();
    prefix_tx.ser_type = TxSerializeType::NoWitness;
    prefix_tx.serialize()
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
    if lines.len() > MAX_UR_LINES {
        return Err(format!(
            "Too many UR frames in input ({} > {MAX_UR_LINES})",
            lines.len()
        ));
    }

    if lines.len() == 1 {
        let lower = lines[0].to_ascii_lowercase();
        crate::qr_scan::validate_ur_frame_bounds(&lower)?;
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
                "Received only one part of a multi-part UR — scan all frames with webcam or paste all frames"
                    .to_string(),
            ),
        };
    }

    let mut dec = foundation_ur::Decoder::default();
    for part in lines {
        let lower = part.to_ascii_lowercase();
        crate::qr_scan::validate_ur_frame_bounds(&lower)?;
        let ur =
            foundation_ur::UR::parse(&lower).map_err(|e| format!("Invalid UR frame: {e:?}"))?;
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
    let payload = dec
        .message()
        .map_err(|e| format!("Failed extracting UR payload: {e:?}"))?
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "UR decoder completed without a payload".to_string())?;
    if payload.len() > crate::qr_scan::MAX_UR_MESSAGE_BYTES {
        return Err("Reassembled UR payload exceeds safety size limit".to_string());
    }
    Ok(payload)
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
    use dcr_rs::address::{
        Address as DcrAddress, AddressKind, StakeTag, build_sstx_commitment_script,
        stake_p2pkh_script,
    };
    use dcroxide_chainhash::Hash;
    use dcroxide_txscript::stdaddr::decode_address;
    use dcroxide_txscript::{Engine as ScriptEngine, ScriptFlags};
    use dcroxide_wire::{OutPoint, TxIn, TxOut};

    #[test]
    fn keystone_dcr_accounts_ur_roundtrip_mainnet_and_testnet_multi_account() {
        let secp = dcr_rs::secp256k1::Secp256k1::new();
        let seed = [0x5au8; 64];
        let main_master =
            dcr_rs::hd::ExtPrivKey::master_from_seed(&seed, dcr_rs::Network::Mainnet).unwrap();
        let test_master =
            dcr_rs::hd::ExtPrivKey::master_from_seed(&seed, dcr_rs::Network::Testnet).unwrap();

        let mut accounts = Vec::new();
        for acct in 0..3u32 {
            let mpub = main_master.account_key(&secp, acct).unwrap().neuter(&secp);
            accounts.push(KeystoneAccount {
                account: acct,
                network: HardwareNetwork::Mainnet,
                xpub: mpub.to_base58(),
                path: format!("m/44'/42'/{acct}'"),
                fingerprint: format_fp(mpub.fingerprint()),
            });
            let tpub = test_master.account_key(&secp, acct).unwrap().neuter(&secp);
            accounts.push(KeystoneAccount {
                account: acct,
                network: HardwareNetwork::Testnet3,
                xpub: tpub.to_base58(),
                path: format!("m/44'/1'/{acct}'"),
                fingerprint: format_fp(tpub.fingerprint()),
            });
        }

        let mfp = [0x12, 0x34, 0x56, 0x78];
        let cbor = encode_dcr_accounts_cbor(mfp, &accounts, Some("Keystone 3 Pro")).unwrap();
        let frames = encode_ur_frames(UR_TYPE_DCR_ACCOUNTS, &cbor, 120);
        assert!(frames.len() > 1);
        let joined = frames.join("\n");

        let parsed = parse_keystone_accounts_input(&joined).unwrap();
        assert_eq!(parsed.master_fingerprint.as_deref(), Some("12345678"));
        assert_eq!(parsed.device, "Keystone 3 Pro");
        assert_eq!(parsed.accounts.len(), 6);
        let t2 = parsed
            .select_account(HardwareNetwork::Testnet3, Some(2))
            .unwrap();
        assert_eq!(t2.account, 2);
        assert!(t2.xpub.starts_with("tpub"));

        // Raw dpub fallback also works and recovers account index.
        let raw_m2 = parse_keystone_accounts_input(&accounts[4].xpub).unwrap();
        assert_eq!(raw_m2.accounts[0].network, HardwareNetwork::Mainnet);
        assert_eq!(raw_m2.accounts[0].account, 2);
    }

    #[test]
    fn keystone_tx_sign_and_sstx_ticket_purchase_roundtrip_verifies_in_script_engine() {
        let secp = dcr_rs::secp256k1::Secp256k1::new();
        let seed = [0x33u8; 64];
        let master =
            dcr_rs::hd::ExtPrivKey::master_from_seed(&seed, dcr_rs::Network::Testnet).unwrap();
        let account = 2u32;
        let acct_pub = master.account_key(&secp, account).unwrap().neuter(&secp);
        let acct_xpub = acct_pub.to_base58();

        let in_child = acct_pub.derive_path(&secp, &[0, 0]).unwrap();
        let chg_child = acct_pub.derive_path(&secp, &[1, 0]).unwrap();
        let vote_child = acct_pub.derive_path(&secp, &[0, 3]).unwrap();

        let params = HardwareNetwork::Testnet3.chain_params();
        let (_, in_script) = decode_address(&in_child.p2pkh_address(), &params)
            .unwrap()
            .payment_script();

        let funding_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                value_in: 500_000_000,
                block_height: 0,
                block_index: u32::MAX,
                previous_out_point: OutPoint {
                    hash: Hash::from([0x77u8; 32]),
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 500_000_000,
                version: 0,
                pk_script: in_script.clone(),
            }],
            lock_time: 0,
            expiry: 0,
        };
        let funding_hash = *funding_tx.tx_hash().as_bytes();

        // Build a consensus SStx ticket purchase:
        // out 0: OP_SSTX to vote_child (ticket price 200_000_000)
        // out 1: OP_RETURN commitment to in_child hash160 for 200_010_000
        // out 2: OP_SSTXCHANGE to chg_child for 299_990_000
        let pk_hash160 = |k: &dcr_rs::hd::ExtPubKey| -> [u8; 20] {
            dcroxide_crypto::ripemd160::sum160(&dcroxide_crypto::blake256::sum256(
                &k.public_key.serialize(),
            ))
        };
        let vote_h160 = pk_hash160(&vote_child);
        let in_h160 = pk_hash160(&in_child);
        let chg_h160 = pk_hash160(&chg_child);
        let sstx_out = stake_p2pkh_script(StakeTag::Sstx, &vote_h160).to_vec();
        let commit_out = build_sstx_commitment_script(AddressKind::P2pkh, &in_h160, 200_010_000, 0)
            .unwrap()
            .to_vec();
        let chg_out = stake_p2pkh_script(StakeTag::SstxChange, &chg_h160).to_vec();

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
                amount: 500_000_000,
                block_height: 50,
                block_index: 1,
                derivation: DerivationPath::bip44_address(HardwareNetwork::Testnet3, account, 0, 0),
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
                    amount: 200_000_000,
                    script_pk: sstx_out,
                    script_version: 0,
                    address: Some(vote_child.p2pkh_address()),
                    change_derivation: None,
                    op_return_data: None,
                },
                HardwareTxOutput {
                    amount: 0,
                    script_pk: commit_out,
                    script_version: 0,
                    address: None,
                    change_derivation: None,
                    op_return_data: None,
                },
                HardwareTxOutput {
                    amount: 299_990_000,
                    script_pk: chg_out,
                    script_version: 0,
                    address: Some(chg_child.p2pkh_address()),
                    change_derivation: Some(DerivationPath::bip44_address(
                        HardwareNetwork::Testnet3,
                        account,
                        1,
                        0,
                    )),
                    op_return_data: None,
                },
            ],
        };

        let pkg =
            build_keystone_sign_tx_package(&hw_req, Some(&acct_xpub), DEFAULT_QR_FRAGMENT_BYTES)
                .unwrap();
        assert!(pkg.is_ticket_purchase);
        assert!(pkg.single_ur.starts_with("UR:DCR-SIGN-REQUEST/"));

        // Keystone unwraps UR -> { 1: bytes } -> dcr_rs::decode_sign_request -> sign_request.
        let ur_map = decode_ur_payload(&pkg.single_ur, UR_TYPE_DCR_SIGN_REQUEST).unwrap();
        let inner_cbor = decode_bytes_map_cbor(&ur_map).unwrap();
        let decoded = dcr_rs::decode_sign_request(&inner_cbor).unwrap();
        let review = decoded.review_owned(&secp, &acct_pub).unwrap();
        assert_eq!(review.fee, 10_000);
        assert!(review.ticket.is_some());
        let signed_bytes = dcr_rs::sign_request(&secp, &master, &decoded).unwrap();

        // Keystone wraps signed tx bytes in { 1: bytes } -> UR:DCR-SIGNED-TX/...
        let resp_map = encode_bytes_map_cbor(&signed_bytes).unwrap();
        let resp_ur = encode_ur_frames(UR_TYPE_DCR_SIGNED_TX, &resp_map, 100).join("\n");

        let unsigned_tx = build_unsigned_msg_tx(&hw_req);
        let parsed = parse_keystone_signed_tx(resp_ur.as_bytes(), &unsigned_tx, &hw_req).unwrap();
        let mut final_tx = unsigned_tx;
        final_tx.tx_in[0].signature_script = parsed.script_sigs[0].clone();

        let flags =
            ScriptFlags(ScriptFlags::VERIFY_CLEAN_STACK.0 | ScriptFlags::VERIFY_SIG_PUSH_ONLY.0);
        let mut engine = ScriptEngine::new(&in_script, &final_tx, 0, flags, 0).unwrap();
        engine.execute().unwrap();
    }

    #[test]
    fn keystone_message_signing_ur_roundtrip_verifies() {
        let secp = dcr_rs::secp256k1::Secp256k1::new();
        let seed = [0x44u8; 64];
        let master =
            dcr_rs::hd::ExtPrivKey::master_from_seed(&seed, dcr_rs::Network::Mainnet).unwrap();
        let acct_pub = master.account_key(&secp, 1).unwrap().neuter(&secp);
        let addr = acct_pub
            .derive_path(&secp, &[0, 4])
            .unwrap()
            .p2pkh_address();

        let path = DerivationPath::bip44_address(HardwareNetwork::Mainnet, 1, 0, 4);
        let pkg = build_keystone_sign_message_package(
            HardwareNetwork::Mainnet,
            &path,
            "Verify Keystone 3 Pro Decred",
            Some(&acct_pub.to_base58()),
        )
        .unwrap();
        assert!(pkg.single_ur.starts_with("UR:DCR-SIGN-MESSAGE/"));

        let ur_map = decode_ur_payload(&pkg.single_ur, UR_TYPE_DCR_SIGN_MESSAGE).unwrap();
        let inner = decode_bytes_map_cbor(&ur_map).unwrap();
        let req = dcr_rs::decode_message_sign_request(&inner).unwrap();
        let sig = dcr_rs::sign_message_request(&secp, &master, &req).unwrap();

        let sig_map = encode_bytes_map_cbor(&sig).unwrap();
        let sig_ur = encode_single_ur(UR_TYPE_DCR_SIGNATURE, &sig_map);
        let parsed = parse_keystone_signed_message(sig_ur.as_bytes()).unwrap();
        assert_eq!(parsed.signature.len(), 65);
        let parsed_addr = DcrAddress::decode(&addr).unwrap();
        let sig_arr: [u8; 65] = parsed.signature.as_slice().try_into().unwrap();
        assert!(
            dcr_rs::message::verify_message(
                &secp,
                &parsed_addr,
                b"Verify Keystone 3 Pro Decred",
                &sig_arr,
            )
            .unwrap()
        );
    }

    #[test]
    fn eapdu_request_framing_and_response_reassembly_roundtrip() {
        let payload = vec![0x41u8; 130]; // 3 request packets (55 + 55 + 20)
        let pkts = encode_eapdu_request_packets(CMD_RESOLVE_UR, 7, &payload).unwrap();
        assert_eq!(pkts.len(), 3);
        assert_eq!(pkts[0].len(), 64);
        assert_eq!(pkts[1].len(), 64);
        assert_eq!(pkts[2].len(), 9 + 20);
        assert_eq!(pkts[0][0], EAPDU_CLA);
        assert_eq!(u16::from_be_bytes([pkts[0][1], pkts[0][2]]), CMD_RESOLVE_UR);
        assert_eq!(u16::from_be_bytes([pkts[0][3], pkts[0][4]]), 3);
        assert_eq!(u16::from_be_bytes([pkts[0][5], pkts[0][6]]), 0);
        assert_eq!(u16::from_be_bytes([pkts[0][7], pkts[0][8]]), 7);

        // Exceeding Keystone's 200-packet / 11,000-byte EAPDU limit must fail cleanly.
        let oversized = vec![0x41u8; MAX_EAPDU_REQUEST_PACKETS * EAPDU_MAX_REQ_DATA + 1];
        assert!(encode_eapdu_request_packets(CMD_RESOLVE_UR, 8, &oversized).is_err());

        // Simulate 2-packet Keystone response carrying JSON payload + trailing 2B status.
        let json =
            br#"{"payload":"UR:DCR-SIGNED-TX/TESTPAYLOAD0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"}"#;
        let mut assembler = EapduResponseAssembler::new(CMD_RESOLVE_UR, 7);
        let chunks: Vec<&[u8]> = json.chunks(53).collect();
        let mut result = None;
        for (i, ch) in chunks.iter().enumerate() {
            let mut rsp = Vec::new();
            rsp.push(EAPDU_CLA);
            rsp.extend_from_slice(&CMD_RESOLVE_UR.to_be_bytes());
            rsp.extend_from_slice(&(chunks.len() as u16).to_be_bytes());
            rsp.extend_from_slice(&(i as u16).to_be_bytes());
            rsp.extend_from_slice(&7u16.to_be_bytes());
            rsp.extend_from_slice(ch);
            rsp.extend_from_slice(&RSP_SUCCESS_CODE.to_be_bytes());
            if let Some(done) = assembler.push_packet(&rsp).unwrap() {
                result = Some(done);
            }
        }
        let (status, full) = result.expect("reassembled response");
        assert_eq!(status, RSP_SUCCESS_CODE);
        assert_eq!(full, json);

        // Response assembler must cap total packets and preserve non-zero status.
        let mut cap_asm = EapduResponseAssembler::new(CMD_RESOLVE_UR, 9);
        let mut bad_total = Vec::new();
        bad_total.push(EAPDU_CLA);
        bad_total.extend_from_slice(&CMD_RESOLVE_UR.to_be_bytes());
        bad_total.extend_from_slice(&600u16.to_be_bytes());
        bad_total.extend_from_slice(&0u16.to_be_bytes());
        bad_total.extend_from_slice(&9u16.to_be_bytes());
        bad_total.extend_from_slice(&RSP_SUCCESS_CODE.to_be_bytes());
        assert!(cap_asm.push_packet(&bad_total).is_err());

        // Verify USB pubkey payload format for Mainnet acct 0 and Testnet3 acct 3.
        let p_main = build_usb_pubkey_payload(HardwareNetwork::Mainnet, 0);
        assert_eq!(p_main.len(), 17);
        assert_eq!(&p_main[0..4], &42u32.to_be_bytes());
        assert_eq!(p_main[4], 3);
        assert_eq!(&p_main[5..9], &(44u32 | HARDENED).to_be_bytes());
        assert_eq!(&p_main[9..13], &(42u32 | HARDENED).to_be_bytes());
        assert_eq!(&p_main[13..17], &(HARDENED).to_be_bytes());

        let p_test = build_usb_pubkey_payload(HardwareNetwork::Testnet3, 3);
        assert_eq!(&p_test[0..4], &1u32.to_be_bytes());
        assert_eq!(&p_test[13..17], &(3u32 | HARDENED).to_be_bytes());
    }

    #[test]
    fn golden_dcr_accounts_cbor_matches_keystone_firmware_byte_for_byte() {
        // Exact canonical CBOR emitted by keystone3-firmware `app_decred::build_accounts_ur`
        // for ZERO_LEAD_SEED_B account 0 (`m/44'/42'/0'`), master fp 0x11223344, "Keystone 3 Pro".
        let dpub = "dpubZEwWaBr5dtmp5BfTGwQdZC8feoyGK5JMYHkxycvk58YzPDtMQur5uHmpT2CxorMxmQezrnzrb9Ki5Dq4cfStQtPrHc1eeFqHdKtnyy4pttK";
        let fp = account_fingerprint_from_xpub(HardwareNetwork::Mainnet, dpub).unwrap();
        let fp_hex = format_fp(fp);
        let golden_hex = format!(
            concat!(
                "a30144112233440281a501786f",
                "647075625a4577576142723564746d7035426654477751645a433866656f7947",
                "4b354a4d59486b787963766b3538597a5044744d5175723575486d7054324378",
                "6f724d786d51657a726e7a7262394b6935447134636653745174507248633165",
                "65467148644b746e7979347074744b",
                "026c6d2f3434272f3432272f3027030004000544",
                "{}",
                "036e4b657973746f6e6520332050726f",
            ),
            fp_hex
        );

        let golden_cbor = decode_hex(&golden_hex).unwrap();
        let acct = KeystoneAccount {
            account: 0,
            network: HardwareNetwork::Mainnet,
            xpub: dpub.to_string(),
            path: "m/44'/42'/0'".to_string(),
            fingerprint: fp_hex.clone(),
        };
        let encoded =
            encode_dcr_accounts_cbor([0x11, 0x22, 0x33, 0x44], &[acct], Some("Keystone 3 Pro"))
                .unwrap();
        assert_eq!(encoded, golden_cbor);

        // Round-trip through full UR:DCR-ACCOUNTS/... decoding.
        let ur = encode_single_ur(UR_TYPE_DCR_ACCOUNTS, &golden_cbor);
        let parsed = parse_keystone_accounts_input(&ur).unwrap();
        assert_eq!(parsed.master_fingerprint.as_deref(), Some("11223344"));
        assert_eq!(parsed.device, "Keystone 3 Pro");
        assert_eq!(parsed.accounts.len(), 1);
        assert_eq!(parsed.accounts[0].xpub, dpub);
        assert_eq!(parsed.accounts[0].account, 0);
        assert_eq!(parsed.accounts[0].fingerprint, fp_hex);

        // Reject private extended keys (dprv), wrong path, wrong account_fp, and bad sig headers.
        let secp = dcr_rs::secp256k1::Secp256k1::new();
        let master =
            dcr_rs::hd::ExtPrivKey::master_from_seed(&[0x42u8; 64], dcr_rs::Network::Mainnet)
                .unwrap();
        let dprv = master.account_key(&secp, 0).unwrap().to_base58();
        assert!(parse_keystone_accounts_input(&dprv).is_err());

        // Reject non-31..=34 compact signature header byte.
        let mut bad_sig = [0u8; 65];
        bad_sig[0] = 27;
        assert!(parse_keystone_signed_message(&bad_sig).is_err());
    }

    #[test]
    fn sstx_outputs_reject_surplus_zero_input_and_fold_sub_dust_change() {
        let vote_h = [0x11u8; 20];
        let rew_h = [0x22u8; 20];
        let chg_h = [0x33u8; 20];
        let rew_path = DerivationPath::bip44_address(HardwareNetwork::Mainnet, 0, 0, 5);
        let chg_path = DerivationPath::bip44_address(HardwareNetwork::Mainnet, 0, 1, 0);

        // Surplus second input (first input already covers price + fee) must fail.
        assert!(
            build_sstx_ticket_outputs(
                &vote_h,
                false,
                "DsVote",
                &rew_h,
                false,
                Some(&rew_path),
                &chg_h,
                "DsChg",
                &chg_path,
                100_000_000,
                &[200_000_000, 50_000_000],
                10_000,
            )
            .is_err()
        );

        // Sub-dust change (500 atoms < 6,030) must fold cleanly into fee (change_val = 0, commit = in_val).
        let outs = build_sstx_ticket_outputs(
            &vote_h,
            false,
            "DsVote",
            &rew_h,
            false,
            Some(&rew_path),
            &chg_h,
            "DsChg",
            &chg_path,
            100_000_000,
            &[100_010_500],
            10_000,
        )
        .unwrap();
        assert_eq!(outs.len(), 3);
        assert_eq!(outs[1].change_derivation.as_ref(), Some(&rew_path));
        assert_eq!(outs[2].amount, 0);
        let commit = dcr_rs::address::parse_sstx_commitment(&outs[1].script_pk).unwrap();
        assert_eq!(commit.amount, 100_010_500);
    }
}
