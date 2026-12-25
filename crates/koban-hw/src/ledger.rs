// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust **Ledger** hardware wallet transport and Decred BOLOS app protocol
//! (Nano S, Nano S Plus, Nano X, Stax, Flex).
//!
//! Supports:
//! - **Direct USB HID** (`VID = 0x2c97`, usage page `0xFFA0`, 64-byte channel
//!   `0x0101` / tag `0x05` framing)
//! - **Speculos TCP Emulator** when `KOBAN_LEDGER_SPECULOS=127.0.0.1:9999` is set
//!
//! Implements the Decred BOLOS app APDU interface (`CLA = 0xE0`):
//! - `INS_GET_APP_CONFIGURATION` (`0x01`)
//! - `INS_GET_WALLET_PUBLIC_KEY` (`0x02`) — silent or on-device address display
//!   + Decred `dpub`/`tpub`/`spub` assembly with BLAKE-256 checksum
//! - `INS_SIGN_TRANSACTION` (`0x04`) — Decred transaction prefix & input witness
//!   signing returning DER ECDSA signatures and P2PKH `scriptSig`s
//! - `INS_SIGN_MESSAGE` (`0x08`) — Decred message signing on device

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::{
    DerivationPath, HARDENED, HardwareDeviceInfo, HardwareNetwork, HardwareSignTxRequest,
    HardwareSignedTx, HardwareSigner, HardwareTransportKind, HardwareVendor, SIGHASH_ALL_BYTE,
    build_unsigned_msg_tx, compress_secp256k1_pubkey, decred_pubkey_fingerprint,
    encode_decred_xpub, ensure_sighash_all, try_build_p2pkh_script_sig, validate_sign_tx_request,
};

/// Environment variable pointing to a Ledger Speculos APDU TCP endpoint
/// (e.g. `127.0.0.1:9999`) for emulator testing.
pub const LEDGER_SPECULOS_ENV: &str = "KOBAN_LEDGER_SPECULOS";

/// Ledger USB Vendor ID across Nano S, Nano S Plus, Nano X, Stax, and Flex.
pub const LEDGER_VID: u16 = 0x2c97;
/// Ledger BOLOS HID usage page.
const LEDGER_USAGE_PAGE: u16 = 0xFFA0;

// Ledger HID framing constants
const HID_CHANNEL: u16 = 0x0101;
const HID_TAG_APDU: u8 = 0x05;
const HID_PACKET_SIZE: usize = 64;

// Decred BOLOS app APDU class and instructions
const CLA_DECRED: u8 = 0xE0;
const INS_GET_APP_CONFIGURATION: u8 = 0x01;
const INS_GET_WALLET_PUBLIC_KEY: u8 = 0x02;
const INS_SIGN_TRANSACTION: u8 = 0x04;
const INS_SIGN_MESSAGE: u8 = 0x08;

/// Enumerates connected Ledger USB HID devices and optional Speculos TCP emulator,
/// probing each device's Decred BOLOS app version for display in the Launcher scanner.
#[must_use]
pub fn enumerate_ledger_devices() -> Vec<HardwareDeviceInfo> {
    let api = hidapi::HidApi::new().ok();
    enumerate_ledger_devices_with_api(api.as_ref())
}

pub(crate) fn enumerate_ledger_devices_with_api(
    api: Option<&hidapi::HidApi>,
) -> Vec<HardwareDeviceInfo> {
    enumerate_ledger_devices_inner(
        true,
        std::env::var(LEDGER_SPECULOS_ENV).ok().as_deref(),
        api,
    )
}

/// Discovers connected Ledger USB HID devices and optional Speculos TCP emulator
/// without opening transport handles or sending `INS_GET_APP_CONFIGURATION`.
#[must_use]
pub fn discover_ledger_devices() -> Vec<HardwareDeviceInfo> {
    let api = hidapi::HidApi::new().ok();
    discover_ledger_devices_with_api(api.as_ref())
}

pub(crate) fn discover_ledger_devices_with_api(
    api: Option<&hidapi::HidApi>,
) -> Vec<HardwareDeviceInfo> {
    enumerate_ledger_devices_inner(
        false,
        std::env::var(LEDGER_SPECULOS_ENV).ok().as_deref(),
        api,
    )
}

fn enumerate_ledger_devices_inner(
    probe_version: bool,
    speculos_addr: Option<&str>,
    api: Option<&hidapi::HidApi>,
) -> Vec<HardwareDeviceInfo> {
    let mut out = Vec::new();

    if let Some(addr) = speculos_addr {
        let trimmed = addr.trim();
        if !trimmed.is_empty()
            && trimmed
                .parse::<SocketAddr>()
                .is_ok_and(|sock| sock.ip().is_loopback())
        {
            let mut info = HardwareDeviceInfo {
                id: format!("speculos:{trimmed}"),
                vendor: HardwareVendor::Ledger,
                transport: HardwareTransportKind::SpeculosTcp,
                model: "Ledger Speculos".to_string(),
                label: trimmed.to_string(),
                firmware_version: String::new(),
                initialized: true,
            };
            if probe_version
                && let Ok(mut tr) = LedgerTransport::open_speculos(trimmed)
                && let Ok(ver) = query_app_version(&mut tr)
            {
                info.firmware_version = ver;
            }
            out.push(info);
        }
    }

    if let Some(api) = api {
        for dev in api.device_list() {
            if dev.vendor_id() != LEDGER_VID {
                continue;
            }
            // Match the BOLOS APDU interface (usage page 0xFFA0 on macOS/Windows,
            // interface 0 on Linux hidraw).
            let matches_if = dev.usage_page() == LEDGER_USAGE_PAGE || dev.interface_number() == 0;
            if !matches_if {
                continue;
            }
            let path = dev.path().to_string_lossy().into_owned();
            let model = ledger_model_from_pid(dev.product_id(), dev.product_string());
            let label = dev
                .serial_number()
                .filter(|s| !s.trim().is_empty())
                .map_or_else(|| "Decred App".to_string(), |s| format!("SN {s}"));

            let mut info = HardwareDeviceInfo {
                id: format!("hid:{path}"),
                vendor: HardwareVendor::Ledger,
                transport: HardwareTransportKind::UsbHid,
                model,
                label,
                firmware_version: String::new(),
                initialized: true,
            };
            if probe_version && let Ok(hid_dev) = api.open_path(dev.path()) {
                let mut tr = LedgerTransport::Hid(hid_dev);
                if let Ok(ver) = query_app_version(&mut tr) {
                    info.firmware_version = ver;
                }
            }
            out.push(info);
        }
    }

    out
}

fn ledger_model_from_pid(pid: u16, product_str: Option<&str>) -> String {
    if let Some(s) = product_str
        && !s.trim().is_empty()
    {
        return format!("Ledger {}", s.trim());
    }
    match pid >> 8 {
        0x00 | 0x10 => "Ledger Nano S".to_string(),
        0x40 => "Ledger Nano X".to_string(),
        0x50 => "Ledger Nano S Plus".to_string(),
        0x60 => "Ledger Stax".to_string(),
        0x70 => "Ledger Flex".to_string(),
        _ => "Ledger Hardware Wallet".to_string(),
    }
}

/// Opens a live [`LedgerSigner`] handle for the discovered device.
///
/// # Errors
/// Returns a user-facing error if USB HID or Speculos TCP cannot open the device.
pub fn open_ledger(info: &HardwareDeviceInfo) -> Result<Box<dyn HardwareSigner>, String> {
    let mut transport = if let Some(addr) = info.id.strip_prefix("speculos:") {
        LedgerTransport::open_speculos(addr)?
    } else if let Some(path) = info.id.strip_prefix("hid:") {
        LedgerTransport::open_hid(path)?
    } else {
        return Err(format!("Unsupported Ledger device id: {}", info.id));
    };

    let mut updated = info.clone();
    if let Ok(ver) = query_app_version(&mut transport) {
        updated.firmware_version = ver;
    }

    Ok(Box::new(LedgerSigner {
        info: updated,
        transport: std::sync::Mutex::new(transport),
    }))
}

/// Live Ledger hardware signer communicating over USB HID or Speculos TCP.
pub struct LedgerSigner {
    info: HardwareDeviceInfo,
    transport: std::sync::Mutex<LedgerTransport>,
}

impl HardwareSigner for LedgerSigner {
    fn device_info(&self) -> HardwareDeviceInfo {
        self.info.clone()
    }

    fn export_xpub(
        &self,
        network: HardwareNetwork,
        account_index: u32,
        show_on_device: bool,
    ) -> Result<String, String> {
        if account_index >= HARDENED {
            return Err("BIP-44 account index must be < 2^31".to_string());
        }
        let mut t = self
            .transport
            .lock()
            .map_err(|_| "Ledger transport lock poisoned".to_string())?;

        // 1. Fetch parent coin-level key (`m/44'/coin_type'`) silently for BIP-32 fingerprint
        let coin_path = DerivationPath::bip44_coin(network);
        let coin_reply = get_wallet_pubkey(&mut t, &coin_path, false, false)?;
        let parent_fp = decred_pubkey_fingerprint(&coin_reply.compressed_pubkey);

        // 2. Fetch account-level key (`m/44'/coin_type'/account'`)
        let acct_path = DerivationPath::bip44_account(network, account_index);
        let acct_reply = get_wallet_pubkey(&mut t, &acct_path, show_on_device, false)?;
        let chain_code = acct_reply.chain_code.ok_or_else(|| {
            "Ledger Decred app did not return BIP-32 chain code for xpub export".to_string()
        })?;

        encode_decred_xpub(
            network,
            3,
            parent_fp,
            account_index | HARDENED,
            &chain_code,
            &acct_reply.compressed_pubkey,
        )
    }

    fn display_address(
        &self,
        _network: HardwareNetwork,
        path: &DerivationPath,
    ) -> Result<String, String> {
        let mut t = self
            .transport
            .lock()
            .map_err(|_| "Ledger transport lock poisoned".to_string())?;
        let reply = get_wallet_pubkey(&mut t, path, true, true)?;
        Ok(reply.address)
    }

    fn sign_transaction(&self, req: &HardwareSignTxRequest) -> Result<HardwareSignedTx, String> {
        validate_sign_tx_request(req)?;
        let mut t = self
            .transport
            .lock()
            .map_err(|_| "Ledger transport lock poisoned".to_string())?;

        // Serialize the unsigned Decred transaction prefix (version, inputs, outputs, locktime, expiry)
        let mut unsigned_tx = build_unsigned_msg_tx(req);
        unsigned_tx.ser_type = dcroxide_wire::TxSerializeType::NoWitness;
        let mut prefix_bytes = Vec::new();
        unsigned_tx
            .encode_into(&mut prefix_bytes)
            .map_err(|e| format!("Failed to encode Decred transaction prefix: {e}"))?;

        // Stream prefix chunks to Ledger (`P1 = 0x00` first chunk, `0x80` continuation; `P2 = 0x00` more prefix chunks, `0x01` final prefix chunk)
        let total_chunks = prefix_bytes.len().div_ceil(240);
        for (idx, chunk) in prefix_bytes.chunks(240).enumerate() {
            let p1 = if idx == 0 { 0x00 } else { 0x80 };
            let p2 = if idx + 1 == total_chunks { 0x01 } else { 0x00 };
            t.exchange_apdu(CLA_DECRED, INS_SIGN_TRANSACTION, p1, p2, chunk)?;
        }

        // Request signature for each input with its BIP-44 derivation path and previous script
        let mut signatures = Vec::with_capacity(req.inputs.len());
        let mut pubkeys = Vec::with_capacity(req.inputs.len());
        let mut script_sigs = Vec::with_capacity(req.inputs.len());
        let mut pubkey_cache: HashMap<&[u32], [u8; 33]> = HashMap::new();
        let mut data = Vec::with_capacity(64);

        for (idx, inp) in req.inputs.iter().enumerate() {
            let encoded_path = encode_bip32_path(&inp.derivation)?;
            let compressed_pk = if let Some(&cached) = pubkey_cache.get(inp.derivation.as_slice()) {
                cached
            } else {
                let pk_reply = get_wallet_pubkey_encoded(&mut t, &encoded_path, false, false)?;
                pubkey_cache.insert(inp.derivation.as_slice(), pk_reply.compressed_pubkey);
                pk_reply.compressed_pubkey
            };

            data.clear();
            data.extend_from_slice(&(idx as u32).to_le_bytes());
            data.extend_from_slice(&encoded_path);
            let script_len = u8::try_from(inp.prev_script_pk.len()).map_err(|_| {
                format!(
                    "Previous scriptPubKey too large for Ledger APDU ({} bytes)",
                    inp.prev_script_pk.len()
                )
            })?;
            data.push(script_len);
            data.extend_from_slice(&inp.prev_script_pk);
            data.push(SIGHASH_ALL_BYTE);

            let resp = t.exchange_apdu(CLA_DECRED, INS_SIGN_TRANSACTION, 0x02, 0x00, &data)?;
            if resp.len() < 8 {
                return Err(format!(
                    "Ledger returned truncated signature for input #{idx}"
                ));
            }
            let sig = ensure_sighash_all(&resp);
            let script_sig = try_build_p2pkh_script_sig(&sig, &compressed_pk)?;
            signatures.push(sig);
            pubkeys.push(compressed_pk.to_vec());
            script_sigs.push(script_sig);
        }

        Ok(HardwareSignedTx {
            signatures,
            pubkeys,
            script_sigs,
            serialized_tx: None,
        })
    }

    fn sign_message(
        &self,
        _network: HardwareNetwork,
        path: &DerivationPath,
        message: &str,
    ) -> Result<Vec<u8>, String> {
        let mut t = self
            .transport
            .lock()
            .map_err(|_| "Ledger transport lock poisoned".to_string())?;
        let msg_bytes = message.as_bytes();
        let msg_len = u16::try_from(msg_bytes.len()).map_err(|_| {
            format!(
                "Message too large for Ledger signing ({} bytes)",
                msg_bytes.len()
            )
        })?;
        let mut data = encode_bip32_path(path)?;
        data.extend_from_slice(&msg_len.to_be_bytes());
        data.extend_from_slice(msg_bytes);
        t.exchange_apdu(CLA_DECRED, INS_SIGN_MESSAGE, 0x00, 0x00, &data)
    }
}

struct WalletPubKeyReply {
    compressed_pubkey: [u8; 33],
    address: String,
    chain_code: Option<[u8; 32]>,
}

fn query_app_version(t: &mut LedgerTransport) -> Result<String, String> {
    let resp = t.exchange_apdu(CLA_DECRED, INS_GET_APP_CONFIGURATION, 0x00, 0x00, &[])?;
    if resp.len() >= 4 {
        Ok(format!("Decred App v{}.{}.{}", resp[1], resp[2], resp[3]))
    } else if resp.len() == 3 {
        Ok(format!("Decred App v{}.{}.{}", resp[0], resp[1], resp[2]))
    } else {
        Ok("Decred App".to_string())
    }
}

fn get_wallet_pubkey(
    t: &mut LedgerTransport,
    path: &DerivationPath,
    show_on_device: bool,
    need_address: bool,
) -> Result<WalletPubKeyReply, String> {
    let data = encode_bip32_path(path)?;
    get_wallet_pubkey_encoded(t, &data, show_on_device, need_address)
}

fn get_wallet_pubkey_encoded(
    t: &mut LedgerTransport,
    encoded_path: &[u8],
    show_on_device: bool,
    need_address: bool,
) -> Result<WalletPubKeyReply, String> {
    let p1 = u8::from(show_on_device);
    let resp = t.exchange_apdu(
        CLA_DECRED,
        INS_GET_WALLET_PUBLIC_KEY,
        p1,
        0x00,
        encoded_path,
    )?;
    parse_wallet_pubkey_reply(&resp, need_address)
}

fn parse_wallet_pubkey_reply(resp: &[u8], need_address: bool) -> Result<WalletPubKeyReply, String> {
    if resp.is_empty() {
        return Err("Empty response from Ledger GetWalletPublicKey".to_string());
    }
    let pk_len = resp[0] as usize;
    if resp.len() < 1 + pk_len + 1 {
        return Err("Truncated Ledger public key response".to_string());
    }
    let compressed_pubkey = compress_secp256k1_pubkey(&resp[1..1 + pk_len])?;
    let addr_len_pos = 1 + pk_len;
    let addr_len = resp[addr_len_pos] as usize;
    let addr_start = addr_len_pos + 1;
    if resp.len() < addr_start + addr_len {
        return Err("Truncated Ledger address response".to_string());
    }
    let address = if need_address {
        String::from_utf8(resp[addr_start..addr_start + addr_len].to_vec())
            .map_err(|_| "Ledger returned non-UTF-8 Decred address".to_string())?
    } else {
        String::new()
    };

    let cc_start = addr_start + addr_len;
    let chain_code = if resp.len() >= cc_start + 32 {
        let mut cc = [0u8; 32];
        cc.copy_from_slice(&resp[cc_start..cc_start + 32]);
        Some(cc)
    } else {
        None
    };

    Ok(WalletPubKeyReply {
        compressed_pubkey,
        address,
        chain_code,
    })
}

fn encode_bip32_path(path: &DerivationPath) -> Result<Vec<u8>, String> {
    let parts = path.as_slice();
    let count = u8::try_from(parts.len()).map_err(|_| {
        format!(
            "BIP-32 derivation path too deep ({} components)",
            parts.len()
        )
    })?;
    let mut buf = Vec::with_capacity(1 + parts.len() * 4);
    buf.push(count);
    for &p in parts {
        buf.extend_from_slice(&p.to_be_bytes());
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Transport layer (Ledger USB HID 64-byte framing & Speculos TCP)
// ---------------------------------------------------------------------------

enum LedgerTransport {
    Hid(hidapi::HidDevice),
    Speculos(TcpStream),
}

impl LedgerTransport {
    fn open_hid(path: &str) -> Result<Self, String> {
        let api = hidapi::HidApi::new().map_err(|e| format!("USB HID init failed: {e}"))?;
        let cpath = std::ffi::CString::new(path)
            .map_err(|_| "Invalid Ledger HID path containing NUL".to_string())?;
        let dev = api
            .open_path(&cpath)
            .map_err(|e| format!("Failed to open Ledger USB HID device: {e}"))?;
        Ok(Self::Hid(dev))
    }

    fn open_speculos(addr: &str) -> Result<Self, String> {
        let sock: SocketAddr = addr
            .parse()
            .map_err(|e| format!("Invalid Speculos TCP address '{addr}': {e}"))?;
        if !sock.ip().is_loopback() {
            return Err(format!(
                "Refusing non-loopback Speculos TCP address '{addr}' (use 127.0.0.1 or [::1])"
            ));
        }
        let stream = TcpStream::connect_timeout(&sock, Duration::from_secs(2))
            .map_err(|e| format!("Failed to connect to Ledger Speculos ({addr}): {e}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(|e| format!("Failed to set Speculos read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| format!("Failed to set Speculos write timeout: {e}"))?;
        Ok(Self::Speculos(stream))
    }

    fn exchange_apdu(
        &mut self,
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        if data.len() > 255 {
            return Err(format!("APDU payload too large ({} > 255)", data.len()));
        }
        let mut apdu = Vec::with_capacity(5 + data.len());
        apdu.push(cla);
        apdu.push(ins);
        apdu.push(p1);
        apdu.push(p2);
        apdu.push(data.len() as u8);
        apdu.extend_from_slice(data);

        let mut raw_resp = match self {
            Self::Hid(dev) => hid_exchange_apdu(dev, &apdu)?,
            Self::Speculos(stream) => speculos_exchange_apdu(stream, &apdu)?,
        };
        if raw_resp.len() < 2 {
            return Err("Ledger returned empty APDU response".to_string());
        }
        let sw = u16::from_be_bytes([raw_resp[raw_resp.len() - 2], raw_resp[raw_resp.len() - 1]]);
        decode_status_word(sw)?;
        raw_resp.truncate(raw_resp.len() - 2);
        Ok(raw_resp)
    }
}

fn decode_status_word(sw: u16) -> Result<(), String> {
    match sw {
        0x9000 => Ok(()),
        0x6985 => Err("Action rejected on Ledger device".to_string()),
        0x6982 => Err("Ledger device is locked — enter PIN on device and retry".to_string()),
        0x6D00 | 0x6E00 | 0x6E01 => {
            Err("Open the Decred app on your Ledger device and retry".to_string())
        }
        0x6700 => Err("Ledger rejected APDU length (0x6700)".to_string()),
        other => Err(format!("Ledger returned error status 0x{other:04x}")),
    }
}

/// Frames an APDU into 64-byte Ledger HID packets (channel `0x0101`, tag `0x05`).
pub fn frame_hid_apdu(apdu: &[u8]) -> Vec<[u8; HID_PACKET_SIZE]> {
    let mut payload = Vec::with_capacity(2 + apdu.len());
    payload.extend_from_slice(&(apdu.len() as u16).to_be_bytes());
    payload.extend_from_slice(apdu);

    let mut packets = Vec::new();
    let mut offset = 0usize;
    let mut seq = 0u16;
    while offset < payload.len() || seq == 0 {
        let mut pkt = [0u8; HID_PACKET_SIZE];
        pkt[0..2].copy_from_slice(&HID_CHANNEL.to_be_bytes());
        pkt[2] = HID_TAG_APDU;
        pkt[3..5].copy_from_slice(&seq.to_be_bytes());
        let space = HID_PACKET_SIZE - 5;
        let take = (payload.len() - offset).min(space);
        pkt[5..5 + take].copy_from_slice(&payload[offset..offset + take]);
        offset += take;
        seq = seq.saturating_add(1);
        packets.push(pkt);
    }
    packets
}

/// Reassembles 64-byte Ledger HID response packets back into a raw APDU reply.
///
/// # Errors
/// Returns an error if packet headers, sequence numbers, or payload lengths are invalid.
pub fn unframe_hid_apdu(packets: &[[u8; HID_PACKET_SIZE]]) -> Result<Vec<u8>, String> {
    if packets.is_empty() {
        return Err("No Ledger HID packets received".to_string());
    }
    let first = &packets[0];
    if first[0..2] != HID_CHANNEL.to_be_bytes()
        || first[2] != HID_TAG_APDU
        || first[3..5] != 0u16.to_be_bytes()
    {
        return Err("Invalid Ledger HID response header".to_string());
    }
    let total_len = u16::from_be_bytes([first[5], first[6]]) as usize;
    let mut out = Vec::with_capacity(total_len);
    let take_first = total_len.min(HID_PACKET_SIZE - 7);
    out.extend_from_slice(&first[7..7 + take_first]);

    for (idx, pkt) in packets.iter().enumerate().skip(1) {
        if out.len() >= total_len {
            break;
        }
        let seq = idx as u16;
        if pkt[0..2] != HID_CHANNEL.to_be_bytes()
            || pkt[2] != HID_TAG_APDU
            || pkt[3..5] != seq.to_be_bytes()
        {
            return Err(format!("Unexpected Ledger HID continuation sequence {seq}"));
        }
        let need = (total_len - out.len()).min(HID_PACKET_SIZE - 5);
        out.extend_from_slice(&pkt[5..5 + need]);
    }
    if out.len() < total_len {
        return Err("Truncated Ledger HID response".to_string());
    }
    Ok(out)
}

fn validate_hid_packet_read_len(
    is_first: bool,
    read_len: usize,
    remaining_apdu_len: usize,
) -> Result<usize, String> {
    let header_len = if is_first { 7 } else { 5 };
    if read_len < header_len {
        return Err(if is_first {
            "Ledger HID read timed out or returned empty packet".to_string()
        } else {
            "Truncated Ledger HID continuation packet".to_string()
        });
    }
    let payload_need = remaining_apdu_len.min(HID_PACKET_SIZE - header_len);
    if read_len < header_len + payload_need {
        return Err(if is_first {
            "Truncated Ledger HID initial packet".to_string()
        } else {
            "Truncated Ledger HID continuation packet".to_string()
        });
    }
    Ok(payload_need)
}

fn hid_exchange_apdu(dev: &hidapi::HidDevice, apdu: &[u8]) -> Result<Vec<u8>, String> {
    for pkt in frame_hid_apdu(apdu) {
        let mut report = [0u8; HID_PACKET_SIZE + 1];
        report[0] = 0x00; // HID report ID
        report[1..].copy_from_slice(&pkt);
        let written = dev
            .write(&report)
            .map_err(|e| format!("Ledger HID write failed: {e}"))?;
        if written < HID_PACKET_SIZE {
            return Err(format!(
                "Ledger HID short write ({written} < {HID_PACKET_SIZE} bytes)"
            ));
        }
    }

    let mut packets = Vec::new();
    let mut first = [0u8; HID_PACKET_SIZE];
    let n = dev
        .read_timeout(&mut first, 60_000)
        .map_err(|e| format!("Ledger HID read failed: {e}"))?;
    if n < 7 {
        return Err("Ledger HID read timed out or returned empty packet".to_string());
    }
    let total_len = u16::from_be_bytes([first[5], first[6]]) as usize;
    let mut got = validate_hid_packet_read_len(true, n, total_len)?;
    packets.push(first);

    let cont_deadline = Instant::now() + Duration::from_secs(15);
    while got < total_len {
        let Some(rem) = cont_deadline.checked_duration_since(Instant::now()) else {
            return Err("Ledger HID continuation transfer timed out".to_string());
        };
        let timeout_ms = i32::try_from(rem.as_millis()).unwrap_or(15_000).max(1);
        let mut pkt = [0u8; HID_PACKET_SIZE];
        let m = dev
            .read_timeout(&mut pkt, timeout_ms)
            .map_err(|e| format!("Ledger HID continuation read failed: {e}"))?;
        let need = validate_hid_packet_read_len(false, m, total_len - got)?;
        got += need;
        packets.push(pkt);
    }

    unframe_hid_apdu(&packets)
}

const MAX_SPECULOS_APDU_BYTES: usize = 65_536;

fn speculos_exchange_apdu(stream: &mut TcpStream, apdu: &[u8]) -> Result<Vec<u8>, String> {
    let len_hdr = (apdu.len() as u32).to_be_bytes();
    stream
        .write_all(&len_hdr)
        .and_then(|()| stream.write_all(apdu))
        .map_err(|e| format!("Ledger Speculos write failed: {e}"))?;

    let mut rlen_buf = [0u8; 4];
    stream
        .read_exact(&mut rlen_buf)
        .map_err(|e| format!("Ledger Speculos read header failed: {e}"))?;
    let rlen = usize::try_from(u32::from_be_bytes(rlen_buf)).map_err(|_| {
        "Ledger Speculos response length exceeds platform address space".to_string()
    })?;
    if rlen > MAX_SPECULOS_APDU_BYTES {
        return Err(format!(
            "Ledger Speculos response length {rlen} exceeds {MAX_SPECULOS_APDU_BYTES}-byte safety limit"
        ));
    }
    let total = rlen
        .checked_add(2)
        .ok_or_else(|| "Ledger Speculos response length overflow".to_string())?;
    let mut resp = vec![0u8; total];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("Ledger Speculos read body failed: {e}"))?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_hid_framing_roundtrips_multi_packet_apdu() {
        let apdu: Vec<u8> = (0..180u8).collect();
        let packets = frame_hid_apdu(&apdu);
        assert!(packets.len() >= 3);
        let decoded = unframe_hid_apdu(&packets).unwrap();
        assert_eq!(decoded, apdu);
        assert_eq!(validate_hid_packet_read_len(true, 64, 180).unwrap(), 57);
        assert!(validate_hid_packet_read_len(true, 30, 57).is_err());
        assert_eq!(validate_hid_packet_read_len(false, 64, 64).unwrap(), 59);
        assert!(validate_hid_packet_read_len(false, 20, 40).is_err());
    }

    #[test]
    fn speculos_rejects_oversized_response_length_before_allocating() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hdr = [0u8; 4];
            let _ = s.read_exact(&mut hdr);
            let req_len = u32::from_be_bytes(hdr) as usize;
            let mut body = vec![0u8; req_len];
            let _ = s.read_exact(&mut body);
            // Send 1 MiB response length (> 64 KiB cap) without body
            let _ = s.write_all(&0x0010_0000u32.to_be_bytes());
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let err = speculos_exchange_apdu(&mut client, &[0xe0, 0x01, 0x00, 0x00, 0x00]).unwrap_err();
        server.join().unwrap();
        assert!(
            err.contains("exceeds") && err.contains("limit"),
            "expected pre-allocation length-limit rejection, got: {err}"
        );
    }

    #[test]
    fn ledger_status_word_errors_are_clear() {
        assert!(decode_status_word(0x9000).is_ok());
        assert!(decode_status_word(0x6985).unwrap_err().contains("rejected"));
        assert!(
            decode_status_word(0x6E00)
                .unwrap_err()
                .contains("Decred app")
        );
    }

    #[test]
    fn parses_uncompressed_ledger_pubkey_reply() {
        let sk = dcroxide_dcrec::secp256k1::PrivateKey::from_bytes(&[0x11u8; 32]).unwrap();
        let pk = sk.public_key();
        let uncomp = pk.serialize_uncompressed();
        let comp = pk.serialize_compressed();

        let mut raw = Vec::new();
        raw.push(65);
        raw.extend_from_slice(&uncomp);
        let addr = b"DsTestAddr123456";
        raw.push(addr.len() as u8);
        raw.extend_from_slice(addr);
        raw.extend_from_slice(&[0xAB; 32]);

        let parsed = parse_wallet_pubkey_reply(&raw, true).unwrap();
        assert_eq!(parsed.compressed_pubkey, comp);
        assert_eq!(parsed.address, "DsTestAddr123456");
        assert_eq!(parsed.chain_code, Some([0xAB; 32]));

        // Non-loopback Speculos endpoint must be rejected.
        assert!(LedgerTransport::open_speculos("10.0.0.5:9999").is_err());
        assert!(
            enumerate_ledger_devices_inner(false, Some("10.0.0.5:9999"), None).is_empty(),
            "non-loopback Speculos must not be enumerated"
        );
    }

    #[test]
    fn ledger_discovery_without_probe_does_not_open_speculos_socket() {
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let accepted = Arc::new(AtomicBool::new(false));
        let devices = enumerate_ledger_devices_inner(false, Some(&addr.to_string()), None);
        if listener.accept().is_ok() {
            accepted.store(true, Ordering::SeqCst);
        }
        assert!(
            !accepted.load(Ordering::SeqCst),
            "descriptor-only Ledger discovery must not connect to Speculos TCP"
        );
        assert!(devices.iter().any(|d| d.id == format!("speculos:{addr}")));
    }
}
