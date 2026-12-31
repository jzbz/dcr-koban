// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust **Trezor** hardware wallet transport and Decred wire protocol
//! (Model One, Model T).
//!
//! Supports:
//! - **Direct USB (`nusb`)** (`0x1209:0x53c1` Model One fw ≥ 1.7 and Model T,
//!   vendor interface `0xFF`, no Trezor Bridge required)
//! - **Legacy USB HID (`hidapi`)** (`0x534c:0x0001` Model One fw < 1.7)
//! - **Trezor Bridge** loopback HTTP fallback (`http://127.0.0.1:21325`)
//!
//! Implements a compact, zero-`unsafe` Protobuf wire encoder/decoder for the
//! Decred Trezor message subset (`Initialize`/`Features`, `GetPublicKey`/`PublicKey`,
//! `GetAddress`/`Address`, `SignTx`/`TxRequest`/`TxAck`, `SignMessage`/`MessageSignature`,
//! `ButtonRequest`/`ButtonAck`, `Failure`, `PinMatrixRequest`, `PassphraseRequest`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

use nusb::MaybeFuture as _;
use nusb::descriptors::TransferType;
use nusb::transfer::{Buffer, Bulk, Direction, In, Interrupt, Out, TransferError};
use serde::Deserialize;

use crate::{
    DerivationPath, HARDENED, HardwareDeviceInfo, HardwareNetwork, HardwareSignTxRequest,
    HardwareSignedTx, HardwareSigner, HardwareTransportKind, HardwareVendor, PrevTxData,
    compress_secp256k1_pubkey, encode_decred_xpub, ensure_sighash_all, try_build_p2pkh_script_sig,
    validate_sign_tx_request,
};

/// Default Trezor Bridge loopback host & port.
pub const TREZOR_BRIDGE_ADDR: &str = "127.0.0.1:21325";
const TREZOR_BRIDGE_SOCK: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 21325));
const BRIDGE_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const BRIDGE_CALL_TIMEOUT: Duration = Duration::from_secs(60);

const MAX_TREZOR_FRAME_BYTES: usize = 1024 * 1024;
const MAX_TREZOR_BRIDGE_HTTP_BYTES: usize = 2 * 1024 * 1024;
const TREZOR_PACKET_SIZE: usize = 64;
const TREZOR_V2_INTERFACE: u8 = 0;
const TREZOR_USB_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const TREZOR_USB_FIRST_READ_TIMEOUT: Duration = Duration::from_secs(60);
const TREZOR_USB_CONT_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Trezor USB Vendor/Product IDs.
const TREZOR_ONE_VID: u16 = 0x534c;
const TREZOR_ONE_PID: u16 = 0x0001;
const TREZOR_V2_VID: u16 = 0x1209;
const TREZOR_V2_PID: u16 = 0x53c1;

// Trezor wire message type IDs (trezor-common/protob/messages*.proto)
const MSG_INITIALIZE: u16 = 0;
const MSG_FAILURE: u16 = 3;
const MSG_GET_PUBLIC_KEY: u16 = 11;
const MSG_PUBLIC_KEY: u16 = 12;
const MSG_SIGN_TX: u16 = 15;
const MSG_FEATURES: u16 = 17;
const MSG_PIN_MATRIX_REQUEST: u16 = 18;
const MSG_TX_REQUEST: u16 = 21;
const MSG_TX_ACK: u16 = 22;
const MSG_BUTTON_REQUEST: u16 = 26;
const MSG_BUTTON_ACK: u16 = 27;
const MSG_GET_ADDRESS: u16 = 29;
const MSG_ADDRESS: u16 = 30;
const MSG_SIGN_MESSAGE: u16 = 38;
const MSG_MESSAGE_SIGNATURE: u16 = 40;
const MSG_PASSPHRASE_REQUEST: u16 = 41;

// TxRequest.RequestType enum values
const REQ_TXINPUT: u64 = 0;
const REQ_TXOUTPUT: u64 = 1;
const REQ_TXMETA: u64 = 2;
const REQ_TXFINISHED: u64 = 3;
const REQ_TXEXTRADATA: u64 = 4;
const REQ_TXORIGINPUT: u64 = 5;
const REQ_TXORIGOUTPUT: u64 = 6;

// InputScriptType / OutputScriptType enum values
const SCRIPT_SPENDADDRESS: u64 = 0;
const SCRIPT_PAYTOADDRESS: u64 = 0;
const SCRIPT_PAYTOOPRETURN: u64 = 3;

#[derive(Debug, Deserialize)]
struct BridgeDevice {
    path: String,
    vendor: u16,
    product: u16,
    session: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BridgeSession {
    session: String,
}

/// Enumerates connected Trezor devices via direct pure-Rust USB (`nusb`) and
/// legacy USB HID first, probing firmware features for display in the Launcher
/// scanner. Falls back to Trezor Bridge (if running) when no direct USB device
/// is found or when a direct USB device could not be opened (for example, if
/// Trezor Suite or Bridge is currently holding the USB interface).
#[must_use]
pub fn enumerate_trezor_devices() -> Vec<HardwareDeviceInfo> {
    let api = hidapi::HidApi::new().ok();
    enumerate_trezor_devices_with_api(api.as_ref())
}

pub(crate) fn enumerate_trezor_devices_with_api(
    api: Option<&hidapi::HidApi>,
) -> Vec<HardwareDeviceInfo> {
    let (webusb_devices, all_webusb_probed) = enumerate_webusb_devices(true);
    let has_webusb = !webusb_devices.is_empty();
    let hid_devices = enumerate_hid_devices(api, has_webusb);

    if has_webusb && all_webusb_probed {
        let mut found = webusb_devices;
        found.extend(hid_devices);
        return found;
    }

    let bridge_devices = enumerate_bridge_devices_inner(true);
    if has_webusb && !all_webusb_probed && !bridge_devices.is_empty() {
        let mut found = bridge_devices;
        found.extend(hid_devices);
        return found;
    }

    let mut found = webusb_devices;
    found.extend(hid_devices);
    found.extend(bridge_devices);
    found
}

/// Discovers connected Trezor devices without opening active sessions or
/// querying firmware features: checks direct USB (`nusb`) and legacy USB HID
/// descriptors first and only queries Trezor Bridge `/enumerate` (JSON
/// metadata only) when no direct USB Trezor is found.
#[must_use]
pub fn discover_trezor_devices() -> Vec<HardwareDeviceInfo> {
    let api = hidapi::HidApi::new().ok();
    discover_trezor_devices_with_api(api.as_ref())
}

pub(crate) fn discover_trezor_devices_with_api(
    api: Option<&hidapi::HidApi>,
) -> Vec<HardwareDeviceInfo> {
    let (mut found, _) = enumerate_webusb_devices(false);
    let has_webusb = !found.is_empty();
    found.extend(enumerate_hid_devices(api, has_webusb));
    if !found.is_empty() {
        return found;
    }
    enumerate_bridge_devices_inner(false)
}

fn validate_bridge_segment<'a>(label: &str, seg: &'a str) -> Result<&'a str, String> {
    if seg.is_empty()
        || seg.len() > 128
        || seg.contains("..")
        || !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(format!("Invalid Trezor Bridge {label} segment"));
    }
    Ok(seg)
}

fn ensure_bridge_label_tag(info: &mut HardwareDeviceInfo) {
    if !info.label.contains("[Trezor Bridge - unverified HTTP]") {
        if info.label.is_empty() {
            info.label = "[Trezor Bridge - unverified HTTP]".to_string();
        } else {
            info.label.push_str(" [Trezor Bridge - unverified HTTP]");
        }
    }
}

fn enumerate_bridge_devices_inner(probe_features: bool) -> Vec<HardwareDeviceInfo> {
    let Ok(body) = bridge_post("/enumerate", "", BRIDGE_CONTROL_TIMEOUT) else {
        return Vec::new();
    };
    let Ok(entries) = serde_json::from_str::<Vec<BridgeDevice>>(&body) else {
        return Vec::new();
    };
    entries
        .into_iter()
        .filter(|d| validate_bridge_segment("device path", &d.path).is_ok())
        .map(|d| {
            let model = model_from_vid_pid(d.vendor, d.product);
            let mut info = HardwareDeviceInfo {
                id: format!("bridge:{}", d.path),
                vendor: HardwareVendor::Trezor,
                transport: HardwareTransportKind::TrezorBridge,
                model: model.to_string(),
                label: d
                    .session
                    .as_deref()
                    .map_or_else(|| "Ready".to_string(), |_| "In use".to_string()),
                firmware_version: String::new(),
                initialized: true,
            };
            if probe_features
                && let Ok(mut session) = TrezorTransport::open_bridge(&d.path)
                && let Ok(feat) = query_features(&mut session)
            {
                apply_features(&mut info, &feat);
            }
            ensure_bridge_label_tag(&mut info);
            info
        })
        .collect()
}

fn enumerate_webusb_devices(probe_features: bool) -> (Vec<HardwareDeviceInfo>, bool) {
    let Ok(iter) = nusb::list_devices().wait() else {
        return (Vec::new(), true);
    };
    let mut out = Vec::new();
    let mut all_probed = true;
    for dev in iter {
        let vid = dev.vendor_id();
        let pid = dev.product_id();
        if vid != TREZOR_V2_VID || pid != TREZOR_V2_PID {
            continue;
        }
        let bus_id = dev.bus_id().to_string();
        let device_address = dev.device_address();
        let model = dev
            .product_string()
            .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("TREZOR"))
            .unwrap_or_else(|| model_from_vid_pid(vid, pid))
            .to_string();
        let label = dev
            .serial_number()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| "Direct USB".to_string(), |s| format!("SN {s}"));
        let mut info = HardwareDeviceInfo {
            id: format!("usb:{bus_id}:{device_address}"),
            vendor: HardwareVendor::Trezor,
            transport: HardwareTransportKind::DirectUsb,
            model,
            label,
            firmware_version: String::new(),
            initialized: true,
        };
        if probe_features {
            match TrezorTransport::open_webusb(&bus_id, device_address)
                .and_then(|mut session| query_features(&mut session))
            {
                Ok(feat) => apply_features(&mut info, &feat),
                Err(_) => all_probed = false,
            }
        }
        out.push(info);
    }
    (out, all_probed)
}

fn enumerate_hid_devices(
    api: Option<&hidapi::HidApi>,
    skip_v2_webusb: bool,
) -> Vec<HardwareDeviceInfo> {
    let Some(api) = api else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for dev in api.device_list() {
        let vid = dev.vendor_id();
        let pid = dev.product_id();
        let is_one_hid = vid == TREZOR_ONE_VID && pid == TREZOR_ONE_PID;
        let is_v2 = vid == TREZOR_V2_VID && pid == TREZOR_V2_PID;
        if !is_one_hid && !(is_v2 && !skip_v2_webusb) {
            continue;
        }
        // Skip debuglink / FIDO2 interfaces (interface > 0) when present.
        if dev.interface_number() > 0 {
            continue;
        }
        let path_str = dev.path().to_string_lossy().into_owned();
        let model = dev
            .product_string()
            .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("TREZOR"))
            .unwrap_or_else(|| model_from_vid_pid(vid, pid))
            .to_string();
        let label = dev
            .serial_number()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| "USB HID".to_string(), |s| format!("SN {s}"));
        out.push(HardwareDeviceInfo {
            id: format!("hid:{path_str}"),
            vendor: HardwareVendor::Trezor,
            transport: HardwareTransportKind::UsbHid,
            model,
            label,
            firmware_version: String::new(),
            initialized: true,
        });
    }
    out
}

fn parse_trezor_usb_id(id: &str) -> Option<(String, u8)> {
    let rest = id.strip_prefix("usb:")?;
    let (bus, addr_str) = rest.rsplit_once(':')?;
    if bus.is_empty() {
        return None;
    }
    let addr = addr_str.parse::<u8>().ok()?;
    Some((bus.to_string(), addr))
}

fn model_from_vid_pid(vid: u16, pid: u16) -> &'static str {
    if vid == TREZOR_ONE_VID && pid == TREZOR_ONE_PID {
        "Trezor Model One"
    } else {
        "Trezor"
    }
}

/// Opens a live [`TrezorSigner`] for the given discovered device.
///
/// # Errors
/// Returns a user-facing error if direct USB, USB HID, or Trezor Bridge cannot
/// acquire the device.
pub fn open_trezor(info: &HardwareDeviceInfo) -> Result<Box<dyn HardwareSigner>, String> {
    let mut transport = if let Some((bus_id, addr)) = parse_trezor_usb_id(&info.id) {
        TrezorTransport::open_webusb(&bus_id, addr)?
    } else if let Some(path) = info.id.strip_prefix("bridge:") {
        TrezorTransport::open_bridge(path)?
    } else if let Some(path) = info.id.strip_prefix("hid:") {
        TrezorTransport::open_hid(path)?
    } else {
        return Err(format!("Unsupported Trezor device id: {}", info.id));
    };

    let mut updated = info.clone();
    if let Ok(feat) = query_features(&mut transport) {
        apply_features(&mut updated, &feat);
    }
    if updated.transport == HardwareTransportKind::TrezorBridge {
        ensure_bridge_label_tag(&mut updated);
    }

    Ok(Box::new(TrezorSigner {
        info: updated,
        transport: std::sync::Mutex::new(transport),
    }))
}

/// Live Trezor hardware signer communicating over Direct USB (`nusb`), USB HID,
/// or Trezor Bridge.
pub struct TrezorSigner {
    info: HardwareDeviceInfo,
    transport: std::sync::Mutex<TrezorTransport>,
}

impl HardwareSigner for TrezorSigner {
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
            .map_err(|_| "Trezor transport lock poisoned".to_string())?;
        let path = DerivationPath::bip44_account(network, account_index);
        let resp = request_public_key(&mut t, network, &path, show_on_device)?;
        parse_public_key_xpub(network, &resp)
    }

    fn display_address(
        &self,
        network: HardwareNetwork,
        path: &DerivationPath,
    ) -> Result<String, String> {
        let mut t = self
            .transport
            .lock()
            .map_err(|_| "Trezor transport lock poisoned".to_string())?;
        let mut payload = Vec::with_capacity(path.as_slice().len() * 6 + 32);
        pb_write_path(&mut payload, 1, path);
        pb_write_string(&mut payload, 2, network.trezor_coin_name());
        pb_write_varint(&mut payload, 3, 1); // show_display = true
        pb_write_varint(&mut payload, 5, SCRIPT_SPENDADDRESS);

        let (msg_type, resp) = call_handling_prompts(&mut t, MSG_GET_ADDRESS, &payload)?;
        if msg_type != MSG_ADDRESS {
            return Err(format!(
                "Unexpected Trezor response type {msg_type} for GetAddress"
            ));
        }
        pb_find_string(&resp, 1)
            .ok_or_else(|| "Trezor returned Address response without address field".to_string())
    }

    fn sign_transaction(&self, req: &HardwareSignTxRequest) -> Result<HardwareSignedTx, String> {
        validate_sign_tx_request(req)?;
        let mut t = self
            .transport
            .lock()
            .map_err(|_| "Trezor transport lock poisoned".to_string())?;

        let mut prev_by_hash: HashMap<[u8; 32], &PrevTxData> = HashMap::new();
        for inp in &req.inputs {
            if let Some(ref prev) = inp.prev_tx {
                prev_by_hash.entry(prev.hash).or_insert(prev);
            }
        }

        // 1. Send SignTx
        let mut sign_tx = Vec::new();
        pb_write_varint(&mut sign_tx, 1, req.outputs.len() as u64);
        pb_write_varint(&mut sign_tx, 2, req.inputs.len() as u64);
        pb_write_string(&mut sign_tx, 3, req.network.trezor_coin_name());
        pb_write_varint(&mut sign_tx, 4, u64::from(req.tx_version));
        pb_write_varint(&mut sign_tx, 5, u64::from(req.lock_time));
        pb_write_varint(&mut sign_tx, 6, u64::from(req.expiry));

        let mut signatures: Vec<Option<Vec<u8>>> = vec![None; req.inputs.len()];
        let mut serialized_tx = Vec::new();

        let (mut msg_type, mut resp) = call_handling_prompts(&mut t, MSG_SIGN_TX, &sign_tx)?;

        // 2. Drive TxRequest <-> TxAck loop until TXFINISHED
        let mut finished = false;
        for _ in 0..4096 {
            if msg_type != MSG_TX_REQUEST {
                return Err(format!(
                    "Unexpected Trezor response type {msg_type} during SignTx"
                ));
            }
            let tx_req = parse_tx_request(&resp)?;
            if let Some(sig) = tx_req.signature
                && let Some(idx) = tx_req.signature_index
                && idx < signatures.len()
            {
                signatures[idx] = Some(sig.to_vec());
            }
            if !tx_req.serialized_tx.is_empty() {
                if serialized_tx
                    .len()
                    .saturating_add(tx_req.serialized_tx.len())
                    > MAX_TREZOR_FRAME_BYTES
                {
                    return Err("Trezor serialized_tx exceeds 1 MiB safety limit".to_string());
                }
                serialized_tx.extend_from_slice(tx_req.serialized_tx);
            }
            if tx_req.request_type == REQ_TXFINISHED {
                finished = true;
                break;
            }

            let ack_payload = build_tx_ack_payload_indexed(req, &prev_by_hash, &tx_req)?;
            let next = call_handling_prompts(&mut t, MSG_TX_ACK, &ack_payload)?;
            msg_type = next.0;
            resp = next.1;
        }
        if !finished {
            return Err(
                "Trezor SignTx exceeded 4096 TxRequest rounds without finishing".to_string(),
            );
        }

        let mut final_sigs = Vec::with_capacity(req.inputs.len());
        let mut pubkeys = Vec::with_capacity(req.inputs.len());
        let mut script_sigs = Vec::with_capacity(req.inputs.len());
        let mut pk_cache: HashMap<&[u32], [u8; 33]> = HashMap::new();
        for (i, inp) in req.inputs.iter().enumerate() {
            let raw_sig = signatures[i]
                .take()
                .ok_or_else(|| format!("Trezor did not return signature for input #{i}"))?;
            let sig = ensure_sighash_all(&raw_sig);
            // Query compressed pubkey (cached per derivation path within this call)
            let pk = if let Some(&cached) = pk_cache.get(inp.derivation.as_slice()) {
                cached
            } else {
                let fetched = query_compressed_pubkey(&mut t, req.network, &inp.derivation)?;
                pk_cache.insert(inp.derivation.as_slice(), fetched);
                fetched
            };
            let script_sig = try_build_p2pkh_script_sig(&sig, &pk)?;
            final_sigs.push(sig);
            pubkeys.push(pk.to_vec());
            script_sigs.push(script_sig);
        }

        Ok(HardwareSignedTx {
            signatures: final_sigs,
            pubkeys,
            script_sigs,
            serialized_tx: (!serialized_tx.is_empty()).then_some(serialized_tx),
        })
    }

    fn sign_message(
        &self,
        network: HardwareNetwork,
        path: &DerivationPath,
        message: &str,
    ) -> Result<Vec<u8>, String> {
        let mut t = self
            .transport
            .lock()
            .map_err(|_| "Trezor transport lock poisoned".to_string())?;
        let mut payload = Vec::with_capacity(path.as_slice().len() * 6 + message.len() + 32);
        pb_write_path(&mut payload, 1, path);
        pb_write_bytes(&mut payload, 2, message.as_bytes());
        pb_write_string(&mut payload, 3, network.trezor_coin_name());
        pb_write_varint(&mut payload, 4, SCRIPT_SPENDADDRESS);

        let (msg_type, resp) = call_handling_prompts(&mut t, MSG_SIGN_MESSAGE, &payload)?;
        if msg_type != MSG_MESSAGE_SIGNATURE {
            return Err(format!(
                "Unexpected Trezor response type {msg_type} for SignMessage"
            ));
        }
        pb_find_bytes(&resp, 2)
            .ok_or_else(|| "Trezor MessageSignature missing signature bytes".to_string())
    }
}

fn pb_write_path(buf: &mut Vec<u8>, field: u32, path: &DerivationPath) {
    for &n in path.as_slice() {
        pb_write_varint(buf, field, u64::from(n));
    }
}

fn request_public_key(
    t: &mut TrezorTransport,
    network: HardwareNetwork,
    path: &DerivationPath,
    show_on_device: bool,
) -> Result<Vec<u8>, String> {
    let mut payload = Vec::with_capacity(path.as_slice().len() * 6 + 32);
    pb_write_path(&mut payload, 1, path);
    if show_on_device {
        pb_write_varint(&mut payload, 4, 1);
    }
    pb_write_string(&mut payload, 5, network.trezor_coin_name());
    pb_write_varint(&mut payload, 6, SCRIPT_SPENDADDRESS);

    let (msg_type, resp) = call_handling_prompts(t, MSG_GET_PUBLIC_KEY, &payload)?;
    if msg_type != MSG_PUBLIC_KEY {
        return Err(format!(
            "Unexpected Trezor response type {msg_type} for GetPublicKey"
        ));
    }
    Ok(resp)
}

fn query_compressed_pubkey(
    t: &mut TrezorTransport,
    network: HardwareNetwork,
    path: &DerivationPath,
) -> Result<[u8; 33], String> {
    let resp = request_public_key(t, network, path, false)?;
    let node = pb_find_bytes_ref(&resp, 1)
        .ok_or_else(|| "Trezor PublicKey missing HDNodeType field".to_string())?;
    let pk = pb_find_bytes_ref(node, 6)
        .ok_or_else(|| "Trezor HDNodeType missing public_key field".to_string())?;
    compress_secp256k1_pubkey(pk)
}

#[derive(Debug, Default)]
struct ParsedFeatures {
    model: Option<String>,
    label: Option<String>,
    major: u64,
    minor: u64,
    patch: u64,
    initialized: bool,
}

fn parse_features(resp: &[u8]) -> ParsedFeatures {
    let mut model = None;
    let mut label = None;
    let mut major = None;
    let mut minor = None;
    let mut patch = None;
    let mut initialized = None;
    for (field, val) in pb_iter(resp) {
        match (field, val) {
            (2, PbValue::Varint(n)) if major.is_none() => major = Some(n),
            (3, PbValue::Varint(n)) if minor.is_none() => minor = Some(n),
            (4, PbValue::Varint(n)) if patch.is_none() => patch = Some(n),
            (10, PbValue::Bytes(b)) if label.is_none() => {
                if let Ok(s) = std::str::from_utf8(b) {
                    label = Some(s.to_owned());
                }
            }
            (12, PbValue::Varint(n)) if initialized.is_none() => initialized = Some(n != 0),
            (21, PbValue::Bytes(b)) if model.is_none() => {
                if let Ok(s) = std::str::from_utf8(b) {
                    model = Some(s.to_owned());
                }
            }
            _ => {}
        }
    }
    ParsedFeatures {
        model,
        label,
        major: major.unwrap_or(0),
        minor: minor.unwrap_or(0),
        patch: patch.unwrap_or(0),
        initialized: initialized.unwrap_or(true),
    }
}

fn query_features(t: &mut TrezorTransport) -> Result<ParsedFeatures, String> {
    let (msg_type, resp) = call_handling_prompts(t, MSG_INITIALIZE, &[])?;
    if msg_type != MSG_FEATURES {
        return Err(format!("Expected Trezor Features (17), got {msg_type}"));
    }
    Ok(parse_features(&resp))
}

fn apply_features(info: &mut HardwareDeviceInfo, feat: &ParsedFeatures) {
    if let Some(ref m) = feat.model
        && !m.is_empty()
    {
        info.model = match m.as_str() {
            "1" => "Trezor Model One".to_string(),
            "T" => "Trezor Model T".to_string(),
            other if other.starts_with("Trezor ") => other.to_string(),
            other => format!("Trezor {other}"),
        };
    }
    if let Some(ref l) = feat.label
        && !l.is_empty()
    {
        info.label = l.clone();
    }
    if feat.major > 0 || feat.minor > 0 || feat.patch > 0 {
        info.firmware_version = format!("v{}.{}.{}", feat.major, feat.minor, feat.patch);
    }
    info.initialized = feat.initialized;
}

fn parse_public_key_xpub(network: HardwareNetwork, resp: &[u8]) -> Result<String, String> {
    let expected_prefix = match network {
        HardwareNetwork::Mainnet => "dpub",
        HardwareNetwork::Testnet3 => "tpub",
        HardwareNetwork::Simnet => "spub",
    };
    let mut xpub_opt: Option<&str> = None;
    let mut node_opt: Option<&[u8]> = None;
    for (field, val) in pb_iter(resp) {
        match (field, val) {
            (1, PbValue::Bytes(b)) if node_opt.is_none() => node_opt = Some(b),
            (2, PbValue::Bytes(b)) if xpub_opt.is_none() => {
                if let Ok(s) = std::str::from_utf8(b) {
                    xpub_opt = Some(s);
                }
            }
            _ => {}
        }
    }
    if let Some(xpub) = xpub_opt
        && xpub.starts_with(expected_prefix)
        && purse_hdkeychain::ExtendedKey::new_key_from_string(xpub, &network.hd_versions()).is_ok()
    {
        return Ok(xpub.to_owned());
    }
    let node =
        node_opt.ok_or_else(|| "Trezor PublicKey missing both xpub and HDNodeType".to_string())?;
    let mut depth_opt = None;
    let mut fp_opt = None;
    let mut child_opt = None;
    let mut chain_code_opt: Option<&[u8]> = None;
    let mut pubkey_opt: Option<&[u8]> = None;
    for (field, val) in pb_iter(node) {
        match (field, val) {
            (1, PbValue::Varint(n)) if depth_opt.is_none() => depth_opt = Some(n as u8),
            (2, PbValue::Varint(n)) if fp_opt.is_none() => fp_opt = Some((n as u32).to_be_bytes()),
            (3, PbValue::Varint(n)) if child_opt.is_none() => child_opt = Some(n as u32),
            (4, PbValue::Bytes(b)) if chain_code_opt.is_none() => chain_code_opt = Some(b),
            (6, PbValue::Bytes(b)) if pubkey_opt.is_none() => pubkey_opt = Some(b),
            _ => {}
        }
    }
    let depth = depth_opt.unwrap_or(3);
    let fp = fp_opt.unwrap_or([0u8; 4]);
    let child_num = child_opt.unwrap_or(0);
    let chain_code =
        chain_code_opt.ok_or_else(|| "Trezor HDNodeType missing chain_code".to_string())?;
    let pubkey = pubkey_opt.ok_or_else(|| "Trezor HDNodeType missing public_key".to_string())?;
    let compressed = compress_secp256k1_pubkey(pubkey)?;
    encode_decred_xpub(network, depth, fp, child_num, chain_code, &compressed)
}

#[derive(Debug, Default)]
struct ParsedTxRequest<'a> {
    request_type: u64,
    request_index: usize,
    tx_hash: Option<&'a [u8]>,
    extra_data_len: u64,
    extra_data_offset: u64,
    signature_index: Option<usize>,
    signature: Option<&'a [u8]>,
    serialized_tx: &'a [u8],
}

fn parse_tx_request(resp: &[u8]) -> Result<ParsedTxRequest<'_>, String> {
    let mut request_type_opt = None;
    let mut details_opt: Option<&[u8]> = None;
    let mut ser_opt: Option<&[u8]> = None;
    for (field, val) in pb_iter(resp) {
        match (field, val) {
            (1, PbValue::Varint(n)) if request_type_opt.is_none() => request_type_opt = Some(n),
            (2, PbValue::Bytes(b)) if details_opt.is_none() => details_opt = Some(b),
            (3, PbValue::Bytes(b)) if ser_opt.is_none() => ser_opt = Some(b),
            _ => {}
        }
    }

    let request_type = request_type_opt
        .ok_or_else(|| "Trezor TxRequest missing required request_type field".to_string())?;

    let mut out = ParsedTxRequest {
        request_type,
        ..ParsedTxRequest::default()
    };

    if let Some(details) = details_opt {
        let mut req_idx_opt = None;
        let mut tx_hash_opt: Option<&[u8]> = None;
        let mut extra_len_opt = None;
        let mut extra_off_opt = None;
        for (field, val) in pb_iter(details) {
            match (field, val) {
                (1, PbValue::Varint(n)) if req_idx_opt.is_none() => req_idx_opt = Some(n),
                (2, PbValue::Bytes(b)) if tx_hash_opt.is_none() => tx_hash_opt = Some(b),
                (3, PbValue::Varint(n)) if extra_len_opt.is_none() => extra_len_opt = Some(n),
                (4, PbValue::Varint(n)) if extra_off_opt.is_none() => extra_off_opt = Some(n),
                _ => {}
            }
        }
        out.request_index = req_idx_opt
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(usize::MAX);
        out.tx_hash = tx_hash_opt;
        out.extra_data_len = extra_len_opt.unwrap_or(0);
        out.extra_data_offset = extra_off_opt.unwrap_or(0);
    }

    if let Some(ser) = ser_opt {
        let mut sig_idx_opt = None;
        let mut sig_opt: Option<&[u8]> = None;
        let mut chunk_opt: Option<&[u8]> = None;
        for (field, val) in pb_iter(ser) {
            match (field, val) {
                (1, PbValue::Varint(n)) if sig_idx_opt.is_none() => sig_idx_opt = Some(n),
                (2, PbValue::Bytes(b)) if sig_opt.is_none() => sig_opt = Some(b),
                (3, PbValue::Bytes(b)) if chunk_opt.is_none() => chunk_opt = Some(b),
                _ => {}
            }
        }
        out.signature_index = sig_idx_opt.and_then(|v| usize::try_from(v).ok());
        out.signature = sig_opt;
        if let Some(chunk) = chunk_opt {
            out.serialized_tx = chunk;
        }
    }

    Ok(out)
}

#[cfg(test)]
fn build_tx_ack_payload(
    req: &HardwareSignTxRequest,
    tx_req: &ParsedTxRequest<'_>,
) -> Result<Vec<u8>, String> {
    let mut prev_by_hash: HashMap<[u8; 32], &PrevTxData> = HashMap::new();
    for inp in &req.inputs {
        if let Some(ref prev) = inp.prev_tx {
            prev_by_hash.entry(prev.hash).or_insert(prev);
        }
    }
    build_tx_ack_payload_indexed(req, &prev_by_hash, tx_req)
}

fn build_tx_ack_payload_indexed(
    req: &HardwareSignTxRequest,
    prev_by_hash: &HashMap<[u8; 32], &PrevTxData>,
    tx_req: &ParsedTxRequest<'_>,
) -> Result<Vec<u8>, String> {
    let mut tx_type = Vec::new();
    match tx_req.tx_hash {
        None => match tx_req.request_type {
            REQ_TXINPUT | REQ_TXORIGINPUT => {
                let inp = req.inputs.get(tx_req.request_index).ok_or_else(|| {
                    format!(
                        "Trezor requested out-of-range input {}",
                        tx_req.request_index
                    )
                })?;
                if inp.amount < 0 {
                    return Err("Trezor input amount must be non-negative".to_string());
                }
                if inp.tree != 0 && inp.tree != 1 {
                    return Err(format!("Invalid Decred input tree {}", inp.tree));
                }
                let mut tx_in = Vec::new();
                pb_write_path(&mut tx_in, 1, &inp.derivation);
                let mut rev_hash = inp.prev_hash;
                rev_hash.reverse(); // Trezor expects display (big-endian) txid bytes
                pb_write_bytes(&mut tx_in, 2, &rev_hash);
                pb_write_varint(&mut tx_in, 3, u64::from(inp.prev_index));
                pb_write_varint(&mut tx_in, 5, u64::from(inp.sequence));
                pb_write_varint(&mut tx_in, 6, SCRIPT_SPENDADDRESS);
                pb_write_varint(&mut tx_in, 8, inp.amount as u64);
                pb_write_varint(&mut tx_in, 9, inp.tree as u64);
                pb_write_varint(&mut tx_in, 10, u64::from(inp.block_height));
                pb_write_varint(&mut tx_in, 11, u64::from(inp.block_index));
                pb_write_bytes(&mut tx_type, 2, &tx_in);
            }
            REQ_TXOUTPUT | REQ_TXORIGOUTPUT => {
                let out = req.outputs.get(tx_req.request_index).ok_or_else(|| {
                    format!(
                        "Trezor requested out-of-range output {}",
                        tx_req.request_index
                    )
                })?;
                if out.amount < 0 {
                    return Err("Trezor output amount must be non-negative".to_string());
                }
                let mut tx_out = Vec::new();
                if let Some(ref data) = out.op_return_data {
                    if out.amount != 0 {
                        return Err("Trezor OP_RETURN output must carry 0 amount".to_string());
                    }
                    if out.address.is_some() || out.change_derivation.is_some() {
                        return Err(
                            "Trezor OP_RETURN output must not set an address or change path"
                                .to_string(),
                        );
                    }
                    if !matches_trezor_op_return_script(data, &out.script_pk) {
                        return Err(
                            "Trezor PAYTOOPRETURN cannot canonically encode 1-byte small-integer OP_RETURN scripts (0x01..0x10, 0x81) — use at least 2 bytes or sign with software/Ledger"
                                .to_string(),
                        );
                    }
                    pb_write_varint(&mut tx_out, 3, 0);
                    pb_write_varint(&mut tx_out, 4, SCRIPT_PAYTOOPRETURN);
                    pb_write_bytes(&mut tx_out, 6, data);
                    pb_write_varint(&mut tx_out, 7, u64::from(out.script_version));
                } else {
                    if let Some(ref change) = out.change_derivation {
                        pb_write_path(&mut tx_out, 2, change);
                    } else if let Some(ref addr) = out.address {
                        pb_write_string(&mut tx_out, 1, addr);
                    } else {
                        return Err(
                            "Trezor regular output must specify either an address or change derivation"
                                .to_string(),
                        );
                    }
                    pb_write_varint(&mut tx_out, 3, out.amount as u64);
                    pb_write_varint(&mut tx_out, 4, SCRIPT_PAYTOADDRESS);
                    pb_write_varint(&mut tx_out, 7, u64::from(out.script_version));
                }
                pb_write_bytes(&mut tx_type, 5, &tx_out);
            }
            other => {
                return Err(format!(
                    "Unsupported Trezor signing TxRequest type {other} for current tx"
                ));
            }
        },
        Some(hash_be) => {
            let mut want_le = [0u8; 32];
            if hash_be.len() != 32 {
                return Err("Trezor requested previous tx with invalid hash length".to_string());
            }
            want_le.copy_from_slice(hash_be);
            want_le.reverse();
            let prev = prev_by_hash.get(&want_le).copied().ok_or_else(|| {
                "Trezor requested previous transaction data not found in wallet DB".to_string()
            })?;

            match tx_req.request_type {
                REQ_TXMETA => {
                    pb_write_varint(&mut tx_type, 1, u64::from(prev.version));
                    pb_write_varint(&mut tx_type, 4, u64::from(prev.lock_time));
                    pb_write_varint(&mut tx_type, 6, prev.tx.tx_in.len() as u64);
                    pb_write_varint(&mut tx_type, 7, prev.tx.tx_out.len() as u64);
                    pb_write_varint(&mut tx_type, 8, 0); // extra_data_len
                    pb_write_varint(&mut tx_type, 10, u64::from(prev.expiry));
                }
                REQ_TXINPUT => {
                    let pin = prev.tx.tx_in.get(tx_req.request_index).ok_or_else(|| {
                        format!("Previous tx input {} out of range", tx_req.request_index)
                    })?;
                    let mut tx_in = Vec::new();
                    let mut ph = *pin.previous_out_point.hash.as_bytes();
                    ph.reverse();
                    pb_write_bytes(&mut tx_in, 2, &ph);
                    pb_write_varint(&mut tx_in, 3, u64::from(pin.previous_out_point.index));
                    pb_write_bytes(&mut tx_in, 4, &pin.signature_script);
                    pb_write_varint(&mut tx_in, 5, u64::from(pin.sequence));
                    pb_write_varint(&mut tx_in, 8, pin.value_in.max(0) as u64);
                    pb_write_varint(&mut tx_in, 9, pin.previous_out_point.tree.max(0) as u64);
                    pb_write_varint(&mut tx_in, 10, u64::from(pin.block_height));
                    pb_write_varint(&mut tx_in, 11, u64::from(pin.block_index));
                    pb_write_bytes(&mut tx_type, 2, &tx_in);
                }
                REQ_TXOUTPUT => {
                    let pout = prev.tx.tx_out.get(tx_req.request_index).ok_or_else(|| {
                        format!("Previous tx output {} out of range", tx_req.request_index)
                    })?;
                    let mut bin_out = Vec::new();
                    pb_write_varint(&mut bin_out, 1, pout.value.max(0) as u64);
                    pb_write_bytes(&mut bin_out, 2, &pout.pk_script);
                    pb_write_varint(&mut bin_out, 3, u64::from(pout.version));
                    pb_write_bytes(&mut tx_type, 3, &bin_out);
                }
                REQ_TXEXTRADATA => {
                    return Err(format!(
                        "Previous Decred tx carries no extra_data (requested offset {}, len {})",
                        tx_req.extra_data_offset, tx_req.extra_data_len
                    ));
                }
                other => {
                    return Err(format!("Unsupported Trezor prev-tx TxRequest type {other}"));
                }
            }
        }
    }

    let mut ack = Vec::new();
    pb_write_bytes(&mut ack, 1, &tx_type);
    Ok(ack)
}

/// Checks in place whether `script_pk` matches Trezor firmware's
/// `output_script_paytoopreturn(data)` (`0x6a || op_push(len(data)) || data`)
/// without heap allocation.
fn matches_trezor_op_return_script(data: &[u8], script_pk: &[u8]) -> bool {
    let n = data.len();
    let rest = if n < 0x4c {
        script_pk.strip_prefix(&[0x6a, n as u8])
    } else if n <= 0xff {
        script_pk.strip_prefix(&[0x6a, 0x4c, n as u8])
    } else if let Ok(n16) = u16::try_from(n) {
        let [lo, hi] = n16.to_le_bytes();
        script_pk.strip_prefix(&[0x6a, 0x4d, lo, hi])
    } else {
        None
    };
    rest == Some(data)
}

fn call_handling_prompts(
    t: &mut TrezorTransport,
    mut msg_type: u16,
    mut payload: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    for _ in 0..32 {
        let (resp_type, resp_data) = t.exchange(msg_type, payload)?;
        match resp_type {
            MSG_BUTTON_REQUEST => {
                msg_type = MSG_BUTTON_ACK;
                payload = &[];
            }
            MSG_PIN_MATRIX_REQUEST => {
                return Err(
                    "Trezor requires PIN entry — unlock your Trezor device (or enter PIN on Trezor touchscreen/Suite) and retry"
                        .to_string(),
                );
            }
            MSG_PASSPHRASE_REQUEST => {
                return Err(
                    "Trezor requested a passphrase — unlock with on-device passphrase or Trezor Suite and retry"
                        .to_string(),
                );
            }
            MSG_FAILURE => {
                let reason = pb_find_string(&resp_data, 2)
                    .unwrap_or_else(|| "Operation rejected or cancelled on Trezor".to_string());
                return Err(format!("Trezor error: {reason}"));
            }
            other => return Ok((other, resp_data)),
        }
    }
    Err("Trezor exceeded maximum button confirmation rounds".to_string())
}

// ---------------------------------------------------------------------------
// Transport layer (Direct USB via nusb, Legacy USB HID, & Trezor Bridge HTTP)
// ---------------------------------------------------------------------------

enum TrezorUsbPipe {
    Bulk {
        out_ep: nusb::Endpoint<Bulk, Out>,
        in_ep: nusb::Endpoint<Bulk, In>,
    },
    Interrupt {
        out_ep: nusb::Endpoint<Interrupt, Out>,
        in_ep: nusb::Endpoint<Interrupt, In>,
    },
}

struct TrezorWebUsbTransport {
    _device: nusb::Device,
    _interface: nusb::Interface,
    pipe: TrezorUsbPipe,
}

impl TrezorWebUsbTransport {
    fn open(bus_id: &str, device_address: u8) -> Result<Self, String> {
        let dev_info = nusb::list_devices()
            .wait()
            .map_err(|e| format!("Failed listing USB devices: {e}"))?
            .find(|d| {
                d.vendor_id() == TREZOR_V2_VID
                    && d.product_id() == TREZOR_V2_PID
                    && d.bus_id() == bus_id
                    && d.device_address() == device_address
            })
            .ok_or_else(|| "Trezor disconnected — plug it in via USB and unlock it".to_string())?;

        let device = dev_info.open().wait().map_err(|e| {
            format!(
                "Could not open Trezor over USB (if Trezor Suite or Trezor Bridge is running, close it; on Linux check udev permissions): {e}"
            )
        })?;

        let cfg = device
            .active_configuration()
            .map_err(|e| format!("Failed reading Trezor USB configuration: {e}"))?;

        let mut target: Option<(u8, u8, u8, TransferType)> = None;
        for iface in cfg.interfaces() {
            for alt in iface.alt_settings() {
                if alt.interface_number() != TREZOR_V2_INTERFACE
                    || alt.alternate_setting() != 0
                    || alt.class() != 0xFF
                {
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
            "Trezor vendor USB interface not found — make sure device firmware is unlocked"
                .to_string()
        })?;

        let interface = device
            .detach_and_claim_interface(iface_num)
            .wait()
            .map_err(|e| {
                format!(
                    "Failed claiming Trezor USB interface #{iface_num} (close Trezor Suite or Trezor Bridge if open): {e}"
                )
            })?;

        let pipe = match transfer_type {
            TransferType::Bulk => {
                let out_ep = interface
                    .endpoint::<Bulk, Out>(out_addr)
                    .map_err(|e| format!("Failed opening Trezor bulk OUT endpoint: {e}"))?;
                let in_ep = interface
                    .endpoint::<Bulk, In>(in_addr)
                    .map_err(|e| format!("Failed opening Trezor bulk IN endpoint: {e}"))?;
                TrezorUsbPipe::Bulk { out_ep, in_ep }
            }
            TransferType::Interrupt => {
                let out_ep = interface
                    .endpoint::<Interrupt, Out>(out_addr)
                    .map_err(|e| format!("Failed opening Trezor interrupt OUT endpoint: {e}"))?;
                let in_ep = interface
                    .endpoint::<Interrupt, In>(in_addr)
                    .map_err(|e| format!("Failed opening Trezor interrupt IN endpoint: {e}"))?;
                TrezorUsbPipe::Interrupt { out_ep, in_ep }
            }
            _ => {
                return Err("Unsupported Trezor USB endpoint transfer type".to_string());
            }
        };

        Ok(Self {
            _device: device,
            _interface: interface,
            pipe,
        })
    }

    fn write_packet(&mut self, data: &[u8; TREZOR_PACKET_SIZE]) -> Result<(), String> {
        let buf = Buffer::from(data.to_vec());
        let completion = match &mut self.pipe {
            TrezorUsbPipe::Bulk { out_ep, .. } => {
                out_ep.transfer_blocking(buf, TREZOR_USB_WRITE_TIMEOUT)
            }
            TrezorUsbPipe::Interrupt { out_ep, .. } => {
                out_ep.transfer_blocking(buf, TREZOR_USB_WRITE_TIMEOUT)
            }
        };
        completion.into_result().map(|_| ()).map_err(|e| match e {
            TransferError::Disconnected => {
                "Trezor was disconnected during USB communication".to_string()
            }
            TransferError::Cancelled => "Timed out writing to Trezor over USB".to_string(),
            other => format!("Trezor USB write failed: {other}"),
        })
    }

    fn read_packet(&mut self, timeout: Duration) -> Result<Vec<u8>, String> {
        let mut buf = Buffer::new(TREZOR_PACKET_SIZE);
        buf.set_requested_len(TREZOR_PACKET_SIZE);
        let completion = match &mut self.pipe {
            TrezorUsbPipe::Bulk { in_ep, .. } => in_ep.transfer_blocking(buf, timeout),
            TrezorUsbPipe::Interrupt { in_ep, .. } => in_ep.transfer_blocking(buf, timeout),
        };
        completion
            .into_result()
            .map(|b| b.to_vec())
            .map_err(|e| match e {
                TransferError::Disconnected => {
                    "Trezor was disconnected during USB communication".to_string()
                }
                TransferError::Cancelled => {
                    "Timed out waiting for Trezor response — confirm or unlock on device and retry"
                        .to_string()
                }
                other => format!("Trezor USB read failed: {other}"),
            })
    }

    fn exchange(&mut self, msg_type: u16, payload: &[u8]) -> Result<(u16, Vec<u8>), String> {
        let packets = encode_codec_v1_packets(msg_type, payload)?;
        for pkt in &packets {
            self.write_packet(pkt)?;
        }

        let first = self.read_packet(TREZOR_USB_FIRST_READ_TIMEOUT)?;
        let (r_type, r_len, mut out) = parse_codec_v1_first_packet(&first)?;

        let cont_deadline = Instant::now() + TREZOR_USB_CONT_READ_TIMEOUT;
        while out.len() < r_len {
            let Some(rem) = cont_deadline.checked_duration_since(Instant::now()) else {
                return Err("Trezor USB continuation transfer timed out".to_string());
            };
            let pkt = self.read_packet(rem)?;
            push_codec_v1_cont_packet(&mut out, r_len, &pkt)?;
        }
        Ok((r_type, out))
    }
}

enum TrezorTransport {
    WebUsb(TrezorWebUsbTransport),
    Bridge { session_id: String },
    Hid(hidapi::HidDevice),
}

impl TrezorTransport {
    fn open_webusb(bus_id: &str, device_address: u8) -> Result<Self, String> {
        TrezorWebUsbTransport::open(bus_id, device_address).map(Self::WebUsb)
    }

    fn open_bridge(path: &str) -> Result<Self, String> {
        let safe_path = validate_bridge_segment("device path", path)?;
        let endpoint = format!("/acquire/{safe_path}/null");
        let body = bridge_post(&endpoint, "", BRIDGE_CONTROL_TIMEOUT)?;
        let parsed: BridgeSession = serde_json::from_str(&body)
            .map_err(|err| format!("Invalid Trezor Bridge session reply: {err}"))?;
        let safe_session = validate_bridge_segment("session id", &parsed.session)?;
        Ok(Self::Bridge {
            session_id: safe_session.to_string(),
        })
    }

    fn open_hid(path: &str) -> Result<Self, String> {
        let api = hidapi::HidApi::new().map_err(|e| format!("USB HID init failed: {e}"))?;
        let cpath = std::ffi::CString::new(path)
            .map_err(|_| "Invalid USB HID path containing NUL".to_string())?;
        let dev = api
            .open_path(&cpath)
            .map_err(|e| format!("Failed to open Trezor USB HID device: {e}"))?;
        Ok(Self::Hid(dev))
    }

    fn exchange(&mut self, msg_type: u16, payload: &[u8]) -> Result<(u16, Vec<u8>), String> {
        match self {
            Self::WebUsb(usb) => usb.exchange(msg_type, payload),
            Self::Bridge { session_id } => {
                let mut frame = Vec::with_capacity(6 + payload.len());
                frame.extend_from_slice(&msg_type.to_be_bytes());
                frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                frame.extend_from_slice(payload);
                let hex_req = hex_encode(&frame);
                let reply_hex = bridge_post(
                    &format!("/call/{session_id}"),
                    &hex_req,
                    BRIDGE_CALL_TIMEOUT,
                )?;
                let mut raw = hex_decode(reply_hex.trim())?;
                if raw.len() < 6 {
                    return Err("Trezor Bridge returned truncated frame".to_string());
                }
                let r_type = u16::from_be_bytes([raw[0], raw[1]]);
                let r_len = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]) as usize;
                if r_len > MAX_TREZOR_FRAME_BYTES {
                    return Err(format!(
                        "Trezor Bridge frame length {r_len} exceeds safety limit"
                    ));
                }
                if raw.len() < 6usize.saturating_add(r_len) {
                    return Err("Trezor Bridge frame length mismatch".to_string());
                }
                raw.truncate(6 + r_len);
                raw.drain(..6);
                Ok((r_type, raw))
            }
            Self::Hid(dev) => hid_exchange(dev, msg_type, payload),
        }
    }
}

impl Drop for TrezorTransport {
    fn drop(&mut self) {
        if let Self::Bridge { session_id } = self {
            let _ = bridge_post(
                &format!("/release/{session_id}"),
                "",
                BRIDGE_CONTROL_TIMEOUT,
            );
        }
    }
}

fn encode_codec_v1_packets(
    msg_type: u16,
    payload: &[u8],
) -> Result<Vec<[u8; TREZOR_PACKET_SIZE]>, String> {
    if payload.len() > MAX_TREZOR_FRAME_BYTES {
        return Err(format!(
            "Trezor outbound payload length {} exceeds safety limit",
            payload.len()
        ));
    }
    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| "Trezor outbound payload exceeds u32 length".to_string())?;
    let mut wire = Vec::with_capacity(8 + payload.len());
    wire.extend_from_slice(b"##");
    wire.extend_from_slice(&msg_type.to_be_bytes());
    wire.extend_from_slice(&len_u32.to_be_bytes());
    wire.extend_from_slice(payload);

    let mut packets = Vec::with_capacity(wire.len().div_ceil(TREZOR_PACKET_SIZE - 1));
    for chunk in wire.chunks(TREZOR_PACKET_SIZE - 1) {
        let mut pkt = [0u8; TREZOR_PACKET_SIZE];
        pkt[0] = b'?';
        pkt[1..1 + chunk.len()].copy_from_slice(chunk);
        packets.push(pkt);
    }
    Ok(packets)
}

fn parse_codec_v1_first_packet(pkt: &[u8]) -> Result<(u16, usize, Vec<u8>), String> {
    if pkt.len() < 9 || pkt[0] != b'?' || pkt[1] != b'#' || pkt[2] != b'#' {
        return Err(
            "Invalid Trezor USB response header (timed out or unexpected frame)".to_string(),
        );
    }
    let r_type = u16::from_be_bytes([pkt[3], pkt[4]]);
    let r_len = u32::from_be_bytes([pkt[5], pkt[6], pkt[7], pkt[8]]) as usize;
    if r_len > MAX_TREZOR_FRAME_BYTES {
        return Err(format!(
            "Trezor USB frame length {r_len} exceeds safety limit"
        ));
    }
    let mut out = Vec::with_capacity(r_len.min(4096));
    let take_first = (pkt.len() - 9).min(r_len);
    out.extend_from_slice(&pkt[9..9 + take_first]);
    Ok((r_type, r_len, out))
}

fn push_codec_v1_cont_packet(
    out: &mut Vec<u8>,
    total_len: usize,
    pkt: &[u8],
) -> Result<(), String> {
    if pkt.len() < 2 || pkt[0] != b'?' {
        return Err("Truncated or malformed Trezor USB continuation packet".to_string());
    }
    let need = total_len.saturating_sub(out.len()).min(pkt.len() - 1);
    out.extend_from_slice(&pkt[1..1 + need]);
    Ok(())
}

fn hid_exchange(
    dev: &hidapi::HidDevice,
    msg_type: u16,
    payload: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let packets = encode_codec_v1_packets(msg_type, payload)?;

    // Send 64-byte HID reports prefixed with report ID 0x00.
    for pkt in &packets {
        let mut hid_pkt = [0u8; TREZOR_PACKET_SIZE + 1];
        hid_pkt[0] = 0x00; // HID report ID
        hid_pkt[1..].copy_from_slice(pkt);
        let written = dev
            .write(&hid_pkt)
            .map_err(|e| format!("Trezor HID write failed: {e}"))?;
        if written < TREZOR_PACKET_SIZE {
            return Err(format!(
                "Trezor HID short write ({written} < {TREZOR_PACKET_SIZE} bytes)"
            ));
        }
    }

    // Read response packets (60s timeout for physical button confirmation).
    let mut first = [0u8; TREZOR_PACKET_SIZE];
    let n = dev
        .read_timeout(&mut first, 60_000)
        .map_err(|e| format!("Trezor HID read failed: {e}"))?;
    let (r_type, r_len, mut out) = parse_codec_v1_first_packet(&first[..n])?;

    let cont_deadline = Instant::now() + TREZOR_USB_CONT_READ_TIMEOUT;
    while out.len() < r_len {
        let Some(rem) = cont_deadline.checked_duration_since(Instant::now()) else {
            return Err("Trezor HID continuation transfer timed out".to_string());
        };
        let timeout_ms = i32::try_from(rem.as_millis()).unwrap_or(15_000).max(1);
        let mut pkt = [0u8; TREZOR_PACKET_SIZE];
        let m = dev
            .read_timeout(&mut pkt, timeout_ms)
            .map_err(|e| format!("Trezor HID continuation read failed: {e}"))?;
        push_codec_v1_cont_packet(&mut out, r_len, &pkt[..m])?;
    }
    Ok((r_type, out))
}

fn bridge_post(path: &str, body: &str, read_timeout: Duration) -> Result<String, String> {
    if !path.starts_with('/')
        || path
            .bytes()
            .any(|b| b <= 0x20 || matches!(b, b'?' | b'#' | b'\\'))
    {
        return Err("Invalid Trezor Bridge request path".to_string());
    }
    let mut stream = TcpStream::connect_timeout(&TREZOR_BRIDGE_SOCK, Duration::from_millis(300))
        .map_err(|e| format!("Trezor Bridge unavailable: {e}"))?;
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|e| format!("Failed to set Trezor Bridge read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("Failed to set Trezor Bridge write timeout: {e}"))?;

    let head_req = format!(
        "POST {path} HTTP/1.1\r\nHost: {TREZOR_BRIDGE_ADDR}\r\nOrigin: https://koban.dcr.pw\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head_req.as_bytes())
        .and_then(|()| stream.write_all(body.as_bytes()))
        .map_err(|e| format!("Trezor Bridge write error: {e}"))?;

    let deadline = Instant::now() + read_timeout;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err("Trezor Bridge HTTP read exceeded total deadline".to_string());
        };
        stream
            .set_read_timeout(Some(rem))
            .map_err(|e| format!("Failed to update Trezor Bridge read timeout: {e}"))?;
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("Trezor Bridge read error: {e}"))?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_TREZOR_BRIDGE_HTTP_BYTES {
            return Err("Trezor Bridge HTTP response exceeds safety limit".to_string());
        }
        raw.extend_from_slice(&chunk[..n]);
    }

    let Some(split_pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("Malformed Trezor Bridge HTTP response".to_string());
    };
    let head = std::str::from_utf8(&raw[..split_pos])
        .map_err(|_| "Non-UTF8 Trezor Bridge HTTP response headers".to_string())?;
    let resp_body = String::from_utf8_lossy(&raw[split_pos + 4..]);
    let status_line = head
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end_matches('\r');
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if !((proto == "HTTP/1.1" || proto == "HTTP/1.0") && code == "200") {
        return Err(format!(
            "Trezor Bridge returned {status_line}: {}",
            resp_body.trim()
        ));
    }
    Ok(resp_body.into_owned())
}

// ---------------------------------------------------------------------------
// Minimal zero-unsafe Protobuf wire codec
// ---------------------------------------------------------------------------

fn pb_write_varint(buf: &mut Vec<u8>, field: u32, val: u64) {
    pb_encode_raw_varint(buf, u64::from(field) << 3);
    pb_encode_raw_varint(buf, val);
}

fn pb_write_bytes(buf: &mut Vec<u8>, field: u32, data: &[u8]) {
    pb_encode_raw_varint(buf, (u64::from(field) << 3) | 2);
    pb_encode_raw_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn pb_write_string(buf: &mut Vec<u8>, field: u32, s: &str) {
    pb_write_bytes(buf, field, s.as_bytes());
}

fn pb_encode_raw_varint(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn pb_read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        // 10th byte (shift == 63) may carry only bit 0 (value 0 or 1); reject overflow/continuation.
        if shift == 63 && b > 1 {
            return None;
        }
        out |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(out);
        }
        shift += 7;
    }
    None
}

enum PbValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

struct PbIter<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for PbIter<'a> {
    type Item = (u32, PbValue<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        while self.pos < self.data.len() {
            let tag = pb_read_varint(self.data, &mut self.pos)?;
            let field_u64 = tag >> 3;
            let field = u32::try_from(field_u64).ok().filter(|&f| f != 0)?;
            let wire = (tag & 0x07) as u8;
            match wire {
                0 => {
                    let v = pb_read_varint(self.data, &mut self.pos)?;
                    return Some((field, PbValue::Varint(v)));
                }
                1 => {
                    let end = self.pos.checked_add(8)?;
                    if end > self.data.len() {
                        self.pos = self.data.len();
                        return None;
                    }
                    self.pos = end;
                }
                2 => {
                    let len = usize::try_from(pb_read_varint(self.data, &mut self.pos)?).ok()?;
                    let end = self.pos.checked_add(len)?;
                    if end > self.data.len() {
                        self.pos = self.data.len();
                        return None;
                    }
                    let slice = &self.data[self.pos..end];
                    self.pos = end;
                    return Some((field, PbValue::Bytes(slice)));
                }
                5 => {
                    let end = self.pos.checked_add(4)?;
                    if end > self.data.len() {
                        self.pos = self.data.len();
                        return None;
                    }
                    self.pos = end;
                }
                _ => {
                    self.pos = self.data.len();
                    return None;
                }
            }
        }
        None
    }
}

fn pb_iter(data: &[u8]) -> PbIter<'_> {
    PbIter { data, pos: 0 }
}

#[cfg(test)]
fn pb_find_varint(data: &[u8], field: u32) -> Option<u64> {
    pb_iter(data).find_map(|(f, v)| match (f, v) {
        (f, PbValue::Varint(n)) if f == field => Some(n),
        _ => None,
    })
}

fn pb_find_bytes_ref(data: &[u8], field: u32) -> Option<&[u8]> {
    pb_iter(data).find_map(|(f, v)| match (f, v) {
        (f, PbValue::Bytes(b)) if f == field => Some(b),
        _ => None,
    })
}

fn pb_find_bytes(data: &[u8], field: u32) -> Option<Vec<u8>> {
    pb_find_bytes_ref(data, field).map(ToOwned::to_owned)
}

fn pb_find_string(data: &[u8], field: u32) -> Option<String> {
    pb_find_bytes_ref(data, field).and_then(|b| std::str::from_utf8(b).ok().map(str::to_owned))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("Odd-length hex string from Trezor Bridge".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = from_hex_nibble(pair[0])?;
        let lo = from_hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("Invalid hex byte 0x{b:02x} from Trezor Bridge")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_roundtrip_and_tx_request_parsing() {
        let mut ser = Vec::new();
        pb_write_varint(&mut ser, 1, 0);
        pb_write_bytes(&mut ser, 2, &[0x30, 0x44, 0x02, 0x20]);
        pb_write_bytes(&mut ser, 3, &[0x01, 0x00, 0x00, 0x00]);

        let mut det = Vec::new();
        pb_write_varint(&mut det, 1, 2);

        let mut msg = Vec::new();
        pb_write_varint(&mut msg, 1, REQ_TXOUTPUT);
        pb_write_bytes(&mut msg, 2, &det);
        pb_write_bytes(&mut msg, 3, &ser);

        let parsed = parse_tx_request(&msg).unwrap();
        assert_eq!(parsed.request_type, REQ_TXOUTPUT);
        assert_eq!(parsed.request_index, 2);
        assert_eq!(parsed.signature_index, Some(0));
        assert_eq!(parsed.signature, Some(&[0x30, 0x44, 0x02, 0x20][..]));
        assert_eq!(parsed.serialized_tx, &[0x01, 0x00, 0x00, 0x00][..]);
        // Missing request_type must fail instead of defaulting to FINISHED.
        assert!(parse_tx_request(&[]).is_err());
    }

    #[test]
    fn pb_iter_handles_overflowing_length_without_panic() {
        // field 1, wire type 2 (length-delimited), varint length = u64::MAX (0xff * 9, 0x01)
        let crafted = [
            0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0xaa,
        ];
        assert!(pb_iter(&crafted).next().is_none());
    }

    #[test]
    fn single_pass_decoders_preserve_first_occurrence_and_parse_features() {
        let mut features_raw = Vec::new();
        pb_write_varint(&mut features_raw, 2, 2);
        pb_write_varint(&mut features_raw, 2, 99);
        pb_write_varint(&mut features_raw, 3, 8);
        pb_write_varint(&mut features_raw, 4, 1);
        pb_write_string(&mut features_raw, 10, "Primary");
        pb_write_string(&mut features_raw, 10, "Duplicate");
        pb_write_varint(&mut features_raw, 12, 0);
        pb_write_varint(&mut features_raw, 12, 1);
        pb_write_string(&mut features_raw, 21, "T");
        pb_write_string(&mut features_raw, 21, "Ignored");

        let feat = parse_features(&features_raw);
        assert_eq!(feat.major, 2);
        assert_eq!(feat.minor, 8);
        assert_eq!(feat.patch, 1);
        assert_eq!(feat.label.as_deref(), Some("Primary"));
        assert!(!feat.initialized);
        assert_eq!(feat.model.as_deref(), Some("T"));

        // Duplicate TxRequest fields must retain first occurrence.
        let mut det1 = Vec::new();
        pb_write_varint(&mut det1, 1, 1);
        let mut det2 = Vec::new();
        pb_write_varint(&mut det2, 1, 9);
        let mut tx_req = Vec::new();
        pb_write_varint(&mut tx_req, 1, REQ_TXINPUT);
        pb_write_varint(&mut tx_req, 1, REQ_TXOUTPUT);
        pb_write_bytes(&mut tx_req, 2, &det1);
        pb_write_bytes(&mut tx_req, 2, &det2);
        let parsed = parse_tx_request(&tx_req).unwrap();
        assert_eq!(parsed.request_type, REQ_TXINPUT);
        assert_eq!(parsed.request_index, 1);
    }

    #[test]
    fn parse_public_key_xpub_reencodes_mismatched_network_prefix_for_simnet() {
        let sk = dcroxide_dcrec::secp256k1::PrivateKey::from_bytes(&[0x23u8; 32]).unwrap();
        let pubkey = sk.public_key().serialize_compressed();
        let mut node = Vec::new();
        pb_write_varint(&mut node, 1, 3);
        pb_write_varint(&mut node, 2, 0x1122_3344);
        pb_write_varint(&mut node, 3, 0x8000_0000);
        pb_write_bytes(&mut node, 4, &[0x22u8; 32]);
        pb_write_bytes(&mut node, 6, &pubkey);

        let mut resp = Vec::new();
        pb_write_bytes(&mut resp, 1, &node);
        pb_write_string(&mut resp, 2, "tpubWrongPrefixForSimnet");

        let xpub = parse_public_key_xpub(HardwareNetwork::Simnet, &resp).unwrap();
        assert!(
            xpub.starts_with("spub"),
            "Simnet must produce spub rather than returning mismatched tpub: {xpub}"
        );
        // Invalid checksum xpub with matching prefix must NOT be trusted verbatim.
        let mut resp_bad = Vec::new();
        pb_write_bytes(&mut resp_bad, 1, &node);
        pb_write_string(&mut resp_bad, 2, "spubCorruptChecksumNotValidBase58Check");
        let reencoded = parse_public_key_xpub(HardwareNetwork::Simnet, &resp_bad).unwrap();
        assert_eq!(reencoded, xpub);
    }

    #[test]
    fn trezor_tx_ack_encodes_pay_to_op_return_and_rejects_nonzero_amount() {
        let payload = vec![0x01, 0x02, 0xde, 0xad, 0xbe, 0xef];
        let op_script =
            dcroxide_txscript::stdscript::provably_pruneable_script_v0(&payload).unwrap();
        let req = HardwareSignTxRequest {
            network: HardwareNetwork::Mainnet,
            tx_version: 1,
            lock_time: 0,
            expiry: 0,
            inputs: Vec::new(),
            outputs: vec![crate::HardwareTxOutput {
                amount: 0,
                script_pk: op_script.clone(),
                script_version: 0,
                address: None,
                change_derivation: None,
                op_return_data: Some(payload.clone()),
            }],
        };
        let tx_req = ParsedTxRequest {
            request_type: REQ_TXOUTPUT,
            request_index: 0,
            ..ParsedTxRequest::default()
        };

        let ack = build_tx_ack_payload(&req, &tx_req).unwrap();
        let tx_type = pb_find_bytes(&ack, 1).expect("TxAck.tx");
        let tx_out = pb_find_bytes(&tx_type, 5).expect("TransactionType.outputs");
        assert_eq!(pb_find_varint(&tx_out, 3), Some(0));
        assert_eq!(pb_find_varint(&tx_out, 4), Some(SCRIPT_PAYTOOPRETURN));
        assert_eq!(pb_find_bytes(&tx_out, 6), Some(payload));
        assert_eq!(pb_find_varint(&tx_out, 7), Some(0));

        // Ledger path builds an unsigned MsgTx preserving exact OP_RETURN bytes.
        let unsigned = crate::build_unsigned_msg_tx(&req);
        assert_eq!(unsigned.tx_out.len(), 1);
        assert_eq!(unsigned.tx_out[0].value, 0);
        assert_eq!(unsigned.tx_out[0].version, 0);
        assert_eq!(unsigned.tx_out[0].pk_script, op_script);

        // Non-zero OP_RETURN output must be rejected for Trezor.
        let mut bad_req = req.clone();
        bad_req.outputs[0].amount = 1000;
        assert!(build_tx_ack_payload(&bad_req, &tx_req).is_err());

        // 1-byte small-integer OP_RETURN (e.g. 0x05 -> canonical [0x6a, 0x55], whereas Trezor
        // compiles [0x6a, 0x01, 0x05]) must fail closed rather than mis-signing prefixHash.
        let small_int_script =
            dcroxide_txscript::stdscript::provably_pruneable_script_v0(&[0x05]).unwrap();
        let mut small_req = req;
        small_req.outputs[0].script_pk = small_int_script;
        small_req.outputs[0].op_return_data = Some(vec![0x05]);
        assert!(build_tx_ack_payload(&small_req, &tx_req).is_err());

        // Realistic Maya / THORChain UTF-8 swap memos (<76 B direct push and >=76 B OP_PUSHDATA1)
        // must match Trezor's compiled OP_RETURN script and Ledger's raw prefix serialization.
        for memo in [
            "=:BTC.BTC:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            "=:ETH.ETH:0x71C7656EC7ab88b098defB751B7401B5f6d8976F:1000000000:thor1affiliate:50",
        ] {
            let memo_bytes = memo.as_bytes().to_vec();
            let memo_script =
                dcroxide_txscript::stdscript::provably_pruneable_script_v0(&memo_bytes).unwrap();
            let memo_req = HardwareSignTxRequest {
                network: HardwareNetwork::Mainnet,
                tx_version: 1,
                lock_time: 0,
                expiry: 0,
                inputs: Vec::new(),
                outputs: vec![crate::HardwareTxOutput {
                    amount: 0,
                    script_pk: memo_script.clone(),
                    script_version: 0,
                    address: None,
                    change_derivation: None,
                    op_return_data: Some(memo_bytes.clone()),
                }],
            };
            let memo_ack = build_tx_ack_payload(&memo_req, &tx_req).unwrap();
            let memo_tx_type = pb_find_bytes(&memo_ack, 1).expect("TxAck.tx");
            let memo_tx_out = pb_find_bytes(&memo_tx_type, 5).expect("TransactionType.outputs");
            assert_eq!(pb_find_varint(&memo_tx_out, 4), Some(SCRIPT_PAYTOOPRETURN));
            assert_eq!(pb_find_bytes(&memo_tx_out, 6), Some(memo_bytes));

            let ledger_unsigned = crate::build_unsigned_msg_tx(&memo_req);
            assert_eq!(ledger_unsigned.tx_out[0].pk_script, memo_script);
        }
    }

    #[test]
    fn trezor_prev_tx_extradata_rejects_nonzero_or_overflowing_bounds() {
        let empty_req = HardwareSignTxRequest {
            network: HardwareNetwork::Mainnet,
            tx_version: 1,
            lock_time: 0,
            expiry: 0,
            inputs: Vec::new(),
            outputs: Vec::new(),
        };
        let prev_tx = crate::build_unsigned_msg_tx(&empty_req);
        let prev_hash = [0x42u8; 32];
        let mut hash_be = prev_hash;
        hash_be.reverse();
        let req = HardwareSignTxRequest {
            network: HardwareNetwork::Mainnet,
            tx_version: 1,
            lock_time: 0,
            expiry: 0,
            inputs: vec![crate::HardwareTxInput {
                prev_hash,
                prev_index: 0,
                tree: 0,
                amount: 100_000_000,
                sequence: u32::MAX,
                block_height: 100,
                block_index: 1,
                prev_script_pk: vec![0x76, 0xa9],
                prev_script_version: 0,
                derivation: DerivationPath::bip44_address(HardwareNetwork::Mainnet, 0, 0, 0),
                prev_tx: Some(crate::PrevTxData {
                    hash: prev_hash,
                    version: 1,
                    lock_time: 0,
                    expiry: 0,
                    tx: prev_tx,
                }),
            }],
            outputs: Vec::new(),
        };
        let zero_req = ParsedTxRequest {
            request_type: REQ_TXEXTRADATA,
            tx_hash: Some(&hash_be),
            extra_data_offset: 0,
            extra_data_len: 0,
            ..ParsedTxRequest::default()
        };
        assert!(build_tx_ack_payload(&req, &zero_req).is_err());

        let overflow_req = ParsedTxRequest {
            request_type: REQ_TXEXTRADATA,
            tx_hash: Some(&hash_be),
            extra_data_offset: u64::MAX,
            extra_data_len: 16,
            ..ParsedTxRequest::default()
        };
        assert!(build_tx_ack_payload(&req, &overflow_req).is_err());

        // Wire-encoded 1 << 32 must not truncate to 0 in parse_tx_request.
        let mut details = Vec::new();
        pb_write_bytes(&mut details, 2, &hash_be);
        pb_write_varint(&mut details, 3, 1u64 << 32);
        pb_write_varint(&mut details, 4, 1u64 << 32);
        let mut raw_msg = Vec::new();
        pb_write_varint(&mut raw_msg, 1, REQ_TXEXTRADATA);
        pb_write_bytes(&mut raw_msg, 2, &details);
        let parsed_high_bit = parse_tx_request(&raw_msg).unwrap();
        assert_eq!(parsed_high_bit.extra_data_len, 1u64 << 32);
        assert_eq!(parsed_high_bit.extra_data_offset, 1u64 << 32);
        assert!(build_tx_ack_payload(&req, &parsed_high_bit).is_err());

        let huge_alloc_req = ParsedTxRequest {
            request_type: REQ_TXEXTRADATA,
            tx_hash: Some(&hash_be),
            extra_data_offset: 0,
            extra_data_len: 100 * 1024 * 1024,
            ..ParsedTxRequest::default()
        };
        assert!(build_tx_ack_payload(&req, &huge_alloc_req).is_err());
    }

    #[test]
    fn trezor_bridge_segment_validation_blocks_http_and_path_injection() {
        assert!(validate_bridge_segment("path", "1:2").is_ok());
        assert!(validate_bridge_segment("session", "abc-123_4.5").is_ok());
        assert!(validate_bridge_segment("path", "").is_err());
        assert!(validate_bridge_segment("path", "../release/1").is_err());
        assert!(validate_bridge_segment("path", "1/2").is_err());
        assert!(validate_bridge_segment("session", "1 HTTP/1.1\r\nX-Injected: 1").is_err());
        assert!(TrezorTransport::open_bridge("1\r\nHost: evil").is_err());
    }

    #[test]
    fn codec_v1_packets_roundtrip_single_and_multiframe_boundaries() {
        for len in [0usize, 1, 55, 56, 118, 119, 512] {
            let payload: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                .collect();
            let pkts = encode_codec_v1_packets(MSG_TX_ACK, &payload).expect("encode packets");
            assert!(!pkts.is_empty());
            for pkt in &pkts {
                assert_eq!(pkt[0], b'?');
            }
            let (r_type, r_len, mut out) =
                parse_codec_v1_first_packet(&pkts[0]).expect("parse first packet");
            assert_eq!(r_type, MSG_TX_ACK);
            assert_eq!(r_len, len);
            for pkt in &pkts[1..] {
                push_codec_v1_cont_packet(&mut out, r_len, pkt).expect("push cont packet");
            }
            assert_eq!(out, payload);
        }
    }

    #[test]
    fn codec_v1_rejects_bad_magic_truncated_and_oversized_frames() {
        assert!(parse_codec_v1_first_packet(&[b'?', b'#', b'#', 0, 0]).is_err());
        assert!(parse_codec_v1_first_packet(&[0u8; 64]).is_err());

        // Length exceeding MAX_TREZOR_FRAME_BYTES must be rejected.
        let mut oversized = [0u8; 64];
        oversized[0..3].copy_from_slice(b"?##");
        oversized[5..9].copy_from_slice(&((MAX_TREZOR_FRAME_BYTES as u32) + 1).to_be_bytes());
        assert!(parse_codec_v1_first_packet(&oversized).is_err());

        let mut out = Vec::new();
        assert!(push_codec_v1_cont_packet(&mut out, 10, &[0x00, 0x01]).is_err());
        assert!(push_codec_v1_cont_packet(&mut out, 10, b"?").is_err());
    }

    #[test]
    fn parse_trezor_usb_id_and_model_formatting() {
        assert_eq!(
            parse_trezor_usb_id("usb:001:5"),
            Some(("001".to_string(), 5))
        );
        assert_eq!(
            parse_trezor_usb_id("usb:0000:00:14.0:12"),
            Some(("0000:00:14.0".to_string(), 12))
        );
        assert_eq!(parse_trezor_usb_id("usb::5"), None);
        assert_eq!(parse_trezor_usb_id("usb:001:999"), None);
        assert_eq!(parse_trezor_usb_id("hid:/dev/hidraw0"), None);

        let mut one = HardwareDeviceInfo {
            id: "usb:001:2".to_string(),
            vendor: HardwareVendor::Trezor,
            transport: HardwareTransportKind::DirectUsb,
            model: "Trezor".to_string(),
            label: String::new(),
            firmware_version: String::new(),
            initialized: true,
        };
        apply_features(
            &mut one,
            &ParsedFeatures {
                major: 1,
                minor: 12,
                patch: 1,
                label: Some("Cold".to_string()),
                initialized: true,
                model: Some("1".to_string()),
            },
        );
        assert_eq!(one.model, "Trezor Model One");
        assert_eq!(one.firmware_version, "v1.12.1");

        apply_features(
            &mut one,
            &ParsedFeatures {
                major: 2,
                minor: 8,
                patch: 0,
                label: Some("Vault".to_string()),
                initialized: true,
                model: Some("T".to_string()),
            },
        );
        assert_eq!(one.model, "Trezor Model T");
        assert_eq!(one.label, "Vault");
    }
}
