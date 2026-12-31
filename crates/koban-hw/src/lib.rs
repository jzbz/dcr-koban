// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Hardware wallet transports and signers (**Trezor**, **Ledger**, **Passport Prime**,
//! and **Keystone 3 Pro**) for Decred Koban (**M8**).
//!
//! Supported hardware families:
//! - **Trezor** (Model One, Model T) over direct pure-Rust USB (`nusb`,
//!   WebUSB vendor interface `0x1209:0x53c1`), legacy USB HID (`0x534c:0x0001`),
//!   and optional Trezor Bridge HTTP (`127.0.0.1:21325`) using a pure-Rust
//!   protobuf wire codec implementing Decred `GetPublicKey`, `GetAddress`,
//!   `SignTx` (`TxRequest`/`TxAck` with `expiry`, `decred_tree`, and
//!   `decred_script_version`), and `SignMessage`.
//! - **Ledger** (Nano S, Nano S Plus, Nano X, Stax, Flex) over USB HID
//!   (64-byte channel `0x0101` framing) and optional Speculos TCP emulator
//!   (`KOBAN_LEDGER_SPECULOS`) speaking the Decred BOLOS app (`CLA = 0xE0`).
//! - **Virtual Mock Signer** (`mock::MockHardwareSigner`) backed by real
//!   `purse-hdkeychain` + `dcroxide-dcrec` secp256k1 keys for deterministic
//!   automated testing without physical USB hardware.

pub mod keystone;
pub mod ledger;
pub mod mock;
pub mod passport;
pub mod qr_scan;
pub mod trezor;

use std::fmt;

use dcroxide_chaincfg::Params;
use dcroxide_crypto::blake256::sum256d;
use dcroxide_crypto::ripemd160::sum160;
use dcroxide_wire::MsgTx;
use purse_hdkeychain::HdVersions;

/// Decred `SigHashAll` trailing byte (`0x01`).
pub const SIGHASH_ALL_BYTE: u8 = 0x01;

/// Hardened BIP-32 child index offset (`2^31`).
pub const HARDENED: u32 = 0x8000_0000;

/// Supported hardware wallet vendor family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareVendor {
    /// SatoshiLabs Trezor (Model One, Model T).
    Trezor,
    /// Ledger (Nano S, Nano S Plus, Nano X, Stax, Flex).
    Ledger,
    /// Foundation Devices Passport Prime (air-gapped QR / Airlock).
    Passport,
    /// Keystone 3 Pro (air-gapped BC-UR QR and USB EAPDU).
    Keystone,
    /// Deterministic in-memory mock device for automated tests.
    VirtualMock,
}

impl HardwareVendor {
    /// Stable lowercase identifier persisted in `wallets.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trezor => "trezor",
            Self::Ledger => "ledger",
            Self::Passport => "passport",
            Self::Keystone => "keystone",
            Self::VirtualMock => "mock",
        }
    }

    /// Parses a persisted lowercase vendor identifier (e.g. `"trezor"`, `"ledger"`, `"passport"`, `"keystone"`, `"mock"`).
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "trezor" => Some(Self::Trezor),
            "ledger" => Some(Self::Ledger),
            "passport" => Some(Self::Passport),
            "keystone" => Some(Self::Keystone),
            "mock" => Some(Self::VirtualMock),
            _ => None,
        }
    }

    /// Human-readable display label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Trezor => "Trezor",
            Self::Ledger => "Ledger",
            Self::Passport => "Passport Prime",
            Self::Keystone => "Keystone 3 Pro",
            Self::VirtualMock => "Virtual Hardware",
        }
    }
}

/// Active transport channel used to communicate with a hardware device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareTransportKind {
    /// Trezor Bridge loopback HTTP (`127.0.0.1:21325`).
    TrezorBridge,
    /// Direct pure-Rust USB (`nusb` vendor/WebUSB interface, e.g. Trezor `0x1209:0x53c1`).
    DirectUsb,
    /// Direct USB HID (`/dev/hidraw*`, macOS IOKit, Windows HID).
    UsbHid,
    /// Keystone 3 Pro USB EAPDU (vendor interface `0xFF`, VID `0x1209` / PID `0x3001`).
    KeystoneUsb,
    /// Ledger Speculos TCP emulator (`KOBAN_LEDGER_SPECULOS`).
    SpeculosTcp,
    /// Air-gapped QR (animated UR) and Airlock / USB removable files.
    Airgapped,
    /// In-memory test signer.
    Mock,
}

impl HardwareTransportKind {
    /// Human-readable transport description for the UI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::TrezorBridge => "Trezor Bridge",
            Self::DirectUsb => "Direct USB",
            Self::UsbHid => "USB HID",
            Self::KeystoneUsb => "Keystone USB",
            Self::SpeculosTcp => "Speculos TCP",
            Self::Airgapped => "Air-Gapped (QR / Airlock)",
            Self::Mock => "Virtual",
        }
    }
}

/// Target Decred network parameters for hardware wallet derivation and encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareNetwork {
    /// Decred Mainnet (SLIP-44 coin type `42`, `dpub`, coin `"Decred"`).
    Mainnet,
    /// Decred Testnet3 (SLIP-44 coin type `1`, `tpub`, coin `"Decred Testnet"`).
    Testnet3,
    /// Decred Simnet (SLIP-44 coin type `1`, `spub`, coin `"Decred Testnet"`).
    Simnet,
}

impl HardwareNetwork {
    /// SLIP-44 BIP-44 coin type index (unhardened).
    #[must_use]
    pub const fn coin_type(self) -> u32 {
        match self {
            Self::Mainnet => 42,
            Self::Testnet3 | Self::Simnet => 1,
        }
    }

    /// `dcr-rs` air-gap network identifier (`0` = Mainnet, `1` = Testnet3, `2` = Simnet).
    #[must_use]
    pub const fn airgap_id(self) -> u8 {
        match self {
            Self::Mainnet => 0,
            Self::Testnet3 => 1,
            Self::Simnet => 2,
        }
    }

    /// Trezor `coin_name` string recognized by Trezor firmware.
    #[must_use]
    pub const fn trezor_coin_name(self) -> &'static str {
        match self {
            Self::Mainnet => "Decred",
            Self::Testnet3 | Self::Simnet => "Decred Testnet",
        }
    }

    /// Extended public/private key version bytes for this Decred network.
    #[must_use]
    pub const fn hd_versions(self) -> HdVersions {
        match self {
            Self::Mainnet => HdVersions::MAINNET,
            Self::Testnet3 => HdVersions::TESTNET3,
            Self::Simnet => HdVersions::SIMNET,
        }
    }

    /// Corresponding `dcroxide_chaincfg::Params` value.
    #[must_use]
    pub fn chain_params(self) -> Params {
        match self {
            Self::Mainnet => dcroxide_chaincfg::mainnet_params(),
            Self::Testnet3 => dcroxide_chaincfg::testnet3_params(),
            Self::Simnet => dcroxide_chaincfg::simnet_params(),
        }
    }
}

/// BIP-32 / BIP-44 derivation path (hardened components carry [`HARDENED`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivationPath(pub Vec<u32>);

impl DerivationPath {
    /// Decred BIP-44 coin level: `m/44'/coin_type'`.
    #[must_use]
    pub fn bip44_coin(network: HardwareNetwork) -> Self {
        Self(vec![44 | HARDENED, network.coin_type() | HARDENED])
    }

    /// Decred BIP-44 account level: `m/44'/coin_type'/account'`.
    #[must_use]
    pub fn bip44_account(network: HardwareNetwork, account: u32) -> Self {
        Self(vec![
            44 | HARDENED,
            network.coin_type() | HARDENED,
            account | HARDENED,
        ])
    }

    /// Decred BIP-44 address level: `m/44'/coin_type'/account'/branch/index`.
    #[must_use]
    pub fn bip44_address(network: HardwareNetwork, account: u32, branch: u32, index: u32) -> Self {
        Self(vec![
            44 | HARDENED,
            network.coin_type() | HARDENED,
            account | HARDENED,
            branch,
            index,
        ])
    }

    /// Returns the raw BIP-32 path components.
    #[must_use]
    pub fn as_slice(&self) -> &[u32] {
        &self.0
    }
}

impl fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "m")?;
        for &part in &self.0 {
            if part & HARDENED != 0 {
                write!(f, "/{}'", part & !HARDENED)?;
            } else {
                write!(f, "/{part}")?;
            }
        }
        Ok(())
    }
}

/// Connected hardware device metadata discovered during enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareDeviceInfo {
    /// Transport-specific device identifier (Bridge path, HID path, or host:port).
    pub id: String,
    /// Vendor family (`Trezor`, `Ledger`, or `VirtualMock`).
    pub vendor: HardwareVendor,
    /// Active transport channel.
    pub transport: HardwareTransportKind,
    /// Device model label (e.g. `"Trezor Model T"`, `"Ledger Nano X"`).
    pub model: String,
    /// User-configured device label (or transport hint).
    pub label: String,
    /// Firmware or app version string.
    pub firmware_version: String,
    /// Whether the device is initialized and ready for pairing/signing.
    pub initialized: bool,
}

/// Previous transaction data referenced by an input (required by Trezor `TxAck`
/// and Ledger trusted-input verification).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevTxData {
    /// Transaction hash (32-byte wire order).
    pub hash: [u8; 32],
    /// Decred transaction version.
    pub version: u16,
    /// Transaction lock time.
    pub lock_time: u32,
    /// Decred transaction expiry height.
    pub expiry: u32,
    /// Full previous `MsgTx` inputs and outputs.
    pub tx: MsgTx,
}

/// One unsigned input to be signed by the hardware wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareTxInput {
    /// Outpoint previous transaction hash (32-byte wire order).
    pub prev_hash: [u8; 32],
    /// Outpoint output index.
    pub prev_index: u32,
    /// Decred transaction tree (`0` = regular, `1` = stake).
    pub tree: i8,
    /// Input sequence number (`0xffff_ffff` default).
    pub sequence: u32,
    /// Input value in atoms.
    pub amount: i64,
    /// Block height where the input UTXO was mined (`0` if unconfirmed).
    pub block_height: u32,
    /// Block index where the input UTXO was mined.
    pub block_index: u32,
    /// BIP-44 derivation path of the signing key.
    pub derivation: DerivationPath,
    /// Previous output `PkScript`.
    pub prev_script_pk: Vec<u8>,
    /// Previous output script version (`0`).
    pub prev_script_version: u16,
    /// Optional full previous transaction for Trezor `TxAck` / Ledger verification.
    pub prev_tx: Option<PrevTxData>,
}

/// One transaction output in a hardware signing request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareTxOutput {
    /// Output value in atoms.
    pub amount: i64,
    /// Output `PkScript`.
    pub script_pk: Vec<u8>,
    /// Output script version (`0`).
    pub script_version: u16,
    /// Decred destination address (when standard pay-to-address).
    pub address: Option<String>,
    /// Change BIP-44 derivation path when this output returns change to the
    /// same hardware wallet (lets Trezor/Ledger verify change silently).
    pub change_derivation: Option<DerivationPath>,
    /// Optional raw `OP_RETURN` payload bytes (`amount == 0`), encoded as
    /// `PAYTOOPRETURN` on Trezor devices.
    pub op_return_data: Option<Vec<u8>>,
}

/// Unsigned Decred transaction signing request for a hardware wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareSignTxRequest {
    /// Target Decred network.
    pub network: HardwareNetwork,
    /// Decred transaction version (`1`).
    pub tx_version: u16,
    /// Transaction lock time (`0`).
    pub lock_time: u32,
    /// Decred transaction expiry height (`0` = no expiry).
    pub expiry: u32,
    /// Inputs to sign (in exact `MsgTx::tx_in` order).
    pub inputs: Vec<HardwareTxInput>,
    /// Outputs (in exact `MsgTx::tx_out` order).
    pub outputs: Vec<HardwareTxOutput>,
}

/// Signatures and ready-to-attach Decred `scriptSig`s returned by a hardware signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareSignedTx {
    /// DER-encoded ECDSA signatures with trailing `SigHashAll` (`0x01`), one per input.
    pub signatures: Vec<Vec<u8>>,
    /// 33-byte compressed secp256k1 public keys, one per input.
    pub pubkeys: Vec<Vec<u8>>,
    /// Complete Decred P2PKH `scriptSig` payloads (`<push sig> <push pubkey>`), one per input.
    pub script_sigs: Vec<Vec<u8>>,
    /// Optional complete serialized transaction bytes (when provided by Trezor).
    pub serialized_tx: Option<Vec<u8>>,
}

/// Abstract signer interface implemented by Trezor, Ledger, and virtual mock transports.
pub trait HardwareSigner: Send + Sync {
    /// Returns metadata for the connected device.
    fn device_info(&self) -> HardwareDeviceInfo;

    /// Exports a BIP-44 Decred extended public key (`dpub`/`tpub`/`spub`) for
    /// watch-only pairing at `m/44'/coin_type'/account'`.
    ///
    /// # Errors
    /// Returns a user-facing error if the device is disconnected, locked, the
    /// Decred app is not open (Ledger), or the user rejects on-device.
    fn export_xpub(
        &self,
        network: HardwareNetwork,
        account_index: u32,
        show_on_device: bool,
    ) -> Result<String, String>;

    /// Displays and confirms a Decred address on the hardware screen for the
    /// given BIP-44 derivation path, returning the verified address string.
    ///
    /// # Errors
    /// Returns a user-facing error if the device rejects or disconnects.
    fn display_address(
        &self,
        network: HardwareNetwork,
        path: &DerivationPath,
    ) -> Result<String, String>;

    /// Signs a Decred transaction on-device after physical user confirmation.
    ///
    /// # Errors
    /// Returns a user-facing error if signing fails or is cancelled on-device.
    fn sign_transaction(&self, req: &HardwareSignTxRequest) -> Result<HardwareSignedTx, String>;

    /// Signs a plaintext Decred message with the key at `path`.
    ///
    /// # Errors
    /// Returns a user-facing error if message signing fails or is cancelled.
    fn sign_message(
        &self,
        network: HardwareNetwork,
        path: &DerivationPath,
        message: &str,
    ) -> Result<Vec<u8>, String>;
}

/// Enumerates all connected **Keystone 3 Pro** (USB EAPDU), **Ledger**
/// (USB HID + optional `KOBAN_LEDGER_SPECULOS` emulator), and **Trezor**
/// (Direct USB + legacy USB HID + optional Bridge) hardware wallets, probing
/// device features/versions for display in the Launcher scanner.
#[must_use]
pub fn enumerate_devices() -> Vec<HardwareDeviceInfo> {
    let api = hidapi::HidApi::new().ok();
    let mut devices = Vec::new();
    devices.extend(keystone::enumerate_keystone_devices());
    devices.extend(ledger::enumerate_ledger_devices_with_api(api.as_ref()));
    devices.extend(trezor::enumerate_trezor_devices_with_api(api.as_ref()));
    devices
}

/// Discovers connected hardware wallets without opening active device sessions
/// or probing firmware versions, optionally restricted to a single
/// [`HardwareVendor`] so signing/verification never touches unrelated buses.
#[must_use]
pub fn discover_devices(vendor_filter: Option<HardwareVendor>) -> Vec<HardwareDeviceInfo> {
    let mut devices = Vec::new();
    match vendor_filter {
        Some(HardwareVendor::Keystone) => devices.extend(keystone::discover_keystone_devices()),
        Some(HardwareVendor::Ledger) => devices.extend(ledger::discover_ledger_devices()),
        Some(HardwareVendor::Trezor) => devices.extend(trezor::discover_trezor_devices()),
        Some(HardwareVendor::Passport | HardwareVendor::VirtualMock) => {}
        None => {
            let api = hidapi::HidApi::new().ok();
            devices.extend(keystone::discover_keystone_devices());
            devices.extend(ledger::discover_ledger_devices_with_api(api.as_ref()));
            devices.extend(trezor::discover_trezor_devices_with_api(api.as_ref()));
        }
    }
    devices
}

/// Opens a live [`HardwareSigner`] handle for a discovered device.
///
/// # Errors
/// Returns a user-facing error if the device was unplugged or cannot be claimed.
pub fn open_device(info: &HardwareDeviceInfo) -> Result<Box<dyn HardwareSigner>, String> {
    match info.vendor {
        HardwareVendor::Trezor => trezor::open_trezor(info),
        HardwareVendor::Ledger => ledger::open_ledger(info),
        HardwareVendor::Keystone => keystone::open_keystone(info),
        HardwareVendor::Passport => {
            Err("Passport Prime is air-gapped — use QR codes or Airlock files to sign".to_string())
        }
        HardwareVendor::VirtualMock => Err(
            "Virtual mock devices must be constructed via MockHardwareSigner::new_test_device()"
                .to_string(),
        ),
    }
}

/// Encodes a Decred BIP-32 extended public key (`dpub` / `tpub` / `spub`) using
/// Decred's double-BLAKE-256 Base58Check checksum (matching `purse-hdkeychain`).
///
/// # Errors
/// Returns an error if `pubkey` is not a 33-byte compressed key or `chain_code`
/// is not 32 bytes.
pub fn encode_decred_xpub(
    network: HardwareNetwork,
    depth: u8,
    parent_fp: [u8; 4],
    child_num: u32,
    chain_code: &[u8],
    pubkey: &[u8],
) -> Result<String, String> {
    if chain_code.len() != 32 {
        return Err(format!(
            "invalid BIP-32 chain code length {} (expected 32)",
            chain_code.len()
        ));
    }
    if pubkey.len() != 33 {
        return Err(format!(
            "invalid compressed public key length {} (expected 33)",
            pubkey.len()
        ));
    }
    let mut raw = Vec::with_capacity(82);
    raw.extend_from_slice(&network.hd_versions().public);
    raw.push(depth);
    raw.extend_from_slice(&parent_fp);
    raw.extend_from_slice(&child_num.to_be_bytes());
    raw.extend_from_slice(chain_code);
    raw.extend_from_slice(pubkey);
    let cksum = sum256d(&raw);
    raw.extend_from_slice(&cksum[..4]);
    Ok(dcroxide_base58::encode(&raw))
}

/// Validates shared transaction signing invariants before transmitting anything
/// to a hardware device (non-empty I/O, non-negative amounts, valid Decred
/// transaction tree, and `sum(inputs) >= sum(outputs)`).
pub(crate) fn validate_sign_tx_request(req: &HardwareSignTxRequest) -> Result<(), String> {
    if req.inputs.is_empty() || req.outputs.is_empty() {
        return Err("Transaction must have at least one input and one output".to_string());
    }
    let mut total_in: i64 = 0;
    for (idx, inp) in req.inputs.iter().enumerate() {
        if inp.amount < 0 {
            return Err(format!("Input #{idx} carries a negative amount"));
        }
        if inp.tree != 0 && inp.tree != 1 {
            return Err(format!("Input #{idx} has invalid Decred tree {}", inp.tree));
        }
        total_in = total_in
            .checked_add(inp.amount)
            .ok_or_else(|| "Transaction input sum overflowed i64".to_string())?;
    }
    let mut total_out: i64 = 0;
    for (idx, out) in req.outputs.iter().enumerate() {
        if out.amount < 0 {
            return Err(format!("Output #{idx} carries a negative amount"));
        }
        total_out = total_out
            .checked_add(out.amount)
            .ok_or_else(|| "Transaction output sum overflowed i64".to_string())?;
    }
    if total_in < total_out {
        return Err(format!(
            "Transaction outputs ({total_out} atoms) exceed inputs ({total_in} atoms)"
        ));
    }
    Ok(())
}

/// Compresses a 65-byte SEC1 uncompressed secp256k1 public key (`0x04 || X || Y`)
/// or passes through an already-compressed 33-byte public key after validating
/// secp256k1 curve membership.
///
/// # Errors
/// Returns an error if the key length, prefix byte, or curve point is invalid.
pub fn compress_secp256k1_pubkey(key: &[u8]) -> Result<[u8; 33], String> {
    match key.len() {
        33 if key[0] == 0x02 || key[0] == 0x03 => {}
        65 if key[0] == 0x04 => {}
        other => return Err(format!("unexpected secp256k1 public key length {other}")),
    }
    let parsed = dcroxide_dcrec::secp256k1::PublicKey::parse(key)
        .map_err(|err| format!("invalid secp256k1 public key point: {err}"))?;
    Ok(parsed.serialize_compressed())
}

/// Computes the 4-byte Decred BIP-32 parent fingerprint (`RIPEMD160(BLAKE256(pubkey))[..4]`).
#[must_use]
pub fn decred_pubkey_fingerprint(compressed_pubkey: &[u8; 33]) -> [u8; 4] {
    let digest = sum160(&dcroxide_crypto::blake256::sum256(compressed_pubkey));
    [digest[0], digest[1], digest[2], digest[3]]
}

fn has_sighash_all(sig: &[u8]) -> bool {
    if sig.len() >= 2 && sig[0] == 0x30 {
        let der_total = if sig[1] < 0x80 {
            Some(2 + usize::from(sig[1]))
        } else if sig[1] == 0x81 && sig.len() >= 3 {
            Some(3 + usize::from(sig[2]))
        } else {
            None
        };
        if let Some(total) = der_total {
            if sig.len() == total {
                return false;
            }
            if sig.len() == total + 1 && sig.last().copied() == Some(SIGHASH_ALL_BYTE) {
                return true;
            }
        }
    }
    sig.last().copied() == Some(SIGHASH_ALL_BYTE)
}

/// Ensures a DER-encoded ECDSA signature carries a trailing `SigHashAll` (`0x01`) byte.
///
/// Inspects the ASN.1 DER `SEQUENCE` length header rather than checking the last
/// byte alone so a raw DER signature whose `s` integer ends in `0x01` still receives
/// its trailing `SigHashAll` byte.
#[must_use]
pub fn ensure_sighash_all(der_sig_or_with_sighash: &[u8]) -> Vec<u8> {
    if has_sighash_all(der_sig_or_with_sighash) {
        return der_sig_or_with_sighash.to_vec();
    }
    let mut sig = Vec::with_capacity(der_sig_or_with_sighash.len() + 1);
    sig.extend_from_slice(der_sig_or_with_sighash);
    sig.push(SIGHASH_ALL_BYTE);
    sig
}

/// Builds a canonical Decred P2PKH `scriptSig` pushing `(DER signature || SigHashAll)`
/// followed by the 33-byte compressed public key.
#[must_use]
pub fn build_p2pkh_script_sig(der_sig_or_with_sighash: &[u8], pubkey: &[u8]) -> Vec<u8> {
    let already_tagged = has_sighash_all(der_sig_or_with_sighash);
    let sig_len = der_sig_or_with_sighash.len() + usize::from(!already_tagged);
    let mut script = Vec::with_capacity(sig_len + pubkey.len() + 2);
    script.push(sig_len as u8);
    script.extend_from_slice(der_sig_or_with_sighash);
    if !already_tagged {
        script.push(SIGHASH_ALL_BYTE);
    }
    script.push(pubkey.len() as u8);
    script.extend_from_slice(pubkey);
    script
}

/// Validated P2PKH `scriptSig` builder rejecting direct-push length overflows
/// (`sig_len > 75` or `pubkey.len() != 33`) and malformed DER signatures.
///
/// # Errors
///
/// Returns an error if the DER signature does not start with `0x30` or if the
/// final push length (including the `SIGHASH_ALL` byte) is outside `8..=75`.
pub fn try_build_p2pkh_script_sig(
    der_sig_or_with_sighash: &[u8],
    pubkey: &[u8; 33],
) -> Result<Vec<u8>, String> {
    let already_tagged = has_sighash_all(der_sig_or_with_sighash);
    let sig_len = der_sig_or_with_sighash.len() + usize::from(!already_tagged);
    if !(8..=0x4b).contains(&sig_len) || der_sig_or_with_sighash.first().copied() != Some(0x30) {
        return Err(format!(
            "Hardware signer returned invalid DER signature length ({sig_len} bytes)"
        ));
    }
    Ok(build_p2pkh_script_sig(der_sig_or_with_sighash, pubkey))
}

/// Builds a `MsgTx` from a [`HardwareSignTxRequest`] (unsigned, empty `signature_script`s).
#[must_use]
pub fn build_unsigned_msg_tx(req: &HardwareSignTxRequest) -> MsgTx {
    use dcroxide_chainhash::Hash;
    use dcroxide_wire::{OutPoint, TxIn, TxOut};

    let tx_in = req
        .inputs
        .iter()
        .map(|inp| TxIn {
            value_in: inp.amount,
            block_height: inp.block_height,
            block_index: inp.block_index,
            previous_out_point: OutPoint {
                hash: Hash::from(inp.prev_hash),
                index: inp.prev_index,
                tree: inp.tree,
            },
            sequence: inp.sequence,
            signature_script: Vec::new(),
        })
        .collect();

    let tx_out = req
        .outputs
        .iter()
        .map(|out| TxOut {
            value: out.amount,
            version: out.script_version,
            pk_script: out.script_pk.clone(),
        })
        .collect();

    MsgTx {
        ser_type: dcroxide_wire::TxSerializeType::Full,
        version: req.tx_version,
        tx_in,
        tx_out,
        lock_time: req.lock_time,
        expiry: req.expiry,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use purse_hdkeychain::ExtendedKey;

    #[test]
    fn derivation_path_displays_standard_decred_bip44() {
        let p = DerivationPath::bip44_address(HardwareNetwork::Mainnet, 0, 0, 7);
        assert_eq!(p.to_string(), "m/44'/42'/0'/0/7");
        let tp = DerivationPath::bip44_account(HardwareNetwork::Testnet3, 2);
        assert_eq!(tp.to_string(), "m/44'/1'/2'");
    }

    #[test]
    fn encoded_decred_xpub_roundtrips_through_purse_hdkeychain() {
        let seed = [0x42u8; 32];
        let master = ExtendedKey::new_master(&seed, &HdVersions::MAINNET).unwrap();
        let purpose = master.child(44 | HARDENED).unwrap();
        let coin = purpose.child(42 | HARDENED).unwrap();
        let acct = coin.child(HARDENED).unwrap();
        let acct_pub = acct.neuter();
        let acct_str = acct_pub.string();
        let decoded = dcroxide_base58::decode(acct_str.as_str());
        let chain_code = &decoded[13..45];

        let coin_pub = coin.neuter();
        let coin_pk: [u8; 33] = coin_pub.serialized_pub_key().try_into().unwrap();
        let fp = decred_pubkey_fingerprint(&coin_pk);

        let encoded = encode_decred_xpub(
            HardwareNetwork::Mainnet,
            3,
            fp,
            HARDENED,
            chain_code,
            acct_pub.serialized_pub_key(),
        )
        .unwrap();

        assert!(encoded.starts_with("dpub"));
        assert_eq!(encoded, *acct_str);
        let parsed = ExtendedKey::new_key_from_string(&encoded, &HdVersions::MAINNET).unwrap();
        assert_eq!(parsed.serialized_pub_key(), acct_pub.serialized_pub_key());
    }

    #[test]
    fn build_p2pkh_script_sig_appends_sighash_all_when_der_ends_in_0x01() {
        // Canonical 70-byte raw DER signature whose `s` integer ends in 0x01 (no sighash byte).
        let mut raw_der = vec![0x30, 0x44, 0x02, 0x20];
        raw_der.extend_from_slice(&[0x11u8; 32]);
        raw_der.extend_from_slice(&[0x02, 0x20]);
        raw_der.extend_from_slice(&[0x22u8; 31]);
        raw_der.push(0x01);
        assert_eq!(raw_der.len(), 70);

        let pubkey = [0x02u8; 33];
        let script = build_p2pkh_script_sig(&raw_der, &pubkey);
        assert_eq!(
            script[0] as usize, 71,
            "raw DER signature ending in 0x01 must still receive trailing SIGHASH_ALL (0x01)"
        );
        assert_eq!(&script[1..72][69..], &[0x01, SIGHASH_ALL_BYTE]);

        // Idempotent when SIGHASH_ALL is already appended.
        let mut with_sighash = raw_der.clone();
        with_sighash.push(SIGHASH_ALL_BYTE);
        let script2 = build_p2pkh_script_sig(&with_sighash, &pubkey);
        assert_eq!(script, script2);
    }

    #[test]
    fn hardware_vendor_from_id_and_mock_discovery_filter() {
        assert_eq!(
            HardwareVendor::from_id("trezor"),
            Some(HardwareVendor::Trezor)
        );
        assert_eq!(
            HardwareVendor::from_id("LEDGER"),
            Some(HardwareVendor::Ledger)
        );
        assert_eq!(
            HardwareVendor::from_id("mock"),
            Some(HardwareVendor::VirtualMock)
        );
        assert_eq!(HardwareVendor::from_id("unknown"), None);
        assert!(discover_devices(Some(HardwareVendor::VirtualMock)).is_empty());
    }
}
