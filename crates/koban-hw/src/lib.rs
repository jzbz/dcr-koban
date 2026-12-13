// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Hardware wallet signing abstraction for Decred Koban.
//!
//! Scheduled for the final implementation phase (**M8**) once the full software
//! wallet, privacy, staking, governance, full-node, and built-in Tor stack is
//! complete and hardened.

/// Connected hardware device metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareDeviceInfo {
    /// Device model label (e.g. `"Trezor Safe 3"`).
    pub model: String,
    /// User-configured device label.
    pub label: String,
    /// Firmware version string.
    pub firmware_version: String,
}

/// Abstract signer interface implemented by hardware wallet transports.
pub trait HardwareSigner: Send + Sync {
    /// Returns metadata for the connected device.
    fn device_info(&self) -> HardwareDeviceInfo;

    /// Exports a BIP0044 extended public key (`dpub...`) for watch-only pairing.
    ///
    /// # Errors
    /// Returns a user-facing error if the device is disconnected or the user
    /// cancels confirmation on-device.
    fn export_xpub(&self, account_index: u32) -> Result<String, String>;
}
