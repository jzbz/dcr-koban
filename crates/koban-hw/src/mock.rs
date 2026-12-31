// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Deterministic pure-Rust virtual hardware wallet signer for automated tests.
//!
//! Backed by real `purse-hdkeychain` BIP-32 derivation and real `dcroxide-dcrec`
//! secp256k1 ECDSA signatures so end-to-end watch-only pairing, address
//! verification, transaction signing, and message signing can be verified
//! cryptographically in CI without physical USB devices.

use dcroxide_crypto::blake256::sum256;
use dcroxide_dcrec::secp256k1::{PrivateKey, ecdsa};
use dcroxide_txscript::stdaddr::{hash160, new_address_pub_key_hash_ecdsa_secp256k1_v0};
use dcroxide_txscript::{SIG_HASH_ALL, calc_signature_hash_checked};
use purse_hdkeychain::ExtendedKey;

use crate::{
    DerivationPath, HardwareDeviceInfo, HardwareNetwork, HardwareSignTxRequest, HardwareSignedTx,
    HardwareSigner, HardwareTransportKind, HardwareVendor, SIGHASH_ALL_BYTE,
    build_p2pkh_script_sig, build_unsigned_msg_tx,
};

/// Deterministic software-emulated hardware signer for testing Trezor/Ledger
/// workflows end to end.
pub struct MockHardwareSigner {
    info: HardwareDeviceInfo,
    seed: [u8; 32],
}

impl MockHardwareSigner {
    /// Creates a deterministic virtual hardware signer from a 32-byte test seed.
    #[must_use]
    pub fn new(model: &str, label: &str, seed: [u8; 32]) -> Self {
        Self {
            info: HardwareDeviceInfo {
                id: format!("mock:{label}"),
                vendor: HardwareVendor::VirtualMock,
                transport: HardwareTransportKind::Mock,
                model: model.to_string(),
                label: label.to_string(),
                firmware_version: "v2.8.0-mock".to_string(),
                initialized: true,
            },
            seed,
        }
    }

    /// Creates a default test device emulating a Trezor Model T.
    #[must_use]
    pub fn new_test_device() -> Self {
        Self::new("Trezor Model T (Virtual)", "Test Vault", [0x5A; 32])
    }

    fn derive_key(
        &self,
        network: HardwareNetwork,
        path: &DerivationPath,
    ) -> Result<ExtendedKey, String> {
        let mut key = ExtendedKey::new_master(&self.seed, &network.hd_versions())
            .map_err(|e| format!("mock master key failed: {e}"))?;
        for &child in path.as_slice() {
            key = key
                .child(child)
                .map_err(|e| format!("mock derive child {child} failed: {e}"))?;
        }
        Ok(key)
    }
}

impl HardwareSigner for MockHardwareSigner {
    fn device_info(&self) -> HardwareDeviceInfo {
        self.info.clone()
    }

    fn export_xpub(
        &self,
        network: HardwareNetwork,
        account_index: u32,
        _show_on_device: bool,
    ) -> Result<String, String> {
        let path = DerivationPath::bip44_account(network, account_index);
        let acct = self.derive_key(network, &path)?;
        Ok((*acct.neuter().string()).clone())
    }

    fn display_address(
        &self,
        network: HardwareNetwork,
        path: &DerivationPath,
    ) -> Result<String, String> {
        let key = self.derive_key(network, path)?;
        let pub_key = key.neuter();
        let pkh = hash160(pub_key.serialized_pub_key());
        let params = network.chain_params();
        let addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(&pkh, &params)
            .map_err(|e| format!("mock address encode failed: {e}"))?;
        Ok(addr.to_string())
    }

    fn sign_transaction(&self, req: &HardwareSignTxRequest) -> Result<HardwareSignedTx, String> {
        let unsigned_tx = build_unsigned_msg_tx(req);
        let mut signatures = Vec::with_capacity(req.inputs.len());
        let mut pubkeys = Vec::with_capacity(req.inputs.len());
        let mut script_sigs = Vec::with_capacity(req.inputs.len());

        for (idx, inp) in req.inputs.iter().enumerate() {
            let key = self.derive_key(req.network, &inp.derivation)?;
            let priv_arr = key
                .priv_key_bytes()
                .map_err(|e| format!("mock privkey failed: {e}"))?;
            let sk = PrivateKey::from_bytes(&priv_arr)
                .ok_or_else(|| "mock secp256k1 private key invalid".to_string())?;
            let pk = sk.public_key().serialize_compressed();

            let sighash =
                calc_signature_hash_checked(&inp.prev_script_pk, SIG_HASH_ALL, &unsigned_tx, idx)
                    .map_err(|e| format!("sighash failed for input #{idx}: {e}"))?;
            let sig = ecdsa::sign(&sk, &sighash);
            let mut der = sig.serialize();
            der.push(SIGHASH_ALL_BYTE);

            let script_sig = build_p2pkh_script_sig(&der, &pk);
            signatures.push(der);
            pubkeys.push(pk.to_vec());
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
        network: HardwareNetwork,
        path: &DerivationPath,
        message: &str,
    ) -> Result<Vec<u8>, String> {
        let key = self.derive_key(network, path)?;
        let priv_arr = key
            .priv_key_bytes()
            .map_err(|e| format!("mock privkey failed: {e}"))?;
        let sk = PrivateKey::from_bytes(&priv_arr)
            .ok_or_else(|| "mock secp256k1 private key invalid".to_string())?;

        let mut buf = Vec::new();
        let header = b"Decred Signed Message:\n";
        write_compact_size(&mut buf, header.len());
        buf.extend_from_slice(header);
        let msg = message.as_bytes();
        write_compact_size(&mut buf, msg.len());
        buf.extend_from_slice(msg);
        let digest = sum256(&buf);
        let sig = ecdsa::sign_compact(&sk, &digest, true);
        Ok(sig.to_vec())
    }
}

fn write_compact_size(buf: &mut Vec<u8>, len: usize) {
    if len < 0xfd {
        buf.push(len as u8);
    } else if let Ok(v) = u16::try_from(len) {
        buf.push(0xfd);
        buf.extend_from_slice(&v.to_le_bytes());
    } else if let Ok(v) = u32::try_from(len) {
        buf.push(0xfe);
        buf.extend_from_slice(&v.to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&(len as u64).to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HardwareTxInput, HardwareTxOutput};
    use dcroxide_txscript::stdaddr::decode_address;

    #[test]
    fn mock_hardware_signer_exports_valid_xpub_address_and_tx_signature() {
        let hw = MockHardwareSigner::new_test_device();
        let xpub = hw.export_xpub(HardwareNetwork::Simnet, 0, false).unwrap();
        assert!(xpub.starts_with("spub"));

        let path = DerivationPath::bip44_address(HardwareNetwork::Simnet, 0, 0, 0);
        let addr_str = hw.display_address(HardwareNetwork::Simnet, &path).unwrap();
        let params = HardwareNetwork::Simnet.chain_params();
        let addr = decode_address(&addr_str, &params).unwrap();
        let (_, prev_script) = addr.payment_script();

        let req = HardwareSignTxRequest {
            network: HardwareNetwork::Simnet,
            tx_version: 1,
            lock_time: 0,
            expiry: 0,
            inputs: vec![HardwareTxInput {
                prev_hash: [0x11; 32],
                prev_index: 0,
                tree: 0,
                sequence: u32::MAX,
                amount: 100_000_000,
                block_height: 10,
                block_index: 1,
                derivation: path.clone(),
                prev_script_pk: prev_script.clone(),
                prev_script_version: 0,
                prev_tx: None,
            }],
            outputs: vec![HardwareTxOutput {
                amount: 99_990_000,
                script_pk: prev_script,
                script_version: 0,
                address: Some(addr_str),
                change_derivation: None,
                op_return_data: None,
            }],
        };

        let signed = hw.sign_transaction(&req).unwrap();
        assert_eq!(signed.signatures.len(), 1);
        assert_eq!(signed.pubkeys.len(), 1);
        assert_eq!(signed.script_sigs.len(), 1);
        assert_eq!(signed.pubkeys[0].len(), 33);

        let msg_sig = hw
            .sign_message(HardwareNetwork::Simnet, &path, "Hello Decred Koban")
            .unwrap();
        assert_eq!(msg_sig.len(), 65);
    }
}
