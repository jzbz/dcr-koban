// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust WebAssembly wallet engine for Decred Koban Web (`koban.dcr.pw/w`).
//!
//! All core cryptographic, storage, SPV, StakeShuffle, `dcrtime`, and governance
//! modules enforce `#[forbid(unsafe_code)]` and contain zero OS-time or OS-thread
//! dependencies. The thin `wasm_bindgen` FFI layer below bridges commands and
//! binary buffers (`Uint8Array`) cleanly to the browser's dedicated Web Worker.

#![allow(clippy::module_name_repetitions)]

#[forbid(unsafe_code)]
mod bip39_english;
#[forbid(unsafe_code)]
pub mod dcrtime;
#[forbid(unsafe_code)]
pub mod demo;
#[forbid(unsafe_code)]
pub mod governance;
#[forbid(unsafe_code)]
pub mod seeds;
#[forbid(unsafe_code)]
pub mod spv;
#[forbid(unsafe_code)]
pub mod stakeshuffle;
#[forbid(unsafe_code)]
pub mod storage;
#[forbid(unsafe_code)]
pub mod wallet;

use serde_json::{Value, json};

use crate::dcrtime::{
    Sha256StreamHasher, build_batch_request, evaluate_verify_digest, normalize_sha256_hex,
    parse_and_verify_proof_json,
};
use crate::demo::DemoWallet;
use crate::governance::sign_politeia_ballot;
use crate::seeds::{
    SeedFormat, decode_restore_seed, generate_seed, parse_birthday_input,
    parse_formatted_seed_backup,
};
use crate::spv::SpvCoordinator;
use crate::stakeshuffle::WasmMixDriver;
use crate::storage::MemoryStorageBackend;
use crate::wallet::{
    NetworkKind, WasmWallet, build_receive_payment_uri, decode_raw_transaction, parse_decred_uri,
    render_qr_svg, validate_address_info, verify_decred_message,
};

enum ActiveMode {
    None,
    Demo(Box<DemoWallet>),
    Live(Box<WasmWallet>),
}

/// Unified stateful engine owned by the browser's dedicated Web Worker.
pub struct KobanEngine {
    mode: ActiveMode,
    spv: SpvCoordinator,
    mixer: WasmMixDriver,
    hashers: std::collections::BTreeMap<u32, Sha256StreamHasher>,
    next_hasher_id: u32,
}

impl Default for KobanEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl KobanEngine {
    /// Creates a new idle [`KobanEngine`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            mode: ActiveMode::None,
            spv: SpvCoordinator::new(),
            mixer: WasmMixDriver::new(NetworkKind::Mainnet),
            hashers: std::collections::BTreeMap::new(),
            next_hasher_id: 1,
        }
    }

    /// Launches the built-in interactive Demo Wallet.
    pub fn open_demo(&mut self) -> Value {
        self.spv.reset();
        self.mode = ActiveMode::Demo(Box::default());
        self.snapshot(0)
    }

    /// Closes any active wallet (wiping decrypted keys on drop).
    pub fn close_wallet(&mut self) {
        self.spv.reset();
        self.mixer.set_enabled(false);
        self.mode = ActiveMode::None;
    }

    /// Creates a new encrypted `.redb` wallet backed by [`MemoryStorageBackend`]
    /// (for IndexedDB fallback or native tests) from a mnemonic/hex seed.
    ///
    /// # Errors
    /// Returns an error if the seed, passphrase, or birthday is invalid.
    pub fn create_memory_wallet(
        &mut self,
        network_str: &str,
        seed_input: &str,
        bip39_passphrase: &str,
        priv_passphrase: &str,
        birthday_input: &str,
        now_unix_secs: i64,
    ) -> Result<Value, String> {
        let network = NetworkKind::parse(network_str);
        let (seed, _) = decode_restore_seed(seed_input, bip39_passphrase)?;
        let inferred_bday = if birthday_input.trim().is_empty() {
            parse_formatted_seed_backup(seed_input).and_then(|(_, b)| b)
        } else {
            None
        };
        let effective_bday = inferred_bday.as_deref().unwrap_or(birthday_input);
        let birthday = parse_birthday_input(effective_bday, now_unix_secs)?;
        let mem = MemoryStorageBackend::new();
        let w = WasmWallet::create_on_backend(
            mem.clone(),
            Some(mem),
            network,
            seed.as_ref(),
            priv_passphrase.as_bytes(),
            birthday,
            now_unix_secs,
        )?;
        self.spv.reset();
        self.mixer = WasmMixDriver::new(network);
        self.mode = ActiveMode::Live(Box::new(w));
        Ok(self.snapshot(now_unix_secs as u64 * 1000))
    }

    /// Opens an existing `.redb` byte image in memory (IndexedDB fallback or imported backup).
    ///
    /// # Errors
    /// Returns an error if the `.redb` image is corrupt or mismatched for `network_str`.
    pub fn open_memory_wallet(
        &mut self,
        network_str: &str,
        bytes: Vec<u8>,
    ) -> Result<Value, String> {
        let network = NetworkKind::parse(network_str);
        let mem = MemoryStorageBackend::from_bytes(bytes);
        let w = WasmWallet::open_on_backend(mem.clone(), Some(mem), network)?;
        self.spv.reset();
        self.mixer = WasmMixDriver::new(network);
        self.mode = ActiveMode::Live(Box::new(w));
        Ok(self.snapshot(0))
    }

    /// Creates a new encrypted `.redb` wallet directly on an OPFS `FileSystemSyncAccessHandle`.
    #[cfg(target_arch = "wasm32")]
    #[allow(clippy::too_many_arguments)]
    pub fn create_opfs_wallet(
        &mut self,
        handle_id: u32,
        network_str: &str,
        seed_input: &str,
        bip39_passphrase: &str,
        priv_passphrase: &str,
        birthday_input: &str,
        now_unix_secs: i64,
    ) -> Result<Value, String> {
        let network = NetworkKind::parse(network_str);
        let (seed, _) = decode_restore_seed(seed_input, bip39_passphrase)?;
        let inferred_bday = if birthday_input.trim().is_empty() {
            parse_formatted_seed_backup(seed_input).and_then(|(_, b)| b)
        } else {
            None
        };
        let effective_bday = inferred_bday.as_deref().unwrap_or(birthday_input);
        let birthday = parse_birthday_input(effective_bday, now_unix_secs)?;
        let backend = crate::storage::OpfsSyncBackend::new(handle_id);
        let w = WasmWallet::create_on_backend(
            backend,
            None,
            network,
            seed.as_ref(),
            priv_passphrase.as_bytes(),
            birthday,
            now_unix_secs,
        )?;
        self.spv.reset();
        self.mixer = WasmMixDriver::new(network);
        self.mode = ActiveMode::Live(Box::new(w));
        Ok(self.snapshot(now_unix_secs as u64 * 1000))
    }

    /// Opens an existing encrypted `.redb` wallet directly on an OPFS `FileSystemSyncAccessHandle`.
    #[cfg(target_arch = "wasm32")]
    pub fn open_opfs_wallet(&mut self, handle_id: u32, network_str: &str) -> Result<Value, String> {
        let network = NetworkKind::parse(network_str);
        let backend = crate::storage::OpfsSyncBackend::new(handle_id);
        let w = WasmWallet::open_on_backend(backend, None, network)?;
        self.spv.reset();
        self.mixer = WasmMixDriver::new(network);
        self.mode = ActiveMode::Live(Box::new(w));
        Ok(self.snapshot(0))
    }

    /// Returns the raw `.redb` bytes when running on the IndexedDB memory fallback.
    #[must_use]
    pub fn memory_db_snapshot(&self) -> Option<Vec<u8>> {
        match &self.mode {
            ActiveMode::Live(w) => w.memory_snapshot(),
            _ => None,
        }
    }

    /// Exports a verified live `.redb` backup file byte image (desktop Koban compatible).
    ///
    /// # Errors
    /// Returns an error if no live wallet is open or backup verification fails.
    pub fn export_verified_backup(&self, now_unix_secs: i64) -> Result<Vec<u8>, String> {
        let _ = crate::storage::set_bulk_sync_mode(false);
        match &self.mode {
            ActiveMode::Live(w) => w.export_verified_backup(now_unix_secs),
            ActiveMode::Demo(_) => Err(
                "Demo Wallet does not have a real .redb file — create a wallet to export backups"
                    .to_string(),
            ),
            ActiveMode::None => Err("No wallet open".to_string()),
        }
    }

    /// Toggles deferred OPFS `flush()` mode for fast bulk SPV header catch-up.
    ///
    /// # Errors
    /// Returns an error if flushing deferred OPFS handles fails.
    pub fn set_bulk_sync(&self, enabled: bool) -> Result<(), String> {
        crate::storage::set_bulk_sync_mode(enabled)
    }

    /// Resets the in-flight `getcfsv2` pipeline cursor so subsequent requests resume
    /// from the lowest unverified staged header (e.g. after `/ws/p2p` reconnect).
    pub fn spv_reset_cfilter_pipeline(&mut self) {
        self.spv.reset_cfilter_pipeline();
    }

    /// Verifies uploaded `.redb` backup bytes for `network_str`.
    ///
    /// # Errors
    /// Returns an error if the uploaded bytes fail schema or chain verification.
    pub fn verify_backup_bytes(bytes: &[u8], network_str: &str) -> Result<(), String> {
        WasmWallet::verify_import_backup_bytes(bytes, NetworkKind::parse(network_str))
    }

    /// Returns a full JSON snapshot of the active wallet state for the UI.
    #[must_use]
    pub fn snapshot(&self, now_ms: u64) -> Value {
        match &self.mode {
            ActiveMode::None => json!({ "mode": "none" }),
            ActiveMode::Demo(d) => json!({
                "mode": "demo",
                "network": d.network().as_str(),
                "locked": d.locked,
                "tip_height": d.tip_height,
                "tip_hash": "000000000000000demo0000000000000000000000000000000000000001142850",
                "birthday_height": 1_140_000,
                "pending_cfilters": 0,
                "balances": d.balances(),
                "accounts": d.accounts,
                "transactions": d.transactions,
                "proposals": d.proposals,
                "demo_timestamps": d.timestamps,
                "mix": Self::demo_mix_view(d, now_ms),
            }),
            ActiveMode::Live(w) => {
                let (tip_height, tip_hash, birthday_height, birthday_time) =
                    w.chain_state().unwrap_or((0, String::new(), None, None));
                let balances = w.balances().unwrap_or_default();
                let accounts = w.list_accounts().unwrap_or_default();
                let transactions = w.list_transactions(200).unwrap_or_default();
                json!({
                    "mode": "live",
                    "network": w.network().as_str(),
                    "locked": w.is_locked(),
                    "tip_height": tip_height,
                    "tip_hash": tip_hash,
                    "birthday_height": birthday_height,
                    "birthday_time": birthday_time,
                    "pending_cfilters": self.spv.pending_cfilter_count(),
                    "balances": balances,
                    "accounts": accounts,
                    "transactions": transactions,
                    "mix": self.mixer.status(now_ms),
                })
            }
        }
    }

    fn demo_mix_view(d: &DemoWallet, now_ms: u64) -> Value {
        let stage = if !d.mix_enabled {
            "idle"
        } else {
            match d.mix_stage_idx % 6 {
                0 => "queue",
                1 => "key_exchange",
                2 => "ciphertexts",
                3 => "slot_reserve",
                4 => "dc_net",
                _ => "confirm",
            }
        };
        json!({
            "enabled": d.mix_enabled,
            "stage": stage,
            "peer_count": if d.mix_enabled { 6 } else { 0 },
            "min_peers": 4,
            "denomination_atoms": if d.mix_enabled { 1i64 << 28 } else { 0 },
            "rounds_completed": d.mix_rounds,
            "next_epoch_ms": if d.mix_enabled { 180_000 - (now_ms % 180_000) } else { 0 },
            "status_note": if d.mix_enabled {
                "Demo StakeShuffle active — click Step Epoch to advance stage"
            } else {
                "Demo StakeShuffle paused"
            },
            "last_mix_txid": "a4e8c1d9f0b234567890abcdef1234567890abcdef1234567890abcdef123401",
        })
    }

    /// Dispatches a JSON command from the Web Worker and returns a JSON result string.
    ///
    /// # Errors
    /// Returns a human-readable error message on invalid parameters or wallet errors.
    pub fn dispatch_json(&mut self, method: &str, params_json: &str) -> Result<Value, String> {
        let p: Value = if params_json.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str(params_json).map_err(|e| format!("invalid JSON params: {e}"))?
        };
        let now_ms = p.get("now_ms").and_then(Value::as_u64).unwrap_or(0);
        let now_secs = (now_ms / 1000) as i64;

        match method {
            "generate_seed" => {
                let fmt = match p.get("format").and_then(Value::as_str) {
                    Some("pgp33" | "pgp") => SeedFormat::PgpWords33,
                    _ => SeedFormat::Bip39Words24,
                };
                let seed = generate_seed(fmt)?;
                serde_json::to_value(seed).map_err(|e| e.to_string())
            }
            "validate_seed" => {
                let phrase = p.get("phrase").and_then(Value::as_str).unwrap_or("");
                let bip39_pass = p
                    .get("bip39_passphrase")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let (_, kind) = decode_restore_seed(phrase, bip39_pass)?;
                let birthday = parse_formatted_seed_backup(phrase).and_then(|(_, b)| b);
                Ok(json!({ "valid": true, "format": kind, "birthday": birthday }))
            }
            "snapshot" => Ok(self.snapshot(now_ms)),
            "open_demo" => Ok(self.open_demo()),
            "close_wallet" => {
                self.close_wallet();
                Ok(json!({ "closed": true }))
            }
            "unlock" => {
                let pass = p.get("passphrase").and_then(Value::as_str).unwrap_or("");
                match &mut self.mode {
                    ActiveMode::Live(w) => w.unlock(pass)?,
                    ActiveMode::Demo(d) => d.locked = false,
                    ActiveMode::None => return Err("No wallet open".to_string()),
                }
                Ok(self.snapshot(now_ms))
            }
            "lock" => {
                match &mut self.mode {
                    ActiveMode::Live(w) => w.lock(),
                    ActiveMode::Demo(d) => d.locked = true,
                    ActiveMode::None => {}
                }
                Ok(self.snapshot(now_ms))
            }
            "change_passphrase" => {
                let old_p = p
                    .get("old_passphrase")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let new_p = p
                    .get("new_passphrase")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match &self.mode {
                    ActiveMode::Live(w) => w.change_passphrase(old_p, new_p)?,
                    ActiveMode::Demo(_) => {
                        return Err("Passphrase change is disabled in Demo Mode".to_string());
                    }
                    ActiveMode::None => return Err("No wallet open".to_string()),
                }
                Ok(json!({ "changed": true }))
            }
            "create_account" => {
                let name = p.get("name").and_then(Value::as_str).unwrap_or("");
                match &mut self.mode {
                    ActiveMode::Live(w) => {
                        let num = w.create_account(name)?;
                        Ok(json!({ "account": num, "snapshot": self.snapshot(now_ms) }))
                    }
                    ActiveMode::Demo(d) => {
                        let clean = name.trim();
                        if clean.is_empty() {
                            return Err("Account name cannot be empty".to_string());
                        }
                        let num = d.accounts.len() as u32;
                        d.accounts.push(crate::wallet::AccountSummary {
                            number: num,
                            name: clean.to_string(),
                            role: "custom".to_string(),
                            total_atoms: 0,
                            spendable_atoms: 0,
                            unconfirmed_atoms: 0,
                            external_count: 1,
                            internal_count: 0,
                            xpub: format!(
                                "dpubZFUmmG3186mDemoCustomAccount{num}00000000000000000000000000"
                            ),
                        });
                        Ok(json!({ "account": num, "snapshot": self.snapshot(now_ms) }))
                    }
                    ActiveMode::None => Err("No wallet open".to_string()),
                }
            }
            "rename_account" => {
                let acct = p.get("account").and_then(Value::as_u64).unwrap_or(0) as u32;
                let name = p.get("name").and_then(Value::as_str).unwrap_or("");
                match &mut self.mode {
                    ActiveMode::Live(w) => w.rename_account(acct, name)?,
                    ActiveMode::Demo(d) => {
                        if let Some(a) = d.accounts.iter_mut().find(|a| a.number == acct) {
                            a.name = name.trim().to_string();
                        }
                    }
                    ActiveMode::None => return Err("No wallet open".to_string()),
                }
                Ok(self.snapshot(now_ms))
            }
            "receive_address" => {
                let acct = p.get("account").and_then(Value::as_u64).unwrap_or(0) as u32;
                let advance = p.get("advance").and_then(Value::as_bool).unwrap_or(false);
                let amount = p.get("amount").and_then(Value::as_str).unwrap_or("");
                let op_return = p.get("op_return").and_then(Value::as_str).unwrap_or("");
                match &mut self.mode {
                    ActiveMode::Live(w) => {
                        let addr = w.receive_address(acct, advance)?;
                        let uri = build_receive_payment_uri(&addr, amount, op_return);
                        let qr_svg = render_qr_svg(&uri)?;
                        Ok(json!({ "address": addr, "uri": uri, "qr_svg": qr_svg }))
                    }
                    ActiveMode::Demo(d) => {
                        let (addr, uri, qr_svg) = d.receive_info(advance, amount, op_return)?;
                        Ok(json!({ "address": addr, "uri": uri, "qr_svg": qr_svg }))
                    }
                    ActiveMode::None => Err("No wallet open".to_string()),
                }
            }
            "parse_uri" => {
                let uri = p.get("uri").and_then(Value::as_str).unwrap_or("");
                serde_json::to_value(parse_decred_uri(uri)).map_err(|e| e.to_string())
            }
            "preview_send" => {
                let acct = p.get("account").and_then(Value::as_u64).unwrap_or(0) as u32;
                let recipient = p.get("recipient").and_then(Value::as_str).unwrap_or("");
                let amount_atoms = p.get("amount_atoms").and_then(Value::as_i64).unwrap_or(0);
                let sweep_all = p.get("sweep_all").and_then(Value::as_bool).unwrap_or(false);
                let op_return = p.get("op_return").and_then(Value::as_str).unwrap_or("");
                let prev = match &self.mode {
                    ActiveMode::Live(w) => {
                        w.preview_send(acct, recipient, amount_atoms, sweep_all, op_return)?
                    }
                    ActiveMode::Demo(d) => {
                        d.preview_send(acct, recipient, amount_atoms, sweep_all, op_return)?
                    }
                    ActiveMode::None => return Err("No wallet open".to_string()),
                };
                serde_json::to_value(prev).map_err(|e| e.to_string())
            }
            "sign_send" => {
                let acct = p.get("account").and_then(Value::as_u64).unwrap_or(0) as u32;
                let recipient = p.get("recipient").and_then(Value::as_str).unwrap_or("");
                let amount_atoms = p.get("amount_atoms").and_then(Value::as_i64).unwrap_or(0);
                let sweep_all = p.get("sweep_all").and_then(Value::as_bool).unwrap_or(false);
                let op_return = p.get("op_return").and_then(Value::as_str).unwrap_or("");
                let signed = match &mut self.mode {
                    ActiveMode::Live(w) => w.author_and_sign_send(
                        acct,
                        recipient,
                        amount_atoms,
                        sweep_all,
                        op_return,
                        now_secs,
                    )?,
                    ActiveMode::Demo(d) => d.send_demo(
                        acct,
                        recipient,
                        amount_atoms,
                        sweep_all,
                        op_return,
                        now_secs,
                    )?,
                    ActiveMode::None => return Err("No wallet open".to_string()),
                };
                Ok(json!({ "signed": signed, "snapshot": self.snapshot(now_ms) }))
            }
            "consolidate_utxos" => {
                let acct = p.get("account").and_then(Value::as_u64).unwrap_or(0) as u32;
                let max_inputs = p.get("max_inputs").and_then(Value::as_u64).unwrap_or(50) as usize;
                match &self.mode {
                    ActiveMode::Live(w) => {
                        let res = w.consolidate_utxos(acct, max_inputs, now_secs)?;
                        Ok(json!({ "signed": res, "snapshot": self.snapshot(now_ms) }))
                    }
                    ActiveMode::Demo(_) => {
                        Err("Demo wallet UTXOs are already consolidated".to_string())
                    }
                    ActiveMode::None => Err("No wallet open".to_string()),
                }
            }
            "export_csv" => match &self.mode {
                ActiveMode::Live(w) => Ok(json!({ "csv": w.export_transactions_csv()? })),
                ActiveMode::Demo(d) => {
                    let mut csv = String::from(
                        "txid,kind,net_atoms,fee_atoms,confirmations,height,timestamp,account,address,op_return\n",
                    );
                    for t in &d.transactions {
                        use std::fmt::Write as _;
                        let _ = writeln!(
                            &mut csv,
                            "{},{},{},{},{},{},{},{},{},\"{}\"",
                            t.txid,
                            t.kind,
                            t.net_atoms,
                            t.fee_atoms,
                            t.confirmations,
                            t.height,
                            t.timestamp,
                            t.account,
                            t.address,
                            t.op_return.replace('"', "\"\""),
                        );
                    }
                    Ok(json!({ "csv": csv }))
                }
                ActiveMode::None => Err("No wallet open".to_string()),
            },
            "sign_message" => {
                let address = p.get("address").and_then(Value::as_str).unwrap_or("");
                let message = p.get("message").and_then(Value::as_str).unwrap_or("");
                match &self.mode {
                    ActiveMode::Live(w) => {
                        let sig = w.sign_message(address, message)?;
                        Ok(json!({ "signature": sig }))
                    }
                    ActiveMode::Demo(_) => Ok(json!({
                        "signature": "H0DemoCompactEcdsaSignature65BytesPlaceholderNotForProductionUse000000000000000000000="
                    })),
                    ActiveMode::None => Err("No wallet open".to_string()),
                }
            }
            "validate_address" => {
                let address = p.get("address").and_then(Value::as_str).unwrap_or("");
                match &mut self.mode {
                    ActiveMode::Live(w) => Ok(validate_address_info(Some(w), w.network(), address)),
                    ActiveMode::Demo(d) => {
                        let mut info = validate_address_info(None, NetworkKind::Mainnet, address);
                        if info["valid"].as_bool() == Some(true)
                            && let Ok((demo_addr, _, _)) = d.receive_info(false, "", "")
                            && address.trim() == demo_addr
                        {
                            info["is_mine"] = json!(true);
                            info["account"] = json!("default");
                        }
                        Ok(info)
                    }
                    ActiveMode::None => {
                        Ok(validate_address_info(None, NetworkKind::Mainnet, address))
                    }
                }
            }
            "verify_message" => {
                let net = match &self.mode {
                    ActiveMode::Live(w) => w.network(),
                    _ => NetworkKind::parse(
                        p.get("network")
                            .and_then(Value::as_str)
                            .unwrap_or("mainnet"),
                    ),
                };
                let address = p.get("address").and_then(Value::as_str).unwrap_or("");
                let message = p.get("message").and_then(Value::as_str).unwrap_or("");
                let signature = p.get("signature").and_then(Value::as_str).unwrap_or("");
                let valid = verify_decred_message(net, address, message, signature)?;
                Ok(json!({ "valid": valid }))
            }
            "decode_tx" => {
                let net = match &self.mode {
                    ActiveMode::Live(w) => w.network(),
                    _ => NetworkKind::parse(
                        p.get("network")
                            .and_then(Value::as_str)
                            .unwrap_or("mainnet"),
                    ),
                };
                let hex = p.get("hex").and_then(Value::as_str).unwrap_or("");
                let decoded = decode_raw_transaction(net, hex)?;
                serde_json::to_value(decoded).map_err(|e| e.to_string())
            }
            "set_mixing" => {
                let enabled = p.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                match &mut self.mode {
                    ActiveMode::Live(_) => {
                        self.mixer.set_enabled(enabled);
                        Ok(json!({ "mix": self.mixer.status(now_ms) }))
                    }
                    ActiveMode::Demo(d) => {
                        d.mix_enabled = enabled;
                        Ok(json!({ "mix": Self::demo_mix_view(d, now_ms) }))
                    }
                    ActiveMode::None => Err("No wallet open".to_string()),
                }
            }
            "demo_step_mix" => match &mut self.mode {
                ActiveMode::Demo(d) => {
                    let st = d.step_mix(now_ms);
                    Ok(json!({ "mix": st, "snapshot": self.snapshot(now_ms) }))
                }
                _ => Err("Not in Demo Mode".to_string()),
            },
            "dcrtime_build_batch" => {
                let digests: Vec<String> = p
                    .get("digests")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let body = build_batch_request(&digests)?;
                Ok(json!({ "body": body }))
            }
            "dcrtime_verify_proof_json" => {
                let raw = p.get("json").and_then(Value::as_str).unwrap_or("");
                let report = parse_and_verify_proof_json(raw)?;
                serde_json::to_value(report).map_err(|e| e.to_string())
            }
            "dcrtime_evaluate_digest" => {
                let raw = p.get("digest_json").and_then(Value::as_str).unwrap_or("");
                let vd: crate::dcrtime::DcrtimeVerifyDigest = serde_json::from_str(raw)
                    .map_err(|e| format!("invalid dcrtime digest JSON: {e}"))?;
                let report = evaluate_verify_digest(&vd)?;
                serde_json::to_value(report).map_err(|e| e.to_string())
            }
            "dcrtime_normalize_digest" => {
                let raw = p.get("input").and_then(Value::as_str).unwrap_or("");
                Ok(json!({ "digest": normalize_sha256_hex(raw) }))
            }
            "sign_politeia_ballot" => {
                let token = p.get("token").and_then(Value::as_str).unwrap_or("");
                let vote_bit = p.get("vote_bit").and_then(Value::as_u64).unwrap_or(2);
                let eligible: Vec<String> = p
                    .get("eligible_tickets")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                match &self.mode {
                    ActiveMode::Live(w) => {
                        let ballot = sign_politeia_ballot(w, token, &eligible, vote_bit)?;
                        serde_json::to_value(ballot).map_err(|e| e.to_string())
                    }
                    ActiveMode::Demo(d) => {
                        if d.locked {
                            return Err("Unlock Demo Wallet before casting vote".to_string());
                        }
                        Ok(json!({
                            "token": token,
                            "signed_count": 3,
                            "castballot_json": "{\"votes\":[]}",
                            "demo": true
                        }))
                    }
                    ActiveMode::None => Err("No wallet open".to_string()),
                }
            }
            "spv_rollback" => {
                let keep = p.get("keep_height").and_then(Value::as_u64).unwrap_or(0) as u32;
                match &self.mode {
                    ActiveMode::Live(w) => {
                        self.spv.rollback_to(w, keep)?;
                        Ok(self.snapshot(now_ms))
                    }
                    _ => Err("Rollback requires an active live wallet".to_string()),
                }
            }
            _ => Err(format!("unknown koban-wasm command: {method}")),
        }
    }

    /// Starts a new incremental SHA-256 stream hasher and returns its numeric handle ID.
    pub fn hasher_start(&mut self) -> u32 {
        let id = self.next_hasher_id;
        self.next_hasher_id = self.next_hasher_id.wrapping_add(1).max(1);
        self.hashers.insert(id, Sha256StreamHasher::new());
        id
    }

    /// Feeds a byte slice chunk into incremental SHA-256 hasher `id`.
    ///
    /// # Errors
    /// Returns an error if `id` is unknown.
    pub fn hasher_update(&mut self, id: u32, chunk: &[u8]) -> Result<(), String> {
        let h = self
            .hashers
            .get_mut(&id)
            .ok_or_else(|| "unknown hasher handle".to_string())?;
        h.update(chunk);
        Ok(())
    }

    /// Finalizes incremental SHA-256 hasher `id` and returns `(digest_hex, total_bytes)`.
    ///
    /// # Errors
    /// Returns an error if `id` is unknown.
    pub fn hasher_finish(&mut self, id: u32) -> Result<(String, u64), String> {
        let h = self
            .hashers
            .remove(&id)
            .ok_or_else(|| "unknown hasher handle".to_string())?;
        Ok(h.finalize())
    }

    /// Ingests raw `N * 180`-byte wire headers into the active wallet's SPV verifier.
    ///
    /// # Errors
    /// Returns an error if no live wallet is open or any header fails PoW/linkage checks.
    pub fn spv_ingest_raw_headers(&mut self, raw_bytes: &[u8]) -> Result<Value, String> {
        let ActiveMode::Live(ref w) = self.mode else {
            return Err("No live wallet open".to_string());
        };
        let res = self.spv.ingest_raw_headers(w, raw_bytes)?;
        serde_json::to_value(res).map_err(|e| e.to_string())
    }

    /// Encodes the next `MsgGetHeaders` P2P wire frame for `/ws/p2p`.
    ///
    /// # Errors
    /// Returns an error if no live wallet is open.
    pub fn spv_encode_get_headers(&self, pver: u32) -> Result<Vec<u8>, String> {
        let ActiveMode::Live(ref w) = self.mode else {
            return Err("No live wallet open".to_string());
        };
        self.spv.encode_get_headers(w, pver)
    }

    /// Encodes the next `MsgGetCFsV2` batch P2P wire frame for `/ws/p2p` (up to `100`
    /// staged headers per batch, advancing the pipeline cursor so multiple non-overlapping
    /// batches can be kept in flight simultaneously), or `None` if all staged headers are
    /// already requested.
    ///
    /// # Errors
    /// Returns an error if no live wallet is open.
    pub fn spv_encode_next_getcfilters(
        &mut self,
        pver: u32,
        max_batch: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        let ActiveMode::Live(ref w) = self.mode else {
            return Err("No live wallet open".to_string());
        };
        self.spv.encode_next_getcfilters_v2(w, pver, max_batch)
    }

    /// Ingests a binary P2P `CFiltersV2` wire frame, verifies every header commitment proof,
    /// and locally matches wallet watch scripts.
    ///
    /// # Errors
    /// Returns an error if no live wallet is open or a filter proof is invalid.
    pub fn spv_ingest_cfilters_wire(&mut self, frame: &[u8], pver: u32) -> Result<Value, String> {
        let ActiveMode::Live(ref w) = self.mode else {
            return Err("No live wallet open".to_string());
        };
        let res = self.spv.ingest_cfilters_wire(w, frame, pver)?;
        serde_json::to_value(res).map_err(|e| e.to_string())
    }

    /// Ingests a matched full raw consensus `MsgBlock` byte buffer.
    ///
    /// # Errors
    /// Returns an error if no live wallet is open or Merkle/scan verification fails.
    pub fn spv_ingest_matched_block(&self, raw_block: &[u8]) -> Result<Value, String> {
        let ActiveMode::Live(ref w) = self.mode else {
            return Err("No live wallet open".to_string());
        };
        let res = SpvCoordinator::ingest_matched_block_bytes(w, raw_block)?;
        serde_json::to_value(res).map_err(|e| e.to_string())
    }

    /// Processes any incoming binary Decred P2P wire frame arriving on `/ws/p2p`:
    /// routes `Headers`, `CFiltersV2`/`CFilterV2`, `Block`, and StakeShuffle `Inv`/`Mix*`
    /// frames cleanly and returns structured JSON events + outbound binary frames (base64).
    ///
    /// # Errors
    /// Returns an error if no live wallet is open or decoding/verification fails.
    pub fn on_p2p_wire_frame(&mut self, frame: &[u8], pver: u32) -> Result<Value, String> {
        use base64::Engine as _;
        let ActiveMode::Live(ref w) = self.mode else {
            return Err("No live wallet open".to_string());
        };
        let net = w.network().currency_net();
        let (msg, _) =
            dcroxide_wire::read_message(frame, pver.min(dcroxide_wire::PROTOCOL_VERSION), net)
                .map_err(|e| format!("invalid P2P wire frame: {e}"))?;

        match msg {
            dcroxide_wire::Message::Headers(h) => {
                let res = self.spv.ingest_headers_slice(w, &h.headers)?;
                Ok(json!({ "kind": "headers", "result": res, "outbound_b64": [] }))
            }
            dcroxide_wire::Message::CFiltersV2(cf) => {
                let res = self.spv.ingest_cfilters_slice(w, &cf.cfilters)?;
                Ok(json!({ "kind": "cfilters", "result": res, "outbound_b64": [] }))
            }
            dcroxide_wire::Message::CFilterV2(cf) => {
                let res = self.spv.ingest_cfilters_slice(w, &[cf])?;
                Ok(json!({ "kind": "cfilters", "result": res, "outbound_b64": [] }))
            }
            dcroxide_wire::Message::Block(blk) => {
                let res = SpvCoordinator::ingest_matched_block(w, &blk)?;
                Ok(json!({ "kind": "block", "result": res, "outbound_b64": [] }))
            }
            other => {
                let cmd = other.command();
                let replies = self.mixer.on_wire_message(other, pver)?;
                let b64: Vec<String> = replies
                    .iter()
                    .map(|r| base64::engine::general_purpose::STANDARD.encode(r))
                    .collect();
                Ok(json!({ "kind": cmd, "outbound_b64": b64 }))
            }
        }
    }

    /// Ticks the StakeShuffle session driver at `now_ms`, returning outbound P2P frames
    /// (base64) and updated status telemetry.
    ///
    /// # Errors
    /// Returns an error if cryptographic encoding fails.
    pub fn mix_tick(&mut self, now_ms: u64, pver: u32) -> Result<Value, String> {
        use base64::Engine as _;
        let wallet_ref = match &self.mode {
            ActiveMode::Live(w) => Some(w.as_ref()),
            _ => None,
        };
        let tick_out = self.mixer.tick(wallet_ref, now_ms, pver)?;
        let outbound_b64: Vec<String> = tick_out
            .outbound_wire_frames
            .iter()
            .map(|f| base64::engine::general_purpose::STANDARD.encode(f))
            .collect();
        let completed_txid = tick_out.completed_tx.map(|(txid, _)| txid);
        Ok(json!({
            "outbound_b64": outbound_b64,
            "completed_txid": completed_txid,
            "status": self.mixer.status(now_ms),
        }))
    }
}

/// Thin `wasm_bindgen` FFI surface exposed to `worker.js` on `wasm32-unknown-unknown`.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod wasm_api {
    use js_sys::Uint8Array;
    use wasm_bindgen::prelude::*;

    use crate::KobanEngine;
    use crate::storage::register_opfs_handle;

    /// Browser Web Worker entrypoint wrapping [`KobanEngine`].
    #[wasm_bindgen]
    pub struct KobanWasmEngine {
        inner: KobanEngine,
    }

    #[wasm_bindgen]
    impl KobanWasmEngine {
        /// Instantiates a fresh WASM wallet engine.
        #[wasm_bindgen(constructor)]
        pub fn new() -> Self {
            Self {
                inner: KobanEngine::new(),
            }
        }

        /// Registers an OPFS `FileSystemSyncAccessHandle` and returns its handle ID.
        pub fn register_opfs_handle(&self, handle: JsValue) -> u32 {
            register_opfs_handle(handle)
        }

        /// Creates a new OPFS-backed `.redb` wallet and returns its initial JSON snapshot.
        #[allow(clippy::too_many_arguments)]
        pub fn create_opfs_wallet(
            &mut self,
            handle_id: u32,
            network: &str,
            seed_input: &str,
            bip39_passphrase: &str,
            priv_passphrase: &str,
            birthday_input: &str,
            now_unix_secs: f64,
        ) -> Result<String, JsValue> {
            let val = self
                .inner
                .create_opfs_wallet(
                    handle_id,
                    network,
                    seed_input,
                    bip39_passphrase,
                    priv_passphrase,
                    birthday_input,
                    now_unix_secs as i64,
                )
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Opens an existing OPFS-backed `.redb` wallet and returns its JSON snapshot.
        pub fn open_opfs_wallet(
            &mut self,
            handle_id: u32,
            network: &str,
        ) -> Result<String, JsValue> {
            let val = self
                .inner
                .open_opfs_wallet(handle_id, network)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Creates a new IndexedDB-fallback memory `.redb` wallet.
        pub fn create_memory_wallet(
            &mut self,
            network: &str,
            seed_input: &str,
            bip39_passphrase: &str,
            priv_passphrase: &str,
            birthday_input: &str,
            now_unix_secs: f64,
        ) -> Result<String, JsValue> {
            let val = self
                .inner
                .create_memory_wallet(
                    network,
                    seed_input,
                    bip39_passphrase,
                    priv_passphrase,
                    birthday_input,
                    now_unix_secs as i64,
                )
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Opens an existing `.redb` byte buffer in memory (IndexedDB fallback).
        pub fn open_memory_wallet(
            &mut self,
            network: &str,
            bytes: &[u8],
        ) -> Result<String, JsValue> {
            let val = self
                .inner
                .open_memory_wallet(network, bytes.to_vec())
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Returns current memory `.redb` bytes for IndexedDB persistence (`undefined` if OPFS).
        pub fn memory_db_snapshot(&self) -> Option<Uint8Array> {
            self.inner
                .memory_db_snapshot()
                .map(|b| Uint8Array::from(b.as_slice()))
        }

        /// Exports a verified live `.redb` backup file byte buffer.
        pub fn export_verified_backup(&self, now_unix_secs: f64) -> Result<Uint8Array, JsValue> {
            let bytes = self
                .inner
                .export_verified_backup(now_unix_secs as i64)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(Uint8Array::from(bytes.as_slice()))
        }

        /// Verifies an uploaded `.redb` backup byte buffer for `network`.
        pub fn verify_backup_bytes(&self, bytes: &[u8], network: &str) -> Result<(), JsValue> {
            KobanEngine::verify_backup_bytes(bytes, network).map_err(|e| JsValue::from_str(&e))
        }

        /// Dispatches a JSON command (`method`, `params_json`) and returns a JSON response.
        pub fn dispatch(&mut self, method: &str, params_json: &str) -> Result<String, JsValue> {
            let val = self
                .inner
                .dispatch_json(method, params_json)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Starts a streaming chunked SHA-256 hasher for local `dcrtime` file hashing.
        pub fn hasher_start(&mut self) -> u32 {
            self.inner.hasher_start()
        }

        /// Feeds a byte chunk into streaming SHA-256 hasher `id`.
        pub fn hasher_update(&mut self, id: u32, chunk: &[u8]) -> Result<(), JsValue> {
            self.inner
                .hasher_update(id, chunk)
                .map_err(|e| JsValue::from_str(&e))
        }

        /// Finalizes streaming SHA-256 hasher `id` and returns JSON `{digest, size_bytes}`.
        pub fn hasher_finish(&mut self, id: u32) -> Result<String, JsValue> {
            let (digest, size_bytes) = self
                .inner
                .hasher_finish(id)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(serde_json::json!({ "digest": digest, "size_bytes": size_bytes }).to_string())
        }

        /// Ingests raw `N * 180`-byte wire headers into the SPV verifier.
        pub fn spv_ingest_raw_headers(&mut self, raw_bytes: &[u8]) -> Result<String, JsValue> {
            let val = self
                .inner
                .spv_ingest_raw_headers(raw_bytes)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Encodes a `MsgGetHeaders` P2P wire frame.
        pub fn spv_encode_get_headers(&self, pver: u32) -> Result<Uint8Array, JsValue> {
            let bytes = self
                .inner
                .spv_encode_get_headers(pver)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(Uint8Array::from(bytes.as_slice()))
        }

        /// Toggles deferred OPFS `flush()` mode during bulk header catch-up.
        pub fn set_bulk_sync(&self, enabled: bool) -> Result<(), JsValue> {
            self.inner
                .set_bulk_sync(enabled)
                .map_err(|e| JsValue::from_str(&e))
        }

        /// Resets the pipelined `getcfsv2` cursor (used on `/ws/p2p` reconnect or timeout).
        pub fn spv_reset_cfilter_pipeline(&mut self) {
            self.inner.spv_reset_cfilter_pipeline();
        }

        /// Encodes the next `MsgGetCFsV2` batch P2P wire frame (or `None` when caught up).
        pub fn spv_encode_next_getcfilters(
            &mut self,
            pver: u32,
            max_batch: u32,
        ) -> Result<Option<Uint8Array>, JsValue> {
            let opt = self
                .inner
                .spv_encode_next_getcfilters(pver, max_batch as usize)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(opt.map(|b| Uint8Array::from(b.as_slice())))
        }

        /// Ingests a matched full raw consensus `MsgBlock` byte buffer.
        pub fn spv_ingest_matched_block(&self, raw_block: &[u8]) -> Result<String, JsValue> {
            let val = self
                .inner
                .spv_ingest_matched_block(raw_block)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Routes an incoming binary Decred P2P wire frame from `/ws/p2p`.
        pub fn on_p2p_wire_frame(&mut self, frame: &[u8], pver: u32) -> Result<String, JsValue> {
            let val = self
                .inner
                .on_p2p_wire_frame(frame, pver)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Advances the StakeShuffle mixing driver by one timer tick.
        pub fn mix_tick(&mut self, now_ms: f64, pver: u32) -> Result<String, JsValue> {
            let val = self
                .inner
                .mix_tick(now_ms as u64, pver)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }
    }

    impl Default for KobanWasmEngine {
        fn default() -> Self {
            Self::new()
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm_api::KobanWasmEngine;

#[cfg(test)]
mod tests {
    use dcroxide_chainhash::{Hash, hash_b};
    use dcroxide_dcrec::secp256k1::PrivateKey;
    use dcroxide_gcs::blockcf2;
    use dcroxide_txscript::stdaddr::{
        decode_address, hash160, new_address_pub_key_hash_ecdsa_secp256k1_v0,
    };
    use dcroxide_wire::{
        BlockHeader, MsgBlock, MsgCFilterV2, MsgTx, NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX, OutPoint,
        PROTOCOL_VERSION, TX_TREE_REGULAR, TxIn, TxOut, TxSerializeType,
    };
    use purse_chain::{calc_want_height, dcp0005_merkle_root};
    use purse_udb::addrmgr::EXTERNAL_BRANCH;
    use sha2::{Digest, Sha256};

    use crate::KobanEngine;
    use crate::dcrtime::{
        DcrtimeAnchorState, DcrtimeChainInfo, DcrtimeVerifyDigest, Sha256StreamHasher,
        build_two_leaf_branch, encode_hex_lower, evaluate_verify_digest,
        parse_and_verify_proof_json,
    };
    use crate::seeds::{
        SeedFormat, decode_restore_seed, generate_seed, parse_birthday_input,
        parse_formatted_seed_backup,
    };
    use crate::spv::SpvCoordinator;
    use crate::stakeshuffle::{MixInputSpec, WasmMixDriver};
    use crate::storage::MemoryStorageBackend;
    use crate::wallet::{
        NetworkKind, WasmWallet, build_receive_payment_uri, decode_raw_transaction,
        parse_decred_uri, render_qr_svg, verify_decred_message,
    };

    #[test]
    fn bip39_and_pgp33_seeds_derive_deterministic_slip0044_addresses() {
        // Canonical 24-word BIP-39 all-zeros entropy test vector.
        let bip39_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon \
                            abandon abandon abandon abandon abandon abandon abandon abandon \
                            abandon abandon abandon abandon abandon abandon abandon art";
        let (seed_a, fmt_a) = decode_restore_seed(bip39_phrase, "").unwrap();
        let (seed_b, _) = decode_restore_seed(bip39_phrase, "passphrase").unwrap();
        assert_eq!(fmt_a, "bip39");
        assert_ne!(seed_a.as_ref(), seed_b.as_ref());

        // Create two wallets from the same BIP-39 seed and confirm identical m/44'/42'/0'/0/0 address.
        let mem1 = MemoryStorageBackend::new();
        let w1 = WasmWallet::create_on_backend(
            mem1.clone(),
            Some(mem1),
            NetworkKind::Mainnet,
            seed_a.as_ref(),
            b"test-pass-1",
            None,
            1_765_000_000,
        )
        .unwrap();
        let mem2 = MemoryStorageBackend::new();
        let w2 = WasmWallet::create_on_backend(
            mem2.clone(),
            Some(mem2),
            NetworkKind::Mainnet,
            seed_a.as_ref(),
            b"test-pass-2",
            None,
            1_765_000_000,
        )
        .unwrap();
        let addr1 = w1.receive_address(0, false).unwrap();
        let addr2 = w2.receive_address(0, false).unwrap();
        assert_eq!(addr1, addr2);
        assert!(
            addr1.starts_with("Ds"),
            "expected mainnet P2PKH address, got {addr1}"
        );

        // Generate & decode a 33-word Decred PGP seed.
        let pgp = generate_seed(SeedFormat::PgpWords33).unwrap();
        assert_eq!(pgp.words.len(), 33);
        let (pgp_seed, pgp_fmt) = decode_restore_seed(&pgp.phrase, "").unwrap();
        assert_eq!(pgp_fmt, "pgp33");
        assert_eq!(pgp_seed.len(), 32);

        // Birthday parsing (height & YYYY-MM-DD).
        let bh = parse_birthday_input("1100000", 1_770_000_000).unwrap();
        assert!(bh.is_some());
        let bd = parse_birthday_input("2026-01-15", 1_770_000_000).unwrap();
        assert!(bd.is_some());

        // 3-column formatted backup with birthday round-trips cleanly for both formats.
        for fmt in [SeedFormat::Bip39Words24, SeedFormat::PgpWords33] {
            let generated = generate_seed(fmt).unwrap();
            let formatted =
                crate::seeds::format_seed_clipboard_backup(fmt, &generated.words, "2026-12-22");
            assert!(formatted.contains("Wallet Birthday: 2026-12-22"));
            let (parsed_phrase, parsed_bday) =
                parse_formatted_seed_backup(&formatted).expect("parse 3-column backup");
            assert_eq!(parsed_phrase, generated.phrase);
            assert_eq!(parsed_bday.as_deref(), Some("2026-12-22"));
            let (seed_direct, kind_direct) = decode_restore_seed(&generated.phrase, "").unwrap();
            let (seed_backup, kind_backup) = decode_restore_seed(&formatted, "").unwrap();
            assert_eq!(kind_backup, kind_direct);
            assert_eq!(seed_backup.as_ref(), seed_direct.as_ref());
        }
    }

    #[test]
    fn redb_live_backup_export_verify_and_message_sign_verify_round_trip() {
        let generated = generate_seed(SeedFormat::Bip39Words24).unwrap();
        let (seed, _) = decode_restore_seed(&generated.phrase, "").unwrap();

        let mem = MemoryStorageBackend::new();
        let wallet = WasmWallet::create_on_backend(
            mem.clone(),
            Some(mem),
            NetworkKind::Mainnet,
            seed.as_ref(),
            b"hunter2-strong",
            None,
            1_765_000_000,
        )
        .unwrap();

        let addr = wallet.receive_address(0, false).unwrap();
        let uri = build_receive_payment_uri(&addr, "1.25", "koban-test");
        let parsed = parse_decred_uri(&uri);
        assert_eq!(parsed.address, addr);
        assert_eq!(parsed.amount.as_deref(), Some("1.25"));
        assert_eq!(parsed.op_return.as_deref(), Some("koban-test"));
        let svg = render_qr_svg(&uri).unwrap();
        assert!(svg.starts_with("<svg "));

        // Sign & verify Decred message.
        let sig = wallet
            .sign_message(&addr, "Hello Decred Koban Web!")
            .unwrap();
        assert!(
            verify_decred_message(NetworkKind::Mainnet, &addr, "Hello Decred Koban Web!", &sig)
                .unwrap()
        );
        assert!(
            !verify_decred_message(NetworkKind::Mainnet, &addr, "Tampered message", &sig).unwrap()
        );

        // Export verified live .redb backup and reopen it on a fresh backend.
        let backup_bytes = wallet.export_verified_backup(1_765_000_050).unwrap();
        assert!(backup_bytes.len() > 4096);
        WasmWallet::verify_import_backup_bytes(&backup_bytes, NetworkKind::Mainnet).unwrap();

        let reopened = WasmWallet::open_on_backend(
            MemoryStorageBackend::from_bytes(backup_bytes),
            None,
            NetworkKind::Mainnet,
        )
        .unwrap();
        assert!(reopened.is_locked());
        reopened.unlock("hunter2-strong").unwrap();
        assert_eq!(reopened.receive_address(0, false).unwrap(), addr);
    }

    #[test]
    fn spv_cfilter_commitment_local_match_block_rescan_and_signed_op_return_spend() {
        // Build a synthetic Simnet block 1 paying 5 DCR to our wallet's first address,
        // compute its genuine DCP-0005 header commitment + GCS v2 filter, verify & match
        // locally in SpvCoordinator, rescan the block, and author+sign a real OP_RETURN spend!
        let _ = calc_want_height;
        let generated = generate_seed(SeedFormat::Bip39Words24).unwrap();
        let (seed, _) = decode_restore_seed(&generated.phrase, "").unwrap();
        let mem = MemoryStorageBackend::new();
        let wallet = WasmWallet::create_on_backend(
            mem.clone(),
            Some(mem),
            NetworkKind::Simnet,
            seed.as_ref(),
            b"simnet-pass",
            Some(crate::seeds::WalletBirthday::Height(1)),
            1_765_000_000,
        )
        .unwrap();

        let my_addr_str = wallet.receive_address(0, false).unwrap();
        let my_addr = decode_address(&my_addr_str, wallet.params()).unwrap();
        let (_, my_pk_script) = my_addr.payment_script();

        let genesis = wallet.params().genesis_block.clone();
        let genesis_hash = genesis.header.block_hash();

        // Construct a regular funding tx (non-coinbase maturity so it's immediately spendable at conf 1).
        let funding_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash(hash_b(b"faucet-prevout")),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: 0xffff_ffff,
                value_in: 500_000_000,
                block_height: 0,
                block_index: 0,
                signature_script: vec![0x51],
            }],
            tx_out: vec![
                TxOut {
                    value: 300_000_000, // 3.0 DCR
                    version: 0,
                    pk_script: my_pk_script.clone(),
                },
                TxOut {
                    value: 200_000_000, // 2.0 DCR (total 5.0 DCR across 2 confirmed UTXOs)
                    version: 0,
                    pk_script: my_pk_script.clone(),
                },
            ],
            lock_time: 0,
            expiry: 0,
        };

        let mut block1 = MsgBlock {
            header: BlockHeader {
                version: 7,
                prev_block: genesis_hash,
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 1,
                final_state: [0u8; 6],
                voters: 0,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 0,
                bits: genesis.header.bits,
                sbits: 0,
                height: 1,
                size: 0,
                timestamp: genesis.header.timestamp + 60,
                nonce: 0,
                extra_data: [0u8; 32],
                stake_version: 0,
            },
            transactions: vec![funding_tx.clone()],
            stransactions: Vec::new(),
        };

        // Compute DCP-0005 combined tx merkle root and GCS v2 committed filter.
        let combined_root = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
            &block1.transactions,
            &block1.stransactions,
        );
        block1.header.merkle_root = combined_root;
        let filter = dcroxide_gcs::FilterV2::new(
            blockcf2::B,
            blockcf2::M,
            blockcf2::key(&block1.header.merkle_root),
            &[my_pk_script.as_slice()],
        )
        .unwrap();
        let filter_hash = filter.hash();
        // Single-leaf DCP-0005 commitment root = filter hash (proof_index = 0, empty proof_hashes).
        block1.header.stake_root = filter_hash;
        dcp0005_merkle_root(&block1).unwrap();

        let block1_hash = block1.header.block_hash();
        let mut spv = SpvCoordinator::new();

        // 1. Ingest raw 180-byte header for block 1 (staged because height 1 >= birthday 1).
        let hdr_res = spv
            .ingest_raw_headers(&wallet, &block1.header.serialize())
            .unwrap();
        assert_eq!(hdr_res.accepted, 1);
        assert_eq!(hdr_res.pending_cfilter_count, 1);

        // 2. Reject tampered filter commitment!
        let bad_cf = MsgCFilterV2 {
            block_hash: block1_hash,
            data: vec![0u8; 4],
            proof_index: 0,
            proof_hashes: Vec::new(),
        };
        assert!(spv.ingest_cfilters_slice(&wallet, &[bad_cf]).is_err());

        // 3. Accept authentic committed filter -> matches our local wallet script!
        let good_cf = MsgCFilterV2 {
            block_hash: block1_hash,
            data: filter.bytes().to_vec(),
            proof_index: 0,
            proof_hashes: Vec::new(),
        };
        let cf_res = spv.ingest_cfilters_slice(&wallet, &[good_cf]).unwrap();
        assert_eq!(cf_res.verified_filters, 1);
        assert_eq!(cf_res.matched_blocks.len(), 1);
        assert_eq!(cf_res.matched_blocks[0].hash, block1_hash.to_string());

        // 4. Scan matched block -> credits 5.0 DCR spendable balance!
        let scan_res =
            SpvCoordinator::ingest_matched_block_bytes(&wallet, &block1.serialize()).unwrap();
        assert_eq!(scan_res.relevant_txs, 1);
        let bal = wallet.balances().unwrap();
        assert_eq!(bal.spendable_atoms, 500_000_000);

        // 5. Author & sign a real 1.25 DCR send with an OP_RETURN memo!
        let dest = wallet
            .next_branch_address(1, EXTERNAL_BRANCH)
            .unwrap()
            .to_string();
        let preview = wallet
            .preview_send(0, &dest, 125_000_000, false, "koban-web-opreturn")
            .unwrap();
        assert_eq!(preview.amount_atoms, 125_000_000);
        assert!(preview.fee_atoms > 0);
        assert_eq!(preview.op_return_bytes, "koban-web-opreturn".len());

        let signed = wallet
            .author_and_sign_send(
                0,
                &dest,
                125_000_000,
                false,
                "koban-web-opreturn",
                1_765_000_120,
            )
            .unwrap();
        let decoded = decode_raw_transaction(NetworkKind::Simnet, &signed.raw_tx_hex).unwrap();
        assert_eq!(decoded.txid, signed.txid);
        assert!(
            decoded
                .outputs
                .iter()
                .any(|o| o.op_return.as_deref() == Some("koban-web-opreturn"))
        );

        // 6. Verify 256-byte OP_RETURN (OP_PUSHDATA2) and ?memo= URI resolution (+: preserved).
        assert_eq!(crate::wallet::MAX_OP_RETURN_BYTES, 256);
        let max_memo = format!("=:BTC.BTC:{}", "a".repeat(246));
        assert_eq!(max_memo.len(), 256);
        let max_preview = wallet
            .preview_send(0, &dest, 50_000_000, false, &max_memo)
            .unwrap();
        assert_eq!(max_preview.op_return_bytes, 256);
        assert!(
            wallet
                .preview_send(0, &dest, 50_000_000, false, &"a".repeat(257))
                .is_err()
        );

        let lp_uri = format!("decred:{dest}?amount=0.5&memo=+:DCR.DCR:maya1abc123");
        let lp_parsed = parse_decred_uri(&lp_uri);
        assert_eq!(lp_parsed.memo.as_deref(), Some("+:DCR.DCR:maya1abc123"));
        let uri_signed = wallet
            .author_and_sign_send(0, &lp_uri, 50_000_000, false, "", 1_765_000_130)
            .unwrap();
        let uri_decoded =
            decode_raw_transaction(NetworkKind::Simnet, &uri_signed.raw_tx_hex).unwrap();
        assert!(
            uri_decoded
                .outputs
                .iter()
                .any(|o| o.op_return.as_deref() == Some("+:DCR.DCR:maya1abc123"))
        );

        // Conflicting ?memo= and explicit op_return_input must fail closed.
        assert!(
            wallet
                .preview_send(0, &lp_uri, 50_000_000, false, "=:BTC.BTC:other")
                .is_err()
        );

        // 256-byte OP_PUSHDATA2 extraction round-trip.
        let max_script = crate::wallet::build_op_return_script(max_memo.as_bytes()).unwrap();
        assert_eq!(max_script[0], 0x6a);
        assert_eq!(max_script[1], 0x4d);
        assert_eq!(
            crate::wallet::extract_op_return_payload(&max_script).as_deref(),
            Some(max_memo.as_str())
        );
    }

    #[test]
    fn dcrtime_streaming_hash_and_merkle_proof_verification() {
        let mut h = Sha256StreamHasher::new();
        h.update(b"Decred ");
        h.update(b"Koban WebAssembly");
        let (digest_hex, total) = h.finalize();
        assert_eq!(total, 24);

        let mut direct = Sha256::new();
        direct.update(b"Decred Koban WebAssembly");
        let expected: [u8; 32] = direct.finalize().into();
        assert_eq!(digest_hex, encode_hex_lower(&expected));

        let sibling: [u8; 32] = Sha256::digest(b"sibling-leaf").into();
        let (branch, root) = build_two_leaf_branch(expected, sibling);
        let root_hex = encode_hex_lower(&root);

        let valid_vd = DcrtimeVerifyDigest {
            digest: digest_hex.clone(),
            server_timestamp: 1_765_000_000,
            flush_timestamp: 1_765_003_600,
            result: 1,
            chain_information: DcrtimeChainInfo {
                chain_timestamp: 1_765_004_000,
                confirmations: Some(12),
                min_confirmations: 6,
                transaction: "11".repeat(32),
                merkle_root: root_hex.clone(),
                merkle_path: branch.clone(),
            },
        };
        let report = evaluate_verify_digest(&valid_vd).unwrap();
        assert!(report.merkle_verified);
        assert_eq!(report.state, DcrtimeAnchorState::Anchored);
        let re_verified = parse_and_verify_proof_json(&report.proof_json).unwrap();
        assert!(re_verified.merkle_verified);

        // Tamper with anchored Merkle root -> MUST fail local verification!
        let mut tampered = valid_vd;
        tampered.chain_information.merkle_root = "ff".repeat(32);
        let bad_report = evaluate_verify_digest(&tampered).unwrap();
        assert!(!bad_report.merkle_verified);
        assert!(matches!(
            bad_report.state,
            DcrtimeAnchorState::InvalidProof { .. }
        ));
    }

    #[test]
    fn four_peer_stakeshuffle_wasm_mix_driver_completes_valid_signed_coinjoin() {
        // Drive 4 independent single-threaded WasmMixDriver instances through all 6 stages
        // (PR -> KE -> CT -> SR -> DC -> CM) exchanging real dcroxide-wire frames!
        let mix_amount: i64 = 1 << 24; // 0.16777216 DCR
        let input_val: i64 = mix_amount + 20_000;
        let tip_height: u32 = 100;
        let pver = PROTOCOL_VERSION;
        let params = NetworkKind::Simnet.params();

        let mut drivers: Vec<WasmMixDriver> = Vec::new();
        let mut pr_frames: Vec<Vec<u8>> = Vec::new();
        let mut expected_mixed_hashes: Vec<[u8; 20]> = Vec::new();

        for i in 0..4u8 {
            let mut drv = WasmMixDriver::new(NetworkKind::Simnet);
            drv.set_timings(10_000, 15_000);

            let mut sk_bytes = zeroize::Zeroizing::new([0u8; 32]);
            sk_bytes[31] = i + 11;
            let sk = PrivateKey::from_bytes(&sk_bytes).unwrap();
            let pub_key = sk.public_key().serialize_compressed();
            let in_h160 = hash160(&pub_key);
            let in_addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(&in_h160, &params).unwrap();
            let (_, pk_script) = in_addr.payment_script();

            let mut mixed_h160 = [0u8; 20];
            mixed_h160[0] = 0xAA;
            mixed_h160[19] = i + 1;
            expected_mixed_hashes.push(mixed_h160);

            let spec = MixInputSpec {
                outpoint: OutPoint {
                    hash: Hash(hash_b(&[b'u', b't', b'x', b'o', i])),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                value: input_val,
                block_height: 50,
                block_index: u32::from(i),
                pk_script,
                pub_key,
                priv_key: sk_bytes,
            };
            let pr_frame = drv
                .queue_manual_mix(spec, mix_amount, mixed_h160, None, tip_height, pver)
                .unwrap();
            pr_frames.push(pr_frame);
            drivers.push(drv);
        }

        // Broadcast all 4 MsgMixPairReq frames to every peer.
        for (sender, frame) in pr_frames.iter().enumerate() {
            for (recv, drv) in drivers.iter_mut().enumerate() {
                if sender != recv {
                    let _ = drv.on_wire_frame(frame, pver).unwrap();
                }
            }
        }

        // Pump ticks across all 4 peers until all 4 complete the CoinJoin (KE -> CT -> SR -> DC -> CM).
        let mut completed_txids: Vec<String> = Vec::new();
        let mut now_ms = 20_000u64;
        for _round in 0..12 {
            let mut emitted: Vec<(usize, Vec<u8>)> = Vec::new();
            for (idx, drv) in drivers.iter_mut().enumerate() {
                let tick = drv.tick(None, now_ms, pver).unwrap();
                for f in tick.outbound_wire_frames {
                    emitted.push((idx, f));
                }
                if let Some((txid, tx)) = tick.completed_tx {
                    assert_eq!(tx.tx_in.len(), 4);
                    assert_eq!(tx.tx_out.len(), 4);
                    assert!(tx.tx_out.iter().all(|o| o.value == mix_amount));
                    assert!(tx.tx_in.iter().all(|i| !i.signature_script.is_empty()));
                    completed_txids.push(txid);
                }
            }
            for (sender, frame) in emitted {
                for (recv, drv) in drivers.iter_mut().enumerate() {
                    if sender != recv {
                        let _ = drv.on_wire_frame(&frame, pver).unwrap();
                    }
                }
            }
            if completed_txids.len() == 4 {
                break;
            }
            now_ms += 100;
        }

        assert_eq!(
            completed_txids.len(),
            4,
            "all 4 StakeShuffle peers must complete the CoinJoin"
        );
        assert!(
            completed_txids.iter().all(|id| id == &completed_txids[0]),
            "all 4 peers must agree on the exact same final CoinJoin txid"
        );
    }

    #[test]
    fn demo_engine_dispatch_smoke_test() {
        let mut eng = KobanEngine::new();
        let snap = eng.dispatch_json("open_demo", "{}").unwrap();
        assert_eq!(snap["mode"], "demo");
        let step = eng
            .dispatch_json("demo_step_mix", r#"{"now_ms":1000}"#)
            .unwrap();
        assert!(step["mix"]["enabled"].as_bool().unwrap());
        let bad_addr = eng
            .dispatch_json("validate_address", r#"{"address":"not-a-decred-addr"}"#)
            .unwrap();
        assert_eq!(bad_addr["valid"], false);
        let recv = eng.dispatch_json("receive_address", r#"{}"#).unwrap();
        let demo_addr = recv["address"].as_str().unwrap();
        let good_addr = eng
            .dispatch_json(
                "validate_address",
                &serde_json::json!({"address": demo_addr}).to_string(),
            )
            .unwrap();
        assert_eq!(good_addr["valid"], true);
        let _ = (NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX);
    }

    #[test]
    fn spv_getcfilters_pipeline_advances_in_100_block_batches_and_resets() {
        let mut eng = KobanEngine::new();
        eng.set_bulk_sync(true).unwrap();
        let bip39 = "abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon art";
        let _ = eng
            .create_memory_wallet("simnet", bip39, "", "testpass", "0", 1_770_000_000)
            .unwrap();

        let simnet = NetworkKind::Simnet.params();
        let mut prev = simnet.genesis_hash;
        let mut raw_headers = Vec::with_capacity(240 * 180);
        let mut hashes = Vec::with_capacity(240);
        for h in 1..=240u32 {
            let hdr = BlockHeader {
                version: 1,
                prev_block: prev,
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 1,
                final_state: [0u8; 6],
                voters: 0,
                fresh_stake: 0,
                revocations: 0,
                pool_size: 0,
                bits: 0x207f_ffff,
                sbits: 0,
                height: h,
                size: 180,
                timestamp: 1_770_000_000 + h * 60,
                nonce: h,
                extra_data: [0u8; 32],
                stake_version: 0,
            };
            prev = hdr.block_hash();
            hashes.push(prev);
            raw_headers.extend_from_slice(&hdr.serialize());
        }

        let ingest = eng.spv_ingest_raw_headers(&raw_headers).unwrap();
        assert_eq!(ingest["accepted"], 240);
        assert_eq!(ingest["pending_cfilter_count"], 240);

        // Even if caller passes 500, Rust clamps to dcrd's MaxCFiltersV2PerBatch = 100
        // and advances the pipeline cursor across 3 non-overlapping batches: 1..=100, 101..=200, 201..=240.
        let net = NetworkKind::Simnet.currency_net();
        let mut ranges = Vec::new();
        for _ in 0..3 {
            let frame = eng
                .spv_encode_next_getcfilters(PROTOCOL_VERSION, 500)
                .unwrap()
                .expect("expected next pipelined getcfsv2 batch");
            let (msg, _) = dcroxide_wire::read_message(&frame, PROTOCOL_VERSION, net).unwrap();
            let dcroxide_wire::Message::GetCFsV2(req) = msg else {
                panic!("expected GetCFsV2");
            };
            ranges.push((req.start_hash, req.end_hash));
        }
        assert_eq!(ranges[0], (hashes[0], hashes[99]));
        assert_eq!(ranges[1], (hashes[100], hashes[199]));
        assert_eq!(ranges[2], (hashes[200], hashes[239]));
        assert!(
            eng.spv_encode_next_getcfilters(PROTOCOL_VERSION, 100)
                .unwrap()
                .is_none(),
            "pipeline should report None once all staged headers are in flight"
        );

        // Simulated reconnect resets the cursor back to block 1.
        eng.spv_reset_cfilter_pipeline();
        let replay = eng
            .spv_encode_next_getcfilters(PROTOCOL_VERSION, 100)
            .unwrap()
            .expect("expected batch 1 after pipeline reset");
        let (msg, _) = dcroxide_wire::read_message(&replay, PROTOCOL_VERSION, net).unwrap();
        let dcroxide_wire::Message::GetCFsV2(req) = msg else {
            panic!("expected GetCFsV2");
        };
        assert_eq!((req.start_hash, req.end_hash), (hashes[0], hashes[99]));

        eng.set_bulk_sync(false).unwrap();
    }
}
