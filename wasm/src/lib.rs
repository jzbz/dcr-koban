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
    SeedFormat, decode_restore_seed_with_birthday, generate_seed, parse_birthday_input,
    validate_seed_syntax,
};
use crate::spv::SpvCoordinator;
use crate::stakeshuffle::WasmMixDriver;
use crate::storage::MemoryStorageBackend;
use crate::wallet::{
    NetworkKind, WasmWallet, build_receive_payment_uri, decode_raw_transaction, escape_csv_cell,
    parse_decred_uri, render_qr_svg, validate_address_info, verify_decred_message,
};

/// Maximum number of concurrent incremental SHA-256 stream hashers allowed per engine.
pub const MAX_CONCURRENT_HASHERS: usize = 64;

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
    last_now_secs: Option<i64>,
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
            last_now_secs: None,
        }
    }

    fn note_wall_clock_secs(&mut self, secs: i64) {
        if secs > 0 {
            self.last_now_secs = Some(self.last_now_secs.map_or(secs, |cur| cur.max(secs)));
        }
    }

    /// Launches the built-in interactive Demo Wallet, disabling any active StakeShuffle session.
    pub fn open_demo(&mut self) -> Value {
        self.spv.reset();
        self.mixer.set_enabled(false);
        self.mode = ActiveMode::Demo(Box::default());
        self.snapshot(0)
    }

    /// Closes any active wallet (wiping decrypted keys on drop).
    pub fn close_wallet(&mut self) {
        self.spv.reset();
        self.mixer.set_enabled(false);
        self.hashers.clear();
        self.mode = ActiveMode::None;
    }

    /// Creates a new encrypted `.redb` wallet backed by [`MemoryStorageBackend`]
    /// (for IndexedDB fallback or native tests) from a mnemonic/hex seed.
    ///
    /// # Errors
    /// Returns an error if the network, seed, passphrase, or birthday is invalid.
    pub fn create_memory_wallet(
        &mut self,
        network_str: &str,
        seed_input: &str,
        bip39_passphrase: &str,
        priv_passphrase: &str,
        birthday_input: &str,
        now_unix_secs: i64,
    ) -> Result<Value, String> {
        let network = NetworkKind::try_parse(network_str)?;
        let (seed, _, inferred_bday) =
            decode_restore_seed_with_birthday(seed_input, bip39_passphrase)?;
        let effective_bday = if birthday_input.trim().is_empty() {
            inferred_bday.as_deref().unwrap_or("")
        } else {
            birthday_input
        };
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
        self.note_wall_clock_secs(now_unix_secs);
        self.spv.reset();
        self.mixer = WasmMixDriver::new(network);
        self.mode = ActiveMode::Live(Box::new(w));
        Ok(self.snapshot(now_secs_to_ms(now_unix_secs)))
    }

    /// Opens an existing `.redb` byte image in memory (IndexedDB fallback or imported backup).
    ///
    /// # Errors
    /// Returns an error if the network is unknown or the `.redb` image is corrupt/oversized.
    pub fn open_memory_wallet(
        &mut self,
        network_str: &str,
        bytes: Vec<u8>,
    ) -> Result<Value, String> {
        let network = NetworkKind::try_parse(network_str)?;
        let mem = MemoryStorageBackend::from_bytes_checked(bytes)?;
        let w = WasmWallet::open_on_backend(mem.clone(), Some(mem), network)?;
        self.spv.reset();
        self.mixer = WasmMixDriver::new(network);
        self.mode = ActiveMode::Live(Box::new(w));
        Ok(self.snapshot(0))
    }

    /// Creates a new encrypted `.redb` wallet directly on an OPFS `FileSystemSyncAccessHandle`.
    ///
    /// Claims ownership of `handle_id` immediately so any validation error cleanly closes
    /// and releases the exclusive OPFS handle on drop.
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
        let backend = crate::storage::OpfsSyncBackend::try_new(handle_id)?;
        let network = NetworkKind::try_parse(network_str)?;
        let (seed, _, inferred_bday) =
            decode_restore_seed_with_birthday(seed_input, bip39_passphrase)?;
        let effective_bday = if birthday_input.trim().is_empty() {
            inferred_bday.as_deref().unwrap_or("")
        } else {
            birthday_input
        };
        let birthday = parse_birthday_input(effective_bday, now_unix_secs)?;
        let w = WasmWallet::create_on_backend(
            backend,
            None,
            network,
            seed.as_ref(),
            priv_passphrase.as_bytes(),
            birthday,
            now_unix_secs,
        )?;
        self.note_wall_clock_secs(now_unix_secs);
        self.spv.reset();
        self.mixer = WasmMixDriver::new(network);
        self.mode = ActiveMode::Live(Box::new(w));
        Ok(self.snapshot(now_secs_to_ms(now_unix_secs)))
    }

    /// Opens an existing encrypted `.redb` wallet directly on an OPFS `FileSystemSyncAccessHandle`.
    ///
    /// Claims ownership of `handle_id` immediately so any error closes the handle cleanly.
    #[cfg(target_arch = "wasm32")]
    pub fn open_opfs_wallet(&mut self, handle_id: u32, network_str: &str) -> Result<Value, String> {
        let backend = crate::storage::OpfsSyncBackend::try_new(handle_id)?;
        let network = NetworkKind::try_parse(network_str)?;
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

    /// Borrows the raw `.redb` bytes under lock when running on the IndexedDB memory fallback.
    pub fn with_memory_db_snapshot<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        match &self.mode {
            ActiveMode::Live(w) => w.with_memory_snapshot(f),
            _ => None,
        }
    }

    /// Exports a verified live `.redb` backup file byte image (desktop Koban compatible).
    ///
    /// # Errors
    /// Returns an error if flushing deferred OPFS writes fails, no live wallet is open,
    /// or backup verification fails.
    pub fn export_verified_backup(&self, now_unix_secs: i64) -> Result<Vec<u8>, String> {
        crate::storage::set_bulk_sync_mode(false)?;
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
    /// Returns an error if `network_str` is unknown or the uploaded bytes fail verification.
    pub fn verify_backup_bytes(bytes: &[u8], network_str: &str) -> Result<(), String> {
        let network = NetworkKind::try_parse(network_str)?;
        WasmWallet::verify_import_backup_bytes(bytes, network)
    }

    /// Owning variant of [`Self::verify_backup_bytes`] that avoids cloning the `.redb` image.
    ///
    /// # Errors
    /// Returns an error if `network_str` is unknown or the uploaded bytes fail verification.
    pub fn verify_backup_vec(bytes: Vec<u8>, network_str: &str) -> Result<(), String> {
        let network = NetworkKind::try_parse(network_str)?;
        WasmWallet::verify_import_backup_vec(bytes, network)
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
            ActiveMode::Live(w) => match w.snapshot_data(200) {
                Ok(data) => json!({
                    "mode": "live",
                    "network": w.network().as_str(),
                    "locked": w.is_locked(),
                    "tip_height": data.tip_height,
                    "tip_hash": data.tip_hash,
                    "birthday_height": data.birthday_height,
                    "birthday_time": data.birthday_time,
                    "pending_cfilters": self.spv.pending_cfilter_count(),
                    "balances": data.balances,
                    "accounts": data.accounts,
                    "transactions": data.transactions,
                    "mix": self.mixer.status(now_ms),
                }),
                Err(storage_err) => json!({
                    "mode": "live",
                    "network": w.network().as_str(),
                    "locked": w.is_locked(),
                    "storage_error": storage_err,
                    "tip_height": 0,
                    "tip_hash": "",
                    "birthday_height": Value::Null,
                    "birthday_time": Value::Null,
                    "pending_cfilters": self.spv.pending_cfilter_count(),
                    "balances": crate::wallet::BalanceSummary::default(),
                    "accounts": [],
                    "transactions": [],
                    "mix": self.mixer.status(now_ms),
                }),
            },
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
        let now_ms = opt_u64(&p, "now_ms", 0)?;
        let now_secs = i64::try_from(now_ms / 1000)
            .map_err(|_| "now_ms timestamp out of range".to_string())?;
        self.note_wall_clock_secs(now_secs);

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
                let (kind, birthday) = validate_seed_syntax(phrase, bip39_pass)?;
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
                    ActiveMode::Live(w) => {
                        w.unlock(pass)?;
                        self.mixer.notify_wallet_changed();
                    }
                    ActiveMode::Demo(d) => d.locked = false,
                    ActiveMode::None => return Err("No wallet open".to_string()),
                }
                Ok(self.snapshot(now_ms))
            }
            "lock" => {
                self.mixer.set_enabled(false);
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
                        self.spv.invalidate_watch_scripts();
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
                let acct = req_u32(&p, "account")?;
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
                let acct = opt_u32(&p, "account", 0)?;
                let advance = p.get("advance").and_then(Value::as_bool).unwrap_or(false);
                let amount = p.get("amount").and_then(Value::as_str).unwrap_or("");
                let op_return = p.get("op_return").and_then(Value::as_str).unwrap_or("");
                match &mut self.mode {
                    ActiveMode::Live(w) => {
                        let addr = w.receive_address(acct, advance)?;
                        if advance {
                            self.spv.invalidate_watch_scripts();
                        }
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
                let acct = opt_u32(&p, "account", 0)?;
                let recipient = p.get("recipient").and_then(Value::as_str).unwrap_or("");
                let amount_atoms = opt_i64(&p, "amount_atoms", 0)?;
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
                let acct = opt_u32(&p, "account", 0)?;
                let recipient = p.get("recipient").and_then(Value::as_str).unwrap_or("");
                let amount_atoms = opt_i64(&p, "amount_atoms", 0)?;
                let sweep_all = p.get("sweep_all").and_then(Value::as_bool).unwrap_or(false);
                let op_return = p.get("op_return").and_then(Value::as_str).unwrap_or("");
                let signed = match &mut self.mode {
                    ActiveMode::Live(w) => {
                        let res = w.author_and_sign_send(
                            acct,
                            recipient,
                            amount_atoms,
                            sweep_all,
                            op_return,
                            now_secs,
                        )?;
                        self.spv.invalidate_watch_scripts();
                        self.mixer.notify_wallet_changed();
                        res
                    }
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
                let acct = opt_u32(&p, "account", 0)?;
                let max_inputs = opt_usize(&p, "max_inputs", 50)?;
                match &self.mode {
                    ActiveMode::Live(w) => {
                        let res = w.consolidate_utxos(acct, max_inputs, now_secs)?;
                        self.spv.invalidate_watch_scripts();
                        self.mixer.notify_wallet_changed();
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
                            "{},{},{},{},{},{},{},{},{},{}",
                            escape_csv_cell(&t.txid),
                            escape_csv_cell(&t.kind),
                            t.net_atoms,
                            t.fee_atoms,
                            t.confirmations,
                            t.height,
                            t.timestamp,
                            escape_csv_cell(&t.account),
                            escape_csv_cell(&t.address),
                            escape_csv_cell(&t.op_return),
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
                            && let Ok(demo_addr) = d.demo_address()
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
                    _ => NetworkKind::try_parse(
                        p.get("network")
                            .and_then(Value::as_str)
                            .unwrap_or("mainnet"),
                    )?,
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
                    _ => NetworkKind::try_parse(
                        p.get("network")
                            .and_then(Value::as_str)
                            .unwrap_or("mainnet"),
                    )?,
                };
                let hex = p.get("hex").and_then(Value::as_str).unwrap_or("");
                let decoded = decode_raw_transaction(net, hex)?;
                serde_json::to_value(decoded).map_err(|e| e.to_string())
            }
            "set_mixing" => {
                let enabled = p.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                match &mut self.mode {
                    ActiveMode::Live(w) => {
                        if enabled && w.is_locked() {
                            return Err("Unlock wallet before enabling mixing".to_string());
                        }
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
                let digests = parse_string_array(&p, "digests")?;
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
                let vote_bit = opt_u64(&p, "vote_bit", 2)?;
                let eligible = parse_string_array(&p, "eligible_tickets")?;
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
                let keep = req_u32(&p, "keep_height")?;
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

    /// Starts a new incremental SHA-256 stream hasher and returns its unique numeric handle ID.
    ///
    /// # Errors
    /// Returns an error if [`MAX_CONCURRENT_HASHERS`] hashers are already active.
    pub fn hasher_start(&mut self) -> Result<u32, String> {
        if self.hashers.len() >= MAX_CONCURRENT_HASHERS {
            return Err(format!(
                "maximum concurrent stream hashers ({MAX_CONCURRENT_HASHERS}) reached"
            ));
        }
        let id = loop {
            let candidate = self.next_hasher_id;
            self.next_hasher_id = self.next_hasher_id.wrapping_add(1).max(1);
            if candidate != 0 && !self.hashers.contains_key(&candidate) {
                break candidate;
            }
        };
        self.hashers.insert(id, Sha256StreamHasher::new());
        Ok(id)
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
        let wall_now = (w.network() != NetworkKind::Simnet)
            .then_some(self.last_now_secs)
            .flatten();
        let res = self
            .spv
            .ingest_raw_headers_with_now(w, raw_bytes, wall_now)?;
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
    pub fn spv_ingest_matched_block(&mut self, raw_block: &[u8]) -> Result<Value, String> {
        let ActiveMode::Live(ref w) = self.mode else {
            return Err("No live wallet open".to_string());
        };
        let res = self.spv.ingest_matched_block_bytes_tracked(w, raw_block)?;
        if res.relevant_txs > 0 {
            self.mixer.notify_wallet_changed();
        }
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
                let wall_now = (w.network() != NetworkKind::Simnet)
                    .then_some(self.last_now_secs)
                    .flatten();
                let res = self
                    .spv
                    .ingest_headers_slice_with_now(w, &h.headers, wall_now)?;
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
                let res = self.spv.ingest_matched_block_tracked(w, &blk)?;
                if res.relevant_txs > 0 {
                    self.mixer.notify_wallet_changed();
                }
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
        if completed_txid.is_some() {
            self.spv.invalidate_watch_scripts();
        }
        Ok(json!({
            "outbound_b64": outbound_b64,
            "completed_txid": completed_txid,
            "status": self.mixer.status(now_ms),
        }))
    }
}

fn now_secs_to_ms(now_unix_secs: i64) -> u64 {
    u64::try_from(now_unix_secs)
        .unwrap_or(0)
        .saturating_mul(1_000)
}

fn req_u32(p: &Value, key: &str) -> Result<u32, String> {
    let val = p
        .get(key)
        .ok_or_else(|| format!("missing required integer parameter \"{key}\""))?;
    let raw = val
        .as_u64()
        .ok_or_else(|| format!("parameter \"{key}\" must be a non-negative integer"))?;
    u32::try_from(raw).map_err(|_| format!("parameter \"{key}\" exceeds u32::MAX"))
}

fn opt_u32(p: &Value, key: &str, default: u32) -> Result<u32, String> {
    let Some(val) = p.get(key) else {
        return Ok(default);
    };
    if val.is_null() {
        return Ok(default);
    }
    let raw = val
        .as_u64()
        .ok_or_else(|| format!("parameter \"{key}\" must be a non-negative integer"))?;
    u32::try_from(raw).map_err(|_| format!("parameter \"{key}\" exceeds u32::MAX"))
}

fn opt_usize(p: &Value, key: &str, default: usize) -> Result<usize, String> {
    let Some(val) = p.get(key) else {
        return Ok(default);
    };
    if val.is_null() {
        return Ok(default);
    }
    let raw = val
        .as_u64()
        .ok_or_else(|| format!("parameter \"{key}\" must be a non-negative integer"))?;
    usize::try_from(raw).map_err(|_| format!("parameter \"{key}\" exceeds usize::MAX"))
}

fn opt_u64(p: &Value, key: &str, default: u64) -> Result<u64, String> {
    let Some(val) = p.get(key) else {
        return Ok(default);
    };
    if val.is_null() {
        return Ok(default);
    }
    val.as_u64()
        .ok_or_else(|| format!("parameter \"{key}\" must be a non-negative integer"))
}

fn opt_i64(p: &Value, key: &str, default: i64) -> Result<i64, String> {
    let Some(val) = p.get(key) else {
        return Ok(default);
    };
    if val.is_null() {
        return Ok(default);
    }
    val.as_i64()
        .ok_or_else(|| format!("parameter \"{key}\" must be an integer"))
}

fn parse_string_array(p: &Value, key: &str) -> Result<Vec<String>, String> {
    let Some(val) = p.get(key) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| format!("parameter \"{key}\" must be an array of strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("parameter \"{key}\" must contain only strings"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Thin `wasm_bindgen` FFI surface exposed to `worker.js` on `wasm32-unknown-unknown`.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod wasm_api {
    use js_sys::Uint8Array;
    use wasm_bindgen::prelude::*;

    use crate::KobanEngine;
    use crate::storage::{close_opfs_handle, register_opfs_handle};

    fn checked_js_i64(val: f64, label: &str) -> Result<i64, JsValue> {
        if !val.is_finite() || val < 0.0 || val > 9_007_199_254_740_991.0 {
            return Err(JsValue::from_str(&format!(
                "invalid {label} timestamp value"
            )));
        }
        Ok(val as i64)
    }

    fn checked_js_u64(val: f64, label: &str) -> Result<u64, JsValue> {
        if !val.is_finite() || val < 0.0 || val > 9_007_199_254_740_991.0 {
            return Err(JsValue::from_str(&format!(
                "invalid {label} timestamp value"
            )));
        }
        Ok(val as u64)
    }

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

        /// Flushes (if dirty), closes, and unregisters an OPFS handle ID.
        pub fn close_opfs_handle(&self, handle_id: u32) -> Result<(), JsValue> {
            close_opfs_handle(handle_id).map_err(|e| JsValue::from_str(&e))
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
            let now_secs = checked_js_i64(now_unix_secs, "now_unix_secs")?;
            let val = self
                .inner
                .create_opfs_wallet(
                    handle_id,
                    network,
                    seed_input,
                    bip39_passphrase,
                    priv_passphrase,
                    birthday_input,
                    now_secs,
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
            let now_secs = checked_js_i64(now_unix_secs, "now_unix_secs")?;
            let val = self
                .inner
                .create_memory_wallet(
                    network,
                    seed_input,
                    bip39_passphrase,
                    priv_passphrase,
                    birthday_input,
                    now_secs,
                )
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Opens an existing `.redb` byte buffer in memory (IndexedDB fallback).
        pub fn open_memory_wallet(
            &mut self,
            network: &str,
            bytes: Vec<u8>,
        ) -> Result<String, JsValue> {
            let val = self
                .inner
                .open_memory_wallet(network, bytes)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(val.to_string())
        }

        /// Returns current memory `.redb` bytes for IndexedDB persistence (`undefined` if OPFS).
        pub fn memory_db_snapshot(&self) -> Option<Uint8Array> {
            self.inner
                .with_memory_db_snapshot(|slice| Uint8Array::from(slice))
        }

        /// Exports a verified live `.redb` backup file byte buffer.
        pub fn export_verified_backup(&self, now_unix_secs: f64) -> Result<Uint8Array, JsValue> {
            let now_secs = checked_js_i64(now_unix_secs, "now_unix_secs")?;
            let bytes = self
                .inner
                .export_verified_backup(now_secs)
                .map_err(|e| JsValue::from_str(&e))?;
            Ok(Uint8Array::from(bytes.as_slice()))
        }

        /// Verifies an uploaded `.redb` backup byte buffer for `network`.
        pub fn verify_backup_bytes(&self, bytes: Vec<u8>, network: &str) -> Result<(), JsValue> {
            KobanEngine::verify_backup_vec(bytes, network).map_err(|e| JsValue::from_str(&e))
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
        pub fn hasher_start(&mut self) -> Result<u32, JsValue> {
            self.inner.hasher_start().map_err(|e| JsValue::from_str(&e))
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
        pub fn spv_ingest_matched_block(&mut self, raw_block: &[u8]) -> Result<String, JsValue> {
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
            let now = checked_js_u64(now_ms, "now_ms")?;
            let val = self
                .inner
                .mix_tick(now, pver)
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
        BlockHeader, MsgBlock, MsgCFilterV2, MsgTx, OutPoint, PROTOCOL_VERSION, TX_TREE_REGULAR,
        TxIn, TxOut, TxSerializeType,
    };
    use purse_chain::dcp0005_merkle_root;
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

    #[test]
    fn dcrtime_hardening_empty_txid_batch_validation_result_codes_and_oversized_flags() {
        use crate::dcrtime::{
            DcrtimeMerkleBranch, RESULT_DISABLED, build_single_leaf_branch, verify_merkle_branch,
        };

        let digest_bytes: [u8; 32] = Sha256::digest(b"koban-dcrtime-security").into();
        let digest_hex = encode_hex_lower(&digest_bytes);
        let branch = build_single_leaf_branch(digest_bytes);

        // 1. Empty / all-zero txid with chain_timestamp > 0 MUST NOT be marked Anchored (RV-129).
        for bad_txid in ["", &"0".repeat(64)] {
            let vd = DcrtimeVerifyDigest {
                digest: digest_hex.clone(),
                server_timestamp: 1_765_000_000,
                flush_timestamp: 1_765_003_600,
                result: 1,
                chain_information: DcrtimeChainInfo {
                    chain_timestamp: 1_765_004_000,
                    confirmations: Some(10),
                    min_confirmations: 6,
                    transaction: bad_txid.to_string(),
                    merkle_root: digest_hex.clone(),
                    merkle_path: branch.clone(),
                },
            };
            let report = evaluate_verify_digest(&vd).unwrap();
            assert!(!report.merkle_verified);
            assert!(!report.anchor_verified);
            assert!(report.proof_json.is_empty());
            assert!(matches!(
                report.state,
                DcrtimeAnchorState::InvalidProof { .. }
            ));
        }

        // 2. Empty txid with chain_timestamp == 0 must be PendingServerFlush (not Confirming).
        let pending_vd = DcrtimeVerifyDigest {
            digest: digest_hex.clone(),
            server_timestamp: 1_765_000_000,
            flush_timestamp: 0,
            result: 1,
            chain_information: DcrtimeChainInfo {
                chain_timestamp: 0,
                confirmations: None,
                min_confirmations: 6,
                transaction: String::new(),
                merkle_root: digest_hex.clone(),
                merkle_path: branch.clone(),
            },
        };
        let pending_report = evaluate_verify_digest(&pending_vd).unwrap();
        assert_eq!(pending_report.state, DcrtimeAnchorState::PendingServerFlush);

        // 3. RESULT_DISABLED and unknown result codes return InvalidProof without proof_json (RV-133).
        for bad_code in [RESULT_DISABLED, 99, -1] {
            let vd = DcrtimeVerifyDigest {
                digest: digest_hex.clone(),
                server_timestamp: 1_765_000_000,
                flush_timestamp: 0,
                result: bad_code,
                chain_information: DcrtimeChainInfo::default(),
            };
            let rep = evaluate_verify_digest(&vd).unwrap();
            assert!(matches!(rep.state, DcrtimeAnchorState::InvalidProof { .. }));
            assert!(rep.proof_json.is_empty());
        }

        // 4. Batch proof JSON must verify ALL digests, not just digests[0] (RV-130).
        let good_vd = DcrtimeVerifyDigest {
            digest: digest_hex.clone(),
            server_timestamp: 1_765_000_000,
            flush_timestamp: 1_765_003_600,
            result: 1,
            chain_information: DcrtimeChainInfo {
                chain_timestamp: 1_765_004_000,
                confirmations: Some(12),
                min_confirmations: 6,
                transaction: "11".repeat(32),
                merkle_root: digest_hex.clone(),
                merkle_path: branch,
            },
        };
        let mut tampered_second = good_vd.clone();
        tampered_second.chain_information.merkle_root = "ee".repeat(32);
        let batch_json = serde_json::json!({
            "id": "dcr-koban-web",
            "digests": [good_vd, tampered_second],
        })
        .to_string();
        let batch_report = parse_and_verify_proof_json(&batch_json).unwrap();
        assert!(!batch_report.merkle_verified);
        assert!(!batch_report.anchor_verified);
        assert!(matches!(
            batch_report.state,
            DcrtimeAnchorState::InvalidProof { .. }
        ));

        // 5. Oversized Flags bitmap for num_leaves=1 rejected BEFORE decoding (RV-131).
        let huge_flags_branch = DcrtimeMerkleBranch {
            num_leaves: 1,
            hashes: Some(vec![digest_bytes]),
            flags: Some("A".repeat(1024)),
        };
        assert!(verify_merkle_branch(&digest_bytes, &digest_hex, &huge_flags_branch).is_err());
    }

    #[test]
    fn storage_cap_and_seeds_birthday_and_redacted_debug() {
        use redb::StorageBackend as _;

        // MemoryStorageBackend rejects >256 MiB resize/write (RV-136).
        let mem = MemoryStorageBackend::new();
        assert!(
            mem.set_len((crate::storage::MAX_MEMORY_STORAGE_BYTES as u64) + 1)
                .is_err()
        );
        assert!(
            mem.write(crate::storage::MAX_MEMORY_STORAGE_BYTES as u64, &[1u8])
                .is_err()
        );

        // parse_birthday_input accepts #height and YYYY/MM/DD matching backup extractor (RV-139).
        assert_eq!(
            parse_birthday_input("#1,100,000", 1_770_000_000).unwrap(),
            parse_birthday_input("1100000", 1_770_000_000).unwrap()
        );
        assert_eq!(
            parse_birthday_input("2026/01/15", 1_770_000_000).unwrap(),
            parse_birthday_input("2026-01-15", 1_770_000_000).unwrap()
        );
        assert!(parse_birthday_input("2026-01/15", 1_770_000_000).is_err());

        // GeneratedSeedPayload Debug output redacts phrase and entropy_hex (RV-140).
        let generated = generate_seed(SeedFormat::Bip39Words24).unwrap();
        let dbg = format!("{generated:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&generated.phrase));
        assert!(!dbg.contains(&generated.entropy_hex));
    }

    #[test]
    fn wallet_backup_network_csv_utf8_caps_and_demo_overflow_hardening() {
        use crate::wallet::escape_csv_cell;

        // NetworkKind::try_parse rejects unknown/typo strings (RV-159).
        assert!(NetworkKind::try_parse("mainet").is_err());
        assert!(NetworkKind::try_parse("").is_err());
        assert_eq!(
            NetworkKind::try_parse("mainnet").unwrap(),
            NetworkKind::Mainnet
        );
        assert_eq!(
            NetworkKind::try_parse("testnet3").unwrap(),
            NetworkKind::Testnet3
        );
        assert_eq!(
            NetworkKind::try_parse("simnet").unwrap(),
            NetworkKind::Simnet
        );

        // Tampered backup and wrong-network backup MUST fail verification (RV-154).
        let bip39 = "abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon art";
        let (seed, _) = decode_restore_seed(bip39, "").unwrap();
        let mem = MemoryStorageBackend::new();
        let wallet = WasmWallet::create_on_backend(
            mem.clone(),
            Some(mem),
            NetworkKind::Mainnet,
            seed.as_ref(),
            b"pass123",
            None,
            1_765_000_000,
        )
        .unwrap();
        let backup = wallet.export_verified_backup(1_765_000_010).unwrap();
        assert!(WasmWallet::verify_import_backup_bytes(&backup, NetworkKind::Mainnet).is_ok());
        assert!(WasmWallet::verify_import_backup_bytes(&backup, NetworkKind::Testnet3).is_err());

        let mut tampered = backup.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        assert!(WasmWallet::verify_import_backup_bytes(&tampered, NetworkKind::Mainnet).is_err());

        // CSV formula neutralization & RFC 4180 quoting (RV-150 & RV-362).
        assert_eq!(escape_csv_cell("=1+1"), "\"'=1+1\"");
        assert_eq!(escape_csv_cell("  +CMD()"), "\"'  +CMD()\"");
        assert_eq!(escape_csv_cell("-2+3"), "\"'-2+3\"");
        assert_eq!(escape_csv_cell("@SUM(A1)"), "\"'@SUM(A1)\"");
        assert_eq!(escape_csv_cell("\t=1"), "\"'\t=1\"");
        assert_eq!(escape_csv_cell("a\"b\r\nc"), "\"a\"\"b  c\"");

        // Demo CSV also neutralizes formula injection & Demo send prevents i64 overflow (RV-362, RV-160).
        let mut eng = KobanEngine::new();
        let _ = eng.open_demo();
        let demo_addr = eng.dispatch_json("receive_address", "{}").unwrap()["address"]
            .as_str()
            .unwrap()
            .to_string();
        let overflow_res = eng.dispatch_json(
            "preview_send",
            &serde_json::json!({
                "account": 0,
                "recipient": demo_addr,
                "amount_atoms": i64::MAX,
                "sweep_all": false,
                "op_return": ""
            })
            .to_string(),
        );
        assert!(overflow_res.is_err());

        let _ = eng
            .dispatch_json(
                "sign_send",
                &serde_json::json!({
                    "account": 0,
                    "recipient": demo_addr,
                    "amount_atoms": 100_000,
                    "sweep_all": false,
                    "op_return": "=HYPERLINK(\"http://evil\")"
                })
                .to_string(),
            )
            .unwrap();
        let demo_csv = eng.dispatch_json("export_csv", "{}").unwrap()["csv"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(demo_csv.contains("\"'=HYPERLINK(\"\"http://evil\"\")\""));

        // UTF-8 multi-byte character spanning byte offset 7 must not panic (RV-151).
        let utf8_input = "🚀🔥decred:DsTest";
        assert!(!utf8_input.is_char_boundary(7));
        let parsed = parse_decred_uri(utf8_input);
        assert_eq!(parsed.address, utf8_input);
        assert!(
            wallet
                .preview_send(0, utf8_input, 100_000, false, "")
                .is_err()
        );

        // Oversized raw tx hex and Base64 signature rejected before allocation (RV-152).
        let huge_hex = "aa".repeat(1_048_577);
        assert!(decode_raw_transaction(NetworkKind::Mainnet, &huge_hex).is_err());
        let huge_sig = "A".repeat(256);
        let addr = wallet.receive_address(0, false).unwrap();
        assert!(verify_decred_message(NetworkKind::Mainnet, &addr, "hi", &huge_sig).is_err());
    }

    #[test]
    fn engine_lock_demo_mix_gating_strict_params_hasher_cap_and_no_change_burn() {
        let bip39 = "abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon art";
        let mut eng = KobanEngine::new();
        let _ = eng
            .create_memory_wallet("simnet", bip39, "", "secretpass", "0", 1_770_000_000)
            .unwrap();

        // Unknown network rejected (RV-159).
        assert!(
            eng.create_memory_wallet("unknown-net", bip39, "", "secretpass", "0", 1_770_000_000)
                .is_err()
        );

        // validate_seed works without PBKDF2 (RV-262).
        let vres = eng
            .dispatch_json(
                "validate_seed",
                &serde_json::json!({ "phrase": bip39 }).to_string(),
            )
            .unwrap();
        assert_eq!(vres["valid"], true);
        assert_eq!(vres["format"], "bip39");

        // Enable mixing while unlocked -> ok; lock disables mixing -> set_mixing(true) fails (RV-132, RV-363).
        let m1 = eng
            .dispatch_json("set_mixing", r#"{"enabled":true}"#)
            .unwrap();
        assert_eq!(m1["mix"]["enabled"], true);
        let locked_snap = eng.dispatch_json("lock", "{}").unwrap();
        assert_eq!(locked_snap["locked"], true);
        assert_eq!(locked_snap["mix"]["enabled"], false);
        assert!(
            eng.dispatch_json("set_mixing", r#"{"enabled":true}"#)
                .is_err()
        );
        // Disabling while locked is allowed.
        assert!(
            eng.dispatch_json("set_mixing", r#"{"enabled":false}"#)
                .is_ok()
        );

        // Unlock, enable mixing, switch to Demo -> live mixer must be disabled (RV-132).
        let _ = eng
            .dispatch_json("unlock", r#"{"passphrase":"secretpass"}"#)
            .unwrap();
        let _ = eng
            .dispatch_json("set_mixing", r#"{"enabled":true}"#)
            .unwrap();

        // Failed send & failed consolidate must not burn internal change address index (RV-158, RV-272).
        let before_int = eng.snapshot(0)["accounts"][0]["internal_count"]
            .as_u64()
            .unwrap();
        let recv = eng.dispatch_json("receive_address", "{}").unwrap()["address"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            eng.dispatch_json(
                "sign_send",
                &serde_json::json!({
                    "account": 0,
                    "recipient": recv,
                    "amount_atoms": 100_000_000,
                    "sweep_all": false,
                    "op_return": ""
                })
                .to_string(),
            )
            .is_err()
        );
        assert!(eng.dispatch_json("consolidate_utxos", "{}").is_err());
        let after_int = eng.snapshot(0)["accounts"][0]["internal_count"]
            .as_u64()
            .unwrap();
        assert_eq!(
            before_int, after_int,
            "failed send/consolidate must not burn INTERNAL_BRANCH indices"
        );

        // spv_rollback requires explicit keep_height and rejects overflow (RV-138).
        assert!(eng.dispatch_json("spv_rollback", "{}").is_err());
        assert!(
            eng.dispatch_json(
                "spv_rollback",
                &serde_json::json!({ "keep_height": u64::from(u32::MAX) + 1 }).to_string()
            )
            .is_err()
        );

        // Hasher cap enforced at MAX_CONCURRENT_HASHERS (RV-137).
        for _ in 0..crate::MAX_CONCURRENT_HASHERS {
            assert!(eng.hasher_start().is_ok());
        }
        assert!(eng.hasher_start().is_err());

        // Switching to demo disables live StakeShuffle mixer (RV-132).
        let _ = eng.open_demo();
        assert!(!eng.mixer.is_enabled());
    }

    #[test]
    fn wallet_unmined_txs_listed_first_and_politeia_signs_sstx_commitment_output_1() {
        use dcroxide_txscript::ScriptBuilder;

        let bip39 = "abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon art";
        let (seed, _) = decode_restore_seed(bip39, "").unwrap();
        let mem = MemoryStorageBackend::new();
        let wallet = WasmWallet::create_on_backend(
            mem.clone(),
            Some(mem),
            NetworkKind::Simnet,
            seed.as_ref(),
            b"pol-pass",
            Some(crate::seeds::WalletBirthday::Height(1)),
            1_765_000_000,
        )
        .unwrap();

        // Derive our wallet's commitment address (output 1) and a foreign VSP voting address (output 0).
        let commit_addr_str = wallet.receive_address(0, false).unwrap();
        let commit_addr = decode_address(&commit_addr_str, wallet.params()).unwrap();
        let commit_h160 = *commit_addr.hash160().unwrap();

        let foreign_h160 = [0x42u8; 20];
        let mut vote_script = Vec::with_capacity(26);
        vote_script.push(dcroxide_txscript::OP_SSTX);
        vote_script.push(dcroxide_txscript::OP_DUP);
        vote_script.push(dcroxide_txscript::OP_HASH160);
        vote_script.push(dcroxide_txscript::OP_DATA_20);
        vote_script.extend_from_slice(&foreign_h160);
        vote_script.push(dcroxide_txscript::OP_EQUALVERIFY);
        vote_script.push(dcroxide_txscript::OP_CHECKSIG);

        // Decred SStx commitment script: OP_RETURN <20-byte hash160 || 8-byte LE amount || 2-byte fee limits>.
        let mut commit_data = Vec::with_capacity(30);
        commit_data.extend_from_slice(&commit_h160);
        commit_data.extend_from_slice(&100_000_000u64.to_le_bytes());
        commit_data.extend_from_slice(&[0x00, 0x00]);
        let commit_script = ScriptBuilder::new()
            .add_op(dcroxide_txscript::OP_RETURN)
            .add_data(&commit_data)
            .script()
            .unwrap();

        let mut sstx_change = Vec::with_capacity(26);
        sstx_change.push(dcroxide_txscript::OP_SSTXCHANGE);
        sstx_change.push(dcroxide_txscript::OP_DUP);
        sstx_change.push(dcroxide_txscript::OP_HASH160);
        sstx_change.push(dcroxide_txscript::OP_DATA_20);
        sstx_change.extend_from_slice(&commit_h160);
        sstx_change.push(dcroxide_txscript::OP_EQUALVERIFY);
        sstx_change.push(dcroxide_txscript::OP_CHECKSIG);

        let ticket_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash(hash_b(b"sstx-funding")),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: 0xffff_ffff,
                value_in: 100_000_000,
                block_height: 0,
                block_index: 0,
                signature_script: vec![0x51],
            }],
            tx_out: vec![
                TxOut {
                    value: 99_990_000,
                    version: 0,
                    pk_script: vote_script,
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: commit_script,
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: sstx_change,
                },
            ],
            lock_time: 0,
            expiry: 0,
        };
        assert_eq!(
            dcroxide_stake::determine_tx_type(&ticket_tx),
            dcroxide_stake::TxType::SStx
        );
        let ticket_hash_hex = ticket_tx.tx_hash().to_string();

        // Mine the ticket in block 1 and also record an unmined mempool tx.
        let genesis = wallet.params().genesis_block.clone();
        let mut block1 = MsgBlock {
            header: BlockHeader {
                version: 7,
                prev_block: genesis.header.block_hash(),
                merkle_root: Hash::ZERO,
                stake_root: Hash::ZERO,
                vote_bits: 1,
                final_state: [0u8; 6],
                voters: 0,
                fresh_stake: 1,
                revocations: 0,
                pool_size: 1,
                bits: genesis.header.bits,
                sbits: 0,
                height: 1,
                size: 0,
                timestamp: genesis.header.timestamp + 60,
                nonce: 0,
                extra_data: [0u8; 32],
                stake_version: 0,
            },
            transactions: Vec::new(),
            stransactions: vec![ticket_tx.clone()],
        };
        block1.header.merkle_root = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
            &block1.transactions,
            &block1.stransactions,
        );
        let (_, commit_pk) = commit_addr.payment_script();
        let f1 = dcroxide_gcs::FilterV2::new(
            blockcf2::B,
            blockcf2::M,
            blockcf2::key(&block1.header.merkle_root),
            &[commit_pk.as_slice()],
        )
        .unwrap();
        block1.header.stake_root = f1.hash();
        let mut spv = SpvCoordinator::new();
        spv.ingest_raw_headers(&wallet, &block1.header.serialize())
            .unwrap();
        spv.ingest_cfilters_slice(
            &wallet,
            &[MsgCFilterV2 {
                block_hash: block1.header.block_hash(),
                data: f1.bytes().to_vec(),
                proof_index: 0,
                proof_hashes: Vec::new(),
            }],
        )
        .unwrap();
        let block1_hash = purse_store::Hash32(block1.header.block_hash().0);
        let ticket_rec =
            purse_udb::txstore::TxRecord::from_msg_tx(ticket_tx, 1_765_000_060).unwrap();
        wallet
            .store()
            .update(|tx| -> Result<(), crate::wallet::StoreErr> {
                wallet
                    .txstore()
                    .insert_mined_tx(tx, &ticket_rec, &block1_hash)?;
                Ok(())
            })
            .unwrap();

        // Add an unmined tx; with limit=1, list_transactions MUST return the unmined tx first (RV-273).
        let unmined_tx = MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash(hash_b(b"unmined-src")),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: 0xffff_ffff,
                value_in: 50_000_000,
                block_height: 0,
                block_index: 0,
                signature_script: vec![0x51],
            }],
            tx_out: vec![TxOut {
                value: 49_990_000,
                version: 0,
                pk_script: commit_pk,
            }],
            lock_time: 0,
            expiry: 0,
        };
        let unmined_id = unmined_tx.tx_hash().to_string();
        let unmined_rec =
            purse_udb::txstore::TxRecord::from_msg_tx(unmined_tx, 1_765_000_120).unwrap();
        wallet.record_unmined_tx(&unmined_rec).unwrap();
        let listed = wallet.list_transactions(1).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].txid, unmined_id);
        assert_eq!(listed[0].height, -1);

        // Politeia signing: locked wallet must error (RV-157).
        wallet.lock();
        assert!(
            wallet
                .sign_eligible_politeia_tickets(
                    "6a8f2c9e1b4d70a3",
                    std::slice::from_ref(&ticket_hash_hex),
                    "2"
                )
                .is_err()
        );

        // Unlocked wallet signs with output 1 commitment key even though output 0 is foreign (RV-157)!
        wallet.unlock("pol-pass").unwrap();
        let votes = wallet
            .sign_eligible_politeia_tickets(
                "6a8f2c9e1b4d70a3",
                std::slice::from_ref(&ticket_hash_hex),
                "2",
            )
            .unwrap();
        assert_eq!(votes.len(), 1);
        assert_eq!(votes[0].ticket, ticket_hash_hex);
        // Decode hex signature to base64 and verify against output 1 commitment address!
        let sig_raw: Vec<u8> = votes[0]
            .signature
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect();
        let sig_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &sig_raw);
        let payload = format!("6a8f2c9e1b4d70a3{ticket_hash_hex}2");
        assert!(
            verify_decred_message(NetworkKind::Simnet, &commit_addr_str, &payload, &sig_b64)
                .unwrap()
        );
    }

    #[test]
    fn spv_pow_timestamp_batch_caps_and_out_of_order_block_safety() {
        let bip39 = "abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon art";
        let (seed, _) = decode_restore_seed(bip39, "").unwrap();
        let mem = MemoryStorageBackend::new();
        let wallet = WasmWallet::create_on_backend(
            mem.clone(),
            Some(mem),
            NetworkKind::Simnet,
            seed.as_ref(),
            b"spv-pass",
            Some(crate::seeds::WalletBirthday::Height(1)),
            1_765_000_000,
        )
        .unwrap();
        let genesis = wallet.params().genesis_block.clone();
        let mut spv = SpvCoordinator::new();

        // 1. Reject exponent > 32 (> 2^256 PoW bits) (RV-148).
        let mut bad_pow_hdr = BlockHeader {
            version: 7,
            prev_block: genesis.header.block_hash(),
            merkle_root: Hash::ZERO,
            stake_root: Hash::ZERO,
            vote_bits: 1,
            final_state: [0u8; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits: 0x2100_ffff, // exponent 33 -> invalid!
            sbits: 0,
            height: 1,
            size: 180,
            timestamp: genesis.header.timestamp + 60,
            nonce: 0,
            extra_data: [0u8; 32],
            stake_version: 0,
        };
        assert!(
            spv.ingest_raw_headers(&wallet, &bad_pow_hdr.serialize())
                .is_err()
        );

        // 2. Reject timestamp <= parent MTP (RV-148).
        bad_pow_hdr.bits = genesis.header.bits;
        bad_pow_hdr.timestamp = genesis.header.timestamp;
        assert!(
            spv.ingest_raw_headers(&wallet, &bad_pow_hdr.serialize())
                .is_err()
        );

        // 3. Reject timestamp > now + 2 hours (RV-148).
        bad_pow_hdr.timestamp = genesis.header.timestamp + 10_000;
        assert!(
            spv.ingest_raw_headers_with_now(
                &wallet,
                &bad_pow_hdr.serialize(),
                Some(i64::from(genesis.header.timestamp) + 60),
            )
            .is_err()
        );

        // 4. Reject header batch exceeding MAX_HEADERS_PER_MSG (RV-149).
        let oversized = vec![0u8; (crate::spv::MAX_HEADERS_PER_MSG + 1) * 180];
        assert!(spv.ingest_raw_headers(&wallet, &oversized).is_err());

        // 5. Reject rollback height overflow (RV-159).
        assert!(spv.rollback_to(&wallet, u32::MAX).is_err());

        // 6. Test partial cfilter connect removal (RV-155) + out-of-order matched block marker (RV-156).
        let my_addr_str = wallet.receive_address(0, false).unwrap();
        let my_addr = decode_address(&my_addr_str, wallet.params()).unwrap();
        let (_, my_pk) = my_addr.payment_script();

        let make_block = |height: u32, prev: Hash, ts: u32, tag: &[u8]| {
            let tx = MsgTx {
                ser_type: TxSerializeType::Full,
                version: 1,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash(hash_b(tag)),
                        index: 0,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: 0xffff_ffff,
                    value_in: 100_000_000,
                    block_height: 0,
                    block_index: 0,
                    signature_script: vec![0x51],
                }],
                tx_out: vec![TxOut {
                    value: 100_000_000,
                    version: 0,
                    pk_script: my_pk.clone(),
                }],
                lock_time: 0,
                expiry: 0,
            };
            let mut blk = MsgBlock {
                header: BlockHeader {
                    version: 7,
                    prev_block: prev,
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
                    height,
                    size: 0,
                    timestamp: ts,
                    nonce: height,
                    extra_data: [0u8; 32],
                    stake_version: 0,
                },
                transactions: vec![tx],
                stransactions: Vec::new(),
            };
            blk.header.merkle_root = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
                &blk.transactions,
                &blk.stransactions,
            );
            let f = dcroxide_gcs::FilterV2::new(
                blockcf2::B,
                blockcf2::M,
                blockcf2::key(&blk.header.merkle_root),
                &[my_pk.as_slice()],
            )
            .unwrap();
            blk.header.stake_root = f.hash();
            (blk, f)
        };

        let (blk1, f1) = make_block(
            1,
            genesis.header.block_hash(),
            genesis.header.timestamp + 60,
            b"b1",
        );
        let (blk2, f2) = make_block(
            2,
            blk1.header.block_hash(),
            genesis.header.timestamp + 120,
            b"b2",
        );

        let mut two_hdrs = Vec::with_capacity(360);
        two_hdrs.extend_from_slice(&blk1.header.serialize());
        two_hdrs.extend_from_slice(&blk2.header.serialize());
        spv.ingest_raw_headers(&wallet, &two_hdrs).unwrap();
        assert_eq!(spv.pending_cfilter_count(), 2);

        // Sending ONLY block 2's cfilter first must connect 0 and remove 0 staged headers (RV-155).
        let cf2 = MsgCFilterV2 {
            block_hash: blk2.header.block_hash(),
            data: f2.bytes().to_vec(),
            proof_index: 0,
            proof_hashes: Vec::new(),
        };
        let res_skip = spv
            .ingest_cfilters_slice(&wallet, std::slice::from_ref(&cf2))
            .unwrap();
        assert_eq!(res_skip.verified_filters, 0);
        assert_eq!(spv.pending_cfilter_count(), 2);

        // Sending an unverified block not yet in main chain must fail before scanning (RV-156).
        assert!(spv.ingest_matched_block_tracked(&wallet, &blk2).is_err());

        // Now connect both filters (both match our watch script).
        let cf1 = MsgCFilterV2 {
            block_hash: blk1.header.block_hash(),
            data: f1.bytes().to_vec(),
            proof_index: 0,
            proof_hashes: Vec::new(),
        };
        let res_both = spv.ingest_cfilters_slice(&wallet, &[cf1, cf2]).unwrap();
        assert_eq!(res_both.verified_filters, 2);
        assert_eq!(res_both.matched_blocks.len(), 2);
        assert_eq!(spv.pending_cfilter_count(), 0);

        // Scan block 2 OUT OF ORDER before block 1: processed marker must NOT jump past block 1 (RV-156)!
        spv.ingest_matched_block_tracked(&wallet, &blk2).unwrap();
        let marker_after_b2 = {
            let mut r = wallet.store().read().unwrap();
            wallet.txstore().processed_txs_block_marker(&mut r).unwrap()
        };
        assert_eq!(
            marker_after_b2,
            *wallet.txstore().genesis_hash(),
            "out-of-order block 2 must not jump processed marker past unscanned block 1"
        );

        // Now scan block 1 -> marker advances safely to block 2!
        spv.ingest_matched_block_tracked(&wallet, &blk1).unwrap();
        let marker_after_b1 = {
            let mut r = wallet.store().read().unwrap();
            wallet.txstore().processed_txs_block_marker(&mut r).unwrap()
        };
        assert_eq!(
            marker_after_b1,
            purse_store::Hash32(blk2.header.block_hash().0)
        );
    }

    #[test]
    fn stakeshuffle_hardening_pr_validation_early_timeout_malformed_matrix_and_account_fallback() {
        use dcroxide_mixing::{
            MAX_MCOUNT, SCRIPT_CLASS_P2PKH_V0, Secp256k1KeyPair, max_expiry, sign_message,
        };
        use dcroxide_wire::{Message as WireMessage, MixPairReqUTXO, MsgMixPairReq};
        use purse_mixclient::PAIRING_VERSION_TESTNET;

        let mix_amount: i64 = 1 << 24;
        let input_val: i64 = mix_amount + 20_000;
        let tip_height: u32 = 100;
        let pver = PROTOCOL_VERSION;
        let params = NetworkKind::Simnet.params();

        // 1. Unvalidated PRs (message_count=0, message_count=u32::MAX, bad mix_amount, bad proof) rejected (RV-143).
        let mut drv = WasmMixDriver::new(NetworkKind::Simnet);
        drv.set_enabled(true);
        let make_signed_pr = |id_byte: u8, mcount: u32, amt: i64, corrupt_utxo_sig: bool| {
            let mut id_sk_b = [0u8; 32];
            id_sk_b[31] = id_byte;
            let id_sk = PrivateKey::from_bytes(&id_sk_b).unwrap();
            let id_pub = id_sk.public_key().serialize_compressed();

            let mut utxo_sk_b = [0u8; 32];
            utxo_sk_b[31] = id_byte.wrapping_add(100);
            let utxo_sk = PrivateKey::from_bytes(&utxo_sk_b).unwrap();
            let utxo_pub = utxo_sk.public_key().serialize_compressed();
            let expiry = max_expiry(tip_height, &params);
            let mut proof = Secp256k1KeyPair {
                pub_key: utxo_pub.to_vec(),
                priv_key: utxo_sk,
            }
            .sign_utxo_proof(expiry)
            .unwrap();
            if corrupt_utxo_sig {
                proof[0] ^= 0xff;
            }
            let mut pr = MsgMixPairReq {
                signature: [0u8; 64],
                identity: id_pub,
                expiry,
                mix_amount: amt,
                script_class: SCRIPT_CLASS_P2PKH_V0.to_string(),
                tx_version: 1,
                lock_time: 0,
                message_count: mcount,
                input_value: input_val,
                utxos: vec![MixPairReqUTXO {
                    out_point: OutPoint {
                        hash: Hash(hash_b(&[b'p', b'r', id_byte])),
                        index: 0,
                        tree: TX_TREE_REGULAR,
                    },
                    script: Vec::new(),
                    pub_key: utxo_pub.to_vec(),
                    signature: proof,
                    opcode: 0,
                }],
                change: None,
                flags: 0,
                pairing_flags: PAIRING_VERSION_TESTNET,
            };
            sign_message(&mut pr, &id_sk).unwrap();
            pr
        };

        drv.on_wire_message(
            WireMessage::MixPairReq(make_signed_pr(1, 0, mix_amount, false)),
            pver,
        )
        .unwrap();
        drv.on_wire_message(
            WireMessage::MixPairReq(make_signed_pr(2, u32::MAX, mix_amount, false)),
            pver,
        )
        .unwrap();
        drv.on_wire_message(
            WireMessage::MixPairReq(make_signed_pr(3, MAX_MCOUNT + 1, mix_amount, false)),
            pver,
        )
        .unwrap();
        drv.on_wire_message(
            WireMessage::MixPairReq(make_signed_pr(4, 1, mix_amount + 1, false)),
            pver,
        )
        .unwrap();
        drv.on_wire_message(
            WireMessage::MixPairReq(make_signed_pr(5, 1, mix_amount, true)),
            pver,
        )
        .unwrap();
        assert_eq!(
            drv.observed_pr_count(),
            0,
            "all invalid MsgMixPairReqs must be rejected"
        );

        // Valid PR accepted.
        drv.on_wire_message(
            WireMessage::MixPairReq(make_signed_pr(6, 1, mix_amount, false)),
            pver,
        )
        .unwrap();
        assert_eq!(drv.observed_pr_count(), 1);

        // 2. KeyExchange timeout must abort cleanly WITHOUT emitting MsgMixSecrets (RV-142).
        let mut peers: Vec<WasmMixDriver> = Vec::new();
        let mut pr_frames = Vec::new();
        for i in 0..4u8 {
            let mut d = WasmMixDriver::new(NetworkKind::Simnet);
            d.set_timings(10_000, 15_000);
            let mut sk_b = zeroize::Zeroizing::new([0u8; 32]);
            sk_b[31] = i + 21;
            let sk = PrivateKey::from_bytes(&sk_b).unwrap();
            let pub_k = sk.public_key().serialize_compressed();
            let addr =
                new_address_pub_key_hash_ecdsa_secp256k1_v0(&hash160(&pub_k), &params).unwrap();
            let (_, pk_script) = addr.payment_script();
            let spec = MixInputSpec {
                outpoint: OutPoint {
                    hash: Hash(hash_b(&[b'k', b'e', i])),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                value: input_val,
                block_height: 50,
                block_index: u32::from(i),
                pk_script,
                pub_key: pub_k,
                priv_key: sk_b,
            };
            let frame = d
                .queue_manual_mix(spec, mix_amount, [i + 1; 20], None, tip_height, pver)
                .unwrap();
            pr_frames.push(frame);
            peers.push(d);
        }
        for (s, frame) in pr_frames.iter().enumerate() {
            for (r, d) in peers.iter_mut().enumerate() {
                if s != r {
                    d.on_wire_frame(frame, pver).unwrap();
                }
            }
        }
        // Start KE on peer 0 only; do NOT deliver peer 1..3 KEs; advance past timeout!
        let ke_out = peers[0].tick(None, 20_000, pver).unwrap();
        assert_eq!(ke_out.outbound_wire_frames.len(), 1);
        let timeout_out = peers[0].tick(None, 40_000, pver).unwrap();
        assert!(
            timeout_out.outbound_wire_frames.is_empty(),
            "KeyExchange timeout MUST NOT broadcast MsgMixSecrets"
        );

        // 3. Account fallback protection: renaming 'mixed' refuses fallback to account 0 (RV-147).
        let bip39 = "abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon art";
        let (seed, _) = decode_restore_seed(bip39, "").unwrap();
        let mem = MemoryStorageBackend::new();
        let wallet = WasmWallet::create_on_backend(
            mem.clone(),
            Some(mem),
            NetworkKind::Simnet,
            seed.as_ref(),
            b"mix-pass",
            None,
            1_765_000_000,
        )
        .unwrap();
        let mixed_num = wallet.lookup_account("mixed").unwrap();
        wallet.rename_account(mixed_num, "renamed-mixed").unwrap();
        let mut auto_drv = WasmMixDriver::new(NetworkKind::Simnet);
        auto_drv.set_enabled(true);
        assert!(
            auto_drv.tick(Some(&wallet), 10_000, pver).is_err(),
            "missing 'mixed' account must return Err instead of falling back to default account 0"
        );
    }

    #[test]
    fn stakeshuffle_malformed_sr_matrix_does_not_panic_verifies_commitments_and_never_reuses_revealed_outputs()
     {
        use dcroxide_mixing::{
            ChaCha20Prng, SCRIPT_CLASS_P2PKH_V0, Secp256k1KeyPair, max_expiry, sign_message,
            sort_prs_for_session,
        };
        use dcroxide_wire::{
            Message as WireMessage, MixPairReqUTXO, MsgMixCiphertexts, MsgMixKeyExchange,
            MsgMixPairReq, MsgMixSlotReserve, read_message,
        };
        use purse_mixclient::PAIRING_VERSION_TESTNET;
        use purse_mixclient::coinjoin::secrets_commitment;
        use purse_mixclient::keyagreement::Kx;

        let mix_amount: i64 = 1 << 24;
        let input_val: i64 = mix_amount + 20_000;
        let tip_height: u32 = 100;
        let pver = PROTOCOL_VERSION;
        let params = NetworkKind::Simnet.params();
        let net = NetworkKind::Simnet.currency_net();

        // Create 3 honest WasmMixDriver peers and 1 controlled malicious peer 3 whose id_sk we hold.
        let mut drivers: Vec<WasmMixDriver> = Vec::new();
        let mut pr_frames = Vec::new();
        let mut all_prs = Vec::new();

        for i in 0..3u8 {
            let mut drv = WasmMixDriver::new(NetworkKind::Simnet);
            drv.set_timings(10_000, 15_000);
            let mut sk_b = zeroize::Zeroizing::new([0u8; 32]);
            sk_b[31] = i + 41;
            let sk = PrivateKey::from_bytes(&sk_b).unwrap();
            let pub_k = sk.public_key().serialize_compressed();
            let addr =
                new_address_pub_key_hash_ecdsa_secp256k1_v0(&hash160(&pub_k), &params).unwrap();
            let (_, pk_script) = addr.payment_script();
            let spec = MixInputSpec {
                outpoint: OutPoint {
                    hash: Hash(hash_b(&[b'b', b'l', b'a', b'm', i])),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                value: input_val,
                block_height: 50,
                block_index: u32::from(i),
                pk_script,
                pub_key: pub_k,
                priv_key: sk_b,
            };
            let pr_frame = drv
                .queue_manual_mix(spec, mix_amount, [0xBB + i; 20], None, tip_height, pver)
                .unwrap();
            let (WireMessage::MixPairReq(pr), _) = read_message(&pr_frame, pver, net).unwrap()
            else {
                panic!("expected PR");
            };
            all_prs.push(pr);
            pr_frames.push(pr_frame);
            drivers.push(drv);
        }

        // Controlled malicious peer 3.
        let mut bad_id_b = [0u8; 32];
        bad_id_b[31] = 99;
        let bad_id_sk = PrivateKey::from_bytes(&bad_id_b).unwrap();
        let bad_id_pub = bad_id_sk.public_key().serialize_compressed();
        let mut bad_utxo_b = [0u8; 32];
        bad_utxo_b[31] = 199;
        let bad_utxo_sk = PrivateKey::from_bytes(&bad_utxo_b).unwrap();
        let bad_utxo_pub = bad_utxo_sk.public_key().serialize_compressed();
        let expiry = max_expiry(tip_height, &params);
        let bad_proof = Secp256k1KeyPair {
            pub_key: bad_utxo_pub.to_vec(),
            priv_key: bad_utxo_sk,
        }
        .sign_utxo_proof(expiry)
        .unwrap();
        let mut bad_pr = MsgMixPairReq {
            signature: [0u8; 64],
            identity: bad_id_pub,
            expiry,
            mix_amount,
            script_class: SCRIPT_CLASS_P2PKH_V0.to_string(),
            tx_version: 1,
            lock_time: 0,
            message_count: 1,
            input_value: input_val,
            utxos: vec![MixPairReqUTXO {
                out_point: OutPoint {
                    hash: Hash(hash_b(b"bad-peer-utxo")),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                script: Vec::new(),
                pub_key: bad_utxo_pub.to_vec(),
                signature: bad_proof,
                opcode: 0,
            }],
            change: None,
            flags: 0,
            pairing_flags: PAIRING_VERSION_TESTNET,
        };
        sign_message(&mut bad_pr, &bad_id_sk).unwrap();
        all_prs.push(bad_pr.clone());

        // Deliver all PRs to the 3 honest drivers.
        for (s, frame) in pr_frames.iter().enumerate() {
            for (r, d) in drivers.iter_mut().enumerate() {
                if s != r {
                    d.on_wire_frame(frame, pver).unwrap();
                }
            }
        }
        for d in &mut drivers {
            d.on_wire_message(WireMessage::MixPairReq(bad_pr.clone()), pver)
                .unwrap();
        }

        // Compute session ID & positions matching the honest drivers at epoch 20s.
        let epoch_secs = 20u64;
        let sid = sort_prs_for_session(&mut all_prs, epoch_secs);
        let bad_pos = all_prs
            .iter()
            .position(|p| p.identity == bad_id_pub)
            .unwrap();
        let seen_prs: Vec<Hash> = all_prs.iter().filter_map(|p| p.mix_hash().ok()).collect();

        // Round 0: KeyExchange.
        let mut ke_by_pos: std::collections::BTreeMap<usize, MsgMixKeyExchange> =
            std::collections::BTreeMap::new();
        for drv in &mut drivers {
            let tick = drv.tick(None, 20_000, pver).unwrap();
            assert_eq!(tick.outbound_wire_frames.len(), 1);
            let (WireMessage::MixKeyExchange(ke), _) =
                read_message(&tick.outbound_wire_frames[0], pver, net).unwrap()
            else {
                panic!("expected KE");
            };
            ke_by_pos.insert(ke.pos as usize, *ke);
        }

        // Construct valid KE for peer 3.
        let bad_seed = [0x55u8; 32];
        let mut bad_prng = ChaCha20Prng::new(&bad_seed, 0);
        let mut bad_kx = Kx::from_prng(&mut bad_prng).unwrap();
        let mut bad_ke = MsgMixKeyExchange {
            signature: [0u8; 64],
            identity: bad_id_pub,
            session_id: sid,
            epoch: epoch_secs,
            run: 0,
            pos: bad_pos as u32,
            ecdh: bad_kx.ecdh_public_key.serialize_compressed(),
            pqpk: *bad_kx.pq_public_key,
            commitment: secrets_commitment(
                bad_id_pub,
                sid,
                0,
                bad_seed,
                vec![vec![1u8]],
                vec![[0xEE; 20]],
            )
            .0,
            seen_prs,
        };
        sign_message(&mut bad_ke, &bad_id_sk).unwrap();
        ke_by_pos.insert(bad_pos, bad_ke.clone());

        // Deliver all KEs to honest drivers.
        for ke in ke_by_pos.values() {
            for d in &mut drivers {
                d.on_wire_message(WireMessage::MixKeyExchange(Box::new(ke.clone())), pver)
                    .unwrap();
            }
        }

        // Round 1: Ciphertexts.
        let seen_kes: Vec<Hash> = (0..4).map(|i| ke_by_pos[&i].mix_hash().unwrap()).collect();
        let mut ct_by_pos: std::collections::BTreeMap<usize, MsgMixCiphertexts> =
            std::collections::BTreeMap::new();
        for drv in &mut drivers {
            let tick = drv.tick(None, 20_100, pver).unwrap();
            assert_eq!(tick.outbound_wire_frames.len(), 1);
            let (WireMessage::MixCiphertexts(ct), _) =
                read_message(&tick.outbound_wire_frames[0], pver, net).unwrap()
            else {
                panic!("expected CT");
            };
            let pos = all_prs
                .iter()
                .position(|p| p.identity == ct.identity)
                .unwrap();
            ct_by_pos.insert(pos, ct);
        }
        let pk_refs: Vec<_> = (0..4).map(|i| &ke_by_pos[&i].pqpk).collect();
        let bad_cts = bad_kx.encapsulate_prng(&mut bad_prng, &pk_refs).unwrap();
        let mut bad_ct = MsgMixCiphertexts {
            signature: [0u8; 64],
            identity: bad_id_pub,
            session_id: sid,
            run: 0,
            ciphertexts: bad_cts,
            seen_key_exchanges: seen_kes,
        };
        sign_message(&mut bad_ct, &bad_id_sk).unwrap();
        ct_by_pos.insert(bad_pos, bad_ct);

        for ct in ct_by_pos.values() {
            for d in &mut drivers {
                d.on_wire_message(WireMessage::MixCiphertexts(ct.clone()), pver)
                    .unwrap();
            }
        }

        // Round 2: SlotReserve — malicious peer 3 sends a MALFORMED 1x1 `dc_mix` matrix (RV-144)!
        let seen_cts: Vec<Hash> = (0..4).map(|i| ct_by_pos[&i].mix_hash().unwrap()).collect();
        let mut sr_msgs = Vec::new();
        for drv in &mut drivers {
            let tick = drv.tick(None, 20_200, pver).unwrap();
            assert_eq!(tick.outbound_wire_frames.len(), 1);
            let (WireMessage::MixSlotReserve(sr), _) =
                read_message(&tick.outbound_wire_frames[0], pver, net).unwrap()
            else {
                panic!("expected SR");
            };
            sr_msgs.push(sr);
        }
        let mut bad_sr = MsgMixSlotReserve {
            signature: [0u8; 64],
            identity: bad_id_pub,
            session_id: sid,
            run: 0,
            dc_mix: vec![vec![vec![1u8]]], // 1x1 instead of 1x4 -> previously panicked!
            seen_ciphertexts: seen_cts,
        };
        sign_message(&mut bad_sr, &bad_id_sk).unwrap();
        sr_msgs.push(bad_sr);

        for sr in &sr_msgs {
            for d in &mut drivers {
                d.on_wire_message(WireMessage::MixSlotReserve(sr.clone()), pver)
                    .unwrap();
            }
        }

        // Honest peer 0 ticks: MUST NOT panic on malformed matrix (RV-144), enters BlameRecovery,
        // and emits MsgMixSecrets whose commitment matches its KE commitment with non-empty secrets (RV-146)!
        let blame_tick = drivers[0].tick(None, 20_300, pver).unwrap();
        assert_eq!(
            drivers[0].status(20_300).stage,
            crate::stakeshuffle::MixStage::BlameRecovery
        );
        assert_eq!(blame_tick.outbound_wire_frames.len(), 1);
        let (WireMessage::MixSecrets(rs0), _) =
            read_message(&blame_tick.outbound_wire_frames[0], pver, net).unwrap()
        else {
            panic!("expected MsgMixSecrets during blame recovery");
        };
        assert!(!rs0.slot_reserve_msgs.is_empty());
        assert!(!rs0.dc_net_msgs.is_empty());
        let p0_pos = all_prs
            .iter()
            .position(|p| p.identity == rs0.identity)
            .unwrap();
        let recomputed_cm = secrets_commitment(
            rs0.identity,
            rs0.session_id,
            rs0.run,
            rs0.seed,
            rs0.slot_reserve_msgs.clone(),
            rs0.dc_net_msgs.clone(),
        )
        .0;
        assert_eq!(
            recomputed_cm, ke_by_pos[&p0_pos].commitment,
            "MsgMixKeyExchange commitment MUST match revealed MsgMixSecrets (RV-146)"
        );

        // After BlameRecovery timeout, peer 0 MUST close the session instead of rerunning with
        // the already-revealed `my_mixed_hashes` (RV-142)!
        let after_blame = drivers[0].tick(None, 40_000, pver).unwrap();
        assert!(
            after_blame.outbound_wire_frames.is_empty(),
            "must NOT emit a rerun KE reusing revealed mixed output hashes"
        );
        assert_eq!(
            drivers[0].status(40_000).stage,
            crate::stakeshuffle::MixStage::Queue
        );
    }
}
