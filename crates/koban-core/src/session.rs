// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Live `dcr-purse` wallet session and background SPV synchronization loop.
//!
//! [`PurseSession`] embeds `purse-loader`, `purse-wallet`, `purse-spv`, and
//! `purse-store` directly in-process on dedicated OS threads (mirroring
//! `dcr-purse` ADR-0008), streaming real-time sync progress, balance updates,
//! and incoming transactions back to the GUI over a lock-free
//! `crossbeam-channel`.

use std::fs;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use crossbeam_channel::Sender;
use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_txscript::stdaddr::decode_address;
use dcroxide_wire::{MsgTx, TxOut};
use purse_config::INSECURE_PUB_PASSPHRASE;
use purse_ctx::{Cancel, Ctx};
use purse_dcrutil::Amount;
use purse_loader::Loader;
use purse_p2p::AddrBook;
use purse_spv::{
    DEFAULT_SPV_RESTART_DELAY, Notifications, SpvLoopOptions, SpvMixingHook, Syncer,
    WalletSpvMixingHook, spv_sync_loop,
};
use purse_store::{BackupInfo, BirthState, Hash32};
use purse_udb::addrmgr::INTERNAL_BRANCH;
use purse_udb::txstore::verify_backup as verify_udb_backup;
use purse_wallet::{
    Config as PurseWalletConfig, GapPolicy, OutputSelectionAlgorithm, ProcessRandom,
    TransactionType, Wallet, possible_coinjoin, verify_message as purse_verify_message,
};
use zeroize::Zeroizing;

use crate::types::{
    AccountRole, AccountSummary, Atoms, BalanceSummary, BlockExplorer, MixEpochStage, MixStatus,
    NetworkPrivacyConfig, SendPreview, StakingConfig, SyncBackendMode, ThemeMode, TorMode, TxKind,
    TxRecord, WalletSnapshot, format_transactions_csv, parse_decred_uri,
};
use crate::wallets::{NetworkKind, WalletEntry, WalletRegistry, decode_seed_input};

/// Live mutable sync telemetry updated by `purse-spv::Notifications`.
#[derive(Debug, Clone)]
struct LiveSyncState {
    synced: bool,
    peer_count: u32,
    block_height: u32,
    stage: String,
}

impl Default for LiveSyncState {
    fn default() -> Self {
        Self {
            synced: false,
            peer_count: 0,
            block_height: 0,
            stage: "Connecting to peers...".to_string(),
        }
    }
}

/// Live StakeShuffle mixing telemetry updated by the background mix driver.
#[derive(Debug, Clone)]
struct LiveMixState {
    stage: MixEpochStage,
    status_note: String,
    rounds_completed: u32,
}

impl Default for LiveMixState {
    fn default() -> Self {
        Self {
            stage: MixEpochStage::Queue,
            status_note: "Waiting for unlocked wallet and synced SPV peers".to_string(),
            rounds_completed: 0,
        }
    }
}

/// Active in-process `dcr-purse` wallet session with live SPV sync and
/// one-click StakeShuffle privacy mixing.
pub struct PurseSession {
    entry: WalletEntry,
    params: Params,
    loader: Arc<Loader>,
    wallet: Arc<Wallet>,
    sync_state: Arc<Mutex<LiveSyncState>>,
    mix_state: Arc<Mutex<LiveMixState>>,
    cancel: Option<Cancel>,
    sync_thread: Option<JoinHandle<()>>,
    mix_cancel: Option<Cancel>,
    mix_client_thread: Option<JoinHandle<()>>,
    mix_driver_thread: Option<JoinHandle<()>>,
    on_update: Option<Sender<()>>,
    auto_mix_enabled: bool,
    mix_paused: bool,
    theme: ThemeMode,
    hide_balances: bool,
    strict_privacy: bool,
    tor_mode: TorMode,
    block_explorer: BlockExplorer,
    socks5_addr: String,
    last_backup_label: String,
}

impl PurseSession {
    /// Creates a brand-new `wallet.redb` from raw seed bytes and private
    /// passphrase, stamps its birthday to the current UTC time so SPV sync
    /// skips pre-birth compact filters, and launches SPV sync.
    ///
    /// # Errors
    /// Returns a user-facing error if validation or wallet initialization fails.
    pub fn create_new(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        seed_bytes: &[u8],
        priv_pass: &[u8],
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        if priv_pass.len() < 4 {
            return Err("Private passphrase must be at least 4 characters".to_string());
        }
        let (slug, dir_path) = registry.prepare_wallet_dir(name, network)?;
        let params = network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            dir_path.clone(),
            default_wallet_config(),
        ));

        let wallet = loader
            .create_new_wallet(INSECURE_PUB_PASSPHRASE.as_bytes(), priv_pass, Some(seed_bytes))
            .map_err(|err| format!("Failed to create wallet: {err}"))?;

        // Stamp current UTC time as wallet birthday so new wallets skip genesis cfilters.
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let birth = BirthState {
            set_from_height: false,
            set_from_time: true,
            hash: Hash32::default(),
            height: 0,
            time: now_secs,
        };
        let _ = wallet.set_birth_state(&birth);

        WalletRegistry::write_wallet_meta(&dir_path, name, false, false)?;
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: false,
            auto_mix: false,
        };
        Ok(Self::finish_open(entry, params, loader, wallet, start_spv, on_update))
    }

    /// Restores a wallet from a 33-word PGP mnemonic or hex seed string, with
    /// an optional birthday block height to skip scanning earlier history.
    ///
    /// # Errors
    /// Returns a user-facing error if the seed, birthday, or passphrase is invalid.
    #[allow(clippy::too_many_arguments)]
    pub fn restore_from_seed(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        seed_input: &str,
        priv_pass: &[u8],
        birthday_height: Option<u32>,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        if priv_pass.len() < 4 {
            return Err("Private passphrase must be at least 4 characters".to_string());
        }
        let seed_bytes = decode_seed_input(seed_input)?;
        let (slug, dir_path) = registry.prepare_wallet_dir(name, network)?;
        let params = network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            dir_path.clone(),
            default_wallet_config(),
        ));

        let wallet = loader
            .create_new_wallet(INSECURE_PUB_PASSPHRASE.as_bytes(), priv_pass, Some(seed_bytes.as_bytes()))
            .map_err(|err| format!("Failed to restore wallet: {err}"))?;

        if let Some(height) = birthday_height {
            let birth = BirthState {
                set_from_height: true,
                set_from_time: false,
                hash: Hash32::default(),
                height,
                time: 0,
            };
            let _ = wallet.set_birth_state(&birth);
        }

        WalletRegistry::write_wallet_meta(&dir_path, name, false, false)?;
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: false,
            auto_mix: false,
        };
        Ok(Self::finish_open(entry, params, loader, wallet, start_spv, on_update))
    }

    /// Creates a watching-only wallet from an extended public key (`dpub...`).
    ///
    /// # Errors
    /// Returns a user-facing error if the extended public key is invalid.
    pub fn create_watch_only(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        xpub: &str,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        let trimmed_xpub = xpub.trim();
        if trimmed_xpub.is_empty() {
            return Err("Enter an extended public key (dpub / tpub)".to_string());
        }
        let (slug, dir_path) = registry.prepare_wallet_dir(name, network)?;
        let params = network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            dir_path.clone(),
            default_wallet_config(),
        ));

        let wallet = loader
            .create_watching_only_wallet(trimmed_xpub, INSECURE_PUB_PASSPHRASE.as_bytes())
            .map_err(|err| format!("Invalid extended public key: {err}"))?;

        WalletRegistry::write_wallet_meta(&dir_path, name, true, false)?;
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: true,
            auto_mix: false,
        };
        Ok(Self::finish_open(entry, params, loader, wallet, start_spv, on_update))
    }

    /// Opens an existing `wallet.redb` entry from the registry and starts SPV sync.
    ///
    /// # Errors
    /// Returns a user-facing error if the database cannot be opened.
    pub fn open_existing(
        entry: WalletEntry,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        let params = entry.network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            entry.dir_path.clone(),
            default_wallet_config(),
        ));
        let wallet = loader
            .open_existing_wallet(INSECURE_PUB_PASSPHRASE.as_bytes())
            .map_err(|err| format!("Failed to open wallet \"{}\": {err}", entry.name))?;
        Ok(Self::finish_open(entry, params, loader, wallet, start_spv, on_update))
    }

    fn finish_open(
        entry: WalletEntry,
        params: Params,
        loader: Arc<Loader>,
        wallet: Arc<Wallet>,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Self {
        let (_, tip_height) = wallet.main_chain_tip();
        let sync_state = Arc::new(Mutex::new(LiveSyncState {
            synced: false,
            peer_count: 0,
            block_height: u32::try_from(tip_height.max(0)).unwrap_or(0),
            stage: if start_spv {
                "Connecting to SPV peers...".to_string()
            } else {
                "Offline (SPV paused)".to_string()
            },
        }));

        let (ctx, cancel) = Ctx::background().with_cancel();
        let sync_thread = if start_spv {
            spawn_spv_thread(
                ctx,
                entry.dir_path.clone(),
                Arc::clone(&wallet),
                Arc::clone(&sync_state),
                on_update.clone(),
            )
        } else {
            None
        };

        let auto_mix_enabled = entry.auto_mix && !entry.watch_only;
        Self {
            entry,
            params,
            loader,
            wallet,
            sync_state,
            mix_state: Arc::new(Mutex::new(LiveMixState::default())),
            cancel: Some(cancel),
            sync_thread,
            mix_cancel: None,
            mix_client_thread: None,
            mix_driver_thread: None,
            on_update,
            auto_mix_enabled,
            mix_paused: false,
            theme: ThemeMode::ObsidianGold,
            hide_balances: false,
            strict_privacy: false,
            tor_mode: TorMode::Direct,
            block_explorer: BlockExplorer::DataDcrPw,
            socks5_addr: "127.0.0.1:9050".to_string(),
            last_backup_label: "Not yet backed up".to_string(),
        }
    }

    /// Returns the wallet registry entry metadata.
    #[must_use]
    pub fn entry(&self) -> &WalletEntry {
        &self.entry
    }

    /// Updates UI theme preference.
    pub fn set_theme(&mut self, theme: ThemeMode) {
        self.theme = theme;
    }

    /// Toggles UI balance masking.
    pub fn toggle_hide_balances(&mut self) {
        self.hide_balances = !self.hide_balances;
    }

    /// Toggles Strict Privacy mode.
    pub fn toggle_strict_privacy(&mut self) -> &'static str {
        self.strict_privacy = !self.strict_privacy;
        if self.strict_privacy {
            "Strict Privacy enabled — optional external APIs disabled"
        } else {
            "Strict Privacy disabled"
        }
    }

    /// Selects the external block explorer (`data.dcr.pw` default or `dcrdata.org`).
    pub fn set_block_explorer(&mut self, explorer: BlockExplorer) -> &'static str {
        self.block_explorer = explorer;
        match explorer {
            BlockExplorer::DataDcrPw => "Block explorer set to data.dcr.pw",
            BlockExplorer::DcrdataOrg => "Block explorer set to dcrdata.org",
        }
    }

    /// Switches Tor preference label (Arti loopback wiring lands in Phase M6).
    pub fn set_tor_mode(&mut self, mode: TorMode) -> &'static str {
        self.tor_mode = mode;
        match mode {
            TorMode::Direct => "Network routing set to Direct",
            TorMode::BuiltInArti => {
                "Built-in Tor (Arti) selected — embedded Arti runtime activates in M6"
            }
            TorMode::ExternalSocks5 => {
                "External SOCKS5 selected — proxy dialer wiring activates in M6"
            }
        }
    }

    /// Unlocks the wallet in memory using `passphrase` (wiped after use),
    /// automatically resuming StakeShuffle mixing if Auto-Privacy is active.
    ///
    /// # Errors
    /// Returns an error if the passphrase is incorrect or wallet is watch-only.
    pub fn unlock(&mut self, passphrase: &str) -> Result<&'static str, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets have no private keys to unlock".to_string());
        }
        let secret = Zeroizing::new(passphrase.as_bytes().to_vec());
        self.wallet
            .unlock(&secret, None)
            .map_err(|_| "Incorrect private passphrase".to_string())?;
        if self.auto_mix_enabled && !self.mix_paused {
            let _ = self.start_mix_workers();
            return Ok("Wallet unlocked — StakeShuffle privacy active");
        }
        Ok("Wallet unlocked")
    }

    /// Locks the wallet immediately, stopping StakeShuffle workers and wiping
    /// decrypted keys from memory.
    pub fn lock(&mut self) -> &'static str {
        self.stop_mix_workers();
        self.wallet.lock();
        if self.auto_mix_enabled {
            "Wallet locked — StakeShuffle mixing paused until unlocked"
        } else {
            "Wallet locked"
        }
    }

    /// Toggles one-click Automatic Privacy (StakeShuffle):
    /// - Automatically provisions (or adopts) `mixed` and `unmixed` accounts.
    /// - Routes incoming receives and change to `unmixed` and spends to `mixed`.
    /// - Starts the background `Wallet::run` + `Wallet::mix_account` threads.
    ///
    /// # Errors
    /// Returns an error if watch-only, locked, or account setup fails.
    pub fn toggle_auto_mix(&mut self) -> Result<String, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot participate in StakeShuffle mixing".to_string());
        }
        if self.auto_mix_enabled {
            self.auto_mix_enabled = false;
            self.mix_paused = false;
            self.entry.auto_mix = false;
            self.stop_mix_workers();
            let _ = WalletRegistry::write_wallet_meta(
                &self.entry.dir_path,
                &self.entry.name,
                self.entry.watch_only,
                false,
            );
            return Ok("Automatic StakeShuffle privacy disabled".to_string());
        }

        if self.wallet.locked() {
            return Err("Unlock wallet to activate one-click StakeShuffle privacy".to_string());
        }

        let (mixed_acct, unmixed_acct) = self.ensure_privacy_accounts()?;
        self.auto_mix_enabled = true;
        self.mix_paused = false;
        self.entry.auto_mix = true;
        WalletRegistry::write_wallet_meta(
            &self.entry.dir_path,
            &self.entry.name,
            self.entry.watch_only,
            true,
        )?;
        self.start_mix_workers()?;
        Ok(format!(
            "Automatic StakeShuffle enabled (mixed #{mixed_acct} · unmixed #{unmixed_acct})"
        ))
    }

    /// Pauses or resumes active StakeShuffle mixing rounds while keeping
    /// privacy account routing intact.
    ///
    /// # Errors
    /// Returns an error if locked when resuming.
    pub fn toggle_mix_pause(&mut self) -> Result<&'static str, String> {
        if !self.auto_mix_enabled {
            self.toggle_auto_mix()?;
            return Ok("StakeShuffle privacy started");
        }
        if self.mix_paused {
            if self.wallet.locked() {
                return Err("Unlock wallet to resume StakeShuffle mixing".to_string());
            }
            self.mix_paused = false;
            self.start_mix_workers()?;
            Ok("StakeShuffle mixing resumed")
        } else {
            self.mix_paused = true;
            self.stop_mix_workers();
            Ok("StakeShuffle mixing paused")
        }
    }

    fn ensure_privacy_accounts(&self) -> Result<(u32, u32), String> {
        let ar = self
            .wallet
            .accounts()
            .map_err(|err| format!("Failed to list accounts: {err}"))?;
        let ctx = Ctx::background();

        let mixed_acct = if let Some(a) = ar
            .accounts
            .iter()
            .find(|a| a.properties.account_name.eq_ignore_ascii_case(b"mixed"))
        {
            a.properties.account_number
        } else {
            self.wallet
                .next_account(&ctx, b"mixed")
                .map_err(|err| format!("Failed to create mixed account: {err}"))?
        };

        let unmixed_acct = if let Some(a) = ar
            .accounts
            .iter()
            .find(|a| a.properties.account_name.eq_ignore_ascii_case(b"unmixed"))
        {
            a.properties.account_number
        } else {
            self.wallet
                .next_account(&ctx, b"unmixed")
                .map_err(|err| format!("Failed to create unmixed account: {err}"))?
        };

        Ok((mixed_acct, unmixed_acct))
    }

    fn start_mix_workers(&mut self) -> Result<(), String> {
        if self.mix_cancel.is_some() {
            return Ok(());
        }
        let (mixed_acct, unmixed_acct) = self.ensure_privacy_accounts()?;
        let (mix_ctx, mix_cancel) = Ctx::background().with_cancel();

        // Worker 1: `Wallet::run` StakeShuffle epoch coordinator & solver.
        let w_client = Arc::clone(&self.wallet);
        let ctx_client = mix_ctx.clone();
        let client_handle = thread::Builder::new()
            .name("koban-mix-client".to_string())
            .spawn(move || {
                let _ = w_client.run(&ctx_client);
            })
            .map_err(|err| format!("Failed to spawn mix client thread: {err}"))?;

        // Worker 2: Continuous account mixer feeding eligible unmixed UTXOs into `mixed/1`.
        let w_driver = Arc::clone(&self.wallet);
        let ctx_driver = mix_ctx;
        let mix_state = Arc::clone(&self.mix_state);
        let sync_state = Arc::clone(&self.sync_state);
        let notify = self.on_update.clone();
        let driver_handle = thread::Builder::new()
            .name("koban-mix-driver".to_string())
            .spawn(move || {
                run_mix_driver(
                    ctx_driver,
                    w_driver,
                    unmixed_acct,
                    mixed_acct,
                    mix_state,
                    sync_state,
                    notify,
                );
            })
            .map_err(|err| format!("Failed to spawn mix driver thread: {err}"))?;

        self.mix_cancel = Some(mix_cancel);
        self.mix_client_thread = Some(client_handle);
        self.mix_driver_thread = Some(driver_handle);
        Ok(())
    }

    fn stop_mix_workers(&mut self) {
        if let Some(cancel) = self.mix_cancel.take() {
            cancel.cancel();
        }
        if let Some(h) = self.mix_driver_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.mix_client_thread.take() {
            let _ = h.join();
        }
        if let Ok(mut g) = self.mix_state.lock() {
            g.stage = MixEpochStage::Queue;
            g.status_note = "Mixing paused".to_string();
        }
    }

    /// Generates and persists a fresh external receive address via `purse-wallet`.
    ///
    /// # Errors
    /// Returns an error if address derivation fails.
    pub fn next_receive_address(&self) -> Result<String, String> {
        let acct = self.default_receive_account();
        let ctx = Ctx::background();
        let addr = self
            .wallet
            .new_external_address(&ctx, acct, GapPolicy::Wrap)
            .map_err(|err| format!("Failed to derive new address: {err}"))?;
        Ok(addr.address().to_string())
    }

    /// Creates a new BIP0044 account (requires unlocked wallet).
    ///
    /// # Errors
    /// Returns an error if the wallet is locked or the name is invalid/taken.
    pub fn create_account(&self, name: &str) -> Result<String, String> {
        let clean = name.trim();
        if clean.is_empty() {
            return Err("Account name cannot be empty".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before creating an account".to_string());
        }
        let ctx = Ctx::background();
        let idx = self
            .wallet
            .next_account(&ctx, clean.as_bytes())
            .map_err(|err| format!("Failed to create account: {err}"))?;
        Ok(format!("Created account \"{clean}\" (#{idx})"))
    }

    /// Renames an existing BIP0044 account.
    ///
    /// # Errors
    /// Returns an error if the name is empty, duplicate, or invalid.
    pub fn rename_account(&self, account: u32, new_name: &str) -> Result<String, String> {
        let clean = new_name.trim();
        if clean.is_empty() {
            return Err("New account name cannot be empty".to_string());
        }
        self.wallet
            .rename_account(account, clean.as_bytes())
            .map_err(|err| format!("Failed to rename account: {err}"))?;
        Ok(format!("Renamed account #{account} to \"{clean}\""))
    }

    /// Returns the BIP0044 extended public key (`dpub`/`tpub`) for `account`.
    ///
    /// # Errors
    /// Returns an error if the account does not exist or has no xpub.
    pub fn account_xpub(&self, account: u32) -> Result<String, String> {
        self.wallet
            .account_xpub(account)
            .map(|k| (*k.string()).clone())
            .map_err(|err| format!("Failed to read account xpub: {err}"))
    }

    /// Authors an unsigned preview transaction via `Wallet::new_unsigned_transaction`
    /// to verify inputs and calculate the exact fee before user confirmation.
    ///
    /// # Errors
    /// Returns an error if the wallet is locked, the address/amount is invalid,
    /// or spendable funds are insufficient.
    pub fn preview_send(&self, recipient_raw: &str, amount_str: &str) -> Result<SendPreview, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot sign or send transactions".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before sending DCR".to_string());
        }
        let parsed = parse_decred_uri(recipient_raw);
        let addr = decode_address(&parsed.address, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let effective_amt = if amount_str.trim().is_empty() {
            parsed.amount.as_deref().unwrap_or("")
        } else {
            amount_str
        };
        let amount = Atoms::parse_dcr(effective_amt).map_err(str::to_string)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let (version, pk_script) = addr.payment_script();
        let tx_out = TxOut {
            value: amount.0,
            version,
            pk_script,
        };
        let (acct_idx, acct_name) = self.default_spend_account();
        let relay_fee = self.wallet.relay_fee();
        let mut rng = ProcessRandom;
        let authored = self
            .wallet
            .new_unsigned_transaction(
                &[tx_out],
                relay_fee,
                acct_idx,
                1,
                OutputSelectionAlgorithm::Default,
                None,
                None,
                &mut rng,
            )
            .map_err(|err| format!("Cannot build transaction: {err}"))?;

        let total_out: i64 = authored.tx.tx_out.iter().map(|o| o.value).sum();
        let fee = authored.total_input.0.saturating_sub(total_out).max(0);
        Ok(SendPreview {
            recipient: parsed.address,
            amount,
            estimated_fee: Atoms(fee),
            source_account: acct_idx,
            source_account_name: acct_name,
        })
    }

    /// Signs, records, and broadcasts a DCR transfer via `Wallet::send_outputs`.
    ///
    /// # Errors
    /// Returns an error if locked, offline, invalid address/amount, or broadcast fails.
    pub fn send_dcr(&self, recipient_raw: &str, amount_str: &str) -> Result<String, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot send transactions".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before sending DCR".to_string());
        }
        let parsed = parse_decred_uri(recipient_raw);
        let addr = decode_address(&parsed.address, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let amount = Atoms::parse_dcr(amount_str).map_err(str::to_string)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let (version, pk_script) = addr.payment_script();
        let tx_out = TxOut {
            value: amount.0,
            version,
            pk_script,
        };
        let (acct_idx, acct_name) = self.default_spend_account();
        let change_acct = self.default_change_account(acct_idx);
        let ctx = Ctx::background();
        let hash = self
            .wallet
            .send_outputs(&ctx, &[tx_out], acct_idx, change_acct, 1)
            .map_err(|err| format!("Send failed: {err}"))?;
        let short = truncate_middle(&hash.to_string(), 8, 6);
        Ok(format!(
            "Broadcast {} DCR from {acct_name} ({short})",
            amount.format_short()
        ))
    }

    /// Abandons an unmined transaction via `Wallet::abandon_transaction`.
    ///
    /// # Errors
    /// Returns an error if the hash is invalid or the transaction is mined.
    pub fn abandon_transaction(&self, txid: &str) -> Result<String, String> {
        let hash = Hash::from_str(txid.trim()).map_err(|_| "Invalid transaction hash".to_string())?;
        self.wallet
            .abandon_transaction(&hash)
            .map_err(|err| format!("Could not abandon transaction: {err}"))?;
        Ok(format!("Abandoned transaction {}", truncate_middle(txid.trim(), 8, 6)))
    }

    /// Changes the wallet's private encryption passphrase via
    /// `Wallet::change_private_passphrase`, wiping both secrets on drop.
    ///
    /// # Errors
    /// Returns an error if the old passphrase is wrong or the new one is too short.
    pub fn change_private_passphrase(
        &self,
        old_pass: &str,
        new_pass: &str,
    ) -> Result<&'static str, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets do not have a private passphrase".to_string());
        }
        if new_pass.len() < 4 {
            return Err("New passphrase must be at least 4 characters".to_string());
        }
        let old_secret = Zeroizing::new(old_pass.as_bytes().to_vec());
        let new_secret = Zeroizing::new(new_pass.as_bytes().to_vec());
        self.wallet
            .change_private_passphrase(&old_secret, &new_secret)
            .map_err(|err| format!("Passphrase change failed: {err}"))?;
        Ok("Private passphrase updated")
    }

    /// Consolidates fragmented confirmed UTXOs via `Wallet::consolidate`.
    ///
    /// # Errors
    /// Returns an error if locked, offline, or fewer than two UTXOs exist.
    pub fn consolidate_utxos(&self, max_inputs: i64) -> Result<String, String> {
        if self.wallet.locked() {
            return Err("Unlock wallet before consolidating UTXOs".to_string());
        }
        let (acct_idx, acct_name) = self.default_spend_account();
        let ctx = Ctx::background();
        let hash = self
            .wallet
            .consolidate(&ctx, max_inputs.max(2), acct_idx, None)
            .map_err(|err| format!("Consolidation skipped: {err}"))?;
        Ok(format!(
            "Consolidated UTXOs in {acct_name} ({})",
            truncate_middle(&hash.to_string(), 8, 6)
        ))
    }

    /// Exports wallet transaction history to an RFC-4180 CSV file under
    /// `<wallet-dir>/exports/`.
    ///
    /// # Errors
    /// Returns an error if the export file cannot be written.
    pub fn export_history_csv(&self) -> Result<PathBuf, String> {
        let exports_dir = self.entry.dir_path.join("exports");
        fs::create_dir_all(&exports_dir)
            .map_err(|err| format!("Failed to create exports directory: {err}"))?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let path = exports_dir.join(format!("koban-history-{now_secs}.csv"));
        let csv = format_transactions_csv(&self.snapshot().transactions);
        fs::write(&path, csv).map_err(|err| format!("Failed to write CSV export: {err}"))?;
        Ok(path)
    }

    /// Validates a Decred address against the active network and checks whether
    /// it belongs to this wallet.
    ///
    /// # Errors
    /// Returns an error if the address fails checksum or network validation.
    pub fn validate_address(&self, raw: &str) -> Result<String, String> {
        let trimmed = raw.trim();
        let addr = decode_address(trimmed, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let owned = self.wallet.known_address(&addr).is_ok();
        let ownership = if owned {
            "belongs to this wallet"
        } else {
            "external address"
        };
        Ok(format!(
            "Valid {} address ({ownership})",
            self.entry.network.display_name()
        ))
    }

    /// Signs a plain-text message using a wallet-owned address, returning a
    /// standard Base64 signature compatible with Decrediton & `dcrwallet`.
    ///
    /// # Errors
    /// Returns an error if the wallet is locked, the address is not owned, or
    /// signing fails.
    pub fn sign_message(&self, addr_str: &str, msg: &str) -> Result<String, String> {
        if self.wallet.locked() {
            return Err("Unlock wallet before signing messages".to_string());
        }
        let addr = decode_address(addr_str.trim(), &self.params)
            .map_err(|_| "Invalid Decred address".to_string())?;
        let sig = self
            .wallet
            .sign_message(msg, &addr)
            .map_err(|err| format!("Signing failed: {err}"))?;
        Ok(BASE64_STD.encode(sig))
    }

    /// Verifies a Base64-encoded compact ECDSA message signature against `addr_str`.
    ///
    /// # Errors
    /// Returns an error if the address or Base64 signature is malformed.
    pub fn verify_message(&self, addr_str: &str, msg: &str, sig_b64: &str) -> Result<bool, String> {
        let addr = decode_address(addr_str.trim(), &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let sig_bytes = BASE64_STD
            .decode(sig_b64.trim())
            .map_err(|_| "Signature must be valid Base64".to_string())?;
        purse_verify_message(msg, &addr, &sig_bytes, &self.params)
            .map_err(|err| format!("Verification error: {err}"))
    }

    /// Runs a live atomic compacted backup of `wallet.redb` via `purse-store`
    /// and verifies its BLAKE-256 digest and `purse-udb` consistency checks.
    ///
    /// # Errors
    /// Returns an error if the snapshot or verification fails.
    pub fn run_verified_backup(&mut self) -> Result<String, String> {
        let backups_dir = self.entry.dir_path.join("backups");
        let scratch_dir = self.entry.dir_path.join(".verify-scratch");
        fs::create_dir_all(&scratch_dir)
            .map_err(|err| format!("Failed to create verify scratch dir: {err}"))?;

        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let now_secs = now_nanos / 1_000_000_000;
        let filename = format!("koban-backup-{now_secs}.redb");
        let info = BackupInfo {
            network: self.entry.network.dir_name(),
            version: concat!("dcr-koban-", env!("CARGO_PKG_VERSION")),
            time: now_nanos,
        };

        let backup = self
            .wallet
            .store()
            .backup(&backups_dir, &filename, &info)
            .map_err(|err| format!("Backup failed: {err}"))?;

        let verify_res = verify_udb_backup(
            &backup.path,
            &scratch_dir,
            Some(self.entry.network.dir_name()),
        );
        let _ = fs::remove_dir_all(&scratch_dir);
        verify_res.map_err(|err| format!("Backup verification failed: {err}"))?;

        self.last_backup_label = format!("Verified {filename} · BLAKE-256 OK");
        Ok(format!(
            "Created and verified {} (BLAKE-256 + UDB checks passed)",
            filename
        ))
    }

    /// Reads a fresh, consistent [`WalletSnapshot`] directly from `wallet.redb`
    /// and live SPV sync telemetry.
    #[must_use]
    pub fn snapshot(&self) -> WalletSnapshot {
        let balances_vec = self.wallet.account_balances(1).unwrap_or_default();
        let mut spendable = 0i64;
        let mut staked = 0i64;
        let mut immature = 0i64;
        let mut mixed = 0i64;
        let mut unmixed = 0i64;

        let accounts_res = self.wallet.accounts().ok();
        let mut acct_names: std::collections::HashMap<u32, String> =
            std::collections::HashMap::new();
        if let Some(ref ar) = accounts_res {
            for a in &ar.accounts {
                acct_names.insert(
                    a.properties.account_number,
                    String::from_utf8_lossy(&a.properties.account_name).into_owned(),
                );
            }
        }

        for b in &balances_vec {
            spendable = spendable.saturating_add(b.spendable.0);
            staked = staked.saturating_add(b.locked_by_tickets.0);
            immature = immature
                .saturating_add(b.immature_coinbase_rewards.0)
                .saturating_add(b.immature_stake_generation.0)
                .saturating_add(b.unconfirmed.0);
            let name = acct_names
                .get(&b.account)
                .map(String::as_str)
                .unwrap_or("default");
            if name.eq_ignore_ascii_case("mixed") {
                mixed = mixed.saturating_add(b.total.0);
            } else {
                unmixed = unmixed.saturating_add(b.total.0);
            }
        }

        let accounts: Vec<AccountSummary> = accounts_res
            .map(|ar| {
                ar.accounts
                    .into_iter()
                    .map(|a| {
                        let acct_num = a.properties.account_number;
                        let bal = balances_vec
                            .iter()
                            .find(|b| b.account == acct_num)
                            .copied()
                            .unwrap_or_default();
                        let acct_name =
                            String::from_utf8_lossy(&a.properties.account_name).into_owned();
                        let role = if acct_name.eq_ignore_ascii_case("mixed") {
                            AccountRole::Mixed
                        } else if acct_name.eq_ignore_ascii_case("unmixed") {
                            AccountRole::Unmixed
                        } else {
                            AccountRole::Standard
                        };
                        let (xpub_full, xpub_preview) = match self.wallet.account_xpub(acct_num) {
                            Ok(k) => {
                                let full = (*k.string()).clone();
                                let prev = truncate_middle(&full, 14, 6);
                                (full, prev)
                            }
                            Err(_) => (
                                String::new(),
                                format!(
                                    "Ext #{} · Int #{}",
                                    a.properties.last_returned_external_index,
                                    a.properties.last_returned_internal_index
                                ),
                            ),
                        };
                        AccountSummary {
                            index: acct_num,
                            name: acct_name,
                            role,
                            total: Atoms(bal.total.0),
                            spendable: Atoms(bal.spendable.0),
                            xpub_preview,
                            xpub_full,
                            hidden: false,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let receive_acct = self.default_receive_account();
        let receive_address = self
            .wallet
            .current_address(receive_acct)
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "Syncing address...".to_string());

        let (_, tip_height) = self.wallet.main_chain_tip();
        let transactions = self.read_recent_transactions(tip_height, &acct_names);

        let sync = self
            .sync_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let block_height = sync
            .block_height
            .max(u32::try_from(tip_height.max(0)).unwrap_or(0));

        let (epoch_number, next_epoch_in) = current_mix_epoch(self.wallet.mixpool().epoch_secs());
        let mix_live = self
            .mix_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let locked = self.wallet.locked();

        WalletSnapshot {
            wallet_name: format!("{} ({})", self.entry.name, self.entry.network.display_name()),
            locked,
            hide_balances: self.hide_balances,
            theme: self.theme,
            usd_cents_per_dcr: 1500,
            balances: BalanceSummary {
                spendable: Atoms(spendable),
                staked: Atoms(staked),
                mixing_immature: Atoms(immature),
                mixed: Atoms(mixed),
                unmixed: Atoms(unmixed),
            },
            receive_address,
            mix: MixStatus {
                enabled: self.auto_mix_enabled,
                paused: !self.auto_mix_enabled || self.mix_paused || locked,
                epoch_number,
                stage: mix_live.stage,
                active_peers: sync.peer_count,
                next_epoch_in: if self.auto_mix_enabled && !self.mix_paused && !locked {
                    format!("{next_epoch_in} · {}", mix_live.status_note)
                } else {
                    next_epoch_in
                },
                mixed_account: "mixed".to_string(),
                unmixed_account: "unmixed".to_string(),
                mix_change: true,
            },
            staking: StakingConfig {
                auto_staking_enabled: false,
                liquid_reserve: Atoms::from_dcr_cents(500, 0),
                current_ticket_price: Atoms::ZERO,
                next_window_in: "Syncing".to_string(),
                total_rewards: Atoms::ZERO,
                est_apy: "—".to_string(),
                active_vsp_host: "Auto-VSP".to_string(),
                active_vsp_fee: "—".to_string(),
                active_vsp_uptime: "—".to_string(),
                auto_vsp: true,
            },
            network: NetworkPrivacyConfig {
                sync_mode: SyncBackendMode::Spv,
                tor_mode: self.tor_mode,
                block_explorer: self.block_explorer,
                arti_bootstrap_pct: 100,
                socks5_addr: self.socks5_addr.clone(),
                tor_isolation: true,
                strict_privacy: self.strict_privacy,
                network_name: self.entry.network.display_name().to_string(),
                peer_count: sync.peer_count,
                block_height,
                sync_pct: if sync.synced { 100 } else { 0 },
                sync_stage: sync.stage,
                watch_only: self.wallet.watching_only(),
            },
            transactions,
            tickets: Vec::new(),
            proposals: Vec::new(),
            agendas: Vec::new(),
            tspends: Vec::new(),
            accounts,
            last_backup_label: self.last_backup_label.clone(),
        }
    }

    fn default_receive_account(&self) -> u32 {
        if let Ok(ar) = self.wallet.accounts()
            && let Some(unmixed) = ar
                .accounts
                .iter()
                .find(|a| a.properties.account_name.eq_ignore_ascii_case(b"unmixed"))
        {
            return unmixed.properties.account_number;
        }
        0
    }

    fn default_spend_account(&self) -> (u32, String) {
        if let Ok(ar) = self.wallet.accounts()
            && let Some(mixed) = ar
                .accounts
                .iter()
                .find(|a| a.properties.account_name.eq_ignore_ascii_case(b"mixed"))
        {
            return (mixed.properties.account_number, "mixed".to_string());
        }
        (0, "default".to_string())
    }

    fn default_change_account(&self, spend_acct: u32) -> u32 {
        if let Ok(ar) = self.wallet.accounts()
            && let Some(unmixed) = ar
                .accounts
                .iter()
                .find(|a| a.properties.account_name.eq_ignore_ascii_case(b"unmixed"))
        {
            return unmixed.properties.account_number;
        }
        spend_acct
    }

    fn read_recent_transactions(
        &self,
        tip_height: i32,
        acct_names: &std::collections::HashMap<u32, String>,
    ) -> Vec<TxRecord> {
        let mut out = Vec::new();
        let _ = self.wallet.get_transactions(None, None, |block| {
            let block_height = block.header.as_ref().map(|h| h.height);
            let confirmations = block_height.map_or(0, |h| {
                let h_i32 = i32::try_from(h).unwrap_or(0);
                if tip_height >= h_i32 {
                    u32::try_from(tip_height - h_i32 + 1).unwrap_or(1)
                } else {
                    0
                }
            });

            for tx in block.transactions {
                let total_in: i64 = tx.my_inputs.iter().map(|i| i.previous_amount.0).sum();
                let total_out: i64 = tx.my_outputs.iter().map(|o| o.amount.0).sum();
                let net = total_out.saturating_sub(total_in);
                let coinjoin_info = if tx.tx_type == TransactionType::Regular {
                    MsgTx::from_bytes(&tx.transaction)
                        .ok()
                        .map(|(parsed, _)| possible_coinjoin(&parsed))
                        .filter(|(is_cj, _, _)| *is_cj)
                } else {
                    None
                };

                let (kind, display_amount, counterparty) = if let Some((_, mix_amt, mix_cnt)) =
                    coinjoin_info
                {
                    let my_mixed: i64 = tx
                        .my_outputs
                        .iter()
                        .filter(|o| o.amount.0 == mix_amt)
                        .map(|o| o.amount.0)
                        .sum();
                    let vol = if my_mixed > 0 { my_mixed } else { mix_amt };
                    (
                        TxKind::CoinJoinMix,
                        Atoms(vol),
                        format!("{mix_cnt} mixed outputs"),
                    )
                } else {
                    let kind = match tx.tx_type {
                        TransactionType::TicketPurchase => TxKind::TicketPurchase,
                        TransactionType::Vote => TxKind::TicketVote,
                        TransactionType::Revocation => TxKind::SelfTransfer,
                        TransactionType::Regular | TransactionType::Coinbase => {
                            if total_in == 0 {
                                TxKind::Received
                            } else if net < 0 {
                                TxKind::Sent
                            } else {
                                TxKind::SelfTransfer
                            }
                        }
                    };
                    let cp = block_height
                        .map_or_else(|| "Mempool".to_string(), |h| format!("Block #{h}"));
                    (kind, Atoms(net), cp)
                };
                let acct_idx = tx
                    .my_outputs
                    .first()
                    .map(|o| o.account)
                    .or_else(|| tx.my_inputs.first().map(|i| i.previous_account))
                    .unwrap_or(0);
                let account = acct_names
                    .get(&acct_idx)
                    .cloned()
                    .unwrap_or_else(|| "default".to_string());
                let txid = tx.hash.to_string();
                let short_txid = truncate_middle(&txid, 6, 4);
                out.push(TxRecord {
                    txid,
                    short_txid,
                    kind,
                    amount: display_amount,
                    fee: Atoms(tx.fee.0),
                    timestamp: format_unix_approx(tx.timestamp),
                    account,
                    confirmations,
                    block_height,
                    counterparty,
                });
            }
            Ok(out.len() >= 100)
        });
        out.reverse();
        out
    }
}

impl Drop for PurseSession {
    fn drop(&mut self) {
        self.stop_mix_workers();
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        if let Some(handle) = self.sync_thread.take() {
            let _ = handle.join();
        }
        self.wallet.stop_vsp_clients();
        let _ = self.loader.unload_wallet();
    }
}

fn default_wallet_config() -> PurseWalletConfig {
    PurseWalletConfig {
        gap_limit: 20,
        account_gap_limit: 10,
        relay_fee: Amount(10_000),
        allow_high_fees: false,
        watch_last: 20,
        disable_coin_type_upgrades: false,
        voting_enabled: false,
        mixing_enabled: true,
        manual_tickets: false,
        vsp_max_fee: Amount(5_000_000),
        mix_split_limit: 10,
    }
}

fn current_mix_epoch(epoch_secs: i64) -> (u64, String) {
    let dur = u64::try_from(epoch_secs.max(60)).unwrap_or(600);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let epoch = now / dur;
    let rem = dur - (now % dur);
    let mins = rem / 60;
    let secs = rem % 60;
    (epoch, format!("{mins:02}:{secs:02}"))
}

fn run_mix_driver(
    ctx: Ctx,
    wallet: Arc<Wallet>,
    unmixed_acct: u32,
    mixed_acct: u32,
    mix_state: Arc<Mutex<LiveMixState>>,
    sync_state: Arc<Mutex<LiveSyncState>>,
    notify: Option<Sender<()>>,
) {
    let ping = || {
        if let Some(ref tx) = notify {
            let _ = tx.try_send(());
        }
    };

    while !ctx.is_done() {
        let synced = sync_state.lock().map(|g| g.synced).unwrap_or(false);
        if wallet.locked() || !synced {
            if let Ok(mut g) = mix_state.lock() {
                g.stage = MixEpochStage::Queue;
                g.status_note = if wallet.locked() {
                    "Locked — unlock to mix".to_string()
                } else {
                    "Waiting for SPV sync".to_string()
                };
            }
            ping();
            if sleep_cancelable(&ctx, Duration::from_secs(3)) {
                return;
            }
            continue;
        }

        let unmixed_spendable = wallet
            .account_balance(unmixed_acct, 1)
            .map(|b| b.spendable.0)
            .unwrap_or(0);

        if unmixed_spendable <= 0 {
            if let Ok(mut g) = mix_state.lock() {
                g.stage = MixEpochStage::Queue;
                g.status_note = "Watching unmixed account".to_string();
            }
            ping();
            if sleep_cancelable(&ctx, Duration::from_secs(5)) {
                return;
            }
            continue;
        }

        if let Ok(mut g) = mix_state.lock() {
            g.stage = MixEpochStage::MixRound;
            g.status_note = "Mixing eligible outputs".to_string();
        }
        ping();

        match wallet.mix_account(&ctx, unmixed_acct, mixed_acct, INTERNAL_BRANCH) {
            Ok(()) => {
                if let Ok(mut g) = mix_state.lock() {
                    g.stage = MixEpochStage::Broadcast;
                    g.rounds_completed = g.rounds_completed.saturating_add(1);
                    g.status_note = "Mix round broadcast".to_string();
                }
                ping();
            }
            Err(_) if ctx.is_done() => return,
            Err(_) => {
                if let Ok(mut g) = mix_state.lock() {
                    g.stage = MixEpochStage::Pairings;
                    g.status_note = "Awaiting peers in next epoch".to_string();
                }
                ping();
            }
        }

        if sleep_cancelable(&ctx, Duration::from_secs(10)) {
            return;
        }
    }
}

fn sleep_cancelable(ctx: &Ctx, dur: Duration) -> bool {
    let step = Duration::from_millis(150);
    let mut elapsed = Duration::ZERO;
    while elapsed < dur {
        if ctx.is_done() {
            return true;
        }
        thread::sleep(step);
        elapsed += step;
    }
    ctx.is_done()
}

fn spawn_spv_thread(
    ctx: Ctx,
    wallet_dir: PathBuf,
    wallet: Arc<Wallet>,
    sync_state: Arc<Mutex<LiveSyncState>>,
    on_update: Option<Sender<()>>,
) -> Option<JoinHandle<()>> {
    let logs = Arc::clone(purse_logging::global());
    let peer_log = logs.logger("PEER");
    let sync_log = logs.logger("SYNC");
    let amgr_log = logs.logger("AMGR");
    let addr_book = Arc::new(AddrBook::new(&wallet_dir, Some(amgr_log)));

    let opts = SpvLoopOptions {
        dial: None,
        disable_relay_tx: false,
        persistent_peers: Vec::new(),
        peer_log: Some(peer_log),
        sync_log: Some(sync_log),
        restart_delay: DEFAULT_SPV_RESTART_DELAY,
    };

    thread::Builder::new()
        .name("koban-spv-sync".to_string())
        .spawn(move || {
            let mixing_hook: Arc<dyn SpvMixingHook> =
                Arc::new(WalletSpvMixingHook::new(Arc::clone(&wallet)));
            spv_sync_loop(&ctx, wallet, addr_book, opts, move |syncer: Option<Arc<Syncer>>| {
                let Some(syncer) = syncer else {
                    return;
                };
                syncer.set_mixing_hook(Some(Arc::clone(&mixing_hook)));
                syncer.set_notifications(Some(build_spv_notifications(
                    Arc::clone(&sync_state),
                    on_update.clone(),
                )));
            });
        })
        .ok()
}

fn build_spv_notifications(
    state: Arc<Mutex<LiveSyncState>>,
    notify: Option<Sender<()>>,
) -> Notifications {
    let ping = move || {
        if let Some(ref tx) = notify {
            let _ = tx.try_send(());
        }
    };

    let s_synced = Arc::clone(&state);
    let p_synced = ping.clone();
    let synced = Arc::new(move |is_synced: bool| {
        if let Ok(mut g) = s_synced.lock() {
            g.synced = is_synced;
            g.stage = if is_synced {
                "Synced".to_string()
            } else {
                "Syncing...".to_string()
            };
        }
        p_synced();
    });

    let s_pc = Arc::clone(&state);
    let p_pc = ping.clone();
    let peer_connected = Arc::new(move |count: i32, _addr: &str| {
        if let Ok(mut g) = s_pc.lock() {
            g.peer_count = u32::try_from(count.max(0)).unwrap_or(0);
        }
        p_pc();
    });

    let s_pd = Arc::clone(&state);
    let p_pd = ping.clone();
    let peer_disconnected = Arc::new(move |count: i32, _addr: &str| {
        if let Ok(mut g) = s_pd.lock() {
            g.peer_count = u32::try_from(count.max(0)).unwrap_or(0);
        }
        p_pd();
    });

    let s_hdr = Arc::clone(&state);
    let p_hdr = ping.clone();
    let fetch_headers_progress = Arc::new(move |height: i32, _time: i64| {
        if let Ok(mut g) = s_hdr.lock() {
            g.block_height = u32::try_from(height.max(0)).unwrap_or(0);
            g.stage = format!("Headers #{height}");
        }
        p_hdr();
    });

    let s_cf = Arc::clone(&state);
    let p_cf = ping.clone();
    let fetch_missing_cfilters_progress = Arc::new(move |_start: i32, end: i32| {
        if let Ok(mut g) = s_cf.lock() {
            g.stage = format!("Filters #{end}");
        }
        p_cf();
    });

    let s_disc = Arc::clone(&state);
    let p_disc = ping.clone();
    let discover_addresses_started = Arc::new(move || {
        if let Ok(mut g) = s_disc.lock() {
            g.stage = "Discovering accounts...".to_string();
        }
        p_disc();
    });

    let s_rescan = Arc::clone(&state);
    let p_rescan = ping.clone();
    let rescan_progress = Arc::new(move |height: i32| {
        if let Ok(mut g) = s_rescan.lock() {
            g.block_height = u32::try_from(height.max(0)).unwrap_or(0);
            g.stage = format!("Rescan #{height}");
        }
        p_rescan();
    });

    let s_tip = Arc::clone(&state);
    let p_tip = ping.clone();
    let tip_changed = Arc::new(
        move |hdr: &dcroxide_wire::BlockHeader, _reorg: i32, _txs: &[dcroxide_wire::MsgTx]| {
            if let Ok(mut g) = s_tip.lock() {
                g.block_height = hdr.height;
                if g.synced {
                    g.stage = format!("Synced · #{}", hdr.height);
                }
            }
            p_tip();
        },
    );

    let p_mempool = ping;
    let mempool_txs = Arc::new(move |_txs: &[dcroxide_wire::MsgTx]| {
        p_mempool();
    });

    Notifications {
        synced: Some(synced),
        peer_connected: Some(peer_connected),
        peer_disconnected: Some(peer_disconnected),
        fetch_missing_cfilters_progress: Some(fetch_missing_cfilters_progress),
        fetch_headers_progress: Some(fetch_headers_progress),
        discover_addresses_started: Some(discover_addresses_started),
        rescan_progress: Some(rescan_progress),
        tip_changed: Some(tip_changed),
        mempool_txs: Some(mempool_txs),
        ..Notifications::default()
    }
}

fn truncate_middle(s: &str, head: usize, tail: usize) -> String {
    if s.len() <= head + tail + 3 {
        return s.to_string();
    }
    format!("{}...{}", &s[..head], &s[s.len() - tail..])
}

fn format_unix_approx(unix_secs: i64) -> String {
    if unix_secs <= 0 {
        return "Unconfirmed".to_string();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(unix_secs);
    let delta = now.saturating_sub(unix_secs);
    if delta < 60 {
        "Just now".to_string()
    } else if delta < 3600 {
        format!("{}m ago", delta / 60)
    } else if delta < 86_400 {
        format!("{}h ago", delta / 3600)
    } else {
        format!("{}d ago", delta / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallets::GeneratedSeed;

    #[test]
    fn create_unlock_derive_backup_and_reopen_real_purse_wallet() {
        let dir = std::env::temp_dir().join(format!(
            "koban-m1-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();

        let mut session = PurseSession::create_new(
            &registry,
            "Test Simnet",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"test-passphrase-123",
            false,
            None,
        )
        .unwrap();

        let snap = session.snapshot();
        assert_eq!(snap.balances.total(), Atoms::ZERO);
        assert!(snap.locked);
        assert!(!snap.accounts.is_empty());

        session.unlock("test-passphrase-123").unwrap();
        assert!(!session.snapshot().locked);

        let addr1 = session.next_receive_address().unwrap();
        let addr2 = session.next_receive_address().unwrap();
        assert_ne!(addr1, addr2);
        assert!(session.validate_address(&addr1).unwrap().contains("belongs to this wallet"));

        // Real Base64 message sign & verify roundtrip (valid + tampered)
        let sig = session.sign_message(&addr1, "Decred Koban M2").unwrap();
        assert!(session.verify_message(&addr1, "Decred Koban M2", &sig).unwrap());
        assert!(!session.verify_message(&addr1, "Tampered message", &sig).unwrap());

        // Real BIP0044 account creation, xpub export, and rename
        let xpub0 = session.account_xpub(0).unwrap();
        assert!(!xpub0.is_empty());
        session.create_account("Savings").unwrap();
        session.rename_account(1, "Vault").unwrap();
        assert!(session.snapshot().accounts.iter().any(|a| a.name == "Vault"));

        // Real private passphrase change + re-unlock
        session
            .change_private_passphrase("test-passphrase-123", "new-strong-pass-456")
            .unwrap();
        session.lock();
        assert!(session.unlock("test-passphrase-123").is_err());
        session.unlock("new-strong-pass-456").unwrap();

        // Real CSV export
        let csv_path = session.export_history_csv().unwrap();
        assert!(csv_path.is_file());

        // One-click StakeShuffle Auto-Privacy provisioning, routing, and persistence
        let priv_msg = session.toggle_auto_mix().unwrap();
        assert!(priv_msg.contains("mixed"));
        assert!(priv_msg.contains("unmixed"));
        let snap_priv = session.snapshot();
        assert!(snap_priv.mix.enabled);
        assert!(snap_priv.accounts.iter().any(|a| a.name == "mixed"));
        assert!(snap_priv.accounts.iter().any(|a| a.name == "unmixed"));
        session.lock();
        assert!(session.snapshot().mix.paused);
        session.unlock("new-strong-pass-456").unwrap();
        assert!(!session.snapshot().mix.paused);

        let backup_msg = session.run_verified_backup().unwrap();
        assert!(backup_msg.contains("BLAKE-256"));

        let entry = session.entry().clone();
        drop(session);

        // Reopen existing wallet.redb from registry (auto_mix preference persisted)
        let listed = registry.list_wallets();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "Test Simnet");
        assert!(listed[0].auto_mix);

        let reopened = PurseSession::open_existing(entry, false, None).unwrap();
        assert!(!reopened.snapshot().accounts.is_empty());
        drop(reopened);

        let _ = fs::remove_dir_all(&dir);
    }
}
