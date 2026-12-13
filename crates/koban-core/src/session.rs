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
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::Sender;
use dcroxide_chaincfg::Params;
use dcroxide_txscript::stdaddr::decode_address;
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
use purse_udb::txstore::verify_backup as verify_udb_backup;
use purse_wallet::{Config as PurseWalletConfig, GapPolicy, TransactionType, Wallet};
use zeroize::Zeroizing;

use crate::types::{
    AccountRole, AccountSummary, Atoms, BalanceSummary, MixEpochStage, MixStatus,
    NetworkPrivacyConfig, StakingConfig, SyncBackendMode, ThemeMode, TorMode, TxKind, TxRecord,
    WalletSnapshot,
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

/// Active in-process `dcr-purse` wallet session with live SPV sync.
pub struct PurseSession {
    entry: WalletEntry,
    params: Params,
    loader: Arc<Loader>,
    wallet: Arc<Wallet>,
    sync_state: Arc<Mutex<LiveSyncState>>,
    cancel: Option<Cancel>,
    sync_thread: Option<JoinHandle<()>>,
    theme: ThemeMode,
    hide_balances: bool,
    strict_privacy: bool,
    tor_mode: TorMode,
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

        WalletRegistry::write_wallet_meta(&dir_path, name, false)?;
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: false,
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

        WalletRegistry::write_wallet_meta(&dir_path, name, false)?;
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: false,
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

        WalletRegistry::write_wallet_meta(&dir_path, name, true)?;
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: true,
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
                on_update,
            )
        } else {
            None
        };

        Self {
            entry,
            params,
            loader,
            wallet,
            sync_state,
            cancel: Some(cancel),
            sync_thread,
            theme: ThemeMode::ObsidianGold,
            hide_balances: false,
            strict_privacy: false,
            tor_mode: TorMode::Direct,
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

    /// Unlocks the wallet in memory using `passphrase` (wiped after use).
    ///
    /// # Errors
    /// Returns an error if the passphrase is incorrect or wallet is watch-only.
    pub fn unlock(&self, passphrase: &str) -> Result<&'static str, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets have no private keys to unlock".to_string());
        }
        let secret = Zeroizing::new(passphrase.as_bytes().to_vec());
        self.wallet
            .unlock(&secret, None)
            .map_err(|_| "Incorrect private passphrase".to_string())?;
        Ok("Wallet unlocked")
    }

    /// Locks the wallet immediately, wiping decrypted keys from memory.
    pub fn lock(&self) -> &'static str {
        self.wallet.lock();
        "Wallet locked"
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

    /// Signs a plain-text message using a wallet-owned address.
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
        let hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        Ok(format!("Signature ({} bytes): {}...", sig.len(), &hex[..24.min(hex.len())]))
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
                        AccountSummary {
                            index: acct_num,
                            name: acct_name,
                            role,
                            total: Atoms(bal.total.0),
                            spendable: Atoms(bal.spendable.0),
                            xpub_preview: format!(
                                "Ext #{} · Int #{}",
                                a.properties.last_returned_external_index,
                                a.properties.last_returned_internal_index
                            ),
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

        WalletSnapshot {
            wallet_name: format!("{} ({})", self.entry.name, self.entry.network.display_name()),
            locked: self.wallet.locked(),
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
                enabled: false,
                paused: true,
                epoch_number: 0,
                stage: MixEpochStage::Queue,
                active_peers: sync.peer_count,
                next_epoch_in: "Ready in M3".to_string(),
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
                    amount: Atoms(net),
                    fee: Atoms(tx.fee.0),
                    timestamp: format_unix_approx(tx.timestamp),
                    account,
                    confirmations,
                    block_height,
                    counterparty: block_height
                        .map_or_else(|| "Mempool".to_string(), |h| format!("Block #{h}")),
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
        mixing_enabled: false,
        manual_tickets: false,
        vsp_max_fee: Amount(5_000_000),
        mix_split_limit: 10,
    }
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

        let backup_msg = session.run_verified_backup().unwrap();
        assert!(backup_msg.contains("BLAKE-256"));

        let entry = session.entry().clone();
        drop(session);

        // Reopen existing wallet.redb from registry
        let listed = registry.list_wallets();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "Test Simnet");

        let reopened = PurseSession::open_existing(entry, false, None).unwrap();
        assert!(!reopened.snapshot().accounts.is_empty());
        drop(reopened);

        let _ = fs::remove_dir_all(&dir);
    }
}
