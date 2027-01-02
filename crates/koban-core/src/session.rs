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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use crossbeam_channel::Sender;
use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_txscript::stdaddr::{
    Address, decode_address, hash160, new_address_pub_key_hash_ecdsa_secp256k1_v0,
};
use dcroxide_txscript::stdscript::{extract_addrs, extract_addrs_v0, extract_pub_key_hash_v0};
use dcroxide_txscript::{Engine as ScriptEngine, SIG_HASH_ALL, ScriptFlags};
use dcroxide_wire::{CurrencyNet, MsgTx, TxIn, TxOut, var_int_serialize_size};
use koban_hw::keystone::{
    DEFAULT_QR_FRAGMENT_BYTES, KeystoneSignMessagePackage, KeystoneSignTxPackage,
    build_keystone_sign_message_package, build_keystone_sign_tx_package, build_sstx_ticket_outputs,
    parse_keystone_accounts_input, parse_keystone_signed_message, parse_keystone_signed_tx,
};
use koban_hw::passport::{
    PassportBalancePackage, PassportSignMessagePackage, PassportSignTxPackage,
    account_fingerprint_from_xpub, build_passport_balance_package,
    build_passport_sign_message_package, build_passport_sign_tx_package,
    parse_passport_account_input, parse_passport_signed_message, parse_passport_signed_tx,
};
use koban_hw::{
    DerivationPath, HardwareSignTxRequest, HardwareSignedTx, HardwareSigner, HardwareTxInput,
    HardwareTxOutput, PrevTxData, try_build_p2pkh_script_sig,
};
use koban_node::{ManagedNodeConfig, ManagedNodeSupervisor};
use koban_services::dcrtime::{
    DcrtimeAnchorState, DcrtimeClient, DcrtimeDigestReport, default_server_host,
    default_server_url, is_zero_sha256_hex, normalize_sha256_hex, parse_and_verify_proof_json,
    resolve_target_digest, short_hex_id, try_read_proof_json_input,
};
use koban_services::politeia::{
    PoliteiaCastVote, PoliteiaClient, PoliteiaProposal, PoliteiaVoteStatus, fetch_proposals,
    politeia_api_url, validate_vote_bits,
};
use koban_services::rates::fetch_dcr_usd_cents;
use koban_services::{
    VspListing, fetch_vsp_info, fetch_vsp_registry, rank_vsp_candidates,
    resolve_vsp_listing_pubkey, select_best_vsp,
};
use koban_tor::ArtiBridge;
use purse_config::INSECURE_PUB_PASSPHRASE;
use purse_config::socks::{SocksProxy, build_dial_fn};
use purse_ctx::{Cancel, Ctx};
use purse_dcrutil::Amount;
use purse_errors::{AnyError as PurseAnyError, Kind as PurseErrorKind};
use purse_loader::Loader;
use purse_p2p::AddrBook;
use purse_rpcsync::{
    Callbacks as RpcCallbacks, DEFAULT_RECONNECT_DELAY as DEFAULT_RPC_RECONNECT_DELAY,
    MixingHook as RpcMixingHook, RpcOptions, Syncer as RpcSyncer, WalletMixingHook, rpc_sync_loop,
};
use purse_spv::{
    DEFAULT_SPV_RESTART_DELAY, Notifications, SpvLoopOptions, SpvMixingHook, Syncer,
    WalletSpvMixingHook, spv_sync_loop,
};
use purse_store::{BackupInfo, BirthState, Hash32};
use purse_ticketbuyer::{Config as TicketBuyerConfig, TB, WindowState};
use purse_txauthor::{AuthoredTx, ChangeSource, InputDetail, InputSource};
use purse_udb::addrmgr::{EXTERNAL_BRANCH, IMPORTED_ADDR_ACCOUNT, INTERNAL_BRANCH};
use purse_udb::txstore::verify_backup as verify_udb_backup;
use purse_udb::vsp::{
    VSP_FEE_PROCESS_CONFIRMED, VSP_FEE_PROCESS_ERRORED, VSP_FEE_PROCESS_PAID,
    VSP_FEE_PROCESS_STARTED, get_vsp_host, get_vsp_ticket, get_vsp_tickets_by_fee_status,
};
use purse_wallet::{
    AccountsResult, Balances, BlockIdentifier, CONSOLIDATION_MIN_CONF, Config as PurseWalletConfig,
    GapPolicy, Input as PurseInput, MAINNET_CONSOLIDATION_MAX_TX_SIZE, NetworkBackend,
    OutputSelectionAlgorithm, PrevScripts, ProcessRandom, PurchaseTicketsRequest, RescanProgress,
    TicketStatus as PurseTicketStatus, TransactionType, VspClient, VspClientConfig, VspErrorCode,
    VspPolicy, Wallet, outpoint_key, possible_coinjoin, smallest_mix_change,
    verify_message as purse_verify_message,
};
use purse_wsrpc::DialFn;
use zeroize::Zeroizing;

use crate::metadata::WalletMetadataStore;
use crate::settings::{AppSettings, atomic_write_private, ensure_private_dir};

use crate::types::{
    AccountRole, AccountSummary, AddressHistorySummary, Atoms, BalanceSummary, BlockExplorer,
    ConsensusAgenda, ContactEntry, FiatCurrency, GovernanceProposal, MAX_MANUAL_TICKET_COUNT,
    MAX_MIXED_MANUAL_TICKET_COUNT, MixEpochStage, MixStatus, NetworkPrivacyConfig,
    OpReturnInputMode, ProposalStatus, RecipientValidation, SendPreview, StakingConfig,
    StakingRewardSeries, StakingStatistics, StakingStatisticsInput, SyncBackendMode, ThemeMode,
    TicketPurchasePreview, TicketRecord, TicketStatus, TimestampRecord, TimestampStatus, TorMode,
    TreasurySpend, TxKind, TxRecord, UtxoConsolidationMode, UtxoRecord, VoteChoice, VspFeeRecord,
    VspOption, WalletSnapshot, build_op_return_script, decode_printable_op_return_utf8,
    encode_hex_lower, extract_op_return_payload, format_external_address_validation,
    format_own_address_validation, format_staking_income_csv, format_timestamps_csv,
    format_timestamps_json, format_transactions_csv_with_notes, format_with_commas,
    is_payment_uri_syntax, parse_decred_uri, resolve_op_return_payload_with_mode,
    resolve_send_amount, validate_payment_uri_extras,
};
use crate::wallets::{
    BIRTHDAY_HEIGHT_SAFETY_BLOCKS, NEW_WALLET_SAFETY_SECS, NetworkKind, WalletBirthday,
    WalletEntry, WalletRegistry, decode_restore_seed_input, parse_birthday_input,
};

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

/// Read-only static `ChangeSource` for fee previews, 1-output sweeps
/// (`OutputSelectionAlgorithm::All`), and hardware change scripts without
/// advancing internal address cursors during previews.
struct StaticScriptChangeSource {
    script: Vec<u8>,
    version: u16,
}

impl StaticScriptChangeSource {
    fn new(script: Vec<u8>, version: u16) -> Self {
        Self { script, version }
    }

    fn p2pkh_placeholder() -> Self {
        let mut script = Vec::with_capacity(25);
        script.extend_from_slice(&[0x76, 0xa9, 0x14]);
        script.extend_from_slice(&[0u8; 20]);
        script.extend_from_slice(&[0x88, 0xac]);
        Self { script, version: 0 }
    }
}

impl ChangeSource for StaticScriptChangeSource {
    fn script(&mut self) -> Result<(Vec<u8>, u16), PurseAnyError> {
        Ok((self.script.clone(), self.version))
    }

    fn script_size(&self) -> i64 {
        self.script.len() as i64
    }
}

static PERSISTENT_LOG_PATH: OnceLock<PathBuf> = OnceLock::new();
static PERSISTENT_LOG_INIT_LOCK: Mutex<()> = Mutex::new(());

/// Returns the rotating log file path under `data_dir` (`<data_dir>/logs/dcr-koban.log`).
#[must_use]
pub fn log_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("logs").join("dcr-koban.log")
}

/// Initializes process-wide rotating gzipped wallet logging at
/// `<data_dir>/logs/dcr-koban.log` (10 MiB rotation, `0700` directory
/// permissions on Unix). Subsequent calls are idempotent and return the active
/// log file path.
///
/// # Errors
/// Returns an error if the rotating log directory or file is a symlink or
/// cannot be created/opened.
pub fn init_persistent_logging(data_dir: &Path) -> Result<PathBuf, String> {
    if let Some(existing) = PERSISTENT_LOG_PATH.get() {
        return Ok(existing.clone());
    }
    let _guard = PERSISTENT_LOG_INIT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = PERSISTENT_LOG_PATH.get() {
        return Ok(existing.clone());
    }
    let logs_dir = data_dir.join("logs");
    ensure_private_dir(&logs_dir)?;
    let path = log_file_path(data_dir);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "Refusing to open symlinked log file {}",
            path.display()
        ));
    }
    purse_logging::global()
        .init_log_rotator(&path, 10 * 1024)
        .map_err(|err| {
            format!(
                "Failed to initialize log rotator ({}): {err}",
                path.display()
            )
        })?;
    let _ = PERSISTENT_LOG_PATH.set(path.clone());
    Ok(path)
}

/// Cooperative cancellation handle for a background staking or VSP task.
pub struct StakingTaskCancel(Cancel);

impl StakingTaskCancel {
    /// Signals the associated background task to abort promptly.
    pub fn cancel(self) {
        self.0.cancel();
    }
}

/// Result of a background VSP directory or custom-endpoint fetch ready to apply
/// to a [`PurseSession`].
#[derive(Debug, Clone)]
pub struct VspSyncOutcome {
    /// Sorted public VSP listings (empty when a custom or single directory VSP was queried).
    pub listings: Vec<VspListing>,
    /// Selected active VSP listing (always resolved with a non-empty Ed25519 `pub_key`).
    pub chosen: VspListing,
    /// Whether this fetch targeted an explicit user-entered custom VSP URL.
    pub is_custom: bool,
    /// Whether this fetch resolved a user-clicked directory VSP that should be pinned.
    pub pin_selected: bool,
}

/// Owned, `Send`-safe VSP discovery request prepared from a [`PurseSession`]
/// so VSP registry / `/api/v3/vspinfo` network I/O can execute off the GUI thread.
pub struct PreparedVspSync {
    network: String,
    auto_vsp: bool,
    preferred_vsp_url: Option<String>,
    custom_url: Option<String>,
    selected_listing: Option<VspListing>,
    fetch_directory: bool,
    dial: Option<DialFn>,
}

impl PreparedVspSync {
    /// Fetches public Decred VSP listings or a specific custom/selected VSP endpoint,
    /// resolving the chosen VSP's authoritative Ed25519 `pub_key` via `/api/v3/vspinfo`
    /// when the public registry omits it.
    ///
    /// # Errors
    /// Returns an error if the VSP directory and pinned endpoint are unreachable
    /// or no healthy open VSP is available.
    pub fn execute(self) -> Result<VspSyncOutcome, String> {
        if let Some(custom_url) = self.custom_url {
            let chosen = fetch_vsp_info(&custom_url, self.dial.as_ref())?;
            return Ok(VspSyncOutcome {
                listings: Vec::new(),
                chosen,
                is_custom: true,
                pin_selected: false,
            });
        }

        if let Some(selected) = self.selected_listing {
            let chosen = resolve_vsp_listing_pubkey(&selected, self.dial.as_ref())?;
            return Ok(VspSyncOutcome {
                listings: Vec::new(),
                chosen,
                is_custom: false,
                pin_selected: true,
            });
        }

        // For non-directory task syncs (ticket purchase / fee retry) with an
        // explicitly pinned VSP, query the pinned endpoint directly without
        // hitting public api.decred.org unnecessarily.
        if !self.fetch_directory
            && !self.auto_vsp
            && let Some(ref pinned) = self.preferred_vsp_url
        {
            let chosen = fetch_vsp_info(pinned, self.dial.as_ref()).map_err(|err| {
                format!(
                    "Pinned VSP {pinned} is unreachable or invalid ({err}) — check network/Tor settings or switch to Auto-VSP"
                )
            })?;
            return Ok(VspSyncOutcome {
                listings: vec![chosen.clone()],
                chosen,
                is_custom: false,
                pin_selected: false,
            });
        }

        let mut listings = match fetch_vsp_registry(&self.network, self.dial.as_ref()) {
            Ok(mut list) => {
                PurseSession::sort_vsp_listings(&mut list);
                list
            }
            Err(reg_err) => {
                if !self.auto_vsp
                    && let Some(ref pinned) = self.preferred_vsp_url
                    && let Ok(custom) = fetch_vsp_info(pinned, self.dial.as_ref())
                {
                    return Ok(VspSyncOutcome {
                        listings: vec![custom.clone()],
                        chosen: custom,
                        is_custom: false,
                        pin_selected: false,
                    });
                }
                return Err(reg_err);
            }
        };

        let chosen = if !self.auto_vsp
            && let Some(ref pinned) = self.preferred_vsp_url
        {
            let pinned_clean = pinned
                .trim()
                .trim_end_matches('/')
                .trim_start_matches("https://")
                .trim_start_matches("http://");
            if let Some(pos) = listings.iter().position(|v| {
                v.url.eq_ignore_ascii_case(pinned.trim_end_matches('/'))
                    || v.host.eq_ignore_ascii_case(pinned_clean)
            }) {
                let resolved = resolve_vsp_listing_pubkey(&listings[pos], self.dial.as_ref())
                    .map_err(|err| {
                        format!(
                            "Pinned VSP {pinned} is unreachable or invalid ({err}) — check network/Tor settings or switch to Auto-VSP"
                        )
                    })?;
                listings[pos] = resolved.clone();
                resolved
            } else if let Ok(custom) = fetch_vsp_info(pinned, self.dial.as_ref()) {
                listings.push(custom.clone());
                custom
            } else {
                return Err(format!(
                    "Pinned VSP {pinned} is unreachable or invalid — check network/Tor settings or switch to Auto-VSP"
                ));
            }
        } else {
            let candidates: Vec<VspListing> = rank_vsp_candidates(&listings)
                .into_iter()
                .take(6)
                .cloned()
                .collect();
            if candidates.is_empty() {
                return Err("No healthy open VSPs found in registry".to_string());
            }
            let mut resolved_choice = None;
            let mut last_err = None;
            for cand in candidates {
                match resolve_vsp_listing_pubkey(&cand, self.dial.as_ref()) {
                    Ok(resolved) => {
                        if let Some(slot) = listings
                            .iter_mut()
                            .find(|v| v.host.eq_ignore_ascii_case(&resolved.host))
                        {
                            *slot = resolved.clone();
                        }
                        resolved_choice = Some(resolved);
                        break;
                    }
                    Err(err) => {
                        last_err = Some(format!("{}: {err}", cand.host));
                    }
                }
            }
            match resolved_choice {
                Some(v) => v,
                None => {
                    return Err(format!(
                        "Loaded {} VSPs from directory, but none responded to /api/v3/vspinfo ({})",
                        listings.len(),
                        last_err.unwrap_or_else(|| "unreachable".to_string())
                    ));
                }
            }
        };

        Ok(VspSyncOutcome {
            listings,
            chosen,
            is_custom: false,
            pin_selected: false,
        })
    }
}

/// Owned, `Send`-safe background ticket fee status sync handle for an active VSP.
pub struct PreparedVspTicketSync {
    wallet: Arc<Wallet>,
    client: Arc<VspClient>,
    on_update: Option<Sender<()>>,
    ctx: Ctx,
}

impl PreparedVspTicketSync {
    /// Queries managed ticket statuses and processes any unprocessed tickets
    /// against the active VSP off the GUI thread.
    pub fn execute(self) -> usize {
        let mut synced_tickets = 0usize;
        if let Ok(managed) = self.wallet.processed_tickets() {
            synced_tickets += managed.len();
            if !managed.is_empty() {
                let _ = self.client.process_managed_tickets(&self.ctx, managed);
            }
        }
        if !self.wallet.locked()
            && let Ok(unprocessed) = self.wallet.unprocessed_tickets()
        {
            synced_tickets += unprocessed.len();
            if !unprocessed.is_empty() {
                self.client
                    .process_unprocessed_tickets(&self.ctx, unprocessed);
            }
        }
        if let Some(ref tx) = self.on_update {
            let _ = tx.try_send(());
        }
        synced_tickets
    }
}

/// Default maximum VSP fee accepted by Koban (0.20 DCR, matching `dcrwallet`
/// and `purse_config::DEFAULT_VSP_MAX_FEE`).
const VSP_MAX_FEE_ATOMS: i64 = 20_000_000;

/// Worst-case serialized size of a 1-input, 3-output `SStx` ticket transaction
/// (`purse_wallet::needed_per_ticket` / `wallet/createtx.go:1219-1242`).
const TICKET_TX_EST_SIZE: i64 = 298;

/// Conservative minimum UTXO value required to fund a single VSP fee output
/// plus 1-in/1-out relay fee (6,030-atom dust floor + 2,170-atom mining fee).
const MIN_VSP_FEE_UTXO_ATOMS: i64 = 8_200;

/// Estimates a realistic minimum VSP fee UTXO floor in atoms from ticket price
/// and VSP fee percentage (when known), falling back to [`MIN_VSP_FEE_UTXO_ATOMS`].
fn estimated_vsp_fee_utxo_atoms(
    ticket_price: i64,
    vsp_fee_percent: Option<f64>,
    relay_fee: Amount,
) -> i64 {
    let fee_tx_relay = fee_for_serialize_size(relay_fee, 250);
    let pct_fee = match vsp_fee_percent {
        Some(pct) if pct.is_finite() && pct > 0.0 => {
            // Decred VSP fees are computed on the voting reward (~6% of ticket
            // subsidy, typically ~0.01-0.05 DCR), capped by VSP_MAX_FEE_ATOMS.
            // Use a conservative floor of max(dust, 0.0005 * pct% * ticket_price) + relay.
            let est = ((ticket_price.max(0) as f64) * (pct / 100.0) * 0.006).ceil() as i64;
            est.clamp(0, VSP_MAX_FEE_ATOMS)
        }
        _ => 0,
    };
    MIN_VSP_FEE_UTXO_ATOMS.max(pct_fee.saturating_add(fee_tx_relay))
}

/// RAII guard that stops an unregistered owned [`VspClient`] on error/early-drop
/// unless explicitly handed off via [`Self::take`].
struct OwnedVspGuard(Option<Arc<VspClient>>);

impl OwnedVspGuard {
    fn take(&mut self) -> Option<Arc<VspClient>> {
        self.0.take()
    }
}

impl Drop for OwnedVspGuard {
    fn drop(&mut self) {
        if let Some(client) = self.0.take() {
            client.stop();
        }
    }
}

/// Returns a [`VspClient`] for `(url, pub_key)` whose [`VspPolicy`] matches
/// `(fee_acct, change_acct, VSP_MAX_FEE_ATOMS)`.
///
/// `Wallet::vsp` snapshots `wallet.dialer()` at first creation and caches the
/// client forever by canonical URL. When privacy accounts or the Tor/SOCKS5
/// dialer epoch have changed (`allow_wallet_cache == false`), this helper
/// constructs an unregistered client via `Wallet::new_vsp_client` so both the
/// active dialer and account policy are strictly honored. Returns
/// `(client, is_unregistered_owned)`.
fn build_vsp_client_for_policy(
    wallet: &Arc<Wallet>,
    url: &str,
    pub_key: &str,
    fee_acct: u32,
    change_acct: u32,
    allow_wallet_cache: bool,
) -> Result<(Arc<VspClient>, bool), String> {
    let policy = VspPolicy {
        max_fee: Amount(VSP_MAX_FEE_ATOMS),
        change_acct,
        fee_acct,
    };
    let make_cfg = || VspClientConfig {
        url: url.to_string(),
        pub_key: pub_key.to_string(),
        policy,
    };
    if !allow_wallet_cache {
        let fresh = wallet
            .new_vsp_client(make_cfg())
            .map_err(|err| format!("Failed to create VSP client for {url}: {err}"))?;
        return Ok((fresh, true));
    }
    if let Ok(existing) = wallet.lookup_vsp(url) {
        if existing.policy() == policy {
            return Ok((existing, false));
        }
        let fresh = wallet
            .new_vsp_client(make_cfg())
            .map_err(|err| format!("Failed to update VSP client policy for {url}: {err}"))?;
        return Ok((fresh, true));
    }
    let client = wallet
        .vsp(make_cfg())
        .map_err(|err| format!("Failed to register VSP {url}: {err}"))?;
    if client.policy() == policy {
        Ok((client, false))
    } else {
        let fresh = wallet
            .new_vsp_client(make_cfg())
            .map_err(|err| format!("Failed to configure VSP client for {url}: {err}"))?;
        Ok((fresh, true))
    }
}

fn normalized_vsp_cache_key(
    url: &str,
    fee_acct: u32,
    change_acct: u32,
    dialer_epoch: u64,
) -> (String, u32, u32, u64) {
    (
        url.trim().trim_end_matches('/').to_ascii_lowercase(),
        fee_acct,
        change_acct,
        dialer_epoch,
    )
}

fn ticket_split_needed_atoms(ticket_price: i64, relay_fee: Amount) -> i64 {
    let ticket_fee = fee_for_serialize_size(relay_fee, TICKET_TX_EST_SIZE);
    ticket_price.saturating_add(ticket_fee)
}

fn split_tx_fee_atoms(num_inputs: usize, num_outputs: usize, relay_fee: Amount) -> i64 {
    let ins = i64::try_from(num_inputs).unwrap_or(i64::MAX);
    let outs = i64::try_from(num_outputs).unwrap_or(i64::MAX);
    let size = 12i64
        .saturating_add(2 * var_int_serialize_size(num_inputs as u64) as i64)
        .saturating_add(var_int_serialize_size(num_outputs as u64) as i64)
        .saturating_add(ins.saturating_mul(166))
        .saturating_add(outs.saturating_mul(36));
    fee_for_serialize_size(relay_fee, size)
}

/// Computes the maximum number of tickets (in `0..=max_limit`) fundable from
/// `utxo_values` when each ticket requires a separate confirmed VSP fee UTXO
/// without creating an unmixed split inside the mixed account (Spec 13 §5.8).
fn max_mixed_vsp_affordable_tickets(
    utxo_values: &[i64],
    needed_per_ticket: i64,
    min_vsp_fee_utxo: i64,
    relay_fee: Amount,
    max_limit: u32,
) -> u32 {
    if needed_per_ticket <= 0 || utxo_values.len() < 2 || max_limit == 0 {
        return 0;
    }
    let mut sorted = utxo_values.to_vec();
    sorted.sort_unstable();
    let max_k = max_limit.min(u32::try_from(sorted.len().saturating_sub(1)).unwrap_or(max_limit));

    let total_sum: i64 = sorted.iter().copied().fold(0i64, i64::saturating_add);
    let marginal_in_fee = fee_for_serialize_size(relay_fee, 166);
    let mut used = vec![false; sorted.len()];
    let mut used_count = 0usize;
    let mut used_sum = 0i64;
    let mut combo_indices: Vec<usize> = Vec::new();
    let mut best_k = 0u32;

    for k in 1..=max_k {
        let single_cand = sorted
            .iter()
            .enumerate()
            .find(|&(i, &v)| !used[i] && v >= min_vsp_fee_utxo)
            .map(|(i, &v)| (i, v));

        combo_indices.clear();
        let mut combo_sum = 0i64;
        let mut combo_ok = false;
        for (i, &v) in sorted.iter().enumerate().rev() {
            if used[i] || v >= min_vsp_fee_utxo || v <= marginal_in_fee {
                continue;
            }
            if used_count
                .saturating_add(combo_indices.len())
                .saturating_add(1)
                >= sorted.len()
            {
                break;
            }
            combo_indices.push(i);
            combo_sum = combo_sum.saturating_add(v);
            let extra_in_fee = if combo_indices.len() > 1 {
                fee_for_serialize_size(
                    relay_fee,
                    i64::try_from(combo_indices.len().saturating_sub(1))
                        .unwrap_or(0)
                        .saturating_mul(166),
                )
            } else {
                0
            };
            if combo_sum >= min_vsp_fee_utxo.saturating_add(extra_in_fee) {
                combo_ok = true;
                break;
            }
        }

        match (single_cand, combo_ok) {
            (Some((pos, single_val)), true) if single_val <= combo_sum => {
                if used_count.saturating_add(1) >= sorted.len() {
                    break;
                }
                used[pos] = true;
                used_count = used_count.saturating_add(1);
                used_sum = used_sum.saturating_add(single_val);
            }
            (_, true) => {
                for &idx in &combo_indices {
                    used[idx] = true;
                    used_count = used_count.saturating_add(1);
                    used_sum = used_sum.saturating_add(sorted[idx]);
                }
            }
            (Some((pos, single_val)), false) => {
                if used_count.saturating_add(1) >= sorted.len() {
                    break;
                }
                used[pos] = true;
                used_count = used_count.saturating_add(1);
                used_sum = used_sum.saturating_add(single_val);
            }
            (None, false) => break,
        }

        let rem_count = sorted.len().saturating_sub(used_count);
        if rem_count == 0 {
            break;
        }
        let rem_sum = total_sum.saturating_sub(used_sum);
        let split_fee = split_tx_fee_atoms(rem_count, k as usize, relay_fee);
        let total_needed = needed_per_ticket
            .saturating_mul(i64::from(k))
            .saturating_add(split_fee);
        if rem_sum >= total_needed {
            best_k = k;
        }
    }
    best_k
}

/// Computes the maximum number of tickets (in `0..=max_limit`) fundable from
/// `utxo_values` when mixing+VSP UTXO separation is not required (non-mixed
/// purchases may split a single UTXO for VSP fees; Simnet solo has no VSP fee).
fn max_general_affordable_tickets(
    utxo_values: &[i64],
    needed_per_ticket: i64,
    requires_vsp: bool,
    min_vsp_fee_utxo: i64,
    relay_fee: Amount,
    max_limit: u32,
) -> u32 {
    if needed_per_ticket <= 0 || utxo_values.is_empty() || max_limit == 0 {
        return 0;
    }
    let total: i64 = utxo_values.iter().copied().fold(0i64, i64::saturating_add);
    let upper = u32::try_from(total.max(0) / needed_per_ticket)
        .unwrap_or(max_limit)
        .min(max_limit);
    let per_vsp = if requires_vsp { min_vsp_fee_utxo } else { 0 };
    for k in (1..=upper).rev() {
        let split_fee = split_tx_fee_atoms(utxo_values.len(), k as usize, relay_fee);
        let total_needed = needed_per_ticket
            .saturating_add(per_vsp)
            .saturating_mul(i64::from(k))
            .saturating_add(split_fee);
        if total >= total_needed {
            return k;
        }
    }
    0
}

fn unlocked_eligible_inputs_for_wallet(
    wallet: &Wallet,
    account: u32,
    min_conf: i32,
) -> Result<Vec<PurseInput>, String> {
    let held = wallet.hold_outpoints();
    let res = wallet.store().view(|rtx| {
        let mut r = rtx;
        let (_, tip) = wallet.tx_store().main_chain_tip(&mut r)?;
        wallet.find_eligible_outputs(&mut r, &held, account, min_conf, tip)
    });
    drop(held);
    res.map_err(|err| format!("Failed to read eligible UTXOs: {err}"))
}

fn is_cannot_broadcast_vsp_error(code: Option<VspErrorCode>, msg: &str) -> bool {
    code == Some(VspErrorCode::CANNOT_BROADCAST_TICKET)
        || msg
            .to_ascii_lowercase()
            .contains("ticket transaction could not be broadcast")
}

/// Computes a bounded stake-difficulty window expiry height for manual ticket
/// purchases (matching `purse_ticketbuyer::WindowState`, and using the upcoming
/// window boundary at the `W - 2` edge instead of `0` so rejected unmined
/// tickets never linger indefinitely).
fn manual_ticket_expiry(tip_height: i32, window_size: i32) -> i32 {
    if tip_height <= 0 {
        return 0;
    }
    let w = window_size.max(1);
    let mut st = WindowState::default();
    let step = st.advance(tip_height, w);
    if step.expiry > tip_height {
        step.expiry
    } else {
        step.next_interval_start.max(tip_height.saturating_add(2))
    }
}

/// Summarizes live StakeShuffle++ pair-request outpoint locks currently active
/// on `wallet`: `(locked_count, max_expiry_height, remaining_blocks)`.
fn active_mix_pr_lock_summary(wallet: &Wallet) -> Option<(usize, u32, Option<u32>)> {
    let locks = wallet.mix_pr_locked_outpoints();
    if locks.is_empty() {
        return None;
    }
    let max_expiry = locks.iter().map(|(_, exp)| *exp).max().unwrap_or(0);
    let (_, tip) = wallet.main_chain_tip();
    let blocks_left = u32::try_from(tip.max(0))
        .ok()
        .map(|tip_u| max_expiry.saturating_sub(tip_u));
    Some((locks.len(), max_expiry, blocks_left))
}

fn format_mix_pr_expiry_phrase(max_expiry: u32, blocks_left: Option<u32>) -> String {
    let block_str = format_with_commas(u64::from(max_expiry));
    match blocks_left {
        Some(0) => format!("block #{block_str} (expiring next block)"),
        Some(1) => format!("block #{block_str} (1 block remaining)"),
        Some(n) => format!("block #{block_str} ({n} blocks remaining)"),
        None => format!("block #{block_str}"),
    }
}

/// Outcome of a completed background staking ticket purchase.
#[derive(Debug, Clone)]
pub struct TicketPurchaseOutcome {
    /// User-facing status summary message.
    pub message: String,
    /// VSP resolved right before purchasing, if none was active yet.
    pub resolved_vsp: Option<VspSyncOutcome>,
    /// Number of tickets purchased.
    pub bought: usize,
    /// Number of purchased tickets reported by the VSP as not broadcastable to the network.
    pub rejected: usize,
    /// Rejected unmined ticket hashes and their VSP error text for session tracking.
    rejected_tickets: Vec<(Hash, String)>,
    /// Any unregistered policy-refreshed VSP client created off-thread whose
    /// background confirmation timers must be stopped on session teardown.
    owned_vsp_client: Option<(String, u32, u32, u64, Arc<VspClient>)>,
}

/// Owned, `Send`-safe manual staking ticket purchase prepared from a
/// [`PurseSession`] so StakeShuffle++ mixing, trickle waits, and VSP fee I/O
/// run off the GUI thread with user cancellation support.
pub struct PreparedTicketPurchase {
    wallet: Arc<Wallet>,
    count: u32,
    source_account: u32,
    source_account_name: String,
    change_account: u32,
    mixing: bool,
    vsp_client: Option<Arc<VspClient>>,
    vsp_fee_percent: Option<f64>,
    dialer_epoch: u64,
    requires_vsp: bool,
    vsp_sync: Option<PreparedVspSync>,
    ctx: Ctx,
    on_update: Option<Sender<()>>,
}

impl PreparedTicketPurchase {
    /// Runs the prepared ticket purchase (connecting a VSP first when required,
    /// waiting on StakeShuffle++ mixing when enabled, publishing tickets, and
    /// paying VSP fees).
    ///
    /// # Errors
    /// Returns an error if canceled, no VSP can be connected on non-Simnet,
    /// wallet sync/balance preconditions fail, or `Wallet::purchase_tickets` fails.
    pub fn execute(
        mut self,
        mut on_stage: impl FnMut(&str),
    ) -> Result<TicketPurchaseOutcome, String> {
        if self.ctx.err().is_some() {
            return Err("Ticket purchase canceled".to_string());
        }
        if self.mixing && self.count > MAX_MIXED_MANUAL_TICKET_COUNT {
            return Err(format!(
                "Maximum {MAX_MIXED_MANUAL_TICKET_COUNT} tickets per StakeShuffle mixed purchase"
            ));
        }

        let mut resolved_vsp = None;
        let mut owned_vsp_guard = OwnedVspGuard(None);
        let mut owned_vsp_url = String::new();
        if self.vsp_client.is_none() && self.requires_vsp {
            let Some(vsp_sync) = self.vsp_sync.take() else {
                return Err(
                    "Connect a VSP before purchasing tickets (voting is handled by a VSP)"
                        .to_string(),
                );
            };
            on_stage("Connecting to VSP before purchasing...");
            let outcome = vsp_sync
                .execute()
                .map_err(|err| format!("Cannot purchase tickets without a VSP — {err}"))?;
            if self.ctx.err().is_some() {
                return Err("Ticket purchase canceled".to_string());
            }
            if !outcome.chosen.accepting_tickets {
                return Err(format!(
                    "Selected VSP {} is currently closed to new tickets — choose another VSP",
                    outcome.chosen.host
                ));
            }
            let (client, is_owned) = build_vsp_client_for_policy(
                &self.wallet,
                &outcome.chosen.url,
                &outcome.chosen.pub_key,
                self.source_account,
                self.change_account,
                self.dialer_epoch == 0,
            )?;
            if is_owned {
                owned_vsp_url = outcome.chosen.url.clone();
                owned_vsp_guard.0 = Some(Arc::clone(&client));
            }
            self.vsp_fee_percent = Some(outcome.chosen.fee_percent);
            self.vsp_client = Some(client);
            resolved_vsp = Some(outcome);
        }

        if self.requires_vsp && self.vsp_client.is_none() {
            return Err(
                "Connect a VSP before purchasing tickets (voting is handled by a VSP)".to_string(),
            );
        }

        let backend = self.wallet.network_backend().map_err(|_| {
            "Wallet must be synced to the network before purchasing tickets".to_string()
        })?;

        // Pre-verify mixed + VSP UTXO feasibility before entering `purchase_tickets`
        // so single-UTXO or insufficient-fee-UTXO mixed accounts fail closed cleanly
        // instead of triggering an unmixed 0-conf UTXO split.
        if self.mixing && self.requires_vsp {
            let sdiff = self.wallet.next_stake_difficulty().map_err(|err| {
                format!("Failed to read ticket price for mixed VSP safety check: {err}")
            })?;
            if sdiff.0 <= 0 {
                return Err(
                    "Current ticket price is unavailable — wait for sync to finish".to_string(),
                );
            }
            let inputs = unlocked_eligible_inputs_for_wallet(&self.wallet, self.source_account, 1)?;
            let values: Vec<i64> = inputs.iter().map(|i| i.prev_out.value).collect();
            let relay_fee = self.wallet.relay_fee();
            let needed = ticket_split_needed_atoms(sdiff.0, relay_fee);
            let min_fee_utxo =
                estimated_vsp_fee_utxo_atoms(sdiff.0, self.vsp_fee_percent, relay_fee);
            let max_ok = max_mixed_vsp_affordable_tickets(
                &values,
                needed,
                min_fee_utxo,
                relay_fee,
                MAX_MIXED_MANUAL_TICKET_COUNT,
            );
            if max_ok == 0 {
                let total_unlocked: i64 = values.iter().copied().fold(0i64, i64::saturating_add);
                if total_unlocked >= needed {
                    return Err(format!(
                        "Mixed ticket purchase with a VSP requires separate confirmed UTXOs in \"{}\" for the ticket split and VSP fee ({} UTXO(s) available totaling {} DCR). Mix an additional small output into \"{}\" first.",
                        self.source_account_name,
                        values.len(),
                        Atoms(total_unlocked).format_short(),
                        self.source_account_name,
                    ));
                }
            } else if self.count > max_ok {
                return Err(format!(
                    "Only {max_ok} mixed ticket(s) can be funded with separate VSP fee UTXOs in \"{}\" right now ({} requested).",
                    self.source_account_name, self.count,
                ));
            }
        }

        let epoch_mins = (self.wallet.mixpool().epoch_secs() / 60).max(1);
        let stage_msg = if self.mixing {
            if self.count == 1 {
                format!("Waiting for StakeShuffle++ {epoch_mins}m mix epoch to buy 1 ticket...")
            } else {
                format!(
                    "Waiting for StakeShuffle++ {epoch_mins}m mix epoch to buy {} tickets...",
                    self.count
                )
            }
        } else if self.count == 1 {
            "Authoring & broadcasting ticket purchase...".to_string()
        } else {
            format!(
                "Authoring & broadcasting {} ticket purchases...",
                self.count
            )
        };
        on_stage(&stage_msg);

        let (_, tip) = self.wallet.main_chain_tip();
        let expiry = manual_ticket_expiry(
            tip,
            self.wallet.chain_params().stake_diff_window_size as i32,
        );
        let mut req = PurchaseTicketsRequest {
            count: i64::from(self.count),
            source_account: self.source_account,
            voting_account: self.source_account,
            change_account: self.change_account,
            min_conf: 1,
            expiry,
            dont_sign_tx: false,
            mixing: self.mixing,
            mixed_account: self.source_account,
            mixed_account_branch: INTERNAL_BRANCH,
            mixed_split_account: self.source_account,
            vsp_client: self.vsp_client.clone(),
            extra_split_output: None,
        };
        let resp = self
            .wallet
            .purchase_tickets(&self.ctx, &*backend, &mut req)
            .map_err(|err| {
                if self.ctx.err().is_some() {
                    "Ticket purchase canceled".to_string()
                } else {
                    let raw = err.to_string();
                    let lower = raw.to_ascii_lowercase();
                    if lower.contains("mixing client is not running") {
                        "StakeShuffle mixing client is still starting — wait for chain sync to complete and try again".to_string()
                    } else if self.mixing && lower.contains("ticket price changed") {
                        format!(
                            "Ticket price changed while waiting for StakeShuffle++ mix ({raw}) — review the updated price and try again"
                        )
                    } else if self.mixing && lower.contains("excluded") {
                        format!(
                            "StakeShuffle++ temporarily excluded these inputs after repeated session timeouts ({raw}) — try again later or mix additional outputs first"
                        )
                    } else if self.mixing && lower.contains("double spends outpoints") {
                        "A previously canceled StakeShuffle++ mix request is still active on the network for these UTXOs — wait 1 block and try again".to_string()
                    } else if self.mixing && lower.contains("expired") {
                        format!(
                            "StakeShuffle++ mix request expired before enough peers paired at this ticket price ({raw})"
                        )
                    } else if lower.contains("insufficient balance")
                        && let Some((_, max_exp, blocks_left)) =
                            active_mix_pr_lock_summary(&self.wallet)
                    {
                        let expiry_phrase = format_mix_pr_expiry_phrase(max_exp, blocks_left);
                        format!(
                            "Funds in \"{}\" are reserved by a live StakeShuffle++ pair request until {expiry_phrase} — wait for it to expire or turn mixing back on to reuse those coins",
                            self.source_account_name
                        )
                    } else if self.mixing && self.requires_vsp && lower.contains("insufficient balance") {
                        format!(
                            "Insufficient mixed UTXOs in \"{}\" to fund both the ticket split and a separate VSP fee UTXO ({raw})",
                            self.source_account_name
                        )
                    } else {
                        format!("Ticket purchase failed: {raw}")
                    }
                }
            })?;

        if let Some(ref tx) = self.on_update {
            let _ = tx.try_send(());
        }

        let bought = resp.ticket_hashes.len();
        if bought == 0 {
            return Err("No tickets were purchased".to_string());
        }
        let mut rejected_tickets: Vec<(Hash, String)> = Vec::new();
        for &h in &resp.ticket_hashes {
            let vsp_err = self
                .vsp_client
                .as_ref()
                .and_then(|c| c.ticket_error(h))
                .or_else(|| self.wallet.vsp_ticket_error(h));
            if let Some((code, msg)) = vsp_err
                && is_cannot_broadcast_vsp_error(code, &msg)
            {
                rejected_tickets.push((h, msg));
            }
        }
        let rejected = rejected_tickets.len();
        let hash_preview = resp
            .ticket_hashes
            .first()
            .map(|h| truncate_middle(&h.to_string(), 8, 6))
            .unwrap_or_else(|| "pending".to_string());
        let requested = self.count as usize;
        let message = if rejected == bought {
            let reason = rejected_tickets
                .first()
                .map(|(_, m)| m.as_str())
                .unwrap_or("ticket transaction could not be broadcast");
            if bought == 1 {
                format!(
                    "Ticket {hash_preview} was not accepted by the network (VSP reported: {reason}) — click Release in My Tickets to free its coins"
                )
            } else {
                format!(
                    "{bought} ticket(s) were not accepted by the network (VSP reported: {reason}) — click Release in My Tickets to free their coins"
                )
            }
        } else if rejected > 0 {
            let accepted = bought.saturating_sub(rejected);
            format!(
                "Purchased {accepted} ticket(s), but {rejected} ticket(s) were not accepted by the network — click Release in My Tickets to free rejected coins"
            )
        } else if bought == 1 && requested == 1 {
            format!("Purchased ticket {hash_preview}")
        } else if bought < requested {
            format!(
                "Purchased {bought} of {requested} requested tickets (limited by available UTXOs; first: {hash_preview})"
            )
        } else {
            format!("Purchased {bought} tickets (first: {hash_preview})")
        };
        Ok(TicketPurchaseOutcome {
            message,
            resolved_vsp,
            bought,
            rejected,
            rejected_tickets,
            owned_vsp_client: owned_vsp_guard.take().map(|c| {
                (
                    owned_vsp_url,
                    self.source_account,
                    self.change_account,
                    self.dialer_epoch,
                    c,
                )
            }),
        })
    }
}

/// Owned, `Send`-safe ticket VSP registration / fee retry request prepared from
/// a [`PurseSession`] so VSP HTTP calls run off the GUI thread.
pub struct PreparedTicketFeeRetry {
    wallet: Arc<Wallet>,
    ticket_hash: Hash,
    short_hash: String,
    existing_host: Option<String>,
    existing_pub_key: Option<Vec<u8>>,
    existing_fee_status: Option<u32>,
    vsp_client: Option<Arc<VspClient>>,
    fee_acct: u32,
    change_acct: u32,
    dialer_epoch: u64,
    vsp_sync: Option<PreparedVspSync>,
    ctx: Ctx,
    on_update: Option<Sender<()>>,
}

impl PreparedTicketFeeRetry {
    /// Registers an unregistered ticket with a VSP or retries an unpaid/errored
    /// VSP fee payment off the GUI thread.
    ///
    /// # Errors
    /// Returns an error if canceled, no VSP is reachable, or fee payment fails.
    pub fn execute(
        mut self,
        mut on_stage: impl FnMut(&str),
    ) -> Result<(String, Option<VspSyncOutcome>), String> {
        if self.ctx.err().is_some() {
            return Err("VSP registration canceled".to_string());
        }

        let mut resolved_vsp = None;
        let mut client = None;
        let mut owned_guard = OwnedVspGuard(None);
        let allow_wallet_cache = self.dialer_epoch == 0;

        // If the ticket already has a VSP record, prefer that VSP's client when
        // checking/confirming a paid fee or retrying an errored payment — while
        // ensuring fee_acct / change_acct and active dialer match current policy.
        let desired_policy = VspPolicy {
            max_fee: Amount(VSP_MAX_FEE_ATOMS),
            change_acct: self.change_acct,
            fee_acct: self.fee_acct,
        };
        if let Some(ref host) = self.existing_host
            && !host.is_empty()
        {
            if let Some(ref active) = self.vsp_client
                && active
                    .url()
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case(host.trim_end_matches('/'))
                && active.policy() == desired_policy
            {
                client = Some(Arc::clone(active));
            } else if allow_wallet_cache
                && let Ok(existing) = self.wallet.lookup_vsp(host)
                && existing.policy() == desired_policy
            {
                client = Some(existing);
            } else if let Some(pub_key_b64) = self
                .existing_pub_key
                .as_deref()
                .filter(|pk| !pk.is_empty())
                .map(|pk| BASE64_STD.encode(pk))
                .or_else(|| {
                    self.wallet
                        .lookup_vsp(host)
                        .ok()
                        .map(|e| BASE64_STD.encode(e.pub_key()))
                })
                && (self.existing_fee_status == Some(1) || self.wallet.lookup_vsp(host).is_ok())
            {
                // Propagate rebuild errors instead of silently falling back to a
                // mismatched VspPolicy or stale dialer.
                let (fresh, is_owned) = build_vsp_client_for_policy(
                    &self.wallet,
                    host,
                    &pub_key_b64,
                    self.fee_acct,
                    self.change_acct,
                    allow_wallet_cache,
                )?;
                if is_owned {
                    owned_guard.0 = Some(Arc::clone(&fresh));
                }
                client = Some(fresh);
            }
        }

        if client.is_none() {
            if let Some(active) = self.vsp_client.take() {
                client = Some(active);
            } else if let Some(vsp_sync) = self.vsp_sync.take() {
                on_stage("Connecting to VSP...");
                let outcome = vsp_sync
                    .execute()
                    .map_err(|err| format!("Cannot register ticket without a VSP — {err}"))?;
                if self.ctx.err().is_some() {
                    return Err("VSP registration canceled".to_string());
                }
                if !outcome.chosen.accepting_tickets {
                    return Err(format!(
                        "Selected VSP {} is currently closed to new tickets — choose another VSP",
                        outcome.chosen.host
                    ));
                }
                let (c, is_owned) = build_vsp_client_for_policy(
                    &self.wallet,
                    &outcome.chosen.url,
                    &outcome.chosen.pub_key,
                    self.fee_acct,
                    self.change_acct,
                    allow_wallet_cache,
                )?;
                if is_owned {
                    owned_guard.0 = Some(Arc::clone(&c));
                }
                client = Some(c);
                resolved_vsp = Some(outcome);
            }
        }

        let Some(client) = client else {
            return Err("Connect a VSP before registering or retrying a ticket fee".to_string());
        };

        let host_label = client
            .url()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        on_stage(&format!(
            "Registering ticket {} with {host_label}...",
            self.short_hash
        ));

        let vt = self
            .wallet
            .new_vsp_ticket(self.ticket_hash)
            .map_err(|err| format!("Unable to load ticket {}: {err}", self.short_hash))?;
        if vt.spent() || vt.expired() {
            return Err(format!(
                "Ticket {} is already spent or expired and cannot be registered with a VSP",
                self.short_hash
            ));
        }

        client
            .process(&self.ctx, Arc::clone(&vt), None)
            .map_err(|err| {
                if self.ctx.err().is_some() {
                    "VSP registration canceled".to_string()
                } else {
                    let err_str = err.to_string();
                    let recorded = client
                        .ticket_error(self.ticket_hash)
                        .or_else(|| self.wallet.vsp_ticket_error(self.ticket_hash));
                    let rejected = recorded
                        .as_ref()
                        .is_some_and(|(code, msg)| is_cannot_broadcast_vsp_error(*code, msg))
                        || is_cannot_broadcast_vsp_error(None, &err_str);
                    if rejected {
                        format!(
                            "Ticket {} was not accepted by the network (VSP reported: ticket transaction could not be broadcast) — click Release to free its coins",
                            self.short_hash
                        )
                    } else {
                        format!("VSP registration for {} failed: {err_str}", self.short_hash)
                    }
                }
            })?;

        if let Some(ref tx) = self.on_update {
            let _ = tx.try_send(());
        }

        match vt.vsp_ticket_info() {
            Ok(info) if info.fee_tx_status == 3 => Ok((
                format!("Ticket {} confirmed with {host_label}", self.short_hash),
                resolved_vsp,
            )),
            Ok(info) if info.fee_tx_status == 1 => Ok((
                format!(
                    "Submitted VSP fee for ticket {} to {host_label}",
                    self.short_hash
                ),
                resolved_vsp,
            )),
            Ok(_) => Err(format!(
                "VSP fee payment for {} failed at {host_label} — verify wallet is synced, unlocked, and has spendable funds for the fee",
                self.short_hash
            )),
            Err(err) => Err(format!(
                "VSP registration for {} did not complete: {err}",
                self.short_hash
            )),
        }
    }
}

/// Summary of an off-UI-thread VSP vote-choice propagation pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VspVoteChoiceSyncOutcome {
    /// Human-readable description of the vote choice that triggered the sync.
    pub label: String,
    /// Number of active VSP tickets updated cleanly.
    pub synced: usize,
    /// Number of active VSP tickets whose update failed.
    pub failed: usize,
}

/// Owned, `Send`-safe background job pushing the wallet's persisted consensus
/// agenda, treasury-spend, and treasury-key vote choices to active VSP tickets
/// without blocking the GUI thread.
pub struct PreparedVspVoteChoiceSync {
    wallet: Arc<Wallet>,
    active_vsp: Option<Arc<VspClient>>,
    dialer_epoch: u64,
    fee_acct: u32,
    change_acct: u32,
    seq: u64,
    latest_seq: Arc<AtomicU64>,
    sync_lock: Arc<Mutex<()>>,
    label: String,
    on_update: Option<Sender<()>>,
}

impl PreparedVspVoteChoiceSync {
    /// Reads the wallet's latest persisted vote policies and pushes them to
    /// every active (unspent, unexpired) VSP-managed ticket, serialized and
    /// aborting promptly if a newer vote-choice update superseded this job.
    #[must_use]
    pub fn execute(self) -> VspVoteChoiceSyncOutcome {
        let _serial_guard = self.sync_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.latest_seq.load(Ordering::Acquire) != self.seq || self.wallet.locked() {
            return VspVoteChoiceSyncOutcome {
                label: self.label,
                synced: 0,
                failed: 0,
            };
        }
        let Ok((agenda_map, _)) = self.wallet.agenda_choices(None) else {
            return VspVoteChoiceSyncOutcome {
                label: self.label,
                synced: 0,
                failed: 0,
            };
        };
        let mut tspend_map = BTreeMap::new();
        for tx in self.wallet.get_all_tspends() {
            let h = tx.tx_hash();
            let p = self.wallet.tspend_policy(&h, None);
            if p == 1 || p == 2 {
                tspend_map.insert(h.to_string(), if p == 1 { "yes" } else { "no" }.to_string());
            }
        }
        let mut treasury_map = BTreeMap::new();
        for pol in self.wallet.treasury_key_policies() {
            if pol.ticket.is_none() && (pol.policy == 1 || pol.policy == 2) {
                treasury_map.insert(
                    encode_hex_lower(&pol.pi_key),
                    if pol.policy == 1 { "yes" } else { "no" }.to_string(),
                );
            }
        }
        let Ok(tickets) = self.wallet.processed_tickets() else {
            return VspVoteChoiceSyncOutcome {
                label: self.label,
                synced: 0,
                failed: 0,
            };
        };

        let ctx = Ctx::background();
        let allow_wallet_cache = self.dialer_epoch == 0;
        let mut temp_clients: HashMap<String, Arc<VspClient>> = HashMap::new();
        let mut synced = 0usize;
        let mut failed = 0usize;
        for t in tickets {
            if self.latest_seq.load(Ordering::Acquire) != self.seq {
                break;
            }
            if t.spent() || t.expired() {
                continue;
            }
            let Ok(info) = t.vsp_ticket_info() else {
                failed = failed.saturating_add(1);
                continue;
            };
            let host = info.host.trim();
            if host.is_empty() {
                // Never route a ticket with missing VSP host to an unrelated active_vsp.
                failed = failed.saturating_add(1);
                continue;
            }
            let norm_host = host.trim_end_matches('/').to_ascii_lowercase();
            let client = if let Some(ref active) = self.active_vsp
                && active
                    .url()
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case(host.trim_end_matches('/'))
            {
                Some(Arc::clone(active))
            } else if let Some(cached) = temp_clients.get(&norm_host) {
                Some(Arc::clone(cached))
            } else if allow_wallet_cache && let Ok(existing) = self.wallet.lookup_vsp(host) {
                Some(existing)
            } else if !info.pub_key.is_empty() {
                let pk_b64 = BASE64_STD.encode(&info.pub_key);
                match build_vsp_client_for_policy(
                    &self.wallet,
                    host,
                    &pk_b64,
                    self.fee_acct,
                    self.change_acct,
                    allow_wallet_cache,
                ) {
                    Ok((c, is_owned)) => {
                        if is_owned {
                            temp_clients.insert(norm_host, Arc::clone(&c));
                        }
                        Some(c)
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            let Some(client) = client else {
                failed = failed.saturating_add(1);
                continue;
            };
            match client.set_vote_choice(&ctx, &t, &agenda_map, &tspend_map, &treasury_map) {
                Ok(()) => synced = synced.saturating_add(1),
                Err(_) => failed = failed.saturating_add(1),
            }
        }
        for (_, c) in temp_clients {
            c.stop();
        }
        if synced > 0
            && let Some(ref tx) = self.on_update
        {
            let _ = tx.try_send(());
        }
        VspVoteChoiceSyncOutcome {
            label: self.label,
            synced,
            failed,
        }
    }
}

/// Estimates annualized Decred PoS staking APY from consensus block subsidy,
/// network ticket pool size, and current ticket price.
/// Computes the live estimated annual staking yield percentage from consensus
/// parameters, tip height, ticket pool size, and current ticket price.
fn estimate_staking_apy_pct(
    params: &Params,
    network: NetworkKind,
    tip_height: i32,
    pool_size: u32,
    ticket_price: Atoms,
) -> Option<f64> {
    if pool_size == 0
        || ticket_price.0 <= 0
        || i64::from(tip_height) < params.stake_validation_height
        || params.tickets_per_block == 0
        || params.div_subsidy <= 0
        || params.subsidy_reduction_interval <= 0
        || params.target_time_per_block_secs <= 0
    {
        return None;
    }

    let height = i64::from(tip_height);
    let mut block_subsidy = params.base_subsidy;
    let intervals = height / params.subsidy_reduction_interval;
    for _ in 0..intervals {
        block_subsidy = block_subsidy.saturating_mul(params.mul_subsidy) / params.div_subsidy;
        if block_subsidy == 0 {
            break;
        }
    }
    if block_subsidy <= 0 {
        return None;
    }

    // Decred PoS vote subsidy proportion (DCP0012 = 89%, DCP0010 = 80%, original = 30%).
    let (stake_num, stake_den): (i64, i64) = match network {
        NetworkKind::Mainnet if height >= 794_368 => (89, 100),
        NetworkKind::Mainnet if height >= 657_280 => (80, 100),
        NetworkKind::Testnet3 if height >= 1_132_544 => (89, 100),
        NetworkKind::Testnet3 if height >= 962_928 => (80, 100),
        _ => (
            i64::from(params.stake_reward_proportion),
            i64::from(params.total_subsidy_proportions()).max(1),
        ),
    };
    let vote_subsidy =
        (block_subsidy.saturating_mul(stake_num) / stake_den) / i64::from(params.tickets_per_block);
    if vote_subsidy <= 0 {
        return None;
    }

    let tickets_per_block = f64::from(params.tickets_per_block);
    let avg_cycle_blocks = f64::from(params.ticket_maturity)
        + f64::from(pool_size) / tickets_per_block
        + f64::from(params.coinbase_maturity);
    if avg_cycle_blocks <= 0.0 {
        return None;
    }

    const SECS_PER_YEAR: f64 = 365.2425 * 86_400.0;
    let blocks_per_year = SECS_PER_YEAR / (params.target_time_per_block_secs as f64);
    let cycles_per_year = blocks_per_year / avg_cycle_blocks;
    let return_per_cycle = (vote_subsidy as f64) / (ticket_price.0 as f64);
    let compound_apy = ((1.0 + return_per_cycle).powf(cycles_per_year) - 1.0) * 100.0;
    if compound_apy.is_finite() && (0.0..=999.9).contains(&compound_apy) {
        Some(compound_apy)
    } else {
        let simple_apr = return_per_cycle * cycles_per_year * 100.0;
        (simple_apr.is_finite() && simple_apr > 0.0).then_some(simple_apr)
    }
}

/// Formats the live estimated annual staking yield string from consensus
/// parameters, tip height, ticket pool size, and current ticket price.
#[must_use]
pub fn estimate_staking_apy(
    params: &Params,
    network: NetworkKind,
    tip_height: i32,
    pool_size: u32,
    ticket_price: Atoms,
) -> String {
    match estimate_staking_apy_pct(params, network, tip_height, pool_size, ticket_price) {
        None => "—".to_string(),
        Some(apy) if apy > 999.9 => ">999%".to_string(),
        Some(apy) => format!("~{apy:.1}%"),
    }
}

/// Uncapped wallet-wide ticket telemetry aggregated in a single `get_tickets` pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct WalletTicketTelemetry {
    live: u32,
    immature: u32,
    voted: u32,
    missed: u32,
    expired: u32,
    revoked_other: u32,
    active_fee_paid: u32,
    active_unregistered: u32,
    total: u32,
    all_prices_sum_atoms: i128,
    all_prices_count: u32,
    voted_prices_sum_atoms: i128,
    voted_rewards_sum_atoms: i128,
    vote_durations_secs: Vec<u64>,
}

struct TicketsReadResult {
    tickets: Vec<TicketRecord>,
    vote_rewards: Vec<(i64, i64)>,
    counts: WalletTicketTelemetry,
    immature_tickets: HashSet<Hash>,
}

/// Owned, `Send`-safe Politeia proposal sync request prepared from a
/// [`PurseSession`] so network I/O can execute off the GUI thread.
pub struct PreparedPoliteiaSync {
    network: String,
    dial: Option<DialFn>,
}

impl PreparedPoliteiaSync {
    /// Fetches active, pre-vote, and recent Politeia proposals over a single
    /// HTTP/1.1 Keep-Alive TLS session.
    ///
    /// # Errors
    /// Returns an error on unsupported network, network/TLS failure, or invalid JSON.
    pub fn fetch(self) -> Result<Vec<PoliteiaProposal>, String> {
        fetch_proposals(&self.network, 12, self.dial.as_ref())
    }
}

/// Owned, `Send`-safe Politeia ticket ballot submission prepared from a
/// [`PurseSession`] so `/ticketvote/v1/details`, ticket message signing, and
/// `/ticketvote/v1/castballot` can run off the GUI thread over one Keep-Alive
/// TLS session.
pub struct PreparedPoliteiaVote {
    wallet: Arc<Wallet>,
    network: String,
    token: String,
    choice: VoteChoice,
    expected_vote_bits: Option<(u64, u64)>,
    owned_tickets: Vec<Hash>,
    dial: Option<DialFn>,
}

/// Outcome of a completed background Politeia ticket ballot submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedPoliteiaVote {
    /// Proposal censorship token that was voted on.
    pub token: String,
    /// Vote choice cast (`Yes` or `No`).
    pub choice: VoteChoice,
    /// Number of wallet-owned eligible tickets signed for this ballot.
    pub eligible_tickets: u32,
    /// User-facing status summary message.
    pub message: String,
}

impl PreparedPoliteiaVote {
    /// Fetches eligible tickets, signs all matching wallet-owned tickets, and
    /// submits the ballot over one persistent HTTP/1.1 Keep-Alive TLS session.
    ///
    /// # Errors
    /// Returns an error on network/TLS failure, invalid/mismatched vote bits,
    /// signing failure, no eligible wallet tickets, or if Politeia rejects all
    /// submitted votes.
    pub fn execute(self) -> Result<CompletedPoliteiaVote, String> {
        let mut client = PoliteiaClient::new(&self.network)?;
        let details = client.fetch_vote_details(&self.token, self.dial.as_ref())?;
        validate_vote_bits(details.yes_bit, details.no_bit)?;
        if let Some((exp_yes, exp_no)) = self.expected_vote_bits {
            validate_vote_bits(exp_yes, exp_no)?;
            if (details.yes_bit, details.no_bit) != (exp_yes, exp_no) {
                return Err(format!(
                    "Politeia /details vote bits (yes={}, no={}) do not match synced proposal summary (yes={exp_yes}, no={exp_no})",
                    details.yes_bit, details.no_bit
                ));
            }
        }

        let bit = match self.choice {
            VoteChoice::Yes => details.yes_bit,
            VoteChoice::No => details.no_bit,
            VoteChoice::Abstain => {
                return Err("Select Yes or No to cast a Politeia vote".to_string());
            }
        };
        let votebit_hex = format!("{bit:x}");

        // Index only wallet-owned tickets (typically small) instead of inserting
        // tens of thousands of network-wide eligible ticket hashes into a BTreeSet.
        let owned_hex: Vec<(Hash, String)> = self
            .owned_tickets
            .into_iter()
            .map(|th| (th, th.to_string()))
            .collect();
        let owned_lookup: HashSet<&str> = owned_hex.iter().map(|(_, s)| s.as_str()).collect();
        let mut matched_eligible: HashSet<&str> = HashSet::with_capacity(owned_lookup.len());
        for elig in &details.eligible_tickets {
            if owned_lookup.contains(elig.as_str()) {
                matched_eligible.insert(elig.as_str());
            }
        }

        let mut signed_votes = Vec::with_capacity(matched_eligible.len());
        for (th, ticket_hex) in &owned_hex {
            if !matched_eligible.contains(ticket_hex.as_str()) {
                continue;
            }
            let vsp_ticket = self
                .wallet
                .new_vsp_ticket(*th)
                .map_err(|err| format!("Failed to inspect ticket {ticket_hex}: {err}"))?;
            let msg = format!("{}{ticket_hex}{votebit_hex}", self.token);
            let sig = self
                .wallet
                .sign_message(&msg, vsp_ticket.commitment_addr())
                .map_err(|err| format!("Failed to sign Politeia ballot: {err}"))?;
            signed_votes.push(PoliteiaCastVote {
                token: self.token.clone(),
                ticket: ticket_hex.clone(),
                votebit: votebit_hex.clone(),
                signature: encode_hex_lower(&sig),
            });
        }

        if signed_votes.is_empty() {
            return Err(
                "No wallet tickets are eligible for this proposal's snapshot block".to_string(),
            );
        }

        let outcome = client.cast_ballot(&signed_votes, self.dial.as_ref())?;
        let label = match self.choice {
            VoteChoice::Yes => "Yes",
            VoteChoice::No => "No",
            VoteChoice::Abstain => "Abstain",
        };
        if outcome.accepted == 0 && outcome.already_voted == 0 {
            let reason = outcome
                .errors
                .first()
                .map(String::as_str)
                .unwrap_or("Politeia accepted 0 votes");
            return Err(format!("Politeia rejected ballot: {reason}"));
        }
        let message = format!(
            "Cast {label} vote on {}: {} accepted, {} already voted",
            self.token,
            format_with_commas(outcome.accepted as u64),
            format_with_commas(outcome.already_voted as u64)
        );
        Ok(CompletedPoliteiaVote {
            token: self.token,
            choice: self.choice,
            eligible_tickets: signed_votes.len() as u32,
            message,
        })
    }
}

/// Detailed outcome returned by [`PurseSession::apply_refreshed_timestamps_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampRefreshSummary {
    /// Total verification records processed from `dcrtime`.
    pub checked: usize,
    /// Matched entries now in [`TimestampStatus::Anchored`].
    pub anchored: usize,
    /// Matched entries still in [`TimestampStatus::PendingAnchor`].
    pub pending: usize,
    /// Labels of entries that newly transitioned into [`TimestampStatus::Anchored`].
    pub newly_anchored_labels: Vec<String>,
    /// Whether any tracked [`TimestampRecord`] changed state or metadata.
    pub changed: bool,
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
    start_sync_enabled: bool,
    sync_mode: SyncBackendMode,
    cancel: Option<Cancel>,
    sync_thread: Option<JoinHandle<()>>,
    recovery_rescan_thread: Option<JoinHandle<()>>,
    rescan_in_progress: Arc<AtomicBool>,
    arti_bridge: Option<ArtiBridge>,
    managed_node: Option<ManagedNodeSupervisor>,
    mix_cancel: Option<Cancel>,
    mix_client_thread: Option<JoinHandle<()>>,
    mix_driver_thread: Option<JoinHandle<()>>,
    tb_cancel: Option<Cancel>,
    tb_thread: Option<JoinHandle<()>>,
    active_vsp: Option<VspListing>,
    active_vsp_client: Option<Arc<VspClient>>,
    extra_vsp_clients: HashMap<(String, u32, u32, u64), Arc<VspClient>>,
    rejected_unmined_tickets: HashMap<Hash, String>,
    dialer_epoch: u64,
    vsp_vote_sync_seq: Arc<AtomicU64>,
    vsp_vote_sync_lock: Arc<Mutex<()>>,
    discovered_vsps: Vec<VspListing>,
    auto_vsp: bool,
    proposals: Vec<GovernanceProposal>,
    proposal_vote_bits: BTreeMap<String, (u64, u64)>,
    cached_passphrase: Option<Zeroizing<Vec<u8>>>,
    on_update: Option<Sender<()>>,
    auto_mix_enabled: bool,
    mix_paused: bool,
    auto_staking_enabled: bool,
    liquid_reserve: Atoms,
    theme: ThemeMode,
    hide_balances: bool,
    strict_privacy: bool,
    tor_isolation: bool,
    tor_mode: TorMode,
    block_explorer: BlockExplorer,
    socks5_addr: String,
    external_rpc_addr: String,
    external_rpc_user: String,
    external_rpc_pass: Zeroizing<String>,
    external_rpc_cert_path: String,
    usd_cents_per_dcr: u64,
    timestamps: Vec<TimestampRecord>,
    metadata: Mutex<WalletMetadataStore>,
    last_backup_label: String,
    snapshot_gen: Arc<AtomicU64>,
    snapshot_cache: Mutex<Option<CachedSnapshot>>,
    full_tx_cache: Mutex<Option<CachedFullTxHistory>>,
}

/// `Send`-safe off-thread software send transaction job bound to previewed fee.
pub struct PreparedSendTx {
    wallet: Arc<Wallet>,
    authored: AuthoredTx,
    acct_name: String,
    amount: Atoms,
    has_op_return: bool,
}

impl PreparedSendTx {
    /// Signs, validates fees, and broadcasts the prepared transaction off the UI thread.
    ///
    /// # Errors
    /// Returns an actionable error if signing fails, fee safety checks fail, or
    /// the network rejects/cannot broadcast the transaction.
    pub fn execute(mut self) -> Result<String, String> {
        let backend = self.wallet.network_backend().map_err(|e| {
            format!(
                "Network offline — cannot broadcast transaction: {}",
                sanitize_wallet_error(&e.to_string())
            )
        })?;
        let mut prev_scripts: PrevScripts = HashMap::with_capacity(self.authored.tx.tx_in.len());
        for (tx_in, prev_script) in self
            .authored
            .tx
            .tx_in
            .iter()
            .zip(self.authored.prev_scripts.iter())
        {
            prev_scripts.insert(outpoint_key(&tx_in.previous_out_point), prev_script.clone());
        }
        let empty_keys = BTreeMap::new();
        let empty_scripts = HashMap::new();
        let (sig_errs, sign_res) = self.wallet.sign_transaction(
            &mut self.authored.tx,
            SIG_HASH_ALL,
            &prev_scripts,
            &empty_keys,
            &empty_scripts,
        );
        sign_res.map_err(|e| {
            format!(
                "Failed to sign transaction: {}",
                sanitize_wallet_error(&e.to_string())
            )
        })?;
        if let Some(first) = sig_errs.first() {
            return Err(format!(
                "Failed to sign input #{}: {}",
                first.input_index, first.error
            ));
        }
        self.wallet
            .check_high_fees(self.authored.total_input, &self.authored.tx)
            .map_err(|e| {
                format!(
                    "Send aborted (high fee safety check): {}",
                    sanitize_wallet_error(&e.to_string())
                )
            })?;
        let ctx = Ctx::background();
        let hash = self
            .wallet
            .publish_transaction(&ctx, &self.authored.tx, &*backend)
            .map_err(|e| format!("Send failed: {}", sanitize_wallet_error(&e.to_string())))?;
        let short = truncate_middle(&hash.to_string(), 8, 6);
        if self.has_op_return {
            Ok(format!(
                "Sent {} DCR with OP_RETURN from {} ({short})",
                self.amount.format_precise(),
                self.acct_name
            ))
        } else {
            Ok(format!(
                "Sent {} DCR from {} ({short})",
                self.amount.format_precise(),
                self.acct_name
            ))
        }
    }
}

/// `Send`-safe off-thread hardware-wallet send job bound to previewed fee.
pub struct PreparedHardwareSendTx {
    wallet: Arc<Wallet>,
    tx: MsgTx,
    req: HardwareSignTxRequest,
    acct_name: String,
    amount: Atoms,
    expected_account: Option<u32>,
    expected_xpub: Option<String>,
}

impl PreparedHardwareSendTx {
    /// Verifies paired account xpub identity, requests on-device
    /// confirmation/signing, verifies signatures locally, checks fees, and
    /// broadcasts the signed transaction off the UI thread.
    ///
    /// # Errors
    /// Returns an error if the connected device does not match the paired
    /// wallet, device signing fails, cryptographic verification fails, or
    /// network broadcast fails.
    pub fn execute(mut self, device: &dyn HardwareSigner) -> Result<String, String> {
        if let (Some(acct), Some(expected_xpub)) =
            (self.expected_account, self.expected_xpub.as_deref())
        {
            let device_xpub = device.export_xpub(self.req.network, acct, false)?;
            if device_xpub != expected_xpub {
                return Err(
                    "Connected hardware wallet does not match this paired wallet's account xpub"
                        .to_string(),
                );
            }
        }
        let total_input = Amount(
            self.req
                .inputs
                .iter()
                .map(|i| i.amount)
                .fold(0i64, i64::saturating_add),
        );
        let has_op_return = self.req.outputs.iter().any(|o| o.op_return_data.is_some());
        let backend = self.wallet.network_backend().map_err(|err| {
            format!(
                "Network offline — cannot broadcast signed tx: {}",
                sanitize_wallet_error(&err.to_string())
            )
        })?;
        let signed = device.sign_transaction(&self.req)?;
        verify_hardware_signed_tx(&self.tx, &self.req, &signed)?;
        for (tx_in, script_sig) in self.tx.tx_in.iter_mut().zip(signed.script_sigs) {
            tx_in.signature_script = script_sig;
        }
        self.wallet
            .check_high_fees(total_input, &self.tx)
            .map_err(|err| {
                format!(
                    "Hardware send aborted (high fee safety check): {}",
                    sanitize_wallet_error(&err.to_string())
                )
            })?;
        let ctx = Ctx::background();
        let hash = self
            .wallet
            .publish_transaction(&ctx, &self.tx, &*backend)
            .map_err(|err| {
                format!(
                    "Broadcast of hardware-signed transaction failed: {}",
                    sanitize_wallet_error(&err.to_string())
                )
            })?;
        let short = truncate_middle(&hash.to_string(), 8, 6);
        if has_op_return {
            Ok(format!(
                "Signed on {} & broadcast {} DCR with OP_RETURN from {} ({short})",
                device.device_info().model,
                self.amount.format_precise(),
                self.acct_name
            ))
        } else {
            Ok(format!(
                "Signed on {} & broadcast {} DCR from {} ({short})",
                device.device_info().model,
                self.amount.format_precise(),
                self.acct_name
            ))
        }
    }
}

/// `Send`-safe off-thread hardware receive-address verification job.
pub struct PreparedHardwareVerifyAddress {
    network: koban_hw::HardwareNetwork,
    path: DerivationPath,
    expected_addr: String,
}

impl PreparedHardwareVerifyAddress {
    /// Displays the receive address on `device` (or cross-checks USB xpub on
    /// Keystone 3 Pro, whose USB protocol has no on-device address-display
    /// command) and verifies exact match.
    ///
    /// # Errors
    /// Returns an error if the device declines or returns a mismatched address.
    pub fn execute(self, device: &dyn HardwareSigner) -> Result<String, String> {
        let info = device.device_info();
        let displayed = device.display_address(self.network, &self.path)?;
        if displayed != self.expected_addr {
            return Err(format!(
                "Hardware device mismatch! Device returned {displayed}, wallet expected {}",
                self.expected_addr
            ));
        }
        if info.vendor == koban_hw::HardwareVendor::Keystone {
            let net_label = match self.network {
                koban_hw::HardwareNetwork::Mainnet => "Mainnet",
                koban_hw::HardwareNetwork::Testnet3 => "Testnet3",
                koban_hw::HardwareNetwork::Simnet => "Simnet",
            };
            let acct = self
                .path
                .as_slice()
                .get(2)
                .map_or(0, |&v| v & !koban_hw::HARDENED);
            let idx = self.path.as_slice().get(4).copied().unwrap_or(0);
            return Ok(format!(
                "USB xpub matches {displayed} ({}) — confirm visually on Keystone 3 Pro: Decred -> Receive -> {net_label} -> Account #{acct} -> Address #{idx}",
                self.path
            ));
        }
        Ok(format!(
            "Verified {displayed} on {} ({})",
            info.model, self.path
        ))
    }
}

/// `Send`-safe off-thread hardware message signing job verifying paired xpub
/// identity and returned signature ownership.
pub struct PreparedHardwareSignMessage {
    params: Params,
    network: koban_hw::HardwareNetwork,
    address: String,
    message: String,
    path: DerivationPath,
    account: Option<u32>,
    expected_xpub: Option<String>,
}

impl PreparedHardwareSignMessage {
    /// Verifies paired account xpub on `device`, signs the message, and verifies
    /// the returned ECDSA signature against the requested address.
    ///
    /// # Errors
    /// Returns an error if the device does not match the paired wallet, user
    /// declines, or signature verification fails.
    pub fn execute(self, device: &dyn HardwareSigner) -> Result<String, String> {
        if let (Some(acct), Some(expected_xpub)) = (self.account, self.expected_xpub.as_deref()) {
            let device_xpub = device.export_xpub(self.network, acct, false)?;
            if device_xpub != expected_xpub {
                return Err(
                    "Connected hardware wallet does not match this paired wallet's account xpub"
                        .to_string(),
                );
            }
        }
        let sig = device.sign_message(self.network, &self.path, &self.message)?;
        let sig_b64 = BASE64_STD.encode(&sig);
        let addr = decode_address(&self.address, &self.params)
            .map_err(|_| "Invalid Decred address".to_string())?;
        let valid = purse_verify_message(&self.message, &addr, &sig, &self.params)
            .map_err(|err| format!("Verification error: {err}"))?;
        if !valid {
            return Err(
                "Hardware signer returned a signature that failed verification against the requested address"
                    .to_string(),
            );
        }
        Ok(sig_b64)
    }
}

/// `Send`-safe air-gapped Foundation Passport Prime transaction signing job.
///
/// Carries the `dcr-rs` airgap v3 CBOR + `UR:DCR-SIGN-REQUEST` package built
/// from the authored unsigned transaction and verifies Passport's returned
/// signatures through Decred's consensus `ScriptEngine` before broadcasting.
pub struct PreparedPassportSendTx {
    wallet: Arc<Wallet>,
    tx: MsgTx,
    req: HardwareSignTxRequest,
    acct_name: String,
    amount: Atoms,
    package: PassportSignTxPackage,
    verified_tx: Option<MsgTx>,
}

impl PreparedPassportSendTx {
    /// Returns the encoded airgap v3 CBOR + UR QR package for Passport Prime.
    #[must_use]
    pub fn package(&self) -> &PassportSignTxPackage {
        &self.package
    }

    /// Returns the spend amount in atoms.
    #[must_use]
    pub const fn amount(&self) -> Atoms {
        self.amount
    }

    /// Returns the source account name.
    #[must_use]
    pub fn account_name(&self) -> &str {
        &self.acct_name
    }

    /// Parses Passport Prime's signed response (`.dcrtx` bytes, hex, or
    /// `UR:DCR-SIGNED-TX` frames), verifies prefix immutability and every input
    /// ECDSA signature via Decred's consensus `ScriptEngine`, and runs high-fee
    /// safety checks without touching the network.
    ///
    /// Leaves the job reusable on error so the user can retry with another file
    /// or QR payload.
    ///
    /// # Errors
    /// Returns an error if parsing, signature verification, or fee checks fail.
    pub fn verify_signed(&mut self, signed_raw: &[u8]) -> Result<(), String> {
        let total_input = Amount(
            self.req
                .inputs
                .iter()
                .map(|i| i.amount)
                .fold(0i64, i64::saturating_add),
        );
        let signed = parse_passport_signed_tx(signed_raw, &self.tx, &self.req)?;
        verify_hardware_signed_tx(&self.tx, &self.req, &signed)?;
        let mut candidate = self.tx.clone();
        for (tx_in, script_sig) in candidate.tx_in.iter_mut().zip(signed.script_sigs) {
            tx_in.signature_script = script_sig;
        }
        self.wallet
            .check_high_fees(total_input, &candidate)
            .map_err(|err| {
                format!(
                    "Passport Prime send aborted (high fee safety check): {}",
                    sanitize_wallet_error(&err.to_string())
                )
            })?;
        self.verified_tx = Some(candidate);
        Ok(())
    }

    /// Broadcasts the signed transaction previously verified by
    /// [`Self::verify_signed`]. Safe to invoke on a background worker thread.
    ///
    /// # Errors
    /// Returns an error if no verified signature has been applied yet, the
    /// wallet is offline, or publication fails.
    pub fn broadcast_verified(self) -> Result<String, String> {
        let signed_tx = self
            .verified_tx
            .as_ref()
            .ok_or_else(|| "Transaction has not been signed and verified yet".to_string())?;
        self.broadcast_tx(signed_tx)
    }

    /// Imports Passport Prime's signed response (`.dcrtx` bytes, hex, or
    /// `UR:DCR-SIGNED-TX` frames), verifies prefix immutability and every input
    /// ECDSA signature via `ScriptEngine`, checks high fees, and broadcasts.
    ///
    /// # Errors
    /// Returns an error if parsing, signature verification, fee checks, or
    /// network publication fail.
    pub fn finalize_and_broadcast(&mut self, signed_raw: &[u8]) -> Result<String, String> {
        self.verify_signed(signed_raw)?;
        let signed_tx = self
            .verified_tx
            .clone()
            .ok_or_else(|| "Transaction has not been signed and verified yet".to_string())?;
        self.broadcast_tx(&signed_tx)
    }

    fn broadcast_tx(&self, signed_tx: &MsgTx) -> Result<String, String> {
        let has_op_return = self.req.outputs.iter().any(|o| o.op_return_data.is_some());
        let backend = self.wallet.network_backend().map_err(|err| {
            format!(
                "Network offline — cannot broadcast signed tx: {}",
                sanitize_wallet_error(&err.to_string())
            )
        })?;
        let ctx = Ctx::background();
        let hash = self
            .wallet
            .publish_transaction(&ctx, signed_tx, &*backend)
            .map_err(|err| {
                format!(
                    "Broadcast of Passport Prime transaction failed: {}",
                    sanitize_wallet_error(&err.to_string())
                )
            })?;
        let short = truncate_middle(&hash.to_string(), 8, 6);
        if has_op_return {
            Ok(format!(
                "Signed on Passport Prime & broadcast {} DCR with OP_RETURN from {} ({short})",
                self.amount.format_precise(),
                self.acct_name
            ))
        } else {
            Ok(format!(
                "Signed on Passport Prime & broadcast {} DCR from {} ({short})",
                self.amount.format_precise(),
                self.acct_name
            ))
        }
    }
}

/// `Send`-safe air-gapped Foundation Passport Prime message signing job.
pub struct PreparedPassportSignMessage {
    params: Params,
    address: String,
    message: String,
    package: PassportSignMessagePackage,
}

impl PreparedPassportSignMessage {
    /// Returns the encoded CBOR v1 + `UR:DCR-SIGN-MESSAGE` package.
    #[must_use]
    pub fn package(&self) -> &PassportSignMessagePackage {
        &self.package
    }

    /// Returns the requested Decred signing address.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Verifies Passport Prime's signed response (`.dcrmsg` file,
    /// `UR:DCR-SIGNATURE`, or raw Base64) against the requested address and
    /// message, returning the verified Base64 signature.
    ///
    /// # Errors
    /// Returns an error if parsing fails, the signer address does not match, or
    /// cryptographic message verification fails.
    pub fn verify_response(&self, signed_raw: &[u8]) -> Result<String, String> {
        let resp = parse_passport_signed_message(signed_raw)?;
        if let Some(ref signed_addr) = resp.address
            && signed_addr.trim() != self.address
        {
            return Err(format!(
                "Passport signed for {signed_addr}, but Koban requested {}",
                self.address
            ));
        }
        let addr = decode_address(&self.address, &self.params)
            .map_err(|_| "Invalid Decred address".to_string())?;
        let valid = purse_verify_message(&self.message, &addr, &resp.signature, &self.params)
            .map_err(|err| format!("Verification error: {err}"))?;
        if !valid {
            return Err(
                "Passport Prime returned a signature that failed verification against the requested address"
                    .to_string(),
            );
        }
        Ok(resp.signature_base64)
    }
}

/// `Send`-safe air-gapped **Keystone 3 Pro** transaction (or `SStx` ticket
/// purchase) signing job.
///
/// Carries the `dcr-rs` air-gap v3 + network CBOR wrapped in Keystone's
/// `UR:DCR-SIGN-REQUEST/...` package and verifies Keystone's returned
/// `UR:DCR-SIGNED-TX/...` response through Decred's consensus `ScriptEngine`
/// before broadcasting.
pub struct PreparedKeystoneSendTx {
    wallet: Arc<Wallet>,
    tx: MsgTx,
    req: HardwareSignTxRequest,
    acct_name: String,
    amount: Atoms,
    package: KeystoneSignTxPackage,
    verified_tx: Option<MsgTx>,
}

impl PreparedKeystoneSendTx {
    /// Returns the encoded Keystone BC-UR + CBOR signing package.
    #[must_use]
    pub fn package(&self) -> &KeystoneSignTxPackage {
        &self.package
    }

    /// Returns the spend (or ticket price) amount in atoms.
    #[must_use]
    pub const fn amount(&self) -> Atoms {
        self.amount
    }

    /// Returns the source account name.
    #[must_use]
    pub fn account_name(&self) -> &str {
        &self.acct_name
    }

    /// Parses and cryptographically verifies Keystone 3 Pro's signed response
    /// (`UR:DCR-SIGNED-TX/...`, hex, or raw signed tx bytes) locally via
    /// `ScriptEngine` and high-fee safety checks before broadcasting.
    ///
    /// # Errors
    /// Returns an actionable error if parsing, prefix immutability, ECDSA
    /// verification, or high-fee checks fail.
    pub fn verify_signed(&mut self, signed_raw: &[u8]) -> Result<(), String> {
        let total_input = Amount(
            self.req
                .inputs
                .iter()
                .map(|i| i.amount)
                .fold(0i64, i64::saturating_add),
        );
        let signed = parse_keystone_signed_tx(signed_raw, &self.tx, &self.req)?;
        verify_hardware_signed_tx(&self.tx, &self.req, &signed)?;
        let mut verified = self.tx.clone();
        for (tx_in, script_sig) in verified.tx_in.iter_mut().zip(signed.script_sigs) {
            tx_in.signature_script = script_sig;
        }
        self.wallet
            .check_high_fees(total_input, &verified)
            .map_err(|err| {
                format!(
                    "Keystone 3 Pro send aborted (high fee safety check): {}",
                    sanitize_wallet_error(&err.to_string())
                )
            })?;
        self.verified_tx = Some(verified);
        Ok(())
    }

    /// Broadcasts the transaction verified by [`Self::verify_signed`].
    ///
    /// # Errors
    /// Returns an error if [`Self::verify_signed`] was not called or the
    /// network backend cannot publish the transaction.
    pub fn broadcast_verified(self) -> Result<String, String> {
        let tx = self.verified_tx.ok_or_else(|| {
            "Keystone 3 Pro transaction has not been verified before broadcast".to_string()
        })?;
        let has_op_return = self.req.outputs.iter().any(|o| o.op_return_data.is_some());
        let is_ticket = self.package.is_ticket_purchase;
        let backend = self.wallet.network_backend().map_err(|err| {
            format!(
                "Network offline — cannot broadcast signed tx: {}",
                sanitize_wallet_error(&err.to_string())
            )
        })?;
        let ctx = Ctx::background();
        let hash = self
            .wallet
            .publish_transaction(&ctx, &tx, &*backend)
            .map_err(|err| {
                format!(
                    "Broadcast of Keystone 3 Pro transaction failed: {}",
                    sanitize_wallet_error(&err.to_string())
                )
            })?;
        let short = truncate_middle(&hash.to_string(), 8, 6);
        if is_ticket {
            Ok(format!(
                "Signed SStx ticket ({} DCR) on Keystone 3 Pro & broadcast ({short})",
                self.amount.format_precise(),
            ))
        } else if has_op_return {
            Ok(format!(
                "Signed on Keystone 3 Pro & broadcast {} DCR with OP_RETURN from {} ({short})",
                self.amount.format_precise(),
                self.acct_name
            ))
        } else {
            Ok(format!(
                "Signed on Keystone 3 Pro & broadcast {} DCR from {} ({short})",
                self.amount.format_precise(),
                self.acct_name
            ))
        }
    }

    /// Verifies and broadcasts Keystone 3 Pro's signed response in one call.
    ///
    /// # Errors
    /// Returns an error if parsing, signature verification, fee checks, or
    /// network publication fail.
    pub fn finalize_and_broadcast(mut self, signed_raw: &[u8]) -> Result<String, String> {
        self.verify_signed(signed_raw)?;
        self.broadcast_verified()
    }
}

/// `Send`-safe air-gapped **Keystone 3 Pro** message signing job.
pub struct PreparedKeystoneSignMessage {
    params: Params,
    address: String,
    message: String,
    package: KeystoneSignMessagePackage,
}

impl PreparedKeystoneSignMessage {
    /// Returns the encoded Keystone `UR:DCR-SIGN-MESSAGE/...` package.
    #[must_use]
    pub fn package(&self) -> &KeystoneSignMessagePackage {
        &self.package
    }

    /// Returns the requested Decred signing address.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Verifies Keystone 3 Pro's signed response (`UR:DCR-SIGNATURE/...`,
    /// Base64, hex, or raw 65-byte signature) against the requested address
    /// and message, returning the verified Base64 signature.
    ///
    /// # Errors
    /// Returns an error if parsing or cryptographic verification fails.
    pub fn verify_response(&self, signed_raw: &[u8]) -> Result<String, String> {
        let resp = parse_keystone_signed_message(signed_raw)?;
        let addr = decode_address(&self.address, &self.params)
            .map_err(|_| "Invalid Decred address".to_string())?;
        let valid = purse_verify_message(&self.message, &addr, &resp.signature, &self.params)
            .map_err(|err| format!("Verification error: {err}"))?;
        if !valid {
            return Err(
                "Keystone 3 Pro returned a signature that failed verification against the requested address"
                    .to_string(),
            );
        }
        Ok(resp.signature_base64)
    }
}

/// `Send`-safe off-thread full-history CSV export job.
pub struct PreparedHistoryCsvExport {
    wallet: Arc<Wallet>,
    params: Params,
    exports_dir: PathBuf,
    tx_notes: BTreeMap<String, String>,
}

impl PreparedHistoryCsvExport {
    /// Scans all wallet transactions and writes a private Decrediton-compatible CSV file.
    ///
    /// # Errors
    /// Returns an error if writing the CSV file fails.
    pub fn execute(self) -> Result<PathBuf, String> {
        export_history_csv_from_wallet(
            &self.wallet,
            &self.params,
            &self.exports_dir,
            &self.tx_notes,
        )
    }
}

/// `Send`-safe off-thread staking income CSV export job.
pub struct PreparedStakingCsvExport {
    wallet: Arc<Wallet>,
    params: Params,
    exports_dir: PathBuf,
    currency: FiatCurrency,
    rate_minor_units: i64,
}

impl PreparedStakingCsvExport {
    /// Scans all wallet PoS vote transactions and writes an RFC-4180 staking income CSV.
    ///
    /// # Errors
    /// Returns an error if writing the CSV file fails.
    pub fn execute(self) -> Result<PathBuf, String> {
        export_staking_income_csv_from_wallet(
            &self.wallet,
            &self.params,
            &self.exports_dir,
            self.currency,
            self.rate_minor_units,
        )
    }
}

/// `Send`-safe off-thread verified `wallet.redb` backup job.
pub struct PreparedVerifiedBackup {
    wallet: Arc<Wallet>,
    dir_path: PathBuf,
    network_dir: &'static str,
}

impl PreparedVerifiedBackup {
    /// Creates an atomic compacted backup and runs `purse-udb` + BLAKE-256 verification.
    /// Returns `(toast_message, backup_status_label)`.
    ///
    /// # Errors
    /// Returns an error if backup creation or verification fails.
    pub fn execute(self) -> Result<(String, String), String> {
        run_verified_backup_from_wallet(&self.wallet, &self.dir_path, self.network_dir)
    }
}

/// `Send`-safe off-thread privacy-aware UTXO consolidation job.
pub struct PreparedUtxoConsolidation {
    wallet: Arc<Wallet>,
    params: Params,
    mode: UtxoConsolidationMode,
    max_inputs: i64,
}

impl PreparedUtxoConsolidation {
    /// Scans non-mixed UTXOs, signs up to `max_inputs`, and broadcasts the consolidation tx.
    ///
    /// # Errors
    /// Returns an error if locked, offline, or fewer than 2 qualifying UTXOs exist.
    pub fn execute(self) -> Result<String, String> {
        consolidate_utxos_on_wallet(&self.wallet, &self.params, self.mode, self.max_inputs)
    }
}

/// `Send`-safe off-thread blockchain rescan job prepared from [`PurseSession::prepare_rescan`].
pub struct PreparedWalletRescan {
    wallet: Arc<Wallet>,
    backend: Arc<dyn NetworkBackend>,
    wallet_dir: PathBuf,
    start_height: i32,
    start_label: String,
    covers_birth: bool,
    sync_state: Arc<Mutex<LiveSyncState>>,
    snapshot_gen: Arc<AtomicU64>,
    rescan_in_progress: Arc<AtomicBool>,
    on_update: Option<Sender<()>>,
    ctx: Ctx,
}

impl PreparedWalletRescan {
    /// Reloads all wallet address filters (`watch_last: 0`) and rescans blocks
    /// from the chosen start height through the main-chain tip off the UI thread.
    ///
    /// # Errors
    /// Returns an error if another rescan is active, canceled, or a backend/store error occurs.
    pub fn execute(self) -> Result<String, String> {
        if self
            .rescan_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err("A blockchain rescan is already in progress".to_string());
        }
        let _guard = AtomicBoolResetGuard(&self.rescan_in_progress);
        let scanned_through = run_wallet_rescan_from_height(
            &self.ctx,
            &self.wallet,
            &self.backend,
            self.start_height,
            "Rescan",
            &self.sync_state,
            &self.snapshot_gen,
            self.on_update.as_ref(),
        )?;
        if self.covers_birth
            && !self.ctx.is_done()
            && !watch_all_rescan_marker_exists(&self.wallet_dir)
        {
            let _ = write_watch_all_rescan_marker(&self.wallet_dir);
        }
        Ok(format!(
            "Rescan from {} complete through block #{}",
            self.start_label,
            format_with_commas(u64::try_from(scanned_through.max(0)).unwrap_or(0))
        ))
    }
}

/// Submits a file path or SHA-256 hex digest to `dcrtime` and returns a tracked
/// [`TimestampRecord`] (reusable from both [`PurseSession`] and background workers).
///
/// # Errors
/// Returns an error if hashing or submitting fails, or if the server omits or
/// returns a mismatched digest.
pub fn execute_dcrtime_submit(
    server_url: &str,
    server_host: String,
    dial: Option<&DialFn>,
    input: &str,
) -> Result<TimestampRecord, String> {
    let target = resolve_target_digest(input)?;
    let mut client = DcrtimeClient::new();
    let results =
        client.timestamp_digests(server_url, std::slice::from_ref(&target.digest), dial)?;
    let (echoed_digest, server_ts, _) = results
        .into_iter()
        .next()
        .ok_or_else(|| "dcrtime returned an empty timestamp reply".to_string())?;
    if !echoed_digest.eq_ignore_ascii_case(&target.digest) {
        return Err("dcrtime server echoed a mismatched digest".to_string());
    }
    if let Ok(reports) =
        client.verify_digests(server_url, std::slice::from_ref(&target.digest), dial)
        && let Some(first) = reports
            .iter()
            .find(|r| r.digest.eq_ignore_ascii_case(&target.digest))
        && first.state != DcrtimeAnchorState::NotFound
    {
        let mut merged = first.clone();
        if merged.server_timestamp <= 0 && server_ts > 0 {
            merged.server_timestamp = server_ts;
        }
        Ok(TimestampRecord::from_report(
            target.label,
            target.file_size,
            server_host,
            &merged,
        ))
    } else {
        let synthetic = DcrtimeDigestReport {
            digest: target.digest,
            state: DcrtimeAnchorState::PendingServerFlush,
            server_timestamp: server_ts,
            flush_timestamp: 0,
            chain_timestamp: 0,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            anchor_verified: false,
            num_leaves: 0,
            proof_json: String::new(),
        };
        Ok(TimestampRecord::from_report(
            target.label,
            target.file_size,
            server_host,
            &synthetic,
        ))
    }
}

/// Verifies a file path or SHA-256 hex digest online against `dcrtime`, enforcing
/// exact digest matching on the server's reply.
///
/// # Errors
/// Returns an error if hashing or verification fails, or if the server returns no
/// matching record for the requested digest.
pub fn execute_dcrtime_verify(
    server_url: &str,
    server_host: String,
    dial: Option<&DialFn>,
    input: &str,
) -> Result<TimestampRecord, String> {
    let target = resolve_target_digest(input)?;
    let mut client = DcrtimeClient::new();
    let reports = client.verify_digests(server_url, std::slice::from_ref(&target.digest), dial)?;
    let report = reports
        .iter()
        .find(|r| r.digest.eq_ignore_ascii_case(&target.digest))
        .ok_or_else(|| "dcrtime server returned no matching verification record".to_string())?;
    Ok(TimestampRecord::from_report(
        target.label,
        target.file_size,
        server_host,
        report,
    ))
}

/// Verifies an arbitrary slice of SHA-256 digests against `dcrtime` in 64-digest chunks.
///
/// # Errors
/// Returns an error if the server URL is invalid or any chunk request fails.
pub fn verify_digests_chunked(
    server_url: &str,
    digests: &[String],
    dial: Option<&DialFn>,
) -> Result<Vec<DcrtimeDigestReport>, String> {
    let mut client = DcrtimeClient::new();
    let mut all_reports = Vec::with_capacity(digests.len());
    for chunk in digests.chunks(64) {
        all_reports.extend(client.verify_digests(server_url, chunk, dial)?);
    }
    Ok(all_reports)
}

struct CachedSnapshot {
    generation: u64,
    captured_at: Instant,
    locked: bool,
    tip_height: i32,
    sync_height: u32,
    sync_peers: u32,
    sync_synced: bool,
    mix_stage: MixEpochStage,
    snapshot: WalletSnapshot,
}

struct CachedFullTxHistory {
    generation: u64,
    tip_hash: Hash,
    tip_height: i32,
    unmined_fingerprint: (usize, u64),
    vsp_fee_fingerprint: (usize, u64),
    acct_fingerprint: u64,
    txs: Arc<Vec<TxRecord>>,
    addr_history: Arc<HashMap<String, AddressHistorySummary>>,
}

/// RAII rollback guard that unloads and removes a newly created wallet directory
/// if any post-create step (SLIP-0044 upgrade, birthday, metadata) fails.
struct NewWalletRollback {
    loader: Option<Arc<Loader>>,
    dir_path: PathBuf,
    committed: bool,
}

impl NewWalletRollback {
    fn new(loader: Arc<Loader>, dir_path: PathBuf) -> Self {
        Self {
            loader: Some(loader),
            dir_path,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for NewWalletRollback {
    fn drop(&mut self) {
        if !self.committed {
            if let Some(loader) = self.loader.take() {
                let _ = loader.unload_wallet();
            }
            let _ = fs::remove_dir_all(&self.dir_path);
        }
    }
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
        let mut rollback = NewWalletRollback::new(Arc::clone(&loader), dir_path.clone());

        let wallet = loader
            .create_new_wallet(
                INSECURE_PUB_PASSPHRASE.as_bytes(),
                priv_pass,
                Some(seed_bytes),
            )
            .map_err(|err| format!("Failed to create wallet: {err}"))?;

        // Upgrade newly created wallets to SLIP-0044 coin type (`m/44'/42'/0'`
        // on Mainnet, matching Trezor, Ledger, paper.dcr.pw, and modern dcrwallet).
        wallet
            .upgrade_to_slip0044_coin_type()
            .map_err(|err| format!("Failed to upgrade wallet to SLIP-0044 coin type: {err}"))?;

        // Stamp 24h prior to current UTC time as wallet birthday so new wallets
        // skip historical cfilters while tolerating peer/local clock skew.
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let birth = BirthState {
            set_from_height: false,
            set_from_time: true,
            hash: Hash32::default(),
            height: 0,
            time: now_secs.saturating_sub(NEW_WALLET_SAFETY_SECS),
        };
        wallet
            .set_birth_state(&birth)
            .map_err(|err| format!("Failed to record wallet birthday state: {err}"))?;

        WalletRegistry::write_wallet_meta(
            &dir_path,
            name,
            false,
            false,
            false,
            Atoms::from_dcr_cents(500, 0).0,
        )?;
        write_watch_all_rescan_marker(&dir_path)?;
        rollback.commit();
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: false,
            auto_mix: false,
            auto_stake: false,
            liquid_reserve_atoms: Atoms::from_dcr_cents(500, 0).0,
            hardware_vendor: None,
            hardware_model: None,
            hardware_account: 0,
            hardware_transport: None,
            preferred_vsp_url: None,
        };
        Ok(Self::finish_open(
            entry, params, loader, wallet, start_spv, on_update,
        ))
    }

    /// Restores a wallet from a 24-word BIP-39 mnemonic, 33-word Decred PGP
    /// mnemonic, or hex seed, with an optional birthday block height.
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
        let birthday = birthday_height
            .map(|h| WalletBirthday::Height(h.saturating_sub(BIRTHDAY_HEIGHT_SAFETY_BLOCKS)));
        Self::restore_from_seed_with_options(
            registry, name, network, seed_input, "", birthday, priv_pass, start_spv, on_update,
        )
    }

    /// Restores a wallet from a 12–24 word BIP-39 mnemonic (with optional
    /// `bip39_passphrase`), 33-word Decred PGP mnemonic, or raw hex seed, with
    /// an optional [`WalletBirthday`] (block height or UTC timestamp, already
    /// stepped back by Koban's safety lookback margin).
    ///
    /// # Errors
    /// Returns a user-facing error if the seed, BIP-39 passphrase, or private
    /// encryption passphrase is invalid.
    #[allow(clippy::too_many_arguments)]
    pub fn restore_from_seed_with_options(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        seed_input: &str,
        bip39_passphrase: &str,
        birthday: Option<WalletBirthday>,
        priv_pass: &[u8],
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        if priv_pass.len() < 4 {
            return Err("Private passphrase must be at least 4 characters".to_string());
        }
        let (seed_bytes, is_bip39) = decode_restore_seed_input(seed_input, bip39_passphrase)?;
        let (slug, dir_path) = registry.prepare_wallet_dir(name, network)?;
        let params = network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            dir_path.clone(),
            default_wallet_config(),
        ));
        let mut rollback = NewWalletRollback::new(Arc::clone(&loader), dir_path.clone());

        let wallet = loader
            .create_new_wallet(
                INSECURE_PUB_PASSPHRASE.as_bytes(),
                priv_pass,
                Some(seed_bytes.as_bytes()),
            )
            .map_err(|err| format!("Failed to restore wallet: {err}"))?;

        // BIP-39 wallets (Koban, Trezor, Ledger, paper.dcr.pw) always derive
        // SLIP-0044 (`m/44'/42'/0'` on Mainnet / `m/44'/1'/0'` on Testnet3).
        if is_bip39 {
            wallet
                .upgrade_to_slip0044_coin_type()
                .map_err(|err| format!("Failed to upgrade restored wallet to SLIP-0044: {err}"))?;
        }

        if let Some(bday) = birthday {
            let birth = match bday {
                WalletBirthday::Height(height) => BirthState {
                    set_from_height: true,
                    set_from_time: false,
                    hash: Hash32::default(),
                    height,
                    time: 0,
                },
                WalletBirthday::Time(time) => BirthState {
                    set_from_height: false,
                    set_from_time: true,
                    hash: Hash32::default(),
                    height: 0,
                    time,
                },
            };
            wallet
                .set_birth_state(&birth)
                .map_err(|err| format!("Failed to record restored wallet birthday: {err}"))?;
        }

        WalletRegistry::write_wallet_meta(
            &dir_path,
            name,
            false,
            false,
            false,
            Atoms::from_dcr_cents(500, 0).0,
        )?;
        write_watch_all_rescan_marker(&dir_path)?;
        rollback.commit();
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: false,
            auto_mix: false,
            auto_stake: false,
            liquid_reserve_atoms: Atoms::from_dcr_cents(500, 0).0,
            hardware_vendor: None,
            hardware_model: None,
            hardware_account: 0,
            hardware_transport: None,
            preferred_vsp_url: None,
        };
        Ok(Self::finish_open(
            entry, params, loader, wallet, start_spv, on_update,
        ))
    }

    /// Restores a wallet from a **Foundation Passport Prime** 12- or 24-word
    /// master seed backup (applying KeyOS `GetAppSeed` derivation for
    /// `passport-decred` plus an optional Decred BIP-39 passphrase).
    ///
    /// # Errors
    /// Returns an error if the master seed is invalid, wallet name is taken, or
    /// initialization fails.
    #[allow(clippy::too_many_arguments)]
    pub fn restore_from_passport_seed_with_options(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        master_seed_input: &str,
        decred_passphrase: &str,
        birthday: Option<WalletBirthday>,
        priv_pass: &[u8],
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        if priv_pass.len() < 4 {
            return Err("Private passphrase must be at least 4 characters".to_string());
        }
        let parsed_backup = crate::parse_formatted_seed_backup(master_seed_input)
            .map(|(phrase, _)| Zeroizing::new(phrase));
        let effective = parsed_backup
            .as_deref()
            .map_or(master_seed_input, String::as_str);
        let seed_bytes = crate::bip39::derive_passport_recovery_seed(effective, decred_passphrase)?;
        let (slug, dir_path) = registry.prepare_wallet_dir(name, network)?;
        let params = network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            dir_path.clone(),
            default_wallet_config(),
        ));
        let mut rollback = NewWalletRollback::new(Arc::clone(&loader), dir_path.clone());

        let wallet = loader
            .create_new_wallet(
                INSECURE_PUB_PASSPHRASE.as_bytes(),
                priv_pass,
                Some(seed_bytes.as_bytes()),
            )
            .map_err(|err| format!("Failed to restore Passport Prime wallet: {err}"))?;

        wallet
            .upgrade_to_slip0044_coin_type()
            .map_err(|err| format!("Failed to upgrade restored wallet to SLIP-0044: {err}"))?;

        if let Some(bday) = birthday {
            let birth = match bday {
                WalletBirthday::Height(height) => BirthState {
                    set_from_height: true,
                    set_from_time: false,
                    hash: Hash32::default(),
                    height,
                    time: 0,
                },
                WalletBirthday::Time(time) => BirthState {
                    set_from_height: false,
                    set_from_time: true,
                    hash: Hash32::default(),
                    height: 0,
                    time,
                },
            };
            wallet
                .set_birth_state(&birth)
                .map_err(|err| format!("Failed to record restored wallet birthday: {err}"))?;
        }

        WalletRegistry::write_wallet_meta(
            &dir_path,
            name,
            false,
            false,
            false,
            Atoms::from_dcr_cents(500, 0).0,
        )?;
        write_watch_all_rescan_marker(&dir_path)?;
        rollback.commit();
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: false,
            auto_mix: false,
            auto_stake: false,
            liquid_reserve_atoms: Atoms::from_dcr_cents(500, 0).0,
            hardware_vendor: None,
            hardware_model: None,
            hardware_account: 0,
            hardware_transport: None,
            preferred_vsp_url: None,
        };
        Ok(Self::finish_open(
            entry, params, loader, wallet, start_spv, on_update,
        ))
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
        let mut rollback = NewWalletRollback::new(Arc::clone(&loader), dir_path.clone());

        let wallet = loader
            .create_watching_only_wallet(trimmed_xpub, INSECURE_PUB_PASSPHRASE.as_bytes())
            .map_err(|err| format!("Invalid extended public key: {err}"))?;

        WalletRegistry::write_wallet_meta(&dir_path, name, true, false, false, 0)?;
        write_watch_all_rescan_marker(&dir_path)?;
        rollback.commit();
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: true,
            auto_mix: false,
            auto_stake: false,
            liquid_reserve_atoms: 0,
            hardware_vendor: None,
            hardware_model: None,
            hardware_account: 0,
            hardware_transport: None,
            preferred_vsp_url: None,
        };
        Ok(Self::finish_open(
            entry, params, loader, wallet, start_spv, on_update,
        ))
    }

    /// Pairs a Trezor, Ledger, or USB Keystone 3 Pro hardware wallet by
    /// exporting its BIP-44 account `0` extended public key (`dpub`/`tpub`/`spub`)
    /// and creating a watch-only `dcr-purse` database backed by hardware signing.
    ///
    /// # Errors
    /// Returns an error if the device rejects xpub export, the wallet name is
    /// already taken, or wallet initialization fails.
    pub fn create_hardware_wallet(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        device: &dyn HardwareSigner,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        Self::create_hardware_wallet_for_account(
            registry, name, network, device, 0, start_spv, on_update,
        )
    }

    /// Pairs a Trezor, Ledger, or USB Keystone 3 Pro hardware wallet at a
    /// specific BIP-44 account index (`0..=4`), persisting `hardware_account`
    /// in `wallet.meta` so every signing request targets `m/44'/coin'/account'`.
    ///
    /// # Errors
    /// Returns an error if the device rejects xpub export, the wallet name is
    /// already taken, or wallet initialization fails.
    pub fn create_hardware_wallet_for_account(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        device: &dyn HardwareSigner,
        account_index: u32,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        let info = device.device_info();
        let xpub = device.export_xpub(network.to_hw_network(), account_index, true)?;
        Self::create_hardware_wallet_from_exported_xpub(
            registry,
            name,
            network,
            &info,
            &xpub,
            account_index,
            start_spv,
            on_update,
        )
    }

    /// Creates a paired USB hardware watch-only wallet from an xpub already
    /// exported off the UI thread.
    ///
    /// # Errors
    /// Returns an error if the wallet name is already taken or wallet
    /// initialization fails.
    #[allow(clippy::too_many_arguments)]
    pub fn create_hardware_wallet_from_exported_xpub(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        info: &koban_hw::HardwareDeviceInfo,
        xpub: &str,
        account_index: u32,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        let (slug, dir_path) = registry.prepare_wallet_dir(name, network)?;
        let params = network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            dir_path.clone(),
            default_wallet_config(),
        ));
        let mut rollback = NewWalletRollback::new(Arc::clone(&loader), dir_path.clone());
        let wallet = loader
            .create_watching_only_wallet(xpub, INSECURE_PUB_PASSPHRASE.as_bytes())
            .map_err(|err| format!("Failed to initialize hardware watch-only wallet: {err}"))?;

        let transport_tag = Some("usb");
        WalletRegistry::write_wallet_meta_extended(
            &dir_path,
            name,
            true,
            false,
            false,
            0,
            Some(info.vendor.as_str()),
            Some(&info.model),
            account_index,
            transport_tag,
            None,
        )?;
        write_watch_all_rescan_marker(&dir_path)?;
        rollback.commit();
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: true,
            auto_mix: false,
            auto_stake: false,
            liquid_reserve_atoms: 0,
            hardware_vendor: Some(info.vendor.as_str().to_string()),
            hardware_model: Some(info.model.clone()),
            hardware_account: account_index,
            hardware_transport: transport_tag.map(str::to_string),
            preferred_vsp_url: None,
        };
        Ok(Self::finish_open(
            entry, params, loader, wallet, start_spv, on_update,
        ))
    }

    /// Pairs an air-gapped **Keystone 3 Pro** wallet from a `UR:DCR-ACCOUNTS/...`
    /// multi-account QR export or raw `dpub`/`tpub` extended public key.
    ///
    /// # Errors
    /// Returns an error if the payload is invalid, does not contain an account
    /// matching `network` / `account_index`, or watch-only initialization fails.
    pub fn create_keystone_airgap_wallet(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        account_input: &str,
        account_index: Option<u32>,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        let imported = parse_keystone_accounts_input(account_input)?;
        let hw_net = network.to_hw_network();
        let selected = imported.select_account(hw_net, account_index).ok_or_else(|| {
            match account_index {
                Some(idx) => format!(
                    "Keystone export does not contain {} Account #{idx} — check Network or Account selection",
                    network.display_name()
                ),
                None => format!(
                    "Keystone export does not contain any {} accounts — switch Network and try again",
                    network.display_name()
                ),
            }
        })?;
        let (slug, dir_path) = registry.prepare_wallet_dir(name, network)?;
        let params = network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            dir_path.clone(),
            default_wallet_config(),
        ));
        let mut rollback = NewWalletRollback::new(Arc::clone(&loader), dir_path.clone());
        let wallet = loader
            .create_watching_only_wallet(&selected.xpub, INSECURE_PUB_PASSPHRASE.as_bytes())
            .map_err(|err| format!("Failed to initialize Keystone 3 Pro wallet: {err}"))?;

        let model = if selected.account > 0 {
            format!("{} (Acct #{})", imported.device, selected.account)
        } else {
            imported.device.clone()
        };
        WalletRegistry::write_wallet_meta_extended(
            &dir_path,
            name,
            true,
            false,
            false,
            0,
            Some("keystone"),
            Some(&model),
            selected.account,
            Some("airgap"),
            None,
        )?;
        write_watch_all_rescan_marker(&dir_path)?;
        rollback.commit();
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: true,
            auto_mix: false,
            auto_stake: false,
            liquid_reserve_atoms: 0,
            hardware_vendor: Some("keystone".to_string()),
            hardware_model: Some(model),
            hardware_account: selected.account,
            hardware_transport: Some("airgap".to_string()),
            preferred_vsp_url: None,
        };
        Ok(Self::finish_open(
            entry, params, loader, wallet, start_spv, on_update,
        ))
    }

    /// Pairs an air-gapped **Foundation Passport Prime** wallet from a
    /// `.dcracct` JSON export, `UR:DCR-ACCOUNT/...` QR payload, or raw
    /// `dpub`/`tpub` extended public key.
    ///
    /// # Errors
    /// Returns an error if the export is invalid, does not match `network`, or
    /// watch-only initialization fails.
    pub fn create_passport_wallet(
        registry: &WalletRegistry,
        name: &str,
        network: NetworkKind,
        account_input: &str,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Result<Self, String> {
        let imported = parse_passport_account_input(account_input)?;
        if imported.network != network.to_hw_network() {
            return Err(format!(
                "Passport export is for {:?}, but {} is selected — switch Network and try again",
                imported.network,
                network.display_name()
            ));
        }
        let (slug, dir_path) = registry.prepare_wallet_dir(name, network)?;
        let params = network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            dir_path.clone(),
            default_wallet_config(),
        ));
        let mut rollback = NewWalletRollback::new(Arc::clone(&loader), dir_path.clone());
        let wallet = loader
            .create_watching_only_wallet(&imported.xpub, INSECURE_PUB_PASSPHRASE.as_bytes())
            .map_err(|err| format!("Failed to initialize Passport Prime wallet: {err}"))?;

        let model = format!("Foundation {}", imported.device);
        WalletRegistry::write_wallet_meta_extended(
            &dir_path,
            name,
            true,
            false,
            false,
            0,
            Some("passport"),
            Some(&model),
            imported.index,
            Some("airgap"),
            None,
        )?;
        write_watch_all_rescan_marker(&dir_path)?;
        rollback.commit();
        let entry = WalletEntry {
            slug,
            name: name.trim().to_string(),
            network,
            dir_path,
            watch_only: true,
            auto_mix: false,
            auto_stake: false,
            liquid_reserve_atoms: 0,
            hardware_vendor: Some("passport".to_string()),
            hardware_model: Some(model),
            hardware_account: imported.index,
            hardware_transport: Some("airgap".to_string()),
            preferred_vsp_url: None,
        };
        Ok(Self::finish_open(
            entry, params, loader, wallet, start_spv, on_update,
        ))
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
        let entry = WalletRegistry::reload_entry(entry);
        let params = entry.network.chain_params();
        let loader = Arc::new(Loader::new(
            params.clone(),
            entry.dir_path.clone(),
            default_wallet_config(),
        ));
        let wallet = loader
            .open_existing_wallet(INSECURE_PUB_PASSPHRASE.as_bytes())
            .map_err(|err| format_wallet_open_error(&entry.name, &err))?;
        Ok(Self::finish_open(
            entry, params, loader, wallet, start_spv, on_update,
        ))
    }

    fn finish_open(
        entry: WalletEntry,
        params: Params,
        loader: Arc<Loader>,
        wallet: Arc<Wallet>,
        start_spv: bool,
        on_update: Option<Sender<()>>,
    ) -> Self {
        let logs = Arc::clone(purse_logging::global());
        wallet.set_wallet_logger(Some(logs.logger("WLLT")));
        wallet.set_mixc_logger(logs.logger("MIXC"));
        wallet.set_vsp_logger(Some(logs.logger("VSPC")));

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

        let snapshot_gen = Arc::new(AtomicU64::new(0));
        let rescan_in_progress = Arc::new(AtomicBool::new(false));
        let (ctx, cancel) = Ctx::background().with_cancel();
        let sync_thread = if start_spv {
            spawn_spv_thread(
                ctx.clone(),
                entry.dir_path.clone(),
                Arc::clone(&wallet),
                Arc::clone(&sync_state),
                Arc::clone(&snapshot_gen),
                None,
                on_update.clone(),
            )
        } else {
            None
        };
        let recovery_rescan_thread =
            if start_spv && !watch_all_rescan_marker_exists(&entry.dir_path) {
                spawn_watch_all_recovery_rescan_thread(
                    ctx,
                    entry.dir_path.clone(),
                    Arc::clone(&wallet),
                    Arc::clone(&sync_state),
                    Arc::clone(&snapshot_gen),
                    Arc::clone(&rescan_in_progress),
                    on_update.clone(),
                )
            } else {
                None
            };

        let auto_mix_enabled = entry.auto_mix && !entry.watch_only;
        let auto_staking_enabled = entry.auto_stake && !entry.watch_only;
        let liquid_reserve = Atoms(entry.liquid_reserve_atoms.max(0));
        let auto_vsp = entry.preferred_vsp_url.is_none();
        let timestamps = Self::load_timestamps(&entry.dir_path);
        let metadata = WalletMetadataStore::load(&entry.dir_path);
        Self {
            entry,
            params,
            loader,
            wallet,
            sync_state,
            mix_state: Arc::new(Mutex::new(LiveMixState::default())),
            start_sync_enabled: start_spv,
            sync_mode: SyncBackendMode::Spv,
            cancel: Some(cancel),
            sync_thread,
            recovery_rescan_thread,
            rescan_in_progress,
            arti_bridge: None,
            managed_node: None,
            mix_cancel: None,
            mix_client_thread: None,
            mix_driver_thread: None,
            tb_cancel: None,
            tb_thread: None,
            active_vsp: None,
            active_vsp_client: None,
            extra_vsp_clients: HashMap::new(),
            rejected_unmined_tickets: HashMap::new(),
            dialer_epoch: 0,
            vsp_vote_sync_seq: Arc::new(AtomicU64::new(0)),
            vsp_vote_sync_lock: Arc::new(Mutex::new(())),
            discovered_vsps: Vec::new(),
            auto_vsp,
            proposals: Vec::new(),
            proposal_vote_bits: BTreeMap::new(),
            cached_passphrase: None,
            on_update,
            auto_mix_enabled,
            mix_paused: false,
            auto_staking_enabled,
            liquid_reserve,
            theme: ThemeMode::ObsidianGold,
            hide_balances: false,
            strict_privacy: false,
            tor_isolation: true,
            tor_mode: TorMode::Direct,
            block_explorer: BlockExplorer::DataDcrPw,
            socks5_addr: "127.0.0.1:9050".to_string(),
            external_rpc_addr: "127.0.0.1:9109".to_string(),
            external_rpc_user: String::new(),
            external_rpc_pass: Zeroizing::new(String::new()),
            external_rpc_cert_path: String::new(),
            usd_cents_per_dcr: 0,
            timestamps,
            metadata: Mutex::new(metadata),
            last_backup_label: "Not yet backed up".to_string(),
            snapshot_gen,
            snapshot_cache: Mutex::new(None),
            full_tx_cache: Mutex::new(None),
        }
    }

    fn invalidate_snapshot(&self) {
        self.snapshot_gen.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut g) = self.snapshot_cache.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.full_tx_cache.lock() {
            *g = None;
        }
    }

    /// Returns the wallet registry entry metadata.
    #[must_use]
    pub fn entry(&self) -> &WalletEntry {
        &self.entry
    }

    /// Returns whether this wallet is paired with a hardware signer (Trezor / Ledger / Passport Prime).
    #[must_use]
    pub fn is_hardware_wallet(&self) -> bool {
        self.entry.hardware_vendor.is_some()
    }

    /// Returns whether this wallet is paired with an air-gapped Foundation Passport Prime.
    #[must_use]
    pub fn is_passport_wallet(&self) -> bool {
        self.entry.hardware_vendor.as_deref() == Some("passport")
    }

    /// Returns whether this wallet is paired with a Keystone 3 Pro (QR or USB).
    #[must_use]
    pub fn is_keystone_wallet(&self) -> bool {
        self.entry.hardware_vendor.as_deref() == Some("keystone")
    }

    /// Returns whether this wallet was paired as an air-gapped Keystone 3 Pro
    /// (defaults to QR signing unless a USB Keystone is connected).
    #[must_use]
    pub fn is_airgap_keystone_wallet(&self) -> bool {
        self.is_keystone_wallet() && self.entry.hardware_transport.as_deref() == Some("airgap")
    }

    /// Returns the paired BIP-44 hardware account index (`0..=4`).
    #[must_use]
    pub const fn hardware_account(&self) -> u32 {
        self.entry.hardware_account
    }

    /// Returns the paired hardware wallet vendor slug (`"trezor"`, `"ledger"`, `"mock"`).
    #[must_use]
    pub fn hardware_vendor(&self) -> Option<&str> {
        self.entry.hardware_vendor.as_deref()
    }

    /// Returns the paired hardware wallet model label, if any.
    #[must_use]
    pub fn hardware_model(&self) -> Option<&str> {
        self.entry.hardware_model.as_deref()
    }

    /// Updates UI theme preference (patching the cached snapshot in-place to
    /// avoid an unnecessary full `wallet.redb` reload).
    pub fn set_theme(&mut self, theme: ThemeMode) {
        self.theme = theme;
        if let Ok(mut guard) = self.snapshot_cache.lock()
            && let Some(ref mut cached) = *guard
        {
            cached.snapshot.theme = theme;
        }
    }

    /// Toggles UI balance masking (patching the cached snapshot in-place to
    /// avoid an unnecessary full `wallet.redb` reload).
    pub fn toggle_hide_balances(&mut self) {
        self.hide_balances = !self.hide_balances;
        if let Ok(mut guard) = self.snapshot_cache.lock()
            && let Some(ref mut cached) = *guard
        {
            cached.snapshot.hide_balances = self.hide_balances;
        }
    }

    /// Marks the cached UI snapshot dirty so the next [`Self::snapshot`] call
    /// re-reads fresh state from `wallet.redb`.
    pub fn mark_dirty(&self) {
        self.invalidate_snapshot();
    }

    /// Returns the currently displayed receive address without rebuilding a full snapshot.
    #[must_use]
    pub fn current_receive_address(&self) -> String {
        self.current_receive_address_for_account(None).0
    }

    fn is_mixed_account(&self, acct: u32) -> bool {
        self.wallet.accounts().ok().is_some_and(|ar| {
            ar.accounts.iter().any(|a| {
                a.properties.account_number == acct
                    && a.properties.account_name.eq_ignore_ascii_case(b"mixed")
            })
        })
    }

    /// Returns `(address, account_display_label, resolved_account_index)` for an
    /// explicit `account` (or the default receive account when `None`).
    ///
    /// Never returns a deposit address for the StakeShuffle `mixed` account;
    /// requests targeting `mixed` transparently fall back to the wallet's
    /// default receive account (`unmixed` or `default`) to preserve anonymity.
    #[must_use]
    pub fn current_receive_address_for_account(
        &self,
        account: Option<u32>,
    ) -> (String, String, u32) {
        let receive_acct = match account {
            Some(acct) if !self.is_mixed_account(acct) => acct,
            _ => self.default_receive_account(),
        };
        let addr = self
            .wallet
            .current_address(receive_acct)
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "Syncing address...".to_string());
        let label = self.account_receive_label(receive_acct);
        (addr, label, receive_acct)
    }

    /// Generates and persists a fresh external receive address for `account`
    /// (or the default receive account when `None`).
    ///
    /// # Errors
    /// Returns an error if `account` is the StakeShuffle `mixed` account or if
    /// address derivation fails.
    pub fn next_receive_address_for_account(
        &self,
        account: Option<u32>,
    ) -> Result<(String, String, u32), String> {
        if let Some(requested) = account
            && self.is_mixed_account(requested)
        {
            return Err(
                "Cannot receive directly into the mixed account — use unmixed to protect StakeShuffle privacy"
                    .to_string(),
            );
        }
        let acct = account.unwrap_or_else(|| self.default_receive_account());
        let ctx = Ctx::background();
        let addr = self
            .wallet
            .new_external_address(&ctx, acct, GapPolicy::Wrap)
            .map_err(|err| format!("Failed to derive new address: {err}"))?;
        self.invalidate_snapshot();
        Ok((
            addr.address().to_string(),
            self.account_receive_label(acct),
            acct,
        ))
    }

    fn account_receive_label(&self, recv_acct: u32) -> String {
        if let Ok(ar) = self.wallet.accounts()
            && let Some(acct) = ar
                .accounts
                .iter()
                .find(|a| a.properties.account_number == recv_acct)
        {
            let name = String::from_utf8_lossy(&acct.properties.account_name);
            if name.eq_ignore_ascii_case("unmixed") {
                return if self.auto_mix_enabled {
                    "Unmixed (StakeShuffle)".to_string()
                } else {
                    "Unmixed Account".to_string()
                };
            }
            if !name.is_empty() && !name.eq_ignore_ascii_case("default") {
                return name.into_owned();
            }
        }
        "Default Account".to_string()
    }

    /// Returns a human-readable relative age of the latest synced block header.
    #[must_use]
    pub fn last_block_time_label(&self) -> String {
        let (tip_hash, tip_height) = self.wallet.main_chain_tip();
        if tip_height <= 0 {
            return "Syncing...".to_string();
        }
        if let Ok(hdr) = self.wallet.block_header(&tip_hash) {
            return format_relative_timestamp(i64::from(hdr.timestamp));
        }
        "—".to_string()
    }

    /// Returns all locally saved contacts for this wallet.
    #[must_use]
    pub fn contacts(&self) -> Vec<ContactEntry> {
        self.metadata
            .lock()
            .map(|g| g.contacts.clone())
            .unwrap_or_default()
    }

    /// Creates or updates a local address book contact after validating the address
    /// against this wallet's active network.
    ///
    /// # Errors
    /// Returns an error if the label is empty, the address is invalid, or saving fails.
    pub fn upsert_contact(
        &self,
        label: &str,
        address: &str,
        note: &str,
    ) -> Result<ContactEntry, String> {
        let trimmed_addr = address.trim();
        decode_address(trimmed_addr, &self.params).map_err(|_| {
            format!(
                "Invalid {} address for contact",
                self.entry.network.display_name()
            )
        })?;
        let mut guard = self
            .metadata
            .lock()
            .map_err(|_| "Metadata lock poisoned".to_string())?;
        let entry = guard.upsert_contact(label, trimmed_addr, note)?;
        guard.save(&self.entry.dir_path)?;
        Ok(entry)
    }

    /// Removes a saved contact by exact address.
    ///
    /// # Errors
    /// Returns an error if saving metadata fails.
    pub fn delete_contact(&self, address: &str) -> Result<bool, String> {
        let mut guard = self
            .metadata
            .lock()
            .map_err(|_| "Metadata lock poisoned".to_string())?;
        let removed = guard.remove_contact(address);
        if removed {
            guard.save(&self.entry.dir_path)?;
        }
        Ok(removed)
    }

    /// Returns the local private note attached to `txid`, if any.
    #[must_use]
    pub fn tx_note(&self, txid: &str) -> Option<String> {
        self.metadata
            .lock()
            .ok()
            .and_then(|g| g.tx_note(txid).map(str::to_string))
    }

    /// Returns a snapshot of all local private transaction notes.
    #[must_use]
    pub fn all_tx_notes(&self) -> BTreeMap<String, String> {
        self.metadata
            .lock()
            .map(|g| g.tx_notes.clone())
            .unwrap_or_default()
    }

    /// Sets or clears a local private note for `txid` and persists it atomically.
    ///
    /// # Errors
    /// Returns an error if persisting metadata fails.
    pub fn set_tx_note(&self, txid: &str, note: &str) -> Result<String, String> {
        let mut guard = self
            .metadata
            .lock()
            .map_err(|_| "Metadata lock poisoned".to_string())?;
        let saved = guard.set_tx_note(txid, note);
        guard.save(&self.entry.dir_path)?;
        Ok(saved)
    }

    /// Returns the set of locally frozen UTXO outpoint keys (`"<txid>:<vout>"`).
    #[must_use]
    pub fn frozen_outpoints(&self) -> std::collections::BTreeSet<String> {
        self.metadata
            .lock()
            .map(|g| g.frozen_outpoints.clone())
            .unwrap_or_default()
    }

    /// Toggles freeze state on a UTXO outpoint key (`"<txid>:<vout>"`).
    ///
    /// # Errors
    /// Returns an error if persisting metadata fails.
    pub fn toggle_freeze_utxo(&self, outpoint_key: &str) -> Result<bool, String> {
        let mut guard = self
            .metadata
            .lock()
            .map_err(|_| "Metadata lock poisoned".to_string())?;
        let now_frozen = guard.toggle_freeze_outpoint(outpoint_key);
        guard.save(&self.entry.dir_path)?;
        Ok(now_frozen)
    }

    /// Lists all unspent eligible UTXOs across non-imported accounts, annotated
    /// with confirmations, address, mixed status, and local freeze state.
    ///
    /// # Errors
    /// Returns an error if the wallet database cannot be read.
    pub fn list_utxos(&self) -> Result<Vec<UtxoRecord>, String> {
        let accounts_res = self
            .wallet
            .accounts()
            .map_err(|err| format!("Failed to list accounts: {err}"))?;
        let frozen = self.frozen_outpoints();
        let held = self.wallet.hold_outpoints();
        let mut out = Vec::new();
        let res = self.wallet.store().view(|rtx| {
            let mut r = rtx;
            let (_, tip) = self.wallet.tx_store().main_chain_tip(&mut r)?;
            for acct in &accounts_res.accounts {
                let acct_num = acct.properties.account_number;
                if acct_num == IMPORTED_ADDR_ACCOUNT {
                    continue;
                }
                let acct_name = String::from_utf8_lossy(&acct.properties.account_name).into_owned();
                let is_mixed = acct_name.eq_ignore_ascii_case("mixed");
                let inputs = self
                    .wallet
                    .find_eligible_outputs(&mut r, &held, acct_num, 0, tip)?;
                for inp in inputs {
                    let txid = inp.outpoint.hash.to_string();
                    let vout = inp.outpoint.index;
                    let key = format!("{txid}:{vout}");
                    let short_outpoint = format!("{}:{vout}", truncate_middle(&txid, 8, 6));
                    let address =
                        extract_addrs(inp.prev_out.version, &inp.prev_out.pk_script, &self.params)
                            .1
                            .into_iter()
                            .next()
                            .map(|a| a.to_string())
                            .unwrap_or_default();
                    let confs = self
                        .wallet
                        .tx_store()
                        .tx_details(&mut r, &Hash32(inp.outpoint.hash.0))
                        .ok()
                        .map_or(0, |d| {
                            let h = d.height();
                            if h >= 0 && tip >= h {
                                u32::try_from(tip - h + 1).unwrap_or(0)
                            } else {
                                0
                            }
                        });
                    out.push(UtxoRecord {
                        frozen: frozen.contains(&key.to_ascii_lowercase()),
                        outpoint_key: key,
                        txid,
                        short_outpoint,
                        vout,
                        account_index: acct_num,
                        account_name: acct_name.clone(),
                        address,
                        amount: Atoms(inp.prev_out.value),
                        confirmations: confs,
                        is_mixed,
                    });
                }
            }
            Ok::<(), PurseAnyError>(())
        });
        drop(held);
        res.map_err(|err| format!("Failed to inspect UTXOs: {err}"))?;
        out.sort_by(|a, b| {
            b.amount
                .cmp(&a.amount)
                .then_with(|| b.confirmations.cmp(&a.confirmations))
                .then_with(|| a.outpoint_key.cmp(&b.outpoint_key))
        });
        Ok(out)
    }

    /// Lightweight lock-independent inline fee and change-routing preview for Send DCR.
    ///
    /// # Errors
    /// Returns a brief diagnostic if inputs are incomplete, invalid, or exceed available UTXOs.
    pub fn estimate_inline_send_fee(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        op_return_mode: OpReturnInputMode,
        source_account: Option<u32>,
        selected_outpoints: &[String],
    ) -> Result<(Atoms, String, String), String> {
        let parsed = parse_decred_uri(recipient_raw);
        let addr = decode_address(&parsed.address, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let amount = resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let relay_fee = self.wallet.relay_fee();
        let (version, pk_script) = addr.payment_script();
        if is_dust_p2pkh_like(amount.0, pk_script.len(), relay_fee) {
            return Err("Below network dust threshold".to_string());
        }
        let op_return_bytes = resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;
        let mut outputs = vec![TxOut {
            value: amount.0,
            version,
            pk_script,
        }];
        if let Some(ref data) = op_return_bytes {
            let op_script = build_op_return_script(data)?;
            outputs.push(TxOut {
                value: 0,
                version: 0,
                pk_script: op_script,
            });
        }
        let (acct_idx, acct_name) = self.resolve_spend_account(source_account)?;
        let change_acct = self.default_change_account(acct_idx);
        let change_label = self.account_receive_label(change_acct);
        let authored = self.author_unsigned_with_coin_control(
            &outputs,
            relay_fee,
            acct_idx,
            selected_outpoints,
            None,
        )?;
        let total_out: i64 = authored.tx.tx_out.iter().map(|o| o.value).sum();
        let fee = Atoms(authored.total_input.0.saturating_sub(total_out).max(0));
        Ok((fee, acct_name, change_label))
    }

    fn author_unsigned_with_coin_control(
        &self,
        outputs: &[TxOut],
        relay_fee: Amount,
        acct_idx: u32,
        selected_outpoints: &[String],
        change_override: Option<&mut dyn ChangeSource>,
    ) -> Result<AuthoredTx, String> {
        let frozen = self.frozen_outpoints();
        let use_custom_source = !selected_outpoints.is_empty() || !frozen.is_empty();
        let mut rng = ProcessRandom;
        let mut placeholder_change = StaticScriptChangeSource::p2pkh_placeholder();
        let change_src: Option<&mut dyn ChangeSource> = match change_override {
            Some(cs) => Some(cs),
            None => Some(&mut placeholder_change),
        };
        if !use_custom_source {
            return self
                .wallet
                .new_unsigned_transaction(
                    outputs,
                    relay_fee,
                    acct_idx,
                    1,
                    OutputSelectionAlgorithm::Default,
                    change_src,
                    None,
                    &mut rng,
                )
                .map_err(|err| sanitize_wallet_error(&err.to_string()));
        }

        let eligible = unlocked_eligible_inputs_for_wallet(&self.wallet, acct_idx, 1)?;
        let pool: Vec<PurseInput> = if !selected_outpoints.is_empty() {
            let wanted: std::collections::HashSet<String> = selected_outpoints
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
            let chosen: Vec<PurseInput> = eligible
                .into_iter()
                .filter(|inp| {
                    let key = format!("{}:{}", inp.outpoint.hash, inp.outpoint.index)
                        .to_ascii_lowercase();
                    wanted.contains(&key)
                })
                .collect();
            if chosen.is_empty() {
                return Err(
                    "Selected Coin Control UTXOs are unavailable or no longer spendable"
                        .to_string(),
                );
            }
            chosen
        } else {
            eligible
                .into_iter()
                .filter(|inp| {
                    let key = format!("{}:{}", inp.outpoint.hash, inp.outpoint.index)
                        .to_ascii_lowercase();
                    !frozen.contains(&key)
                })
                .collect()
        };

        let is_exact_selection = !selected_outpoints.is_empty();
        let mut sorted_pool = pool;
        sorted_pool.sort_by_key(|a| std::cmp::Reverse(a.prev_out.value));
        let mut source = move |target: Amount| -> Result<InputDetail, PurseAnyError> {
            const REDEEM_P2PKH_SIG_SCRIPT_SIZE: i64 = 1 + 73 + 1 + 33;
            let mut detail = InputDetail::default();
            for inp in &sorted_pool {
                detail.amount = Amount(detail.amount.0.saturating_add(inp.prev_out.value));
                detail.inputs.push(TxIn {
                    previous_out_point: inp.outpoint,
                    sequence: u32::MAX,
                    value_in: inp.prev_out.value,
                    block_height: 0,
                    block_index: u32::MAX,
                    signature_script: Vec::new(),
                });
                detail.scripts.push(inp.prev_out.pk_script.clone());
                detail
                    .redeem_script_sizes
                    .push(REDEEM_P2PKH_SIG_SCRIPT_SIZE);
                if !is_exact_selection && detail.amount >= target {
                    break;
                }
            }
            Ok(detail)
        };
        self.wallet
            .new_unsigned_transaction(
                outputs,
                relay_fee,
                acct_idx,
                1,
                OutputSelectionAlgorithm::Default,
                change_src,
                Some(&mut source as &mut dyn InputSource),
                &mut rng,
            )
            .map_err(|err| sanitize_wallet_error(&err.to_string()))
    }

    /// Authors a send preview honoring optional Coin Control UTXO selections and
    /// frozen outpoint exclusions.
    ///
    /// # Errors
    /// Returns an actionable error if locked, watch-only, invalid, or selected
    /// UTXOs cannot cover the target amount + fee.
    pub fn preview_send_with_coin_control(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        op_return_mode: OpReturnInputMode,
        source_account: Option<u32>,
        selected_outpoints: &[String],
    ) -> Result<SendPreview, String> {
        if selected_outpoints.is_empty() && self.frozen_outpoints().is_empty() {
            return self.preview_send_from_account_with_mode(
                recipient_raw,
                amount_str,
                op_return_raw,
                op_return_mode,
                source_account,
            );
        }
        if self.wallet.watching_only() && !self.is_hardware_wallet() {
            return Err("Watch-only wallets cannot sign or send transactions".to_string());
        }
        if !self.is_hardware_wallet() && self.wallet.locked() {
            return Err("Unlock wallet before sending DCR".to_string());
        }
        let parsed = parse_decred_uri(recipient_raw);
        let addr = decode_address(&parsed.address, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let amount = resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let relay_fee = self.wallet.relay_fee();
        let (version, pk_script) = addr.payment_script();
        if is_dust_p2pkh_like(amount.0, pk_script.len(), relay_fee) {
            return Err("Amount is below the Decred network dust threshold".to_string());
        }
        let op_return_bytes = resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;
        let mut outputs = vec![TxOut {
            value: amount.0,
            version,
            pk_script,
        }];
        let (op_return_hex, op_return_text) = if let Some(ref data) = op_return_bytes {
            let op_script = build_op_return_script(data)?;
            outputs.push(TxOut {
                value: 0,
                version: 0,
                pk_script: op_script,
            });
            (
                Some(encode_hex_lower(data)),
                decode_printable_op_return_utf8(data),
            )
        } else {
            (None, None)
        };
        let (acct_idx, acct_name) = self.resolve_spend_account(source_account)?;
        let authored = self.author_unsigned_with_coin_control(
            &outputs,
            relay_fee,
            acct_idx,
            selected_outpoints,
            None,
        )?;
        let total_out: i64 = authored.tx.tx_out.iter().map(|o| o.value).sum();
        let fee = authored.total_input.0.saturating_sub(total_out).max(0);
        Ok(SendPreview {
            recipient: parsed.address,
            amount,
            estimated_fee: Atoms(fee),
            source_account: acct_idx,
            source_account_name: acct_name,
            op_return_hex,
            op_return_text,
        })
    }

    /// Builds a `Send`-safe [`PreparedSendTx`] honoring optional Coin Control
    /// UTXO selections and frozen outpoint exclusions.
    ///
    /// # Errors
    /// Returns an actionable error if locked, watch-only, invalid, or insufficient.
    pub fn prepare_send_dcr_with_coin_control(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
        previewed_fee: Option<Atoms>,
        selected_outpoints: &[String],
    ) -> Result<PreparedSendTx, String> {
        if selected_outpoints.is_empty() && self.frozen_outpoints().is_empty() {
            return self.prepare_send_dcr_from_account(
                recipient_raw,
                amount_str,
                op_return_raw,
                source_account,
                previewed_fee,
            );
        }
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot send transactions".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before sending DCR".to_string());
        }
        let parsed = parse_decred_uri(recipient_raw);
        let addr = decode_address(&parsed.address, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let amount = resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let relay_fee = self.wallet.relay_fee();
        let (version, pk_script) = addr.payment_script();
        if is_dust_p2pkh_like(amount.0, pk_script.len(), relay_fee) {
            return Err("Amount is below the Decred network dust threshold".to_string());
        }
        let op_return_bytes = resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            OpReturnInputMode::Hex,
        )?;
        let mut outputs = vec![TxOut {
            value: amount.0,
            version,
            pk_script,
        }];
        if let Some(ref data) = op_return_bytes {
            let op_script = build_op_return_script(data)?;
            outputs.push(TxOut {
                value: 0,
                version: 0,
                pk_script: op_script,
            });
        }
        let (acct_idx, acct_name) = self.resolve_spend_account(source_account)?;
        let change_acct = self.default_change_account(acct_idx);
        let mut authored = self.author_unsigned_with_coin_control(
            &outputs,
            relay_fee,
            acct_idx,
            selected_outpoints,
            None,
        )?;
        if authored.change_index >= 0 {
            let chg_idx = usize::try_from(authored.change_index)
                .map_err(|_| "Invalid change output index".to_string())?;
            let ctx = Ctx::background();
            let change_addr = self
                .wallet
                .new_change_address(&ctx, change_acct)
                .map_err(|err| format!("Failed to derive change address: {err}"))?;
            let (chg_ver, chg_script) = change_addr.payment_script();
            if let Some(out) = authored.tx.tx_out.get_mut(chg_idx) {
                out.pk_script = chg_script;
                out.version = chg_ver;
            }
        }
        if let Some(expected_fee) = previewed_fee {
            let total_out: i64 = authored.tx.tx_out.iter().map(|o| o.value).sum();
            let actual_fee = authored.total_input.0.saturating_sub(total_out).max(0);
            let max_allowed = expected_fee
                .0
                .saturating_add((expected_fee.0 / 2).max(20_000));
            if actual_fee > max_allowed {
                return Err(format!(
                    "Network fee changed from {} DCR to {} DCR — review and confirm again",
                    expected_fee.format_precise(),
                    Atoms(actual_fee).format_precise()
                ));
            }
        }
        Ok(PreparedSendTx {
            wallet: Arc::clone(&self.wallet),
            authored,
            acct_name,
            amount,
            has_op_return: op_return_bytes.is_some(),
        })
    }

    /// Returns a human-readable description of the account that incoming funds
    /// on the current receive address actually route into.
    #[must_use]
    pub fn receive_account_display(&self) -> String {
        self.account_receive_label(self.default_receive_account())
    }

    /// Returns `(strict_privacy, block_explorer, network_display_name)` without
    /// rebuilding a full snapshot.
    #[must_use]
    pub fn explorer_config(&self) -> (bool, BlockExplorer, &'static str) {
        (
            self.strict_privacy,
            self.block_explorer,
            self.entry.network.display_name(),
        )
    }

    /// Returns `true` for plain watch-only wallets that have no paired hardware
    /// signer and therefore cannot build or broadcast outgoing transactions.
    #[must_use]
    pub fn is_watch_only_without_hardware(&self) -> bool {
        self.entry.watch_only && !self.is_hardware_wallet()
    }

    /// Returns the wallet's `exports/` directory path.
    #[must_use]
    pub fn wallet_exports_dir(&self) -> PathBuf {
        self.entry.dir_path.join("exports")
    }

    /// Clones the currently tracked timestamp records for off-thread export.
    #[must_use]
    pub fn timestamps_snapshot(&self) -> Vec<TimestampRecord> {
        self.timestamps.clone()
    }

    /// Updates `last_backup_label` after an off-thread [`PreparedVerifiedBackup`] completes.
    pub fn apply_verified_backup_label(&mut self, label: String) {
        self.last_backup_label = label;
        if let Ok(mut guard) = self.snapshot_cache.lock()
            && let Some(ref mut cached) = *guard
        {
            cached.snapshot.last_backup_label = self.last_backup_label.clone();
        }
    }

    /// Verifies that the wallet's staking account, mixing mode, active VSP, and
    /// ticket price still match the values the user confirmed in the ticket
    /// purchase modal.
    ///
    /// # Errors
    /// Returns an actionable error if any parameter drifted since preview.
    pub fn check_ticket_preview_binding(
        &self,
        preview: &TicketPurchasePreview,
    ) -> Result<(), String> {
        let current = self.preview_buy_tickets(preview.count)?;
        if current.source_account != preview.source_account
            || current.mixing_enabled != preview.mixing_enabled
            || current.vsp_label != preview.vsp_label
            || current.ticket_price != preview.ticket_price
        {
            return Err(
                "Staking parameters changed since preview (account, privacy mode, VSP, or ticket price) — please review and confirm again"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Toggles Strict Privacy mode.
    pub fn toggle_strict_privacy(&mut self) -> &'static str {
        self.strict_privacy = !self.strict_privacy;
        self.invalidate_snapshot();
        if self.strict_privacy {
            "Strict Privacy enabled — optional external APIs disabled"
        } else {
            "Strict Privacy disabled"
        }
    }

    /// Selects the external block explorer (`data.dcr.pw` default or `dcrdata.org`).
    pub fn set_block_explorer(&mut self, explorer: BlockExplorer) -> &'static str {
        self.block_explorer = explorer;
        self.invalidate_snapshot();
        match explorer {
            BlockExplorer::DataDcrPw => "Block explorer set to data.dcr.pw",
            BlockExplorer::DcrdataOrg => "Block explorer set to dcrdata.org",
        }
    }

    /// Applies persisted global application settings onto this wallet session,
    /// reloading Tor/SOCKS5/RPC dialers and performing at most a single sync
    /// backend restart when any network/sync option changed.
    ///
    /// # Errors
    /// Returns an error if Tor/SOCKS5 setup or restarting the sync backend fails.
    pub fn apply_settings(&mut self, settings: &AppSettings) -> Result<(), String> {
        self.apply_settings_inner(settings, false)
    }

    /// Enables chain synchronization and starts the configured sync backend.
    ///
    /// # Errors
    /// Returns an error if the active Tor dialer or sync backend fails to start.
    pub fn start_sync(&mut self) -> Result<(), String> {
        self.start_sync_enabled = true;
        self.invalidate_snapshot();
        self.restart_sync_backend()
    }

    /// Applies saved application settings before enabling chain synchronization
    /// so Tor/SOCKS5 and Strict Privacy policies are installed prior to any
    /// outbound network dial.
    ///
    /// # Errors
    /// Returns an error if Tor/SOCKS5 setup or starting the sync backend fails.
    pub fn activate_with_settings(&mut self, settings: &AppSettings) -> Result<(), String> {
        self.apply_settings_inner(settings, true)
    }

    fn apply_settings_inner(
        &mut self,
        settings: &AppSettings,
        force_start_sync: bool,
    ) -> Result<(), String> {
        let routing_changed = settings.tor_mode != self.tor_mode
            || settings.socks5_addr != self.socks5_addr
            || settings.tor_isolation != self.tor_isolation;
        let rpc_changed = settings.sync_mode != self.sync_mode
            || settings.external_rpc_addr != self.external_rpc_addr
            || settings.external_rpc_user != self.external_rpc_user
            || settings.external_rpc_cert_path != self.external_rpc_cert_path;

        self.theme = settings.theme;
        self.block_explorer = settings.block_explorer;
        self.strict_privacy = settings.strict_privacy;

        let prev_socks5 = std::mem::replace(&mut self.socks5_addr, settings.socks5_addr.clone());
        let prev_iso = std::mem::replace(&mut self.tor_isolation, settings.tor_isolation);
        let prev_rpc_addr = std::mem::replace(
            &mut self.external_rpc_addr,
            settings.external_rpc_addr.clone(),
        );
        let prev_rpc_user = std::mem::replace(
            &mut self.external_rpc_user,
            settings.external_rpc_user.clone(),
        );
        let prev_rpc_cert = std::mem::replace(
            &mut self.external_rpc_cert_path,
            settings.external_rpc_cert_path.clone(),
        );
        let prev_sync_mode = self.sync_mode;

        // Defer sync restart until both Tor routing and sync mode are configured
        // so we launch the sync backend at most once.
        let prev_enabled = self.start_sync_enabled;
        let target_enabled = force_start_sync || prev_enabled;
        self.start_sync_enabled = false;

        if let Some(ref bridge) = self.arti_bridge {
            bridge.set_stream_isolation(self.tor_isolation);
        }

        let tor_res = if settings.tor_mode != self.tor_mode {
            self.set_tor_mode(settings.tor_mode).map(|_| ())
        } else if routing_changed {
            self.active_dial_fn().map(|dial| {
                self.wallet.set_dialer(dial);
                self.rebuild_vsp_clients_for_dialer_change();
            })
        } else {
            Ok(())
        };

        if let Err(err) = tor_res {
            self.socks5_addr = prev_socks5;
            self.tor_isolation = prev_iso;
            if let Some(ref bridge) = self.arti_bridge {
                bridge.set_stream_isolation(prev_iso);
            }
            self.external_rpc_addr = prev_rpc_addr;
            self.external_rpc_user = prev_rpc_user;
            self.external_rpc_cert_path = prev_rpc_cert;
            self.start_sync_enabled = prev_enabled;
            self.invalidate_snapshot();
            return Err(err);
        }

        self.sync_mode = settings.sync_mode;
        self.start_sync_enabled = target_enabled;
        self.invalidate_snapshot();

        if target_enabled
            && (force_start_sync || routing_changed || rpc_changed)
            && let Err(err) = self.restart_sync_backend()
        {
            self.sync_mode = prev_sync_mode;
            self.external_rpc_addr = prev_rpc_addr;
            self.external_rpc_user = prev_rpc_user;
            self.external_rpc_cert_path = prev_rpc_cert;
            self.invalidate_snapshot();
            return Err(err);
        }
        Ok(())
    }

    fn build_dial_fn_for_config(
        &self,
        tor_mode: TorMode,
        socks5_addr: &str,
        tor_isolation: bool,
    ) -> Result<Option<DialFn>, String> {
        match tor_mode {
            TorMode::Direct => Ok(None),
            TorMode::BuiltInArti => {
                let bridge = self.arti_bridge.as_ref().ok_or_else(|| {
                    "Built-In Tor (Arti) is not running — clearnet blocked".to_string()
                })?;
                Ok(Some(bridge.dial_fn()))
            }
            TorMode::ExternalSocks5 => {
                let addr = socks5_addr.trim();
                if addr.is_empty() || !addr.contains(':') {
                    return Err(
                        "External SOCKS5 proxy address must be in host:port format".to_string()
                    );
                }
                let proxy = SocksProxy {
                    addr: addr.to_string(),
                    username: String::new(),
                    password: String::new(),
                    tor_isolation,
                    circuit_limit: 32,
                };
                Ok(Some(build_dial_fn(Some(proxy))))
            }
        }
    }

    /// Returns the active [`DialFn`] matching the wallet's Tor / SOCKS5 policy.
    ///
    /// When Built-In Tor (Arti) is selected, returns a **fail-closed** dialer
    /// that refuses all non-local dials until Arti completes bootstrapping.
    ///
    /// # Errors
    /// Returns an error if Built-In Tor is selected but the bridge is not running,
    /// or if the configured SOCKS5 address is empty.
    pub fn active_dial_fn(&self) -> Result<Option<DialFn>, String> {
        self.build_dial_fn_for_config(self.tor_mode, &self.socks5_addr, self.tor_isolation)
    }

    /// Rebuilds cached VSP clients and restarts the ticket buyer whenever the
    /// wallet's outbound Tor/SOCKS5 dialer changes so no VSP requests leak over
    /// a stale clearnet or previous-proxy dialer.
    fn rebuild_vsp_clients_for_dialer_change(&mut self) {
        self.dialer_epoch = self.dialer_epoch.saturating_add(1);
        for (_, client) in self.extra_vsp_clients.drain() {
            client.stop();
        }
        self.active_vsp_client = None;
        self.wallet.stop_vsp_clients();

        if let Some(listing) = self.active_vsp.clone() {
            let (fee_acct, _) = self.default_staking_account();
            let change_acct = self.default_change_account(fee_acct);
            if let Ok(client) = self.ensure_vsp_client_for_policy(&listing, fee_acct, change_acct) {
                self.active_vsp_client = Some(client);
            }
        }
        if self.tb_cancel.is_some() || (self.auto_staking_enabled && !self.wallet.locked()) {
            self.stop_ticket_buyer();
            if self.auto_staking_enabled
                && !self.wallet.locked()
                && (!self.requires_vsp() || self.active_vsp_client.is_some())
            {
                let _ = self.start_ticket_buyer();
            }
        }
    }

    /// Switches network privacy routing (`Direct`, `BuiltInArti`, or `ExternalSocks5`),
    /// validating and starting the target transport BEFORE mutating session state
    /// or tearing down an existing bridge, updating `Wallet::set_dialer`,
    /// rebuilding VSP clients/ticket buyer for the new dialer epoch, and
    /// restarting the active sync backend so no clearnet sockets linger.
    ///
    /// # Errors
    /// Returns an error if the target transport cannot be validated or started.
    pub fn set_tor_mode(&mut self, mode: TorMode) -> Result<String, String> {
        if mode == self.tor_mode && (mode != TorMode::BuiltInArti || self.arti_bridge.is_some()) {
            return Ok(match mode {
                TorMode::Direct => "Network routing already set to Direct".to_string(),
                TorMode::BuiltInArti => "Built-In Tor (Arti) is already active".to_string(),
                TorMode::ExternalSocks5 => {
                    let iso = if self.tor_isolation { "on" } else { "off" };
                    format!(
                        "External SOCKS5 proxy already active ({} · stream isolation {iso})",
                        self.socks5_addr
                    )
                }
            });
        }

        let prev_mode = self.tor_mode;
        match mode {
            TorMode::Direct => {
                self.tor_mode = TorMode::Direct;
                if let Some(mut bridge) = self.arti_bridge.take() {
                    bridge.shutdown();
                }
                self.wallet.set_dialer(None);
                self.rebuild_vsp_clients_for_dialer_change();
                self.restart_sync_backend()?;
                Ok("Network routing set to Direct".to_string())
            }
            TorMode::BuiltInArti => {
                // Start Arti BEFORE mutating self.tor_mode; if moving away from
                // clearnet fails, fail closed by stopping clearnet sync so we do
                // not silently continue dialing clearnet.
                if self.arti_bridge.is_none() {
                    let tor_dir = self.app_root_dir().join("arti");
                    match ArtiBridge::start(tor_dir, self.on_update.clone()) {
                        Ok(bridge) => {
                            bridge.set_stream_isolation(self.tor_isolation);
                            self.arti_bridge = Some(bridge);
                        }
                        Err(err) => {
                            if prev_mode == TorMode::Direct {
                                self.stop_sync_backend();
                            }
                            self.invalidate_snapshot();
                            return Err(err);
                        }
                    }
                } else if let Some(ref bridge) = self.arti_bridge {
                    bridge.set_stream_isolation(self.tor_isolation);
                }
                let dial = self.build_dial_fn_for_config(
                    TorMode::BuiltInArti,
                    &self.socks5_addr,
                    self.tor_isolation,
                )?;
                self.tor_mode = TorMode::BuiltInArti;
                self.wallet.set_dialer(dial);
                self.rebuild_vsp_clients_for_dialer_change();
                if let Err(err) = self.restart_sync_backend() {
                    self.invalidate_snapshot();
                    return Err(err);
                }
                let addr = self
                    .arti_bridge
                    .as_ref()
                    .map(|b| b.socks_addr().to_string())
                    .unwrap_or_else(|| "127.0.0.1".to_string());
                Ok(format!(
                    "Built-In Tor (Arti) bootstrapping on {addr} — fail-closed clearnet guard active"
                ))
            }
            TorMode::ExternalSocks5 => {
                // Validate SOCKS5 address and build dialer BEFORE shutting down any active ArtiBridge.
                let dial = self.build_dial_fn_for_config(
                    TorMode::ExternalSocks5,
                    &self.socks5_addr,
                    self.tor_isolation,
                )?;
                if let Some(mut bridge) = self.arti_bridge.take() {
                    bridge.shutdown();
                }
                self.tor_mode = TorMode::ExternalSocks5;
                self.wallet.set_dialer(dial);
                self.rebuild_vsp_clients_for_dialer_change();
                self.restart_sync_backend()?;
                let iso = if self.tor_isolation { "on" } else { "off" };
                Ok(format!(
                    "External SOCKS5 proxy active ({} · stream isolation {iso})",
                    self.socks5_addr
                ))
            }
        }
    }

    /// Updates the external SOCKS5 proxy `host:port` and reloads the dialer if active.
    ///
    /// # Errors
    /// Returns an error if the address is missing a `host:port` separator or reload fails.
    pub fn set_socks5_addr(&mut self, addr: &str) -> Result<String, String> {
        let trimmed = addr.trim();
        if !trimmed.contains(':') {
            return Err(
                "SOCKS5 proxy address must be in host:port format (e.g. 127.0.0.1:9050)"
                    .to_string(),
            );
        }
        if trimmed == self.socks5_addr {
            return Ok(format!("SOCKS5 proxy address unchanged ({trimmed})"));
        }
        let prev_addr = self.socks5_addr.clone();
        if self.tor_mode == TorMode::ExternalSocks5 {
            let new_dial = self.build_dial_fn_for_config(
                TorMode::ExternalSocks5,
                trimmed,
                self.tor_isolation,
            )?;
            self.socks5_addr = trimmed.to_string();
            self.wallet.set_dialer(new_dial);
            if let Err(err) = self.restart_sync_backend() {
                self.socks5_addr = prev_addr;
                if let Ok(old_dial) = self.active_dial_fn() {
                    self.wallet.set_dialer(old_dial);
                }
                let _ = self.restart_sync_backend();
                self.invalidate_snapshot();
                return Err(err);
            }
            self.rebuild_vsp_clients_for_dialer_change();
        } else {
            self.socks5_addr = trimmed.to_string();
        }
        self.invalidate_snapshot();
        Ok(format!("SOCKS5 proxy address saved ({trimmed})"))
    }

    /// Toggles Tor Stream Isolation for both Built-In Tor (Arti) and External SOCKS5,
    /// reloading the active dialer, VSP clients, and sync backend as needed with
    /// full rollback on failure.
    ///
    /// # Errors
    /// Returns an error if reloading the active proxy dialer or sync backend fails.
    pub fn toggle_tor_isolation(&mut self) -> Result<&'static str, String> {
        let prev_iso = self.tor_isolation;
        let next_iso = !prev_iso;
        if self.tor_mode == TorMode::ExternalSocks5 {
            let new_dial = self.build_dial_fn_for_config(
                TorMode::ExternalSocks5,
                &self.socks5_addr,
                next_iso,
            )?;
            self.tor_isolation = next_iso;
            self.wallet.set_dialer(new_dial);
            if let Err(err) = self.restart_sync_backend() {
                self.tor_isolation = prev_iso;
                if let Ok(old_dial) = self.active_dial_fn() {
                    self.wallet.set_dialer(old_dial);
                }
                let _ = self.restart_sync_backend();
                self.invalidate_snapshot();
                return Err(err);
            }
            self.rebuild_vsp_clients_for_dialer_change();
        } else {
            self.tor_isolation = next_iso;
            if let Some(ref bridge) = self.arti_bridge {
                bridge.set_stream_isolation(next_iso);
            }
        }
        self.invalidate_snapshot();
        if self.tor_isolation {
            Ok("Tor Stream Isolation enabled")
        } else {
            Ok("Tor Stream Isolation disabled")
        }
    }

    /// Switches the chain synchronization backend (`Spv`, `ManagedDcroxide`, or `ExternalRpc`).
    ///
    /// # Errors
    /// Returns an error if the requested backend cannot be launched (e.g., `dcroxide` not installed).
    pub fn set_sync_mode(&mut self, mode: SyncBackendMode) -> Result<String, String> {
        if mode == self.sync_mode {
            return Ok(match mode {
                SyncBackendMode::Spv => "Sync backend is already Built-In SPV".to_string(),
                SyncBackendMode::ManagedDcroxide => {
                    "Sync backend is already Managed dcroxide full node".to_string()
                }
                SyncBackendMode::ExternalRpc => {
                    format!(
                        "Sync backend is already External RPC ({})",
                        self.external_rpc_addr
                    )
                }
            });
        }
        let prev = self.sync_mode;
        self.sync_mode = mode;
        if let Err(err) = self.restart_sync_backend() {
            self.sync_mode = prev;
            let _ = self.restart_sync_backend();
            return Err(err);
        }
        Ok(match mode {
            SyncBackendMode::Spv => "Sync backend switched to Built-In SPV".to_string(),
            SyncBackendMode::ManagedDcroxide => {
                "Managed dcroxide full node launched — connecting over loopback TLS RPC".to_string()
            }
            SyncBackendMode::ExternalRpc => {
                format!(
                    "Sync backend switched to External RPC ({})",
                    self.external_rpc_addr
                )
            }
        })
    }

    /// Updates external `dcroxide`/`dcrd` RPC connection parameters.
    ///
    /// # Errors
    /// Returns an error if `addr` is empty or a configured `rpc.cert` path cannot be read.
    pub fn set_external_rpc(
        &mut self,
        addr: &str,
        user: &str,
        pass: &str,
        cert_path: &str,
    ) -> Result<String, String> {
        let trimmed = addr.trim();
        if trimmed.is_empty() {
            return Err("External RPC host:port cannot be empty".to_string());
        }
        let user_trimmed = user.trim();
        let cert_trimmed = cert_path.trim();
        if trimmed == self.external_rpc_addr
            && user_trimmed == self.external_rpc_user
            && pass == self.external_rpc_pass.as_str()
            && cert_trimmed == self.external_rpc_cert_path
        {
            return Ok(format!("External RPC endpoint unchanged ({trimmed})"));
        }
        let _ = resolve_external_rpc_tls(trimmed, cert_trimmed)?;
        let prev_addr = std::mem::replace(&mut self.external_rpc_addr, trimmed.to_string());
        let prev_user = std::mem::replace(&mut self.external_rpc_user, user_trimmed.to_string());
        let prev_pass = std::mem::replace(
            &mut self.external_rpc_pass,
            Zeroizing::new(pass.to_string()),
        );
        let prev_cert =
            std::mem::replace(&mut self.external_rpc_cert_path, cert_trimmed.to_string());
        if self.sync_mode == SyncBackendMode::ExternalRpc
            && let Err(err) = self.restart_sync_backend()
        {
            self.external_rpc_addr = prev_addr;
            self.external_rpc_user = prev_user;
            self.external_rpc_pass = prev_pass;
            self.external_rpc_cert_path = prev_cert;
            let _ = self.restart_sync_backend();
            self.invalidate_snapshot();
            return Err(err);
        }
        self.invalidate_snapshot();
        Ok(format!("External RPC endpoint configured ({trimmed})"))
    }

    /// Returns whether this session currently has a fetched DCR/USD exchange rate.
    #[must_use]
    pub fn has_exchange_rate(&self) -> bool {
        self.usd_cents_per_dcr > 0
    }

    /// Prepares a `Send`-safe dialer for refreshing the optional DCR/USD spot price
    /// off the UI thread. Strictly disabled in Strict Privacy Mode.
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode or if the active dialer is unavailable.
    pub fn prepare_exchange_rate_refresh(&self) -> Result<Option<DialFn>, String> {
        if self.strict_privacy {
            return Err("Exchange rate lookups are disabled in Strict Privacy Mode".to_string());
        }
        self.active_dial_fn()
    }

    /// Applies a freshly fetched DCR/USD spot price (in USD cents) to this session.
    pub fn apply_exchange_rate(&mut self, cents: u64) -> String {
        self.usd_cents_per_dcr = cents;
        self.invalidate_snapshot();
        format!(
            "Updated DCR/USD rate: ${}.{:02}",
            format_with_commas(cents / 100),
            cents % 100
        )
    }

    /// Refreshes the optional DCR/USD spot price over the active [`DialFn`].
    /// Strictly disabled in Strict Privacy Mode.
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode or if price lookup fails.
    pub fn refresh_exchange_rate(&mut self) -> Result<String, String> {
        let dial = self.prepare_exchange_rate_refresh()?;
        let cents = fetch_dcr_usd_cents(dial.as_ref())?;
        Ok(self.apply_exchange_rate(cents))
    }

    /// Returns recent diagnostic log lines from the wallet log file, managed
    /// `dcroxide` node, and embedded Arti Tor bridge for display in Tools.
    pub fn diagnostic_logs(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        let app_root = self.app_root_dir();
        let wallet_log = PERSISTENT_LOG_PATH
            .get()
            .cloned()
            .unwrap_or_else(|| log_file_path(&app_root));
        lines.push(format!("[log] {}", wallet_log.display()));
        if let Some(ref bridge) = self.arti_bridge {
            let st = bridge.status();
            lines.push(format!(
                "[arti] {} ({}% · loopback {})",
                st.stage,
                st.bootstrap_pct,
                bridge.socks_addr()
            ));
        }
        if let Some(ref mut node) = self.managed_node {
            let st = node.telemetry_snapshot();
            let net = self.entry.network.dir_name();
            let node_log = app_root
                .join("dcroxide")
                .join(net)
                .join("logs")
                .join(net)
                .join("dcroxide.log");
            lines.push(format!("[node-log] {}", node_log.display()));
            lines.push(format!(
                "[node] {} (rpc {} · running={})",
                st.stage, st.rpc_addr, st.running
            ));
            for l in node.recent_logs_tail(24) {
                lines.push(l);
            }
        } else {
            let sync = self
                .sync_state
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            lines.push(format!(
                "[spv] {} ({} peers · height #{})",
                sync.stage,
                format_with_commas(u64::from(sync.peer_count)),
                format_with_commas(u64::from(sync.block_height))
            ));
        }
        for line in read_tail_non_empty_lines(&wallet_log, 24) {
            lines.push(line);
        }
        lines
    }

    fn app_root_dir(&self) -> PathBuf {
        self.entry
            .dir_path
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.entry.dir_path.clone())
    }

    fn stop_sync_backend(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        if let Some(handle) = self.recovery_rescan_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.sync_thread.take() {
            let _ = handle.join();
        }
        if let Some(mut node) = self.managed_node.take() {
            node.stop();
        }
    }

    fn restart_sync_backend(&mut self) -> Result<(), String> {
        self.stop_sync_backend();
        self.invalidate_snapshot();
        if !self.start_sync_enabled {
            return Ok(());
        }
        // If standalone StakeShuffle mixing started before sync was enabled, stop
        // its standalone `Wallet::run` thread so the sync backend's mixing hook
        // becomes the sole owner of `wallet.mix_client`.
        let resume_mix_driver = self.mix_client_thread.is_some();
        if resume_mix_driver {
            self.stop_mix_workers();
            if self.auto_mix_enabled && !self.mix_paused && !self.wallet.locked() {
                let _ = self.start_mix_workers();
            }
        }

        let dial = self.active_dial_fn()?;
        let (ctx, cancel) = Ctx::background().with_cancel();

        match self.sync_mode {
            SyncBackendMode::Spv => {
                if let Ok(mut g) = self.sync_state.lock() {
                    g.synced = false;
                    g.stage = match self.tor_mode {
                        TorMode::BuiltInArti => {
                            "SPV waiting for Built-In Tor (Arti)...".to_string()
                        }
                        TorMode::ExternalSocks5 => {
                            format!("SPV connecting via SOCKS5 ({})...", self.socks5_addr)
                        }
                        TorMode::Direct => "Connecting to SPV peers...".to_string(),
                    };
                }
                let thread = spawn_spv_thread(
                    ctx.clone(),
                    self.entry.dir_path.clone(),
                    Arc::clone(&self.wallet),
                    Arc::clone(&self.sync_state),
                    Arc::clone(&self.snapshot_gen),
                    dial,
                    self.on_update.clone(),
                );
                let recovery = if !watch_all_rescan_marker_exists(&self.entry.dir_path) {
                    spawn_watch_all_recovery_rescan_thread(
                        ctx,
                        self.entry.dir_path.clone(),
                        Arc::clone(&self.wallet),
                        Arc::clone(&self.sync_state),
                        Arc::clone(&self.snapshot_gen),
                        Arc::clone(&self.rescan_in_progress),
                        self.on_update.clone(),
                    )
                } else {
                    None
                };
                self.cancel = Some(cancel);
                self.sync_thread = thread;
                self.recovery_rescan_thread = recovery;
                Ok(())
            }
            SyncBackendMode::ManagedDcroxide => {
                let socks_proxy = match self.tor_mode {
                    TorMode::Direct => None,
                    TorMode::BuiltInArti => self.arti_bridge.as_ref().map(|b| {
                        (
                            b.socks_addr().to_string(),
                            "dcroxide".to_string(),
                            b.auth_secret().to_string(),
                        )
                    }),
                    TorMode::ExternalSocks5 => {
                        Some((self.socks5_addr.clone(), String::new(), String::new()))
                    }
                };
                let cfg = ManagedNodeConfig {
                    binary_path: None,
                    data_dir: self
                        .app_root_dir()
                        .join("dcroxide")
                        .join(self.entry.network.dir_name()),
                    network: self.entry.network.dir_name().to_string(),
                    socks_proxy,
                    tor_isolation: self.tor_mode == TorMode::ExternalSocks5 && self.tor_isolation,
                };
                let mut supervisor = ManagedNodeSupervisor::start(cfg, self.on_update.clone())?;
                let st = supervisor.status();
                let default_port = default_rpc_port(self.entry.network).to_string();
                let rpc_addr = st.rpc_addr.clone();
                let rpc_user = st.rpc_user.clone();
                let rpc_pass = st.rpc_pass.clone();
                let cert_path = st.cert_path.clone();

                if let Ok(mut g) = self.sync_state.lock() {
                    g.synced = false;
                    g.peer_count = 1;
                    g.stage = format!("Connecting to managed {} ({rpc_addr})...", st.binary_name);
                }

                let cert_ctx = ctx.clone();
                let recovery_ctx = ctx.clone();
                let thread = spawn_rpc_sync_thread(
                    ctx,
                    Arc::clone(&self.wallet),
                    Arc::clone(&self.sync_state),
                    Arc::clone(&self.snapshot_gen),
                    self.on_update.clone(),
                    move || {
                        let mut ca = fs::read(&cert_path).unwrap_or_default();
                        if ca.is_empty() {
                            for _ in 0..60 {
                                if cert_ctx.is_done() {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(50));
                                ca = fs::read(&cert_path).unwrap_or_default();
                                if !ca.is_empty() {
                                    break;
                                }
                            }
                        }
                        RpcOptions {
                            address: rpc_addr.clone(),
                            default_port: default_port.clone(),
                            user: rpc_user.clone(),
                            pass: rpc_pass.clone(),
                            dial: None,
                            ca,
                            client_cert: Vec::new(),
                            client_key: Vec::new(),
                            insecure: false,
                            ..RpcOptions::default()
                        }
                    },
                );
                let recovery = if !watch_all_rescan_marker_exists(&self.entry.dir_path) {
                    spawn_watch_all_recovery_rescan_thread(
                        recovery_ctx,
                        self.entry.dir_path.clone(),
                        Arc::clone(&self.wallet),
                        Arc::clone(&self.sync_state),
                        Arc::clone(&self.snapshot_gen),
                        Arc::clone(&self.rescan_in_progress),
                        self.on_update.clone(),
                    )
                } else {
                    None
                };
                self.managed_node = Some(supervisor);
                self.cancel = Some(cancel);
                self.sync_thread = thread;
                self.recovery_rescan_thread = recovery;
                Ok(())
            }
            SyncBackendMode::ExternalRpc => {
                let rpc_addr = self.external_rpc_addr.clone();
                let default_port = default_rpc_port(self.entry.network).to_string();
                let rpc_user = self.external_rpc_user.clone();
                let rpc_pass = self.external_rpc_pass.clone();
                let cert_path = self.external_rpc_cert_path.clone();
                let (ca, insecure) = resolve_external_rpc_tls(&rpc_addr, &cert_path)?;

                if let Ok(mut g) = self.sync_state.lock() {
                    g.synced = false;
                    g.peer_count = 1;
                    g.stage = format!("Connecting to External RPC ({rpc_addr})...");
                }

                let recovery_ctx = ctx.clone();
                let thread = spawn_rpc_sync_thread(
                    ctx,
                    Arc::clone(&self.wallet),
                    Arc::clone(&self.sync_state),
                    Arc::clone(&self.snapshot_gen),
                    self.on_update.clone(),
                    move || RpcOptions {
                        address: rpc_addr.clone(),
                        default_port: default_port.clone(),
                        user: rpc_user.clone(),
                        pass: rpc_pass.as_str().to_string(),
                        dial: dial.clone(),
                        ca: ca.clone(),
                        client_cert: Vec::new(),
                        client_key: Vec::new(),
                        insecure,
                        ..RpcOptions::default()
                    },
                );
                let recovery = if !watch_all_rescan_marker_exists(&self.entry.dir_path) {
                    spawn_watch_all_recovery_rescan_thread(
                        recovery_ctx,
                        self.entry.dir_path.clone(),
                        Arc::clone(&self.wallet),
                        Arc::clone(&self.sync_state),
                        Arc::clone(&self.snapshot_gen),
                        Arc::clone(&self.rescan_in_progress),
                        self.on_update.clone(),
                    )
                } else {
                    None
                };
                self.cancel = Some(cancel);
                self.sync_thread = thread;
                self.recovery_rescan_thread = recovery;
                Ok(())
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
        self.cached_passphrase = Some(secret);

        let mut resumed = Vec::new();
        let mut waiting_for_vsp = false;
        if self.auto_mix_enabled
            && let Ok((mixed_acct, unmixed_acct)) = self.ensure_privacy_accounts()
        {
            let _ = self.refresh_active_vsp_policy_for_accounts(mixed_acct, unmixed_acct);
            if !self.mix_paused
                && self
                    .start_mix_workers_with_accounts(mixed_acct, unmixed_acct)
                    .is_ok()
            {
                resumed.push("StakeShuffle");
            }
        }
        if self.auto_staking_enabled {
            if self.requires_vsp() && self.active_vsp_client.is_none() {
                waiting_for_vsp = true;
            } else if self.start_ticket_buyer().is_ok() {
                resumed.push("Auto-Staking");
            }
        }
        self.invalidate_snapshot();
        if waiting_for_vsp {
            if resumed.is_empty() {
                return Ok("Wallet unlocked — connecting VSP before resuming Auto-Staking");
            }
            return Ok(
                "Wallet unlocked — StakeShuffle resumed; connecting VSP before Auto-Staking",
            );
        }
        if !resumed.is_empty() {
            return Ok("Wallet unlocked — background automation resumed");
        }
        Ok("Wallet unlocked")
    }

    /// Locks the wallet immediately, stopping StakeShuffle & Auto-Staking
    /// workers and wiping decrypted keys and cached passphrase from memory.
    pub fn lock(&mut self) -> &'static str {
        self.stop_ticket_buyer();
        self.stop_mix_workers();
        self.cached_passphrase = None;
        self.wallet.lock();
        self.invalidate_snapshot();
        if self.auto_mix_enabled || self.auto_staking_enabled {
            "Wallet locked — background mixing and auto-staking paused"
        } else {
            "Wallet locked"
        }
    }

    fn persist_meta(&self) -> Result<(), String> {
        WalletRegistry::write_wallet_meta_extended(
            &self.entry.dir_path,
            &self.entry.name,
            self.entry.watch_only,
            self.auto_mix_enabled,
            self.auto_staking_enabled,
            self.liquid_reserve.0,
            self.entry.hardware_vendor.as_deref(),
            self.entry.hardware_model.as_deref(),
            self.entry.hardware_account,
            self.entry.hardware_transport.as_deref(),
            self.entry.preferred_vsp_url.as_deref(),
        )
    }

    fn sort_vsp_listings(listings: &mut [VspListing]) {
        listings.sort_by(|a, b| {
            b.accepting_tickets
                .cmp(&a.accepting_tickets)
                .then_with(|| a.fee_percent.total_cmp(&b.fee_percent))
                .then_with(|| b.uptime.total_cmp(&a.uptime))
                .then_with(|| a.host.cmp(&b.host))
        });
    }

    /// Returns whether this wallet's network requires a VSP to vote tickets
    /// (true on Mainnet and Testnet3; false on Simnet).
    #[must_use]
    pub fn requires_vsp(&self) -> bool {
        self.entry.network != NetworkKind::Simnet
    }

    /// Returns whether an active VSP client is currently connected.
    #[must_use]
    pub fn has_active_vsp(&self) -> bool {
        self.active_vsp_client.is_some()
    }

    /// Returns whether public VSP directory listings have been loaded for this session.
    #[must_use]
    pub fn has_discovered_vsps(&self) -> bool {
        !self.discovered_vsps.is_empty()
    }

    /// Returns whether Auto-Staking is enabled in wallet preferences.
    #[must_use]
    pub fn is_auto_staking_enabled(&self) -> bool {
        self.auto_staking_enabled
    }

    /// Returns whether the wallet is currently locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.wallet.locked()
    }

    /// Returns whether the wallet has finished initial sync.
    #[must_use]
    pub fn is_synced(&self) -> bool {
        self.sync_state.lock().map(|g| g.synced).unwrap_or(false)
    }

    /// Returns whether configured Tor routing (if built-in Arti) is ready for HTTP requests.
    #[must_use]
    pub fn is_tor_ready(&self) -> bool {
        if self.tor_mode != TorMode::BuiltInArti {
            return true;
        }
        self.arti_bridge.as_ref().is_some_and(ArtiBridge::is_ready)
    }

    /// Prepares a `Send`-safe background VSP directory/pinned-VSP sync handle.
    ///
    /// # Errors
    /// Returns an error on Simnet or if the configured Tor/SOCKS5 dialer cannot be built.
    pub fn prepare_vsp_sync(&self) -> Result<PreparedVspSync, String> {
        self.prepare_vsp_sync_inner(true)
    }

    fn prepare_vsp_sync_inner(&self, fetch_directory: bool) -> Result<PreparedVspSync, String> {
        if !self.requires_vsp() {
            return Err(
                "Simnet has no public VSP directory — enter a local vspd URL in Choose VSP"
                    .to_string(),
            );
        }
        let dial = self.active_dial_fn()?;
        Ok(PreparedVspSync {
            network: self.entry.network.dir_name().to_string(),
            auto_vsp: self.auto_vsp,
            preferred_vsp_url: self.entry.preferred_vsp_url.clone(),
            custom_url: None,
            selected_listing: None,
            fetch_directory,
            dial,
        })
    }

    /// Prepares a `Send`-safe background `/api/v3/vspinfo` lookup for a user-selected
    /// VSP from the loaded directory whose `pub_key` has not yet been fetched.
    ///
    /// # Errors
    /// Returns an error if the index is out of range, the VSP is closed, or the
    /// configured dialer cannot be initialized.
    pub fn prepare_select_vsp(&self, index: usize) -> Result<PreparedVspSync, String> {
        let Some(listing) = self.discovered_vsps.get(index).cloned() else {
            return Err("Selected VSP not found — refresh the VSP directory".to_string());
        };
        if !listing.accepting_tickets {
            return Err(format!(
                "VSP {} is currently closed to new tickets",
                listing.host
            ));
        }
        let dial = self.active_dial_fn()?;
        Ok(PreparedVspSync {
            network: self.entry.network.dir_name().to_string(),
            auto_vsp: false,
            preferred_vsp_url: Some(listing.url.clone()),
            custom_url: None,
            selected_listing: Some(listing),
            fetch_directory: false,
            dial,
        })
    }

    /// Prepares a `Send`-safe background custom VSP `/api/v3/vspinfo` probe.
    ///
    /// # Errors
    /// Returns an error if the URL is empty or the dialer cannot be initialized.
    pub fn prepare_custom_vsp(&self, vsp_url: &str) -> Result<PreparedVspSync, String> {
        let trimmed = vsp_url.trim();
        if trimmed.is_empty() {
            return Err("Enter a VSP URL (e.g. https://your-vsp.example.org)".to_string());
        }
        let dial = self.active_dial_fn()?;
        Ok(PreparedVspSync {
            network: self.entry.network.dir_name().to_string(),
            auto_vsp: false,
            preferred_vsp_url: None,
            custom_url: Some(trimmed.to_string()),
            selected_listing: None,
            fetch_directory: false,
            dial,
        })
    }

    /// Prepares a background VSP ticket sync for the currently active VSP client.
    #[must_use]
    pub fn prepare_vsp_ticket_sync(&self) -> Option<PreparedVspTicketSync> {
        let client = self.active_vsp_client.clone()?;
        Some(PreparedVspTicketSync {
            wallet: Arc::clone(&self.wallet),
            client,
            on_update: self.on_update.clone(),
            ctx: Ctx::background(),
        })
    }

    /// Applies the outcome of a background VSP sync to this session without doing
    /// blocking network I/O on the calling thread, returning a user-facing summary
    /// and an optional [`PreparedVspTicketSync`] job for background ticket fee sync.
    ///
    /// # Errors
    /// Returns an error if local VSP client registration or metadata persistence fails.
    pub fn apply_vsp_sync(
        &mut self,
        outcome: VspSyncOutcome,
    ) -> Result<(String, Option<PreparedVspTicketSync>), String> {
        let chosen = outcome.chosen;
        let host = chosen.host.clone();
        let fee = chosen.fee_percent;
        let uptime = chosen.uptime * 100.0;

        if outcome.is_custom || outcome.pin_selected {
            self.activate_vsp_listing(chosen.clone())?;
            self.auto_vsp = false;
            self.entry.preferred_vsp_url = Some(chosen.url.clone());
            if let Some(existing) = self
                .discovered_vsps
                .iter_mut()
                .find(|v| v.host.eq_ignore_ascii_case(&host))
            {
                *existing = chosen;
            } else {
                self.discovered_vsps.push(chosen);
            }
            self.persist_meta()?;
            self.invalidate_snapshot();
            let ticket_sync = self.prepare_vsp_ticket_sync();
            let msg = if outcome.pin_selected {
                format!("Selected VSP {host} ({fee:.1}% fee · {uptime:.2}% uptime)")
            } else {
                format!("Configured VSP {host} ({fee:.1}% fee)")
            };
            return Ok((msg, ticket_sync));
        }

        if !outcome.listings.is_empty() {
            self.discovered_vsps = outcome.listings;
        }
        self.activate_vsp_listing(chosen)?;
        self.invalidate_snapshot();
        let ticket_sync = self.prepare_vsp_ticket_sync();
        let msg = if self.discovered_vsps.len() > 1 {
            format!(
                "Loaded {} Decred VSPs · Active: {host} ({fee:.1}% fee · {uptime:.2}% uptime)",
                self.discovered_vsps.len()
            )
        } else {
            format!("Connected VSP {host} ({fee:.1}% fee · {uptime:.2}% uptime)")
        };
        Ok((msg, ticket_sync))
    }

    /// Selects a specific VSP locally when its `pub_key` is already cached, or
    /// returns `Ok(None)` when the caller should run [`Self::prepare_select_vsp`]
    /// off the GUI thread to fetch `/api/v3/vspinfo`.
    ///
    /// # Errors
    /// Returns an error if the index is out of range, the VSP is closed, or
    /// client registration fails.
    pub fn select_vsp_local(
        &mut self,
        index: usize,
    ) -> Result<Option<(String, Option<PreparedVspTicketSync>)>, String> {
        let Some(listing) = self.discovered_vsps.get(index).cloned() else {
            return Err("Selected VSP not found — refresh the VSP directory".to_string());
        };
        if !listing.accepting_tickets {
            return Err(format!(
                "VSP {} is currently closed to new tickets",
                listing.host
            ));
        }
        if listing.pub_key.trim().is_empty() {
            return Ok(None);
        }
        let host = listing.host.clone();
        let fee = listing.fee_percent;
        let uptime = listing.uptime * 100.0;
        self.activate_vsp_listing(listing.clone())?;
        self.auto_vsp = false;
        self.entry.preferred_vsp_url = Some(listing.url);
        self.persist_meta()?;
        self.invalidate_snapshot();
        let ticket_sync = self.prepare_vsp_ticket_sync();
        Ok(Some((
            format!("Selected VSP {host} ({fee:.1}% fee · {uptime:.2}% uptime)"),
            ticket_sync,
        )))
    }

    /// Re-enables Auto-VSP locally if listings are already loaded with a cached
    /// `pub_key` on the best provider, or returns `Ok(None)` when the caller
    /// should run [`Self::prepare_vsp_sync`] off-thread.
    ///
    /// # Errors
    /// Returns an error if selection, activation, or metadata persistence fails.
    pub fn enable_auto_vsp_local(
        &mut self,
    ) -> Result<Option<(String, Option<PreparedVspTicketSync>)>, String> {
        let best_opt = select_best_vsp(&self.discovered_vsps).cloned();
        let Some(best) = best_opt else {
            self.auto_vsp = true;
            self.entry.preferred_vsp_url = None;
            self.persist_meta()?;
            self.invalidate_snapshot();
            return Ok(None);
        };
        if best.pub_key.trim().is_empty() {
            self.auto_vsp = true;
            self.entry.preferred_vsp_url = None;
            self.persist_meta()?;
            self.invalidate_snapshot();
            return Ok(None);
        }
        self.activate_vsp_listing(best.clone())?;
        self.auto_vsp = true;
        self.entry.preferred_vsp_url = None;
        self.persist_meta()?;
        self.invalidate_snapshot();
        let ticket_sync = self.prepare_vsp_ticket_sync();
        Ok(Some((
            format!(
                "Auto-VSP enabled: {} ({:.1}% fee · {:.2}% uptime)",
                best.host,
                best.fee_percent,
                best.uptime * 100.0
            ),
            ticket_sync,
        )))
    }

    /// Discovers public Decred VSPs from `https://api.decred.org/?c=vsp`,
    /// preserves any user-pinned VSP or auto-selects the healthiest low-fee
    /// provider when Auto-VSP is active, and syncs managed tickets.
    ///
    /// # Errors
    /// Returns an error on Simnet (no public VSP registry) or network failure.
    pub fn sync_vsps(&mut self) -> Result<String, String> {
        let outcome = self.prepare_vsp_sync()?.execute()?;
        let (msg, ticket_sync) = self.apply_vsp_sync(outcome)?;
        let synced_tickets = ticket_sync.map_or(0, PreparedVspTicketSync::execute);
        let ticket_note = if synced_tickets > 0 {
            format!(
                " · synced {} ticket(s)",
                format_with_commas(synced_tickets as u64)
            )
        } else {
            String::new()
        };
        Ok(format!("{msg}{ticket_note}"))
    }

    /// Selects a specific VSP from the discovered Decred VSP directory.
    ///
    /// # Errors
    /// Returns an error if the index is out of range, the VSP is closed, or
    /// client registration fails.
    pub fn select_vsp(&mut self, index: usize) -> Result<String, String> {
        let (msg, ticket_sync) = match self.select_vsp_local(index)? {
            Some(ready) => ready,
            None => {
                let outcome = self.prepare_select_vsp(index)?.execute()?;
                self.apply_vsp_sync(outcome)?
            }
        };
        if let Some(sync_job) = ticket_sync {
            let _ = sync_job.execute();
        }
        Ok(msg)
    }

    /// Re-enables automatic selection of the healthiest low-fee Decred VSP.
    ///
    /// # Errors
    /// Returns an error if the VSP registry cannot be reached or no open VSP exists.
    pub fn enable_auto_vsp(&mut self) -> Result<String, String> {
        match self.enable_auto_vsp_local()? {
            Some((msg, ticket_sync)) => {
                if let Some(sync_job) = ticket_sync {
                    let _ = sync_job.execute();
                }
                Ok(msg)
            }
            None => self.sync_vsps(),
        }
    }

    /// Connects a user-specified custom VSP URL by querying `/api/v3/vspinfo`.
    ///
    /// # Errors
    /// Returns an error if the VSP endpoint cannot be queried or registered.
    pub fn set_custom_vsp(&mut self, vsp_url: &str) -> Result<String, String> {
        let outcome = self.prepare_custom_vsp(vsp_url)?.execute()?;
        let (msg, ticket_sync) = self.apply_vsp_sync(outcome)?;
        if let Some(sync_job) = ticket_sync {
            let _ = sync_job.execute();
        }
        Ok(msg)
    }

    fn ensure_vsp_client_for_policy(
        &mut self,
        listing: &VspListing,
        fee_acct: u32,
        change_acct: u32,
    ) -> Result<Arc<VspClient>, String> {
        let key = normalized_vsp_cache_key(&listing.url, fee_acct, change_acct, self.dialer_epoch);
        if let Some(cached) = self.extra_vsp_clients.get(&key) {
            return Ok(Arc::clone(cached));
        }
        let (client, is_owned) = build_vsp_client_for_policy(
            &self.wallet,
            &listing.url,
            &listing.pub_key,
            fee_acct,
            change_acct,
            self.dialer_epoch == 0,
        )?;
        if is_owned {
            self.extra_vsp_clients.insert(key, Arc::clone(&client));
        }
        Ok(client)
    }

    fn activate_vsp_listing(&mut self, listing: VspListing) -> Result<(), String> {
        let (fee_acct, _) = self.default_staking_account();
        let change_acct = self.default_change_account(fee_acct);
        let client = self.ensure_vsp_client_for_policy(&listing, fee_acct, change_acct)?;
        self.active_vsp = Some(listing);
        self.active_vsp_client = Some(client);
        if self.auto_staking_enabled && !self.wallet.locked() {
            self.stop_ticket_buyer();
            self.start_ticket_buyer()?;
        }
        Ok(())
    }

    /// Rebuilds the active `VspClient` whenever the wallet's staking/change
    /// account routing changes (e.g. toggling Automatic StakeShuffle Privacy).
    fn refresh_active_vsp_policy_for_accounts(
        &mut self,
        fee_acct: u32,
        change_acct: u32,
    ) -> Result<(), String> {
        let Some(listing) = self.active_vsp.clone() else {
            return Ok(());
        };
        let desired = VspPolicy {
            max_fee: Amount(VSP_MAX_FEE_ATOMS),
            change_acct,
            fee_acct,
        };
        if self
            .active_vsp_client
            .as_ref()
            .is_some_and(|c| c.policy() == desired)
        {
            return Ok(());
        }
        let client = self.ensure_vsp_client_for_policy(&listing, fee_acct, change_acct)?;
        self.active_vsp_client = Some(client);
        Ok(())
    }

    /// Enables Auto-Staking assuming any required VSP is already connected.
    ///
    /// # Errors
    /// Returns an error if watch-only, locked, or a required VSP is not yet connected.
    pub fn enable_auto_staking_ready(&mut self) -> Result<String, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot buy staking tickets".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet to enable Auto-Staking".to_string());
        }
        if self.requires_vsp() && self.active_vsp_client.is_none() {
            return Err(
                "Connect a VSP before enabling Auto-Staking (Koban does not run a solo voter)"
                    .to_string(),
            );
        }
        self.auto_staking_enabled = true;
        self.entry.auto_stake = true;
        self.persist_meta()?;
        if let Err(err) = self.start_ticket_buyer() {
            self.auto_staking_enabled = false;
            self.entry.auto_stake = false;
            let _ = self.persist_meta();
            return Err(err);
        }
        self.invalidate_snapshot();
        let vsp_name = self
            .active_vsp
            .as_ref()
            .map(|v| v.host.as_str())
            .unwrap_or("Solo (Simnet)");
        Ok(format!(
            "Auto-Staking active (keeping {} DCR liquid · {vsp_name})",
            self.liquid_reserve.format_short()
        ))
    }

    /// Toggles automated PoS ticket buying (`purse-ticketbuyer::TB`).
    ///
    /// # Errors
    /// Returns an error if watch-only, locked, or VSP discovery fails.
    pub fn toggle_auto_staking(&mut self) -> Result<String, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot buy staking tickets".to_string());
        }
        if self.auto_staking_enabled {
            self.auto_staking_enabled = false;
            self.entry.auto_stake = false;
            self.stop_ticket_buyer();
            self.persist_meta()?;
            self.invalidate_snapshot();
            return Ok("Auto-Staking paused".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet to enable Auto-Staking".to_string());
        }
        if self.requires_vsp() && self.active_vsp_client.is_none() {
            self.sync_vsps()
                .map_err(|err| format!("Cannot enable Auto-Staking without a VSP — {err}"))?;
        }
        self.enable_auto_staking_ready()
    }

    /// Updates the spendable DCR reserve maintained by Auto-Staking.
    ///
    /// # Errors
    /// Returns an error if the entered DCR value is invalid.
    pub fn set_liquid_reserve(&mut self, value: &str) -> Result<String, String> {
        let atoms = Atoms::parse_dcr(value).map_err(str::to_string)?;
        let prev = self.liquid_reserve;
        self.liquid_reserve = atoms;
        self.entry.liquid_reserve_atoms = atoms.0;
        self.persist_meta()?;
        if self.auto_staking_enabled && !self.wallet.locked() {
            self.stop_ticket_buyer();
            if let Err(err) = self.start_ticket_buyer() {
                self.liquid_reserve = prev;
                self.entry.liquid_reserve_atoms = prev.0;
                let _ = self.persist_meta();
                let _ = self.start_ticket_buyer();
                self.invalidate_snapshot();
                return Err(err);
            }
        }
        self.invalidate_snapshot();
        Ok(format!(
            "Liquid reserve updated to {} DCR",
            atoms.format_short()
        ))
    }

    /// Builds a confirmation preview for purchasing `count` staking tickets at
    /// the current network ticket price.
    ///
    /// # Errors
    /// Returns an error if locked, watch-only, offline, `count` is out of range,
    /// or the current ticket price is not yet available.
    pub fn preview_buy_tickets(&self, count: u32) -> Result<TicketPurchasePreview, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot purchase tickets".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before purchasing tickets".to_string());
        }
        if count == 0 {
            return Err("Ticket count must be at least 1".to_string());
        }
        if count > MAX_MANUAL_TICKET_COUNT {
            return Err(format!(
                "Maximum {MAX_MANUAL_TICKET_COUNT} tickets per manual purchase"
            ));
        }
        let _backend = self.wallet.network_backend().map_err(|_| {
            "Wallet must be synced to the network before purchasing tickets".to_string()
        })?;
        // Compute current ticket price directly from headers (O(1)) instead of
        // walking the entire historical ticket store via `stake_info()`.
        let ticket_price = self
            .wallet
            .next_stake_difficulty()
            .map(|a| Atoms(a.0))
            .unwrap_or(Atoms::ZERO);
        if ticket_price.0 <= 0 {
            return Err(
                "Current ticket price is unavailable — wait for sync to finish".to_string(),
            );
        }
        let total_ticket_cost = Atoms(
            ticket_price
                .0
                .checked_mul(i64::from(count))
                .ok_or_else(|| "Total ticket cost overflows range".to_string())?,
        );
        let raw_balances = self.wallet.account_balances(1).unwrap_or_default();
        let (source_account, source_account_name) =
            self.default_staking_account_with_sdiff(ticket_price.0, &raw_balances);
        let raw_spendable = raw_balances
            .iter()
            .find(|b| b.account == source_account)
            .map(|b| b.spendable.0.max(0))
            .unwrap_or(0);
        let unlocked_inputs = self
            .unlocked_eligible_inputs(source_account, 1)
            .unwrap_or_default();
        let unlocked_values: Vec<i64> = unlocked_inputs
            .iter()
            .map(|inp| inp.prev_out.value)
            .collect();
        let available_balance = if unlocked_values.is_empty() && raw_spendable == 0 {
            Atoms::ZERO
        } else {
            Atoms(
                unlocked_values
                    .iter()
                    .copied()
                    .fold(0i64, i64::saturating_add)
                    .max(0),
            )
        };
        let max_limit = if self.auto_mix_enabled {
            MAX_MIXED_MANUAL_TICKET_COUNT
        } else {
            MAX_MANUAL_TICKET_COUNT
        };
        let relay_fee = self.wallet.relay_fee();
        let needed_each = ticket_split_needed_atoms(ticket_price.0, relay_fee);
        let min_fee_utxo = estimated_vsp_fee_utxo_atoms(
            ticket_price.0,
            self.active_vsp.as_ref().map(|v| v.fee_percent),
            relay_fee,
        );
        let max_affordable = if self.auto_mix_enabled && self.requires_vsp() {
            max_mixed_vsp_affordable_tickets(
                &unlocked_values,
                needed_each,
                min_fee_utxo,
                relay_fee,
                max_limit,
            )
        } else {
            max_general_affordable_tickets(
                &unlocked_values,
                needed_each,
                self.requires_vsp(),
                min_fee_utxo,
                relay_fee,
                max_limit,
            )
        };

        let validation_error = if count > max_limit {
            Some(format!(
                "Maximum {MAX_MIXED_MANUAL_TICKET_COUNT} tickets per StakeShuffle mixed purchase"
            ))
        } else if count > max_affordable {
            if raw_spendable >= total_ticket_cost.0 && available_balance.0 < total_ticket_cost.0 {
                if let Some((_, max_exp, blocks_left)) = active_mix_pr_lock_summary(&self.wallet) {
                    let expiry_phrase = format_mix_pr_expiry_phrase(max_exp, blocks_left);
                    Some(format!(
                        "Funds in \"{source_account_name}\" are reserved by a live StakeShuffle++ pair request until {expiry_phrase} ({} DCR available of {} DCR spendable). Wait for it to expire before buying unmixed tickets, or re-enable mixing to reuse those coins.",
                        available_balance.format_short(),
                        Atoms(raw_spendable).format_short(),
                    ))
                } else {
                    Some(format!(
                        "Funds in \"{source_account_name}\" are currently locked in an active StakeShuffle or staking round ({} DCR unlocked of {} DCR spendable)",
                        available_balance.format_short(),
                        Atoms(raw_spendable).format_short(),
                    ))
                }
            } else if self.auto_mix_enabled
                && self.requires_vsp()
                && available_balance.0 >= total_ticket_cost.0
            {
                if max_affordable == 0 {
                    Some(format!(
                        "Mixed ticket purchase with a VSP requires separate confirmed UTXOs in \"{source_account_name}\" for the ticket split and VSP fee ({} UTXO(s), {} DCR available). Mix a small additional output into \"{source_account_name}\" first.",
                        unlocked_values.len(),
                        available_balance.format_short(),
                    ))
                } else {
                    Some(format!(
                        "Up to {max_affordable} mixed ticket(s) can be funded with separate VSP fee UTXOs in \"{source_account_name}\" right now ({count} requested, {} DCR available)",
                        available_balance.format_short(),
                    ))
                }
            } else if max_affordable == 0 {
                let other_spendable: i64 = raw_balances
                    .iter()
                    .filter(|b| b.account != source_account)
                    .map(|b| b.spendable.0.max(0))
                    .fold(0i64, i64::saturating_add);
                if self.auto_mix_enabled && other_spendable >= ticket_price.0 {
                    Some(format!(
                        "Insufficient spendable balance in \"{source_account_name}\" ({} DCR available, {} DCR needed per ticket; {} DCR is still in unmixed accounts awaiting StakeShuffle mixing)",
                        available_balance.format_short(),
                        ticket_price.format_short(),
                        Atoms(other_spendable).format_short(),
                    ))
                } else {
                    Some(format!(
                        "Insufficient spendable balance in \"{source_account_name}\" ({} DCR available, {} DCR needed per ticket)",
                        available_balance.format_short(),
                        ticket_price.format_short(),
                    ))
                }
            } else {
                Some(format!(
                    "Insufficient spendable balance in \"{source_account_name}\" for {count} tickets — up to {max_affordable} affordable ({} DCR available)",
                    available_balance.format_short(),
                ))
            }
        } else {
            None
        };

        let vsp_label = match &self.active_vsp {
            Some(v) => format!("{} ({:.1}% fee)", v.host, v.fee_percent),
            None => {
                if let Some(ref url) = self.entry.preferred_vsp_url {
                    let host = url
                        .trim_start_matches("https://")
                        .trim_start_matches("http://")
                        .trim_end_matches('/');
                    format!("{host} (connecting before purchase)")
                } else if !self.requires_vsp() {
                    "Solo (Simnet)".to_string()
                } else {
                    "Auto-VSP (connecting before purchase)".to_string()
                }
            }
        };
        Ok(TicketPurchasePreview {
            count,
            ticket_price,
            total_ticket_cost,
            source_account,
            source_account_name,
            available_balance,
            max_affordable,
            vsp_label,
            mixing_enabled: self.auto_mix_enabled,
            validation_error,
        })
    }

    /// Prepares a `Send`-safe background ticket purchase and cancellation handle
    /// so StakeShuffle++ mixing, trickle waits, and VSP fee I/O never block the GUI.
    ///
    /// # Errors
    /// Returns an error if locked, watch-only, offline, `count` is invalid, or
    /// the privacy accounts / VSP client cannot be prepared.
    pub fn prepare_buy_tickets(
        &mut self,
        count: u32,
    ) -> Result<(PreparedTicketPurchase, StakingTaskCancel), String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot purchase tickets".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before purchasing tickets".to_string());
        }
        if count == 0 {
            return Err("Ticket count must be at least 1".to_string());
        }
        let max_limit = if self.auto_mix_enabled {
            MAX_MIXED_MANUAL_TICKET_COUNT
        } else {
            MAX_MANUAL_TICKET_COUNT
        };
        if count > max_limit {
            return Err(if self.auto_mix_enabled {
                format!(
                    "Maximum {MAX_MIXED_MANUAL_TICKET_COUNT} tickets per StakeShuffle mixed purchase"
                )
            } else {
                format!("Maximum {MAX_MANUAL_TICKET_COUNT} tickets per manual purchase")
            });
        }
        let _backend = self.wallet.network_backend().map_err(|_| {
            "Wallet must be synced to the network before purchasing tickets".to_string()
        })?;
        let (source_account, source_account_name, change_account) = if self.auto_mix_enabled {
            let (mixed_acct, unmixed_acct) = self.ensure_privacy_accounts()?;
            (mixed_acct, "mixed".to_string(), unmixed_acct)
        } else {
            let (src, name) = self.default_staking_account();
            let chg = self.default_change_account(src);
            (src, name, chg)
        };
        let desired_policy = VspPolicy {
            max_fee: Amount(VSP_MAX_FEE_ATOMS),
            change_acct: change_account,
            fee_acct: source_account,
        };
        let vsp_client = if let Some(listing) = self.active_vsp.clone() {
            if self
                .active_vsp_client
                .as_ref()
                .is_some_and(|c| c.policy() == desired_policy)
            {
                self.active_vsp_client.clone()
            } else {
                let c =
                    self.ensure_vsp_client_for_policy(&listing, source_account, change_account)?;
                self.active_vsp_client = Some(Arc::clone(&c));
                Some(c)
            }
        } else {
            self.active_vsp_client.clone()
        };
        let vsp_sync = if self.requires_vsp() && vsp_client.is_none() {
            Some(self.prepare_vsp_sync_inner(false)?)
        } else {
            None
        };
        let (ctx, cancel) = Ctx::background().with_cancel();
        Ok((
            PreparedTicketPurchase {
                wallet: Arc::clone(&self.wallet),
                count,
                source_account,
                source_account_name,
                change_account,
                mixing: self.auto_mix_enabled,
                vsp_client,
                vsp_fee_percent: self.active_vsp.as_ref().map(|v| v.fee_percent),
                dialer_epoch: self.dialer_epoch,
                requires_vsp: self.requires_vsp(),
                vsp_sync,
                ctx,
                on_update: self.on_update.clone(),
            },
            StakingTaskCancel(cancel),
        ))
    }

    /// Applies the completed outcome of a background [`PreparedTicketPurchase`].
    pub fn apply_ticket_purchase(&mut self, outcome: TicketPurchaseOutcome) -> String {
        for (h, msg) in outcome.rejected_tickets {
            self.rejected_unmined_tickets.insert(h, msg);
        }
        if let Some((url, fee_acct, change_acct, epoch, owned)) = outcome.owned_vsp_client {
            if epoch == self.dialer_epoch {
                let key = normalized_vsp_cache_key(&url, fee_acct, change_acct, epoch);
                if let Some(prev) = self.extra_vsp_clients.insert(key, owned) {
                    prev.stop();
                }
            } else {
                owned.stop();
            }
        }
        if let Some(vsp_outcome) = outcome.resolved_vsp {
            let _ = self.apply_vsp_sync(vsp_outcome);
        }
        self.invalidate_snapshot();
        outcome.message
    }

    /// Applies any newly resolved VSP from a background [`PreparedTicketFeeRetry`]
    /// and invalidates the cached wallet snapshot.
    pub fn apply_ticket_fee_retry(&mut self, resolved_vsp: Option<VspSyncOutcome>) {
        if let Some(vsp_outcome) = resolved_vsp {
            let _ = self.apply_vsp_sync(vsp_outcome);
        }
        self.invalidate_snapshot();
    }

    /// Records a failed VSP fee retry when the VSP reported that the ticket
    /// transaction could not be broadcast, so the ticket immediately displays
    /// as `Not Accepted` with a `Release` action.
    pub fn note_ticket_fee_retry_error(&mut self, full_hash: &str, err_msg: &str) {
        if is_cannot_broadcast_vsp_error(None, err_msg)
            && let Ok(hash) = Hash::from_str(full_hash.trim())
        {
            self.rejected_unmined_tickets
                .insert(hash, err_msg.to_string());
        }
        self.invalidate_snapshot();
    }

    /// Abandons an expired or network-rejected unmined ticket (and its orphaned
    /// unmined regular split parent, if unused elsewhere) so its coins return to
    /// spendable balance.
    ///
    /// # Errors
    /// Returns an error if the hash is invalid, the ticket is already mined,
    /// the unmined ticket is still live (neither expired nor network-rejected),
    /// or abandonment fails.
    pub fn release_unmined_ticket(&mut self, full_hash: &str) -> Result<String, String> {
        let ticket_hash = Hash::from_str(full_hash.trim())
            .map_err(|err| format!("Invalid ticket hash: {err}"))?;
        let short_hash = truncate_middle(full_hash.trim(), 6, 4);

        let (height, tx_expiry, tip_height) = self
            .wallet
            .store()
            .view(|tx| {
                let mut r = tx;
                let details = self
                    .wallet
                    .tx_store()
                    .tx_details(&mut r, &Hash32(ticket_hash.0))?;
                let (_, tip) = self.wallet.tx_store().main_chain_tip(&mut r)?;
                Ok::<(i32, u32, i32), PurseAnyError>((
                    details.height(),
                    details.record.msg_tx().expiry,
                    tip,
                ))
            })
            .map_err(|err| format!("Unable to load ticket {short_hash}: {err}"))?;

        if height != -1 {
            return Err(format!(
                "Ticket {short_hash} is already mined on-chain and cannot be released"
            ));
        }

        let is_expired =
            tx_expiry != 0 && tip_height >= 0 && (tip_height as u32).saturating_add(1) >= tx_expiry;
        let is_rejected = self
            .vsp_ticket_error_for(ticket_hash)
            .is_some_and(|(code, msg)| is_cannot_broadcast_vsp_error(code, &msg));
        if !is_expired && !is_rejected {
            return Err(format!(
                "Ticket {short_hash} is still awaiting confirmation — wait for it to confirm or expire before releasing"
            ));
        }

        let removed = self
            .wallet
            .abandon_ticket_and_orphan_split(&ticket_hash)
            .map_err(|err| format!("Failed to release ticket {short_hash}: {err}"))?;
        self.rejected_unmined_tickets.remove(&ticket_hash);
        self.invalidate_snapshot();
        if let Some(ref tx) = self.on_update {
            let _ = tx.try_send(());
        }
        if removed.len() > 1 {
            Ok(format!(
                "Released unmined ticket {short_hash} and its orphaned split transaction — funds returned to spendable balance"
            ))
        } else {
            Ok(format!(
                "Released unmined ticket {short_hash} — funds returned to spendable balance"
            ))
        }
    }

    /// Prepares a `Send`-safe background VSP registration / fee retry request for
    /// a single ticket hash without performing WIF decryption on the UI thread.
    ///
    /// # Errors
    /// Returns an error if watch-only, locked, or the hash is invalid.
    pub fn prepare_retry_ticket_fee(
        &self,
        full_hash: &str,
    ) -> Result<(PreparedTicketFeeRetry, StakingTaskCancel), String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot sign VSP fee transactions".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before registering or retrying a VSP fee".to_string());
        }
        let ticket_hash = Hash::from_str(full_hash.trim())
            .map_err(|err| format!("Invalid ticket hash: {err}"))?;
        let short_hash = truncate_middle(full_hash.trim(), 6, 4);
        // Read VSP ticket metadata directly from redb (no WIF decryption on UI thread);
        // spent/expired verification runs inside PreparedTicketFeeRetry::execute off-thread.
        let vsp_meta = self.wallet.store().view(|tx| {
            let mut r = tx;
            get_vsp_ticket(&mut r, &Hash32(ticket_hash.0))
        });
        let (existing_host, existing_pub_key, existing_fee_status) = match vsp_meta {
            Ok(info) => (
                Some(String::from_utf8_lossy(&info.host).into_owned()),
                Some(info.pub_key),
                Some(info.fee_tx_status),
            ),
            Err(_) => (None, None, None),
        };
        let vsp_sync = if self.active_vsp_client.is_none() && self.requires_vsp() {
            Some(self.prepare_vsp_sync_inner(false)?)
        } else {
            None
        };
        let (fee_acct, _) = self.default_staking_account();
        let change_acct = self.default_change_account(fee_acct);
        let (ctx, cancel) = Ctx::background().with_cancel();
        Ok((
            PreparedTicketFeeRetry {
                wallet: Arc::clone(&self.wallet),
                ticket_hash,
                short_hash,
                existing_host,
                existing_pub_key,
                existing_fee_status,
                vsp_client: self.active_vsp_client.clone(),
                fee_acct,
                change_acct,
                dialer_epoch: self.dialer_epoch,
                vsp_sync,
                ctx,
                on_update: self.on_update.clone(),
            },
            StakingTaskCancel(cancel),
        ))
    }

    /// Purchases a single staking ticket immediately via `Wallet::purchase_tickets`.
    ///
    /// # Errors
    /// Returns an error if locked, watch-only, offline, or balance is below ticket price.
    pub fn buy_ticket_now(&mut self) -> Result<String, String> {
        self.buy_tickets_now(1)
    }

    /// Purchases `count` staking tickets immediately via `Wallet::purchase_tickets`.
    ///
    /// # Errors
    /// Returns an error if locked, watch-only, offline, `count` is invalid, no
    /// VSP is reachable on Mainnet/Testnet, or balance is insufficient.
    pub fn buy_tickets_now(&mut self, count: u32) -> Result<String, String> {
        let (prepared, _cancel) = self.prepare_buy_tickets(count)?;
        let outcome = prepared.execute(|_| {})?;
        Ok(self.apply_ticket_purchase(outcome))
    }

    fn ticket_buyer_config(&self, account: u32, change_account: u32) -> TicketBuyerConfig {
        TicketBuyerConfig {
            buy_tickets: true,
            account,
            voting_account: account,
            maintain: Amount(self.liquid_reserve.0),
            // Unlimited per-pass ticket count; `queue_window_capacity: true`
            // queues as many tickets into the mempool as funds, UTXOs, and the
            // remaining stake-difficulty window allow while honoring `maintain`
            // across concurrent mixed workers.
            limit: 0,
            queue_window_capacity: true,
            mixing: self.auto_mix_enabled,
            mixed_account: account,
            mixed_account_branch: INTERNAL_BRANCH,
            ticket_split_account: account,
            change_account,
            // `koban-mix-driver` owns continuous `unmixed` + `default` StakeShuffle
            // mixing and respects `mix_paused`; keeping `mix_change` false avoids
            // competing `MixAccount` outpoint locks on every block.
            mix_change: false,
            vsp: self.active_vsp_client.clone(),
        }
    }

    fn start_ticket_buyer(&mut self) -> Result<(), String> {
        if self.tb_cancel.is_some() {
            return Ok(());
        }
        if self.requires_vsp() && self.active_vsp_client.is_none() {
            return Err(
                "Connect a VSP before starting Auto-Staking (Koban does not run a solo voter)"
                    .to_string(),
            );
        }
        let Some(ref pass) = self.cached_passphrase else {
            return Err("Unlock wallet to start Auto-Staking".to_string());
        };
        let pass_copy = Zeroizing::new((**pass).clone());
        let (account, change_account) = if self.auto_mix_enabled {
            self.ensure_privacy_accounts()?
        } else {
            let (acct, _) = self.default_staking_account();
            let chg = self.default_change_account(acct);
            (acct, chg)
        };
        self.refresh_active_vsp_policy_for_accounts(account, change_account)?;
        let cfg = self.ticket_buyer_config(account, change_account);
        let (tb_ctx, tb_cancel) = Ctx::background().with_cancel();
        let tkby_log = purse_logging::global().logger("TKBY");
        let tb = TB::new(Arc::clone(&self.wallet), cfg).with_logger(Some(tkby_log));
        let handle = thread::Builder::new()
            .name("koban-ticket-buyer".to_string())
            .spawn(move || {
                let _ = tb.run(&tb_ctx, &pass_copy);
            })
            .map_err(|err| format!("Failed to spawn ticket buyer thread: {err}"))?;
        self.tb_cancel = Some(tb_cancel);
        self.tb_thread = Some(handle);
        Ok(())
    }

    fn stop_ticket_buyer(&mut self) {
        if let Some(cancel) = self.tb_cancel.take() {
            cancel.cancel();
        }
        if let Some(h) = self.tb_thread.take() {
            let _ = h.join();
        }
    }

    /// Validates local privacy/network/Tor preconditions and captures an owned
    /// [`PreparedPoliteiaSync`] handle whose network I/O can safely execute on
    /// a background thread without blocking the GUI event loop.
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode, on Simnet, or if the configured
    /// Tor/SOCKS5 dialer cannot be initialized.
    pub fn prepare_politeia_sync(&self) -> Result<PreparedPoliteiaSync, String> {
        if self.strict_privacy {
            return Err(
                "Politeia sync is disabled in Strict Privacy Mode (enable Tor in M6 or disable Strict Privacy)"
                    .to_string(),
            );
        }
        let network = self.entry.network.dir_name();
        if politeia_api_url(network).is_none() {
            return Err(format!(
                "No public Politeia server configured for {network}"
            ));
        }
        let dial = self.active_dial_fn()?;
        Ok(PreparedPoliteiaSync {
            network: network.to_string(),
            dial,
        })
    }

    /// Merges freshly fetched [`PoliteiaProposal`] records into this session,
    /// preserving any prior local vote selections by proposal token.
    pub fn apply_politeia_proposals(&mut self, fetched: Vec<PoliteiaProposal>) -> String {
        let prev_votes: BTreeMap<String, VoteChoice> = self
            .proposals
            .iter()
            .filter(|p| p.user_vote != VoteChoice::Abstain)
            .map(|p| (p.token.clone(), p.user_vote))
            .collect();

        let live_ticket_count = self.live_ticket_count();
        self.proposal_vote_bits.clear();
        self.proposals = fetched
            .into_iter()
            .map(|p| {
                self.proposal_vote_bits
                    .insert(p.token.clone(), (p.yes_bit, p.no_bit));
                let status = match p.status {
                    PoliteiaVoteStatus::VotingActive => ProposalStatus::VotingActive,
                    PoliteiaVoteStatus::Finished => ProposalStatus::Finished,
                    PoliteiaVoteStatus::Approved => ProposalStatus::Approved,
                    PoliteiaVoteStatus::Rejected => ProposalStatus::Rejected,
                    PoliteiaVoteStatus::PreVote => ProposalStatus::PreVote,
                    PoliteiaVoteStatus::Unknown => ProposalStatus::Unknown,
                };
                let total_votes = p.yes_votes.saturating_add(p.no_votes);
                let yes_tenths = if total_votes > 0 {
                    ((u128::from(p.yes_votes) * 1000 + u128::from(total_votes) / 2)
                        / u128::from(total_votes))
                    .min(1000) as u16
                } else {
                    0
                };
                let quorum_tenths = if p.eligible_tickets > 0 {
                    ((u128::from(total_votes) * 1000 + u128::from(p.eligible_tickets) / 2)
                        / u128::from(p.eligible_tickets))
                    .min(1000) as u16
                } else {
                    0
                };
                let user_vote = prev_votes
                    .get(&p.token)
                    .copied()
                    .unwrap_or(VoteChoice::Abstain);
                GovernanceProposal {
                    token: p.token,
                    title: p.title,
                    author: p.author,
                    budget: p.budget,
                    status,
                    time_label: p.time_label,
                    summary: p.summary,
                    yes_tenths,
                    quorum_tenths,
                    quorum_required_tenths: (p.quorum_percentage.min(100) * 10) as u16,
                    eligible_tickets: if status == ProposalStatus::VotingActive {
                        live_ticket_count
                    } else {
                        0
                    },
                    user_vote,
                }
            })
            .collect();

        let active_count = self
            .proposals
            .iter()
            .filter(|p| p.status == ProposalStatus::VotingActive)
            .count();
        self.invalidate_snapshot();
        format!(
            "Synced {} Politeia proposal(s) ({} active for voting)",
            format_with_commas(self.proposals.len() as u64),
            format_with_commas(active_count as u64)
        )
    }

    /// Fetches active, pre-vote, and recent Politeia governance proposals for
    /// this wallet's network. Disabled in Strict Privacy Mode until Tor routing
    /// is enabled.
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode, on Simnet, or on network failure.
    pub fn sync_politeia(&mut self) -> Result<String, String> {
        let prepared = self.prepare_politeia_sync()?;
        let fetched = prepared.fetch()?;
        Ok(self.apply_politeia_proposals(fetched))
    }

    /// Validates local wallet/proposal preconditions and captures a
    /// `Send`-safe [`PreparedPoliteiaVote`] whose Politeia network calls and
    /// ticket ballot signing can run on a background thread over one persistent
    /// HTTP/1.1 Keep-Alive TLS session.
    ///
    /// # Errors
    /// Returns an error if locked, watch-only, in Strict Privacy Mode, on an
    /// unsupported network, or if the proposal is not open for voting.
    pub fn prepare_vote_proposal(
        &self,
        index: usize,
        choice: VoteChoice,
    ) -> Result<PreparedPoliteiaVote, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot sign Politeia ticket votes".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before casting Politeia votes".to_string());
        }
        if self.strict_privacy {
            return Err("Politeia voting is disabled in Strict Privacy Mode".to_string());
        }
        let Some(token) = self.proposals.get(index).map(|p| p.token.clone()) else {
            return Err("Selected proposal not found".to_string());
        };
        self.prepare_vote_proposal_by_token(&token, choice)
    }

    /// Validates local wallet/proposal preconditions by immutable Politeia
    /// `token` and captures a `Send`-safe [`PreparedPoliteiaVote`] carrying the
    /// expected `(yes_bit, no_bit)` from the synced proposal summary.
    ///
    /// # Errors
    /// Returns an error if locked, watch-only, in Strict Privacy Mode, on an
    /// unsupported network, or if the proposal is not open for voting.
    pub fn prepare_vote_proposal_by_token(
        &self,
        token: &str,
        choice: VoteChoice,
    ) -> Result<PreparedPoliteiaVote, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot sign Politeia ticket votes".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before casting Politeia votes".to_string());
        }
        if self.strict_privacy {
            return Err("Politeia voting is disabled in Strict Privacy Mode".to_string());
        }
        if choice == VoteChoice::Abstain {
            return Err("Select Yes or No to cast a Politeia vote".to_string());
        }
        let needle = token.trim();
        let Some(prop) = self.proposals.iter().find(|p| p.token == needle) else {
            return Err("Selected proposal not found".to_string());
        };
        if prop.status != ProposalStatus::VotingActive {
            return Err("Voting is not currently active for this proposal".to_string());
        }
        let network = self.entry.network.dir_name();
        if politeia_api_url(network).is_none() {
            return Err(format!(
                "No public Politeia server configured for {network}"
            ));
        }
        let dial = self.active_dial_fn()?;
        let owned_tickets = self.live_ticket_hashes();
        let expected_vote_bits = self.proposal_vote_bits.get(&prop.token).copied();
        Ok(PreparedPoliteiaVote {
            wallet: Arc::clone(&self.wallet),
            network: network.to_string(),
            token: prop.token.clone(),
            choice,
            expected_vote_bits,
            owned_tickets,
            dial,
        })
    }

    /// Records the outcome of a completed background Politeia ballot submission
    /// on the matching proposal in this session.
    pub fn apply_politeia_vote(&mut self, completed: &CompletedPoliteiaVote) {
        if let Some(p) = self
            .proposals
            .iter_mut()
            .find(|p| p.token == completed.token)
        {
            p.user_vote = completed.choice;
            p.eligible_tickets = completed.eligible_tickets;
        }
        self.invalidate_snapshot();
    }

    /// Signs and submits a batched Politeia ticket ballot (`/ticketvote/v1/castballot`)
    /// for all wallet-owned eligible tickets on proposal `index`.
    ///
    /// # Errors
    /// Returns an error if locked, watch-only, in Strict Privacy Mode, no owned
    /// tickets are eligible, or Politeia rejects the ballot.
    pub fn vote_proposal(&mut self, index: usize, choice: VoteChoice) -> Result<String, String> {
        let prepared = self.prepare_vote_proposal(index, choice)?;
        let completed = prepared.execute()?;
        self.apply_politeia_vote(&completed);
        Ok(completed.message)
    }

    /// Updates and persists the wallet's consensus agenda vote choice in
    /// `wallet.redb` without blocking on VSP HTTP I/O, returning an optional
    /// background [`PreparedVspVoteChoiceSync`] job when active VSP tickets
    /// should be updated off the UI thread.
    ///
    /// # Errors
    /// Returns an error if the agenda index is out of range or persistence fails.
    pub fn set_agenda_vote_async(
        &mut self,
        index: usize,
        choice: VoteChoice,
    ) -> Result<(String, Option<PreparedVspVoteChoiceSync>), String> {
        let agendas = self.read_agendas();
        let Some(agenda) = agendas.get(index) else {
            return Err("Consensus agenda not found".to_string());
        };
        self.set_agenda_vote_by_id_async(&agenda.id, choice)
    }

    /// Updates and persists the wallet's consensus agenda vote choice by stable
    /// agenda ID without blocking on VSP HTTP I/O, returning an optional
    /// serialized background [`PreparedVspVoteChoiceSync`] job.
    ///
    /// # Errors
    /// Returns an error if `agenda_id` is unknown or persistence fails.
    pub fn set_agenda_vote_by_id_async(
        &mut self,
        agenda_id: &str,
        choice: VoteChoice,
    ) -> Result<(String, Option<PreparedVspVoteChoiceSync>), String> {
        let agendas = self.read_agendas();
        let needle = agenda_id.trim();
        let Some(agenda) = agendas.iter().find(|a| a.id == needle) else {
            return Err("Consensus agenda not found".to_string());
        };
        let choice_id = match choice {
            VoteChoice::Abstain => "abstain",
            VoteChoice::Yes => "yes",
            VoteChoice::No => "no",
        };
        let mut updates = BTreeMap::new();
        updates.insert(agenda.id.clone(), choice_id.to_string());
        self.wallet
            .set_agenda_choices(None, &updates)
            .map_err(|err| format!("Failed to save agenda preference: {err}"))?;
        self.invalidate_snapshot();

        let label = match choice {
            VoteChoice::Abstain => "Abstain",
            VoteChoice::Yes => "Yes",
            VoteChoice::No => "No",
        };
        let sync_label = format!("agenda {} ({label})", agenda.id);
        let bg_job = self.prepare_vsp_vote_choice_sync(sync_label);
        let msg = if bg_job.is_some() {
            format!(
                "Set agenda {} vote to {label} · syncing VSP tickets...",
                agenda.id
            )
        } else {
            format!("Set agenda {} vote to {label}", agenda.id)
        };
        Ok((msg, bg_job))
    }

    /// Updates and persists the wallet's consensus agenda vote choice in
    /// `wallet.redb` and syncs the choice to any active VSP-managed tickets.
    ///
    /// # Errors
    /// Returns an error if the agenda index is out of range or persistence fails.
    pub fn set_agenda_vote(&mut self, index: usize, choice: VoteChoice) -> Result<String, String> {
        let (msg, bg_job) = self.set_agenda_vote_async(index, choice)?;
        if let Some(job) = bg_job {
            let outcome = job.execute();
            if outcome.synced > 0 {
                return Ok(format!(
                    "Set {} · synced {} VSP ticket(s)",
                    outcome.label, outcome.synced
                ));
            }
        }
        Ok(msg)
    }

    /// Updates and persists the wallet's vote policy for an active mempool
    /// decentralized treasury spend (`tspend`) without blocking on VSP HTTP
    /// I/O, returning an optional background [`PreparedVspVoteChoiceSync`] job.
    ///
    /// # Errors
    /// Returns an error if the treasury spend is no longer present or saving fails.
    pub fn set_tspend_vote_async(
        &mut self,
        index: usize,
        choice: VoteChoice,
    ) -> Result<(String, Option<PreparedVspVoteChoiceSync>), String> {
        let tspends = self.wallet.get_all_tspends();
        let Some(tx) = tspends.get(index) else {
            return Err("Treasury spend transaction not found in wallet cache".to_string());
        };
        let hash_str = tx.tx_hash().to_string();
        self.set_tspend_vote_by_hash_async(&hash_str, choice)
    }

    /// Updates and persists the wallet's vote policy for an active mempool
    /// decentralized treasury spend (`tspend`) identified by its immutable
    /// transaction hash without blocking on VSP HTTP I/O.
    ///
    /// # Errors
    /// Returns an error if the hash is invalid, not in the wallet cache, or saving fails.
    pub fn set_tspend_vote_by_hash_async(
        &mut self,
        tx_hash_str: &str,
        choice: VoteChoice,
    ) -> Result<(String, Option<PreparedVspVoteChoiceSync>), String> {
        let target_hash = Hash::from_str(tx_hash_str.trim())
            .map_err(|_| "Invalid treasury spend transaction hash".to_string())?;
        let tspends = self.wallet.get_all_tspends();
        if !tspends.iter().any(|tx| tx.tx_hash() == target_hash) {
            return Err("Treasury spend transaction not found in wallet cache".to_string());
        }
        let policy_byte: u8 = match choice {
            VoteChoice::Abstain => 0,
            VoteChoice::Yes => 1,
            VoteChoice::No => 2,
        };
        self.wallet
            .set_tspend_policy(&target_hash, policy_byte, None)
            .map_err(|err| format!("Failed to save treasury spend policy: {err}"))?;
        self.invalidate_snapshot();

        let label = match choice {
            VoteChoice::Abstain => "Abstain",
            VoteChoice::Yes => "Approve",
            VoteChoice::No => "Reject",
        };
        let short = truncate_middle(&target_hash.to_string(), 10, 6);
        let sync_label = format!("TSpend {short} ({label})");
        let bg_job = self.prepare_vsp_vote_choice_sync(sync_label);
        let msg = if bg_job.is_some() {
            format!("Set TSpend {short} policy to {label} · syncing VSP tickets...")
        } else {
            format!("Set TSpend {short} policy to {label}")
        };
        Ok((msg, bg_job))
    }

    /// Updates and persists the wallet's vote policy for an active mempool
    /// decentralized treasury spend (`tspend`) and propagates it to any active VSP.
    ///
    /// # Errors
    /// Returns an error if the treasury spend is no longer present or saving fails.
    pub fn set_tspend_vote(&mut self, index: usize, choice: VoteChoice) -> Result<String, String> {
        let (msg, bg_job) = self.set_tspend_vote_async(index, choice)?;
        if let Some(job) = bg_job {
            let outcome = job.execute();
            if outcome.synced > 0 {
                return Ok(format!(
                    "Set {} · synced {} VSP ticket(s)",
                    outcome.label, outcome.synced
                ));
            }
        }
        Ok(msg)
    }

    fn has_active_vsp_tickets_fast(&self) -> bool {
        let active_hashes = self.active_ticket_hashes();
        if active_hashes.is_empty() {
            return false;
        }
        self.wallet
            .store()
            .view(|rtx| {
                let mut r = rtx;
                for h in &active_hashes {
                    if let Ok(rec) = get_vsp_ticket(&mut r, &Hash32(h.0))
                        && (rec.fee_tx_status == VSP_FEE_PROCESS_PAID
                            || rec.fee_tx_status == VSP_FEE_PROCESS_CONFIRMED)
                    {
                        return Ok::<bool, PurseAnyError>(true);
                    }
                }
                Ok(false)
            })
            .unwrap_or(false)
    }

    fn prepare_vsp_vote_choice_sync(&self, label: String) -> Option<PreparedVspVoteChoiceSync> {
        if self.wallet.locked() {
            return None;
        }
        if !self.has_active_vsp_tickets_fast() {
            return None;
        }
        let seq = self.vsp_vote_sync_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let (fee_acct, _) = self.default_staking_account();
        let change_acct = self.default_change_account(fee_acct);
        Some(PreparedVspVoteChoiceSync {
            wallet: Arc::clone(&self.wallet),
            active_vsp: self.active_vsp_client.clone(),
            dialer_epoch: self.dialer_epoch,
            fee_acct,
            change_acct,
            seq,
            latest_seq: Arc::clone(&self.vsp_vote_sync_seq),
            sync_lock: Arc::clone(&self.vsp_vote_sync_lock),
            label,
            on_update: self.on_update.clone(),
        })
    }

    fn read_agendas(&self) -> Vec<ConsensusAgenda> {
        let Some((version, deployments)) = self
            .params
            .deployments
            .iter()
            .filter(|(_, deps)| !deps.is_empty())
            .max_by_key(|(v, _)| *v)
        else {
            return Vec::new();
        };
        let saved = self
            .wallet
            .agenda_choices(None)
            .map(|(m, _)| m)
            .unwrap_or_default();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        deployments
            .iter()
            .map(|d| {
                let choice = match saved.get(d.vote.id).map(String::as_str) {
                    Some("yes") => VoteChoice::Yes,
                    Some("no") => VoteChoice::No,
                    _ => VoteChoice::Abstain,
                };
                let status = if !d.forced_choice_id.is_empty() {
                    format!("v{version} · Forced ({})", d.forced_choice_id)
                } else if now_secs < d.start_time {
                    format!("v{version} · Defined")
                } else if now_secs > d.expire_time {
                    format!("v{version} · Locked / Finished")
                } else {
                    format!("v{version} · Voting")
                };
                ConsensusAgenda {
                    id: d.vote.id.to_string(),
                    title: d.vote.id.to_uppercase(),
                    description: d.vote.description.to_string(),
                    status,
                    choice,
                }
            })
            .collect()
    }

    fn read_tspends(&self, tip_height: i32) -> Vec<TreasurySpend> {
        let tspends = self.wallet.get_all_tspends();
        tspends
            .into_iter()
            .map(|tx| {
                let hash = tx.tx_hash();
                let total_atoms: i64 = tx
                    .tx_out
                    .iter()
                    .map(|o| o.value)
                    .fold(0i64, i64::saturating_add);
                let policy = self.wallet.tspend_policy(&hash, None);
                let choice = match policy {
                    1 => VoteChoice::Yes,
                    2 => VoteChoice::No,
                    _ => VoteChoice::Abstain,
                };
                let rem_blocks = i64::from(tx.expiry).saturating_sub(i64::from(tip_height.max(0)));
                let expires_in = if tx.expiry == 0 {
                    "Active".to_string()
                } else if rem_blocks <= 0 {
                    "Expiring".to_string()
                } else {
                    let secs = rem_blocks.saturating_mul(self.params.target_time_per_block_secs);
                    let days = secs / 86_400;
                    let hours = (secs % 86_400) / 3_600;
                    if days > 0 {
                        format!("Expires in {days}d {hours}h")
                    } else {
                        format!("Expires in {}h", hours.max(1))
                    }
                };
                let hash_str = hash.to_string();
                TreasurySpend {
                    hash: truncate_middle(&hash_str, 10, 6),
                    label: format!("Treasury Spend {}", truncate_middle(&hash_str, 6, 6)),
                    full_hash: hash_str,
                    amount: Atoms(total_atoms),
                    expires_in,
                    choice,
                }
            })
            .collect()
    }

    fn active_ticket_window_start(&self) -> i32 {
        let (_, tip) = self.wallet.main_chain_tip();
        let window = i32::try_from(
            u64::from(self.params.ticket_expiry)
                .saturating_add(u64::from(self.params.ticket_maturity))
                .saturating_add(16),
        )
        .unwrap_or(i32::MAX);
        tip.saturating_sub(window).max(0)
    }

    fn active_ticket_hashes(&self) -> Vec<Hash> {
        let start = self.active_ticket_window_start();
        let (_, tip_height) = self.wallet.main_chain_tip();
        let mut hashes = Vec::new();
        let _ = self.wallet.get_tickets(
            Some(BlockIdentifier::from_height(start)),
            Some(BlockIdentifier::from_height(-1)),
            |summaries, _hdr| {
                for s in summaries {
                    match s.status {
                        PurseTicketStatus::Live
                        | PurseTicketStatus::Unspent
                        | PurseTicketStatus::Immature => {
                            hashes.push(s.ticket.hash);
                        }
                        PurseTicketStatus::Unmined => {
                            let tx_expiry = MsgTx::from_bytes(&s.ticket.transaction)
                                .ok()
                                .map(|(m, _)| m.expiry)
                                .unwrap_or(0);
                            let is_expired = tx_expiry != 0
                                && tip_height >= 0
                                && (tip_height as u32).saturating_add(1) >= tx_expiry;
                            let is_rejected = self.vsp_ticket_error_for(s.ticket.hash).is_some_and(
                                |(code, msg)| is_cannot_broadcast_vsp_error(code, &msg),
                            );
                            if !is_expired && !is_rejected {
                                hashes.push(s.ticket.hash);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(false)
            },
        );
        hashes
    }

    fn live_ticket_count(&self) -> u32 {
        let start = self.active_ticket_window_start();
        let mut count = 0u32;
        let _ = self.wallet.get_tickets(
            Some(BlockIdentifier::from_height(start)),
            Some(BlockIdentifier::from_height(-1)),
            |summaries, _hdr| {
                for s in summaries {
                    if matches!(
                        s.status,
                        PurseTicketStatus::Live | PurseTicketStatus::Unspent
                    ) {
                        count = count.saturating_add(1);
                    }
                }
                Ok(false)
            },
        );
        count
    }

    fn live_ticket_hashes(&self) -> Vec<Hash> {
        let start = self.active_ticket_window_start();
        let mut hashes = Vec::new();
        let _ = self.wallet.get_tickets(
            Some(BlockIdentifier::from_height(start)),
            Some(BlockIdentifier::from_height(-1)),
            |summaries, _hdr| {
                for s in summaries {
                    if matches!(
                        s.status,
                        PurseTicketStatus::Live | PurseTicketStatus::Unspent
                    ) {
                        hashes.push(s.ticket.hash);
                    }
                }
                Ok(false)
            },
        );
        hashes
    }

    /// Toggles one-click Automatic Privacy (StakeShuffle):
    /// - Automatically provisions (or adopts) `mixed` and `unmixed` accounts.
    /// - Routes incoming receives and change to `unmixed` and spends to `mixed`.
    /// - Starts the background `Wallet::run` + `Wallet::mix_account` threads.
    ///
    /// # Errors
    /// Returns an error if watch-only, locked, or account/worker setup fails.
    pub fn toggle_auto_mix(&mut self) -> Result<String, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot participate in StakeShuffle mixing".to_string());
        }
        if self.auto_mix_enabled {
            self.auto_mix_enabled = false;
            self.mix_paused = false;
            self.entry.auto_mix = false;
            self.stop_mix_workers();
            let (fee_acct, _) = self.default_staking_account();
            let change_acct = self.default_change_account(fee_acct);
            let _ = self.refresh_active_vsp_policy_for_accounts(fee_acct, change_acct);
            if self.auto_staking_enabled && !self.wallet.locked() {
                self.stop_ticket_buyer();
                let _ = self.start_ticket_buyer();
            }
            self.persist_meta()?;
            self.invalidate_snapshot();
            return Ok("Automatic StakeShuffle privacy disabled".to_string());
        }

        if self.wallet.locked() {
            return Err("Unlock wallet to activate one-click StakeShuffle privacy".to_string());
        }

        let (mixed_acct, unmixed_acct) = self.ensure_privacy_accounts()?;
        // Start workers and refresh VSP policy BEFORE committing auto_mix_enabled
        // and persisting wallet.meta so any error rolls back cleanly.
        self.start_mix_workers_with_accounts(mixed_acct, unmixed_acct)?;
        self.auto_mix_enabled = true;
        self.mix_paused = false;
        self.entry.auto_mix = true;
        if let Err(err) = self
            .refresh_active_vsp_policy_for_accounts(mixed_acct, unmixed_acct)
            .and_then(|()| {
                if self.auto_staking_enabled && !self.wallet.locked() {
                    self.stop_ticket_buyer();
                    self.start_ticket_buyer()?;
                }
                self.persist_meta()
            })
        {
            self.stop_mix_workers();
            self.auto_mix_enabled = false;
            self.entry.auto_mix = false;
            let _ = self.persist_meta();
            self.invalidate_snapshot();
            return Err(err);
        }
        self.invalidate_snapshot();
        Ok(format!(
            "Automatic StakeShuffle enabled (mixed #{mixed_acct} · unmixed #{unmixed_acct})"
        ))
    }

    /// Pauses or resumes active StakeShuffle mixing rounds while keeping
    /// privacy account routing intact.
    ///
    /// # Errors
    /// Returns an error if locked when resuming or worker spawn fails.
    pub fn toggle_mix_pause(&mut self) -> Result<&'static str, String> {
        if !self.auto_mix_enabled {
            self.toggle_auto_mix()?;
            return Ok("StakeShuffle privacy started");
        }
        if self.mix_paused {
            if self.wallet.locked() {
                return Err("Unlock wallet to resume StakeShuffle mixing".to_string());
            }
            self.start_mix_workers()?;
            self.mix_paused = false;
            self.invalidate_snapshot();
            Ok("StakeShuffle mixing resumed")
        } else {
            self.mix_paused = true;
            self.stop_mix_workers();
            self.invalidate_snapshot();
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
        self.start_mix_workers_with_accounts(mixed_acct, unmixed_acct)
    }

    fn start_mix_workers_with_accounts(
        &mut self,
        mixed_acct: u32,
        unmixed_acct: u32,
    ) -> Result<(), String> {
        if self.mix_cancel.is_some() {
            return Ok(());
        }
        let (mix_ctx, mix_cancel) = Ctx::background().with_cancel();

        // When live SPV or RPC sync is active, `purse-spv` / `purse-rpcsync`
        // owns `Wallet::run` via its mixing hook. Spawning a second competing
        // `Wallet::run` thread would overwrite `wallet.mix_client` and cause
        // `MixClientClearGuard::drop` to clear it when either loop restarts.
        let client_handle = if !self.start_sync_enabled {
            let w_client = Arc::clone(&self.wallet);
            let ctx_client = mix_ctx.clone();
            Some(
                thread::Builder::new()
                    .name("koban-mix-client".to_string())
                    .spawn(move || {
                        let _ = w_client.run(&ctx_client);
                    })
                    .map_err(|err| format!("Failed to spawn mix client thread: {err}"))?,
            )
        } else {
            None
        };

        // Continuous account mixer feeding eligible `unmixed` (and pre-existing
        // `default`) UTXOs into `mixed/1`.
        let w_driver = Arc::clone(&self.wallet);
        let ctx_driver = mix_ctx;
        let mix_state = Arc::clone(&self.mix_state);
        let sync_state = Arc::clone(&self.sync_state);
        let notify = self.on_update.clone();
        let driver_handle = match thread::Builder::new()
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
            }) {
            Ok(h) => h,
            Err(err) => {
                // Cancel and join any already-spawned mix-client thread so it is never orphaned.
                mix_cancel.cancel();
                if let Some(ch) = client_handle {
                    let _ = ch.join();
                }
                return Err(format!("Failed to spawn mix driver thread: {err}"));
            }
        };

        self.mix_cancel = Some(mix_cancel);
        self.mix_client_thread = client_handle;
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
        self.invalidate_snapshot();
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
        if is_reserved_privacy_account_name(clean) {
            return Err(format!(
                "Account name \"{clean}\" is reserved for StakeShuffle privacy and staking roles"
            ));
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before creating an account".to_string());
        }
        let ctx = Ctx::background();
        let idx = self
            .wallet
            .next_account(&ctx, clean.as_bytes())
            .map_err(|err| format!("Failed to create account: {err}"))?;
        self.invalidate_snapshot();
        Ok(format!("Created account \"{clean}\" (#{idx})"))
    }

    /// Renames an existing BIP0044 account.
    ///
    /// # Errors
    /// Returns an error if the name is empty, duplicate, reserved, or invalid.
    pub fn rename_account(&self, account: u32, new_name: &str) -> Result<String, String> {
        let clean = new_name.trim();
        if clean.is_empty() {
            return Err("New account name cannot be empty".to_string());
        }
        if is_reserved_privacy_account_name(clean) {
            return Err(format!(
                "Account name \"{clean}\" is reserved for StakeShuffle privacy and staking roles"
            ));
        }
        if let Ok(accts) = self.wallet.accounts()
            && let Some(existing) = accts
                .accounts
                .iter()
                .find(|a| a.properties.account_number == account)
        {
            let current_name = String::from_utf8_lossy(&existing.properties.account_name);
            if is_reserved_privacy_account_name(current_name.trim()) {
                return Err(format!(
                    "Reserved account \"{}\" cannot be renamed",
                    current_name.trim()
                ));
            }
        }
        self.wallet
            .rename_account(account, clean.as_bytes())
            .map_err(|err| format!("Failed to rename account: {err}"))?;
        self.invalidate_snapshot();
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

    /// Computes the exact maximum spendable DCR amount (and corresponding
    /// 1-output sweep network fee) from `source_account` (or the smart default
    /// spend account when `None`), accounting for an optional recipient script
    /// and `OP_RETURN` payload without mutating any wallet address cursors.
    ///
    /// # Errors
    /// Returns an actionable error if watch-only, the recipient/`OP_RETURN` is
    /// invalid, or the source account has no confirmed spendable outputs above
    /// fee + dust.
    pub fn max_sendable_amount(
        &self,
        source_account: Option<u32>,
        recipient_raw: &str,
        op_return_raw: &str,
    ) -> Result<(Atoms, Atoms, String), String> {
        self.max_sendable_amount_with_mode(
            source_account,
            recipient_raw,
            op_return_raw,
            OpReturnInputMode::Hex,
        )
    }

    /// Computes the exact maximum spendable DCR amount after network fee with an
    /// optional `OP_RETURN` payload parsed according to `op_return_mode`.
    ///
    /// # Errors
    /// Returns an actionable error if watch-only, the recipient/`OP_RETURN` is
    /// invalid, or the source account has no confirmed spendable outputs above
    /// fee + dust.
    pub fn max_sendable_amount_with_mode(
        &self,
        source_account: Option<u32>,
        recipient_raw: &str,
        op_return_raw: &str,
        op_return_mode: OpReturnInputMode,
    ) -> Result<(Atoms, Atoms, String), String> {
        if self.wallet.watching_only() && !self.is_hardware_wallet() {
            return Err("Watch-only wallets cannot sign or send transactions".to_string());
        }
        let (acct_idx, acct_name) = self.resolve_spend_account(source_account)?;
        let parsed = parse_decred_uri(recipient_raw);
        let (dest_version, dest_script) = if parsed.address.trim().is_empty() {
            let ph = StaticScriptChangeSource::p2pkh_placeholder();
            (ph.version, ph.script)
        } else {
            let addr = decode_address(&parsed.address, &self.params)
                .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
            addr.payment_script()
        };
        let op_return_bytes = resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;
        let mut fixed_outputs = Vec::new();
        if let Some(ref data) = op_return_bytes {
            let op_script = build_op_return_script(data)?;
            fixed_outputs.push(TxOut {
                value: 0,
                version: 0,
                pk_script: op_script,
            });
        }
        match self.try_author_sweep(acct_idx, dest_version, dest_script, &fixed_outputs) {
            Ok((authored, max_val)) if max_val > 0 => {
                let fee = authored.total_input.0.saturating_sub(max_val).max(0);
                Ok((Atoms(max_val), Atoms(fee), acct_name))
            }
            Ok(_) => Err(self.diagnose_insufficient_balance(acct_idx, &acct_name, None, None)),
            Err(err) if err.is_kind(PurseErrorKind::InsufficientBalance) => {
                Err(self.diagnose_insufficient_balance(acct_idx, &acct_name, None, None))
            }
            Err(err) => Err(format!(
                "Cannot calculate max sendable amount: {}",
                sanitize_wallet_error(&err.to_string())
            )),
        }
    }

    /// Authors an unsigned preview transaction via `Wallet::new_unsigned_transaction`
    /// to verify inputs and calculate the estimated fee before user confirmation.
    ///
    /// Supports `decred:<addr>?amount=<dcr>&op_return=<hex>` payment URIs.
    ///
    /// # Errors
    /// Returns an error if the wallet is locked, the address/amount/`OP_RETURN`
    /// is invalid, or spendable funds are insufficient.
    pub fn preview_send(
        &self,
        recipient_raw: &str,
        amount_str: &str,
    ) -> Result<SendPreview, String> {
        self.preview_send_from_account(recipient_raw, amount_str, "", None)
    }

    /// Authors an unsigned preview transaction with an optional `OP_RETURN` hex
    /// payload (either from `op_return_raw` or `?op_return=` inside `recipient_raw`).
    ///
    /// # Errors
    /// Returns an error if the wallet is locked, the address/amount/`OP_RETURN`
    /// is invalid or conflicting, or spendable funds are insufficient.
    pub fn preview_send_with_op_return(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
    ) -> Result<SendPreview, String> {
        self.preview_send_from_account(recipient_raw, amount_str, op_return_raw, None)
    }

    /// Authors an unsigned preview transaction from a specific BIP-44
    /// `source_account` (or the smart default spend account when `None`) without
    /// mutating wallet address cursors, seamlessly supporting both regular
    /// change-bearing sends and exact 1-output sweeps.
    ///
    /// # Errors
    /// Returns an actionable error if locked, watch-only, invalid, or spendable
    /// funds are insufficient.
    pub fn preview_send_from_account(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
    ) -> Result<SendPreview, String> {
        self.preview_send_from_account_with_mode(
            recipient_raw,
            amount_str,
            op_return_raw,
            OpReturnInputMode::Hex,
            source_account,
        )
    }

    /// Authors an unsigned preview transaction from a specific BIP-44
    /// `source_account` with `op_return_raw` parsed in `op_return_mode` (`Hex`
    /// or `Text`), supporting `decred:` URIs carrying `?memo=` or `?op_return=`.
    ///
    /// # Errors
    /// Returns an actionable error if locked, watch-only, invalid, or spendable
    /// funds are insufficient.
    pub fn preview_send_from_account_with_mode(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        op_return_mode: OpReturnInputMode,
        source_account: Option<u32>,
    ) -> Result<SendPreview, String> {
        if self.wallet.watching_only() && !self.is_hardware_wallet() {
            return Err("Watch-only wallets cannot sign or send transactions".to_string());
        }
        if !self.is_hardware_wallet() && self.wallet.locked() {
            return Err("Unlock wallet before sending DCR".to_string());
        }
        let parsed = parse_decred_uri(recipient_raw);
        let addr = decode_address(&parsed.address, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let amount = resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let relay_fee = self.wallet.relay_fee();
        let (version, pk_script) = addr.payment_script();
        if is_dust_p2pkh_like(amount.0, pk_script.len(), relay_fee) {
            return Err("Amount is below the Decred network dust threshold".to_string());
        }
        let op_return_bytes = resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;

        let mut outputs = vec![TxOut {
            value: amount.0,
            version,
            pk_script: pk_script.clone(),
        }];
        let mut op_return_only = Vec::new();
        let (op_return_hex, op_return_text) = if let Some(ref data) = op_return_bytes {
            let op_script = build_op_return_script(data)?;
            let op_out = TxOut {
                value: 0,
                version: 0,
                pk_script: op_script,
            };
            outputs.push(op_out.clone());
            op_return_only.push(op_out);
            (
                Some(encode_hex_lower(data)),
                decode_printable_op_return_utf8(data),
            )
        } else {
            (None, None)
        };
        let (acct_idx, acct_name) = self.resolve_spend_account(source_account)?;
        let mut rng = ProcessRandom;
        let mut placeholder_change = StaticScriptChangeSource::p2pkh_placeholder();
        let authored = match self.wallet.new_unsigned_transaction(
            &outputs,
            relay_fee,
            acct_idx,
            1,
            OutputSelectionAlgorithm::Default,
            Some(&mut placeholder_change),
            None,
            &mut rng,
        ) {
            Ok(a) => a,
            Err(err) if err.is_kind(PurseErrorKind::InsufficientBalance) => {
                match self.try_author_sweep(acct_idx, version, pk_script, &op_return_only) {
                    Ok((mut sweep, max_val)) if max_val > 0 && amount.0 <= max_val => {
                        Self::finalize_sweep_amount_checked(
                            &mut sweep, amount.0, max_val, relay_fee,
                        )?;
                        sweep
                    }
                    Ok((sweep, max_val)) => {
                        let sweep_info = (max_val > 0).then(|| {
                            (
                                Atoms(max_val),
                                Atoms(sweep.total_input.0.saturating_sub(max_val).max(0)),
                            )
                        });
                        return Err(self.diagnose_insufficient_balance(
                            acct_idx,
                            &acct_name,
                            Some(amount),
                            sweep_info,
                        ));
                    }
                    Err(_) => {
                        return Err(self.diagnose_insufficient_balance(
                            acct_idx,
                            &acct_name,
                            Some(amount),
                            None,
                        ));
                    }
                }
            }
            Err(err) => {
                return Err(format!(
                    "Cannot build transaction: {}",
                    sanitize_wallet_error(&err.to_string())
                ));
            }
        };

        let total_out: i64 = authored.tx.tx_out.iter().map(|o| o.value).sum();
        let fee = authored.total_input.0.saturating_sub(total_out).max(0);
        Ok(SendPreview {
            recipient: parsed.address,
            amount,
            estimated_fee: Atoms(fee),
            source_account: acct_idx,
            source_account_name: acct_name,
            op_return_hex,
            op_return_text,
        })
    }

    /// Builds a `Send`-safe [`PreparedSendTx`] for off-thread signing and
    /// broadcast, verifying that the authored network fee has not spiked above
    /// `previewed_fee` between confirmation and broadcast.
    ///
    /// # Errors
    /// Returns an actionable error if locked, watch-only, invalid, insufficient
    /// funds, or if the network fee exceeded the previewed tolerance.
    pub fn prepare_send_dcr_from_account(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
        previewed_fee: Option<Atoms>,
    ) -> Result<PreparedSendTx, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot send transactions".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before sending DCR".to_string());
        }
        let parsed = parse_decred_uri(recipient_raw);
        let addr = decode_address(&parsed.address, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let amount = resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let relay_fee = self.wallet.relay_fee();
        let (version, pk_script) = addr.payment_script();
        if is_dust_p2pkh_like(amount.0, pk_script.len(), relay_fee) {
            return Err("Amount is below the Decred network dust threshold".to_string());
        }
        let op_return_bytes = resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            OpReturnInputMode::Hex,
        )?;
        let mut outputs = vec![TxOut {
            value: amount.0,
            version,
            pk_script: pk_script.clone(),
        }];
        let mut op_return_only = Vec::new();
        let has_op_return = op_return_bytes.is_some();
        if let Some(ref data) = op_return_bytes {
            let op_script = build_op_return_script(data)?;
            let op_out = TxOut {
                value: 0,
                version: 0,
                pk_script: op_script,
            };
            outputs.push(op_out.clone());
            op_return_only.push(op_out);
        }
        let (acct_idx, acct_name) = self.resolve_spend_account(source_account)?;
        let change_acct = self.default_change_account(acct_idx);
        let ctx = Ctx::background();
        let mut rng = ProcessRandom;
        let mut placeholder_change = StaticScriptChangeSource::p2pkh_placeholder();
        let authored = match self.wallet.new_unsigned_transaction(
            &outputs,
            relay_fee,
            acct_idx,
            1,
            OutputSelectionAlgorithm::Default,
            Some(&mut placeholder_change),
            None,
            &mut rng,
        ) {
            Ok(mut dry) => {
                if dry.change_index >= 0 {
                    let chg_idx = usize::try_from(dry.change_index)
                        .map_err(|_| "Invalid change output index".to_string())?;
                    let change_addr =
                        self.wallet
                            .new_change_address(&ctx, change_acct)
                            .map_err(|err| {
                                format!(
                                    "Failed to derive change address: {}",
                                    sanitize_wallet_error(&err.to_string())
                                )
                            })?;
                    let (chg_ver, chg_script) = change_addr.payment_script();
                    let matches_placeholder = dry.tx.tx_out.get(chg_idx).is_some_and(|out| {
                        out.pk_script.len() == chg_script.len() && out.version == chg_ver
                    });
                    if matches_placeholder {
                        let out = &mut dry.tx.tx_out[chg_idx];
                        out.pk_script = chg_script;
                        out.version = chg_ver;
                        dry
                    } else {
                        let mut real_change = StaticScriptChangeSource::new(chg_script, chg_ver);
                        self.wallet
                            .new_unsigned_transaction(
                                &outputs,
                                relay_fee,
                                acct_idx,
                                1,
                                OutputSelectionAlgorithm::Default,
                                Some(&mut real_change),
                                None,
                                &mut rng,
                            )
                            .map_err(|err| {
                                format!(
                                    "Cannot build unsigned transaction: {}",
                                    sanitize_wallet_error(&err.to_string())
                                )
                            })?
                    }
                } else {
                    dry
                }
            }
            Err(err) if err.is_kind(PurseErrorKind::InsufficientBalance) => {
                match self.try_author_sweep(acct_idx, version, pk_script, &op_return_only) {
                    Ok((mut sweep, max_val)) if max_val > 0 && amount.0 <= max_val => {
                        Self::finalize_sweep_amount_checked(
                            &mut sweep, amount.0, max_val, relay_fee,
                        )?;
                        sweep
                    }
                    Ok((sweep, max_val)) => {
                        let sweep_info = (max_val > 0).then(|| {
                            (
                                Atoms(max_val),
                                Atoms(sweep.total_input.0.saturating_sub(max_val).max(0)),
                            )
                        });
                        return Err(self.diagnose_insufficient_balance(
                            acct_idx,
                            &acct_name,
                            Some(amount),
                            sweep_info,
                        ));
                    }
                    Err(_) => {
                        return Err(self.diagnose_insufficient_balance(
                            acct_idx,
                            &acct_name,
                            Some(amount),
                            None,
                        ));
                    }
                }
            }
            Err(err) => {
                return Err(format!(
                    "Cannot build transaction: {}",
                    sanitize_wallet_error(&err.to_string())
                ));
            }
        };
        if let Some(expected_fee) = previewed_fee {
            let total_out: i64 = authored.tx.tx_out.iter().map(|o| o.value).sum();
            let actual_fee = authored.total_input.0.saturating_sub(total_out).max(0);
            let max_allowed = expected_fee
                .0
                .saturating_add((expected_fee.0 / 4).max(10_000));
            if actual_fee > max_allowed {
                return Err(format!(
                    "Network fee changed since preview ({} DCR vs {} DCR previewed) — please review and send again",
                    Atoms(actual_fee).format_precise(),
                    expected_fee.format_precise()
                ));
            }
        }
        Ok(PreparedSendTx {
            wallet: Arc::clone(&self.wallet),
            authored,
            acct_name,
            amount,
            has_op_return,
        })
    }

    /// Signs, records, and broadcasts a DCR transfer via `Wallet::send_outputs`.
    ///
    /// Supports `decred:<addr>?amount=<dcr>&op_return=<hex>` payment URIs.
    ///
    /// # Errors
    /// Returns an error if locked, offline, invalid address/amount/`OP_RETURN`, or broadcast fails.
    pub fn send_dcr(&self, recipient_raw: &str, amount_str: &str) -> Result<String, String> {
        self.send_dcr_from_account(recipient_raw, amount_str, "", None)
    }

    /// Signs, records, and broadcasts a DCR transfer with an optional 0-DCR
    /// version-0 `OP_RETURN` output via `Wallet::send_outputs`.
    ///
    /// # Errors
    /// Returns an error if locked, offline, invalid address/amount/`OP_RETURN`, or broadcast fails.
    pub fn send_dcr_with_op_return(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
    ) -> Result<String, String> {
        self.send_dcr_from_account(recipient_raw, amount_str, op_return_raw, None)
    }

    /// Signs, records, and broadcasts a DCR transfer from `source_account` (or
    /// the smart default spend account when `None`), automatically using a
    /// 1-output sweep transaction when sending the full account balance minus
    /// the exact relay fee.
    ///
    /// # Errors
    /// Returns an actionable error if locked, offline, invalid, or broadcast fails.
    pub fn send_dcr_from_account(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
    ) -> Result<String, String> {
        self.send_dcr_from_account_with_mode(
            recipient_raw,
            amount_str,
            op_return_raw,
            OpReturnInputMode::Hex,
            source_account,
        )
    }

    /// Signs, records, and broadcasts a DCR transfer with `op_return_raw` parsed
    /// according to `op_return_mode` (`Hex` or `Text`).
    ///
    /// # Errors
    /// Returns an actionable error if locked, offline, invalid, or broadcast fails.
    pub fn send_dcr_from_account_with_mode(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        op_return_mode: OpReturnInputMode,
        source_account: Option<u32>,
    ) -> Result<String, String> {
        if self.wallet.watching_only() {
            return Err("Watch-only wallets cannot send transactions".to_string());
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before sending DCR".to_string());
        }
        let parsed = parse_decred_uri(recipient_raw);
        let addr = decode_address(&parsed.address, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let amount = resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let relay_fee = self.wallet.relay_fee();
        let (version, pk_script) = addr.payment_script();
        if is_dust_p2pkh_like(amount.0, pk_script.len(), relay_fee) {
            return Err("Amount is below the Decred network dust threshold".to_string());
        }
        let op_return_bytes = resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;
        let mut outputs = vec![TxOut {
            value: amount.0,
            version,
            pk_script: pk_script.clone(),
        }];
        let mut op_return_only = Vec::new();
        if let Some(ref data) = op_return_bytes {
            let op_script = build_op_return_script(data)?;
            let op_out = TxOut {
                value: 0,
                version: 0,
                pk_script: op_script,
            };
            outputs.push(op_out.clone());
            op_return_only.push(op_out);
        }
        let (acct_idx, acct_name) = self.resolve_spend_account(source_account)?;
        let change_acct = self.default_change_account(acct_idx);
        let ctx = Ctx::background();
        let hash = match self
            .wallet
            .send_outputs(&ctx, &outputs, acct_idx, change_acct, 1)
        {
            Ok(h) => h,
            Err(err) if err.is_kind(PurseErrorKind::InsufficientBalance) => {
                match self.try_author_sweep(acct_idx, version, pk_script, &op_return_only) {
                    Ok((mut sweep, max_val)) if max_val > 0 && amount.0 <= max_val => {
                        Self::finalize_sweep_amount_checked(
                            &mut sweep, amount.0, max_val, relay_fee,
                        )?;
                        let backend = self.wallet.network_backend().map_err(|e| {
                            format!(
                                "Network offline — cannot broadcast transaction: {}",
                                sanitize_wallet_error(&e.to_string())
                            )
                        })?;
                        let mut prev_scripts: PrevScripts =
                            HashMap::with_capacity(sweep.tx.tx_in.len());
                        for (tx_in, prev_script) in
                            sweep.tx.tx_in.iter().zip(sweep.prev_scripts.iter())
                        {
                            prev_scripts.insert(
                                outpoint_key(&tx_in.previous_out_point),
                                prev_script.clone(),
                            );
                        }
                        let empty_keys = BTreeMap::new();
                        let empty_scripts = HashMap::new();
                        let (sig_errs, sign_res) = self.wallet.sign_transaction(
                            &mut sweep.tx,
                            SIG_HASH_ALL,
                            &prev_scripts,
                            &empty_keys,
                            &empty_scripts,
                        );
                        sign_res.map_err(|e| {
                            format!(
                                "Failed to sign transaction: {}",
                                sanitize_wallet_error(&e.to_string())
                            )
                        })?;
                        if let Some(first) = sig_errs.first() {
                            return Err(format!(
                                "Failed to sign input #{}: {}",
                                first.input_index, first.error
                            ));
                        }
                        self.wallet
                            .check_high_fees(sweep.total_input, &sweep.tx)
                            .map_err(|e| {
                                format!(
                                    "Send aborted (high fee safety check): {}",
                                    sanitize_wallet_error(&e.to_string())
                                )
                            })?;
                        self.wallet
                            .publish_transaction(&ctx, &sweep.tx, &*backend)
                            .map_err(|e| {
                                format!("Send failed: {}", sanitize_wallet_error(&e.to_string()))
                            })?
                    }
                    Ok((sweep, max_val)) => {
                        let sweep_info = (max_val > 0).then(|| {
                            (
                                Atoms(max_val),
                                Atoms(sweep.total_input.0.saturating_sub(max_val).max(0)),
                            )
                        });
                        return Err(self.diagnose_insufficient_balance(
                            acct_idx,
                            &acct_name,
                            Some(amount),
                            sweep_info,
                        ));
                    }
                    Err(_) => {
                        return Err(self.diagnose_insufficient_balance(
                            acct_idx,
                            &acct_name,
                            Some(amount),
                            None,
                        ));
                    }
                }
            }
            Err(err) => {
                return Err(format!(
                    "Send failed: {}",
                    sanitize_wallet_error(&err.to_string())
                ));
            }
        };
        self.invalidate_snapshot();
        let short = truncate_middle(&hash.to_string(), 8, 6);
        if op_return_bytes.is_some() {
            Ok(format!(
                "Broadcast {} DCR with OP_RETURN from {acct_name} ({short})",
                amount.format_precise()
            ))
        } else {
            Ok(format!(
                "Broadcast {} DCR from {acct_name} ({short})",
                amount.format_precise()
            ))
        }
    }

    /// Prepares a `Send`-safe [`PreparedHardwareVerifyAddress`] job for off-thread
    /// receive-address verification on the paired hardware wallet.
    ///
    /// # Errors
    /// Returns an error if the active receive address cannot be derived.
    pub fn prepare_verify_receive_on_device(
        &self,
    ) -> Result<PreparedHardwareVerifyAddress, String> {
        let receive_acct = self.default_receive_account();
        let addr = self
            .wallet
            .current_address(receive_acct)
            .map_err(|e| format!("Failed to read active receive address: {e}"))?;
        let expected_addr = addr.to_string();
        let path = self.resolve_address_derivation(&addr)?;
        Ok(PreparedHardwareVerifyAddress {
            network: self.entry.network.to_hw_network(),
            path,
            expected_addr,
        })
    }

    /// Displays the current receive address on a connected Trezor/Ledger screen
    /// and verifies that the device-derived address matches the wallet byte-for-byte.
    ///
    /// # Errors
    /// Returns an error if the address derivation path cannot be resolved,
    /// the device rejects, or the displayed address does not match.
    pub fn verify_receive_address_on_device(
        &self,
        device: &dyn HardwareSigner,
    ) -> Result<String, String> {
        self.prepare_verify_receive_on_device()?.execute(device)
    }

    fn find_wallet_address(&self, addr: &Address) -> Option<(u32, String, u32, Option<u32>, bool)> {
        if let Ok(known) = self.wallet.known_address(addr) {
            let account = known.managed().account();
            let account_name = String::from_utf8_lossy(known.account_name()).into_owned();
            let branch = if known.managed().internal() {
                INTERNAL_BRANCH
            } else {
                EXTERNAL_BRANCH
            };
            // Imported non-HD addresses have no BIP-44 child index; keep None
            // so hardware derivation never fabricates child index 0.
            let child = if account == IMPORTED_ADDR_ACCOUNT {
                None
            } else {
                known.managed().index()
            };
            return Some((account, account_name, branch, child, true));
        }

        // Look ahead past each account's persisted `addrmgr` cursor so freshly
        // displayed receive addresses (`current_address`, which does not persist
        // its child index in `addrmgr` until issued/used) and unissued gap-limit
        // addresses across all accounts are recognized as belonging to this wallet.
        let accounts = self
            .wallet
            .accounts()
            .map(|a| a.accounts)
            .unwrap_or_default();
        let acct_rows: Vec<(u32, String, u32, u32)> = if accounts.is_empty() {
            vec![(0, "default".to_string(), u32::MAX, u32::MAX)]
        } else {
            accounts
                .into_iter()
                .filter(|a| a.properties.account_number != IMPORTED_ADDR_ACCOUNT)
                .map(|a| {
                    let props = a.properties;
                    (
                        props.account_number,
                        String::from_utf8_lossy(&props.account_name).into_owned(),
                        props.last_returned_external_index,
                        props.last_returned_internal_index,
                    )
                })
                .collect()
        };

        let gap_lookahead = self.wallet.gap_limit().max(20);
        for (acct, acct_name, last_ext, last_int) in acct_rows {
            let next_idxs = self.wallet.bip0044_branch_next_indexes(acct).ok();
            let mut acct_xpub_fallback = None;
            let mut acct_xpub_loaded = false;
            let branches = [
                (
                    EXTERNAL_BRANCH,
                    last_ext,
                    next_idxs.map_or(0, |(ext, _)| ext),
                ),
                (
                    INTERNAL_BRANCH,
                    last_int,
                    next_idxs.map_or(0, |(_, int)| int),
                ),
            ];
            for (branch, last_returned, next_idx) in branches {
                let start = if last_returned == u32::MAX {
                    0
                } else {
                    last_returned.saturating_add(1)
                };
                let window = if start == 0 {
                    gap_lookahead.max(64)
                } else {
                    gap_lookahead.max(32)
                };
                let end = next_idx
                    .max(start)
                    .saturating_add(window)
                    .min(start.saturating_add(128));

                // Fast check of the account's active next index first.
                if let Ok(cand) = self.wallet.address_at_idx(acct, branch, next_idx)
                    && cand.address() == addr
                {
                    return Some((acct, acct_name, branch, Some(next_idx), false));
                }

                let mut branch_key_fallback = None;
                for idx in start..=end {
                    if idx == next_idx {
                        continue;
                    }
                    if let Ok(cand) = self.wallet.address_at_idx(acct, branch, idx) {
                        if cand.address() == addr {
                            return Some((acct, acct_name, branch, Some(idx), false));
                        }
                        continue;
                    }
                    if !acct_xpub_loaded {
                        acct_xpub_fallback = self.wallet.account_xpub(acct).ok();
                        acct_xpub_loaded = true;
                    }
                    if branch_key_fallback.is_none() {
                        branch_key_fallback = acct_xpub_fallback
                            .as_ref()
                            .and_then(|xpub| xpub.child(branch).ok());
                    }
                    if let Some(ref bk) = branch_key_fallback
                        && let Ok(child) = bk.child(idx)
                    {
                        let pkh = hash160(child.serialized_pub_key());
                        if let Ok(cand) =
                            new_address_pub_key_hash_ecdsa_secp256k1_v0(&pkh, &self.params)
                            && cand == *addr
                        {
                            return Some((acct, acct_name, branch, Some(idx), false));
                        }
                    }
                }
            }
        }
        None
    }

    fn resolve_address_derivation(&self, addr: &Address) -> Result<DerivationPath, String> {
        let hw_net = self.entry.network.to_hw_network();
        match self.find_wallet_address(addr) {
            Some((acct, _, branch, Some(index), _)) => {
                let real_acct =
                    if self.entry.watch_only && acct == 0 && self.entry.hardware_account > 0 {
                        self.entry.hardware_account
                    } else {
                        acct
                    };
                Ok(DerivationPath::bip44_address(
                    hw_net, real_acct, branch, index,
                ))
            }
            Some((_, _, _, None, _)) => Err(format!(
                "Address {addr} is an imported non-HD address with no BIP-44 hardware derivation path"
            )),
            None => Err(format!(
                "Could not resolve BIP-44 derivation path for address {addr}"
            )),
        }
    }

    /// Builds an unsigned `MsgTx` and matching [`HardwareSignTxRequest`] with
    /// exact BIP-44 input/change derivation paths and previous transaction data.
    ///
    /// Supports `decred:<addr>?amount=<dcr>&op_return=<hex>` payment URIs.
    ///
    /// # Errors
    /// Returns an error if the address/amount/`OP_RETURN` is invalid, funds are
    /// insufficient, or input derivation paths cannot be resolved.
    pub fn build_hardware_sign_request(
        &self,
        recipient_raw: &str,
        amount_str: &str,
    ) -> Result<(MsgTx, HardwareSignTxRequest, String, Atoms), String> {
        self.build_hardware_sign_request_with_op_return(recipient_raw, amount_str, "")
    }

    /// Builds an unsigned `MsgTx` and matching [`HardwareSignTxRequest`] with an
    /// optional 0-DCR version-0 `OP_RETURN` output.
    ///
    /// # Errors
    /// Returns an error if the address/amount/`OP_RETURN` is invalid, funds are
    /// insufficient, or input derivation paths cannot be resolved.
    pub fn build_hardware_sign_request_with_op_return(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
    ) -> Result<(MsgTx, HardwareSignTxRequest, String, Atoms), String> {
        self.build_hardware_sign_request_from_account(
            recipient_raw,
            amount_str,
            op_return_raw,
            None,
        )
    }

    /// Builds an unsigned `MsgTx` and matching [`HardwareSignTxRequest`] from
    /// `source_account` (or the smart default spend account when `None`),
    /// supporting both standard change-bearing transactions and exact 1-output
    /// sweeps (`change_index = -1` so the device displays the recipient address).
    ///
    /// # Errors
    /// Returns an actionable error if the address/amount/`OP_RETURN` is invalid,
    /// funds are insufficient, or input derivation paths cannot be resolved.
    pub fn build_hardware_sign_request_from_account(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
    ) -> Result<(MsgTx, HardwareSignTxRequest, String, Atoms), String> {
        self.build_hardware_sign_request_from_account_with_mode(
            recipient_raw,
            amount_str,
            op_return_raw,
            OpReturnInputMode::Hex,
            source_account,
        )
    }

    /// Authors an unsigned hardware signing request with `op_return_raw` parsed
    /// according to `op_return_mode` (`Hex` or `Text`).
    ///
    /// # Errors
    /// Returns an actionable error if the address/amount/`OP_RETURN` is invalid,
    /// funds are insufficient, or input derivation paths cannot be resolved.
    pub fn build_hardware_sign_request_from_account_with_mode(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        op_return_mode: OpReturnInputMode,
        source_account: Option<u32>,
    ) -> Result<(MsgTx, HardwareSignTxRequest, String, Atoms), String> {
        let parsed = parse_decred_uri(recipient_raw);
        let addr = decode_address(&parsed.address, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let amount = resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let relay_fee = self.wallet.relay_fee();
        let (version, pk_script) = addr.payment_script();
        if is_dust_p2pkh_like(amount.0, pk_script.len(), relay_fee) {
            return Err("Amount is below the Decred network dust threshold".to_string());
        }
        let op_return_bytes = resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;
        let mut outputs = vec![TxOut {
            value: amount.0,
            version,
            pk_script: pk_script.clone(),
        }];
        let mut op_return_only = Vec::new();
        if let Some(ref data) = op_return_bytes {
            let op_script = build_op_return_script(data)?;
            let op_out = TxOut {
                value: 0,
                version: 0,
                pk_script: op_script,
            };
            outputs.push(op_out.clone());
            op_return_only.push(op_out);
        }
        let (acct_idx, acct_name) = self.resolve_spend_account(source_account)?;
        let change_acct = self.default_change_account(acct_idx);
        let ctx = Ctx::background();
        let mut rng = ProcessRandom;
        let mut placeholder_change = StaticScriptChangeSource::p2pkh_placeholder();
        let authored = match self.wallet.new_unsigned_transaction(
            &outputs,
            relay_fee,
            acct_idx,
            1,
            OutputSelectionAlgorithm::Default,
            Some(&mut placeholder_change),
            None,
            &mut rng,
        ) {
            Ok(mut dry) => {
                if dry.change_index >= 0 {
                    let chg_idx = usize::try_from(dry.change_index)
                        .map_err(|_| "Invalid change output index".to_string())?;
                    let change_addr =
                        self.wallet
                            .new_change_address(&ctx, change_acct)
                            .map_err(|err| {
                                format!(
                                    "Failed to derive change address: {}",
                                    sanitize_wallet_error(&err.to_string())
                                )
                            })?;
                    let (chg_ver, chg_script) = change_addr.payment_script();
                    let matches_placeholder = dry.tx.tx_out.get(chg_idx).is_some_and(|out| {
                        out.pk_script.len() == chg_script.len() && out.version == chg_ver
                    });
                    if matches_placeholder {
                        let out = &mut dry.tx.tx_out[chg_idx];
                        out.pk_script = chg_script;
                        out.version = chg_ver;
                        dry
                    } else {
                        let mut real_change = StaticScriptChangeSource::new(chg_script, chg_ver);
                        self.wallet
                            .new_unsigned_transaction(
                                &outputs,
                                relay_fee,
                                acct_idx,
                                1,
                                OutputSelectionAlgorithm::Default,
                                Some(&mut real_change),
                                None,
                                &mut rng,
                            )
                            .map_err(|err| {
                                format!(
                                    "Cannot build unsigned transaction: {}",
                                    sanitize_wallet_error(&err.to_string())
                                )
                            })?
                    }
                } else {
                    dry
                }
            }
            Err(err) if err.is_kind(PurseErrorKind::InsufficientBalance) => {
                match self.try_author_sweep(acct_idx, version, pk_script, &op_return_only) {
                    Ok((mut sweep, max_val)) if max_val > 0 && amount.0 <= max_val => {
                        Self::finalize_sweep_amount_checked(
                            &mut sweep, amount.0, max_val, relay_fee,
                        )?;
                        sweep
                    }
                    Ok((sweep, max_val)) => {
                        let sweep_info = (max_val > 0).then(|| {
                            (
                                Atoms(max_val),
                                Atoms(sweep.total_input.0.saturating_sub(max_val).max(0)),
                            )
                        });
                        return Err(self.diagnose_insufficient_balance(
                            acct_idx,
                            &acct_name,
                            Some(amount),
                            sweep_info,
                        ));
                    }
                    Err(_) => {
                        return Err(self.diagnose_insufficient_balance(
                            acct_idx,
                            &acct_name,
                            Some(amount),
                            None,
                        ));
                    }
                }
            }
            Err(err) => {
                return Err(format!(
                    "Cannot build unsigned transaction: {}",
                    sanitize_wallet_error(&err.to_string())
                ));
            }
        };

        let mut unique_prev_hashes: Vec<Hash> = Vec::with_capacity(authored.tx.tx_in.len());
        let mut seen_prev_hashes: HashSet<Hash> = HashSet::with_capacity(authored.tx.tx_in.len());
        for inp in &authored.tx.tx_in {
            if seen_prev_hashes.insert(inp.previous_out_point.hash) {
                unique_prev_hashes.push(inp.previous_out_point.hash);
            }
        }
        let (prev_txs, _, _) = self.wallet.get_transactions_by_hashes(&unique_prev_hashes);
        let prev_tx_map: HashMap<Hash, MsgTx> = prev_txs
            .into_iter()
            .map(|ptx| (ptx.tx_hash(), ptx))
            .collect();
        let hw_net = self.entry.network.to_hw_network();

        let mut hw_inputs = Vec::with_capacity(authored.tx.tx_in.len());
        for (idx, tx_in) in authored.tx.tx_in.iter().enumerate() {
            let prev_script = authored.prev_scripts.get(idx).cloned().unwrap_or_default();
            let pkh = extract_p2pkh_or_stake_p2pkh_hash(&prev_script).ok_or_else(|| {
                format!("Hardware signing only supports P2PKH or mature stake P2PKH inputs (input #{idx})")
            })?;
            let in_addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(pkh, &self.params)
                .map_err(|e| format!("Invalid input #{idx} address: {e}"))?;
            let derivation = self.resolve_address_derivation(&in_addr)?;
            let prev_tx = prev_tx_map
                .get(&tx_in.previous_out_point.hash)
                .cloned()
                .map(|ptx| PrevTxData {
                    hash: *tx_in.previous_out_point.hash.as_bytes(),
                    version: ptx.version,
                    lock_time: ptx.lock_time,
                    expiry: ptx.expiry,
                    tx: ptx,
                });
            hw_inputs.push(HardwareTxInput {
                prev_hash: *tx_in.previous_out_point.hash.as_bytes(),
                prev_index: tx_in.previous_out_point.index,
                tree: tx_in.previous_out_point.tree,
                sequence: tx_in.sequence,
                amount: tx_in.value_in,
                block_height: tx_in.block_height,
                block_index: tx_in.block_index,
                derivation,
                prev_script_pk: prev_script,
                prev_script_version: 0,
                prev_tx,
            });
        }

        let mut hw_outputs = Vec::with_capacity(authored.tx.tx_out.len());
        for (idx, out) in authored.tx.tx_out.iter().enumerate() {
            if let Some(payload) = extract_op_return_payload(out.version, &out.pk_script) {
                hw_outputs.push(HardwareTxOutput {
                    amount: out.value,
                    script_pk: out.pk_script.clone(),
                    script_version: out.version,
                    address: None,
                    change_derivation: None,
                    op_return_data: Some(payload),
                });
                continue;
            }
            let out_addr = if out.version == 0 {
                let (_, addrs) = extract_addrs_v0(&out.pk_script, &self.params);
                addrs.into_iter().next()
            } else {
                None
            };
            let change_derivation = if i64::try_from(idx).ok() == Some(authored.change_index) {
                out_addr
                    .as_ref()
                    .and_then(|a| self.resolve_address_derivation(a).ok())
            } else {
                None
            };
            hw_outputs.push(HardwareTxOutput {
                amount: out.value,
                script_pk: out.pk_script.clone(),
                script_version: out.version,
                address: out_addr.map(|a| a.to_string()),
                change_derivation,
                op_return_data: None,
            });
        }

        let req = HardwareSignTxRequest {
            network: hw_net,
            tx_version: authored.tx.version,
            lock_time: authored.tx.lock_time,
            expiry: authored.tx.expiry,
            inputs: hw_inputs,
            outputs: hw_outputs,
        };
        Ok((authored.tx, req, acct_name, amount))
    }

    /// Authors an unsigned transaction, signs every input on the connected
    /// Trezor/Ledger hardware device, attaches the resulting Decred `scriptSig`s,
    /// and broadcasts the signed transaction via `Wallet::publish_transaction`.
    ///
    /// # Errors
    /// Returns an error if transaction authoring, on-device confirmation/signing,
    /// or network broadcast fails.
    pub fn send_dcr_hardware(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        device: &dyn HardwareSigner,
    ) -> Result<String, String> {
        self.send_dcr_hardware_with_op_return(recipient_raw, amount_str, "", device)
    }

    /// Authors an unsigned transaction with an optional 0-DCR version-0
    /// `OP_RETURN` output, signs every input on the connected Trezor/Ledger
    /// hardware device, and broadcasts the signed transaction.
    ///
    /// # Errors
    /// Returns an error if transaction authoring, on-device confirmation/signing,
    /// or network broadcast fails.
    pub fn send_dcr_hardware_with_op_return(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        device: &dyn HardwareSigner,
    ) -> Result<String, String> {
        self.send_dcr_hardware_from_account(recipient_raw, amount_str, op_return_raw, None, device)
    }

    /// Prepares a `Send`-safe [`PreparedHardwareSendTx`] job for off-thread
    /// on-device signing and broadcast, checking that the authored fee has not
    /// spiked above `previewed_fee`.
    ///
    /// # Errors
    /// Returns an error if authoring fails or the network fee exceeded tolerance.
    pub fn prepare_hardware_send_from_account(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
        previewed_fee: Option<Atoms>,
    ) -> Result<PreparedHardwareSendTx, String> {
        let (tx, req, acct_name, amount) = self.build_hardware_sign_request_from_account(
            recipient_raw,
            amount_str,
            op_return_raw,
            source_account,
        )?;
        if let Some(expected_fee) = previewed_fee {
            let total_in: i64 = req
                .inputs
                .iter()
                .map(|i| i.amount)
                .fold(0i64, i64::saturating_add);
            let total_out: i64 = tx.tx_out.iter().map(|o| o.value).sum();
            let actual_fee = total_in.saturating_sub(total_out).max(0);
            let max_allowed = expected_fee
                .0
                .saturating_add((expected_fee.0 / 4).max(10_000));
            if actual_fee > max_allowed {
                return Err(format!(
                    "Network fee changed since preview ({} DCR vs {} DCR previewed) — please review and send again",
                    Atoms(actual_fee).format_precise(),
                    expected_fee.format_precise()
                ));
            }
        }
        let expected_account = req
            .inputs
            .first()
            .and_then(|i| i.derivation.as_slice().get(2))
            .map(|&raw| raw & !koban_hw::HARDENED);
        let db_acct = if self.entry.watch_only {
            0
        } else {
            expected_account.unwrap_or(0)
        };
        let expected_xpub = self.account_xpub(db_acct).ok();
        Ok(PreparedHardwareSendTx {
            wallet: Arc::clone(&self.wallet),
            tx,
            req,
            acct_name,
            amount,
            expected_account,
            expected_xpub,
        })
    }

    /// Prepares a `Send`-safe [`PreparedPassportSendTx`] containing the `dcr-rs`
    /// airgap v3 CBOR + `UR:DCR-SIGN-REQUEST` package for Passport Prime.
    ///
    /// # Errors
    /// Returns an error if transaction authoring fails, fee tolerance is
    /// exceeded, or airgap v3 encoding fails.
    pub fn prepare_passport_send_from_account(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
        previewed_fee: Option<Atoms>,
    ) -> Result<PreparedPassportSendTx, String> {
        let prepared = self.prepare_hardware_send_from_account(
            recipient_raw,
            amount_str,
            op_return_raw,
            source_account,
            previewed_fee,
        )?;
        let acct_num = prepared
            .req
            .inputs
            .first()
            .and_then(|inp| inp.derivation.as_slice().get(2))
            .map_or(0, |&raw| raw & !koban_hw::HARDENED);
        let acct_xpub = self.account_xpub(acct_num).ok();
        let package = build_passport_sign_tx_package(&prepared.req, acct_xpub.as_deref())?;
        Ok(PreparedPassportSendTx {
            wallet: prepared.wallet,
            tx: prepared.tx,
            req: prepared.req,
            acct_name: prepared.acct_name,
            amount: prepared.amount,
            package,
            verified_tx: None,
        })
    }

    /// Prepares an air-gapped Passport Prime message signing request.
    ///
    /// # Errors
    /// Returns an error if the address is unknown to this wallet or message
    /// encoding fails.
    pub fn prepare_passport_sign_message(
        &self,
        address_str: &str,
        message: &str,
    ) -> Result<PreparedPassportSignMessage, String> {
        let job = self.prepare_sign_message_hardware(address_str, message)?;
        let package = build_passport_sign_message_package(
            job.network,
            &job.path,
            &job.address,
            &job.message,
            job.expected_xpub.as_deref(),
        )?;
        Ok(PreparedPassportSignMessage {
            params: job.params,
            address: job.address,
            message: job.message,
            package,
        })
    }

    /// Builds a passive companion balance package (`balance.dcr` +
    /// `UR:DCR-BALANCE/...`) for Passport Prime's home screen.
    ///
    /// # Errors
    /// Returns an error if balances cannot be queried from the wallet store.
    pub fn build_passport_balance_export(
        &self,
        fiat_rate_usd_cents: Option<u64>,
    ) -> Result<PassportBalancePackage, String> {
        let snap = self.snapshot();
        let total_atoms = snap.balances.total().0;
        let hw_net = self.entry.network.to_hw_network();
        let account_fp = self
            .account_xpub(0)
            .ok()
            .and_then(|xpub| account_fingerprint_from_xpub(hw_net, &xpub).ok());
        let fiat_usd = fiat_rate_usd_cents.map(|cents_per_dcr| {
            let dcr = (total_atoms.max(0) as f64) / 100_000_000.0;
            dcr * (cents_per_dcr as f64 / 100.0)
        });
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let as_of = crate::types::format_utc_timestamp(now_secs);
        Ok(build_passport_balance_package(
            hw_net,
            account_fp,
            total_atoms,
            fiat_usd,
            &as_of,
        ))
    }

    /// Returns a clear on-device verification hint for air-gapped Passport Prime
    /// receive addresses (exact BIP-44 path and index to inspect on Passport).
    ///
    /// # Errors
    /// Returns an error if the active receive address cannot be derived.
    pub fn passport_receive_verification_hint(&self) -> Result<String, String> {
        let job = self.prepare_verify_receive_on_device()?;
        let index = job.path.as_slice().get(4).copied().unwrap_or(0);
        Ok(format!(
            "Verify on Passport Prime > Receive > index #{index} ({}) matches {}",
            job.path, job.expected_addr
        ))
    }

    /// Prepares a `Send`-safe [`PreparedKeystoneSendTx`] containing the `dcr-rs`
    /// air-gap v3 + network CBOR wrapped in Keystone's `UR:DCR-SIGN-REQUEST/...`.
    ///
    /// # Errors
    /// Returns an error if transaction authoring fails, fee tolerance is
    /// exceeded, or Keystone UR encoding fails.
    pub fn prepare_keystone_send_from_account(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
        previewed_fee: Option<Atoms>,
    ) -> Result<PreparedKeystoneSendTx, String> {
        let prepared = self.prepare_hardware_send_from_account(
            recipient_raw,
            amount_str,
            op_return_raw,
            source_account,
            previewed_fee,
        )?;
        let acct_xpub = self.paired_account_xpub(&prepared.req);
        let package = build_keystone_sign_tx_package(
            &prepared.req,
            acct_xpub.as_deref(),
            DEFAULT_QR_FRAGMENT_BYTES,
        )?;
        Ok(PreparedKeystoneSendTx {
            wallet: prepared.wallet,
            tx: prepared.tx,
            req: prepared.req,
            acct_name: prepared.acct_name,
            amount: prepared.amount,
            package,
            verified_tx: None,
        })
    }

    /// Prepares an air-gapped Keystone 3 Pro `UR:DCR-SIGN-MESSAGE/...` job.
    ///
    /// # Errors
    /// Returns an error if the address is unknown to this wallet or message
    /// encoding fails.
    pub fn prepare_keystone_sign_message(
        &self,
        address_str: &str,
        message: &str,
    ) -> Result<PreparedKeystoneSignMessage, String> {
        let job = self.prepare_sign_message_hardware(address_str, message)?;
        let package = build_keystone_sign_message_package(
            job.network,
            &job.path,
            &job.message,
            job.expected_xpub.as_deref(),
        )?;
        Ok(PreparedKeystoneSignMessage {
            params: job.params,
            address: job.address,
            message: job.message,
            package,
        })
    }

    /// Returns a clear on-device verification hint for Keystone 3 Pro receive
    /// addresses showing Network, Account, and Address Index.
    ///
    /// # Errors
    /// Returns an error if the active receive address cannot be derived.
    pub fn keystone_receive_verification_hint(&self) -> Result<String, String> {
        let job = self.prepare_verify_receive_on_device()?;
        let acct = job
            .path
            .as_slice()
            .get(2)
            .map_or(0, |&raw| raw & !koban_hw::HARDENED);
        let index = job.path.as_slice().get(4).copied().unwrap_or(0);
        Ok(format!(
            "Verify on Keystone 3 Pro > Decred Receive > {} Account #{acct}, Address #{index} ({}) matches {}",
            self.entry.network.display_name(),
            job.path,
            job.expected_addr
        ))
    }

    /// Builds an unsigned consensus Decred `SStx` ticket purchase transaction
    /// and matching [`HardwareSignTxRequest`] for hardware signing (Keystone 3
    /// Pro over QR or USB).
    ///
    /// `voting_address_raw` must be a valid P2PKH or P2SH voting address on the
    /// active network (e.g. a VSP voting address or solo voting address).
    /// When `reward_address_raw` is `None` or blank, rewards commit to a fresh
    /// external receive address owned by this hardware wallet.
    ///
    /// # Errors
    /// Returns an actionable error if the voting/reward address is invalid,
    /// stake difficulty cannot be queried, or confirmed spendable UTXOs are
    /// insufficient.
    pub fn build_hardware_ticket_purchase_request(
        &self,
        voting_address_raw: &str,
        reward_address_raw: Option<&str>,
    ) -> Result<(MsgTx, HardwareSignTxRequest, Atoms), String> {
        let voting_trimmed = voting_address_raw.trim();
        if voting_trimmed.is_empty() {
            return Err(
                "Enter a Decred voting address (from your VSP or solo voting wallet)".to_string(),
            );
        }
        let voting_addr = decode_address(voting_trimmed, &self.params).map_err(|_| {
            format!(
                "Invalid {} voting address",
                self.entry.network.display_name()
            )
        })?;
        let (voting_h160, voting_is_p2sh) = extract_address_hash160(&voting_addr)?;

        let sdiff = self
            .wallet
            .next_stake_difficulty()
            .map_err(|err| format!("Cannot read live ticket price (sync wallet first): {err}"))?;
        let ticket_price = sdiff.0;
        if ticket_price <= 0 {
            return Err(
                "Live ticket price is not available yet — finish SPV sync first".to_string(),
            );
        }

        // Validate explicit reward address before UTXO selection, but defer
        // persisting any fresh HD addresses in wallet.redb until confirmed funds
        // are proven sufficient.
        let explicit_reward_addr = match reward_address_raw.map(str::trim).filter(|s| !s.is_empty())
        {
            Some(raw) => Some(decode_address(raw, &self.params).map_err(|_| {
                format!(
                    "Invalid {} reward commitment address",
                    self.entry.network.display_name()
                )
            })?),
            None => None,
        };

        let mut by_acct = unlocked_eligible_inputs_for_accounts_on_wallet(&self.wallet, &[0], 1)?;
        let mut candidates = by_acct.remove(&0).unwrap_or_default();
        // Prefer largest UTXOs first to minimize input count and QR size.
        candidates.sort_by_key(|a| std::cmp::Reverse(a.prev_out.value));

        // Keystone firmware enforces MAX_DEVICE_OUTPUTS = 32; an SStx with N
        // inputs produces 1 + 2*N outputs, so cap Keystone ticket purchases at
        // 15 inputs (31 outputs).
        let max_sstx_inputs = if self.is_keystone_wallet() {
            15
        } else {
            koban_hw::keystone::MAX_SSTX_INPUTS
        };
        let relay_fee = self.wallet.relay_fee();
        let mut selected: Vec<PurseInput> = Vec::new();
        let mut total_in: i64 = 0;
        let mut est_fee: i64 = 0;
        for cand in candidates {
            if selected.len() >= max_sstx_inputs {
                break;
            }
            if extract_p2pkh_or_stake_p2pkh_hash(&cand.prev_out.pk_script).is_none() {
                continue;
            }
            total_in = total_in.saturating_add(cand.prev_out.value);
            selected.push(cand);
            let n = selected.len() as i64;
            // Conservative SStx serialized size: 16B header + n*(166B signed in) + 37B OP_SSTX + n*(43B commit + 37B change)
            let est_bytes = 16 + 37 + n * (166 + 43 + 37) + 16;
            est_fee = fee_for_serialize_size(relay_fee, est_bytes).max(10_000);
            if total_in >= ticket_price.saturating_add(est_fee) {
                break;
            }
        }

        if selected.is_empty() || total_in < ticket_price.saturating_add(est_fee) {
            return Err(format!(
                "Insufficient confirmed funds for ticket purchase: need {} DCR (+ {} DCR fee), found {} DCR",
                Atoms(ticket_price).format_precise(),
                Atoms(est_fee).format_precise(),
                Atoms(total_in).format_precise(),
            ));
        }

        // Funds are sufficient: now allocate fresh reward/change addresses cleanly.
        let ctx = Ctx::background();
        let reward_addr = match explicit_reward_addr {
            Some(addr) => addr,
            None => {
                let derived = self
                    .wallet
                    .new_external_address(&ctx, 0, GapPolicy::Wrap)
                    .map_err(|err| format!("Failed deriving ticket reward address: {err}"))?;
                decode_address(&derived.to_string(), &self.params)
                    .map_err(|err| format!("Failed decoding derived reward address: {err}"))?
            }
        };
        let (reward_h160, reward_is_p2sh) = extract_address_hash160(&reward_addr)?;
        let reward_derivation = if reward_is_p2sh {
            None
        } else {
            self.resolve_address_derivation(&reward_addr).ok()
        };

        let change_xpub = self
            .wallet
            .new_change_address(&ctx, 0)
            .map_err(|err| format!("Failed deriving stake change address: {err}"))?;
        let change_addr = decode_address(&change_xpub.to_string(), &self.params)
            .map_err(|err| format!("Failed decoding derived stake change address: {err}"))?;
        let (change_h160, change_is_p2sh) = extract_address_hash160(&change_addr)?;
        if change_is_p2sh {
            return Err("Hardware ticket change address must be P2PKH".to_string());
        }
        let change_derivation = self.resolve_address_derivation(&change_addr)?;

        let mut unique_prev_hashes: Vec<Hash> = Vec::with_capacity(selected.len());
        let mut seen: HashSet<Hash> = HashSet::with_capacity(selected.len());
        for inp in &selected {
            if seen.insert(inp.outpoint.hash) {
                unique_prev_hashes.push(inp.outpoint.hash);
            }
        }
        let (prev_txs, _, _) = self.wallet.get_transactions_by_hashes(&unique_prev_hashes);
        let prev_tx_map: HashMap<Hash, MsgTx> = prev_txs
            .into_iter()
            .map(|ptx| (ptx.tx_hash(), ptx))
            .collect();

        let hw_net = self.entry.network.to_hw_network();
        let mut hw_inputs = Vec::with_capacity(selected.len());
        let mut input_amounts = Vec::with_capacity(selected.len());
        for (idx, inp) in selected.iter().enumerate() {
            let pkh =
                extract_p2pkh_or_stake_p2pkh_hash(&inp.prev_out.pk_script).ok_or_else(|| {
                    format!("Ticket input #{idx} is not a P2PKH or mature stake P2PKH output")
                })?;
            let in_addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(pkh, &self.params)
                .map_err(|e| format!("Invalid ticket input #{idx} address: {e}"))?;
            let derivation = self.resolve_address_derivation(&in_addr)?;
            let prev_tx = prev_tx_map
                .get(&inp.outpoint.hash)
                .cloned()
                .map(|ptx| PrevTxData {
                    hash: *inp.outpoint.hash.as_bytes(),
                    version: ptx.version,
                    lock_time: ptx.lock_time,
                    expiry: ptx.expiry,
                    tx: ptx,
                });
            input_amounts.push(inp.prev_out.value);
            hw_inputs.push(HardwareTxInput {
                prev_hash: *inp.outpoint.hash.as_bytes(),
                prev_index: inp.outpoint.index,
                tree: inp.outpoint.tree,
                sequence: u32::MAX,
                amount: inp.prev_out.value,
                block_height: 0,
                block_index: u32::MAX,
                derivation,
                prev_script_pk: inp.prev_out.pk_script.clone(),
                prev_script_version: inp.prev_out.version,
                prev_tx,
            });
        }

        let hw_outputs = build_sstx_ticket_outputs(
            &voting_h160,
            voting_is_p2sh,
            &voting_addr.to_string(),
            &reward_h160,
            reward_is_p2sh,
            reward_derivation.as_ref(),
            &change_h160,
            &change_addr.to_string(),
            &change_derivation,
            ticket_price,
            &input_amounts,
            est_fee,
        )?;

        // Set a bounded SStx expiry (~1 stake difficulty window ahead) when
        // synced so an unmined ticket expires cleanly instead of hanging forever.
        let (_, tip_height) = self.wallet.main_chain_tip();
        let expiry = if tip_height > 0 {
            u32::try_from(tip_height).unwrap_or(0).saturating_add(144)
        } else {
            0
        };

        let req = HardwareSignTxRequest {
            network: hw_net,
            tx_version: 1,
            lock_time: 0,
            expiry,
            inputs: hw_inputs,
            outputs: hw_outputs,
        };
        let unsigned_tx = koban_hw::build_unsigned_msg_tx(&req);
        Ok((unsigned_tx, req, Atoms(ticket_price)))
    }

    /// Prepares a `Send`-safe [`PreparedHardwareSendTx`] ticket purchase (`SStx`)
    /// for USB hardware signing (e.g. Keystone 3 Pro USB EAPDU).
    ///
    /// # Errors
    /// Returns an error if ticket transaction construction fails.
    pub fn prepare_hardware_ticket_purchase(
        &self,
        voting_address_raw: &str,
        reward_address_raw: Option<&str>,
    ) -> Result<PreparedHardwareSendTx, String> {
        let (tx, req, price) =
            self.build_hardware_ticket_purchase_request(voting_address_raw, reward_address_raw)?;
        let expected_account = req
            .inputs
            .first()
            .and_then(|i| i.derivation.as_slice().get(2))
            .map(|&raw| raw & !koban_hw::HARDENED);
        let db_acct = if self.entry.watch_only {
            0
        } else {
            expected_account.unwrap_or(0)
        };
        let expected_xpub = self.account_xpub(db_acct).ok();
        Ok(PreparedHardwareSendTx {
            wallet: Arc::clone(&self.wallet),
            tx,
            req,
            acct_name: "staking".to_string(),
            amount: price,
            expected_account,
            expected_xpub,
        })
    }

    /// Prepares a `Send`-safe [`PreparedKeystoneSendTx`] ticket purchase (`SStx`)
    /// for air-gapped Keystone 3 Pro QR signing.
    ///
    /// # Errors
    /// Returns an error if ticket construction or Keystone UR encoding fails.
    pub fn prepare_keystone_ticket_purchase(
        &self,
        voting_address_raw: &str,
        reward_address_raw: Option<&str>,
    ) -> Result<PreparedKeystoneSendTx, String> {
        let (tx, req, price) =
            self.build_hardware_ticket_purchase_request(voting_address_raw, reward_address_raw)?;
        let acct_xpub = self.paired_account_xpub(&req);
        let package =
            build_keystone_sign_tx_package(&req, acct_xpub.as_deref(), DEFAULT_QR_FRAGMENT_BYTES)?;
        Ok(PreparedKeystoneSendTx {
            wallet: Arc::clone(&self.wallet),
            tx,
            req,
            acct_name: "staking".to_string(),
            amount: price,
            package,
            verified_tx: None,
        })
    }

    fn paired_account_xpub(&self, req: &HardwareSignTxRequest) -> Option<String> {
        if self.entry.watch_only {
            return self.account_xpub(0).ok();
        }
        let acct_num = req
            .inputs
            .first()
            .and_then(|inp| inp.derivation.as_slice().get(2))
            .map_or(0, |&raw| raw & !koban_hw::HARDENED);
        self.account_xpub(acct_num).ok()
    }

    /// Authors an unsigned transaction from `source_account` (or the smart
    /// default spend account when `None`), signs every input on the connected
    /// Trezor/Ledger hardware device, and broadcasts the signed transaction.
    ///
    /// # Errors
    /// Returns an error if transaction authoring, on-device confirmation/signing,
    /// or network broadcast fails.
    pub fn send_dcr_hardware_from_account(
        &self,
        recipient_raw: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
        device: &dyn HardwareSigner,
    ) -> Result<String, String> {
        let msg = self
            .prepare_hardware_send_from_account(
                recipient_raw,
                amount_str,
                op_return_raw,
                source_account,
                None,
            )?
            .execute(device)?;
        self.invalidate_snapshot();
        Ok(msg)
    }

    fn try_author_sweep(
        &self,
        account: u32,
        dest_version: u16,
        dest_script: Vec<u8>,
        fixed_outputs: &[TxOut],
    ) -> Result<(AuthoredTx, i64), PurseAnyError> {
        let relay_fee = self.wallet.relay_fee();
        let mut rng = ProcessRandom;
        let mut dest_change = StaticScriptChangeSource::new(dest_script, dest_version);
        let authored = self.wallet.new_unsigned_transaction(
            fixed_outputs,
            relay_fee,
            account,
            1,
            OutputSelectionAlgorithm::All,
            Some(&mut dest_change),
            None,
            &mut rng,
        )?;
        let max_val = usize::try_from(authored.change_index)
            .ok()
            .and_then(|idx| authored.tx.tx_out.get(idx))
            .map_or(0, |out| out.value);
        Ok((authored, max_val))
    }

    /// Sets the exact recipient output amount on a 1-output sweep transaction,
    /// guarding against burning a concurrent UTXO surplus into miner fees,
    /// places the recipient output first (ahead of any `OP_RETURN` output), and
    /// clears `change_index` so hardware signers treat it as an external output.
    fn finalize_sweep_amount_checked(
        authored: &mut AuthoredTx,
        amount_atoms: i64,
        max_val: i64,
        relay_fee: Amount,
    ) -> Result<(), String> {
        // Only absorb a dust-sized remainder (at most a P2PKH dust output plus
        // the ~36-byte change output relay fee) when sweeping without change.
        // If a UTXO confirmed or unlocked concurrently so max_val - amount is
        // larger, fail closed rather than silently burning surplus as miner fee.
        let max_absorbable_surplus = fee_for_serialize_size(relay_fee, 650).max(15_000);
        let surplus = max_val.saturating_sub(amount_atoms);
        if surplus < 0 || surplus > max_absorbable_surplus {
            return Err(format!(
                "Wallet UTXO set changed while preparing sweep ({} DCR surplus would become fee) — please retry sending",
                Atoms(surplus.max(0)).format_precise()
            ));
        }
        if let Ok(sweep_idx) = usize::try_from(authored.change_index)
            && let Some(out) = authored.tx.tx_out.get_mut(sweep_idx)
        {
            out.value = amount_atoms;
            if sweep_idx > 0 {
                authored.tx.tx_out.swap(0, sweep_idx);
            }
        }
        authored.change_index = -1;
        Ok(())
    }

    fn diagnose_insufficient_balance(
        &self,
        acct_idx: u32,
        acct_name: &str,
        requested: Option<Atoms>,
        sweep_max_and_fee: Option<(Atoms, Atoms)>,
    ) -> String {
        let balances = self.wallet.account_balances(1).unwrap_or_default();
        let acct_names: HashMap<u32, String> = self
            .wallet
            .accounts()
            .ok()
            .map(|ar| {
                ar.accounts
                    .into_iter()
                    .map(|a| {
                        (
                            a.properties.account_number,
                            String::from_utf8_lossy(&a.properties.account_name).into_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        let bal = balances
            .iter()
            .find(|b| b.account == acct_idx)
            .copied()
            .unwrap_or_default();
        let spendable = bal.spendable.0;
        let unconfirmed = bal.unconfirmed.0;
        let immature = bal
            .immature_coinbase_rewards
            .0
            .saturating_add(bal.immature_stake_generation.0);
        let unlocked_sum: i64 = self
            .unlocked_eligible_inputs(acct_idx, 1)
            .map(|inputs| {
                inputs
                    .iter()
                    .map(|i| i.prev_out.value)
                    .fold(0i64, i64::saturating_add)
            })
            .unwrap_or(spendable);

        let best_other: Option<(String, Atoms)> = balances
            .iter()
            .filter(|b| b.account != acct_idx && b.spendable.0 > 0)
            .filter_map(|b| {
                let name = acct_names
                    .get(&b.account)
                    .cloned()
                    .unwrap_or_else(|| format!("account #{}", b.account));
                if name.eq_ignore_ascii_case("voting") {
                    None
                } else {
                    Some((name, Atoms(b.spendable.0)))
                }
            })
            .max_by_key(|(_, amt)| amt.0);

        if let Some((max_send, fee)) = sweep_max_and_fee
            && max_send.0 > 0
        {
            if let Some(req) = requested {
                if req.0 <= spendable {
                    return format!(
                        "Insufficient balance in \"{acct_name}\" after {} DCR network fee — max sendable is {} DCR (click Max)",
                        fee.format_precise(),
                        max_send.format_precise()
                    );
                }
                if unconfirmed > 0 && spendable.saturating_add(unconfirmed) >= req.0 {
                    return format!(
                        "Incoming funds in \"{acct_name}\" ({} DCR unconfirmed, {} DCR confirmed) need 1 block confirmation before sending",
                        Atoms(unconfirmed).format_precise(),
                        Atoms(spendable).format_precise()
                    );
                }
                if spendable > unlocked_sum && spendable >= req.0 {
                    let locked_amt = Atoms(spendable.saturating_sub(unlocked_sum)).format_precise();
                    if let Some((_, max_exp, blocks_left)) =
                        active_mix_pr_lock_summary(&self.wallet)
                    {
                        let expiry_phrase = format_mix_pr_expiry_phrase(max_exp, blocks_left);
                        return format!(
                            "{locked_amt} DCR in \"{acct_name}\" is reserved by an active StakeShuffle++ pair request until {expiry_phrase} — wait for it to expire or turn mixing back on to reuse those coins"
                        );
                    }
                    return format!(
                        "{locked_amt} DCR in \"{acct_name}\" is locked in an active StakeShuffle round — pause mixing or wait for the round to finish"
                    );
                }
                if let Some((other_name, other_amt)) = best_other {
                    return format!(
                        "Insufficient balance in \"{acct_name}\" (max {} DCR after fee) — \"{other_name}\" also has {} DCR available",
                        max_send.format_precise(),
                        other_amt.format_precise()
                    );
                }
            }
            return format!(
                "Insufficient spendable balance in \"{acct_name}\" — max sendable is {} DCR after {} DCR network fee",
                max_send.format_precise(),
                fee.format_precise()
            );
        }

        if spendable > unlocked_sum && spendable > 0 {
            let locked_amt = Atoms(spendable.saturating_sub(unlocked_sum)).format_precise();
            if let Some((_, max_exp, blocks_left)) = active_mix_pr_lock_summary(&self.wallet) {
                let expiry_phrase = format_mix_pr_expiry_phrase(max_exp, blocks_left);
                return format!(
                    "Funds in \"{acct_name}\" ({locked_amt} DCR) are reserved by an active StakeShuffle++ pair request until {expiry_phrase} — wait for it to expire or turn mixing back on to reuse those coins"
                );
            }
            return format!(
                "Funds in \"{acct_name}\" ({locked_amt} DCR) are locked in an active StakeShuffle round — pause mixing or wait for the round to finish"
            );
        }
        if unconfirmed > 0 {
            return format!(
                "Incoming funds in \"{acct_name}\" ({} DCR) are unconfirmed — wait for 1 block confirmation before sending",
                Atoms(unconfirmed).format_precise()
            );
        }
        if spendable > 0 {
            return format!(
                "Remaining UTXOs in \"{acct_name}\" ({} DCR) are too small to cover the network relay fee without dust",
                Atoms(spendable).format_precise()
            );
        }
        if let Some((other_name, other_amt)) = best_other {
            return format!(
                "Account \"{acct_name}\" has 0.0000 DCR spendable — select \"{other_name}\" ({} DCR available) under From Account",
                other_amt.format_precise()
            );
        }
        if immature > 0 {
            return format!(
                "Funds in \"{acct_name}\" ({} DCR) are still maturing and not yet spendable",
                Atoms(immature).format_precise()
            );
        }
        format!("Account \"{acct_name}\" has no confirmed spendable funds (0.0000 DCR available)")
    }

    /// Prepares a `Send`-safe [`PreparedHardwareSignMessage`] job for off-thread
    /// message signing on the paired hardware device.
    ///
    /// # Errors
    /// Returns an error if the address is invalid or not owned by this wallet.
    pub fn prepare_sign_message_hardware(
        &self,
        address_str: &str,
        message: &str,
    ) -> Result<PreparedHardwareSignMessage, String> {
        let trimmed = address_str.trim();
        let addr = decode_address(trimmed, &self.params)
            .map_err(|_| format!("Invalid {} address", self.entry.network.display_name()))?;
        let path = self.resolve_address_derivation(&addr)?;
        let account = path
            .as_slice()
            .get(2)
            .map(|&raw_acct| raw_acct & !koban_hw::HARDENED);
        let db_acct = if self.entry.watch_only {
            0
        } else {
            account.unwrap_or(0)
        };
        let expected_xpub = self.account_xpub(db_acct).ok();
        Ok(PreparedHardwareSignMessage {
            params: self.params.clone(),
            network: self.entry.network.to_hw_network(),
            address: trimmed.to_string(),
            message: message.to_string(),
            path,
            account,
            expected_xpub,
        })
    }

    /// Signs a message using the connected Trezor/Ledger hardware wallet,
    /// verifying both paired account xpub ownership and the returned signature.
    ///
    /// # Errors
    /// Returns an error if the address is unknown, the connected hardware
    /// wallet does not match the paired account xpub, or signature verification fails.
    pub fn sign_message_hardware(
        &self,
        address_str: &str,
        message: &str,
        device: &dyn HardwareSigner,
    ) -> Result<String, String> {
        self.prepare_sign_message_hardware(address_str, message)?
            .execute(device)
    }

    /// Abandons an unmined transaction via `Wallet::abandon_transaction`.
    ///
    /// # Errors
    /// Returns an error if the hash is invalid or the transaction is mined.
    pub fn abandon_transaction(&self, txid: &str) -> Result<String, String> {
        let hash =
            Hash::from_str(txid.trim()).map_err(|_| "Invalid transaction hash".to_string())?;
        self.wallet
            .abandon_transaction(&hash)
            .map_err(|err| format!("Could not abandon transaction: {err}"))?;
        self.invalidate_snapshot();
        Ok(format!(
            "Abandoned transaction {}",
            truncate_middle(txid.trim(), 8, 6)
        ))
    }

    /// Changes the wallet's private encryption passphrase via
    /// `Wallet::change_private_passphrase`, wiping both secrets on drop and
    /// refreshing any active Auto-Staking passphrase cache.
    ///
    /// # Errors
    /// Returns an error if the old passphrase is wrong or the new one is too short.
    pub fn change_private_passphrase(
        &mut self,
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
        if self.cached_passphrase.is_some() || !self.wallet.locked() {
            self.cached_passphrase = Some(new_secret);
            if self.tb_cancel.is_some() || self.auto_staking_enabled {
                self.stop_ticket_buyer();
                self.start_ticket_buyer().map_err(|err| {
                    format!("Private passphrase updated, but failed to restart Auto-Staking: {err}")
                })?;
            }
        }
        Ok("Private passphrase updated")
    }

    /// Consolidates fragmented confirmed UTXOs using the default privacy-safe
    /// [`UtxoConsolidationMode::SameAddress`] strategy (never touching `"mixed"`
    /// StakeShuffle denominations or linking distinct addresses).
    ///
    /// # Errors
    /// Returns an error if watch-only, locked, offline, or no qualifying
    /// non-mixed UTXOs exist.
    pub fn consolidate_utxos(&self, max_inputs: i64) -> Result<String, String> {
        self.consolidate_utxos_with_mode(UtxoConsolidationMode::SameAddress, max_inputs)
    }

    /// Consolidates confirmed non-mixed UTXOs according to `mode`.
    ///
    /// The `"mixed"` StakeShuffle account (and `"voting"`) is strictly excluded
    /// Prepares a `Send`-safe [`PreparedUtxoConsolidation`] job for off-thread
    /// privacy-aware UTXO consolidation.
    ///
    /// # Errors
    /// Returns an error if watch-only or locked.
    pub fn prepare_consolidate_utxos(
        &self,
        mode: UtxoConsolidationMode,
        max_inputs: i64,
    ) -> Result<PreparedUtxoConsolidation, String> {
        if self.wallet.watching_only() {
            return Err(
                "Automated UTXO consolidation requires a software wallet with local signing keys"
                    .to_string(),
            );
        }
        if self.wallet.locked() {
            return Err("Unlock wallet before consolidating UTXOs".to_string());
        }
        Ok(PreparedUtxoConsolidation {
            wallet: Arc::clone(&self.wallet),
            params: self.params.clone(),
            mode,
            max_inputs,
        })
    }

    /// Consolidates fragmented UTXOs using the requested privacy-aware `mode`.
    ///
    /// StakeShuffle `"mixed"` outputs and `"voting"` accounts are **never**
    /// consolidated across all modes so CoinJoin denominations and independent
    /// round anonymity sets are never collapsed.
    ///
    /// # Errors
    /// Returns an error if watch-only, locked, offline, or fewer than two
    /// qualifying UTXOs exist in non-mixed accounts.
    pub fn consolidate_utxos_with_mode(
        &self,
        mode: UtxoConsolidationMode,
        max_inputs: i64,
    ) -> Result<String, String> {
        let msg = self
            .prepare_consolidate_utxos(mode, max_inputs)?
            .execute()?;
        self.invalidate_snapshot();
        Ok(msg)
    }

    fn unlocked_eligible_inputs(
        &self,
        account: u32,
        min_conf: i32,
    ) -> Result<Vec<PurseInput>, String> {
        unlocked_eligible_inputs_for_wallet(&self.wallet, account, min_conf)
    }

    fn unlocked_eligible_inputs_for_accounts(
        &self,
        accounts: &[u32],
        min_conf: i32,
    ) -> Result<HashMap<u32, Vec<PurseInput>>, String> {
        unlocked_eligible_inputs_for_accounts_on_wallet(&self.wallet, accounts, min_conf)
    }

    /// Prepares a `Send`-safe [`PreparedHistoryCsvExport`] job to run full
    /// transaction history CSV export off the UI thread.
    #[must_use]
    pub fn prepare_export_history_csv(&self) -> PreparedHistoryCsvExport {
        PreparedHistoryCsvExport {
            wallet: Arc::clone(&self.wallet),
            params: self.params.clone(),
            exports_dir: self.entry.dir_path.join("exports"),
            tx_notes: self.all_tx_notes(),
        }
    }

    /// Prepares a `Send`-safe [`PreparedStakingCsvExport`] job to export all
    /// PoS vote reward transactions as an RFC-4180 CSV off the UI thread.
    #[must_use]
    pub fn prepare_export_staking_income_csv(
        &self,
        currency: FiatCurrency,
        rate_minor_units: i64,
    ) -> PreparedStakingCsvExport {
        PreparedStakingCsvExport {
            wallet: Arc::clone(&self.wallet),
            params: self.params.clone(),
            exports_dir: self.entry.dir_path.join("exports"),
            currency,
            rate_minor_units,
        }
    }

    /// Exports the full transaction history to a Decrediton-compatible CSV in
    /// `<wallet-dir>/exports/` with private permissions (`0o700`/`0o600`) and
    /// non-overwriting `create_new` creation.
    ///
    /// # Errors
    /// Returns an error if the export file cannot be written.
    pub fn export_history_csv(&self) -> Result<PathBuf, String> {
        self.prepare_export_history_csv().execute()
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
        let ownership = match self.find_wallet_address(&addr) {
            Some((_, acct_name, _, _, _)) if !acct_name.is_empty() => {
                format!("belongs to this wallet · {acct_name}")
            }
            Some(_) => "belongs to this wallet".to_string(),
            None => "external address".to_string(),
        };
        Ok(format!(
            "Valid {} address ({ownership})",
            self.entry.network.display_name()
        ))
    }

    /// Validates the live Send DCR recipient input (raw Decred address or
    /// `decred:` payment URI), checking checksum, network match, URI query
    /// parameters, wallet ownership, and local prior-transaction history.
    #[must_use]
    pub fn validate_send_recipient(&self, raw: &str) -> RecipientValidation {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return RecipientValidation::default();
        }
        let is_uri = is_payment_uri_syntax(trimmed);
        let parsed = parse_decred_uri(trimmed);
        if parsed.address.is_empty() {
            return RecipientValidation {
                state_code: 2,
                status: "Missing address in payment URI".to_string(),
                ..RecipientValidation::default()
            };
        }
        let current_net = self.entry.network;
        let addr = match decode_address(&parsed.address, &self.params) {
            Ok(a) => a,
            Err(_) => {
                for other in [
                    NetworkKind::Mainnet,
                    NetworkKind::Testnet3,
                    NetworkKind::Simnet,
                ] {
                    if other == current_net {
                        continue;
                    }
                    if decode_address(&parsed.address, &other.chain_params()).is_ok() {
                        return RecipientValidation {
                            state_code: 2,
                            status: format!(
                                "Wrong network ({} address on {})",
                                other.display_name(),
                                current_net.display_name()
                            ),
                            ..RecipientValidation::default()
                        };
                    }
                }
                return RecipientValidation {
                    state_code: 2,
                    status: format!("Invalid {} address", current_net.display_name()),
                    ..RecipientValidation::default()
                };
            }
        };

        let uri_amt = if is_uri {
            match validate_payment_uri_extras(&parsed) {
                Ok(amt) => amt,
                Err(err) => {
                    return RecipientValidation {
                        state_code: 2,
                        status: err,
                        ..RecipientValidation::default()
                    };
                }
            }
        } else {
            None
        };

        let history = self
            .cached_full_history()
            .1
            .get(parsed.address.as_str())
            .copied();
        let rel_time = history
            .map(|h| format_unix_approx(h.last_timestamp_unix))
            .unwrap_or_default();
        let hist_ref = history.map(|h| (h, rel_time.as_str()));

        if let Some((_, acct_name, branch, _, _)) = self.find_wallet_address(&addr) {
            return format_own_address_validation(
                &parsed.address,
                &acct_name,
                branch == INTERNAL_BRANCH,
                is_uri,
                hist_ref,
            );
        }

        format_external_address_validation(
            &parsed.address,
            current_net.display_name(),
            is_uri,
            uri_amt.as_deref(),
            hist_ref,
        )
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
        if let Some((acct, _, branch, Some(child), false)) = self.find_wallet_address(&addr) {
            let ctx = Ctx::background();
            let _ = self
                .wallet
                .sync_last_returned_address(&ctx, acct, branch, child);
        }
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

    /// Prepares a `Send`-safe [`PreparedVerifiedBackup`] job for off-thread
    /// compacted `wallet.redb` backup and BLAKE-256 verification.
    #[must_use]
    pub fn prepare_verified_backup(&self) -> PreparedVerifiedBackup {
        PreparedVerifiedBackup {
            wallet: Arc::clone(&self.wallet),
            dir_path: self.entry.dir_path.clone(),
            network_dir: self.entry.network.dir_name(),
        }
    }

    /// Runs a live atomic compacted backup of `wallet.redb` via `purse-store`
    /// and verifies its BLAKE-256 digest and `purse-udb` consistency checks.
    ///
    /// # Errors
    /// Returns an error if the snapshot or verification fails.
    pub fn run_verified_backup(&mut self) -> Result<String, String> {
        let (msg, label) = self.prepare_verified_backup().execute()?;
        self.apply_verified_backup_label(label);
        Ok(msg)
    }

    /// Prepares a `Send`-safe off-thread blockchain rescan starting from a user-entered
    /// block height, calendar date (`YYYY-MM-DD`), or the wallet's saved birthday when
    /// `from_input` is empty.
    ///
    /// # Errors
    /// Returns an error if the wallet is offline/unsynced, a rescan is already running,
    /// or `from_input` is invalid.
    pub fn prepare_rescan(
        &self,
        from_input: &str,
    ) -> Result<(PreparedWalletRescan, StakingTaskCancel), String> {
        let synced = self.sync_state.lock().map(|g| g.synced).unwrap_or(false);
        let backend = self.wallet.network_backend().map_err(|_| {
            "Wallet must be connected and synced before rescanning the blockchain".to_string()
        })?;
        if !synced {
            return Err("Wait for initial chain sync to finish before rescanning".to_string());
        }
        if self.rescan_in_progress.load(Ordering::Acquire) {
            return Err("A blockchain rescan is already in progress".to_string());
        }
        let birth_height = resolve_recovery_rescan_start_height(&self.wallet)?;
        let (start_height, start_label) = parse_rescan_from_input(from_input, &self.wallet)?;
        let covers_birth = start_height <= birth_height;
        let (ctx, cancel) = Ctx::background().with_cancel();
        Ok((
            PreparedWalletRescan {
                wallet: Arc::clone(&self.wallet),
                backend,
                wallet_dir: self.entry.dir_path.clone(),
                start_height,
                start_label,
                covers_birth,
                sync_state: Arc::clone(&self.sync_state),
                snapshot_gen: Arc::clone(&self.snapshot_gen),
                rescan_in_progress: Arc::clone(&self.rescan_in_progress),
                on_update: self.on_update.clone(),
                ctx,
            },
            StakingTaskCancel(cancel),
        ))
    }

    fn load_timestamps(wallet_dir: &std::path::Path) -> Vec<TimestampRecord> {
        const MAX_TIMESTAMPS_JSON_BYTES: usize = 16 * 1024 * 1024;
        let path = wallet_dir.join("timestamps.json");
        let Ok(lmeta) = fs::symlink_metadata(&path) else {
            return Vec::new();
        };
        if lmeta.file_type().is_symlink() || !lmeta.is_file() {
            return Vec::new();
        }
        let Ok(file) = File::open(&path) else {
            return Vec::new();
        };
        let Ok(meta) = file.metadata() else {
            return Vec::new();
        };
        if !meta.is_file() || meta.len() > MAX_TIMESTAMPS_JSON_BYTES as u64 {
            return Vec::new();
        }
        let mut raw_bytes = Vec::new();
        if file
            .take((MAX_TIMESTAMPS_JSON_BYTES + 1) as u64)
            .read_to_end(&mut raw_bytes)
            .is_err()
            || raw_bytes.len() > MAX_TIMESTAMPS_JSON_BYTES
        {
            return Vec::new();
        }
        let Ok(raw) = String::from_utf8(raw_bytes) else {
            return Vec::new();
        };
        let mut list: Vec<TimestampRecord> = match serde_json::from_str(&raw) {
            Ok(parsed) => parsed,
            Err(_) => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                for suffix in 0u32..32 {
                    let backup = if suffix == 0 {
                        wallet_dir.join(format!("timestamps.json.corrupt-{ts}"))
                    } else {
                        wallet_dir.join(format!("timestamps.json.corrupt-{ts}-{suffix}"))
                    };
                    if fs::symlink_metadata(&backup).is_err() {
                        let _ = fs::rename(&path, &backup);
                        break;
                    }
                }
                return Vec::new();
            }
        };
        for rec in &mut list {
            if is_zero_sha256_hex(&rec.txid) {
                rec.txid.clear();
                rec.short_txid = "—".to_string();
                if is_zero_sha256_hex(&rec.merkle_root) {
                    rec.merkle_root.clear();
                }
                rec.proof_json.clear();
                rec.merkle_verified = false;
                rec.num_leaves = 0;
                if rec.status == TimestampStatus::InvalidProof {
                    rec.status = TimestampStatus::PendingAnchor;
                    rec.chain_timestamp_label = "Awaiting hourly anchor".to_string();
                    rec.status_detail =
                        "Received by dcrtime · awaiting hourly Decred chain anchor".to_string();
                }
            }
        }
        list
    }

    fn save_timestamps(&self) -> Result<(), String> {
        let path = self.entry.dir_path.join("timestamps.json");
        let json = serde_json::to_string_pretty(&self.timestamps)
            .map_err(|err| format!("Failed to serialize timestamps ledger: {err}"))?;
        atomic_write_private(&path, json.as_bytes())
    }

    fn dcrtime_server_host(&self) -> &'static str {
        match self.entry.network {
            NetworkKind::Mainnet => default_server_host(false),
            NetworkKind::Testnet3 => default_server_host(true),
            NetworkKind::Simnet => "Unavailable on Simnet",
        }
    }

    fn dcrtime_server_url(&self) -> Result<&'static str, String> {
        match self.entry.network {
            NetworkKind::Mainnet => Ok(default_server_url(false)),
            NetworkKind::Testnet3 => Ok(default_server_url(true)),
            NetworkKind::Simnet => {
                Err("dcrtime is only available on Mainnet and Testnet3".to_string())
            }
        }
    }

    fn upsert_timestamp(&mut self, mut record: TimestampRecord) {
        if let Some(pos) = self
            .timestamps
            .iter()
            .position(|existing| existing.digest.eq_ignore_ascii_case(&record.digest))
        {
            // Never downgrade an already-anchored, Merkle-verified record.
            if self.timestamps[pos].status == TimestampStatus::Anchored
                && self.timestamps[pos].merkle_verified
                && record.status != TimestampStatus::Anchored
            {
                return;
            }
            let existing = self.timestamps.remove(pos);
            if record.label.starts_with("SHA-256 ·") && !existing.label.starts_with("SHA-256 ·") {
                record.label = existing.label;
            }
            if record.file_size_label == "Pre-hashed SHA-256"
                && existing.file_size_label != "Pre-hashed SHA-256"
            {
                record.file_size_label = existing.file_size_label;
            }
            if record.server_timestamp_label == "—" && existing.server_timestamp_label != "—" {
                record.server_timestamp_label = existing.server_timestamp_label;
            }
            if record.server_timestamp_unix <= 0 && existing.server_timestamp_unix > 0 {
                record.server_timestamp_unix = existing.server_timestamp_unix;
            }
        }
        self.timestamps.insert(0, record);
    }

    /// Prepares `Send`-safe `dcrtime` endpoint and dialer settings for off-UI-thread
    /// timestamp submission, verification, or batch refresh.
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode, on Simnet, or if the dialer is unavailable.
    pub fn prepare_dcrtime_context(&self) -> Result<(String, String, Option<DialFn>), String> {
        if self.strict_privacy {
            return Err("dcrtime requests are disabled in Strict Privacy Mode".to_string());
        }
        let server_url = self.dcrtime_server_url()?.to_string();
        let server_host = self.dcrtime_server_host().to_string();
        let dial = self.active_dial_fn()?;
        Ok((server_url, server_host, dial))
    }

    /// Returns all currently tracked `dcrtime` SHA-256 digests for batch refresh.
    #[must_use]
    pub fn tracked_timestamp_digests(&self) -> Vec<String> {
        self.timestamps.iter().map(|r| r.digest.clone()).collect()
    }

    /// Returns `true` when at least one tracked `dcrtime` entry is awaiting
    /// on-chain anchoring or live server verification.
    #[must_use]
    pub fn has_pending_timestamps(&self) -> bool {
        self.timestamps.iter().any(|r| {
            matches!(
                r.status,
                TimestampStatus::PendingAnchor | TimestampStatus::UnverifiedAnchor
            )
        })
    }

    /// Returns tracked `dcrtime` SHA-256 digests that are still pending anchor
    /// confirmation or live server verification (excluding already-anchored entries).
    #[must_use]
    pub fn pending_timestamp_digests(&self) -> Vec<String> {
        self.timestamps
            .iter()
            .filter(|r| {
                matches!(
                    r.status,
                    TimestampStatus::PendingAnchor | TimestampStatus::UnverifiedAnchor
                )
            })
            .map(|r| r.digest.clone())
            .collect()
    }

    /// Records and persists a timestamp result obtained off the UI thread.
    ///
    /// # Errors
    /// Returns an error if persisting `timestamps.json` fails.
    pub fn apply_timestamp_record(&mut self, record: TimestampRecord) -> Result<(), String> {
        self.upsert_timestamp(record);
        self.save_timestamps()?;
        self.invalidate_snapshot();
        Ok(())
    }

    /// Updates and persists a tracked timestamp entry if its digest is in this wallet's ledger.
    ///
    /// # Errors
    /// Returns an error if persisting `timestamps.json` fails.
    pub fn apply_verified_timestamp(&mut self, record: &TimestampRecord) -> Result<(), String> {
        if self
            .timestamps
            .iter()
            .any(|existing| existing.digest.eq_ignore_ascii_case(&record.digest))
        {
            self.upsert_timestamp(record.clone());
            self.save_timestamps()?;
            self.invalidate_snapshot();
        }
        Ok(())
    }

    /// Applies batch-refreshed `dcrtime` verification reports, persisting
    /// `timestamps.json` only when at least one entry changed, and returns a
    /// structured [`TimestampRefreshSummary`].
    ///
    /// Already-anchored, Merkle-verified proofs are never downgraded if a server
    /// returns a transient non-anchored status.
    ///
    /// # Errors
    /// Returns an error if persisting `timestamps.json` fails.
    pub fn apply_refreshed_timestamps_detailed(
        &mut self,
        server_host: &str,
        reports: &[DcrtimeDigestReport],
    ) -> Result<TimestampRefreshSummary, String> {
        let mut anchored = 0usize;
        let mut pending = 0usize;
        let mut newly_anchored_labels = Vec::new();
        let mut changed = false;

        let mut by_digest: HashMap<String, usize> = HashMap::with_capacity(self.timestamps.len());
        for (idx, rec) in self.timestamps.iter().enumerate() {
            by_digest
                .entry(rec.digest.to_ascii_lowercase())
                .or_insert(idx);
        }

        for report in reports {
            if let Some(&idx) = by_digest.get(&report.digest.to_ascii_lowercase()) {
                let existing = &mut self.timestamps[idx];
                let was_anchored = existing.status == TimestampStatus::Anchored;
                if was_anchored
                    && existing.merkle_verified
                    && report.state != DcrtimeAnchorState::Anchored
                {
                    anchored += 1;
                    continue;
                }

                let mut updated = TimestampRecord::from_report(
                    existing.label.clone(),
                    None,
                    server_host.to_string(),
                    report,
                );
                updated.file_size_label = existing.file_size_label.clone();
                if updated.server_timestamp_label == "—" && existing.server_timestamp_label != "—"
                {
                    updated.server_timestamp_label = existing.server_timestamp_label.clone();
                }
                if updated.server_timestamp_unix <= 0 && existing.server_timestamp_unix > 0 {
                    updated.server_timestamp_unix = existing.server_timestamp_unix;
                }

                if *existing != updated {
                    *existing = updated;
                    changed = true;
                }
                if !was_anchored && existing.status == TimestampStatus::Anchored {
                    newly_anchored_labels.push(existing.label.clone());
                }
                match existing.status {
                    TimestampStatus::Anchored => anchored += 1,
                    TimestampStatus::PendingAnchor => pending += 1,
                    TimestampStatus::UnverifiedAnchor
                    | TimestampStatus::NotFound
                    | TimestampStatus::InvalidProof => {}
                }
            }
        }
        if changed {
            self.save_timestamps()?;
            self.invalidate_snapshot();
        }
        Ok(TimestampRefreshSummary {
            checked: reports.len(),
            anchored,
            pending,
            newly_anchored_labels,
            changed,
        })
    }

    /// Applies batch-refreshed `dcrtime` verification reports and persists `timestamps.json`.
    ///
    /// # Errors
    /// Returns an error if persisting `timestamps.json` fails.
    pub fn apply_refreshed_timestamps(
        &mut self,
        server_host: &str,
        reports: &[DcrtimeDigestReport],
    ) -> Result<String, String> {
        let summary = self.apply_refreshed_timestamps_detailed(server_host, reports)?;
        Ok(format!(
            "Checked {} timestamp(s) · {} anchored · {} pending",
            summary.checked, summary.anchored, summary.pending
        ))
    }

    /// Removes a tracked `dcrtime` entry by SHA-256 digest and persists `timestamps.json`.
    ///
    /// This only removes the item from the wallet's local ledger; any anchor already
    /// recorded on the Decred blockchain remains intact and verifiable.
    ///
    /// # Errors
    /// Returns an error if the digest is not present in this wallet's ledger or if
    /// persisting `timestamps.json` fails.
    pub fn delete_timestamp(&mut self, digest: &str) -> Result<String, String> {
        let needle = digest.trim();
        let Some(pos) = self
            .timestamps
            .iter()
            .position(|r| r.digest.eq_ignore_ascii_case(needle))
        else {
            return Err("Timestamp entry not found in ledger".to_string());
        };
        let removed = self.timestamps.remove(pos);
        if let Err(err) = self.save_timestamps() {
            self.timestamps.insert(pos, removed);
            return Err(err);
        }
        self.invalidate_snapshot();
        Ok(format!("Removed \"{}\" from timestamp list", removed.label))
    }

    /// Computes a local file's SHA-256 (or validates a 64-char hex digest) and
    /// submits it to `dcrtime` over the active [`DialFn`] (Direct, Arti Tor, or SOCKS5).
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode, on Simnet, on invalid file/digest
    /// input, or on network/protocol failure.
    pub fn timestamp_target(&mut self, input: &str) -> Result<TimestampRecord, String> {
        let (server_url, server_host, dial) = self.prepare_dcrtime_context()?;
        let target = resolve_target_digest(input)?;

        let mut client = DcrtimeClient::new();
        let results = client.timestamp_digests(
            &server_url,
            std::slice::from_ref(&target.digest),
            dial.as_ref(),
        )?;
        let (_, server_ts, already_existed) = results
            .into_iter()
            .find(|(d, _, _)| d.eq_ignore_ascii_case(&target.digest))
            .ok_or_else(|| "dcrtime reply did not match requested digest".to_string())?;

        // Skip redundant /v2/verify/batch round-trip for freshly queued digests
        // (RESULT_OK): brand-new digests cannot be anchored until the next hourly flush.
        let record = if already_existed
            && let Ok(reports) = client.verify_digests(
                &server_url,
                std::slice::from_ref(&target.digest),
                dial.as_ref(),
            )
            && let Some(first) = reports
                .into_iter()
                .find(|r| r.digest.eq_ignore_ascii_case(&target.digest))
            && first.state != DcrtimeAnchorState::NotFound
        {
            let mut merged = first;
            if merged.server_timestamp <= 0 && server_ts > 0 {
                merged.server_timestamp = server_ts;
            }
            TimestampRecord::from_report(target.label, target.file_size, server_host, &merged)
        } else {
            let synthetic = DcrtimeDigestReport {
                digest: target.digest,
                state: DcrtimeAnchorState::PendingServerFlush,
                server_timestamp: server_ts,
                flush_timestamp: 0,
                chain_timestamp: 0,
                transaction: String::new(),
                merkle_root: String::new(),
                merkle_verified: false,
                anchor_verified: false,
                num_leaves: 0,
                proof_json: String::new(),
            };
            TimestampRecord::from_report(target.label, target.file_size, server_host, &synthetic)
        };

        self.apply_timestamp_record(record.clone())?;
        Ok(record)
    }

    /// Verifies a local file, a raw 64-char SHA-256 digest, or an offline
    /// `dcrtime` JSON proof (`{...}`), running local cryptographic Merkle branch
    /// verification on any anchor proof.
    ///
    /// Offline JSON proofs (`{...}`) verify completely locally even in Strict
    /// Privacy Mode or on Simnet.
    ///
    /// # Errors
    /// Returns an error if input is invalid, or if a network lookup is needed
    /// while Strict Privacy Mode is enabled or on Simnet.
    pub fn verify_target(&mut self, input: &str) -> Result<TimestampRecord, String> {
        let trimmed = input.trim();
        if let Some(proof_res) = try_read_proof_json_input(trimmed) {
            let report = proof_res?;
            let label = format!("Proof JSON · {}", short_hex_id(&report.digest));
            let record = TimestampRecord::from_report(
                label,
                None,
                "Offline Proof Verification".to_string(),
                &report,
            );
            return Ok(record);
        }

        let (server_url, server_host, dial) = self.prepare_dcrtime_context()?;
        let target = resolve_target_digest(trimmed)?;

        let mut client = DcrtimeClient::new();
        let reports = client.verify_digests(
            &server_url,
            std::slice::from_ref(&target.digest),
            dial.as_ref(),
        )?;
        let report = reports
            .into_iter()
            .find(|r| r.digest.eq_ignore_ascii_case(&target.digest))
            .ok_or_else(|| {
                "dcrtime server returned no matching verification record for requested digest"
                    .to_string()
            })?;
        let record =
            TimestampRecord::from_report(target.label, target.file_size, server_host, &report);

        self.apply_verified_timestamp(&record)?;
        Ok(record)
    }

    /// Batch-queries `dcrtime` `/v2/verify/batch` for all tracked timestamps in
    /// this wallet (chunked in batches of 64 over a single Keep-Alive TLS
    /// connection), promoting queued or confirming entries to `Anchored` once
    /// confirmed on-chain and locally Merkle-verified.
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode, on Simnet, or on network failure.
    pub fn refresh_timestamps(&mut self) -> Result<String, String> {
        let (server_url, server_host, dial) = self.prepare_dcrtime_context()?;
        if self.timestamps.is_empty() {
            return Ok("No tracked timestamps to refresh".to_string());
        }

        let digests = self.tracked_timestamp_digests();
        let mut client = DcrtimeClient::new();
        let mut reports = Vec::with_capacity(digests.len());
        for chunk in digests.chunks(64) {
            reports.extend(client.verify_digests(&server_url, chunk, dial.as_ref())?);
        }
        self.apply_refreshed_timestamps(&server_host, &reports)
    }

    /// Exports a `dcrtime` JSON proof file to `<wallet-dir>/proofs/<short>.dcrtime.json`
    /// with private permissions and collision-safe creation.
    ///
    /// # Errors
    /// Returns an error if the digest is invalid, no valid proof JSON is
    /// available, or the file cannot be written.
    pub fn export_timestamp_proof(
        &self,
        digest: &str,
        fallback_json: &str,
    ) -> Result<PathBuf, String> {
        let norm_digest = normalize_sha256_hex(digest).ok_or_else(|| {
            "Cannot export proof: invalid 64-character SHA-256 digest".to_string()
        })?;
        let stored = self
            .timestamps
            .iter()
            .find(|r| r.digest.eq_ignore_ascii_case(&norm_digest))
            .map(|r| r.proof_json.as_str())
            .filter(|s| !s.trim().is_empty());
        let proof = if let Some(s) = stored {
            s
        } else {
            let trimmed = fallback_json.trim();
            if trimmed.is_empty() {
                return Err(
                    "No proof JSON is available yet — refresh after dcrtime flushes the hourly batch"
                        .to_string(),
                );
            }
            let parsed = parse_and_verify_proof_json(trimmed)?;
            if !parsed.digest.eq_ignore_ascii_case(&norm_digest) {
                return Err(
                    "Fallback proof JSON digest does not match the selected timestamp entry"
                        .to_string(),
                );
            }
            trimmed
        };
        let proofs_dir = self.entry.dir_path.join("proofs");
        let stem = &norm_digest[..16];
        write_private_unique_export(&proofs_dir, stem, "dcrtime.json", proof.as_bytes())
    }

    /// Exports the full tracked `dcrtime` timestamp list as an RFC-4180 CSV file
    /// under `<wallet-dir>/exports/`.
    ///
    /// # Errors
    /// Returns an error if no timestamps are tracked or the file cannot be written.
    pub fn export_timestamps_csv(&self) -> Result<PathBuf, String> {
        if self.timestamps.is_empty() {
            return Err("No tracked timestamps to export".to_string());
        }
        let exports_dir = self.entry.dir_path.join("exports");
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let csv = format_timestamps_csv(&self.timestamps);
        write_private_unique_export(
            &exports_dir,
            &format!("koban-timestamps-{now_secs}"),
            "csv",
            csv.as_bytes(),
        )
    }

    /// Exports the full tracked `dcrtime` timestamp list (including embedded
    /// Merkle proofs) as a pretty-printed JSON file under `<wallet-dir>/exports/`.
    ///
    /// # Errors
    /// Returns an error if no timestamps are tracked or the file cannot be written.
    pub fn export_timestamps_json(&self) -> Result<PathBuf, String> {
        if self.timestamps.is_empty() {
            return Err("No tracked timestamps to export".to_string());
        }
        let exports_dir = self.entry.dir_path.join("exports");
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let json = format_timestamps_json(&self.timestamps, now_secs as i64)?;
        write_private_unique_export(
            &exports_dir,
            &format!("koban-timestamps-{now_secs}"),
            "json",
            json.as_bytes(),
        )
    }

    /// Returns the complete wallet transaction history (newest-first, including
    /// all regular and VSP fee transactions), cached in memory across calls
    /// while the main-chain tip, mempool hashes, VSP fee index, account names,
    /// and session generation remain unchanged.
    #[must_use]
    pub fn all_transactions(&self) -> Arc<Vec<TxRecord>> {
        self.cached_full_history().0
    }

    fn cached_full_history(
        &self,
    ) -> (
        Arc<Vec<TxRecord>>,
        Arc<HashMap<String, AddressHistorySummary>>,
    ) {
        let generation = self.snapshot_gen.load(Ordering::Acquire);
        let (tip_hash, tip_height) = self.wallet.main_chain_tip();
        let acct_names: HashMap<u32, String> = self
            .wallet
            .accounts()
            .map(|ar| {
                ar.accounts
                    .into_iter()
                    .map(|a| {
                        (
                            a.properties.account_number,
                            String::from_utf8_lossy(&a.properties.account_name).into_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let acct_fingerprint = fingerprint_account_names(&acct_names);
        let (unmined_fingerprint, vsp_fee_fingerprint) = read_tx_history_fingerprints(&self.wallet);

        if let Ok(cache) = self.full_tx_cache.lock()
            && let Some(ref c) = *cache
            && c.generation == generation
            && c.tip_hash == tip_hash
            && c.tip_height == tip_height
            && c.unmined_fingerprint == unmined_fingerprint
            && c.vsp_fee_fingerprint == vsp_fee_fingerprint
            && c.acct_fingerprint == acct_fingerprint
        {
            return (Arc::clone(&c.txs), Arc::clone(&c.addr_history));
        }

        let vsp_fee_index = read_vsp_fee_index(&self.wallet);
        let immature_tickets = self.read_immature_ticket_hashes(tip_height);
        let mut addr_index = HashMap::new();
        let txs = Arc::new(read_recent_transactions_from_wallet(
            &self.wallet,
            &self.params,
            tip_height,
            &acct_names,
            Some(&immature_tickets),
            &vsp_fee_index.by_fee_hash,
            None,
            Some(&mut addr_index),
        ));
        let addr_history = Arc::new(addr_index);
        if let Ok(mut cache) = self.full_tx_cache.lock() {
            *cache = Some(CachedFullTxHistory {
                generation,
                tip_hash,
                tip_height,
                unmined_fingerprint,
                vsp_fee_fingerprint,
                acct_fingerprint,
                txs: Arc::clone(&txs),
                addr_history: Arc::clone(&addr_history),
            });
        }
        (txs, addr_history)
    }

    fn read_immature_ticket_hashes(&self, tip_height: i32) -> HashSet<Hash> {
        let mut immature = HashSet::new();
        let maturity_floor = tip_height
            .saturating_sub(i32::from(self.params.ticket_maturity).saturating_add(2))
            .max(0);
        let _ = self.wallet.get_tickets(
            Some(BlockIdentifier::from_height(-1)),
            Some(BlockIdentifier::from_height(maturity_floor)),
            |summaries, _hdr| {
                for s in summaries {
                    match s.status {
                        PurseTicketStatus::Immature => {
                            immature.insert(s.ticket.hash);
                        }
                        PurseTicketStatus::Unmined => {
                            let parsed_tx = MsgTx::from_bytes(&s.ticket.transaction)
                                .ok()
                                .map(|(m, _)| m);
                            let tx_expiry = parsed_tx.as_ref().map(|m| m.expiry).unwrap_or(0);
                            let is_unmined_expired = tx_expiry != 0
                                && tip_height >= 0
                                && (tip_height as u32).saturating_add(1) >= tx_expiry;
                            let is_network_rejected =
                                self.vsp_ticket_error_for(s.ticket.hash).is_some_and(
                                    |(code, msg)| is_cannot_broadcast_vsp_error(code, &msg),
                                );
                            if !is_unmined_expired && !is_network_rejected {
                                immature.insert(s.ticket.hash);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(false)
            },
        );
        immature
    }

    /// Reads a fresh, consistent [`WalletSnapshot`] directly from `wallet.redb`
    /// and live SPV sync telemetry, reusing a short-lived cache when neither
    /// session state nor live chain/sync telemetry changed.
    #[must_use]
    pub fn snapshot(&self) -> WalletSnapshot {
        let generation = self.snapshot_gen.load(Ordering::Acquire);
        let locked = self.wallet.locked();
        let (_, tip_height) = self.wallet.main_chain_tip();
        let sync = self
            .sync_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mix_live = self.mix_state.lock().map(|g| g.clone()).unwrap_or_default();
        if let Ok(cache) = self.snapshot_cache.lock()
            && let Some(ref c) = *cache
            && c.generation == generation
            && c.locked == locked
            && c.tip_height == tip_height
            && c.sync_height == sync.block_height
            && c.sync_peers == sync.peer_count
            && c.sync_synced == sync.synced
            && c.mix_stage == mix_live.stage
            && c.captured_at.elapsed() < Duration::from_millis(400)
        {
            return c.snapshot.clone();
        }

        let balances_vec = self.wallet.account_balances(1).unwrap_or_default();
        let mut spendable = 0i64;
        let mut staked = 0i64;
        let mut immature = 0i64;
        let mut mixed = 0i64;
        let mut unmixed = 0i64;

        let accounts_res = self.wallet.accounts().ok();
        let default_send_account = accounts_res
            .as_ref()
            .map(|ar| self.default_spend_account_from(ar, &balances_vec).0)
            .unwrap_or(0);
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

        let receive_acct = accounts_res
            .as_ref()
            .and_then(find_unmixed_account)
            .unwrap_or(0);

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
                            hidden: acct_num == IMPORTED_ADDR_ACCOUNT
                                && bal.total.0 == 0
                                && bal.spendable.0 == 0,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let receive_address = self
            .wallet
            .current_address(receive_acct)
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "Syncing address...".to_string());

        let block_height = sync
            .block_height
            .max(u32::try_from(tip_height.max(0)).unwrap_or(0));

        let (epoch_number, next_epoch_in) = current_mix_epoch(self.wallet.mixpool().epoch_secs());

        let stake_info = self.wallet.stake_info().unwrap_or_default();
        let ticket_price = if stake_info.sdiff.0 > 0 {
            Atoms(stake_info.sdiff.0)
        } else {
            self.wallet
                .next_stake_difficulty()
                .map(|a| Atoms(a.0))
                .unwrap_or(Atoms::ZERO)
        };
        let next_window_in = format_next_stake_window(tip_height, &self.params);
        let vsp_fee_index = read_vsp_fee_index(&self.wallet);
        let TicketsReadResult {
            tickets,
            vote_rewards,
            counts: ticket_counts,
            immature_tickets,
        } = self.read_tickets_and_rewards(tip_height, &vsp_fee_index);
        let transactions = self.read_recent_transactions(
            tip_height,
            &acct_names,
            Some(&immature_tickets),
            &vsp_fee_index.by_fee_hash,
            Some(100),
        );
        let vsp_fees: Vec<VspFeeRecord> = transactions
            .iter()
            .filter(|t| t.kind == TxKind::VspFee)
            .map(|t| {
                let ticket_hash = t.vsp_ticket_hash.clone().unwrap_or_default();
                let short_ticket_hash = if ticket_hash.is_empty() {
                    String::new()
                } else {
                    truncate_middle(&ticket_hash, 6, 4)
                };
                VspFeeRecord {
                    fee_txid: t.txid.clone(),
                    short_fee_txid: t.short_txid.clone(),
                    ticket_hash,
                    short_ticket_hash,
                    vsp_host: t.counterparty.clone(),
                    amount: Atoms(t.amount.0.abs()),
                    mining_fee: t.fee,
                    confirmations: t.confirmations,
                    block_height: t.block_height,
                    age: t.timestamp.clone(),
                    timestamp_unix: t.timestamp_unix,
                    fee_address: t.address.clone(),
                    account: t.account.clone(),
                }
            })
            .collect();
        let total_vsp_fee_count =
            u32::try_from(vsp_fee_index.by_fee_hash.len()).unwrap_or(u32::MAX);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let reward_series = StakingRewardSeries::from_events(&vote_rewards, now_secs);
        let total_rewards = Atoms(
            stake_info
                .total_subsidy
                .0
                .max(reward_series.ranges[3].earned.0),
        );
        let agendas = self.read_agendas();
        let tspends = self.read_tspends(tip_height);
        let live_ticket_count = ticket_counts.live;
        let est_apy_pct = estimate_staking_apy_pct(
            &self.params,
            self.entry.network,
            tip_height,
            stake_info.pool_size,
            ticket_price,
        );
        let est_apy = match est_apy_pct {
            None => "—".to_string(),
            Some(apy) if apy > 999.9 => ">999%".to_string(),
            Some(apy) => format!("~{apy:.1}%"),
        };
        let block_secs = self.params.target_time_per_block_secs.max(1) as u64;
        let expected_vote_secs = (u64::from(self.params.ticket_pool_size)
            + u64::from(self.params.ticket_maturity))
        .saturating_mul(block_secs);
        let expiry_secs = u64::from(self.params.ticket_expiry).saturating_mul(block_secs);
        let statistics = StakingStatistics::compute(StakingStatisticsInput {
            live_tickets: ticket_counts.live,
            immature_tickets: ticket_counts.immature,
            voted_tickets: ticket_counts.voted,
            missed_tickets: ticket_counts.missed,
            expired_tickets: ticket_counts.expired,
            revoked_other_tickets: ticket_counts.revoked_other,
            lifetime_rewards: total_rewards,
            total_vsp_fees_paid: vsp_fee_index.total_vsp_fees_paid,
            rewards_30d: reward_series.ranges[0].earned,
            rewards_1y: reward_series.ranges[2].earned,
            all_prices_sum_atoms: ticket_counts.all_prices_sum_atoms,
            all_prices_count: ticket_counts.all_prices_count,
            voted_prices_sum_atoms: ticket_counts.voted_prices_sum_atoms,
            voted_rewards_sum_atoms: ticket_counts.voted_rewards_sum_atoms,
            vote_durations_secs: &ticket_counts.vote_durations_secs,
            active_staked: Atoms(staked),
            est_apy_pct: est_apy_pct.filter(|&v| v <= 999.9),
            expected_vote_secs,
            expiry_secs,
        });
        let proposals = self
            .proposals
            .iter()
            .cloned()
            .map(|mut p| {
                if p.status == ProposalStatus::VotingActive {
                    p.eligible_tickets = live_ticket_count;
                }
                p
            })
            .collect();
        let (vsp_host, vsp_fee, vsp_uptime) = match &self.active_vsp {
            Some(v) => (
                v.host.clone(),
                format!("{:.1}%", v.fee_percent),
                format!("{:.2}%", v.uptime * 100.0),
            ),
            None => (
                self.entry
                    .preferred_vsp_url
                    .as_deref()
                    .map(|u| {
                        u.trim_start_matches("https://")
                            .trim_start_matches("http://")
                            .trim_end_matches('/')
                            .to_string()
                    })
                    .unwrap_or_else(|| "Auto-VSP (click Choose VSP)".to_string()),
                "—".to_string(),
                "—".to_string(),
            ),
        };
        let recommended_host = select_best_vsp(&self.discovered_vsps).map(|v| v.host.as_str());
        let active_host_opt = self.active_vsp.as_ref().map(|v| v.host.as_str());
        let available_vsps: Vec<VspOption> = self
            .discovered_vsps
            .iter()
            .map(|v| VspOption {
                url: v.url.clone(),
                host: v.host.clone(),
                fee_label: format!("{:.1}%", v.fee_percent),
                uptime_label: format!("{:.2}%", v.uptime * 100.0),
                stats_label: format!(
                    "{} voting · {:.1}% share",
                    format_with_commas(v.voting_tickets),
                    v.network_share * 100.0
                ),
                accepting_tickets: v.accepting_tickets,
                active: active_host_opt.is_some_and(|h| h.eq_ignore_ascii_case(&v.host)),
                recommended: recommended_host.is_some_and(|h| h.eq_ignore_ascii_case(&v.host)),
            })
            .collect();

        let arti_status = self.arti_bridge.as_ref().map(ArtiBridge::status);
        let arti_bootstrap_pct = arti_status.as_ref().map(|s| s.bootstrap_pct).unwrap_or(
            if self.tor_mode == TorMode::BuiltInArti {
                0
            } else {
                100
            },
        );
        let node_status = if self.sync_mode == SyncBackendMode::ManagedDcroxide {
            self.managed_node
                .as_ref()
                .map(ManagedNodeSupervisor::telemetry_snapshot)
        } else {
            None
        };
        let effective_peer_count = node_status
            .as_ref()
            .map_or(sync.peer_count, |ns| ns.peer_count);
        let effective_block_height = node_status
            .as_ref()
            .and_then(|ns| ns.sync_height)
            .map_or(block_height, |h| block_height.max(h));
        let effective_sync_pct = if sync.synced {
            100
        } else {
            node_status
                .as_ref()
                .and_then(|ns| ns.sync_progress_tenths)
                .map_or(0, |t| ((t / 10).min(99)) as u8)
        };
        let sync_stage = if self.tor_mode == TorMode::BuiltInArti
            && let Some(ref ast) = arti_status
            && !ast.ready
        {
            ast.stage.clone()
        } else if !sync.synced
            && let Some(summary) = node_status.as_ref().and_then(|ns| ns.sync_summary.as_ref())
        {
            summary.clone()
        } else {
            sync.stage.clone()
        };

        let snapshot = WalletSnapshot {
            wallet_name: format!(
                "{} ({})",
                self.entry.name,
                self.entry.network.display_name()
            ),
            locked,
            hide_balances: self.hide_balances,
            theme: self.theme,
            usd_cents_per_dcr: if self.strict_privacy {
                0
            } else {
                i64::try_from(self.usd_cents_per_dcr).unwrap_or(0)
            },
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
                auto_staking_enabled: self.auto_staking_enabled && !locked,
                liquid_reserve: self.liquid_reserve,
                current_ticket_price: ticket_price,
                next_window_in,
                total_rewards,
                est_apy,
                active_vsp_host: vsp_host,
                active_vsp_fee: vsp_fee,
                active_vsp_uptime: vsp_uptime,
                active_vsp_connected: self.active_vsp_client.is_some() || !self.requires_vsp(),
                auto_vsp: self.auto_vsp,
                live_ticket_count: ticket_counts.live,
                immature_ticket_count: ticket_counts.immature,
                active_fee_paid_count: ticket_counts.active_fee_paid,
                active_unregistered_count: ticket_counts.active_unregistered,
                total_ticket_count: ticket_counts.total,
                available_vsps,
                reward_series,
                statistics,
                vsp_fees,
                total_vsp_fee_count,
            },
            network: NetworkPrivacyConfig {
                sync_mode: self.sync_mode,
                tor_mode: self.tor_mode,
                block_explorer: self.block_explorer,
                arti_bootstrap_pct,
                socks5_addr: self.socks5_addr.clone(),
                tor_isolation: self.tor_isolation,
                strict_privacy: self.strict_privacy,
                network_name: self.entry.network.display_name().to_string(),
                peer_count: effective_peer_count,
                block_height: effective_block_height,
                sync_pct: effective_sync_pct,
                sync_stage,
                watch_only: self.wallet.watching_only(),
                hardware_device: self.entry.hardware_model.clone(),
            },
            transactions,
            tickets,
            proposals,
            agendas,
            tspends,
            accounts,
            timestamps: self.timestamps.clone(),
            dcrtime_server: self.dcrtime_server_host().to_string(),
            last_backup_label: self.last_backup_label.clone(),
            default_send_account,
        };
        if let Ok(mut cache) = self.snapshot_cache.lock() {
            *cache = Some(CachedSnapshot {
                generation,
                captured_at: Instant::now(),
                locked,
                tip_height,
                sync_height: sync.block_height,
                sync_peers: sync.peer_count,
                sync_synced: sync.synced,
                mix_stage: mix_live.stage,
                snapshot: snapshot.clone(),
            });
        }
        snapshot
    }

    fn classify_ticket_vsp_in_tx(
        &self,
        mut r: &purse_store::ReadTx,
        ticket_hash: Hash,
    ) -> (String, bool, bool, Option<Hash32>) {
        match get_vsp_ticket(&mut r, &Hash32(ticket_hash.0)) {
            Ok(rec) => {
                let clean_host = clean_vsp_host(&rec.host);
                let fee_paid = rec.fee_tx_status == VSP_FEE_PROCESS_PAID
                    || rec.fee_tx_status == VSP_FEE_PROCESS_CONFIRMED;
                let fee_hash = (rec.fee_hash != Hash32([0; 32])).then_some(rec.fee_hash);
                (clean_host, true, fee_paid, fee_hash)
            }
            Err(_) if !self.requires_vsp() => ("Solo".to_string(), true, true, None),
            Err(_) => ("No VSP".to_string(), false, false, None),
        }
    }

    #[cfg(test)]
    fn classify_ticket_vsp(&self, ticket_hash: Hash) -> (String, bool, bool) {
        self.wallet
            .store()
            .view(|tx| {
                let (host, registered, paid, _) = self.classify_ticket_vsp_in_tx(tx, ticket_hash);
                Ok::<(String, bool, bool), PurseAnyError>((host, registered, paid))
            })
            .unwrap_or_else(|_| {
                if !self.requires_vsp() {
                    ("Solo".to_string(), true, true)
                } else {
                    ("No VSP".to_string(), false, false)
                }
            })
    }

    fn vsp_ticket_error_for(&self, hash: Hash) -> Option<(Option<VspErrorCode>, String)> {
        self.wallet
            .vsp_ticket_error(hash)
            .or_else(|| {
                self.active_vsp_client
                    .as_ref()
                    .and_then(|c| c.ticket_error(hash))
            })
            .or_else(|| {
                self.extra_vsp_clients
                    .values()
                    .find_map(|c| c.ticket_error(hash))
            })
            .or_else(|| {
                self.rejected_unmined_tickets
                    .get(&hash)
                    .map(|msg| (Some(VspErrorCode::CANNOT_BROADCAST_TICKET), msg.clone()))
            })
    }

    fn read_tickets_and_rewards(
        &self,
        tip_height: i32,
        vsp_fee_index: &VspFeeIndex,
    ) -> TicketsReadResult {
        const MAX_DISPLAY_TICKETS: usize = 100;
        struct RawTicketRow {
            hash: Hash,
            status: TicketStatus,
            price: i64,
            timestamp: i64,
            is_active: bool,
            can_release: bool,
            status_detail: Option<String>,
        }
        let mut candidates: Vec<RawTicketRow> = Vec::new();
        let mut historical_seen = 0usize;
        let mut vote_rewards = Vec::new();
        let mut counts = WalletTicketTelemetry::default();
        let mut immature_tickets: HashSet<Hash> = HashSet::new();
        let _ = self.wallet.get_tickets(
            Some(BlockIdentifier::from_height(-1)),
            Some(BlockIdentifier::from_height(0)),
            |summaries, _hdr| {
                for s in summaries {
                    let parsed_tx = MsgTx::from_bytes(&s.ticket.transaction)
                        .ok()
                        .map(|(m, _)| m);
                    let price: i64 = s
                        .ticket
                        .my_outputs
                        .iter()
                        .find(|o| o.index == 0)
                        .map(|o| o.amount.0)
                        .filter(|&v| v > 0)
                        .or_else(|| {
                            parsed_tx
                                .as_ref()
                                .and_then(|m| m.tx_out.first().map(|o| o.value))
                        })
                        .unwrap_or(0);

                    if s.status == PurseTicketStatus::Voted
                        && let Some(ref vote_tx) = s.spender
                    {
                        let total_in: i64 =
                            vote_tx.my_inputs.iter().map(|i| i.previous_amount.0).sum();
                        let total_out: i64 = vote_tx.my_outputs.iter().map(|o| o.amount.0).sum();
                        let net = total_out.saturating_sub(total_in);
                        let subsidy = if net > 0 {
                            net
                        } else {
                            MsgTx::from_bytes(&vote_tx.transaction)
                                .ok()
                                .and_then(|(m, _)| m.tx_in.first().map(|i| i.value_in.max(0)))
                                .unwrap_or(0)
                        };
                        if subsidy > 0 {
                            vote_rewards.push((vote_tx.timestamp, subsidy));
                            if price > 0 {
                                counts.voted_prices_sum_atoms = counts
                                    .voted_prices_sum_atoms
                                    .saturating_add(i128::from(price));
                                counts.voted_rewards_sum_atoms = counts
                                    .voted_rewards_sum_atoms
                                    .saturating_add(i128::from(subsidy));
                            }
                        }
                        if s.ticket.timestamp > 0 && vote_tx.timestamp >= s.ticket.timestamp {
                            counts
                                .vote_durations_secs
                                .push((vote_tx.timestamp - s.ticket.timestamp) as u64);
                        }
                    }

                    let mut can_release = false;
                    let mut status_detail = None;
                    let mut counts_toward_totals = true;
                    let status = match s.status {
                        PurseTicketStatus::Live | PurseTicketStatus::Unspent => {
                            counts.live = counts.live.saturating_add(1);
                            TicketStatus::Live
                        }
                        PurseTicketStatus::Immature => {
                            counts.immature = counts.immature.saturating_add(1);
                            immature_tickets.insert(s.ticket.hash);
                            TicketStatus::Immature
                        }
                        PurseTicketStatus::Unmined => {
                            let tx_expiry = parsed_tx.as_ref().map(|m| m.expiry).unwrap_or(0);
                            let is_unmined_expired = tx_expiry != 0
                                && tip_height >= 0
                                && (tip_height as u32).saturating_add(1) >= tx_expiry;
                            let is_network_rejected =
                                self.vsp_ticket_error_for(s.ticket.hash).is_some_and(
                                    |(code, msg)| is_cannot_broadcast_vsp_error(code, &msg),
                                );
                            if is_unmined_expired {
                                can_release = true;
                                counts_toward_totals = false;
                                status_detail = Some(format!(
                                    "Expired at #{}",
                                    format_with_commas(u64::from(tx_expiry))
                                ));
                                TicketStatus::Expired
                            } else if is_network_rejected {
                                can_release = true;
                                counts_toward_totals = false;
                                status_detail = Some("Not accepted by network".to_string());
                                TicketStatus::NotAccepted
                            } else {
                                counts.immature = counts.immature.saturating_add(1);
                                immature_tickets.insert(s.ticket.hash);
                                TicketStatus::Unmined
                            }
                        }
                        PurseTicketStatus::Voted => {
                            counts.voted = counts.voted.saturating_add(1);
                            TicketStatus::Voted
                        }
                        PurseTicketStatus::Missed => {
                            counts.missed = counts.missed.saturating_add(1);
                            TicketStatus::Missed
                        }
                        PurseTicketStatus::Expired => {
                            counts.expired = counts.expired.saturating_add(1);
                            TicketStatus::Revoked
                        }
                        PurseTicketStatus::Revoked | PurseTicketStatus::Unknown => {
                            counts.revoked_other = counts.revoked_other.saturating_add(1);
                            TicketStatus::Revoked
                        }
                    };
                    if counts_toward_totals {
                        if price > 0 {
                            counts.all_prices_sum_atoms = counts
                                .all_prices_sum_atoms
                                .saturating_add(i128::from(price));
                            counts.all_prices_count = counts.all_prices_count.saturating_add(1);
                        }
                        counts.total = counts.total.saturating_add(1);
                    }
                    let is_active = matches!(
                        status,
                        TicketStatus::Live | TicketStatus::Immature | TicketStatus::Unmined
                    );

                    if !is_active && !can_release {
                        if historical_seen >= MAX_DISPLAY_TICKETS {
                            continue;
                        }
                        historical_seen += 1;
                    }
                    candidates.push(RawTicketRow {
                        hash: s.ticket.hash,
                        status,
                        price,
                        timestamp: s.ticket.timestamp,
                        is_active,
                        can_release,
                        status_detail,
                    });
                }
                Ok(false)
            },
        );

        // Batch all VSP ticket metadata lookups inside ONE redb read transaction.
        let mut active_attention = Vec::new();
        let mut active_paid = Vec::new();
        let mut historical = Vec::new();
        let _ = self.wallet.store().view(|tx| {
            for item in candidates {
                let (vsp_host, vsp_registered, fee_paid, fee_hash_opt) =
                    self.classify_ticket_vsp_in_tx(tx, item.hash);
                if item.is_active {
                    if fee_paid {
                        counts.active_fee_paid = counts.active_fee_paid.saturating_add(1);
                    }
                    if !vsp_registered {
                        counts.active_unregistered = counts.active_unregistered.saturating_add(1);
                    }
                }
                let keep = if item.can_release {
                    true
                } else if item.is_active {
                    !vsp_registered || !fee_paid || active_paid.len() < MAX_DISPLAY_TICKETS
                } else {
                    historical.len() < MAX_DISPLAY_TICKETS
                };
                if !keep {
                    continue;
                }
                let full_hash = item.hash.to_string();
                let short_hash = truncate_middle(&full_hash, 6, 4);
                let fee_hash_display = fee_hash_opt.map(|h| Hash(h.0));
                let fee_txid = fee_hash_display.map(|h| h.to_string());
                let fee_amount =
                    fee_hash_display.and_then(|h| vsp_fee_index.debit_by_fee_hash.get(&h).copied());
                let rec = TicketRecord {
                    short_hash,
                    full_hash,
                    status: item.status,
                    purchase_price: Atoms(item.price),
                    vsp_host,
                    vsp_registered,
                    fee_paid,
                    fee_txid,
                    fee_amount,
                    can_release: item.can_release,
                    status_detail: item.status_detail,
                    age: format_unix_approx(item.timestamp),
                };
                if item.can_release {
                    active_attention.push(rec);
                } else if item.is_active {
                    if !vsp_registered || !fee_paid {
                        active_attention.push(rec);
                    } else if active_paid.len() < MAX_DISPLAY_TICKETS {
                        active_paid.push(rec);
                    }
                } else if historical.len() < MAX_DISPLAY_TICKETS {
                    historical.push(rec);
                }
            }
            Ok::<(), PurseAnyError>(())
        });

        let mut out = active_attention;
        let remaining = MAX_DISPLAY_TICKETS.saturating_sub(out.len());
        out.extend(active_paid.into_iter().take(remaining));
        let remaining = MAX_DISPLAY_TICKETS.saturating_sub(out.len());
        out.extend(historical.into_iter().take(remaining));
        TicketsReadResult {
            tickets: out,
            vote_rewards,
            counts,
            immature_tickets,
        }
    }

    fn default_receive_account(&self) -> u32 {
        self.wallet
            .accounts()
            .ok()
            .as_ref()
            .and_then(find_unmixed_account)
            .unwrap_or(0)
    }

    fn default_staking_account(&self) -> (u32, String) {
        let sdiff = self
            .wallet
            .next_stake_difficulty()
            .ok()
            .map(|a| a.0)
            .unwrap_or(0);
        let balances = self.wallet.account_balances(1).unwrap_or_default();
        self.default_staking_account_with_sdiff(sdiff, &balances)
    }

    fn default_staking_account_with_sdiff(
        &self,
        sdiff_atoms: i64,
        balances: &[Balances],
    ) -> (u32, String) {
        if self.auto_mix_enabled {
            if let Ok(ar) = self.wallet.accounts()
                && let Some(mixed) = ar
                    .accounts
                    .iter()
                    .find(|a| a.properties.account_name.eq_ignore_ascii_case(b"mixed"))
            {
                return (mixed.properties.account_number, "mixed".to_string());
            }
            return self.default_spend_account();
        }

        // When Auto-Privacy is off, avoid letting small leftover dust in
        // `default` or `unmixed` shadow a funded `mixed` account for staking.
        let min_ticket_needed = if sdiff_atoms > 0 {
            ticket_split_needed_atoms(sdiff_atoms, self.wallet.relay_fee())
        } else {
            0
        };

        if min_ticket_needed > 0
            && let Ok(ar) = self.wallet.accounts()
        {
            let funded_accts: Vec<u32> = ar
                .accounts
                .iter()
                .filter(|a| !a.properties.account_name.eq_ignore_ascii_case(b"voting"))
                .filter_map(|a| {
                    let num = a.properties.account_number;
                    let spendable = balances
                        .iter()
                        .find(|b| b.account == num)
                        .map(|b| b.spendable.0)
                        .unwrap_or(0);
                    (spendable >= min_ticket_needed).then_some(num)
                })
                .collect();
            let unlocked_map = if funded_accts.is_empty() {
                HashMap::new()
            } else {
                self.unlocked_eligible_inputs_for_accounts(&funded_accts, 1)
                    .unwrap_or_default()
            };
            let mut best: Option<(u8, i64, u32, String)> = None;
            for a in &ar.accounts {
                let num = a.properties.account_number;
                let name_bytes = &a.properties.account_name;
                if name_bytes.eq_ignore_ascii_case(b"voting") {
                    continue;
                }
                let spendable = balances
                    .iter()
                    .find(|b| b.account == num)
                    .map(|b| b.spendable.0)
                    .unwrap_or(0);
                if spendable < min_ticket_needed {
                    continue;
                }
                let unlocked = unlocked_map
                    .get(&num)
                    .map(|inputs| {
                        inputs
                            .iter()
                            .map(|i| i.prev_out.value)
                            .fold(0i64, i64::saturating_add)
                    })
                    .unwrap_or(spendable);
                if unlocked < min_ticket_needed {
                    continue;
                }
                let rank = if num == IMPORTED_ADDR_ACCOUNT {
                    4
                } else if num == 0 || name_bytes.eq_ignore_ascii_case(b"default") {
                    0
                } else if name_bytes.eq_ignore_ascii_case(b"unmixed") {
                    1
                } else if name_bytes.eq_ignore_ascii_case(b"mixed") {
                    2
                } else {
                    3
                };
                let name = String::from_utf8_lossy(name_bytes).into_owned();
                let better = best.as_ref().is_none_or(|(br, bu, bn, _)| {
                    (rank, std::cmp::Reverse(unlocked), num) < (*br, std::cmp::Reverse(*bu), *bn)
                });
                if better {
                    best = Some((rank, unlocked, num, name));
                }
            }
            if let Some((_, _, num, name)) = best {
                return (num, name);
            }
            return self.default_spend_account_from(&ar, balances);
        }

        self.default_spend_account()
    }

    fn default_spend_account(&self) -> (u32, String) {
        let Ok(ar) = self.wallet.accounts() else {
            return (0, "default".to_string());
        };
        let balances = self.wallet.account_balances(1).unwrap_or_default();
        self.default_spend_account_from(&ar, &balances)
    }

    fn default_spend_account_from(
        &self,
        ar: &AccountsResult,
        balances: &[Balances],
    ) -> (u32, String) {
        struct Candidate {
            num: u32,
            name: String,
            rank: u8,
            unlocked: i64,
            spendable: i64,
            total: i64,
        }

        let funded_accts: Vec<u32> = ar
            .accounts
            .iter()
            .filter(|a| !a.properties.account_name.eq_ignore_ascii_case(b"voting"))
            .filter_map(|a| {
                let num = a.properties.account_number;
                let spendable = balances
                    .iter()
                    .find(|b| b.account == num)
                    .map(|b| b.spendable.0)
                    .unwrap_or(0);
                (spendable > 0).then_some(num)
            })
            .collect();
        let unlocked_map = if funded_accts.is_empty() {
            HashMap::new()
        } else {
            self.unlocked_eligible_inputs_for_accounts(&funded_accts, 1)
                .unwrap_or_default()
        };

        let mut candidates: Vec<Candidate> = Vec::new();
        for a in &ar.accounts {
            let num = a.properties.account_number;
            let name_bytes = &a.properties.account_name;
            if name_bytes.eq_ignore_ascii_case(b"voting") {
                continue;
            }
            let bal = balances
                .iter()
                .find(|b| b.account == num)
                .copied()
                .unwrap_or_default();
            if num == IMPORTED_ADDR_ACCOUNT && bal.spendable.0 <= 0 && bal.total.0 <= 0 {
                continue;
            }
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            let rank = if num == IMPORTED_ADDR_ACCOUNT {
                4
            } else if self.auto_mix_enabled {
                if name_bytes.eq_ignore_ascii_case(b"mixed") {
                    0
                } else if name_bytes.eq_ignore_ascii_case(b"unmixed") {
                    1
                } else if num == 0 || name_bytes.eq_ignore_ascii_case(b"default") {
                    2
                } else {
                    3
                }
            } else if num == 0 || name_bytes.eq_ignore_ascii_case(b"default") {
                0
            } else if name_bytes.eq_ignore_ascii_case(b"unmixed") {
                1
            } else if name_bytes.eq_ignore_ascii_case(b"mixed") {
                2
            } else {
                3
            };
            let unlocked = if bal.spendable.0 > 0 {
                unlocked_map
                    .get(&num)
                    .map(|inputs| {
                        inputs
                            .iter()
                            .map(|i| i.prev_out.value)
                            .fold(0i64, i64::saturating_add)
                    })
                    .unwrap_or(bal.spendable.0)
            } else {
                0
            };
            candidates.push(Candidate {
                num,
                name,
                rank,
                unlocked,
                spendable: bal.spendable.0,
                total: bal.total.0,
            });
        }

        if let Some(best) = candidates.iter().filter(|c| c.unlocked > 0).min_by(|a, b| {
            a.rank
                .cmp(&b.rank)
                .then_with(|| b.unlocked.cmp(&a.unlocked))
                .then_with(|| a.num.cmp(&b.num))
        }) {
            return (best.num, best.name.clone());
        }
        if let Some(best) = candidates
            .iter()
            .filter(|c| c.spendable > 0)
            .min_by(|a, b| {
                a.rank
                    .cmp(&b.rank)
                    .then_with(|| b.spendable.cmp(&a.spendable))
                    .then_with(|| a.num.cmp(&b.num))
            })
        {
            return (best.num, best.name.clone());
        }
        if let Some(best) = candidates.iter().filter(|c| c.total > 0).min_by(|a, b| {
            a.rank
                .cmp(&b.rank)
                .then_with(|| b.total.cmp(&a.total))
                .then_with(|| a.num.cmp(&b.num))
        }) {
            return (best.num, best.name.clone());
        }
        if let Some(best) = candidates
            .iter()
            .min_by(|a, b| a.rank.cmp(&b.rank).then_with(|| a.num.cmp(&b.num)))
        {
            return (best.num, best.name.clone());
        }
        (0, "default".to_string())
    }

    fn resolve_spend_account(&self, requested: Option<u32>) -> Result<(u32, String), String> {
        let Some(acct_num) = requested else {
            return Ok(self.default_spend_account());
        };
        let ar = self
            .wallet
            .accounts()
            .map_err(|err| format!("Failed to read wallet accounts: {err}"))?;
        let Some(acct) = ar
            .accounts
            .iter()
            .find(|a| a.properties.account_number == acct_num)
        else {
            return Err(format!("Account #{acct_num} does not exist"));
        };
        if acct.properties.account_name.eq_ignore_ascii_case(b"voting") {
            return Err("Voting-only accounts cannot spend funds".to_string());
        }
        Ok((
            acct_num,
            String::from_utf8_lossy(&acct.properties.account_name).into_owned(),
        ))
    }

    fn default_change_account(&self, spend_acct: u32) -> u32 {
        if let Ok(ar) = self.wallet.accounts() {
            if let Some(unmixed) = find_unmixed_account(&ar) {
                return unmixed;
            }
            // Never send unmixed split/VSP/spend change back into `mixed` when
            // no dedicated `unmixed` account exists yet (e.g. restored dcrwallet
            // seeds with `default` + `mixed`); fall back to account #0 instead.
            if spend_acct != 0
                && ar.accounts.iter().any(|a| {
                    a.properties.account_number == spend_acct
                        && a.properties.account_name.eq_ignore_ascii_case(b"mixed")
                })
            {
                return 0;
            }
        }
        spend_acct
    }

    fn read_recent_transactions(
        &self,
        tip_height: i32,
        acct_names: &std::collections::HashMap<u32, String>,
        immature_tickets: Option<&HashSet<Hash>>,
        vsp_fee_map: &HashMap<Hash, (Hash, String)>,
        limit: Option<usize>,
    ) -> Vec<TxRecord> {
        read_recent_transactions_from_wallet(
            &self.wallet,
            &self.params,
            tip_height,
            acct_names,
            immature_tickets,
            vsp_fee_map,
            limit,
            None,
        )
    }
}

fn clean_vsp_host(raw: &[u8]) -> String {
    let host = String::from_utf8_lossy(raw);
    host.trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string()
}

#[derive(Default)]
struct VspFeeIndex {
    /// Maps VSP fee transaction hash -> `(ticket_hash, clean_vsp_host)`.
    by_fee_hash: HashMap<Hash, (Hash, String)>,
    /// Maps VSP fee transaction hash -> exact positive debit in atoms.
    debit_by_fee_hash: HashMap<Hash, Atoms>,
    /// Wallet-wide cumulative debit across all recorded VSP fee transactions.
    total_vsp_fees_paid: Atoms,
}

fn fingerprint_hash_slice(hashes: &[Hash32]) -> (usize, u64) {
    let mut xor_acc = 0u64;
    let mut sum_acc = 0u64;
    for h in hashes {
        let lo = u64::from_le_bytes([
            h.0[0], h.0[1], h.0[2], h.0[3], h.0[4], h.0[5], h.0[6], h.0[7],
        ]);
        let hi = u64::from_le_bytes([
            h.0[8], h.0[9], h.0[10], h.0[11], h.0[12], h.0[13], h.0[14], h.0[15],
        ]);
        xor_acc ^= lo.rotate_left(7) ^ hi;
        sum_acc = sum_acc.wrapping_add(lo.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ hi);
    }
    (hashes.len(), xor_acc ^ sum_acc)
}

fn fingerprint_account_names(acct_names: &HashMap<u32, String>) -> u64 {
    let mut acc = 0u64;
    for (&idx, name) in acct_names {
        let mut h = u64::from(idx).wrapping_mul(0x517c_c1b7_2722_0a95);
        for &b in name.as_bytes() {
            h = h.rotate_left(5) ^ u64::from(b);
            h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        acc ^= h;
    }
    acc
}

fn read_tx_history_fingerprints(wallet: &Wallet) -> ((usize, u64), (usize, u64)) {
    let mut unmined_fp = (0usize, 0u64);
    let mut vsp_fp = (0usize, 0u64);
    let _ = wallet.store().view(|tx| {
        let mut r = tx;
        if let Ok(hashes) = wallet.tx_store().unmined_tx_hashes(&mut r) {
            unmined_fp = fingerprint_hash_slice(&hashes);
        }
        let mut vsp_hashes = Vec::new();
        for status in [
            VSP_FEE_PROCESS_STARTED,
            VSP_FEE_PROCESS_PAID,
            VSP_FEE_PROCESS_ERRORED,
            VSP_FEE_PROCESS_CONFIRMED,
        ] {
            if let Ok(entries) = get_vsp_tickets_by_fee_status(&mut r, i64::from(status)) {
                for (_, rec) in entries {
                    if rec.fee_hash != Hash32([0; 32]) {
                        vsp_hashes.push(rec.fee_hash);
                    }
                }
            }
        }
        vsp_fp = fingerprint_hash_slice(&vsp_hashes);
        Ok::<(), PurseAnyError>(())
    });
    (unmined_fp, vsp_fp)
}

fn read_vsp_fee_index(wallet: &Wallet) -> VspFeeIndex {
    let mut index = VspFeeIndex::default();
    let mut host_cache: HashMap<u32, String> = HashMap::new();
    let mut total_atoms = 0i64;
    let _ = wallet.store().view(|tx| {
        let mut r = tx;
        for status in [
            VSP_FEE_PROCESS_STARTED,
            VSP_FEE_PROCESS_PAID,
            VSP_FEE_PROCESS_ERRORED,
            VSP_FEE_PROCESS_CONFIRMED,
        ] {
            let Ok(entries) = get_vsp_tickets_by_fee_status(&mut r, i64::from(status)) else {
                continue;
            };
            for (ticket_h, rec) in entries {
                if rec.fee_hash == Hash32([0; 32]) {
                    continue;
                }
                let fee_hash = Hash(rec.fee_hash.0);
                if index.by_fee_hash.contains_key(&fee_hash) {
                    continue;
                }
                let host = host_cache
                    .entry(rec.vsp_host_id)
                    .or_insert_with(|| {
                        get_vsp_host(&mut r, rec.vsp_host_id)
                            .map(|bytes| clean_vsp_host(&bytes))
                            .unwrap_or_default()
                    })
                    .clone();
                index.by_fee_hash.insert(fee_hash, (Hash(ticket_h.0), host));
                if let Ok(details) = wallet.tx_store().tx_details(&mut r, &rec.fee_hash) {
                    let total_in: i64 = details
                        .debits
                        .iter()
                        .map(|d| d.amount)
                        .fold(0i64, i64::saturating_add);
                    let total_out: i64 = details
                        .credits
                        .iter()
                        .map(|c| c.amount)
                        .fold(0i64, i64::saturating_add);
                    let mut spent = total_in.saturating_sub(total_out).max(0);
                    if spent == 0 {
                        let own_indices: HashSet<u32> =
                            details.credits.iter().map(|c| c.index).collect();
                        spent = details
                            .record
                            .msg_tx()
                            .tx_out
                            .iter()
                            .enumerate()
                            .filter(|(idx, _)| !own_indices.contains(&(*idx as u32)))
                            .map(|(_, o)| o.value.max(0))
                            .fold(0i64, i64::saturating_add);
                    }
                    if spent > 0 {
                        index.debit_by_fee_hash.insert(fee_hash, Atoms(spent));
                        total_atoms = total_atoms.saturating_add(spent);
                    }
                }
            }
        }
        Ok::<(), PurseAnyError>(())
    });
    index.total_vsp_fees_paid = Atoms(total_atoms);
    index
}

fn export_history_csv_from_wallet(
    wallet: &Wallet,
    params: &Params,
    exports_dir: &Path,
    tx_notes: &BTreeMap<String, String>,
) -> Result<PathBuf, String> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (_, tip_height) = wallet.main_chain_tip();
    let acct_names: HashMap<u32, String> = wallet
        .accounts()
        .map(|ar| {
            ar.accounts
                .into_iter()
                .map(|a| {
                    (
                        a.properties.account_number,
                        String::from_utf8_lossy(&a.properties.account_name).into_owned(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let vsp_fee_index = read_vsp_fee_index(wallet);
    let all_txs = read_recent_transactions_from_wallet(
        wallet,
        params,
        tip_height,
        &acct_names,
        None,
        &vsp_fee_index.by_fee_hash,
        None,
        None,
    );
    let csv = format_transactions_csv_with_notes(&all_txs, tx_notes);
    write_private_unique_export(
        exports_dir,
        &format!("koban-history-{now_secs}"),
        "csv",
        csv.as_bytes(),
    )
}

fn export_staking_income_csv_from_wallet(
    wallet: &Wallet,
    params: &Params,
    exports_dir: &Path,
    currency: FiatCurrency,
    rate_minor_units: i64,
) -> Result<PathBuf, String> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (_, tip_height) = wallet.main_chain_tip();
    let acct_names: HashMap<u32, String> = wallet
        .accounts()
        .map(|ar| {
            ar.accounts
                .into_iter()
                .map(|a| {
                    (
                        a.properties.account_number,
                        String::from_utf8_lossy(&a.properties.account_name).into_owned(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let vsp_fee_index = read_vsp_fee_index(wallet);
    let all_txs = read_recent_transactions_from_wallet(
        wallet,
        params,
        tip_height,
        &acct_names,
        None,
        &vsp_fee_index.by_fee_hash,
        None,
        None,
    );
    let csv = format_staking_income_csv(&all_txs, currency, rate_minor_units);
    write_private_unique_export(
        exports_dir,
        &format!("koban-staking-income-{now_secs}"),
        "csv",
        csv.as_bytes(),
    )
}

fn run_verified_backup_from_wallet(
    wallet: &Wallet,
    dir_path: &Path,
    network_dir: &'static str,
) -> Result<(String, String), String> {
    let backups_dir = dir_path.join("backups");
    ensure_private_dir(&backups_dir)?;
    let scratch_dir = dir_path.join(".verify-scratch");

    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    let now_secs = now_nanos / 1_000_000_000;
    let mut filename = format!("koban-backup-{now_secs}.redb");
    if backups_dir.join(&filename).exists() {
        let millis = (now_nanos / 1_000_000) % 1000;
        filename = format!("koban-backup-{now_secs}-{millis:03}.redb");
    }
    let info = BackupInfo {
        network: network_dir,
        version: concat!("dcr-koban-", env!("CARGO_PKG_VERSION")),
        time: now_nanos,
    };

    let backup = wallet
        .store()
        .backup(&backups_dir, &filename, &info)
        .map_err(|err| format!("Backup failed: {err}"))?;

    let verify_res = verify_udb_backup(&backup.path, &scratch_dir, Some(network_dir));
    let _ = fs::remove_dir_all(&scratch_dir);
    if let Err(err) = verify_res {
        let _ = fs::remove_file(&backup.path);
        return Err(format!("Backup verification failed: {err}"));
    }

    let label = format!("Verified {filename} · BLAKE-256 OK");
    let msg = format!("Created and verified {filename} (BLAKE-256 + UDB checks passed)");
    Ok((msg, label))
}

fn non_mixed_consolidatable_accounts_on_wallet(
    wallet: &Wallet,
) -> Result<(Vec<(u32, String)>, bool), String> {
    let ar = wallet
        .accounts()
        .map_err(|err| format!("Failed to read wallet accounts for consolidation: {err}"))?;
    if ar.accounts.is_empty() {
        return Err("No wallet accounts available for consolidation".to_string());
    }
    let mut has_mixed = false;
    let mut eligible: Vec<(u8, u32, String)> = Vec::new();
    for acct in ar.accounts {
        let num = acct.properties.account_number;
        if num == IMPORTED_ADDR_ACCOUNT {
            continue;
        }
        let name_bytes = &acct.properties.account_name;
        if name_bytes.eq_ignore_ascii_case(b"mixed") {
            has_mixed = true;
            continue;
        }
        if name_bytes.eq_ignore_ascii_case(b"voting") {
            continue;
        }
        let name = String::from_utf8_lossy(name_bytes).to_string();
        let priority = if name_bytes.eq_ignore_ascii_case(b"unmixed") {
            0
        } else if num == 0 || name_bytes.eq_ignore_ascii_case(b"default") {
            1
        } else {
            2
        };
        eligible.push((priority, num, name));
    }
    eligible.sort_by_key(|(prio, num, _)| (*prio, *num));
    let ordered = eligible
        .into_iter()
        .map(|(_, num, name)| (num, name))
        .collect();
    Ok((ordered, has_mixed))
}

fn unlocked_eligible_inputs_for_accounts_on_wallet(
    wallet: &Wallet,
    accounts: &[u32],
    min_conf: i32,
) -> Result<HashMap<u32, Vec<PurseInput>>, String> {
    let held = wallet.hold_outpoints();
    let res = wallet.store().view(|rtx| {
        let mut r = rtx;
        let (_, tip) = wallet.tx_store().main_chain_tip(&mut r)?;
        let mut by_acct = HashMap::with_capacity(accounts.len());
        for &acct in accounts {
            let inputs = wallet.find_eligible_outputs(&mut r, &held, acct, min_conf, tip)?;
            by_acct.insert(acct, inputs);
        }
        Ok::<HashMap<u32, Vec<PurseInput>>, PurseAnyError>(by_acct)
    });
    drop(held);
    res.map_err(|err| format!("Failed to read eligible UTXOs: {err}"))
}

fn consolidate_input_subset_on_wallet(
    wallet: &Wallet,
    params: &Params,
    account: u32,
    candidates: &[PurseInput],
    max_inputs: usize,
) -> Result<(Hash, usize, Atoms), String> {
    const REDEEM_P2PKH_SIG_SCRIPT_SIZE: i64 = 1 + 73 + 1 + 33;
    const PER_INPUT_UNSIGNED_BYTES: i64 = 41 + 17;

    if candidates.len() < 2 || max_inputs < 2 {
        return Err("Consolidation skipped: fewer than 2 qualifying UTXOs".to_string());
    }
    let backend = wallet.network_backend().map_err(|err| {
        format!(
            "Network offline — cannot broadcast consolidation: {}",
            sanitize_wallet_error(&err.to_string())
        )
    })?;
    let ctx = Ctx::background();
    let change_addr = wallet
        .new_change_address(&ctx, account)
        .map_err(|err| format!("Failed to derive internal consolidation address: {err}"))?;
    let (vers, pk_script) = change_addr.payment_script();
    let pk_script_len = pk_script.len();

    let cap = candidates.len().min(max_inputs);
    let mut msgtx = MsgTx::default();
    msgtx.tx_in.reserve(cap);
    msgtx.tx_out.push(TxOut {
        value: 0,
        version: vers,
        pk_script,
    });

    let maximum_tx_size = if params.net == CurrencyNet::MAIN_NET {
        MAINNET_CONSOLIDATION_MAX_TX_SIZE
    } else {
        i64::try_from(params.max_tx_size).unwrap_or(i64::MAX)
    };

    let base_zero_in_sz = (msgtx.serialize_size() as i64).saturating_sub(2);
    let mut total_added: i64 = 0;
    let mut sz_est: i64 = 0;
    let mut prev_scripts: PrevScripts = HashMap::with_capacity(cap);
    for inp in candidates.iter().take(max_inputs) {
        let next_n = msgtx.tx_in.len() + 1;
        let n_i64 = next_n as i64;
        let in_count_varint = var_int_serialize_size(next_n as u64) as i64;
        let candidate_sz = base_zero_in_sz
            .saturating_add(in_count_varint.saturating_mul(2))
            .saturating_add(
                n_i64.saturating_mul(PER_INPUT_UNSIGNED_BYTES + REDEEM_P2PKH_SIG_SCRIPT_SIZE),
            );
        if candidate_sz > maximum_tx_size {
            break;
        }
        msgtx.tx_in.push(TxIn {
            previous_out_point: inp.outpoint,
            sequence: u32::MAX,
            value_in: inp.prev_out.value,
            block_height: 0,
            block_index: u32::MAX,
            signature_script: Vec::new(),
        });
        sz_est = candidate_sz;
        total_added = total_added.saturating_add(inp.prev_out.value);
        prev_scripts.insert(outpoint_key(&inp.outpoint), inp.prev_out.pk_script.clone());
    }

    if msgtx.tx_in.len() < 2 {
        return Err(
            "Consolidation skipped: transaction size limit reached before 2 inputs".to_string(),
        );
    }

    let fee_rate = wallet.relay_fee();
    let fee_est = fee_for_serialize_size(fee_rate, sz_est);
    let out_val = total_added.saturating_sub(fee_est);
    if out_val <= 0 || is_dust_p2pkh_like(out_val, pk_script_len, fee_rate) {
        return Err(
            "Selected UTXOs are too small to cover the consolidation fee without producing dust"
                .to_string(),
        );
    }
    msgtx.tx_out[0].value = out_val;

    let empty_keys = BTreeMap::new();
    let empty_scripts = HashMap::new();
    let (sig_errs, sign_res) = wallet.sign_transaction(
        &mut msgtx,
        SIG_HASH_ALL,
        &prev_scripts,
        &empty_keys,
        &empty_scripts,
    );
    sign_res.map_err(|err| format!("Failed to sign consolidation transaction: {err}"))?;
    if let Some(first) = sig_errs.first() {
        return Err(format!(
            "Failed to sign consolidation input #{}: {}",
            first.input_index, first.error
        ));
    }

    wallet
        .check_high_fees(Amount(total_added), &msgtx)
        .map_err(|err| format!("Consolidation aborted (high fee safety check): {err}"))?;

    let hash = wallet
        .publish_transaction(&ctx, &msgtx, &*backend)
        .map_err(|err| format!("Consolidation broadcast failed: {err}"))?;

    Ok((hash, msgtx.tx_in.len(), Atoms(out_val)))
}

fn consolidate_utxos_on_wallet(
    wallet: &Wallet,
    params: &Params,
    mode: UtxoConsolidationMode,
    max_inputs: i64,
) -> Result<String, String> {
    if wallet.watching_only() {
        return Err(
            "Automated UTXO consolidation requires a software wallet with local signing keys"
                .to_string(),
        );
    }
    if wallet.locked() {
        return Err("Unlock wallet before consolidating UTXOs".to_string());
    }
    let (non_mixed_accounts, has_mixed) = non_mixed_consolidatable_accounts_on_wallet(wallet)?;
    if non_mixed_accounts.is_empty() {
        return Err(
            "Mixed outputs stay in StakeShuffle denominations to preserve CoinJoin privacy — no non-mixed account available to consolidate"
                .to_string(),
        );
    }
    let cap = usize::try_from(max_inputs.max(2)).unwrap_or(50);
    let acct_ids: Vec<u32> = non_mixed_accounts.iter().map(|(id, _)| *id).collect();
    let mut eligible_by_acct =
        unlocked_eligible_inputs_for_accounts_on_wallet(wallet, &acct_ids, CONSOLIDATION_MIN_CONF)?;

    match mode {
        UtxoConsolidationMode::SameAddress => {
            let mut best: Option<(u32, String, Vec<PurseInput>)> = None;
            for (acct_idx, acct_name) in &non_mixed_accounts {
                let inputs = eligible_by_acct.remove(acct_idx).unwrap_or_default();
                let mut by_script: HashMap<(u16, &[u8]), Vec<usize>> = HashMap::new();
                for (i, inp) in inputs.iter().enumerate() {
                    by_script
                        .entry((inp.prev_out.version, inp.prev_out.pk_script.as_slice()))
                        .or_default()
                        .push(i);
                }
                let best_indices = by_script
                    .into_iter()
                    .filter(|(_, idxs)| idxs.len() >= 2)
                    .max_by(|(ka, ia), (kb, ib)| ia.len().cmp(&ib.len()).then_with(|| kb.cmp(ka)))
                    .map(|(_, idxs)| idxs);
                if let Some(idxs) = best_indices
                    && best.as_ref().is_none_or(|b| idxs.len() > b.2.len())
                {
                    let group: Vec<PurseInput> =
                        idxs.into_iter().map(|i| inputs[i].clone()).collect();
                    best = Some((*acct_idx, acct_name.clone(), group));
                }
            }
            let Some((acct_idx, acct_name, group)) = best else {
                return Err(if has_mixed {
                    "No reused-address UTXOs found in non-mixed accounts (mixed coins are kept untouched in StakeShuffle denominations)"
                        .to_string()
                } else {
                    "No address has 2 or more confirmed UTXOs to consolidate without linking separate addresses"
                        .to_string()
                });
            };
            let (hash, spent_count, out_atoms) =
                consolidate_input_subset_on_wallet(wallet, params, acct_idx, &group, cap)?;
            Ok(format!(
                "Consolidated {spent_count} same-address UTXOs ({} DCR) in {acct_name} ({})",
                out_atoms.format_short(),
                truncate_middle(&hash.to_string(), 8, 6)
            ))
        }
        UtxoConsolidationMode::UnmixableDust => {
            let threshold = smallest_mix_change(wallet.relay_fee());
            let mut best: Option<(u32, String, Vec<PurseInput>)> = None;
            for (acct_idx, acct_name) in &non_mixed_accounts {
                let dust: Vec<PurseInput> = eligible_by_acct
                    .remove(acct_idx)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|inp| inp.prev_out.value > 0 && inp.prev_out.value < threshold.0)
                    .collect();
                if dust.len() >= 2 && best.as_ref().is_none_or(|b| dust.len() > b.2.len()) {
                    best = Some((*acct_idx, acct_name.clone(), dust));
                }
            }
            let Some((acct_idx, acct_name, dust)) = best else {
                return Err(format!(
                    "Fewer than 2 unmixable dust UTXOs (< {} DCR) found in non-mixed accounts",
                    Atoms(threshold.0).format_short()
                ));
            };
            let (hash, spent_count, out_atoms) =
                consolidate_input_subset_on_wallet(wallet, params, acct_idx, &dust, cap)?;
            Ok(format!(
                "Rescued {spent_count} unmixable dust UTXOs into {} DCR in {acct_name} ({})",
                out_atoms.format_short(),
                truncate_middle(&hash.to_string(), 8, 6)
            ))
        }
        UtxoConsolidationMode::FullNonMixed => {
            let mut best: Option<(u32, String, usize)> = None;
            for (acct_idx, acct_name) in &non_mixed_accounts {
                let count = eligible_by_acct.get(acct_idx).map_or(0, Vec::len);
                if count >= 2 && best.as_ref().is_none_or(|b| count > b.2) {
                    best = Some((*acct_idx, acct_name.clone(), count));
                }
            }
            let Some((acct_idx, acct_name, _)) = best else {
                return Err(if has_mixed {
                    "Mixed outputs are protected from consolidation to preserve StakeShuffle CoinJoin privacy (fewer than 2 UTXOs in non-mixed accounts)"
                        .to_string()
                } else {
                    "Consolidation skipped: fewer than 2 confirmed UTXOs available".to_string()
                });
            };
            let ctx = Ctx::background();
            let hash = wallet
                .consolidate(&ctx, max_inputs.max(2), acct_idx, None)
                .map_err(|err| {
                    format!(
                        "Consolidation skipped: {}",
                        sanitize_wallet_error(&err.to_string())
                    )
                })?;
            Ok(format!(
                "Consolidated non-mixed UTXOs in {acct_name} ({})",
                truncate_middle(&hash.to_string(), 8, 6)
            ))
        }
    }
}

fn merge_recent_transactions(
    mut unmined: Vec<TxRecord>,
    mined: Vec<TxRecord>,
    limit: Option<usize>,
) -> Vec<TxRecord> {
    const STALE_UNMINED_GRACE_SECS: i64 = 2 * 3600;
    unmined.sort_by(|a, b| {
        b.timestamp_unix
            .cmp(&a.timestamp_unix)
            .then_with(|| a.txid.cmp(&b.txid))
    });
    let latest_mined_ts = mined.first().map_or(0, |t| t.timestamp_unix);
    let mut fresh = Vec::new();
    let mut stale = Vec::new();
    for tx in unmined {
        if tx.timestamp_unix <= 0
            || latest_mined_ts <= 0
            || tx.timestamp_unix.saturating_add(STALE_UNMINED_GRACE_SECS) >= latest_mined_ts
        {
            fresh.push(tx);
        } else {
            stale.push(tx);
        }
    }
    let total_len = fresh.len() + mined.len() + stale.len();
    let mut out = Vec::with_capacity(limit.map_or(total_len, |max| max.min(total_len)));
    out.extend(fresh);
    let mut mined_iter = mined.into_iter().peekable();
    let mut stale_iter = stale.into_iter().peekable();
    while let (Some(m), Some(s)) = (mined_iter.peek(), stale_iter.peek()) {
        if limit.is_some_and(|max| out.len() >= max) {
            break;
        }
        if s.timestamp_unix > m.timestamp_unix {
            if let Some(tx) = stale_iter.next() {
                out.push(tx);
            }
        } else if let Some(tx) = mined_iter.next() {
            out.push(tx);
        }
    }
    for tx in mined_iter {
        if limit.is_some_and(|max| out.len() >= max) {
            break;
        }
        out.push(tx);
    }
    for tx in stale_iter {
        if limit.is_some_and(|max| out.len() >= max) {
            break;
        }
        out.push(tx);
    }
    if let Some(max) = limit {
        out.truncate(max);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn read_recent_transactions_from_wallet(
    wallet: &Wallet,
    params: &Params,
    tip_height: i32,
    acct_names: &std::collections::HashMap<u32, String>,
    immature_tickets: Option<&HashSet<Hash>>,
    vsp_fee_map: &HashMap<Hash, (Hash, String)>,
    limit: Option<usize>,
    mut addr_index: Option<&mut HashMap<String, AddressHistorySummary>>,
) -> Vec<TxRecord> {
    let mut unmined_regular = Vec::new();
    let mut mined_regular = Vec::new();
    let mut unmined_vsp = Vec::new();
    let mut mined_vsp = Vec::new();
    let _ = wallet.get_transactions(
        Some(BlockIdentifier::from_height(-1)),
        Some(BlockIdentifier::from_height(0)),
        |block| {
            let block_height = block.header.as_ref().map(|h| h.height);
            let is_unmined = block_height.is_none();
            let block_timestamp = block
                .header
                .as_ref()
                .map(|h| i64::from(h.timestamp))
                .filter(|&t| t > 0);
            let confirmations = block_height.map_or(0, |h| {
                let tip_i64 = i64::from(tip_height);
                let h_i64 = i64::from(h);
                if tip_i64 >= h_i64 {
                    u32::try_from(tip_i64.saturating_sub(h_i64).saturating_add(1))
                        .unwrap_or(u32::MAX)
                } else {
                    0
                }
            });

            for tx in block.transactions {
                if !is_unmined && limit.is_some_and(|max| mined_regular.len() >= max) {
                    break;
                }
                let total_in: i64 = tx.my_inputs.iter().map(|i| i.previous_amount.0).sum();
                let total_out: i64 = tx.my_outputs.iter().map(|o| o.amount.0).sum();
                let net = total_out.saturating_sub(total_in);
                let vsp_fee_entry = if tx.tx_type == TransactionType::Regular {
                    vsp_fee_map.get(&tx.hash)
                } else {
                    None
                };
                if !is_unmined
                    && vsp_fee_entry.is_some()
                    && limit.is_some_and(|max| mined_vsp.len() >= max)
                {
                    continue;
                }
                // Parse full MsgTx bytes only when needed (Regular, TicketPurchase, Revocation, or Vote with net <= 0).
                let needs_parsed_tx = matches!(
                    tx.tx_type,
                    TransactionType::Regular
                        | TransactionType::TicketPurchase
                        | TransactionType::Revocation
                ) || (tx.tx_type == TransactionType::Vote && net <= 0);
                let parsed_tx = if needs_parsed_tx {
                    MsgTx::from_bytes(&tx.transaction)
                        .ok()
                        .map(|(parsed, _)| parsed)
                } else {
                    None
                };
                let coinjoin_info =
                    if tx.tx_type == TransactionType::Regular && vsp_fee_entry.is_none() {
                        parsed_tx
                            .as_ref()
                            .map(possible_coinjoin)
                            .filter(|(is_cj, _, _)| *is_cj)
                    } else {
                        None
                    };

                let mut seen_addrs: HashSet<String> = HashSet::new();
                let mut sent_out_amounts: HashMap<String, i64> = HashMap::new();
                let mut first_addr: Option<String> = None;
                let push_unique =
                    |seen: &mut HashSet<String>, first: &mut Option<String>, addr: String| {
                        if !addr.is_empty() && seen.insert(addr.clone()) && first.is_none() {
                            *first = Some(addr);
                        }
                    };
                let decode_my_out_addr = |addr_opt: Option<&Address>, script: &[u8]| {
                    addr_opt.map(ToString::to_string).or_else(|| {
                        extract_addrs(0, script, params)
                            .1
                            .into_iter()
                            .next()
                            .map(|a| a.to_string())
                    })
                };

                let (kind, display_amount, address, counterparty, vsp_ticket_hash) =
                    if let Some((_, mix_amt, mix_cnt)) = coinjoin_info {
                        let my_mixed: i64 = tx
                            .my_outputs
                            .iter()
                            .filter(|o| o.amount.0 == mix_amt)
                            .map(|o| o.amount.0)
                            .sum();
                        let vol = if my_mixed > 0 { my_mixed } else { mix_amt };
                        let mix_addr = tx
                            .my_outputs
                            .iter()
                            .find(|o| o.amount.0 == mix_amt)
                            .or_else(|| tx.my_outputs.first())
                            .and_then(|o| decode_my_out_addr(o.address.as_ref(), &o.output_script))
                            .unwrap_or_default();
                        (
                            TxKind::CoinJoinMix,
                            Atoms(vol),
                            mix_addr,
                            format!("{} mixed outputs", format_with_commas(mix_cnt as u64)),
                            None,
                        )
                    } else {
                        let kind = if vsp_fee_entry.is_some() {
                            TxKind::VspFee
                        } else {
                            match tx.tx_type {
                                TransactionType::TicketPurchase => TxKind::TicketPurchase,
                                TransactionType::Vote => TxKind::TicketVote,
                                TransactionType::Revocation => TxKind::TicketRevocation,
                                TransactionType::Regular | TransactionType::Coinbase => {
                                    if total_in == 0 {
                                        TxKind::Received
                                    } else if !tx.my_outputs.is_empty()
                                        && parsed_tx.as_ref().is_some_and(|msg| {
                                            !msg.tx_out.is_empty()
                                                && msg.tx_out.iter().enumerate().all(|(idx, o)| {
                                                    o.value <= 0
                                                        || tx.my_outputs.iter().any(|mine| {
                                                            (mine.index as usize) == idx
                                                        })
                                                })
                                        })
                                    {
                                        TxKind::SelfTransfer
                                    } else if net < 0 {
                                        TxKind::Sent
                                    } else {
                                        TxKind::SelfTransfer
                                    }
                                }
                            }
                        };
                        match kind {
                            TxKind::Sent | TxKind::VspFee => {
                                if let Some(ref msg) = parsed_tx {
                                    let mut mine_cursor = 0usize;
                                    for (vout_idx, tx_out) in msg.tx_out.iter().enumerate() {
                                        while mine_cursor < tx.my_outputs.len()
                                            && (tx.my_outputs[mine_cursor].index as usize)
                                                < vout_idx
                                        {
                                            mine_cursor += 1;
                                        }
                                        if mine_cursor < tx.my_outputs.len()
                                            && (tx.my_outputs[mine_cursor].index as usize)
                                                == vout_idx
                                        {
                                            continue;
                                        }
                                        let (_, extracted) = extract_addrs(
                                            tx_out.version,
                                            &tx_out.pk_script,
                                            params,
                                        );
                                        for a in extracted {
                                            let s = a.to_string();
                                            if addr_index.is_some() {
                                                let entry =
                                                    sent_out_amounts.entry(s.clone()).or_insert(0);
                                                *entry = entry.saturating_add(tx_out.value.max(0));
                                            }
                                            push_unique(&mut seen_addrs, &mut first_addr, s);
                                        }
                                    }
                                }
                                // Self-send / same-wallet transfer fallback (skip internal change when external output exists).
                                if seen_addrs.is_empty() {
                                    for o in tx.my_outputs.iter().filter(|o| !o.internal) {
                                        if let Some(a) =
                                            decode_my_out_addr(o.address.as_ref(), &o.output_script)
                                        {
                                            push_unique(&mut seen_addrs, &mut first_addr, a);
                                        }
                                    }
                                }
                                if seen_addrs.is_empty() {
                                    for o in &tx.my_outputs {
                                        if let Some(a) =
                                            decode_my_out_addr(o.address.as_ref(), &o.output_script)
                                        {
                                            push_unique(&mut seen_addrs, &mut first_addr, a);
                                        }
                                    }
                                }
                            }
                            TxKind::TicketPurchase => {
                                if let Some(ref msg) = parsed_tx
                                    && let Some(first_out) = msg.tx_out.first()
                                {
                                    let (_, extracted) = extract_addrs(
                                        first_out.version,
                                        &first_out.pk_script,
                                        params,
                                    );
                                    for a in extracted {
                                        push_unique(
                                            &mut seen_addrs,
                                            &mut first_addr,
                                            a.to_string(),
                                        );
                                    }
                                }
                                if seen_addrs.is_empty() {
                                    for o in &tx.my_outputs {
                                        if let Some(a) =
                                            decode_my_out_addr(o.address.as_ref(), &o.output_script)
                                        {
                                            push_unique(&mut seen_addrs, &mut first_addr, a);
                                        }
                                    }
                                }
                            }
                            TxKind::Received
                            | TxKind::SelfTransfer
                            | TxKind::TicketVote
                            | TxKind::TicketRevocation
                            | TxKind::CoinJoinMix => {
                                for o in tx.my_outputs.iter().filter(|o| !o.internal) {
                                    if let Some(a) =
                                        decode_my_out_addr(o.address.as_ref(), &o.output_script)
                                    {
                                        push_unique(&mut seen_addrs, &mut first_addr, a);
                                    }
                                }
                                if seen_addrs.is_empty() {
                                    for o in &tx.my_outputs {
                                        if let Some(a) =
                                            decode_my_out_addr(o.address.as_ref(), &o.output_script)
                                        {
                                            push_unique(&mut seen_addrs, &mut first_addr, a);
                                        }
                                    }
                                }
                                if seen_addrs.is_empty()
                                    && kind == TxKind::TicketRevocation
                                    && let Some(ref msg) = parsed_tx
                                {
                                    for tx_out in &msg.tx_out {
                                        let (_, extracted) = extract_addrs(
                                            tx_out.version,
                                            &tx_out.pk_script,
                                            params,
                                        );
                                        for a in extracted {
                                            let s = a.to_string();
                                            if addr_index.is_some() {
                                                let entry =
                                                    sent_out_amounts.entry(s.clone()).or_insert(0);
                                                *entry = entry.saturating_add(tx_out.value.max(0));
                                            }
                                            push_unique(&mut seen_addrs, &mut first_addr, s);
                                        }
                                    }
                                }
                            }
                        }
                        let primary_addr = first_addr.unwrap_or_default();
                        let cp = if let Some((_, vsp_host)) = vsp_fee_entry
                            && !vsp_host.is_empty()
                        {
                            vsp_host.clone()
                        } else {
                            match seen_addrs.len() {
                                0 => block_height.map_or_else(
                                    || "Mempool".to_string(),
                                    |h| format!("Block #{}", format_with_commas(u64::from(h))),
                                ),
                                1 => primary_addr.clone(),
                                n => format!("{primary_addr} (+{} more)", n - 1),
                            }
                        };
                        let linked_ticket =
                            vsp_fee_entry.map(|(ticket_hash, _)| ticket_hash.to_string());
                        let amount_atoms = match kind {
                            // An SStx ticket purchase pays Output 0 (OP_SSTX voting rights)
                            // back to the wallet, so `total_out - total_in` equals only the
                            // tiny mining fee (`-0.00003 DCR` -> `-0.0000 DCR`). Report the
                            // actual ticket cost locked into Output 0 while keeping `fee`
                            // for the mining fee.
                            TxKind::TicketPurchase => {
                                let ticket_cost = parsed_tx
                                    .as_ref()
                                    .and_then(|msg| msg.tx_out.first().map(|o| o.value))
                                    .filter(|&v| v > 0)
                                    .or_else(|| {
                                        tx.my_outputs.first().map(|o| o.amount.0).filter(|&v| v > 0)
                                    });
                                ticket_cost.map_or(Atoms(net), |cost| Atoms(-cost))
                            }
                            // An SSGen vote pays stakebase subsidy + principal; fall back
                            // to the stakebase input value if net delta is non-positive.
                            TxKind::TicketVote => {
                                if net > 0 {
                                    Atoms(net)
                                } else {
                                    let subsidy = parsed_tx
                                        .as_ref()
                                        .and_then(|msg| {
                                            msg.tx_in.first().map(|i| i.value_in.max(0))
                                        })
                                        .unwrap_or(0);
                                    Atoms(subsidy.max(net))
                                }
                            }
                            // An SSRtx revocation spends the missed/expired ticket's OP_SSTX
                            // output (counted in `my_inputs`) and returns the ticket principal
                            // minus the revocation fee in `my_outputs`, so `total_out - total_in`
                            // is only `-revocation_fee` (`-0.0000 DCR`). Report the returned
                            // principal (`+total_out`) while keeping `fee` for the revocation fee.
                            TxKind::TicketRevocation => {
                                let returned = if total_out > 0 {
                                    Some(total_out)
                                } else {
                                    parsed_tx
                                        .as_ref()
                                        .map(|msg| {
                                            msg.tx_out
                                                .iter()
                                                .map(|o| o.value.max(0))
                                                .fold(0i64, i64::saturating_add)
                                        })
                                        .filter(|&v| v > 0)
                                };
                                returned.map_or(Atoms(net), Atoms)
                            }
                            _ => Atoms(net),
                        };
                        (kind, amount_atoms, primary_addr, cp, linked_ticket)
                    };
                let acct_idx =
                    if matches!(kind, TxKind::Sent | TxKind::TicketPurchase | TxKind::VspFee) {
                        tx.my_inputs
                            .first()
                            .map(|i| i.previous_account)
                            .or_else(|| tx.my_outputs.first().map(|o| o.account))
                            .unwrap_or(0)
                    } else {
                        tx.my_outputs
                            .first()
                            .map(|o| o.account)
                            .or_else(|| tx.my_inputs.first().map(|i| i.previous_account))
                            .unwrap_or(0)
                    };
                let account = acct_names
                    .get(&acct_idx)
                    .cloned()
                    .unwrap_or_else(|| "default".to_string());
                let txid = tx.hash.to_string();
                let short_txid = truncate_middle(&txid, 6, 4);
                let tx_timestamp = block_timestamp.unwrap_or(tx.timestamp);
                if let Some(index) = addr_index.as_deref_mut() {
                    for (ext_addr, out_atoms) in &sent_out_amounts {
                        index.entry(ext_addr.clone()).or_default().record_tx(
                            true,
                            tx_timestamp,
                            Atoms(*out_atoms),
                        );
                    }
                    let mut my_out_amounts: HashMap<String, i64> = HashMap::new();
                    for o in &tx.my_outputs {
                        let addr_opt = decode_my_out_addr(o.address.as_ref(), &o.output_script)
                            .or_else(|| {
                                parsed_tx
                                    .as_ref()
                                    .and_then(|msg| msg.tx_out.get(o.index as usize))
                                    .and_then(|out| {
                                        extract_addrs(out.version, &out.pk_script, params)
                                            .1
                                            .into_iter()
                                            .next()
                                            .map(|a| a.to_string())
                                    })
                            });
                        let out_val = if o.amount.0 > 0 {
                            o.amount.0
                        } else {
                            parsed_tx
                                .as_ref()
                                .and_then(|msg| msg.tx_out.get(o.index as usize))
                                .map_or(0, |out| out.value.max(0))
                        };
                        if let Some(a) = addr_opt {
                            let entry = my_out_amounts.entry(a).or_insert(0);
                            *entry = entry.saturating_add(out_val);
                        }
                    }
                    for (own_addr, own_atoms) in my_out_amounts {
                        index.entry(own_addr).or_default().record_tx(
                            false,
                            tx_timestamp,
                            Atoms(own_atoms),
                        );
                    }
                }
                let ticket_immature = if kind == TxKind::TicketPurchase {
                    if let Some(immature) = immature_tickets {
                        immature.contains(&tx.hash)
                    } else {
                        confirmations <= u32::from(params.ticket_maturity).saturating_add(1)
                    }
                } else {
                    false
                };
                let record = TxRecord {
                    txid,
                    short_txid,
                    kind,
                    amount: display_amount,
                    fee: Atoms(tx.fee.0),
                    timestamp: format_unix_approx(tx_timestamp),
                    timestamp_unix: tx_timestamp,
                    account,
                    confirmations,
                    block_height,
                    address,
                    counterparty,
                    ticket_immature,
                    vsp_ticket_hash,
                };
                match (kind == TxKind::VspFee, is_unmined) {
                    (true, true) => unmined_vsp.push(record),
                    (true, false) => mined_vsp.push(record),
                    (false, true) => unmined_regular.push(record),
                    (false, false) => mined_regular.push(record),
                }
            }
            Ok(!is_unmined && limit.is_some_and(|max| mined_regular.len() >= max))
        },
    );
    if limit.is_none() {
        unmined_regular.extend(unmined_vsp);
        mined_regular.extend(mined_vsp);
        mined_regular.sort_by(|a, b| {
            b.block_height
                .cmp(&a.block_height)
                .then_with(|| b.timestamp_unix.cmp(&a.timestamp_unix))
                .then_with(|| a.txid.cmp(&b.txid))
        });
        return merge_recent_transactions(unmined_regular, mined_regular, None);
    }
    let reg_merged = merge_recent_transactions(unmined_regular, mined_regular, limit);
    let vsp_merged = merge_recent_transactions(unmined_vsp, mined_vsp, limit);
    let mut combined_unmined = Vec::new();
    let mut combined_mined = Vec::new();
    for tx in reg_merged.into_iter().chain(vsp_merged) {
        if tx.confirmations == 0 {
            combined_unmined.push(tx);
        } else {
            combined_mined.push(tx);
        }
    }
    combined_mined.sort_by(|a, b| {
        b.block_height
            .cmp(&a.block_height)
            .then_with(|| b.timestamp_unix.cmp(&a.timestamp_unix))
            .then_with(|| a.txid.cmp(&b.txid))
    });
    merge_recent_transactions(combined_unmined, combined_mined, None)
}

impl Drop for PurseSession {
    fn drop(&mut self) {
        self.stop_ticket_buyer();
        self.stop_mix_workers();
        self.cached_passphrase = None;
        self.stop_sync_backend();
        if let Some(mut bridge) = self.arti_bridge.take() {
            bridge.shutdown();
        }
        for (_, client) in self.extra_vsp_clients.drain() {
            client.stop();
        }
        self.active_vsp_client = None;
        self.wallet.stop_vsp_clients();
        let _ = self.loader.unload_wallet();
    }
}

fn format_wallet_open_error(name: &str, err: &dyn std::fmt::Display) -> String {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    if lower.contains("database already open")
        || lower.contains("cannot acquire lock")
        || lower.contains("already locked")
    {
        format!(
            "Wallet \"{name}\" is already open in another Decred Koban window. Close the other instance first, then click Open."
        )
    } else {
        format!("Failed to open wallet \"{name}\": {raw}")
    }
}

/// Writes an export file into `dir` (`0o700` on Unix) using `create_new(true)`
/// (`0o600` on Unix) with collision suffixes and `sync_all()` so same-second
/// exports never clobber existing files or follow symlinks.
fn write_private_unique_export(
    dir: &Path,
    stem: &str,
    ext: &str,
    data: &[u8],
) -> Result<PathBuf, String> {
    ensure_private_dir(dir)?;
    for attempt in 0u32..64 {
        let filename = if attempt == 0 {
            format!("{stem}.{ext}")
        } else {
            format!("{stem}-{attempt}.{ext}")
        };
        let path = dir.join(filename);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(format!("Failed to write export {}: {err}", path.display()));
                }
                return Ok(path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!("Failed to create export {}: {err}", path.display()));
            }
        }
    }
    Err(format!(
        "Failed to allocate unique export filename under {}",
        dir.display()
    ))
}

/// Reads the last `max_lines` non-empty lines from `path` by seeking near the
/// end of the file (instead of reading multi-megabyte log files into memory).
fn read_tail_non_empty_lines(path: &Path, max_lines: usize) -> Vec<String> {
    if max_lines == 0 {
        return Vec::new();
    }
    let Ok(lmeta) = fs::symlink_metadata(path) else {
        return Vec::new();
    };
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Vec::new();
    }
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    if len == 0 {
        return Vec::new();
    }
    let mut window: u64 = 64 * 1024;
    let max_window: u64 = 512 * 1024;
    loop {
        let start = len.saturating_sub(window);
        if file.seek(SeekFrom::Start(start)).is_err() {
            return Vec::new();
        }
        let mut buf = Vec::new();
        if std::io::Read::by_ref(&mut file)
            .take(window.saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&buf);
        // If we started mid-file, skip the partial first line so we only return complete lines.
        let body = if start > 0 {
            text.split_once('\n').map_or("", |(_, rest)| rest)
        } else {
            text.as_ref()
        };
        let tail: Vec<String> = body
            .lines()
            .filter(|l| !l.trim().is_empty())
            .rev()
            .take(max_lines)
            .map(ToString::to_string)
            .collect();
        if tail.len() >= max_lines || start == 0 || window >= max_window {
            return tail.into_iter().rev().collect();
        }
        window = window.saturating_mul(2).min(max_window);
    }
}

fn format_next_stake_window(tip_height: i32, params: &Params) -> String {
    let window = params.stake_diff_window_size.max(1);
    let rem_blocks = window - (i64::from(tip_height.max(0)) % window);
    let secs = rem_blocks.saturating_mul(params.target_time_per_block_secs);
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let rem_fmt = format_with_commas(u64::try_from(rem_blocks.max(0)).unwrap_or(0));
    if hours > 0 {
        format!("{hours}h {mins}m ({rem_fmt} blks)")
    } else {
        format!("{mins}m ({rem_fmt} blks)")
    }
}

fn default_wallet_config() -> PurseWalletConfig {
    PurseWalletConfig {
        gap_limit: 20,
        account_gap_limit: 10,
        relay_fee: Amount(10_000),
        allow_high_fees: false,
        watch_last: 0,
        disable_coin_type_upgrades: false,
        voting_enabled: false,
        mixing_enabled: true,
        manual_tickets: false,
        vsp_max_fee: Amount(VSP_MAX_FEE_ATOMS),
        mix_split_limit: 10,
    }
}

/// Per-wallet marker written after a wallet completes the one-time full-address
/// (`watch_last: 0`) recovery rescan (or upon creating a brand-new wallet with
/// `watch_last: 0`).
const WATCH_ALL_RESCAN_MARKER_FILE: &str = "watch_all_rescan_v1.done";

fn watch_all_rescan_marker_exists(wallet_dir: &Path) -> bool {
    wallet_dir.join(WATCH_ALL_RESCAN_MARKER_FILE).is_file()
}

fn write_watch_all_rescan_marker(wallet_dir: &Path) -> Result<(), String> {
    atomic_write_private(&wallet_dir.join(WATCH_ALL_RESCAN_MARKER_FILE), b"1\n")
        .map_err(|err| format!("Failed to persist recovery rescan marker: {err}"))
}

struct AtomicBoolResetGuard<'a>(&'a AtomicBool);

impl Drop for AtomicBoolResetGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Resolves the starting block height for the one-time full-address recovery
/// rescan from `Wallet::birth_state()`, resolving any pending time/height
/// birthday against stored headers first, or falling back to `0` if none is saved.
fn resolve_recovery_rescan_start_height(wallet: &Wallet) -> Result<i32, String> {
    let (_, tip) = wallet.main_chain_tip();
    if tip <= 0 {
        return Ok(0);
    }
    let tip_u = u32::try_from(tip).unwrap_or(0);
    match wallet
        .birth_state()
        .map_err(|err| format!("Failed to read wallet birthday: {err}"))?
    {
        Some(mut bs) => {
            if bs.set_from_height {
                bs.height = bs.height.min(tip_u);
            }
            if bs.set_from_time || bs.set_from_height {
                wallet
                    .set_birth_state_and_scan(&mut bs)
                    .map_err(|err| format!("Failed to resolve wallet birthday: {err}"))?;
            }
            let h = i32::try_from(bs.height).unwrap_or(0).clamp(0, tip);
            Ok(h)
        }
        None => Ok(0),
    }
}

/// Walks stored main-chain headers backward from the tip to find the first block
/// whose timestamp precedes `target_unix` (matching `Wallet::set_birth_state_and_scan`,
/// without modifying saved `birth_state`).
fn resolve_height_for_timestamp(wallet: &Wallet, target_unix: i64) -> Result<i32, String> {
    let (tip_hash, tip_height) = wallet.main_chain_tip();
    if tip_height <= 0 {
        return Ok(0);
    }
    let mut h = wallet
        .block_header(&tip_hash)
        .map_err(|err| format!("Failed to read chain tip header: {err}"))?;
    loop {
        if h.height == 0 || i64::from(h.timestamp) < target_unix {
            return Ok(i32::try_from(h.height).unwrap_or(0));
        }
        h = wallet
            .block_header(&h.prev_block)
            .map_err(|err| format!("Failed to walk block headers for date lookup: {err}"))?;
    }
}

/// Parses a user-entered rescan start point: empty (saved wallet birthday or 0),
/// exact block height (`950000`, `950,000`, `#950000`), or UTC calendar date (`YYYY-MM-DD`).
fn parse_rescan_from_input(raw: &str, wallet: &Wallet) -> Result<(i32, String), String> {
    let trimmed = raw.trim();
    let (_, tip) = wallet.main_chain_tip();
    let tip_nonneg = tip.max(0);
    if trimmed.is_empty() {
        let has_birth = wallet.birth_state().ok().flatten().is_some();
        let h = resolve_recovery_rescan_start_height(wallet)?;
        let label = if has_birth {
            format!(
                "wallet birthday (#{})",
                format_with_commas(u64::try_from(h.max(0)).unwrap_or(0))
            )
        } else {
            "genesis (#0)".to_string()
        };
        return Ok((h, label));
    }

    // Exact block height (no birthday safety lookback subtracted on explicit manual height).
    let height_clean: String = trimmed
        .strip_prefix('#')
        .unwrap_or(trimmed)
        .chars()
        .filter(|&c| c != ',' && c != '_')
        .collect();
    if !height_clean.is_empty() && height_clean.bytes().all(|b| b.is_ascii_digit()) {
        let raw_h = height_clean
            .parse::<i32>()
            .map_err(|_| "Rescan block height is out of range".to_string())?;
        if raw_h > tip_nonneg {
            return Err(format!(
                "Block height #{} is ahead of synced chain tip #{}",
                format_with_commas(u64::try_from(raw_h).unwrap_or(0)),
                format_with_commas(u64::try_from(tip_nonneg).unwrap_or(0)),
            ));
        }
        return Ok((
            raw_h,
            format!(
                "block #{}",
                format_with_commas(u64::try_from(raw_h).unwrap_or(0))
            ),
        ));
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match parse_birthday_input(trimmed, now_unix)? {
        Some(WalletBirthday::Time(safe_ts)) => {
            let h = resolve_height_for_timestamp(wallet, safe_ts)?;
            Ok((
                h,
                format!(
                    "{trimmed} (#{})",
                    format_with_commas(u64::try_from(h.max(0)).unwrap_or(0))
                ),
            ))
        }
        Some(WalletBirthday::Height(h)) => {
            let hi = i32::try_from(h).unwrap_or(0).clamp(0, tip_nonneg);
            Ok((
                hi,
                format!(
                    "block #{}",
                    format_with_commas(u64::try_from(hi).unwrap_or(0))
                ),
            ))
        }
        None => Err(
            "Enter a block height (e.g. 950,000), a date as YYYY-MM-DD, or leave blank for wallet birthday".to_string(),
        ),
    }
}

/// Reloads active data filters (`watch_last: 0`) on `backend` and rescans all
/// main-chain blocks from `start_height` through the current tip, streaming
/// live progress into `sync_state` and bumping `snapshot_gen`.
#[allow(clippy::too_many_arguments)]
fn run_wallet_rescan_from_height(
    ctx: &Ctx,
    wallet: &Arc<Wallet>,
    backend: &Arc<dyn NetworkBackend>,
    start_height: i32,
    stage_prefix: &str,
    sync_state: &Arc<Mutex<LiveSyncState>>,
    snapshot_gen: &Arc<AtomicU64>,
    on_update: Option<&Sender<()>>,
) -> Result<i32, String> {
    let ping = || {
        if let Some(tx) = on_update {
            let _ = tx.try_send(());
        }
    };
    let (_, tip) = wallet.main_chain_tip();
    let clamped_start = start_height.clamp(0, tip.max(0));

    if let Ok(mut g) = sync_state.lock() {
        g.stage = format!(
            "{stage_prefix} #{}...",
            format_with_commas(u64::try_from(clamped_start).unwrap_or(0))
        );
    }
    ping();

    struct StageRestoreGuard<'a> {
        wallet: &'a Wallet,
        sync_state: &'a Mutex<LiveSyncState>,
        snapshot_gen: &'a AtomicU64,
        on_update: Option<&'a Sender<()>>,
    }
    impl Drop for StageRestoreGuard<'_> {
        fn drop(&mut self) {
            let (_, final_tip) = self.wallet.main_chain_tip();
            let tip_u = u32::try_from(final_tip.max(0)).unwrap_or(0);
            if let Ok(mut g) = self.sync_state.lock() {
                g.block_height = g.block_height.max(tip_u);
                if g.synced {
                    g.stage = format!("Synced · #{}", format_with_commas(u64::from(tip_u)));
                }
            }
            self.snapshot_gen.fetch_add(1, Ordering::AcqRel);
            if let Some(tx) = self.on_update {
                let _ = tx.try_send(());
            }
        }
    }
    let _restore = StageRestoreGuard {
        wallet: wallet.as_ref(),
        sync_state: sync_state.as_ref(),
        snapshot_gen: snapshot_gen.as_ref(),
        on_update,
    };

    wallet
        .load_active_data_filters(ctx, &**backend, true)
        .map_err(|err| format!("Failed to load wallet address filters before rescan: {err}"))?;

    let (prog_tx, prog_rx) = mpsc::channel::<RescanProgress>();
    let mut rescan_err: Option<String> = None;
    let mut scanned_through = clamped_start;
    thread::scope(|scope| {
        let w = Arc::clone(wallet);
        let b = Arc::clone(backend);
        let c = ctx.clone();
        scope.spawn(move || {
            w.rescan_progress_from_height(&c, &*b, clamped_start, prog_tx);
        });
        while let Ok(p) = prog_rx.recv() {
            if let Some(err) = p.err {
                rescan_err = Some(err.to_string());
                break;
            }
            scanned_through = p.scanned_through;
            if let Ok(mut g) = sync_state.lock() {
                g.stage = format!(
                    "{stage_prefix} #{}",
                    format_with_commas(u64::try_from(p.scanned_through.max(0)).unwrap_or(0))
                );
            }
            snapshot_gen.fetch_add(1, Ordering::AcqRel);
            ping();
        }
    });

    if ctx.is_done() {
        return Err("Rescan canceled".to_string());
    }
    if let Some(err) = rescan_err {
        return Err(format!("Rescan failed: {err}"));
    }
    let (_, final_tip) = wallet.main_chain_tip();
    Ok(scanned_through.max(final_tip))
}

/// Runs the one-time full-address (`watch_last: 0`) recovery rescan for an
/// existing wallet if its completion marker has not yet been written, persisting
/// the marker ONLY after the rescan succeeds completely without cancellation.
///
/// Returns `Ok(true)` if the recovery rescan executed and completed, or `Ok(false)`
/// if it was already marked complete.
fn run_watch_all_recovery_rescan_once(
    ctx: &Ctx,
    wallet_dir: &Path,
    wallet: &Arc<Wallet>,
    sync_state: &Arc<Mutex<LiveSyncState>>,
    snapshot_gen: &Arc<AtomicU64>,
    rescan_in_progress: &Arc<AtomicBool>,
    on_update: Option<&Sender<()>>,
) -> Result<bool, String> {
    if watch_all_rescan_marker_exists(wallet_dir) {
        return Ok(false);
    }
    if rescan_in_progress
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("Another rescan is already in progress".to_string());
    }
    let _guard = AtomicBoolResetGuard(rescan_in_progress);
    if watch_all_rescan_marker_exists(wallet_dir) {
        return Ok(false);
    }
    let backend = wallet
        .network_backend()
        .map_err(|_| "Network backend is not attached yet".to_string())?;
    let start_height = resolve_recovery_rescan_start_height(wallet)?;
    let log = purse_logging::global().logger("WLLT");
    log.info(&format!(
        "Starting one-time full-address recovery rescan from block #{start_height}"
    ));
    let scanned_through = run_wallet_rescan_from_height(
        ctx,
        wallet,
        &backend,
        start_height,
        "Recovery rescan",
        sync_state,
        snapshot_gen,
        on_update,
    )?;
    if ctx.is_done() {
        return Err("Recovery rescan canceled".to_string());
    }
    write_watch_all_rescan_marker(wallet_dir)?;
    log.info(&format!(
        "Completed one-time full-address recovery rescan through block #{scanned_through}"
    ));
    Ok(true)
}

fn spawn_watch_all_recovery_rescan_thread(
    ctx: Ctx,
    wallet_dir: PathBuf,
    wallet: Arc<Wallet>,
    sync_state: Arc<Mutex<LiveSyncState>>,
    snapshot_gen: Arc<AtomicU64>,
    rescan_in_progress: Arc<AtomicBool>,
    on_update: Option<Sender<()>>,
) -> Option<JoinHandle<()>> {
    thread::Builder::new()
        .name("koban-watch-rescan".to_string())
        .spawn(move || {
            while !ctx.is_done() {
                if watch_all_rescan_marker_exists(&wallet_dir) {
                    return;
                }
                let synced = sync_state.lock().map(|g| g.synced).unwrap_or(false);
                if !synced || wallet.network_backend().is_err() {
                    if sleep_cancelable(&ctx, Duration::from_millis(300)) {
                        return;
                    }
                    continue;
                }
                match run_watch_all_recovery_rescan_once(
                    &ctx,
                    &wallet_dir,
                    &wallet,
                    &sync_state,
                    &snapshot_gen,
                    &rescan_in_progress,
                    on_update.as_ref(),
                ) {
                    Ok(_) => return,
                    Err(err) => {
                        if ctx.is_done() {
                            return;
                        }
                        purse_logging::global().logger("WLLT").warn(&format!(
                            "One-time recovery rescan interrupted ({err}); retrying shortly"
                        ));
                        if sleep_cancelable(&ctx, Duration::from_secs(5)) {
                            return;
                        }
                    }
                }
            }
        })
        .ok()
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

fn mix_source_accounts(wallet: &Wallet, unmixed_acct: u32, mixed_acct: u32) -> Vec<u32> {
    let mut accounts = vec![unmixed_acct];
    if unmixed_acct != 0
        && mixed_acct != 0
        && let Ok(ar) = wallet.accounts()
        && let Some(acct0) = ar
            .accounts
            .iter()
            .find(|a| a.properties.account_number == 0)
        && !acct0.properties.account_name.eq_ignore_ascii_case(b"mixed")
        && !acct0
            .properties
            .account_name
            .eq_ignore_ascii_case(b"voting")
    {
        accounts.push(0);
    }
    accounts
}

fn count_eligible_mix_outputs_by_account(wallet: &Wallet, accounts: &[u32]) -> Vec<(u32, usize)> {
    const OP_SSTXCHANGE_BYTE: u8 = 0xbd;
    let min_mix = smallest_mix_change(wallet.relay_fee()).0;
    let held = wallet.hold_outpoints();
    let per_acct = wallet
        .store()
        .view(|rtx| {
            let mut r = rtx;
            let (_, tip) = wallet.tx_store().main_chain_tip(&mut r)?;
            let mut out = Vec::with_capacity(accounts.len());
            for &acct in accounts {
                let inputs = wallet.find_eligible_outputs(&mut r, &held, acct, 2, tip)?;
                let count = inputs
                    .iter()
                    .filter(|inp| {
                        inp.prev_out.value >= min_mix
                            && inp.prev_out.pk_script.first().copied() != Some(OP_SSTXCHANGE_BYTE)
                    })
                    .count();
                out.push((acct, count));
            }
            Ok::<Vec<(u32, usize)>, PurseAnyError>(out)
        })
        .unwrap_or_default();
    drop(held);
    per_acct
}

fn mix_idle_status_note(wallet: &Wallet, src_accts: &[u32]) -> String {
    const OP_SSTXCHANGE_BYTE: u8 = 0xbd;
    let min_mix = smallest_mix_change(wallet.relay_fee()).0;
    let balances_0 = wallet.account_balances(0).unwrap_or_default();
    let balances_2 = wallet.account_balances(2).unwrap_or_default();

    let mut spendable_0 = 0i64;
    let mut unpublished_unconfirmed = 0i64;
    let mut spendable_2 = 0i64;
    let mut locked_by_tickets = 0i64;
    let mut immature_rewards = 0i64;
    let mut total_0 = 0i64;

    for &acct in src_accts {
        if let Some(b0) = balances_0.iter().find(|b| b.account == acct) {
            spendable_0 = spendable_0.saturating_add(b0.spendable.0);
            unpublished_unconfirmed = unpublished_unconfirmed.saturating_add(b0.unconfirmed.0);
            total_0 = total_0.saturating_add(b0.total.0);
        }
        if let Some(b2) = balances_2.iter().find(|b| b.account == acct) {
            spendable_2 = spendable_2.saturating_add(b2.spendable.0);
            locked_by_tickets = locked_by_tickets.saturating_add(b2.locked_by_tickets.0);
            immature_rewards = immature_rewards
                .saturating_add(b2.immature_stake_generation.0)
                .saturating_add(b2.immature_coinbase_rewards.0);
        }
    }

    // Only regular outputs at 0 or 1 confirmations contribute to
    // `spendable_0 - spendable_2 + unpublished_unconfirmed`; funds locked in
    // tickets or immature stake/coinbase rewards are never included here.
    let awaiting_confs = spendable_0
        .saturating_sub(spendable_2)
        .max(0)
        .saturating_add(unpublished_unconfirmed.max(0));
    if awaiting_confs >= min_mix {
        return "Waiting for 2 block confirmations to mix".to_string();
    }
    if immature_rewards > 0 {
        return "Waiting for ticket rewards to mature before mixing".to_string();
    }
    if spendable_2 > 0 {
        let held = wallet.hold_outpoints();
        let (has_regular_dust, has_sstx_change) = wallet
            .store()
            .view(|rtx| {
                let mut r = rtx;
                let (_, tip) = wallet.tx_store().main_chain_tip(&mut r)?;
                let mut dust = false;
                let mut sstx_change = false;
                for &acct in src_accts {
                    for inp in wallet.find_eligible_outputs(&mut r, &held, acct, 2, tip)? {
                        if inp.prev_out.pk_script.first().copied() == Some(OP_SSTXCHANGE_BYTE) {
                            sstx_change = true;
                        } else if inp.prev_out.value > 0 && inp.prev_out.value < min_mix {
                            dust = true;
                        }
                    }
                }
                Ok::<(bool, bool), PurseAnyError>((dust, sstx_change))
            })
            .unwrap_or((false, false));
        drop(held);
        if has_regular_dust {
            let min_dcr = Atoms(min_mix).format_precise();
            return format!("Unmixed UTXOs below min CoinJoin size ({min_dcr} DCR)");
        }
        if !wallet.mix_pr_locked_outpoints().is_empty() {
            return "Coins reserved in an active StakeShuffle++ pair request".to_string();
        }
        if locked_by_tickets > 0 {
            return "Coins locked in tickets, nothing to mix".to_string();
        }
        if has_sstx_change {
            return "Ticket change outputs awaiting spend (not mixable directly)".to_string();
        }
    }
    if locked_by_tickets > 0 {
        return "Coins locked in tickets, nothing to mix".to_string();
    }
    if total_0 > 0 {
        return "Waiting for ticket change to mature".to_string();
    }
    "Watching unmixed & default accounts".to_string()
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
                    "Waiting for chain sync".to_string()
                };
            }
            ping();
            if sleep_cancelable(&ctx, Duration::from_secs(3)) {
                return;
            }
            continue;
        }

        let src_accts = mix_source_accounts(&wallet, unmixed_acct, mixed_acct);
        let per_acct_counts = count_eligible_mix_outputs_by_account(&wallet, &src_accts);
        let eligible_count: usize = per_acct_counts.iter().map(|(_, c)| *c).sum();
        if eligible_count == 0 {
            let status_note = mix_idle_status_note(&wallet, &src_accts);
            if let Ok(mut g) = mix_state.lock() {
                g.stage = MixEpochStage::Queue;
                g.status_note = status_note;
            }
            ping();
            if sleep_cancelable(&ctx, Duration::from_secs(5)) {
                return;
            }
            continue;
        }

        let mixed_before = wallet
            .account_balance(mixed_acct, 0)
            .map(|b| b.total.0)
            .unwrap_or(0);

        if let Ok(mut g) = mix_state.lock() {
            g.stage = MixEpochStage::MixRound;
            g.status_note = format!("Mixing {eligible_count} eligible UTXO(s) in current epoch");
        }
        ping();

        let active_accts: Vec<u32> = per_acct_counts
            .into_iter()
            .filter_map(|(acct, count)| (count > 0).then_some(acct))
            .collect();
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        thread::scope(|scope| {
            for acct in active_accts {
                let w = Arc::clone(&wallet);
                let c = ctx.clone();
                let err_slot = &first_err;
                let _ = thread::Builder::new()
                    .name(format!("koban-mix-acct-{acct}"))
                    .spawn_scoped(scope, move || {
                        if let Err(err) = w.mix_account(&c, acct, mixed_acct, INTERNAL_BRANCH)
                            && !c.is_done()
                            && let Ok(mut slot) = err_slot.lock()
                            && slot.is_none()
                        {
                            *slot = Some(err.to_string());
                        }
                    });
            }
        });

        if ctx.is_done() {
            return;
        }

        let mixed_after = wallet
            .account_balance(mixed_acct, 0)
            .map(|b| b.total.0)
            .unwrap_or(0);
        let err_msg = first_err.into_inner().ok().flatten();

        if mixed_after > mixed_before {
            if let Ok(mut g) = mix_state.lock() {
                g.stage = MixEpochStage::Broadcast;
                g.rounds_completed = g.rounds_completed.saturating_add(1);
                g.status_note = "Mix round broadcast".to_string();
            }
            ping();
        } else if let Some(es) = err_msg {
            let epoch_mins = (wallet.mixpool().epoch_secs() / 60).max(1);
            if let Ok(mut g) = mix_state.lock() {
                g.stage = MixEpochStage::Pairings;
                g.status_note = if es.contains("no connected peers") || es.contains("unreachable") {
                    "Waiting for mixing-capable peers...".to_string()
                } else if es.contains("mixing client is not running") {
                    "Starting StakeShuffle client...".to_string()
                } else {
                    format!("Awaiting peer pairings in next {epoch_mins}m epoch")
                };
            }
            ping();
        } else {
            let epoch_mins = (wallet.mixpool().epoch_secs() / 60).max(1);
            if let Ok(mut g) = mix_state.lock() {
                g.stage = MixEpochStage::Pairings;
                g.status_note = format!("Awaiting peer pairings in next {epoch_mins}m epoch");
            }
            ping();
        }

        if sleep_cancelable(&ctx, Duration::from_secs(10)) {
            return;
        }
    }
}

fn sleep_cancelable(ctx: &Ctx, dur: Duration) -> bool {
    if ctx.is_done() {
        return true;
    }
    if let Some(rx) = ctx.done_rx() {
        match rx.recv_timeout(dur) {
            Ok(()) | Err(crossbeam_channel::RecvTimeoutError::Disconnected) => return true,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => return ctx.is_done(),
        }
    }
    thread::sleep(dur);
    ctx.is_done()
}

fn default_rpc_port(network: NetworkKind) -> &'static str {
    match network {
        NetworkKind::Mainnet => "9109",
        NetworkKind::Testnet3 => "19109",
        NetworkKind::Simnet => "19556",
    }
}

fn spawn_spv_thread(
    ctx: Ctx,
    wallet_dir: PathBuf,
    wallet: Arc<Wallet>,
    sync_state: Arc<Mutex<LiveSyncState>>,
    snapshot_gen: Arc<AtomicU64>,
    dial: Option<DialFn>,
    on_update: Option<Sender<()>>,
) -> Option<JoinHandle<()>> {
    let logs = Arc::clone(purse_logging::global());
    let peer_log = logs.logger("PEER");
    let sync_log = logs.logger("SYNC");
    let amgr_log = logs.logger("AMGR");
    let addr_book = Arc::new(AddrBook::new(&wallet_dir, Some(amgr_log)));

    let opts = SpvLoopOptions {
        dial: dial.map(|d| (d, true)),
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
            spv_sync_loop(
                &ctx,
                wallet,
                addr_book,
                opts,
                move |syncer: Option<Arc<Syncer>>| {
                    let Some(syncer) = syncer else {
                        return;
                    };
                    syncer.set_mixing_hook(Some(Arc::clone(&mixing_hook)));
                    syncer.set_notifications(Some(build_spv_notifications(
                        Arc::clone(&sync_state),
                        Arc::clone(&snapshot_gen),
                        on_update.clone(),
                    )));
                },
            );
        })
        .ok()
}

fn spawn_rpc_sync_thread<F>(
    ctx: Ctx,
    wallet: Arc<Wallet>,
    sync_state: Arc<Mutex<LiveSyncState>>,
    snapshot_gen: Arc<AtomicU64>,
    on_update: Option<Sender<()>>,
    make_opts: F,
) -> Option<JoinHandle<()>>
where
    F: FnMut() -> RpcOptions + Send + 'static,
{
    thread::Builder::new()
        .name("koban-rpc-sync".to_string())
        .spawn(move || {
            let mixing_hook: Arc<dyn RpcMixingHook> =
                Arc::new(WalletMixingHook::new(Arc::clone(&wallet)));
            rpc_sync_loop(
                &ctx,
                wallet,
                make_opts,
                move |syncer: &Arc<RpcSyncer>| {
                    syncer.set_mixing_hook(Some(Arc::clone(&mixing_hook)));
                    syncer.set_callbacks(Some(build_rpc_callbacks(
                        Arc::clone(&sync_state),
                        Arc::clone(&snapshot_gen),
                        on_update.clone(),
                    )));
                },
                DEFAULT_RPC_RECONNECT_DELAY,
                None,
            );
        })
        .ok()
}

fn build_rpc_callbacks(
    state: Arc<Mutex<LiveSyncState>>,
    snapshot_gen: Arc<AtomicU64>,
    notify: Option<Sender<()>>,
) -> RpcCallbacks {
    let ping = move || {
        if let Some(ref tx) = notify {
            let _ = tx.try_send(());
        }
    };

    let s_synced = Arc::clone(&state);
    let g_synced = snapshot_gen;
    let p_synced = ping.clone();
    let synced = Arc::new(move |is_synced: bool| {
        if let Ok(mut g) = s_synced.lock() {
            g.synced = is_synced;
            g.stage = if is_synced {
                "RPC Synced".to_string()
            } else {
                "RPC Syncing...".to_string()
            };
        }
        g_synced.fetch_add(1, Ordering::AcqRel);
        p_synced();
    });

    let s_hdr = Arc::clone(&state);
    let p_hdr = ping.clone();
    let fetch_headers_progress = Arc::new(move |added: i32, _time: i64| {
        if let Ok(mut g) = s_hdr.lock() {
            let added_u = u64::try_from(added.max(0)).unwrap_or(0);
            g.stage = format!("RPC Headers (+{})", format_with_commas(added_u));
        }
        p_hdr();
    });

    let s_cf = Arc::clone(&state);
    let p_cf = ping.clone();
    let fetch_missing_cfilters_progress = Arc::new(move |_start: i32, end: i32| {
        if let Ok(mut g) = s_cf.lock() {
            let h = u32::try_from(end.max(0)).unwrap_or(0);
            g.block_height = h;
            g.stage = format!("RPC Filters #{}", format_with_commas(u64::from(h)));
        }
        p_cf();
    });

    let s_rescan = Arc::clone(&state);
    let p_rescan = ping;
    let rescan_progress = Arc::new(move |height: i32| {
        if let Ok(mut g) = s_rescan.lock() {
            let h = u32::try_from(height.max(0)).unwrap_or(0);
            g.block_height = h;
            g.stage = format!("RPC Rescan #{}", format_with_commas(u64::from(h)));
        }
        p_rescan();
    });

    RpcCallbacks {
        synced: Some(synced),
        fetch_headers_progress: Some(fetch_headers_progress),
        fetch_missing_cfilters_progress: Some(fetch_missing_cfilters_progress),
        rescan_progress: Some(rescan_progress),
        ..RpcCallbacks::default()
    }
}

fn build_spv_notifications(
    state: Arc<Mutex<LiveSyncState>>,
    snapshot_gen: Arc<AtomicU64>,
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
            let h = u32::try_from(height.max(0)).unwrap_or(0);
            g.block_height = h;
            g.stage = format!("Headers #{}", format_with_commas(u64::from(h)));
        }
        p_hdr();
    });

    let s_cf = Arc::clone(&state);
    let p_cf = ping.clone();
    let fetch_missing_cfilters_progress = Arc::new(move |_start: i32, end: i32| {
        if let Ok(mut g) = s_cf.lock() {
            let h = u32::try_from(end.max(0)).unwrap_or(0);
            g.stage = format!("Filters #{}", format_with_commas(u64::from(h)));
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
            let h = u32::try_from(height.max(0)).unwrap_or(0);
            g.block_height = h;
            g.stage = format!("Rescan #{}", format_with_commas(u64::from(h)));
        }
        p_rescan();
    });

    let s_tip = Arc::clone(&state);
    let g_tip = Arc::clone(&snapshot_gen);
    let p_tip = ping.clone();
    let tip_changed = Arc::new(
        move |hdr: &dcroxide_wire::BlockHeader, _reorg: i32, _txs: &[dcroxide_wire::MsgTx]| {
            if let Ok(mut g) = s_tip.lock() {
                g.block_height = hdr.height;
                if g.synced {
                    g.stage = format!("Synced · #{}", format_with_commas(u64::from(hdr.height)));
                }
            }
            g_tip.fetch_add(1, Ordering::AcqRel);
            p_tip();
        },
    );

    let g_mempool = snapshot_gen;
    let p_mempool = ping;
    let mempool_txs = Arc::new(move |_txs: &[dcroxide_wire::MsgTx]| {
        g_mempool.fetch_add(1, Ordering::AcqRel);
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
    let total = s.chars().count();
    if total <= head.saturating_add(tail).saturating_add(3) {
        return s.to_string();
    }
    let prefix: String = s.chars().take(head).collect();
    let suffix: String = s.chars().skip(total.saturating_sub(tail)).collect();
    format!("{prefix}...{suffix}")
}

/// Computes Decred's relay fee for a serialized transaction size (`dcrwallet` `FeeForSerializeSize`).
fn fee_for_serialize_size(relay_fee_per_kb: Amount, tx_serialize_size: i64) -> i64 {
    let mut fee = relay_fee_per_kb
        .0
        .saturating_mul(tx_serialize_size)
        .checked_div(1000)
        .unwrap_or(0);
    if fee == 0 && relay_fee_per_kb.0 > 0 {
        fee = relay_fee_per_kb.0;
    }
    fee
}

/// Matches Decred's `IsDustAmount` policy check for standard spendable outputs.
fn is_dust_p2pkh_like(amount: i64, script_len: usize, relay_fee_per_kb: Amount) -> bool {
    if amount <= 0 {
        return true;
    }
    let total_size = 10i64
        .saturating_add(var_int_serialize_size(script_len as u64) as i64)
        .saturating_add(script_len as i64)
        .saturating_add(165);
    let divisor = total_size.saturating_mul(3);
    if divisor <= 0 {
        return true;
    }
    amount.saturating_mul(1000) / divisor < relay_fee_per_kb.0
}

/// Formats a UNIX timestamp (seconds) into a concise human-readable relative
/// age label (e.g. `"Just now"`, `"4m ago"`, `"2h ago"`, `"8d ago"`).
#[must_use]
pub fn format_relative_timestamp(unix_secs: i64) -> String {
    format_unix_approx(unix_secs)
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
        format!("{}d ago", format_with_commas((delta / 86_400) as u64))
    }
}

fn is_loopback_rpc_addr(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.contains(['@', '/', '\\', '?', '#']) {
        return false;
    }
    let host = if let Some(after_open) = trimmed.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once(']') else {
            return false;
        };
        if !tail.is_empty() {
            let Some(port_str) = tail.strip_prefix(':') else {
                return false;
            };
            if port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none() {
                return false;
            }
        }
        h
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            // Bare IPv6 address without brackets (e.g. "::1").
            trimmed
        } else {
            if port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none() {
                return false;
            }
            h
        }
    } else {
        trimmed
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn resolve_external_rpc_tls(rpc_addr: &str, cert_path: &str) -> Result<(Vec<u8>, bool), String> {
    let trimmed = cert_path.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), is_loopback_rpc_addr(rpc_addr)));
    }
    let ca = fs::read(trimmed)
        .map_err(|err| format!("Failed to read External RPC certificate ({trimmed}): {err}"))?;
    if ca.is_empty() {
        return Err(format!("External RPC certificate file is empty: {trimmed}"));
    }
    Ok((ca, false))
}

fn is_unsafe_display_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{061C}'
        )
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];
        let auth_end = rest
            .find(['/', ' ', '\t', '\r', '\n', ')', ']', '"', '\''])
            .unwrap_or(rest.len());
        let auth = &rest[..auth_end];
        if let Some(at_pos) = auth.rfind('@') {
            out.push_str("[redacted]@");
            out.push_str(&auth[at_pos + 1..]);
        } else {
            out.push_str(auth);
        }
        rest = &rest[auth_end..];
    }
    out.push_str(rest);
    out
}

fn sanitize_wallet_error(raw: &str) -> String {
    const MAX_SANITIZED_CHARS: usize = 512;
    let single_line: String = raw
        .replace(":\n\t", ": ")
        .replace("\n\t", ": ")
        .replace(['\r', '\n'], " ");
    let cleaned: String = single_line
        .chars()
        .filter(|&c| !is_unsafe_display_char(c))
        .collect();
    let redacted = redact_url_credentials(&cleaned);
    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut s = collapsed.as_str();
    for prefix in [
        "wallet.NewUnsignedTransaction: ",
        "wallet.SendOutputs: ",
        "wallet.PublishTransaction: ",
        "txauthor.NewUnsignedTransaction: ",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
        }
    }
    for suffix in [
        ": txauthor.NewUnsignedTransaction",
        " txauthor.NewUnsignedTransaction",
    ] {
        if let Some(rest) = s.strip_suffix(suffix) {
            s = rest;
        }
    }
    let trimmed = s.trim();
    if let Some((byte_idx, _)) = trimmed.char_indices().nth(MAX_SANITIZED_CHARS) {
        format!("{}...", trimmed[..byte_idx].trim_end())
    } else {
        trimmed.to_string()
    }
}

fn find_unmixed_account(ar: &AccountsResult) -> Option<u32> {
    ar.accounts
        .iter()
        .find(|a| a.properties.account_name.eq_ignore_ascii_case(b"unmixed"))
        .map(|a| a.properties.account_number)
}

fn extract_p2pkh_or_stake_p2pkh_hash(script: &[u8]) -> Option<&[u8]> {
    if let Some(pkh) = extract_pub_key_hash_v0(script) {
        return Some(pkh);
    }
    // Mature stake-tagged P2PKH outputs (OP_SSGEN=0xbb, OP_SSRTX=0xbc, OP_SSTXCHANGE=0xbd).
    if script.len() == 26 && matches!(script[0], 0xbb..=0xbd) {
        return extract_pub_key_hash_v0(&script[1..]);
    }
    None
}

fn extract_address_hash160(addr: &Address) -> Result<([u8; 20], bool), String> {
    let (_ver, script) = addr.payment_script();
    if let Some(pkh) = extract_pub_key_hash_v0(&script)
        && let Ok(arr) = <[u8; 20]>::try_from(pkh)
    {
        return Ok((arr, false));
    }
    // Standard v0 P2SH: OP_HASH160 (0xa9) PUSH20 (0x14) <20B> OP_EQUAL (0x87)
    if script.len() == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
        let arr: [u8; 20] = script[2..22]
            .try_into()
            .map_err(|_| "Invalid P2SH hash length".to_string())?;
        return Ok((arr, true));
    }
    Err(format!(
        "Address {addr} is not a standard Decred P2PKH or P2SH address"
    ))
}

fn verify_hardware_signed_tx(
    unsigned_tx: &MsgTx,
    req: &HardwareSignTxRequest,
    signed: &HardwareSignedTx,
) -> Result<(), String> {
    if signed.script_sigs.len() != req.inputs.len()
        || signed.pubkeys.len() != req.inputs.len()
        || signed.signatures.len() != req.inputs.len()
        || unsigned_tx.tx_in.len() != req.inputs.len()
    {
        return Err("Hardware signer returned mismatched input signature count".to_string());
    }
    let mut candidate_tx = unsigned_tx.clone();
    for (i, inp) in req.inputs.iter().enumerate() {
        if inp.prev_script_version != 0 {
            return Err(format!(
                "Hardware signing verification rejected unsupported script version {} on input #{i}",
                inp.prev_script_version
            ));
        }
        let expected_pkh =
            extract_p2pkh_or_stake_p2pkh_hash(&inp.prev_script_pk).ok_or_else(|| {
                format!("Hardware signing verification rejected non-P2PKH script on input #{i}")
            })?;
        let pk = &signed.pubkeys[i];
        let sig = &signed.signatures[i];
        let script_sig = &signed.script_sigs[i];
        let pk_arr: &[u8; 33] = pk.as_slice().try_into().map_err(|_| {
            format!("Hardware signer returned a non-33-byte compressed public key for input #{i}")
        })?;
        if hash160(pk_arr) != expected_pkh {
            return Err(format!(
                "Hardware signer returned a public key that does not match input #{i}'s expected P2PKH script"
            ));
        }
        let expected_script_sig = try_build_p2pkh_script_sig(sig, pk_arr).map_err(|err| {
            format!("Hardware signer returned invalid signature for input #{i}: {err}")
        })?;
        if *script_sig != expected_script_sig {
            return Err(format!(
                "Hardware signer scriptSig for input #{i} is not a canonical P2PKH signature push"
            ));
        }
        candidate_tx.tx_in[i].signature_script = script_sig.clone();
    }

    let flags = ScriptFlags::VERIFY_CLEAN_STACK
        | ScriptFlags::VERIFY_SIG_PUSH_ONLY
        | ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS
        | ScriptFlags::VERIFY_CHECK_LOCK_TIME_VERIFY
        | ScriptFlags::VERIFY_CHECK_SEQUENCE_VERIFY
        | ScriptFlags::VERIFY_SHA256
        | ScriptFlags::VERIFY_TREASURY;
    for (i, inp) in req.inputs.iter().enumerate() {
        let mut engine = ScriptEngine::new(&inp.prev_script_pk, &candidate_tx, i, flags, 0)
            .map_err(|err| format!("Failed to initialize script verifier for input #{i}: {err}"))?;
        engine.execute().map_err(|err| {
            format!("Hardware signer produced an invalid ECDSA signature for input #{i}: {err}")
        })?;
    }
    Ok(())
}

fn is_reserved_privacy_account_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("mixed")
        || name.eq_ignore_ascii_case("unmixed")
        || name.eq_ignore_ascii_case("voting")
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
        assert!(
            session
                .validate_address(&addr1)
                .unwrap()
                .contains("belongs to this wallet")
        );

        // Real Base64 message sign & verify roundtrip (valid + tampered)
        let sig = session.sign_message(&addr1, "Decred Koban M2").unwrap();
        assert!(
            session
                .verify_message(&addr1, "Decred Koban M2", &sig)
                .unwrap()
        );
        assert!(
            !session
                .verify_message(&addr1, "Tampered message", &sig)
                .unwrap()
        );

        // Real BIP0044 account creation, xpub export, and rename
        let xpub0 = session.account_xpub(0).unwrap();
        assert!(!xpub0.is_empty());
        session.create_account("Savings").unwrap();
        session.rename_account(1, "Vault").unwrap();
        assert!(
            session
                .snapshot()
                .accounts
                .iter()
                .any(|a| a.name == "Vault")
        );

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

        // Auto-Staking preference, Liquid Reserve, and TicketBuyer lifecycle
        let reserve_msg = session.set_liquid_reserve("250.00").unwrap();
        assert!(reserve_msg.contains("250.00 DCR"));
        let stake_msg = session.toggle_auto_staking().unwrap();
        assert!(stake_msg.contains("Auto-Staking active"));
        assert!(session.snapshot().staking.auto_staking_enabled);
        session.lock();
        assert!(!session.snapshot().staking.auto_staking_enabled);
        session.unlock("new-strong-pass-456").unwrap();
        assert!(session.snapshot().staking.auto_staking_enabled);

        // Consensus agenda voting persistence across wallet reopen
        let agendas_before = session.snapshot().agendas;
        if !agendas_before.is_empty() {
            let agenda_msg = session.set_agenda_vote(0, VoteChoice::Yes).unwrap();
            assert!(agenda_msg.contains("Yes"));
            assert_eq!(session.snapshot().agendas[0].choice, VoteChoice::Yes);
        }

        let backup_msg = session.run_verified_backup().unwrap();
        assert!(backup_msg.contains("BLAKE-256"));
        let backup_dir = session.entry().dir_path.join("backups");
        let backup_files: Vec<_> = fs::read_dir(&backup_dir)
            .expect("backups dir must exist")
            .filter_map(Result::ok)
            .filter(|e| e.path().is_file())
            .collect();
        assert!(
            !backup_files.is_empty(),
            "run_verified_backup must write a verified backup file to disk"
        );

        let entry = session.entry().clone();
        drop(session);

        // Reopen existing wallet.redb from registry (auto_mix & auto_stake persisted)
        let listed = registry.list_wallets();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "Test Simnet");
        assert!(listed[0].auto_mix);
        assert!(listed[0].auto_stake);
        assert_eq!(
            listed[0].liquid_reserve_atoms,
            Atoms::from_dcr_cents(250, 0).0
        );

        let reopened = PurseSession::open_existing(entry, false, None).unwrap();
        let reopened_snap = reopened.snapshot();
        assert!(!reopened_snap.accounts.is_empty());
        if !reopened_snap.agendas.is_empty() {
            assert_eq!(reopened_snap.agendas[0].choice, VoteChoice::Yes);
        }
        drop(reopened);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_rpc_rejects_missing_cert_and_refuses_remote_insecure_tls() {
        let dir = std::env::temp_dir().join(format!("koban-rv012-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "RPC TLS Test",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"pass1234",
            false,
            None,
        )
        .unwrap();

        let missing = dir.join("nonexistent-rpc.cert");
        let missing_str = missing.to_string_lossy().into_owned();
        assert!(
            session
                .set_external_rpc("203.0.113.10:9109", "u", "p", &missing_str)
                .is_err(),
            "missing rpc.cert path must fail closed instead of falling back to insecure TLS"
        );

        let empty_cert = dir.join("empty-rpc.cert");
        fs::write(&empty_cert, b"").unwrap();
        assert!(
            resolve_external_rpc_tls("203.0.113.10:9109", &empty_cert.to_string_lossy()).is_err(),
            "empty rpc.cert must fail closed"
        );

        let (remote_ca, remote_insecure) =
            resolve_external_rpc_tls("203.0.113.10:9109", "").unwrap();
        assert!(remote_ca.is_empty());
        assert!(
            !remote_insecure,
            "remote external RPC with empty cert path must not enable insecure TLS"
        );

        let (_, lo_v4_insecure) = resolve_external_rpc_tls("127.0.0.1:9109", "").unwrap();
        assert!(lo_v4_insecure);
        let (_, lo_v6_insecure) = resolve_external_rpc_tls("[::1]:9109", "").unwrap();
        assert!(lo_v6_insecure);
        let (_, lo_name_insecure) = resolve_external_rpc_tls("localhost:9109", "").unwrap();
        assert!(lo_name_insecure);

        let valid_cert = dir.join("valid-rpc.cert");
        fs::write(
            &valid_cert,
            b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let (ca, insecure) =
            resolve_external_rpc_tls("203.0.113.10:9109", &valid_cert.to_string_lossy()).unwrap();
        assert!(!ca.is_empty());
        assert!(!insecure);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recent_transactions_returns_newest_100_not_oldest_100() {
        use dcroxide_wire::{BlockHeader, OutPoint, TxIn};
        use purse_store::HeaderBytes;
        use purse_udb::txstore::TxRecord as UdbTxRecord;

        let dir = std::env::temp_dir().join(format!("koban-rv013-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let session = PurseSession::create_new(
            &registry,
            "Recent Tx Order Test",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"pass1234",
            false,
            None,
        )
        .unwrap();

        let (mut prev_hash, _) = session.wallet.main_chain_tip();
        let mut newest_txid = String::new();
        session
            .wallet
            .store()
            .update(|wtx| {
                for height in 1..=105u32 {
                    let mut hdr = BlockHeader {
                        version: 1,
                        prev_block: prev_hash,
                        merkle_root: Hash::from([0u8; 32]),
                        stake_root: Hash::from([0u8; 32]),
                        vote_bits: 1,
                        final_state: [0u8; 6],
                        voters: 0,
                        fresh_stake: 0,
                        revocations: 0,
                        pool_size: 0,
                        bits: 0x207f_ffff,
                        sbits: 0,
                        height,
                        size: 180,
                        timestamp: 1_700_000_000 + height * 60,
                        nonce: height,
                        extra_data: [0u8; 32],
                        stake_version: 0,
                    };
                    hdr.nonce = height;
                    let bh = hdr.block_hash();
                    let raw = HeaderBytes(hdr.serialize());
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(wtx, &raw, &Hash32(bh.0), Some(&[]))
                        .unwrap();

                    let msg = MsgTx {
                        ser_type: dcroxide_wire::TxSerializeType::Full,
                        version: 1,
                        tx_in: vec![TxIn {
                            value_in: 1_000_000,
                            block_height: height,
                            block_index: 0,
                            previous_out_point: OutPoint {
                                hash: Hash::from([height as u8; 32]),
                                index: height,
                                tree: 0,
                            },
                            sequence: u32::MAX,
                            signature_script: Vec::new(),
                        }],
                        tx_out: vec![TxOut {
                            value: 900_000,
                            version: 0,
                            pk_script: vec![0x51],
                        }],
                        lock_time: height,
                        expiry: 0,
                    };
                    let rec = UdbTxRecord::from_msg_tx(msg, 1_700_000_000 + i64::from(height) * 60)
                        .unwrap();
                    if height == 105 {
                        newest_txid = Hash::from(rec.hash().0).to_string();
                    }
                    session
                        .wallet
                        .tx_store()
                        .insert_mined_tx(wtx, &rec, &Hash32(bh.0))
                        .unwrap();
                    prev_hash = bh;
                }
                Ok::<(), purse_store::Error>(())
            })
            .unwrap();

        let txs = session.snapshot().transactions;
        assert_eq!(txs.len(), 100);
        assert_eq!(
            txs[0].txid, newest_txid,
            "newest transaction (block 105) must appear first instead of stopping at oldest 100"
        );
        assert_eq!(txs[0].block_height, Some(105));
        assert_eq!(txs[0].timestamp_unix, 1_700_000_000 + 105 * 60);
        assert_eq!(txs[99].block_height, Some(6));

        let csv_path = session.export_history_csv().unwrap();
        let csv = fs::read_to_string(&csv_path).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines.len(),
            106,
            "CSV export must include header plus all 105 transactions (not capped at UI 100)"
        );
        assert_eq!(
            lines[0],
            "timestamp,txid,type,account,amount_dcr,fee_dcr,confirmations,block_height,counterparty"
        );
        assert!(
            lines[1].starts_with(&format!("2023-11-14T23:58:20Z,{newest_txid},")),
            "newest exported CSV row must carry real ISO-8601 UTC block timestamp, got: {}",
            lines[1]
        );
        assert!(
            lines[105].starts_with("2023-11-14T22:14:20Z,"),
            "oldest exported CSV row (block 1) must be present with real ISO-8601 UTC timestamp, got: {}",
            lines[105]
        );
        assert!(
            !csv.contains(" ago,"),
            "CSV export must never emit relative 'ago' timestamps"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn change_private_passphrase_refreshes_cached_passphrase_and_ticket_buyer() {
        let dir = std::env::temp_dir().join(format!("koban-rv015-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Pass Cache Test",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"old-pass-123",
            false,
            None,
        )
        .unwrap();

        session.unlock("old-pass-123").unwrap();
        session.toggle_auto_staking().unwrap();
        let old_tb_tid = session
            .tb_thread
            .as_ref()
            .expect("ticket buyer thread handle")
            .thread()
            .id();
        assert_eq!(
            session.cached_passphrase.as_deref().map(Vec::as_slice),
            Some(b"old-pass-123".as_slice())
        );

        session
            .change_private_passphrase("old-pass-123", "new-pass-456")
            .unwrap();
        assert_eq!(
            session.cached_passphrase.as_deref().map(Vec::as_slice),
            Some(b"new-pass-456".as_slice()),
            "cached_passphrase must update to the new passphrase after change_private_passphrase"
        );
        let new_tb_tid = session
            .tb_thread
            .as_ref()
            .expect("restarted ticket buyer thread handle")
            .thread()
            .id();
        assert_ne!(
            old_tb_tid, new_tb_tid,
            "previous ticket buyer worker must stop and restart with the new passphrase"
        );
        assert!(
            session.tb_cancel.is_some(),
            "active ticket buyer must be restarted with the new passphrase"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bip39_restore_matches_paper_dcr_pw_and_hardware_slip0044_address() {
        let dir = std::env::temp_dir().join(format!("koban-bip39-oracle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let session = PurseSession::restore_from_seed_with_options(
            &registry,
            "BIP39 Oracle",
            NetworkKind::Mainnet,
            mnemonic,
            "TREZOR",
            Some(WalletBirthday::Time(1_700_000_000)),
            b"local-pass-1234",
            false,
            None,
        )
        .expect("restore BIP-39 wallet with passphrase");

        assert_eq!(
            session.snapshot().receive_address,
            "Dsn1KktBp4eWd7JSPt1HYkLdPbgtEvqZLsj",
            "first SLIP-0044 Mainnet receive address must match Trezor / Ledger / paper.dcr.pw"
        );
        let birth = session.wallet.birth_state().unwrap().expect("birth state");
        assert!(birth.set_from_time);
        assert_eq!(birth.time, 1_700_000_000);

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    fn setup_consolidation_test_wallet(
        tag: &str,
    ) -> (
        PathBuf,
        PurseSession,
        Arc<purse_wallet::ScriptedBackend>,
        u32,
        u32,
    ) {
        let dir =
            std::env::temp_dir().join(format!("koban-consolidate-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Consolidate Privacy Test",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"pass1234",
            false,
            None,
        )
        .unwrap();
        session.unlock("pass1234").unwrap();
        let backend = Arc::new(purse_wallet::ScriptedBackend::new());
        session.wallet.set_network_backend(Some(backend.clone()));
        let ctx = Ctx::background();
        let mixed_acct = session.wallet.next_account(&ctx, b"mixed").unwrap();
        let unmixed_acct = session.wallet.next_account(&ctx, b"unmixed").unwrap();
        (dir, session, backend, mixed_acct, unmixed_acct)
    }

    fn mine_test_credits(
        session: &PurseSession,
        outputs: &[(u32, u32, i64)],
    ) -> Vec<dcroxide_wire::OutPoint> {
        use dcroxide_wire::{BlockHeader, OutPoint};
        use purse_store::HeaderBytes;
        use purse_udb::txstore::{BlockMeta, TxRecord as UdbTxRecord};

        let (prev_hash, prev_height) = session.wallet.main_chain_tip();
        let height = u32::try_from(prev_height.max(0)).unwrap_or(0) + 1;
        let mut tx_out = Vec::with_capacity(outputs.len());
        let mut touched_accounts = std::collections::BTreeSet::new();
        for &(acct, addr_idx, value) in outputs {
            touched_accounts.insert(acct);
            let (version, pk_script) = session
                .wallet
                .address_at_idx(acct, 0, addr_idx)
                .expect("derive test address")
                .payment_script();
            tx_out.push(TxOut {
                value,
                version,
                pk_script,
            });
        }
        let msg = MsgTx {
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::from([height as u8; 32]),
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 0,
                block_height: 0,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out,
            ..MsgTx::default()
        };
        let tx_hash = msg.tx_hash();
        let rec = UdbTxRecord::from_msg_tx(msg, 1_700_000_000 + i64::from(height) * 60).unwrap();
        let hdr = BlockHeader {
            version: 1,
            prev_block: prev_hash,
            merkle_root: Hash::from([0u8; 32]),
            stake_root: Hash::from([0u8; 32]),
            vote_bits: 1,
            final_state: [0u8; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits: 0x207f_ffff,
            sbits: 0,
            height,
            size: 180,
            timestamp: 1_700_000_000 + height * 60,
            nonce: height,
            extra_data: [0u8; 32],
            stake_version: 0,
        };
        let bh = Hash32(hdr.block_hash().0);
        let raw = HeaderBytes(hdr.serialize());
        let meta = BlockMeta::from_header(&bh, &raw);

        session
            .wallet
            .store()
            .update(|wtx| {
                for acct in touched_accounts {
                    session
                        .wallet
                        .manager()
                        .sync_account_to_addr_index(wtx, acct, 4, 0)
                        .unwrap();
                }
                let ts = session.wallet.tx_store();
                ts.extend_main_chain(wtx, &raw, &bh, Some(&[])).unwrap();
                ts.insert_mined_tx(wtx, &rec, &bh).unwrap();
                for (idx, &(acct, _, _)) in outputs.iter().enumerate() {
                    ts.add_credit(wtx, &rec, Some(&meta), idx as u32, false, acct)
                        .unwrap();
                }
                Ok::<(), purse_store::Error>(())
            })
            .unwrap();

        (0..outputs.len())
            .map(|idx| OutPoint {
                hash: tx_hash,
                index: idx as u32,
                tree: 0,
            })
            .collect()
    }

    #[test]
    fn consolidate_never_touches_mixed_account_in_any_mode() {
        let (dir, session, backend, mixed_acct, _unmixed_acct) =
            setup_consolidation_test_wallet("mixed-guard");
        // Mine 3 UTXOs exclusively into "mixed" (including same-address dust and normal amounts).
        let _mixed_ops = mine_test_credits(
            &session,
            &[
                (mixed_acct, 0, 100_000),
                (mixed_acct, 0, 120_000),
                (mixed_acct, 1, 50_000_000),
            ],
        );

        assert!(session.consolidate_utxos(50).is_err());
        assert!(
            session
                .consolidate_utxos_with_mode(UtxoConsolidationMode::SameAddress, 50)
                .is_err()
        );
        assert!(
            session
                .consolidate_utxos_with_mode(UtxoConsolidationMode::UnmixableDust, 50)
                .is_err()
        );
        let full_err = session
            .consolidate_utxos_with_mode(UtxoConsolidationMode::FullNonMixed, 50)
            .unwrap_err();
        assert!(
            full_err.contains("Mixed outputs are protected"),
            "unexpected error: {full_err}"
        );
        assert!(
            backend.published().is_empty(),
            "no transaction may ever be published spending mixed outputs"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_address_consolidation_merges_only_reused_address_utxos() {
        let (dir, session, backend, mixed_acct, unmixed_acct) =
            setup_consolidation_test_wallet("same-addr");
        let ops = mine_test_credits(
            &session,
            &[
                (unmixed_acct, 0, 50_000_000),
                (unmixed_acct, 0, 40_000_000),
                (unmixed_acct, 1, 80_000_000),
                (mixed_acct, 0, 67_108_864),
                (mixed_acct, 0, 67_108_864),
            ],
        );

        let msg = session
            .consolidate_utxos_with_mode(UtxoConsolidationMode::SameAddress, 50)
            .expect("same-address consolidation should succeed");
        assert!(msg.contains("Consolidated 2 same-address UTXOs"));
        assert!(msg.contains("in unmixed"));

        let published = backend.published();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].len(), 1);
        let spent: std::collections::HashSet<_> = published[0][0]
            .tx_in
            .iter()
            .map(|i| outpoint_key(&i.previous_out_point))
            .collect();
        let expected: std::collections::HashSet<_> = [outpoint_key(&ops[0]), outpoint_key(&ops[1])]
            .into_iter()
            .collect();
        assert_eq!(
            spent, expected,
            "SameAddress mode must spend only the 2 UTXOs sharing unmixed addr 0"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unmixable_dust_consolidation_sweeps_only_below_stakeshuffle_threshold() {
        let (dir, session, backend, mixed_acct, unmixed_acct) =
            setup_consolidation_test_wallet("unmixable-dust");
        let ops = mine_test_credits(
            &session,
            &[
                (unmixed_acct, 0, 100_000),
                (unmixed_acct, 1, 120_000),
                (unmixed_acct, 2, 50_000_000),
                (mixed_acct, 0, 100_000),
                (mixed_acct, 1, 120_000),
            ],
        );

        let msg = session
            .consolidate_utxos_with_mode(UtxoConsolidationMode::UnmixableDust, 50)
            .expect("unmixable dust consolidation should succeed");
        assert!(msg.contains("Rescued 2 unmixable dust UTXOs"));
        assert!(msg.contains("in unmixed"));

        let published = backend.published();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].len(), 1);
        let spent: std::collections::HashSet<_> = published[0][0]
            .tx_in
            .iter()
            .map(|i| outpoint_key(&i.previous_out_point))
            .collect();
        let expected: std::collections::HashSet<_> = [outpoint_key(&ops[0]), outpoint_key(&ops[1])]
            .into_iter()
            .collect();
        assert_eq!(
            spent, expected,
            "UnmixableDust mode must spend only sub-threshold unmixed dust, never mixable or mixed outputs"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_non_mixed_consolidation_consolidates_unmixed_while_excluding_mixed() {
        let (dir, session, backend, mixed_acct, unmixed_acct) =
            setup_consolidation_test_wallet("full-non-mixed");
        let ops = mine_test_credits(
            &session,
            &[
                (unmixed_acct, 0, 50_000_000),
                (unmixed_acct, 1, 60_000_000),
                (mixed_acct, 0, 67_108_864),
                (mixed_acct, 1, 67_108_864),
                (mixed_acct, 2, 67_108_864),
            ],
        );

        let msg = session
            .consolidate_utxos_with_mode(UtxoConsolidationMode::FullNonMixed, 50)
            .expect("full non-mixed consolidation should succeed");
        assert!(msg.contains("Consolidated non-mixed UTXOs in unmixed"));

        let published = backend.published();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].len(), 1);
        let spent: std::collections::HashSet<_> = published[0][0]
            .tx_in
            .iter()
            .map(|i| outpoint_key(&i.previous_out_point))
            .collect();
        let expected: std::collections::HashSet<_> = [outpoint_key(&ops[0]), outpoint_key(&ops[1])]
            .into_iter()
            .collect();
        assert_eq!(
            spent, expected,
            "FullNonMixed mode must sweep unmixed outputs only while leaving mixed outputs untouched"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_spend_account_and_mix_sources_include_funded_default_account() {
        let (dir, mut session, backend, mixed_acct, unmixed_acct) =
            setup_consolidation_test_wallet("default-fallback");
        // Mine funds exclusively into "default" (#0) while "mixed" (#1) and "unmixed" (#2) are empty.
        let _ops = mine_test_credits(&session, &[(0, 0, 100_000_000)]);
        // Advance 1 more empty block so account #0's output reaches 2 confirmations for mixing.
        let _extra = mine_test_credits(&session, &[(0, 1, 50_000_000)]);

        // StakeShuffle mix source accounts must include both `unmixed` and `default` (#0).
        let mix_accts = mix_source_accounts(&session.wallet, unmixed_acct, mixed_acct);
        assert!(mix_accts.contains(&unmixed_acct));
        assert!(mix_accts.contains(&0));
        assert!(
            count_eligible_mix_outputs_by_account(&session.wallet, &mix_accts)
                .iter()
                .map(|(_, count)| *count)
                .sum::<usize>()
                >= 1,
            "funded default (#0) outputs must be detected as eligible for StakeShuffle mixing"
        );

        // Even when auto_mix_enabled is true and "mixed" exists with 0 DCR,
        // default_spend_account must fall back to funded "default" (#0).
        session.auto_mix_enabled = true;
        let (acct_idx, acct_name) = session.default_spend_account();
        assert_eq!(acct_idx, 0);
        assert_eq!(acct_name, "default");
        assert_eq!(session.snapshot().default_send_account, 0);

        let recip = session
            .wallet
            .address_at_idx(0, 0, 5)
            .expect("derive recipient")
            .to_string();
        let preview = session
            .preview_send(&recip, "0.25")
            .expect("preview_send should spend from funded default account");
        assert_eq!(preview.source_account, 0);
        assert_eq!(preview.source_account_name, "default");

        let sent = session
            .send_dcr(&recip, "0.25")
            .expect("send_dcr should succeed from funded default account");
        assert!(sent.contains("from default"));
        assert_eq!(backend.published().len(), 1);

        // Once "mixed" holds confirmed spendable funds while auto_mix_enabled is true,
        // default_spend_account prefers "mixed".
        let _mixed_ops = mine_test_credits(&session, &[(mixed_acct, 0, 67_108_864)]);
        let (pref_idx, pref_name) = session.default_spend_account();
        assert_eq!(pref_idx, mixed_acct);
        assert_eq!(pref_name, "mixed");

        // Turning auto_mix_enabled off prefers "default" (#0) again.
        session.auto_mix_enabled = false;
        let (off_idx, off_name) = session.default_spend_account();
        assert_eq!(off_idx, 0);
        assert_eq!(off_name, "default");

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn max_sendable_and_sweep_send_spend_full_balance_minus_exact_fee() {
        let (dir, session, backend, _mixed_acct, unmixed_acct) =
            setup_consolidation_test_wallet("max-sweep");
        let funded_atoms = 100_000_000i64; // 1.00000000 DCR
        let _ops = mine_test_credits(&session, &[(unmixed_acct, 0, funded_atoms)]);

        let recip = session
            .wallet
            .address_at_idx(0, 0, 6)
            .expect("derive recipient")
            .to_string();

        // 1. Exact max sendable with no OP_RETURN.
        let (max_atoms, fee_atoms, acct_name) = session
            .max_sendable_amount(Some(unmixed_acct), &recip, "")
            .expect("max_sendable_amount should succeed");
        assert_eq!(acct_name, "unmixed");
        assert!(fee_atoms.0 > 0);
        assert_eq!(
            max_atoms.0 + fee_atoms.0,
            funded_atoms,
            "1-output sweep max + exact fee must equal total funded atoms"
        );

        // 2. Preview and hardware sign request for exact max sweep must succeed
        // and mark change_derivation = None so hardware screens verify the recipient.
        let max_input = max_atoms.format_input();
        let preview = session
            .preview_send_from_account(&recip, &max_input, "", Some(unmixed_acct))
            .expect("preview of exact max sweep should succeed");
        assert_eq!(preview.amount, max_atoms);
        assert_eq!(preview.estimated_fee, fee_atoms);

        let (_hw_tx, hw_req, hw_acct, hw_amt) = session
            .build_hardware_sign_request_from_account(&recip, &max_input, "", Some(unmixed_acct))
            .expect("hardware sweep build should succeed");
        assert_eq!(hw_acct, "unmixed");
        assert_eq!(hw_amt, max_atoms);
        assert_eq!(hw_req.outputs.len(), 1);
        assert!(
            hw_req.outputs[0].change_derivation.is_none(),
            "swept recipient output must never be tagged as internal wallet change"
        );

        // 3. Exact max sendable with OP_RETURN reserves the extra OP_RETURN bytes and broadcasts cleanly.
        let op_hex = "6b6f62616e2d7377656570";
        let (max_op, fee_op, _) = session
            .max_sendable_amount(Some(unmixed_acct), &recip, op_hex)
            .expect("max_sendable_amount with OP_RETURN should succeed");
        assert!(fee_op.0 > fee_atoms.0);
        assert_eq!(max_op.0 + fee_op.0, funded_atoms);

        let msg = session
            .send_dcr_from_account(&recip, &max_op.format_input(), op_hex, Some(unmixed_acct))
            .expect("exact max sweep send with OP_RETURN should broadcast");
        assert!(msg.contains("with OP_RETURN from unmixed"));
        let published = backend.published();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0][0].tx_out.len(), 2);
        assert_eq!(published[0][0].tx_out[0].value, max_op.0);
        assert_eq!(published[0][0].tx_out[1].value, 0);

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn insufficient_balance_diagnostics_and_log_paths_are_clear() {
        let (dir, mut session, _backend, mixed_acct, unmixed_acct) =
            setup_consolidation_test_wallet("send-diag");
        let _ops = mine_test_credits(&session, &[(unmixed_acct, 0, 100_000_000)]);

        let recip = session
            .wallet
            .address_at_idx(0, 0, 7)
            .expect("derive recipient")
            .to_string();

        // Trying to send full 1.00 DCR without subtracting fee suggests clicking Max.
        let full_err = session
            .preview_send_from_account(&recip, "1.0", "", Some(unmixed_acct))
            .unwrap_err();
        assert!(
            full_err.contains("network fee") && full_err.contains("click Max"),
            "unexpected full-balance error: {full_err}"
        );
        assert!(
            !full_err.contains('\n') && !full_err.contains("NewUnsignedTransaction"),
            "error must be single-line and sanitized: {full_err}"
        );

        // Explicitly choosing empty "mixed" account points to funded "unmixed" account.
        let empty_err = session
            .preview_send_from_account(&recip, "0.5", "", Some(mixed_acct))
            .unwrap_err();
        assert!(
            empty_err.contains("unmixed") && empty_err.contains("From Account"),
            "unexpected empty-account error: {empty_err}"
        );
        assert!(!empty_err.contains('\n'));

        // Log file path helper and diagnostic_logs expose the rotating log location.
        let expected_log = log_file_path(&dir);
        assert!(expected_log.ends_with(Path::new("logs").join("dcr-koban.log")));
        let diag = session.diagnostic_logs();
        assert!(
            diag.iter().any(|l| l.starts_with("[log] ")),
            "diagnostic_logs must report persistent log path: {diag:?}"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_existing_reports_friendly_error_when_wallet_db_is_locked() {
        let dir = std::env::temp_dir().join(format!(
            "koban-db-lock-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().expect("generate seed");
        let first = PurseSession::create_new(
            &registry,
            "Locked Main Vault",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"lock-check-pass",
            false,
            None,
        )
        .expect("create first wallet session");

        let entry = first.entry().clone();
        let err = match PurseSession::open_existing(entry.clone(), false, None) {
            Ok(_) => panic!("second open while first session holds redb lock must fail"),
            Err(e) => e,
        };
        assert!(
            err.contains("already open in another Decred Koban window")
                && err.contains("Locked Main Vault"),
            "expected friendly DB lock message, got: {err}"
        );

        // Once the first instance closes, reopening succeeds cleanly.
        drop(first);
        let reopened = PurseSession::open_existing(entry, false, None)
            .expect("reopen succeeds after first session drops lock");
        assert_eq!(reopened.entry().name, "Locked Main Vault");
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sent_and_received_transactions_expose_recipient_and_receiving_addresses() {
        let (dir, session, _backend, _mixed_acct, unmixed_acct) =
            setup_consolidation_test_wallet("tx-addrs");
        let _ops = mine_test_credits(&session, &[(unmixed_acct, 0, 100_000_000)]);

        // 1. Mined incoming credit must expose the wallet's receiving address.
        let recv_snap = session.snapshot();
        let recv_tx = recv_snap
            .transactions
            .iter()
            .find(|t| t.kind == TxKind::Received)
            .expect("received tx in history");
        let expected_recv_addr = session
            .wallet
            .address_at_idx(unmixed_acct, 0, 0)
            .expect("derive credit addr")
            .to_string();
        assert_eq!(recv_tx.address, expected_recv_addr);
        assert_eq!(recv_tx.counterparty, expected_recv_addr);

        // 2. Send DCR with change + 0-DCR OP_RETURN to an external wallet address.
        let ext_dir = std::env::temp_dir().join(format!(
            "koban-ext-recip-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let ext_reg = WalletRegistry::new(ext_dir.clone());
        let ext_seed = GeneratedSeed::generate().expect("generate external seed");
        let ext_session = PurseSession::create_new(
            &ext_reg,
            "External Recipient",
            NetworkKind::Simnet,
            ext_seed.bytes.as_bytes(),
            b"ext-pass-1234",
            false,
            None,
        )
        .expect("create external wallet");
        let external_addr = ext_session
            .wallet
            .address_at_idx(0, 0, 0)
            .expect("derive external recipient address")
            .to_string();
        drop(ext_session);
        let _ = fs::remove_dir_all(&ext_dir);

        session
            .send_dcr_from_account(&external_addr, "0.25", "6b6f62616e", Some(unmixed_acct))
            .expect("send DCR to external recipient with OP_RETURN");

        let sent_snap = session.snapshot();
        let sent_tx = sent_snap
            .transactions
            .iter()
            .find(|t| t.kind == TxKind::Sent)
            .expect("sent tx in history");
        assert_eq!(
            sent_tx.address, external_addr,
            "sent tx must report the external recipient address, not change or OP_RETURN"
        );
        assert_eq!(sent_tx.counterparty, external_addr);
        assert_eq!(sent_tx.account, "unmixed");

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn politeia_prepare_and_apply_preserve_votes_and_enforce_preconditions() {
        let dir = std::env::temp_dir().join(format!(
            "koban-politeia-prep-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let reg = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().expect("generate seed");

        // Simnet must fail fast in prepare_politeia_sync without touching the network.
        let sim = PurseSession::create_new(
            &reg,
            "Simnet Gov",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"gov-pass-1234",
            false,
            None,
        )
        .expect("create simnet wallet");
        let sim_err = sim
            .prepare_politeia_sync()
            .err()
            .expect("simnet should reject politeia sync");
        assert!(sim_err.contains("No public Politeia server configured for simnet"));
        drop(sim);

        // Mainnet prepares cleanly when Strict Privacy is off, and rejects when enabled.
        let mut main_sess = PurseSession::create_new(
            &reg,
            "Mainnet Gov",
            NetworkKind::Mainnet,
            seed.bytes.as_bytes(),
            b"gov-pass-1234",
            false,
            None,
        )
        .expect("create mainnet wallet");
        assert!(main_sess.prepare_politeia_sync().is_ok());

        main_sess.toggle_strict_privacy();
        let priv_err = main_sess
            .prepare_politeia_sync()
            .err()
            .expect("strict privacy should reject politeia sync");
        assert!(priv_err.contains("Strict Privacy"));
        main_sess.toggle_strict_privacy();

        // Apply fetched proposals and confirm prior user votes and percentages survive refresh.
        let sample = vec![
            PoliteiaProposal {
                token: "760424537d5ba91d".to_string(),
                title: "Decred Status platform 2027".to_string(),
                author: "builder".to_string(),
                budget: "$2,370".to_string(),
                status: PoliteiaVoteStatus::VotingActive,
                time_label: "4d 2h left".to_string(),
                summary: "Maintains status infrastructure.".to_string(),
                yes_votes: 6_000,
                no_votes: 2_000,
                eligible_tickets: 40_000,
                quorum_percentage: 20,
                pass_percentage: 60,
                yes_bit: 2,
                no_bit: 1,
            },
            PoliteiaProposal {
                token: "8b1a640753852e17".to_string(),
                title: "Bug Bounty Program 2026 H2".to_string(),
                author: "sec".to_string(),
                budget: "$111,000".to_string(),
                status: PoliteiaVoteStatus::Approved,
                time_label: "Approved".to_string(),
                summary: "Security bounty funding.".to_string(),
                yes_votes: 12_000,
                no_votes: 1_000,
                eligible_tickets: 40_000,
                quorum_percentage: 20,
                pass_percentage: 60,
                yes_bit: 2,
                no_bit: 1,
            },
        ];
        let msg = main_sess.apply_politeia_proposals(sample.clone());
        assert_eq!(msg, "Synced 2 Politeia proposal(s) (1 active for voting)");
        assert_eq!(main_sess.proposals[0].yes_tenths, 750);
        assert_eq!(main_sess.proposals[0].quorum_tenths, 200);
        assert_eq!(main_sess.proposals[0].quorum_required_tenths, 200);

        main_sess.apply_politeia_vote(&CompletedPoliteiaVote {
            token: "760424537d5ba91d".to_string(),
            choice: VoteChoice::Yes,
            eligible_tickets: 3,
            message: "Cast Yes".to_string(),
        });
        assert_eq!(main_sess.proposals[0].user_vote, VoteChoice::Yes);

        let _ = main_sess.apply_politeia_proposals(sample);
        assert_eq!(
            main_sess.proposals[0].user_vote,
            VoteChoice::Yes,
            "re-syncing proposals must preserve recorded local vote choice"
        );

        drop(main_sess);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_hardware_signed_tx_verifies_ecdsa_and_rejects_mismatched_pubkey_hash() {
        use koban_hw::mock::MockHardwareSigner;
        let hw = MockHardwareSigner::new_test_device();
        let deriv = DerivationPath::bip44_address(koban_hw::HardwareNetwork::Mainnet, 0, 0, 0);
        let addr_str = hw
            .display_address(koban_hw::HardwareNetwork::Mainnet, &deriv)
            .expect("derive mock hw addr");
        let addr = decode_address(&addr_str, &NetworkKind::Mainnet.chain_params()).unwrap();
        let (_, p2pkh) = addr.payment_script();

        let tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: dcroxide_wire::OutPoint {
                    hash: Hash([0x11; 32]),
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: 10,
                block_index: 1,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 99_990_000,
                version: 0,
                pk_script: p2pkh.clone(),
            }],
            lock_time: 0,
            expiry: 0,
            ..MsgTx::default()
        };
        let req = HardwareSignTxRequest {
            network: koban_hw::HardwareNetwork::Mainnet,
            tx_version: tx.version,
            lock_time: tx.lock_time,
            expiry: tx.expiry,
            inputs: vec![HardwareTxInput {
                prev_hash: [0x11; 32],
                prev_index: 0,
                tree: 0,
                amount: 100_000_000,
                sequence: u32::MAX,
                block_height: 10,
                block_index: 1,
                prev_script_pk: p2pkh.clone(),
                prev_script_version: 0,
                derivation: deriv,
                prev_tx: None,
            }],
            outputs: vec![HardwareTxOutput {
                amount: 99_990_000,
                script_pk: p2pkh,
                script_version: 0,
                address: Some(addr_str),
                change_derivation: None,
                op_return_data: None,
            }],
        };

        let good = hw.sign_transaction(&req).expect("mock hw real ECDSA sign");
        assert!(verify_hardware_signed_tx(&tx, &req, &good).is_ok());

        // Tampering with the transaction output must fail ECDSA verification.
        let mut tampered_tx = tx.clone();
        tampered_tx.tx_out[0].value = 1;
        assert!(verify_hardware_signed_tx(&tampered_tx, &req, &good).is_err());

        // Mismatched pubkey must fail verification.
        let wrong_pk = [0x03u8; 33];
        let bad_script = koban_hw::build_p2pkh_script_sig(&good.signatures[0], &wrong_pk);
        let bad = HardwareSignedTx {
            signatures: good.signatures.clone(),
            pubkeys: vec![wrong_pk.to_vec()],
            script_sigs: vec![bad_script],
            serialized_tx: None,
        };
        assert!(verify_hardware_signed_tx(&tx, &req, &bad).is_err());
    }

    #[test]
    fn load_timestamps_backs_up_corrupt_json_before_returning_empty() {
        let dir = std::env::temp_dir().join(format!("koban-corrupt-ts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ts_path = dir.join("timestamps.json");
        fs::write(&ts_path, "{ not valid json").unwrap();

        let loaded = PurseSession::load_timestamps(&dir);
        assert!(loaded.is_empty());
        assert!(!ts_path.exists());
        let backup_path = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("timestamps.json.corrupt-"))
            })
            .expect("corrupt timestamps.json must be preserved");
        assert_eq!(
            fs::read_to_string(&backup_path).unwrap(),
            "{ not valid json",
            "preserved corrupt backup must match original content"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_pass_send_preserves_change_cursor_on_insufficient_balance_and_patches_hw_change() {
        let (dir, session, _backend, _mixed_acct, unmixed_acct) =
            setup_consolidation_test_wallet("single-pass-send");
        let _ops = mine_test_credits(&session, &[(unmixed_acct, 0, 100_000_000)]);

        let recip = session
            .wallet
            .address_at_idx(0, 0, 8)
            .expect("derive recipient")
            .to_string();

        // 1. A failed InsufficientBalance software send must not advance the internal change cursor.
        let expected_first_change = session
            .wallet
            .address_at_idx(unmixed_acct, 1, 0)
            .expect("derive internal index 0")
            .to_string();
        let err = session
            .send_dcr_from_account(&recip, "5.0", "", Some(unmixed_acct))
            .unwrap_err();
        assert!(
            err.contains("Insufficient") || err.contains("balance"),
            "unexpected error: {err}"
        );

        // 2. Hardware send with change derives that exact first change address (index 0)
        //    and patches the placeholder script in-place without a second authoring pass.
        let (hw_tx, hw_req, _, _) = session
            .build_hardware_sign_request_from_account(&recip, "0.4", "", Some(unmixed_acct))
            .expect("hardware send with change should succeed");
        assert_eq!(hw_tx.tx_out.len(), 2);
        let change_out = hw_req
            .outputs
            .iter()
            .find(|o| o.change_derivation.is_some())
            .expect("expected hardware change output with derivation path");
        assert_eq!(
            change_out.address.as_deref(),
            Some(expected_first_change.as_str()),
            "failed send must not burn internal change index 0, and hw change must patch real script"
        );
        let placeholder_pkh = [0u8; 20];
        assert_ne!(
            extract_pub_key_hash_v0(&change_out.script_pk),
            Some(&placeholder_pkh[..]),
            "placeholder all-zero P2PKH must be replaced by derived change script"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_timestamp_removes_entry_and_persists_ledger() {
        let (dir, mut session, _backend, _mixed_acct, _unmixed_acct) =
            setup_consolidation_test_wallet("delete-timestamp");
        let d1 = "a".repeat(64);
        let d2 = "b".repeat(64);
        let make_rec = |label: &str, digest: &str| TimestampRecord {
            label: label.to_string(),
            digest: digest.to_string(),
            short_digest: short_hex_id(digest),
            file_size_label: "1.0 KiB".to_string(),
            status: TimestampStatus::PendingAnchor,
            status_detail: "Queued".to_string(),
            server_timestamp_label: "2026-12-22 00:00 UTC".to_string(),
            server_timestamp_unix: 1_797_897_600,
            chain_timestamp_label: "Pending".to_string(),
            chain_timestamp_unix: 0,
            txid: String::new(),
            short_txid: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            num_leaves: 0,
            server_host: "time.decred.org:49152".to_string(),
            proof_json: String::new(),
        };
        assert!(session.export_timestamps_csv().is_err());
        assert!(session.export_timestamps_json().is_err());

        session
            .apply_timestamp_record(make_rec("first.pdf", &d1))
            .unwrap();
        session
            .apply_timestamp_record(make_rec("second.pdf", &d2))
            .unwrap();
        assert_eq!(session.tracked_timestamp_digests().len(), 2);

        let csv_path = session.export_timestamps_csv().unwrap();
        let csv_body = fs::read_to_string(&csv_path).unwrap();
        assert!(csv_body.starts_with("label,digest,status,server_timestamp,chain_timestamp,"));
        assert!(csv_body.contains(&format!("first.pdf,{d1},pending_anchor,")));
        assert!(csv_body.contains(&format!("second.pdf,{d2},pending_anchor,")));

        let json_path = session.export_timestamps_json().unwrap();
        let json_body = fs::read_to_string(&json_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_body).unwrap();
        assert_eq!(parsed["format"], "decred-koban-timestamps-v1");
        assert_eq!(parsed["count"], 2);
        assert_eq!(parsed["timestamps"][0]["digest"], d2);
        assert_eq!(parsed["timestamps"][1]["digest"], d1);

        let msg = session.delete_timestamp(&d1).expect("delete first.pdf");
        assert!(msg.contains("first.pdf"));
        assert_eq!(session.tracked_timestamp_digests(), vec![d2.clone()]);
        assert!(session.delete_timestamp(&d1).is_err());

        let reloaded = PurseSession::load_timestamps(&session.entry().dir_path);
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].digest, d2);

        // Pending timestamp helpers and detailed refresh transitions.
        assert!(session.has_pending_timestamps());
        assert_eq!(session.pending_timestamp_digests(), vec![d2.clone()]);

        let pending_report = DcrtimeDigestReport {
            digest: d2.clone(),
            state: DcrtimeAnchorState::PendingServerFlush,
            server_timestamp: 1_797_897_600,
            flush_timestamp: 0,
            chain_timestamp: 0,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            anchor_verified: false,
            num_leaves: 0,
            proof_json: String::new(),
        };
        let first_refresh = session
            .apply_refreshed_timestamps_detailed(
                "time.decred.org:49152",
                std::slice::from_ref(&pending_report),
            )
            .unwrap();
        assert_eq!(first_refresh.pending, 1);
        assert!(first_refresh.newly_anchored_labels.is_empty());
        // Second identical pending poll must report no change (avoids churn).
        let noop_refresh = session
            .apply_refreshed_timestamps_detailed("time.decred.org:49152", &[pending_report])
            .unwrap();
        assert!(!noop_refresh.changed);

        // Once anchored on-chain, refresh promotes the entry and clears pending state.
        let anchored_report = DcrtimeDigestReport {
            digest: d2.to_ascii_uppercase(),
            state: DcrtimeAnchorState::Anchored,
            server_timestamp: 1_797_897_600,
            flush_timestamp: 1_797_901_210,
            chain_timestamp: 1_797_901_350,
            transaction: "9".repeat(64),
            merkle_root: d2.clone(),
            merkle_verified: true,
            anchor_verified: true,
            num_leaves: 3,
            proof_json: "{\"digests\":[]}".to_string(),
        };
        let promoted = session
            .apply_refreshed_timestamps_detailed("time.decred.org:49152", &[anchored_report])
            .unwrap();
        assert!(promoted.changed);
        assert_eq!(promoted.anchored, 1);
        assert_eq!(promoted.pending, 0);
        assert_eq!(promoted.newly_anchored_labels, vec!["second.pdf"]);
        assert!(!session.has_pending_timestamps());
        assert!(session.pending_timestamp_digests().is_empty());

        // Transient NotFound must never downgrade an already-anchored verified proof.
        let transient_not_found = DcrtimeDigestReport {
            digest: d2.clone(),
            state: DcrtimeAnchorState::NotFound,
            server_timestamp: 0,
            flush_timestamp: 0,
            chain_timestamp: 0,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            anchor_verified: false,
            num_leaves: 0,
            proof_json: String::new(),
        };
        let guarded = session
            .apply_refreshed_timestamps_detailed("time.decred.org:49152", &[transient_not_found])
            .unwrap();
        assert!(!guarded.changed);
        assert_eq!(guarded.anchored, 1);
        assert!(!session.has_pending_timestamps());

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn testnet_refuses_ticket_buyer_without_vsp_and_resumes_after_vsp_restore() {
        let dir = std::env::temp_dir().join(format!("koban-vsp-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Testnet VSP Guard",
            NetworkKind::Testnet3,
            seed.bytes.as_bytes(),
            b"vsp-guard-pass-123",
            false,
            None,
        )
        .unwrap();

        session.unlock("vsp-guard-pass-123").unwrap();
        assert!(session.requires_vsp());
        assert!(!session.has_active_vsp());
        assert!(
            session.enable_auto_staking_ready().is_err(),
            "Testnet must refuse to enable Auto-Staking without an active VSP"
        );
        assert!(
            session.start_ticket_buyer().is_err(),
            "start_ticket_buyer must refuse to spawn TB with vsp: None on Testnet"
        );
        assert!(session.tb_cancel.is_none());

        // Unregistered ticket on Testnet must report ("No VSP", false, false), never ("Solo", true, true)
        assert_eq!(
            session.classify_ticket_vsp(Hash::ZERO),
            ("No VSP".to_string(), false, false)
        );

        // Simulate persisted auto_stake = true across restart (before VSP is restored)
        session.auto_staking_enabled = true;
        session.entry.auto_stake = true;
        session.entry.preferred_vsp_url = Some("https://testnet-vsp.example.org".to_string());
        session.persist_meta().unwrap();
        let entry = session.entry().clone();
        drop(session);

        let mut reopened = PurseSession::open_existing(entry, false, None).unwrap();
        let unlock_msg = reopened.unlock("vsp-guard-pass-123").unwrap();
        assert!(
            unlock_msg.contains("connecting VSP"),
            "unlock with saved auto_stake and no VSP should report waiting on VSP, got: {unlock_msg}"
        );
        assert!(
            reopened.tb_cancel.is_none(),
            "reopened Testnet wallet must NOT start TB before VSP is restored"
        );
        assert!(!reopened.snapshot().staking.active_vsp_connected);

        // Restoring the VSP via apply_vsp_sync automatically registers VspClient and starts TB
        let fake_pubkey = BASE64_STD.encode([7u8; 32]);
        let listing = VspListing {
            url: "https://testnet-vsp.example.org".to_string(),
            host: "testnet-vsp.example.org".to_string(),
            pub_key: fake_pubkey,
            fee_percent: 0.7,
            uptime: 0.9957,
            voting_tickets: 120,
            network_share: 0.05,
            accepting_tickets: true,
        };
        let (msg, _ticket_sync) = reopened
            .apply_vsp_sync(VspSyncOutcome {
                listings: vec![listing.clone()],
                chosen: listing,
                is_custom: false,
                pin_selected: false,
            })
            .unwrap();
        assert!(msg.contains("testnet-vsp.example.org"));
        assert!(reopened.has_active_vsp());
        assert!(
            reopened.tb_cancel.is_some(),
            "ticket buyer must start automatically once VSP is restored on unlocked auto-staking wallet"
        );
        assert!(reopened.snapshot().staking.active_vsp_connected);

        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ticket_buyer_config_queues_window_capacity_in_unmixed_and_mixed_modes() {
        let dir = std::env::temp_dir().join(format!("koban-tb-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "TB Window Capacity",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"tb-cfg-pass-123",
            false,
            None,
        )
        .unwrap();
        session.liquid_reserve = Atoms(50 * 100_000_000);

        // Unmixed auto-staking: unlimited per-pass count, window-capacity queueing, reserve preserved.
        session.auto_mix_enabled = false;
        let unmixed_cfg = session.ticket_buyer_config(0, 0);
        assert!(unmixed_cfg.buy_tickets);
        assert_eq!(unmixed_cfg.limit, 0);
        assert!(unmixed_cfg.queue_window_capacity);
        assert!(!unmixed_cfg.mixing);
        assert_eq!(unmixed_cfg.maintain, Amount(50 * 100_000_000));
        assert!(!unmixed_cfg.mix_change);

        // Mixed auto-staking: same unlimited window-capacity queueing with StakeShuffle++ enabled.
        session.auto_mix_enabled = true;
        let mixed_cfg = session.ticket_buyer_config(1, 2);
        assert!(mixed_cfg.buy_tickets);
        assert_eq!(mixed_cfg.limit, 0);
        assert!(mixed_cfg.queue_window_capacity);
        assert!(mixed_cfg.mixing);
        assert_eq!(mixed_cfg.account, 1);
        assert_eq!(mixed_cfg.mixed_account, 1);
        assert_eq!(mixed_cfg.ticket_split_account, 1);
        assert_eq!(mixed_cfg.change_account, 2);
        assert_eq!(mixed_cfg.maintain, Amount(50 * 100_000_000));
        assert!(!mixed_cfg.mix_change);

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn estimate_staking_apy_computes_live_chain_yield_across_networks() {
        let main_params = NetworkKind::Mainnet.chain_params();
        assert_eq!(
            estimate_staking_apy(
                &main_params,
                NetworkKind::Mainnet,
                1_070_000,
                0,
                Atoms(224 * 100_000_000)
            ),
            "—"
        );
        assert_eq!(
            estimate_staking_apy(
                &main_params,
                NetworkKind::Mainnet,
                1_070_000,
                40_960,
                Atoms::ZERO
            ),
            "—"
        );
        assert_eq!(
            estimate_staking_apy(
                &main_params,
                NetworkKind::Mainnet,
                100,
                40_960,
                Atoms(224 * 100_000_000)
            ),
            "—"
        );

        let apy_224 = estimate_staking_apy(
            &main_params,
            NetworkKind::Mainnet,
            1_070_000,
            40_960,
            Atoms(224 * 100_000_000),
        );
        let apy_180 = estimate_staking_apy(
            &main_params,
            NetworkKind::Mainnet,
            1_070_000,
            40_960,
            Atoms(180 * 100_000_000),
        );
        assert!(apy_224.starts_with('~') && apy_224.ends_with('%'));
        assert_ne!(apy_224, "~6.4%", "APY must be computed live, not hardcoded");
        let parse_pct = |s: &str| -> f64 {
            s.trim_start_matches('~')
                .trim_end_matches('%')
                .parse()
                .expect("numeric APY")
        };
        let v224 = parse_pct(&apy_224);
        let v180 = parse_pct(&apy_180);
        assert!(
            (4.5..=6.0).contains(&v224),
            "expected ~5.4% at height 1,070,000 / 224 DCR, got {apy_224}"
        );
        assert!(
            v180 > v224,
            "lower ticket price must yield higher APY ({apy_180} vs {apy_224})"
        );

        let test_params = NetworkKind::Testnet3.chain_params();
        let test_apy = estimate_staking_apy(
            &test_params,
            NetworkKind::Testnet3,
            1_500_000,
            12_000,
            Atoms(20 * 100_000_000),
        );
        assert!(
            test_apy.starts_with('~') || test_apy == ">999%",
            "Testnet3 live APY must format cleanly without NaN/inf, got {test_apy}"
        );
    }

    #[test]
    fn simnet_unregistered_ticket_remains_solo_and_cancel_aborts_purchase() {
        let (dir, mut session, _backend, _mixed_acct, _unmixed_acct) =
            setup_consolidation_test_wallet("simnet-solo-cancel");
        assert!(!session.requires_vsp());
        assert_eq!(
            session.classify_ticket_vsp(Hash::ZERO),
            ("Solo".to_string(), true, true)
        );
        let (prepared, cancel) = session.prepare_buy_tickets(1).unwrap();
        cancel.cancel();
        let err = prepared.execute(|_| {}).unwrap_err();
        assert!(
            err.contains("canceled"),
            "canceled ticket purchase must abort cleanly, got: {err}"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_address_and_sign_message_recognize_displayed_receive_addresses() {
        let dir = std::env::temp_dir().join(format!("koban-addr-val-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed_a = GeneratedSeed::generate().unwrap();
        let seed_b = GeneratedSeed::generate().unwrap();

        let mut wallet_a = PurseSession::create_new(
            &registry,
            "Testnet Validator A",
            NetworkKind::Testnet3,
            seed_a.bytes.as_bytes(),
            b"val-pass-123",
            false,
            None,
        )
        .unwrap();
        let wallet_b = PurseSession::create_new(
            &registry,
            "Testnet Validator B",
            NetworkKind::Testnet3,
            seed_b.bytes.as_bytes(),
            b"val-pass-456",
            false,
            None,
        )
        .unwrap();

        // 1. Freshly displayed receive address (index 0, not yet persisted in addrmgr)
        let displayed_0 = wallet_a.snapshot().receive_address;
        let res_0 = wallet_a.validate_address(&displayed_0).unwrap();
        assert!(
            res_0.contains("belongs to this wallet"),
            "fresh displayed receive address must be recognized as owned, got: {res_0}"
        );

        // 2. After clicking New Address, the newly displayed index 1 is also unpersisted
        let _issued_0 = wallet_a.next_receive_address().unwrap();
        let displayed_1 = wallet_a.snapshot().receive_address;
        assert_ne!(displayed_0, displayed_1);
        let res_1 = wallet_a.validate_address(&displayed_1).unwrap();
        assert!(
            res_1.contains("belongs to this wallet"),
            "rotated displayed receive address must be recognized as owned, got: {res_1}"
        );

        // 3. Signing a message with an unpersisted displayed receive address works cleanly
        wallet_a.unlock("val-pass-123").unwrap();
        let sig = wallet_a
            .sign_message(&displayed_1, "prove ownership")
            .expect("sign_message with displayed receive address");
        assert!(
            wallet_a
                .verify_message(&displayed_1, "prove ownership", &sig)
                .unwrap()
        );

        // 4. After enabling Auto-Privacy, receive address from the `unmixed` account is recognized
        wallet_a.toggle_auto_mix().unwrap();
        let unmixed_addr = wallet_a.snapshot().receive_address;
        let res_unmixed = wallet_a.validate_address(&unmixed_addr).unwrap();
        assert!(
            res_unmixed.contains("belongs to this wallet") && res_unmixed.contains("unmixed"),
            "unmixed account receive address must be recognized as owned, got: {res_unmixed}"
        );

        // 5. An address from a different Testnet3 wallet is still classified as external
        let foreign_addr = wallet_b.snapshot().receive_address;
        let res_foreign = wallet_a.validate_address(&foreign_addr).unwrap();
        assert!(
            res_foreign.contains("external address"),
            "foreign wallet address must be classified as external, got: {res_foreign}"
        );

        drop(wallet_b);
        drop(wallet_a);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn toggle_auto_mix_refreshes_vsp_policy_and_restarts_ticket_buyer() {
        let dir = std::env::temp_dir().join(format!("koban-mix-vsp-policy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Testnet Mixed VSP Policy",
            NetworkKind::Testnet3,
            seed.bytes.as_bytes(),
            b"mix-policy-pass-123",
            false,
            None,
        )
        .unwrap();
        let backend = Arc::new(purse_wallet::ScriptedBackend::new());
        session.wallet.set_network_backend(Some(backend));
        session.unlock("mix-policy-pass-123").unwrap();

        // Connect VSP while Auto-Privacy is OFF -> policy uses default account (#0).
        let listing = VspListing {
            url: "https://testnet-vsp.example.org".to_string(),
            host: "testnet-vsp.example.org".to_string(),
            pub_key: BASE64_STD.encode([9u8; 32]),
            fee_percent: 0.7,
            uptime: 0.998,
            voting_tickets: 100,
            network_share: 0.05,
            accepting_tickets: true,
        };
        session
            .apply_vsp_sync(VspSyncOutcome {
                listings: vec![listing.clone()],
                chosen: listing,
                is_custom: false,
                pin_selected: false,
            })
            .unwrap();
        let initial_policy = session
            .active_vsp_client
            .as_ref()
            .expect("active vsp client")
            .policy();
        assert_eq!(initial_policy.fee_acct, 0);
        assert_eq!(initial_policy.change_acct, 0);
        assert_eq!(initial_policy.max_fee, Amount(VSP_MAX_FEE_ATOMS));

        // Start Auto-Staking while Auto-Privacy is OFF.
        session.enable_auto_staking_ready().unwrap();
        let initial_tb_tid = session
            .tb_thread
            .as_ref()
            .expect("initial ticket buyer handle")
            .thread()
            .id();

        // Toggle Auto-Privacy ON: VSP policy MUST switch to (fee_acct=mixed, change_acct=unmixed)
        // bypassing Wallet::vsp()'s permanent URL cache, and Auto-Staking must remain running.
        session.toggle_auto_mix().unwrap();
        let mixed_tb_tid = session
            .tb_thread
            .as_ref()
            .expect("restarted ticket buyer handle after enabling Auto-Privacy")
            .thread()
            .id();
        assert_ne!(
            initial_tb_tid, mixed_tb_tid,
            "enabling Auto-Privacy must stop and restart the pre-privacy ticket buyer"
        );
        let (mixed_acct, unmixed_acct) = session.ensure_privacy_accounts().unwrap();
        let mixed_policy = session
            .active_vsp_client
            .as_ref()
            .expect("refreshed vsp client")
            .policy();
        assert_eq!(
            mixed_policy.fee_acct, mixed_acct,
            "VSP fee_acct must update to mixed after enabling Auto-Privacy"
        );
        assert_eq!(
            mixed_policy.change_acct, unmixed_acct,
            "VSP change_acct must update to unmixed after enabling Auto-Privacy"
        );
        assert_eq!(mixed_policy.max_fee, Amount(VSP_MAX_FEE_ATOMS));
        assert!(session.tb_cancel.is_some());

        let (prepared, _cancel) = session.prepare_buy_tickets(1).unwrap();
        assert!(prepared.mixing);
        assert_eq!(prepared.source_account, mixed_acct);
        assert_eq!(prepared.change_account, unmixed_acct);
        let prep_policy = prepared
            .vsp_client
            .as_ref()
            .expect("prepared vsp client")
            .policy();
        assert_eq!(prep_policy.fee_acct, mixed_acct);
        assert_eq!(prep_policy.change_acct, unmixed_acct);

        // Toggle Auto-Privacy OFF: fee_acct reverts to default (#0), change_acct
        // stays routed to `unmixed` (never `mixed`), and TB remains active.
        session.toggle_auto_mix().unwrap();
        let off_tb_tid = session
            .tb_thread
            .as_ref()
            .expect("restarted ticket buyer handle after disabling Auto-Privacy")
            .thread()
            .id();
        assert_ne!(
            mixed_tb_tid, off_tb_tid,
            "disabling Auto-Privacy must stop and restart the mixed ticket buyer"
        );
        let off_policy = session
            .active_vsp_client
            .as_ref()
            .expect("reverted vsp client")
            .policy();
        assert_eq!(off_policy.fee_acct, 0);
        assert_eq!(off_policy.change_acct, unmixed_acct);
        assert!(session.tb_cancel.is_some());

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mixed_ticket_preview_and_guard_enforce_max_16_and_vsp_utxo_separation() {
        let dir =
            std::env::temp_dir().join(format!("koban-mixed-vsp-preview-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Testnet Mixed Preview Guard",
            NetworkKind::Testnet3,
            seed.bytes.as_bytes(),
            b"mix-prev-pass-123",
            false,
            None,
        )
        .unwrap();
        let backend = Arc::new(purse_wallet::ScriptedBackend::new());
        session.wallet.set_network_backend(Some(backend.clone()));
        session.unlock("mix-prev-pass-123").unwrap();
        session.toggle_auto_mix().unwrap();
        let (mixed_acct, unmixed_acct) = session.ensure_privacy_accounts().unwrap();

        let listing = VspListing {
            url: "https://testnet-vsp.example.org".to_string(),
            host: "testnet-vsp.example.org".to_string(),
            pub_key: BASE64_STD.encode([11u8; 32]),
            fee_percent: 0.7,
            uptime: 0.999,
            voting_tickets: 100,
            network_share: 0.05,
            accepting_tickets: true,
        };
        session
            .apply_vsp_sync(VspSyncOutcome {
                listings: vec![listing.clone()],
                chosen: listing,
                is_custom: false,
                pin_selected: false,
            })
            .unwrap();

        let sdiff = session
            .wallet
            .next_stake_difficulty()
            .expect("testnet3 minimum sdiff")
            .0;
        assert!(sdiff > 0);

        // (a) Funds only in `unmixed` while Auto-Privacy is ON -> preview explains
        // that `mixed` is empty and funds are awaiting StakeShuffle mixing.
        let _ = mine_test_credits(&session, &[(unmixed_acct, 0, sdiff * 3)]);
        let empty_mixed = session.preview_buy_tickets(1).unwrap();
        assert_eq!(empty_mixed.source_account, mixed_acct);
        assert_eq!(empty_mixed.max_affordable, 0);
        let msg = empty_mixed
            .validation_error
            .expect("empty mixed must report validation_error");
        assert!(
            msg.contains("awaiting StakeShuffle mixing"),
            "expected awaiting mixing hint, got: {msg}"
        );

        // (b) Two sub-sdiff UTXOs in `mixed` (sum = 1.5 * sdiff > sdiff, but neither
        // leaves >= sdiff if reserved for VSP fee) -> preview reports 0 affordable AND
        // PreparedTicketPurchase::execute fails cleanly without broadcasting any split tx.
        let sub_sdiff = (sdiff * 3) / 4;
        let _ = mine_test_credits(
            &session,
            &[(mixed_acct, 0, sub_sdiff), (mixed_acct, 1, sub_sdiff)],
        );
        let two_utxo_preview = session.preview_buy_tickets(1).unwrap();
        assert_eq!(two_utxo_preview.max_affordable, 0);
        let sep_err = two_utxo_preview
            .validation_error
            .expect("two sub-sdiff UTXOs must report VSP separation error");
        assert!(
            sep_err.contains("separate confirmed UTXOs"),
            "expected UTXO separation message, got: {sep_err}"
        );
        let (prepared, _cancel) = session.prepare_buy_tickets(1).unwrap();
        let exec_err = prepared.execute(|_| {}).unwrap_err();
        assert!(
            exec_err.contains("separate confirmed UTXOs"),
            "execute guard must abort cleanly before unmixed split, got: {exec_err}"
        );
        assert!(
            backend.published().is_empty(),
            "execute guard must never broadcast an unmixed UTXO split tx"
        );

        // (c) Adding a 3rd small mixed UTXO (0.10 DCR) makes 1 mixed VSP ticket valid!
        let _ = mine_test_credits(&session, &[(mixed_acct, 2, 10_000_000)]);
        let ok_preview = session.preview_buy_tickets(1).unwrap();
        assert_eq!(ok_preview.max_affordable, 1);
        assert!(
            ok_preview.validation_error.is_none(),
            "3 UTXOs (2 large + 1 small fee) should validate cleanly: {:?}",
            ok_preview.validation_error
        );

        // (d) Abundance of UTXOs still enforces StakeShuffle MAX_MCOUNT (16) cap.
        let many: Vec<(u32, u32, i64)> = (0..40).map(|i| (mixed_acct, i % 4, sdiff)).collect();
        let _ = mine_test_credits(&session, &many);
        let capped_preview = session
            .preview_buy_tickets(MAX_MIXED_MANUAL_TICKET_COUNT + 1)
            .unwrap();
        assert_eq!(capped_preview.max_affordable, MAX_MIXED_MANUAL_TICKET_COUNT);
        assert!(
            capped_preview
                .validation_error
                .as_deref()
                .is_some_and(|e| e.contains("16")),
            "preview must reject count > 16 under mixing: {:?}",
            capped_preview.validation_error
        );
        let prep_err = match session.prepare_buy_tickets(MAX_MIXED_MANUAL_TICKET_COUNT + 1) {
            Ok(_) => panic!("prepare_buy_tickets must reject count > 16 under mixing"),
            Err(e) => e,
        };
        assert!(prep_err.contains("16"), "unexpected error: {prep_err}");

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn staking_account_skips_dust_when_privacy_off_and_change_never_pollutes_mixed() {
        let dir =
            std::env::temp_dir().join(format!("koban-staking-dust-change-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Dust And Change Guard",
            NetworkKind::Testnet3,
            seed.bytes.as_bytes(),
            b"dust-guard-pass-123",
            false,
            None,
        )
        .unwrap();
        session.unlock("dust-guard-pass-123").unwrap();
        let backend = Arc::new(purse_wallet::ScriptedBackend::new());
        session.wallet.set_network_backend(Some(backend));
        let ctx = Ctx::background();
        let mixed_acct = session.wallet.next_account(&ctx, b"mixed").unwrap();

        // Without an `unmixed` account, change for spending from `mixed` must route
        // to `default` (#0), NEVER back into `mixed`.
        assert_eq!(session.default_change_account(mixed_acct), 0);

        // Now create `unmixed` with unmixable dust (0.001 DCR) while `mixed` holds
        // enough for a ticket (> 2 DCR). With Auto-Privacy OFF, default_staking_account
        // must choose `mixed` instead of getting trapped on the 0.001 DCR dust in `unmixed`.
        let unmixed_acct = session.wallet.next_account(&ctx, b"unmixed").unwrap();
        assert_eq!(session.default_change_account(mixed_acct), unmixed_acct);

        let _ = mine_test_credits(
            &session,
            &[(unmixed_acct, 0, 100_000), (mixed_acct, 0, 500_000_000)],
        );
        session.auto_mix_enabled = false;
        let (stake_acct, stake_name) = session.default_staking_account();
        assert_eq!(
            stake_acct, mixed_acct,
            "unmixable dust in unmixed must not shadow funded mixed account when privacy is off"
        );
        assert_eq!(stake_name, "mixed");

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ticket_purchase_reports_actual_cost_and_agenda_vote_async_is_non_blocking() {
        use dcroxide_wire::{OutPoint, TxIn};
        use purse_udb::txstore::TxRecord as UdbTxRecord;

        let (dir, mut session, _backend, mixed_acct, _unmixed_acct) =
            setup_consolidation_test_wallet("ticket-cost-and-agenda");

        // Fund a split output of 59.14003 DCR in `mixed`, then insert an unmined
        // SStx ticket purchase locking 59.14 DCR into Output 0 (net = -0.00003 DCR).
        let ticket_price = 5_914_000_000i64;
        let split_value = ticket_price + 3_000;
        let ops = mine_test_credits(&session, &[(mixed_acct, 0, split_value)]);

        let vote_xaddr = session
            .wallet
            .address_at_idx(mixed_acct, 0, 1)
            .expect("vote addr");
        let vote_addr = vote_xaddr.address();
        let (vote_ver, vote_script) = vote_addr.voting_rights_script().expect("vote script");
        let (commit_ver, commit_script) = vote_addr
            .reward_commitment_script(split_value, 0, 1 << 14)
            .expect("commit script");
        let (chg_ver, chg_script) = vote_addr.stake_change_script().expect("change script");

        let sstx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: ops[0].hash,
                    index: ops[0].index,
                    tree: 0,
                },
                sequence: u32::MAX,
                value_in: split_value,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: ticket_price,
                    version: vote_ver,
                    pk_script: vote_script,
                },
                TxOut {
                    value: 0,
                    version: commit_ver,
                    pk_script: commit_script,
                },
                TxOut {
                    value: 0,
                    version: chg_ver,
                    pk_script: chg_script,
                },
            ],
            ..MsgTx::default()
        };
        let sstx_hash = sstx.tx_hash();
        let rec = UdbTxRecord::from_msg_tx(sstx, 1_798_000_000).expect("tx record");
        session
            .wallet
            .store()
            .update(|wtx| {
                let ts = session.wallet.tx_store();
                ts.insert_mem_pool_tx(wtx, &rec).unwrap();
                ts.add_credit(wtx, &rec, None, 0, false, mixed_acct)
                    .unwrap();
                Ok::<(), purse_store::Error>(())
            })
            .unwrap();
        session.invalidate_snapshot();

        let snap = session.snapshot();
        let ticket_tx = snap
            .transactions
            .iter()
            .find(|t| t.txid == sstx_hash.to_string())
            .expect("ticket purchase tx in snapshot");
        assert_eq!(ticket_tx.kind, TxKind::TicketPurchase);
        assert_eq!(
            ticket_tx.amount,
            Atoms(-ticket_price),
            "ticket purchase activity row must report the ticket cost, not -0.0000 DCR fee delta"
        );
        assert_eq!(ticket_tx.account, "mixed");

        // `set_agenda_vote_async` persists immediately without blocking on VSP HTTP I/O.
        if !snap.agendas.is_empty() {
            let (msg, bg_job) = session
                .set_agenda_vote_async(0, VoteChoice::Yes)
                .expect("save agenda choice asynchronously");
            assert!(msg.contains("Yes"));
            assert!(
                bg_job.is_none(),
                "wallet with no active VSP tickets should not spawn a VSP sync thread"
            );
            assert_eq!(session.snapshot().agendas[0].choice, VoteChoice::Yes);
        }

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_ticket_vsp_reads_vsp_status_while_wallet_is_locked() {
        use purse_udb::vsp::{
            VSP_FEE_PROCESS_CONFIRMED, VSP_FEE_PROCESS_ERRORED, VspTicket as UdbVspTicket,
            set_vsp_ticket,
        };

        let dir =
            std::env::temp_dir().join(format!("koban-locked-vsp-status-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Locked VSP Ticket Status",
            NetworkKind::Testnet3,
            seed.bytes.as_bytes(),
            b"locked-vsp-pass-123",
            false,
            None,
        )
        .unwrap();

        let confirmed_hash = Hash([0x11; 32]);
        let errored_hash = Hash([0x22; 32]);
        let missing_hash = Hash([0x33; 32]);

        session
            .wallet
            .store()
            .update(|wtx| {
                set_vsp_ticket(
                    wtx,
                    &Hash32(confirmed_hash.0),
                    &UdbVspTicket {
                        fee_hash: Hash32([0xaa; 32]),
                        fee_tx_status: VSP_FEE_PROCESS_CONFIRMED,
                        vsp_host_id: 1,
                        host: b"https://testnet-vsp.jholdstock.uk/".to_vec(),
                        pub_key: vec![7u8; 32],
                    },
                )?;
                set_vsp_ticket(
                    wtx,
                    &Hash32(errored_hash.0),
                    &UdbVspTicket {
                        fee_hash: Hash32([0xbb; 32]),
                        fee_tx_status: VSP_FEE_PROCESS_ERRORED,
                        vsp_host_id: 1,
                        host: b"https://testnet-vsp.jholdstock.uk".to_vec(),
                        pub_key: vec![7u8; 32],
                    },
                )?;
                Ok::<(), PurseAnyError>(())
            })
            .expect("seed vsp ticket records");

        // Ensure the wallet is locked before reading VSP ticket status.
        session.lock();
        assert!(session.is_locked());

        assert_eq!(
            session.classify_ticket_vsp(confirmed_hash),
            ("testnet-vsp.jholdstock.uk".to_string(), true, true),
            "confirmed VSP ticket must report host and Paid while wallet is locked"
        );
        assert_eq!(
            session.classify_ticket_vsp(errored_hash),
            ("testnet-vsp.jholdstock.uk".to_string(), true, false),
            "errored VSP ticket must report host and Unpaid while wallet is locked"
        );
        assert_eq!(
            session.classify_ticket_vsp(missing_hash),
            ("No VSP".to_string(), false, false),
            "unregistered ticket must still report No VSP while wallet is locked"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_existing_reloads_persisted_auto_mix_from_disk_even_with_stale_entry() {
        let dir =
            std::env::temp_dir().join(format!("koban-stale-automix-meta-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Stale Entry AutoMix",
            NetworkKind::Testnet3,
            seed.bytes.as_bytes(),
            b"stale-meta-pass-123",
            false,
            None,
        )
        .unwrap();
        // Capture a stale WalletEntry from before enabling Automatic Privacy (mimics
        // AppState.wallets cached at startup before toggle_auto_mix).
        let stale_entry = session.entry().clone();
        assert!(!stale_entry.auto_mix);

        session.unlock("stale-meta-pass-123").unwrap();
        session.toggle_auto_mix().unwrap();
        assert!(session.snapshot().mix.enabled);
        drop(session);

        // Reopening with the stale entry must reload auto_mix=true from wallet.meta.
        let mut reopened = PurseSession::open_existing(stale_entry, false, None).unwrap();
        assert!(
            reopened.snapshot().mix.enabled,
            "open_existing must reload auto_mix=true from disk instead of trusting stale WalletEntry"
        );
        let backend = Arc::new(purse_wallet::ScriptedBackend::new());
        reopened.wallet.set_network_backend(Some(backend));
        reopened.unlock("stale-meta-pass-123").unwrap();
        let preview = reopened.preview_buy_tickets(1).unwrap();
        assert!(preview.mixing_enabled);
        assert_eq!(preview.source_account_name, "mixed");

        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn passport_prime_end_to_end_pairing_recovery_sign_message_and_balance() {
        let dir = std::env::temp_dir().join(format!("koban-passport-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());

        // Standard 12-word BIP-39 test vector (16 bytes of all-zero master entropy).
        let master_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        // 1. Recover from Passport Prime master seed (reproduces KeyOS GetAppSeed HMAC-SHA256).
        let mut recovered = PurseSession::restore_from_passport_seed_with_options(
            &registry,
            "Recovered Passport",
            NetworkKind::Testnet3,
            master_mnemonic,
            "vault-pass",
            None,
            b"local-pass-1234",
            false,
            None,
        )
        .unwrap();
        assert!(!recovered.is_passport_wallet());
        let recovered_xpub = recovered.account_xpub(0).unwrap();
        let recovered_addr0 = recovered.current_receive_address();
        let fp =
            account_fingerprint_from_xpub(koban_hw::HardwareNetwork::Testnet3, &recovered_xpub)
                .unwrap();
        let fp_hex = koban_hw::passport::format_fingerprint(fp);

        // 2. Pair a watch-only Passport Prime wallet from `.dcracct` JSON format.
        let dcracct_json = format!(
            r#"{{
                "format": "dcr-passport-account",
                "version": 1,
                "device": "Passport Prime",
                "network": "testnet3",
                "passphrase_active": true,
                "accounts": [{{
                    "index": 0,
                    "name": "Default",
                    "xpub": "{recovered_xpub}",
                    "fingerprint": "{fp_hex}"
                }}]
            }}"#
        );
        let paired = PurseSession::create_passport_wallet(
            &registry,
            "My Passport Prime",
            NetworkKind::Testnet3,
            &dcracct_json,
            false,
            None,
        )
        .unwrap();
        assert!(paired.is_passport_wallet());
        assert!(paired.is_hardware_wallet());
        assert_eq!(
            paired.current_receive_address(),
            recovered_addr0,
            "paired Passport Prime watch-only wallet and recovered master-seed wallet must derive identical address #0"
        );
        let hint = paired.passport_receive_verification_hint().unwrap();
        assert!(
            hint.contains("m/44'/1'/0'/0/0") && hint.contains(&recovered_addr0),
            "unexpected receive verification hint: {hint}"
        );

        // 3. Air-gapped Sign Message request -> signed by matching key -> verified by Koban.
        let msg = "Decred Passport Prime + Koban verification";
        let prepared_msg = paired
            .prepare_passport_sign_message(&recovered_addr0, msg)
            .unwrap();
        assert!(!prepared_msg.package().ur_frames.is_empty());
        assert!(
            prepared_msg.package().ur_frames[0].starts_with("UR:DCR-SIGN-MESSAGE/"),
            "expected UR:DCR-SIGN-MESSAGE frame"
        );
        recovered.unlock("local-pass-1234").unwrap();
        let real_sig_b64 = recovered.sign_message(&recovered_addr0, msg).unwrap();
        let verified_b64 = prepared_msg
            .verify_response(real_sig_b64.as_bytes())
            .unwrap();
        assert_eq!(verified_b64, real_sig_b64);

        // Tampered Base64 signature must be rejected.
        let mut bad_sig = BASE64_STD.decode(&real_sig_b64).unwrap();
        bad_sig[10] ^= 0xff;
        assert!(
            prepared_msg
                .verify_response(BASE64_STD.encode(&bad_sig).as_bytes())
                .is_err()
        );

        // 4. Companion Balance export (UR:DCR-BALANCE + balance.dcr text).
        let bal = paired.build_passport_balance_export(Some(2_050)).unwrap();
        assert_eq!(bal.suggested_filename, "balance.dcr");
        assert!(bal.ur_string.starts_with("UR:DCR-BALANCE/"));
        assert!(bal.text_payload.contains("version=1"));
        assert!(bal.text_payload.contains("network=testnet3"));
        assert!(bal.text_payload.contains(&format!("account_fp={fp_hex}")));
        assert!(bal.text_payload.contains("via=Koban"));

        drop(paired);
        drop(recovered);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manual_ticket_expiry_respects_stake_diff_windows_including_edge() {
        assert_eq!(manual_ticket_expiry(0, 144), 0);
        assert_eq!(manual_ticket_expiry(100, 144), 144);
        // At W - 2 (142), WindowState skips auto-buys; manual buys still get
        // the bounded window boundary (144) instead of 0.
        assert_eq!(manual_ticket_expiry(142, 144), 144);
        // At W - 1 (143), sdiff is already for the next interval [144, 288).
        assert_eq!(manual_ticket_expiry(143, 144), 288);
        assert_eq!(manual_ticket_expiry(144, 144), 288);
        // Simnet window size 16.
        assert_eq!(manual_ticket_expiry(20, 16), 32);
        assert_eq!(manual_ticket_expiry(30, 16), 32);
        assert_eq!(manual_ticket_expiry(31, 16), 48);
    }

    #[test]
    fn unmined_ticket_states_release_and_pr_lock_diagnostics() {
        use dcroxide_wire::{BlockHeader, MsgTx, OutPoint, TX_TREE_REGULAR, TxIn, TxOut};
        use purse_store::{HeaderBytes, MixPrLock, Outpoint as StoreOutpoint};
        use purse_udb::txstore::{BlockMeta, TxRecord as UdbTxRecord};

        let dir =
            std::env::temp_dir().join(format!("koban-issue3-ticket-states-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Issue3 Unmined Ticket States",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"issue3-pass-123",
            false,
            None,
        )
        .unwrap();
        session.unlock("issue3-pass-123").unwrap();

        let sdiff = 200_000_000i64;
        let addr = session
            .wallet
            .new_external_address(&Ctx::background(), 0, GapPolicy::Wrap)
            .unwrap();
        let (ver, pk) = addr.payment_script();
        let funding_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x5a; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 600_010_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 600_000_000,
                version: ver,
                pk_script: pk,
            }],
            ..MsgTx::default()
        };

        let mut prev = session.wallet.chain_params().genesis_hash;
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                for h in 1..=20u32 {
                    let hdr = BlockHeader {
                        version: 1,
                        prev_block: prev,
                        merkle_root: Hash::ZERO,
                        stake_root: Hash::ZERO,
                        vote_bits: 1,
                        final_state: [0; 6],
                        voters: 0,
                        fresh_stake: 0,
                        revocations: 0,
                        pool_size: 0,
                        bits: 0,
                        sbits: sdiff,
                        height: h,
                        size: 0,
                        timestamp: 1_700_000_000 + h * 10,
                        nonce: 0,
                        extra_data: [0; 32],
                        stake_version: 0,
                    };
                    let bh = hdr.block_hash();
                    let bh32 = Hash32(bh.0);
                    let bytes = HeaderBytes(hdr.serialize());
                    let meta = BlockMeta::from_header(&bh32, &bytes);
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                    if h == 1 {
                        let rec = UdbTxRecord::from_msg_tx(funding_tx.clone(), 1_700_000_010)?;
                        session
                            .wallet
                            .tx_store()
                            .insert_mined_tx(dbtx, &rec, &bh32)?;
                        session.wallet.tx_store().add_credit(
                            dbtx,
                            &rec,
                            Some(&meta),
                            0,
                            false,
                            0,
                        )?;
                    }
                    if h == 20 {
                        session
                            .wallet
                            .tx_store()
                            .update_processed_txs_block_marker(dbtx, &bh32)?;
                    }
                    prev = bh;
                }
                Ok(())
            })
            .unwrap();

        let backend = Arc::new(purse_wallet::ScriptedBackend::new());
        session.wallet.set_network_backend(Some(backend.clone()));

        // 1. Manual ticket purchase must set bounded window-boundary expiry (32 on simnet at h=20)
        //    and display as Unmined (never Immature) until confirmed.
        let (prepared, _cancel) = session.prepare_buy_tickets(1).unwrap();
        let outcome = prepared.execute(|_| {}).unwrap();
        assert_eq!(outcome.bought, 1);
        assert_eq!(outcome.rejected, 0);
        session.apply_ticket_purchase(outcome);

        let snap = session.snapshot();
        assert_eq!(snap.tickets.len(), 1);
        let tk = &snap.tickets[0];
        assert_eq!(
            tk.status,
            TicketStatus::Unmined,
            "unmined ticket must not be mislabeled as Immature"
        );
        assert!(!tk.can_release);
        let tk_hash_str = tk.full_hash.clone();
        let tk_hash = Hash::from_str(&tk_hash_str).unwrap();
        let tx_expiry = session
            .wallet
            .store()
            .view(|tx| {
                let mut r = tx;
                Ok::<u32, PurseAnyError>(
                    session
                        .wallet
                        .tx_store()
                        .tx_details(&mut r, &Hash32(tk_hash.0))?
                        .record
                        .msg_tx()
                        .expiry,
                )
            })
            .unwrap();
        assert_eq!(
            tx_expiry, 24,
            "manual ticket purchase at simnet height 20 (window size 8) must set expiry to window boundary 24"
        );
        assert!(
            session.release_unmined_ticket(&tk_hash_str).is_err(),
            "healthy awaiting-confirmation unmined ticket must refuse release"
        );

        // 2. Recording a VSP CANNOT_BROADCAST_TICKET error flips status to NotAccepted
        //    with Release action, without polluting immature/active VSP counts.
        session.note_ticket_fee_retry_error(
            &tk_hash_str,
            "Ticket was not accepted by the network (VSP reported: ticket transaction could not be broadcast)",
        );
        let snap_rej = session.snapshot();
        assert_eq!(snap_rej.tickets.len(), 1);
        assert_eq!(snap_rej.tickets[0].status, TicketStatus::NotAccepted);
        assert!(snap_rej.tickets[0].can_release);
        assert_eq!(
            snap_rej.tickets[0].status_detail.as_deref(),
            Some("Not accepted by network")
        );
        assert_eq!(snap_rej.staking.immature_ticket_count, 0);
        assert_eq!(snap_rej.staking.active_unregistered_count, 0);

        let release_msg = session
            .release_unmined_ticket(&tk_hash_str)
            .expect("releasing NotAccepted unmined ticket must succeed");
        assert!(
            release_msg.contains("orphaned split"),
            "expected orphaned split mention in release toast, got: {release_msg}"
        );
        let snap_after_release = session.snapshot();
        assert!(snap_after_release.tickets.is_empty());
        assert_eq!(snap_after_release.balances.spendable, Atoms(600_000_000));

        // 3. Buy a second ticket (expiry 24), advance chain to height 23 (tip + 1 == 24),
        //    verify Expired status + Release button, and release it.
        let (prepared2, _cancel2) = session.prepare_buy_tickets(1).unwrap();
        let outcome2 = prepared2.execute(|_| {}).unwrap();
        session.apply_ticket_purchase(outcome2);
        let tk2_hash_str = session.snapshot().tickets[0].full_hash.clone();

        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                for h in 21..=23u32 {
                    let hdr = BlockHeader {
                        version: 1,
                        prev_block: prev,
                        merkle_root: Hash::ZERO,
                        stake_root: Hash::ZERO,
                        vote_bits: 1,
                        final_state: [0; 6],
                        voters: 0,
                        fresh_stake: 0,
                        revocations: 0,
                        pool_size: 0,
                        bits: 0,
                        sbits: sdiff,
                        height: h,
                        size: 0,
                        timestamp: 1_700_000_000 + h * 10,
                        nonce: 0,
                        extra_data: [0; 32],
                        stake_version: 0,
                    };
                    let bh = hdr.block_hash();
                    let bh32 = Hash32(bh.0);
                    let bytes = HeaderBytes(hdr.serialize());
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                    if h == 23 {
                        session
                            .wallet
                            .tx_store()
                            .update_processed_txs_block_marker(dbtx, &bh32)?;
                    }
                    prev = bh;
                }
                Ok(())
            })
            .unwrap();
        session.invalidate_snapshot();

        let snap_exp = session.snapshot();
        assert_eq!(snap_exp.tickets.len(), 1);
        assert_eq!(snap_exp.tickets[0].status, TicketStatus::Expired);
        assert!(snap_exp.tickets[0].can_release);
        assert_eq!(
            snap_exp.tickets[0].status_detail.as_deref(),
            Some("Expired at #24")
        );
        session
            .release_unmined_ticket(&tk2_hash_str)
            .expect("releasing Expired unmined ticket must succeed");
        assert!(session.snapshot().tickets.is_empty());

        // 4. Persist a live StakeShuffle++ PR lock on the funding UTXO with mixing off:
        //    both preview_buy_tickets and prepare_send_dcr_from_account must explain the
        //    live PR reservation and its expiry block.
        let funding_op = OutPoint {
            hash: funding_tx.tx_hash(),
            index: 0,
            tree: TX_TREE_REGULAR,
        };
        session
            .wallet
            .store()
            .update(|wtx| {
                wtx.set_mix_pr_locks(&[MixPrLock {
                    outpoint: StoreOutpoint {
                        hash: Hash32(funding_op.hash.0),
                        index: funding_op.index,
                    },
                    expiry: 50,
                }])
            })
            .unwrap();
        let entry = session.entry().clone();
        drop(session);

        let mut reopened = PurseSession::open_existing(entry, false, None).unwrap();
        reopened.wallet.set_network_backend(Some(backend));
        reopened.unlock("issue3-pass-123").unwrap();

        let preview = reopened.preview_buy_tickets(1).unwrap();
        let val_err = preview
            .validation_error
            .expect("PR-locked UTXO must block unmixed ticket preview with explanation");
        assert!(
            val_err.contains("StakeShuffle++ pair request") && val_err.contains("#50"),
            "expected PR-lock expiry explanation in ticket preview, got: {val_err}"
        );

        let recip = reopened
            .wallet
            .new_external_address(&Ctx::background(), 0, GapPolicy::Wrap)
            .unwrap()
            .to_string();
        let send_err = reopened
            .prepare_send_dcr_from_account(&recip, "1.0", "", Some(0), None)
            .err()
            .expect("PR-locked UTXO must fail send with PR-lock explanation");
        assert!(
            send_err.contains("StakeShuffle++ pair request") && send_err.contains("#50"),
            "expected PR-lock expiry explanation in send error, got: {send_err}"
        );

        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_last_zero_recovers_vote_and_one_time_rescan_retries_after_interruption() {
        use dcroxide_wire::{
            BlockHeader, MsgBlock, MsgTx, OutPoint, TX_TREE_REGULAR, TX_TREE_STAKE, TxIn, TxOut,
        };
        use purse_errors::{AnyError as PError, Kind as PKind, e as purse_e};
        use purse_store::HeaderBytes;
        use purse_udb::txstore::{BlockMeta, TxRecord as UdbTxRecord};
        use purse_wallet::{FilterProof, MixMessage, RescanSave};

        /// Test `NetworkBackend` modeling real SPV `blockcf2` filter matching:
        /// `load_tx_filter` records watched address payment scripts, and a block
        /// containing an `SSGen` vote only matches if the vote's reward script
        /// (with `OP_SSGEN` stripped, matching `blockcf2`) is currently watched.
        struct SpvVoteFilterBackend {
            watched_scripts: Mutex<HashSet<Vec<u8>>>,
            block_txs: Mutex<HashMap<Hash, Vec<MsgTx>>>,
            raw_block_txs: Mutex<HashMap<Hash, Vec<MsgTx>>>,
            fail_rescan: AtomicBool,
            rescan_calls: AtomicU64,
        }

        impl SpvVoteFilterBackend {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    watched_scripts: Mutex::new(HashSet::new()),
                    block_txs: Mutex::new(HashMap::new()),
                    raw_block_txs: Mutex::new(HashMap::new()),
                    fail_rescan: AtomicBool::new(false),
                    rescan_calls: AtomicU64::new(0),
                })
            }

            fn matches_ssgen_reward(&self, vote_tx: &MsgTx) -> bool {
                let watched = self.watched_scripts.lock().unwrap();
                vote_tx.tx_out.iter().any(|out| {
                    out.pk_script.first().copied() == Some(dcroxide_txscript::OP_SSGEN)
                        && watched.contains(&out.pk_script[1..])
                })
            }
        }

        impl NetworkBackend for SpvVoteFilterBackend {
            fn blocks(&self, _ctx: &Ctx, _hashes: &[Hash]) -> Result<Vec<MsgBlock>, PError> {
                Ok(Vec::new())
            }
            fn cfilters_v2(
                &self,
                _ctx: &Ctx,
                _hashes: &[Hash],
            ) -> Result<Vec<FilterProof>, PError> {
                Ok(Vec::new())
            }
            fn publish_transactions(&self, _ctx: &Ctx, _txs: &[MsgTx]) -> Result<(), PError> {
                Ok(())
            }
            fn publish_mix_messages(&self, _ctx: &Ctx, _msgs: &[MixMessage]) -> Result<(), PError> {
                Ok(())
            }
            fn load_tx_filter(
                &self,
                _ctx: &Ctx,
                reload: bool,
                addrs: &[Address],
                _outpoints: &[OutPoint],
            ) -> Result<(), PError> {
                let mut watched = self.watched_scripts.lock().unwrap();
                if reload {
                    watched.clear();
                }
                for addr in addrs {
                    let (_, script) = addr.payment_script();
                    watched.insert(script);
                }
                Ok(())
            }
            fn rescan(
                &self,
                ctx: &Ctx,
                blocks: &[Hash],
                save: &mut RescanSave<'_>,
            ) -> Result<(), PError> {
                self.rescan_calls.fetch_add(1, Ordering::AcqRel);
                if self.fail_rescan.load(Ordering::Acquire) {
                    return Err(
                        purse_e!(PKind::Io, "simulated peer disconnect during rescan").into(),
                    );
                }
                if let Some(err) = ctx.err() {
                    return Err(err);
                }
                let map = self.block_txs.lock().unwrap().clone();
                let raw_map = self.raw_block_txs.lock().unwrap().clone();
                for bh in blocks {
                    if let Some(txs) = raw_map.get(bh) {
                        save(bh, txs)?;
                    }
                    if let Some(txs) = map.get(bh) {
                        let matched: Vec<MsgTx> = txs
                            .iter()
                            .filter(|tx| self.matches_ssgen_reward(tx))
                            .cloned()
                            .collect();
                        if !matched.is_empty() {
                            save(bh, &matched)?;
                        }
                    }
                }
                Ok(())
            }
            fn stake_difficulty(&self, _ctx: &Ctx) -> Result<Amount, PError> {
                Ok(Amount(200_000_000))
            }
            fn synced(&self, _ctx: &Ctx) -> (bool, i32) {
                (true, 28)
            }
            fn wrap_context(&self, ctx: &Ctx) -> (Ctx, Cancel) {
                ctx.with_cancel()
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "koban-issue2-watch-last-zero-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Issue2 WatchLastZero",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"issue2-pass-123",
            false,
            None,
        )
        .unwrap();
        assert_eq!(
            session.wallet.watch_last(),
            0,
            "default_wallet_config() must set watch_last = 0"
        );
        assert!(
            watch_all_rescan_marker_exists(&session.entry().dir_path),
            "newly created wallet starts with watch_last = 0 and stamps completion marker"
        );
        session.unlock("issue2-pass-123").unwrap();

        let sdiff = 200_000_000i64;
        let fund_addr = session
            .wallet
            .new_external_address(&Ctx::background(), 0, GapPolicy::Wrap)
            .unwrap();
        let (f_ver, f_pk) = fund_addr.payment_script();
        let funding_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x33; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 600_010_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 600_000_000,
                version: f_ver,
                pk_script: f_pk,
            }],
            ..MsgTx::default()
        };

        let pow_bits = session.wallet.chain_params().pow_limit_bits;
        let make_hdr = |prev: Hash, height: u32, ts: u32| BlockHeader {
            version: 1,
            prev_block: prev,
            merkle_root: Hash::ZERO,
            stake_root: Hash::ZERO,
            vote_bits: 1,
            final_state: [0; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits: pow_bits,
            sbits: sdiff,
            height,
            size: 0,
            timestamp: ts,
            nonce: 0,
            extra_data: [0; 32],
            stake_version: 0,
        };

        let mut prev = session.wallet.chain_params().genesis_hash;
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                for h in 1..=10u32 {
                    let hdr = make_hdr(prev, h, 1_700_000_000 + h * 300);
                    let bh = hdr.block_hash();
                    let bh32 = Hash32(bh.0);
                    let bytes = HeaderBytes(hdr.serialize());
                    let meta = BlockMeta::from_header(&bh32, &bytes);
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                    if h == 1 {
                        let rec = UdbTxRecord::from_msg_tx(funding_tx.clone(), 1_700_000_300)?;
                        session
                            .wallet
                            .tx_store()
                            .insert_mined_tx(dbtx, &rec, &bh32)?;
                        session.wallet.tx_store().add_credit(
                            dbtx,
                            &rec,
                            Some(&meta),
                            0,
                            false,
                            0,
                        )?;
                    }
                    if h == 10 {
                        session
                            .wallet
                            .tx_store()
                            .update_processed_txs_block_marker(dbtx, &bh32)?;
                    }
                    prev = bh;
                }
                Ok(())
            })
            .unwrap();

        let spv_backend = SpvVoteFilterBackend::new();
        session
            .wallet
            .set_network_backend(Some(spv_backend.clone()));

        // 1. Buy a real ticket (its commitment/reward address is an early internal address).
        let (prepared, _cancel) = session.prepare_buy_tickets(1).unwrap();
        let outcome = prepared.execute(|_| {}).unwrap();
        assert_eq!(outcome.bought, 1);
        session.apply_ticket_purchase(outcome);

        let tk_hash_str = session.snapshot().tickets[0].full_hash.clone();
        let tk_hash = Hash::from_str(&tk_hash_str).unwrap();
        let reward_addr = session
            .wallet
            .new_vsp_ticket(tk_hash)
            .unwrap()
            .commitment_addr()
            .clone();
        let (_, reward_p2pkh) = reward_addr.payment_script();

        // Mine the split + ticket at block 11 and advance through maturity (simnet = 16) to height 27.
        let unmined_txs = session.wallet.unmined_transactions().unwrap();
        let mut block11_hdr = make_hdr(prev, 11, 1_700_000_000 + 11 * 300);
        block11_hdr.fresh_stake = 1;
        let block11_hash = block11_hdr.block_hash();
        spv_backend
            .raw_block_txs
            .lock()
            .unwrap()
            .insert(block11_hash, unmined_txs);
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                let b11_h32 = Hash32(block11_hash.0);
                let b11_bytes = HeaderBytes(block11_hdr.serialize());
                session.wallet.tx_store().extend_main_chain(
                    dbtx,
                    &b11_bytes,
                    &b11_h32,
                    Some(&[]),
                )?;
                prev = block11_hash;
                for h in 12..=28u32 {
                    let hdr = make_hdr(prev, h, 1_700_000_000 + h * 300);
                    let bh = hdr.block_hash();
                    let bh32 = Hash32(bh.0);
                    let bytes = HeaderBytes(hdr.serialize());
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                    prev = bh;
                }
                Ok(())
            })
            .unwrap();
        session
            .wallet
            .rescan_from_height(&Ctx::background(), &*spv_backend, 11)
            .unwrap();
        session.invalidate_snapshot();
        assert_eq!(session.snapshot().tickets[0].status, TicketStatus::Live);

        // 2. Advance the internal branch by > 40 addresses (50 change addresses),
        //    pushing the ticket's reward address far outside the old `watch_last: 20` window.
        for _ in 0..50 {
            let _ = session
                .wallet
                .new_change_address(&Ctx::background(), 0)
                .unwrap();
        }

        // Build the SSGen vote tx spending the ticket and paying the early commitment address.
        let vote_reward_atoms = 10_000_000i64;
        let mut block_ref = vec![0x6a, 0x24];
        block_ref.extend_from_slice(&prev.0);
        block_ref.extend_from_slice(&28u32.to_le_bytes());
        let mut ssgen_pk = Vec::with_capacity(1 + reward_p2pkh.len());
        ssgen_pk.push(dcroxide_txscript::OP_SSGEN);
        ssgen_pk.extend_from_slice(&reward_p2pkh);
        let vote_tx = MsgTx {
            version: 1,
            tx_in: vec![
                TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    value_in: vote_reward_atoms,
                    block_height: 0,
                    block_index: u32::MAX,
                    signature_script: vec![0x00, 0x00],
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: tk_hash,
                        index: 0,
                        tree: TX_TREE_STAKE,
                    },
                    sequence: u32::MAX,
                    value_in: sdiff,
                    block_height: 11,
                    block_index: 0,
                    signature_script: Vec::new(),
                },
            ],
            tx_out: vec![
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: block_ref,
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: vec![0x6a, 0x02, 0x01, 0x00],
                },
                TxOut {
                    value: sdiff + vote_reward_atoms,
                    version: 0,
                    pk_script: ssgen_pk,
                },
            ],
            ..MsgTx::default()
        };

        // 3. Reopen wallet; simulate SPV startup filter load (`watch_last: 0`),
        //    verify the vote's early reward address IS watched, connect block 28,
        //    and assert the ticket flips to Voted.
        let entry = session.entry().clone();
        drop(session);

        // Save a copy of the pre-vote wallet dir to test one-time recovery rescan below.
        let recovery_dir = dir.join("recovery-copy");
        fs::create_dir_all(&recovery_dir).unwrap();
        fs::copy(
            entry.dir_path.join("wallet.redb"),
            recovery_dir.join("wallet.redb"),
        )
        .unwrap();
        fs::copy(
            entry.dir_path.join("wallet.meta"),
            recovery_dir.join("wallet.meta"),
        )
        .unwrap();

        let reopened = PurseSession::open_existing(entry.clone(), false, None).unwrap();
        let backend_live = SpvVoteFilterBackend::new();
        reopened
            .wallet
            .set_network_backend(Some(backend_live.clone()));
        reopened
            .wallet
            .load_active_data_filters(&Ctx::background(), &*backend_live, true)
            .unwrap();
        assert!(
            backend_live.matches_ssgen_reward(&vote_tx),
            "after advancing internal branch >40 addresses and reopening, watch_last=0 must still watch the ticket reward address"
        );

        let block29_hdr = make_hdr(prev, 29, 1_700_000_000 + 29 * 300);
        let block29_hash = block29_hdr.block_hash();
        // Attach block 29 and deliver the vote transaction ONLY because SPV filter matched
        // the watched early commitment address.
        backend_live
            .block_txs
            .lock()
            .unwrap()
            .insert(block29_hash, vec![vote_tx.clone()]);
        reopened
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                let bh32 = Hash32(block29_hash.0);
                let bytes = HeaderBytes(block29_hdr.serialize());
                reopened
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                Ok(())
            })
            .unwrap();
        reopened
            .wallet
            .rescan_from_height(&Ctx::background(), &*backend_live, 29)
            .unwrap();
        reopened.invalidate_snapshot();
        let snap_voted = reopened.snapshot();
        assert_eq!(
            snap_voted.tickets[0].status,
            TicketStatus::Voted,
            "connecting the vote block after restart must mark the ticket Voted"
        );
        assert_eq!(snap_voted.staking.live_ticket_count, 0);
        assert_eq!(snap_voted.staking.statistics.voted_tickets, 1);
        drop(reopened);

        // 4. Test one-time recovery rescan on an upgraded existing wallet (NO marker file)
        //    that ALREADY synced block 29's header without noticing the vote, AND has a
        //    pending time birthday to resolve first.
        let mut recovery_entry = entry;
        recovery_entry.dir_path = recovery_dir.clone();
        assert!(
            !watch_all_rescan_marker_exists(&recovery_dir),
            "upgraded existing wallet starts without watch_all_rescan_v1.done marker"
        );
        let upgraded = PurseSession::open_existing(recovery_entry, false, None).unwrap();
        // Record block 29 header WITHOUT the vote tx (simulates missed vote under old watch_last=20).
        upgraded
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                let bh32 = Hash32(block29_hash.0);
                let bytes = HeaderBytes(block29_hdr.serialize());
                upgraded
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                upgraded
                    .wallet
                    .tx_store()
                    .update_processed_txs_block_marker(dbtx, &bh32)?;
                Ok(())
            })
            .unwrap();
        // Set a pending time birthday around block 5 to verify resolution before rescanning.
        upgraded
            .wallet
            .set_birth_state(&BirthState {
                set_from_height: false,
                set_from_time: true,
                hash: Hash32::default(),
                height: 0,
                time: 1_700_000_000 + 5 * 300,
            })
            .unwrap();
        upgraded.invalidate_snapshot();
        assert_eq!(
            upgraded.snapshot().tickets[0].status,
            TicketStatus::Live,
            "ticket must still appear Live before recovery rescan"
        );

        let recovery_backend = SpvVoteFilterBackend::new();
        recovery_backend
            .block_txs
            .lock()
            .unwrap()
            .insert(block29_hash, vec![vote_tx]);
        upgraded
            .wallet
            .set_network_backend(Some(recovery_backend.clone()));

        // (a) Simulate an interrupted rescan -> returns Err and MUST NOT write completion marker.
        recovery_backend.fail_rescan.store(true, Ordering::Release);
        let err = run_watch_all_recovery_rescan_once(
            &Ctx::background(),
            &recovery_dir,
            &upgraded.wallet,
            &upgraded.sync_state,
            &upgraded.snapshot_gen,
            &upgraded.rescan_in_progress,
            None,
        )
        .unwrap_err();
        assert!(
            err.contains("simulated peer disconnect"),
            "unexpected err: {err}"
        );
        assert!(
            !watch_all_rescan_marker_exists(&recovery_dir),
            "interrupted recovery rescan must not write marker so it retries on next run"
        );

        // (b) Retry after transient error clears -> resolves time birthday, reloads filters
        //     with watch_last=0, recovers the missed vote, and writes the marker.
        recovery_backend.fail_rescan.store(false, Ordering::Release);
        let ran = run_watch_all_recovery_rescan_once(
            &Ctx::background(),
            &recovery_dir,
            &upgraded.wallet,
            &upgraded.sync_state,
            &upgraded.snapshot_gen,
            &upgraded.rescan_in_progress,
            None,
        )
        .unwrap();
        assert!(ran, "retried recovery rescan must execute and succeed");
        assert!(
            watch_all_rescan_marker_exists(&recovery_dir),
            "completed recovery rescan must persist marker"
        );
        let resolved_birth = upgraded.wallet.birth_state().unwrap().unwrap();
        assert!(
            !resolved_birth.set_from_time
                && resolved_birth.height > 0
                && resolved_birth.height <= 5,
            "pending time birthday must be resolved before rescanning, got: {resolved_birth:?}"
        );
        upgraded.invalidate_snapshot();
        assert_eq!(
            upgraded.snapshot().tickets[0].status,
            TicketStatus::Voted,
            "one-time recovery rescan must recover the missed vote"
        );

        // (c) Subsequent invocation sees the marker and does NOT rescan again.
        let calls_before = recovery_backend.rescan_calls.load(Ordering::Acquire);
        let ran_again = run_watch_all_recovery_rescan_once(
            &Ctx::background(),
            &recovery_dir,
            &upgraded.wallet,
            &upgraded.sync_state,
            &upgraded.snapshot_gen,
            &upgraded.rescan_in_progress,
            None,
        )
        .unwrap();
        assert!(
            !ran_again,
            "completed wallet must not run recovery rescan twice"
        );
        assert_eq!(
            recovery_backend.rescan_calls.load(Ordering::Acquire),
            calls_before
        );

        // 5. Verify parse_rescan_from_input handles blank (birthday), explicit height,
        //    ahead-of-tip rejection, and YYYY-MM-DD date lookup.
        let (h_blank, lbl_blank) = parse_rescan_from_input("", &upgraded.wallet).unwrap();
        assert_eq!(h_blank, resolved_birth.height as i32);
        assert!(lbl_blank.contains("wallet birthday"));

        let (h_exact, lbl_exact) = parse_rescan_from_input("#10", &upgraded.wallet).unwrap();
        assert_eq!(h_exact, 10);
        assert_eq!(lbl_exact, "block #10");

        let ahead_err = parse_rescan_from_input("999999", &upgraded.wallet).unwrap_err();
        assert!(ahead_err.contains("ahead of synced chain tip"));

        let (h_date, _) = parse_rescan_from_input("2023-11-15", &upgraded.wallet).unwrap();
        assert!((0..=29).contains(&h_date));

        drop(upgraded);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mix_idle_status_note_distinguishes_locked_tickets_from_unconfirmed_coins() {
        use dcroxide_wire::{BlockHeader, MsgBlock, MsgTx, OutPoint, TX_TREE_REGULAR, TxIn, TxOut};
        use purse_errors::AnyError as PError;
        use purse_store::HeaderBytes;
        use purse_udb::txstore::{BlockMeta, TxRecord as UdbTxRecord};
        use purse_wallet::{FilterProof, MixMessage, RescanSave};

        struct MineOnceBackend {
            block_txs: Mutex<HashMap<Hash, Vec<MsgTx>>>,
        }
        impl NetworkBackend for MineOnceBackend {
            fn blocks(&self, _ctx: &Ctx, _hashes: &[Hash]) -> Result<Vec<MsgBlock>, PError> {
                Ok(Vec::new())
            }
            fn cfilters_v2(
                &self,
                _ctx: &Ctx,
                _hashes: &[Hash],
            ) -> Result<Vec<FilterProof>, PError> {
                Ok(Vec::new())
            }
            fn publish_transactions(&self, _ctx: &Ctx, _txs: &[MsgTx]) -> Result<(), PError> {
                Ok(())
            }
            fn publish_mix_messages(&self, _ctx: &Ctx, _msgs: &[MixMessage]) -> Result<(), PError> {
                Ok(())
            }
            fn load_tx_filter(
                &self,
                _ctx: &Ctx,
                _reload: bool,
                _addrs: &[Address],
                _outpoints: &[OutPoint],
            ) -> Result<(), PError> {
                Ok(())
            }
            fn rescan(
                &self,
                _ctx: &Ctx,
                blocks: &[Hash],
                save: &mut RescanSave<'_>,
            ) -> Result<(), PError> {
                let map = self.block_txs.lock().unwrap().clone();
                for bh in blocks {
                    if let Some(txs) = map.get(bh) {
                        save(bh, txs)?;
                    }
                }
                Ok(())
            }
            fn stake_difficulty(&self, _ctx: &Ctx) -> Result<Amount, PError> {
                Ok(Amount(200_000_000))
            }
            fn synced(&self, _ctx: &Ctx) -> (bool, i32) {
                (true, 9)
            }
            fn wrap_context(&self, ctx: &Ctx) -> (Ctx, Cancel) {
                ctx.with_cancel()
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "koban-issue2-mix-status-note-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Issue2 Mix Status",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"issue2-mix-pass-123",
            false,
            None,
        )
        .unwrap();
        session.unlock("issue2-mix-pass-123").unwrap();

        let sdiff = 200_000_000i64;
        let fund_addr = session
            .wallet
            .new_external_address(&Ctx::background(), 0, GapPolicy::Wrap)
            .unwrap();
        let (f_ver, f_pk) = fund_addr.payment_script();
        // Fund with exact amount for 1 ticket + split/ticket fee (leaving change below dust so
        // no spendable change output is created and 100% of balance is locked in the ticket).
        let funding_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x44; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 200_010_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 200_006_000,
                version: f_ver,
                pk_script: f_pk.clone(),
            }],
            ..MsgTx::default()
        };

        let pow_bits = session.wallet.chain_params().pow_limit_bits;
        let make_hdr = |prev: Hash, height: u32| BlockHeader {
            version: 1,
            prev_block: prev,
            merkle_root: Hash::ZERO,
            stake_root: Hash::ZERO,
            vote_bits: 1,
            final_state: [0; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits: pow_bits,
            sbits: sdiff,
            height,
            size: 0,
            timestamp: 1_700_000_000 + height * 10,
            nonce: 0,
            extra_data: [0; 32],
            stake_version: 0,
        };

        let mut prev = session.wallet.chain_params().genesis_hash;
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                for h in 1..=5u32 {
                    let hdr = make_hdr(prev, h);
                    let bh = hdr.block_hash();
                    let bh32 = Hash32(bh.0);
                    let bytes = HeaderBytes(hdr.serialize());
                    let meta = BlockMeta::from_header(&bh32, &bytes);
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                    if h == 1 {
                        let rec = UdbTxRecord::from_msg_tx(funding_tx.clone(), 1_700_000_010)?;
                        session
                            .wallet
                            .tx_store()
                            .insert_mined_tx(dbtx, &rec, &bh32)?;
                        session.wallet.tx_store().add_credit(
                            dbtx,
                            &rec,
                            Some(&meta),
                            0,
                            false,
                            0,
                        )?;
                    }
                    if h == 5 {
                        session
                            .wallet
                            .tx_store()
                            .update_processed_txs_block_marker(dbtx, &bh32)?;
                    }
                    prev = bh;
                }
                Ok(())
            })
            .unwrap();

        let backend = Arc::new(MineOnceBackend {
            block_txs: Mutex::new(HashMap::new()),
        });
        session.wallet.set_network_backend(Some(backend.clone()));

        // Buy 1 ticket so all of account 0's balance is locked in tickets (and sweep/mine it).
        let (prepared, _cancel) = session.prepare_buy_tickets(1).unwrap();
        let outcome = prepared.execute(|_| {}).unwrap();
        session.apply_ticket_purchase(outcome);

        // Mine the split + ticket at block 6 and advance to block 8 so any change is >= 2 confs.
        let unmined_txs = session.wallet.unmined_transactions().unwrap();
        let hdr6 = make_hdr(prev, 6);
        let bh6 = hdr6.block_hash();
        backend.block_txs.lock().unwrap().insert(bh6, unmined_txs);
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                let bh6_32 = Hash32(bh6.0);
                let bytes6 = HeaderBytes(hdr6.serialize());
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes6, &bh6_32, Some(&[]))?;
                prev = bh6;
                for h in 7..=8u32 {
                    let hdr = make_hdr(prev, h);
                    let bh = hdr.block_hash();
                    let bh32 = Hash32(bh.0);
                    let bytes = HeaderBytes(hdr.serialize());
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                    prev = bh;
                }
                Ok(())
            })
            .unwrap();
        session
            .wallet
            .rescan_from_height(&Ctx::background(), &*backend, 6)
            .unwrap();

        // Case A: Only unavailable funds are locked in tickets (zero regular unconfirmed coins).
        let note_tickets = mix_idle_status_note(&session.wallet, &[0]);
        assert!(
            !note_tickets.to_ascii_lowercase().contains("confirmations"),
            "mix status must not say waiting for confirmations when funds are locked in tickets; got: {note_tickets}"
        );
        assert_eq!(note_tickets, "Coins locked in tickets, nothing to mix");

        // Case B: Mine a regular 1-conf deposit (>= min_mix) at block 9 -> MUST report
        // waiting for 2 block confirmations.
        let fresh_deposit = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x88; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 100_010_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 100_000_000,
                version: f_ver,
                pk_script: f_pk,
            }],
            ..MsgTx::default()
        };
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                let hdr9 = make_hdr(prev, 9);
                let bh9 = hdr9.block_hash();
                let bh9_32 = Hash32(bh9.0);
                let bytes9 = HeaderBytes(hdr9.serialize());
                let meta9 = BlockMeta::from_header(&bh9_32, &bytes9);
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes9, &bh9_32, Some(&[]))?;
                let rec = UdbTxRecord::from_msg_tx(fresh_deposit, 1_700_000_090)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mined_tx(dbtx, &rec, &bh9_32)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec, Some(&meta9), 0, false, 0)?;
                session
                    .wallet
                    .tx_store()
                    .update_processed_txs_block_marker(dbtx, &bh9_32)?;
                prev = bh9;
                Ok(())
            })
            .unwrap();

        let note_unconf = mix_idle_status_note(&session.wallet, &[0]);
        assert_eq!(note_unconf, "Waiting for 2 block confirmations to mix");

        // Case C: Mine a tiny dust output (< min_mix) and confirm it past 2 confs
        // -> reports below min CoinJoin size (never confirmations).
        let dust_acct = session
            .wallet
            .next_account(&Ctx::background(), b"dusttest")
            .unwrap();
        let dust_addr = session
            .wallet
            .new_external_address(&Ctx::background(), dust_acct, GapPolicy::Wrap)
            .unwrap();
        let (d_ver, d_pk) = dust_addr.payment_script();
        let dust_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x99; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 100_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 50_000,
                version: d_ver,
                pk_script: d_pk,
            }],
            ..MsgTx::default()
        };
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                let hdr10 = make_hdr(prev, 10);
                let bh10 = hdr10.block_hash();
                let bh10_32 = Hash32(bh10.0);
                let bytes10 = HeaderBytes(hdr10.serialize());
                let meta10 = BlockMeta::from_header(&bh10_32, &bytes10);
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes10, &bh10_32, Some(&[]))?;
                let rec = UdbTxRecord::from_msg_tx(dust_tx, 1_700_000_100)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mined_tx(dbtx, &rec, &bh10_32)?;
                session.wallet.tx_store().add_credit(
                    dbtx,
                    &rec,
                    Some(&meta10),
                    0,
                    false,
                    dust_acct,
                )?;
                let hdr11 = make_hdr(bh10, 11);
                let bh11 = hdr11.block_hash();
                let bh11_32 = Hash32(bh11.0);
                let bytes11 = HeaderBytes(hdr11.serialize());
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes11, &bh11_32, Some(&[]))?;
                session
                    .wallet
                    .tx_store()
                    .update_processed_txs_block_marker(dbtx, &bh11_32)?;
                Ok(())
            })
            .unwrap();
        let note_dust = mix_idle_status_note(&session.wallet, &[dust_acct]);
        assert!(
            note_dust.contains("below min CoinJoin size"),
            "expected min CoinJoin size note for confirmed dust, got: {note_dust}"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ticket_immature_missed_and_revocation_txs_are_classified_accurately() {
        use dcroxide_wire::{
            BlockHeader, MsgBlock, MsgTx, OutPoint, TX_TREE_REGULAR, TX_TREE_STAKE, TxIn, TxOut,
        };
        use purse_errors::AnyError as PError;
        use purse_store::HeaderBytes;
        use purse_udb::txstore::{BlockMeta, TxRecord as UdbTxRecord};
        use purse_wallet::{FilterProof, MixMessage, RescanSave};

        const OP_SSRTX: u8 = 0xbc;

        struct ScriptedBlocksBackend {
            block_txs: Mutex<HashMap<Hash, Vec<MsgTx>>>,
        }
        impl NetworkBackend for ScriptedBlocksBackend {
            fn blocks(&self, _ctx: &Ctx, _hashes: &[Hash]) -> Result<Vec<MsgBlock>, PError> {
                Ok(Vec::new())
            }
            fn cfilters_v2(
                &self,
                _ctx: &Ctx,
                _hashes: &[Hash],
            ) -> Result<Vec<FilterProof>, PError> {
                Ok(Vec::new())
            }
            fn publish_transactions(&self, _ctx: &Ctx, _txs: &[MsgTx]) -> Result<(), PError> {
                Ok(())
            }
            fn publish_mix_messages(&self, _ctx: &Ctx, _msgs: &[MixMessage]) -> Result<(), PError> {
                Ok(())
            }
            fn load_tx_filter(
                &self,
                _ctx: &Ctx,
                _reload: bool,
                _addrs: &[Address],
                _outpoints: &[OutPoint],
            ) -> Result<(), PError> {
                Ok(())
            }
            fn rescan(
                &self,
                _ctx: &Ctx,
                blocks: &[Hash],
                save: &mut RescanSave<'_>,
            ) -> Result<(), PError> {
                let map = self.block_txs.lock().unwrap().clone();
                for bh in blocks {
                    if let Some(txs) = map.get(bh) {
                        save(bh, txs)?;
                    }
                }
                Ok(())
            }
            fn stake_difficulty(&self, _ctx: &Ctx) -> Result<Amount, PError> {
                Ok(Amount(200_000_000))
            }
            fn synced(&self, _ctx: &Ctx) -> (bool, i32) {
                (true, 24)
            }
            fn wrap_context(&self, ctx: &Ctx) -> (Ctx, Cancel) {
                ctx.with_cancel()
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "koban-issue4-ticket-lifecycle-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Issue4 Ticket Lifecycle",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"issue4-pass-123",
            false,
            None,
        )
        .unwrap();
        session.unlock("issue4-pass-123").unwrap();

        let sdiff = 200_000_000i64;
        let fund_addr = session
            .wallet
            .new_external_address(&Ctx::background(), 0, GapPolicy::Wrap)
            .unwrap();
        let (f_ver, f_pk) = fund_addr.payment_script();
        let funding_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x55; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 500_010_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 500_000_000,
                version: f_ver,
                pk_script: f_pk.clone(),
            }],
            ..MsgTx::default()
        };

        let pow_bits = session.wallet.chain_params().pow_limit_bits;
        let make_hdr = |prev: Hash, height: u32| BlockHeader {
            version: 1,
            prev_block: prev,
            merkle_root: Hash::ZERO,
            stake_root: Hash::ZERO,
            vote_bits: 1,
            final_state: [0; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits: pow_bits,
            sbits: sdiff,
            height,
            size: 0,
            timestamp: 1_700_000_000 + height * 10,
            nonce: 0,
            extra_data: [0; 32],
            stake_version: 0,
        };

        let mut prev = session.wallet.chain_params().genesis_hash;
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                for h in 1..=5u32 {
                    let hdr = make_hdr(prev, h);
                    let bh = hdr.block_hash();
                    let bh32 = Hash32(bh.0);
                    let bytes = HeaderBytes(hdr.serialize());
                    let meta = BlockMeta::from_header(&bh32, &bytes);
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                    if h == 1 {
                        let rec = UdbTxRecord::from_msg_tx(funding_tx.clone(), 1_700_000_010)?;
                        session
                            .wallet
                            .tx_store()
                            .insert_mined_tx(dbtx, &rec, &bh32)?;
                        session.wallet.tx_store().add_credit(
                            dbtx,
                            &rec,
                            Some(&meta),
                            0,
                            false,
                            0,
                        )?;
                    }
                    if h == 5 {
                        session
                            .wallet
                            .tx_store()
                            .update_processed_txs_block_marker(dbtx, &bh32)?;
                    }
                    prev = bh;
                }
                Ok(())
            })
            .unwrap();

        let backend = Arc::new(ScriptedBlocksBackend {
            block_txs: Mutex::new(HashMap::new()),
        });
        session.wallet.set_network_backend(Some(backend.clone()));

        // 1. Buy 1 ticket -> unmined, ticket_immature must be true.
        let (prepared, _cancel) = session.prepare_buy_tickets(1).unwrap();
        let outcome = prepared.execute(|_| {}).unwrap();
        session.apply_ticket_purchase(outcome);

        let snap_unmined = session.snapshot();
        assert_eq!(snap_unmined.tickets.len(), 1);
        assert_eq!(snap_unmined.tickets[0].status, TicketStatus::Unmined);
        let ticket_txid = snap_unmined.tickets[0].full_hash.clone();
        let tx_unmined = snap_unmined
            .transactions
            .iter()
            .find(|t| t.txid == ticket_txid)
            .expect("ticket purchase tx present while unmined");
        assert_eq!(tx_unmined.kind, TxKind::TicketPurchase);
        assert!(
            tx_unmined.ticket_immature,
            "unmined ticket purchase should display as immature"
        );

        // 2. Mine the split + ticket at block 6 and advance to block 8 (< maturity 16).
        let unmined_txs = session.wallet.unmined_transactions().unwrap();
        let ticket_hash = unmined_txs
            .iter()
            .find(|tx| tx.tx_hash().to_string() == ticket_txid)
            .expect("ticket MsgTx in unmined pool")
            .tx_hash();
        let hdr6 = make_hdr(prev, 6);
        let bh6 = hdr6.block_hash();
        backend.block_txs.lock().unwrap().insert(bh6, unmined_txs);
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                let bh6_32 = Hash32(bh6.0);
                let bytes6 = HeaderBytes(hdr6.serialize());
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes6, &bh6_32, Some(&[]))?;
                prev = bh6;
                for h in 7..=8u32 {
                    let hdr = make_hdr(prev, h);
                    let bh = hdr.block_hash();
                    let bh32 = Hash32(bh.0);
                    let bytes = HeaderBytes(hdr.serialize());
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                    prev = bh;
                }
                Ok(())
            })
            .unwrap();
        session
            .wallet
            .rescan_from_height(&Ctx::background(), &*backend, 6)
            .unwrap();

        let snap_imm = session.snapshot();
        assert_eq!(snap_imm.tickets[0].status, TicketStatus::Immature);
        let tx_imm = snap_imm
            .transactions
            .iter()
            .find(|t| t.txid == ticket_txid)
            .expect("ticket purchase tx present while immature");
        assert!(
            tx_imm.ticket_immature,
            "mined immature ticket purchase must set ticket_immature = true"
        );

        // 3. Advance past simnet ticket maturity (6 + 17 = 23) -> Live, ticket_immature flips false.
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                for h in 9..=23u32 {
                    let hdr = make_hdr(prev, h);
                    let bh = hdr.block_hash();
                    let bh32 = Hash32(bh.0);
                    let bytes = HeaderBytes(hdr.serialize());
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(dbtx, &bytes, &bh32, Some(&[]))?;
                    if h == 23 {
                        session
                            .wallet
                            .tx_store()
                            .update_processed_txs_block_marker(dbtx, &bh32)?;
                    }
                    prev = bh;
                }
                Ok(())
            })
            .unwrap();

        let snap_live = session.snapshot();
        assert_eq!(snap_live.tickets[0].status, TicketStatus::Live);
        let tx_live = snap_live
            .transactions
            .iter()
            .find(|t| t.txid == ticket_txid)
            .expect("ticket purchase tx present once live");
        assert!(
            !tx_live.ticket_immature,
            "matured live ticket purchase must flip ticket_immature = false"
        );

        // 4. Mine an SSRtx revocation at block 24 (before expiry -> missed ticket revoked).
        let rev_fee = 29_900i64;
        let rev_out_val = sdiff - rev_fee;
        let mut ssrtx_script = Vec::with_capacity(1 + f_pk.len());
        ssrtx_script.push(OP_SSRTX);
        ssrtx_script.extend_from_slice(&f_pk);
        let rev_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: ticket_hash,
                    index: 0,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: sdiff,
                block_height: 6,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: rev_out_val,
                version: f_ver,
                pk_script: ssrtx_script,
            }],
            ..MsgTx::default()
        };
        let rev_txid = rev_tx.tx_hash().to_string();

        let hdr24 = make_hdr(prev, 24);
        let bh24 = hdr24.block_hash();
        backend.block_txs.lock().unwrap().insert(bh24, vec![rev_tx]);
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                let bh24_32 = Hash32(bh24.0);
                let bytes24 = HeaderBytes(hdr24.serialize());
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes24, &bh24_32, Some(&[]))?;
                Ok(())
            })
            .unwrap();
        session
            .wallet
            .rescan_from_height(&Ctx::background(), &*backend, 24)
            .unwrap();

        let snap_rev = session.snapshot();
        assert_eq!(
            snap_rev.tickets[0].status,
            TicketStatus::Missed,
            "missed ticket spent by SSRtx before expiry must report TicketStatus::Missed"
        );
        let tx_purchase_after = snap_rev
            .transactions
            .iter()
            .find(|t| t.txid == ticket_txid)
            .expect("ticket purchase tx still present");
        assert!(
            !tx_purchase_after.ticket_immature,
            "revoked ticket purchase must not report immature"
        );
        let tx_rev = snap_rev
            .transactions
            .iter()
            .find(|t| t.txid == rev_txid)
            .expect("SSRtx revocation present in recent transactions");
        assert_eq!(
            tx_rev.kind,
            TxKind::TicketRevocation,
            "SSRtx revocation must be classified as TxKind::TicketRevocation, not SelfTransfer"
        );
        assert_eq!(
            tx_rev.amount,
            Atoms(rev_out_val),
            "SSRtx revocation must report returned ticket principal rather than -revocation_fee"
        );
        assert!(
            !tx_rev.address.is_empty(),
            "SSRtx revocation should expose its refund address"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unmined_txs_sort_newest_first_stale_demoted_and_splits_are_self_transfers() {
        use dcroxide_wire::{BlockHeader, MsgTx, OutPoint, TX_TREE_REGULAR, TxIn, TxOut};
        use purse_store::HeaderBytes;
        use purse_udb::txstore::{BlockMeta, TxRecord as UdbTxRecord};

        let dir = std::env::temp_dir().join(format!(
            "koban-recent-unmined-self-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "Recent Activity Order",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"recent-pass-123",
            false,
            None,
        )
        .unwrap();
        session.unlock("recent-pass-123").unwrap();

        let my_addr_a = session
            .wallet
            .new_external_address(&Ctx::background(), 0, GapPolicy::Wrap)
            .unwrap();
        let my_addr_b = session
            .wallet
            .new_external_address(&Ctx::background(), 0, GapPolicy::Wrap)
            .unwrap();
        let (ver_a, pk_a) = my_addr_a.payment_script();
        let (ver_b, pk_b) = my_addr_b.payment_script();
        // Distinct non-wallet P2PKH script for an external recipient send.
        let ext_pk = vec![
            0x76, 0xa9, 0x14, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x88, 0xac,
        ];

        let now_ts = 1_798_600_000i64;
        let stale_ts = now_ts - 8 * 86_400; // 8 days ago
        let mined_recent_ts = now_ts - 1800; // 30 minutes ago
        let unmined_older_ts = now_ts - 360; // 6 minutes ago
        let unmined_mid_ts = now_ts - 180; // 3 minutes ago
        let unmined_newest_ts = now_ts - 5; // Just now

        let funding_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x11; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 500_010_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: 200_000_000,
                    version: ver_a,
                    pk_script: pk_a.clone(),
                },
                TxOut {
                    value: 200_000_000,
                    version: ver_a,
                    pk_script: pk_a.clone(),
                },
            ],
            ..MsgTx::default()
        };
        let funding_hash = funding_tx.tx_hash();

        // Self-transfer / split tx: spends wallet funding outpoint 0, ALL outputs back to wallet, net = -2530 atoms.
        let split_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: funding_hash,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 200_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: 150_000_000,
                    version: ver_b,
                    pk_script: pk_b.clone(),
                },
                TxOut {
                    value: 49_997_470,
                    version: ver_a,
                    pk_script: pk_a.clone(),
                },
            ],
            ..MsgTx::default()
        };
        let split_txid = split_tx.tx_hash().to_string();

        // Genuine external send: spends wallet funding outpoint 1, sends 100 DCR to external script + change to wallet.
        let ext_send_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: funding_hash,
                    index: 1,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 200_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: 100_000_000,
                    version: 0,
                    pk_script: ext_pk,
                },
                TxOut {
                    value: 99_997_470,
                    version: ver_a,
                    pk_script: pk_a.clone(),
                },
            ],
            ..MsgTx::default()
        };
        let ext_send_txid = ext_send_tx.tx_hash().to_string();

        // Stale unmined receive from 8 days ago (must NOT crowd ahead of recent mined activity).
        let stale_rx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x22; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 8_186_910_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 8_186_910_000,
                version: ver_a,
                pk_script: pk_a.clone(),
            }],
            ..MsgTx::default()
        };
        let stale_rx_txid = stale_rx.tx_hash().to_string();

        // Recent mined receive (30m ago).
        let mined_rx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x33; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 50_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 50_000_000,
                version: ver_a,
                pk_script: pk_a.clone(),
            }],
            ..MsgTx::default()
        };
        let mined_rx_txid = mined_rx.tx_hash().to_string();

        // Extra fresh unmined receive (3m ago).
        let fresh_rx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x44; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 10_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 10_000_000,
                version: ver_a,
                pk_script: pk_a.clone(),
            }],
            ..MsgTx::default()
        };
        let fresh_rx_txid = fresh_rx.tx_hash().to_string();

        let pow_bits = session.wallet.chain_params().pow_limit_bits;
        let make_hdr = |prev: Hash, height: u32, ts: u32| BlockHeader {
            version: 1,
            prev_block: prev,
            merkle_root: Hash::ZERO,
            stake_root: Hash::ZERO,
            vote_bits: 1,
            final_state: [0; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits: pow_bits,
            sbits: 200_000_000,
            height,
            size: 0,
            timestamp: ts,
            nonce: height,
            extra_data: [0; 32],
            stake_version: 0,
        };

        let mut prev = session.wallet.chain_params().genesis_hash;
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                // Block 1 (10 days ago): funding tx.
                let hdr1 = make_hdr(prev, 1, (now_ts - 10 * 86_400) as u32);
                let bh1 = hdr1.block_hash();
                let bh1_32 = Hash32(bh1.0);
                let bytes1 = HeaderBytes(hdr1.serialize());
                let meta1 = BlockMeta::from_header(&bh1_32, &bytes1);
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes1, &bh1_32, Some(&[]))?;
                let rec_fund = UdbTxRecord::from_msg_tx(funding_tx, now_ts - 10 * 86_400)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mined_tx(dbtx, &rec_fund, &bh1_32)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec_fund, Some(&meta1), 0, false, 0)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec_fund, Some(&meta1), 1, false, 0)?;
                prev = bh1;

                // Block 2 (30 minutes ago): recent mined receive.
                let hdr2 = make_hdr(prev, 2, mined_recent_ts as u32);
                let bh2 = hdr2.block_hash();
                let bh2_32 = Hash32(bh2.0);
                let bytes2 = HeaderBytes(hdr2.serialize());
                let meta2 = BlockMeta::from_header(&bh2_32, &bytes2);
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes2, &bh2_32, Some(&[]))?;
                let rec_mined_rx = UdbTxRecord::from_msg_tx(mined_rx, mined_recent_ts)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mined_tx(dbtx, &rec_mined_rx, &bh2_32)?;
                session.wallet.tx_store().add_credit(
                    dbtx,
                    &rec_mined_rx,
                    Some(&meta2),
                    0,
                    false,
                    0,
                )?;
                session
                    .wallet
                    .tx_store()
                    .update_processed_txs_block_marker(dbtx, &bh2_32)?;

                // Insert 4 unmined transactions with distinct timestamps:
                // - split_tx (Just now, -2530 atoms, all outputs mine -> SelfTransfer)
                // - fresh_rx (3m ago -> Received)
                // - ext_send_tx (6m ago -> Sent)
                // - stale_rx (8d ago -> Received, demoted chronologically below mined_rx)
                let rec_split = UdbTxRecord::from_msg_tx(split_tx, unmined_newest_ts)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mem_pool_tx(dbtx, &rec_split)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec_split, None, 0, false, 0)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec_split, None, 1, false, 0)?;

                let rec_fresh = UdbTxRecord::from_msg_tx(fresh_rx, unmined_mid_ts)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mem_pool_tx(dbtx, &rec_fresh)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec_fresh, None, 0, false, 0)?;

                let rec_ext = UdbTxRecord::from_msg_tx(ext_send_tx, unmined_older_ts)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mem_pool_tx(dbtx, &rec_ext)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec_ext, None, 1, false, 0)?;

                let rec_stale = UdbTxRecord::from_msg_tx(stale_rx, stale_ts)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mem_pool_tx(dbtx, &rec_stale)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec_stale, None, 0, false, 0)?;

                Ok(())
            })
            .unwrap();

        let snap = session.snapshot();
        let ids: Vec<&str> = snap.transactions.iter().map(|t| t.txid.as_str()).collect();
        assert_eq!(
            &ids[..5],
            &[
                split_txid.as_str(),
                fresh_rx_txid.as_str(),
                ext_send_txid.as_str(),
                mined_rx_txid.as_str(),
                stale_rx_txid.as_str(),
            ],
            "fresh unmined txs must sort newest-first ahead of mined txs, and stale 8d unmined txs must sit chronologically after recent mined txs; got {ids:?}"
        );

        let split_rec = snap
            .transactions
            .iter()
            .find(|t| t.txid == split_txid)
            .unwrap();
        assert_eq!(
            split_rec.kind,
            TxKind::SelfTransfer,
            "all-outputs-mine split/self-transfer must classify as SelfTransfer, not Sent"
        );
        assert_eq!(split_rec.amount, Atoms(-2_530));

        let ext_rec = snap
            .transactions
            .iter()
            .find(|t| t.txid == ext_send_txid)
            .unwrap();
        assert_eq!(
            ext_rec.kind,
            TxKind::Sent,
            "regular tx with an external recipient output must remain TxKind::Sent"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vsp_fee_txs_are_classified_linked_and_exported_cleanly() {
        use dcroxide_wire::{BlockHeader, MsgTx, OutPoint, TX_TREE_REGULAR, TxIn, TxOut};
        use purse_store::HeaderBytes;
        use purse_udb::txstore::{BlockMeta, TxRecord as UdbTxRecord};
        use purse_udb::vsp::{VSP_FEE_PROCESS_PAID, VspTicket as UdbVspTicket, set_vsp_ticket};

        const OP_SSTX: u8 = 0xba;
        const OP_SSTXCHANGE: u8 = 0xbd;
        const OP_RETURN: u8 = 0x6a;

        let dir = std::env::temp_dir().join(format!("koban-vsp-fee-tx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let mut session = PurseSession::create_new(
            &registry,
            "VSP Fee Classification",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"vsp-fee-pass-123",
            false,
            None,
        )
        .unwrap();
        session.unlock("vsp-fee-pass-123").unwrap();

        let addr_a = session.wallet.current_address(0).unwrap();
        let (ver_a, pk_a) = addr_a.payment_script();
        let addr_b = session
            .wallet
            .new_internal_address(&Ctx::background(), 0, GapPolicy::Ignore)
            .unwrap();
        let (ver_b, pk_b) = addr_b.payment_script();
        let ext_vsp_pk: Vec<u8> = {
            let mut s = vec![0x76, 0xa9, 0x14];
            s.extend_from_slice(&[0x55; 20]);
            s.extend_from_slice(&[0x88, 0xac]);
            s
        };
        let ext_send_pk: Vec<u8> = {
            let mut s = vec![0x76, 0xa9, 0x14];
            s.extend_from_slice(&[0x77; 20]);
            s.extend_from_slice(&[0x88, 0xac]);
            s
        };

        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(1_798_000_000);

        // Funding tx with 3 spendable UTXOs:
        // [0]: 60 DCR for ticket, [1]: 1 DCR for VSP fee, [2]: 1 DCR for normal Sent payment.
        let funding_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x12; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 6_200_000_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: 6_000_000_000,
                    version: ver_a,
                    pk_script: pk_a.clone(),
                },
                TxOut {
                    value: 100_000_000,
                    version: ver_a,
                    pk_script: pk_a.clone(),
                },
                TxOut {
                    value: 100_000_000,
                    version: ver_a,
                    pk_script: pk_a.clone(),
                },
            ],
            ..MsgTx::default()
        };
        let funding_hash = funding_tx.tx_hash();

        // Real SStx ticket purchase (mined at block 2, tip 2 -> Immature, NOT Live).
        let mut sstx_pk = Vec::with_capacity(1 + pk_a.len());
        sstx_pk.push(OP_SSTX);
        sstx_pk.extend_from_slice(&pk_a);
        let mut commit_pk = vec![OP_RETURN, 30];
        commit_pk.extend_from_slice(&[0x33; 30]);
        let mut sstx_chg_pk = Vec::with_capacity(1 + pk_b.len());
        sstx_chg_pk.push(OP_SSTXCHANGE);
        sstx_chg_pk.extend_from_slice(&pk_b);
        let ticket_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: funding_hash,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 6_000_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: 5_973_180_000,
                    version: ver_a,
                    pk_script: sstx_pk,
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: commit_pk,
                },
                TxOut {
                    value: 0,
                    version: ver_b,
                    pk_script: sstx_chg_pk,
                },
            ],
            ..MsgTx::default()
        };
        let ticket_hash = ticket_tx.tx_hash();
        let ticket_hash_str = ticket_hash.to_string();

        // VSP fee tx: spends funding[1] (100_000_000) -> 2_654 to VSP + 99_994_816 change (2_530 mining fee).
        // Total net debit = -5_184 atoms.
        let vsp_fee_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: funding_hash,
                    index: 1,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: 2_654,
                    version: 0,
                    pk_script: ext_vsp_pk,
                },
                TxOut {
                    value: 99_994_816,
                    version: ver_b,
                    pk_script: pk_b.clone(),
                },
            ],
            ..MsgTx::default()
        };
        let vsp_fee_hash = vsp_fee_tx.tx_hash();
        let vsp_fee_hash_str = vsp_fee_hash.to_string();

        // Regular outgoing payment: spends funding[2] (100_000_000) -> 25_000_000 external + change.
        let normal_send_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: funding_hash,
                    index: 2,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 100_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: 25_000_000,
                    version: 0,
                    pk_script: ext_send_pk,
                },
                TxOut {
                    value: 74_997_470,
                    version: ver_b,
                    pk_script: pk_b.clone(),
                },
            ],
            ..MsgTx::default()
        };
        let normal_send_hash_str = normal_send_tx.tx_hash().to_string();

        let pow_bits = session.wallet.chain_params().pow_limit_bits;
        let make_hdr = |prev: Hash, height: u32, ts: u32| BlockHeader {
            version: 1,
            prev_block: prev,
            merkle_root: Hash::ZERO,
            stake_root: Hash::ZERO,
            vote_bits: 1,
            final_state: [0; 6],
            voters: 0,
            fresh_stake: 0,
            revocations: 0,
            pool_size: 0,
            bits: pow_bits,
            sbits: 5_973_180_000,
            height,
            size: 0,
            timestamp: ts,
            nonce: height,
            extra_data: [0; 32],
            stake_version: 0,
        };

        let mut prev = session.wallet.chain_params().genesis_hash;
        session
            .wallet
            .store()
            .update(|dbtx| -> Result<(), PurseAnyError> {
                let hdr1 = make_hdr(prev, 1, (now_ts - 600) as u32);
                let bh1 = hdr1.block_hash();
                let bh1_32 = Hash32(bh1.0);
                let bytes1 = HeaderBytes(hdr1.serialize());
                let meta1 = BlockMeta::from_header(&bh1_32, &bytes1);
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes1, &bh1_32, Some(&[]))?;
                let rec_fund = UdbTxRecord::from_msg_tx(funding_tx, now_ts - 600)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mined_tx(dbtx, &rec_fund, &bh1_32)?;
                for out_idx in 0..3u32 {
                    session.wallet.tx_store().add_credit(
                        dbtx,
                        &rec_fund,
                        Some(&meta1),
                        out_idx,
                        false,
                        0,
                    )?;
                }
                prev = bh1;

                let hdr2 = make_hdr(prev, 2, (now_ts - 120) as u32);
                let bh2 = hdr2.block_hash();
                let bh2_32 = Hash32(bh2.0);
                let bytes2 = HeaderBytes(hdr2.serialize());
                let meta2 = BlockMeta::from_header(&bh2_32, &bytes2);
                session
                    .wallet
                    .tx_store()
                    .extend_main_chain(dbtx, &bytes2, &bh2_32, Some(&[]))?;

                let rec_ticket = UdbTxRecord::from_msg_tx(ticket_tx, now_ts - 120)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mined_tx(dbtx, &rec_ticket, &bh2_32)?;
                session.wallet.tx_store().add_credit(
                    dbtx,
                    &rec_ticket,
                    Some(&meta2),
                    0,
                    false,
                    0,
                )?;

                let rec_vsp_fee = UdbTxRecord::from_msg_tx(vsp_fee_tx, now_ts - 110)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mem_pool_tx(dbtx, &rec_vsp_fee)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec_vsp_fee, None, 1, true, 0)?;

                let rec_send = UdbTxRecord::from_msg_tx(normal_send_tx, now_ts - 100)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mem_pool_tx(dbtx, &rec_send)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(dbtx, &rec_send, None, 1, true, 0)?;

                set_vsp_ticket(
                    dbtx,
                    &Hash32(ticket_hash.0),
                    &UdbVspTicket {
                        fee_hash: Hash32(vsp_fee_hash.0),
                        fee_tx_status: VSP_FEE_PROCESS_PAID,
                        vsp_host_id: 1,
                        host: b"https://testnet-vsp.jholdstock.uk/".to_vec(),
                        pub_key: vec![7u8; 32],
                    },
                )?;

                session
                    .wallet
                    .tx_store()
                    .update_processed_txs_block_marker(dbtx, &bh2_32)?;
                Ok(())
            })
            .unwrap();

        let snap = session.snapshot();
        assert_eq!(snap.staking.live_ticket_count, 0);
        assert_eq!(snap.staking.immature_ticket_count, 1);

        let fee_rec = snap
            .transactions
            .iter()
            .find(|t| t.txid == vsp_fee_hash_str)
            .expect("VSP fee tx present in snapshot transactions");
        assert_eq!(fee_rec.kind, TxKind::VspFee);
        assert_eq!(fee_rec.amount, Atoms(-5_184));
        assert_eq!(fee_rec.counterparty, "testnet-vsp.jholdstock.uk");
        assert_eq!(
            fee_rec.vsp_ticket_hash.as_deref(),
            Some(ticket_hash_str.as_str())
        );

        let send_rec = snap
            .transactions
            .iter()
            .find(|t| t.txid == normal_send_hash_str)
            .expect("normal outgoing payment present");
        assert_eq!(send_rec.kind, TxKind::Sent);

        assert_eq!(snap.staking.total_vsp_fee_count, 1);
        assert_eq!(snap.staking.vsp_fees.len(), 1);
        assert_eq!(snap.staking.vsp_fees[0].fee_txid, vsp_fee_hash_str);
        assert_eq!(snap.staking.vsp_fees[0].ticket_hash, ticket_hash_str);
        assert_eq!(
            snap.staking.vsp_fees[0].vsp_host,
            "testnet-vsp.jholdstock.uk"
        );
        assert_eq!(snap.staking.vsp_fees[0].amount, Atoms(5_184));
        assert_eq!(snap.staking.statistics.total_vsp_fees_paid, Atoms(5_184));

        let tk_row = snap
            .tickets
            .iter()
            .find(|t| t.full_hash == ticket_hash_str)
            .expect("ticket row present");
        assert_eq!(tk_row.fee_txid.as_deref(), Some(vsp_fee_hash_str.as_str()));
        assert_eq!(tk_row.fee_amount, Some(Atoms(5_184)));

        let exports_dir = dir.join("exports");
        let csv_path = export_history_csv_from_wallet(
            &session.wallet,
            &session.params,
            &exports_dir,
            &BTreeMap::new(),
        )
        .unwrap();
        let csv = fs::read_to_string(&csv_path).unwrap();
        assert!(
            csv.contains(&format!(
                ",{vsp_fee_hash_str},vsp_fee,default,-0.00005184,0.0000253,0,unmined,testnet-vsp.jholdstock.uk"
            )),
            "CSV export must preserve VSP fee transactions under type vsp_fee, got:\n{csv}"
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_transactions_returns_full_history_and_reuses_cache_until_chain_changes() {
        use dcroxide_wire::{BlockHeader, MsgTx, OutPoint, TX_TREE_REGULAR, TxIn, TxOut};
        use purse_store::HeaderBytes;
        use purse_udb::txstore::TxRecord as UdbTxRecord;

        let dir = std::env::temp_dir().join(format!("koban-full-tx-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let session = PurseSession::create_new(
            &registry,
            "Full Tx Cache Test",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"pass1234",
            false,
            None,
        )
        .unwrap();

        let (mut prev_hash, _) = session.wallet.main_chain_tip();
        session
            .wallet
            .store()
            .update(|wtx| {
                for height in 1..=120u32 {
                    let hdr = BlockHeader {
                        version: 1,
                        prev_block: prev_hash,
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
                        height,
                        size: 180,
                        timestamp: 1_700_000_000 + height * 60,
                        nonce: height,
                        extra_data: [0u8; 32],
                        stake_version: 0,
                    };
                    let bh = hdr.block_hash();
                    let raw = HeaderBytes(hdr.serialize());
                    session
                        .wallet
                        .tx_store()
                        .extend_main_chain(wtx, &raw, &Hash32(bh.0), Some(&[]))
                        .unwrap();

                    let msg = MsgTx {
                        version: 1,
                        tx_in: vec![TxIn {
                            value_in: 1_000_000,
                            block_height: height,
                            block_index: 0,
                            previous_out_point: OutPoint {
                                hash: Hash::from([height as u8; 32]),
                                index: height,
                                tree: TX_TREE_REGULAR,
                            },
                            sequence: u32::MAX,
                            signature_script: Vec::new(),
                        }],
                        tx_out: vec![TxOut {
                            value: 900_000,
                            version: 0,
                            pk_script: vec![0x51],
                        }],
                        lock_time: height,
                        expiry: 0,
                        ..MsgTx::default()
                    };
                    let rec = UdbTxRecord::from_msg_tx(msg, 1_700_000_000 + i64::from(height) * 60)
                        .unwrap();
                    session
                        .wallet
                        .tx_store()
                        .insert_mined_tx(wtx, &rec, &Hash32(bh.0))
                        .unwrap();
                    prev_hash = bh;
                }
                Ok::<(), purse_store::Error>(())
            })
            .unwrap();

        assert_eq!(session.snapshot().transactions.len(), 100);
        let full_1 = session.all_transactions();
        assert_eq!(full_1.len(), 120);
        assert_eq!(full_1[0].block_height, Some(120));
        assert_eq!(full_1[119].block_height, Some(1));

        // Second call with unchanged tip/mempool must return the exact cached Arc allocation.
        let full_2 = session.all_transactions();
        assert!(
            Arc::ptr_eq(&full_1, &full_2),
            "all_transactions must reuse cached Arc when chain tip and mempool are unchanged"
        );

        // Inserting a new unmined tx invalidates the cache via unmined_fingerprint.
        let unmined_msg = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                value_in: 1_000_000,
                block_height: 0,
                block_index: u32::MAX,
                previous_out_point: OutPoint {
                    hash: Hash::from([0xee; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 900_000,
                version: 0,
                pk_script: vec![0x51],
            }],
            ..MsgTx::default()
        };
        let unmined_txid = unmined_msg.tx_hash().to_string();
        session
            .wallet
            .store()
            .update(|wtx| {
                let rec = UdbTxRecord::from_msg_tx(unmined_msg, 1_700_000_000 + 121 * 60).unwrap();
                session.wallet.tx_store().insert_mem_pool_tx(wtx, &rec)
            })
            .unwrap();

        let full_3 = session.all_transactions();
        assert!(!Arc::ptr_eq(&full_1, &full_3));
        assert_eq!(full_3.len(), 121);
        assert_eq!(full_3[0].txid, unmined_txid);

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_send_recipient_reports_valid_invalid_wrong_network_own_and_prior_history() {
        use dcroxide_wire::{MsgTx, OutPoint, TX_TREE_REGULAR, TxIn, TxOut};
        use purse_udb::txstore::TxRecord as UdbTxRecord;

        let dir = std::env::temp_dir().join(format!(
            "koban-validate-send-recipient-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let registry = WalletRegistry::new(dir.clone());
        let seed = GeneratedSeed::generate().unwrap();
        let session = PurseSession::create_new(
            &registry,
            "Recipient Validation Test",
            NetworkKind::Simnet,
            seed.bytes.as_bytes(),
            b"pass1234",
            false,
            None,
        )
        .unwrap();

        // Empty input -> neutral
        assert_eq!(session.validate_send_recipient("   ").state_code, 0);

        // Garbage string -> invalid (red)
        let bad = session.validate_send_recipient("not-a-decred-address");
        assert_eq!(bad.state_code, 2);
        assert!(bad.status.contains("Invalid Simnet address"));

        // Valid Mainnet address pasted into Simnet wallet -> wrong network (red)
        let mainnet_addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(
            &[0x11; 20],
            &NetworkKind::Mainnet.chain_params(),
        )
        .unwrap()
        .to_string();
        let wrong_net = session.validate_send_recipient(&mainnet_addr);
        assert_eq!(wrong_net.state_code, 2);
        assert!(
            wrong_net.status.contains("Wrong network")
                && wrong_net.status.contains("Mainnet")
                && wrong_net.status.contains("Simnet"),
            "unexpected wrong-network status: {}",
            wrong_net.status
        );

        // Own unused receive address -> state 3 (green border + own-wallet notice)
        let own_addr_str = session.snapshot().receive_address;
        let own_unused = session.validate_send_recipient(&own_addr_str);
        assert_eq!(own_unused.state_code, 3);
        assert!(own_unused.status.contains("Own wallet address"));
        assert!(own_unused.notice.contains("unused"));

        // Valid external Simnet address (unseen) -> state 1, no history banner
        let ext_addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(
            &[0x22; 20],
            &NetworkKind::Simnet.chain_params(),
        )
        .unwrap();
        let ext_addr_str = ext_addr.to_string();
        let ext_clean = session.validate_send_recipient(&ext_addr_str);
        assert_eq!(ext_clean.state_code, 1);
        assert_eq!(ext_clean.status, "Valid Simnet address");
        assert!(ext_clean.notice.is_empty());

        // Payment URI with valid amount vs invalid amount
        let uri_ok = session.validate_send_recipient(&format!("decred:{ext_addr_str}?amount=1.5"));
        assert_eq!(uri_ok.state_code, 1);
        assert!(
            uri_ok.status.contains("1.50 DCR"),
            "unexpected URI status: {}",
            uri_ok.status
        );
        let uri_bad_amt =
            session.validate_send_recipient(&format!("decred:{ext_addr_str}?amount=nope"));
        assert_eq!(uri_bad_amt.state_code, 2);

        // Record a funding receive on own_addr_str + an outgoing send to ext_addr_str (2.50 DCR)
        let own_addr_decoded =
            decode_address(&own_addr_str, &session.params).expect("decode own addr");
        let (own_ver, own_script) = own_addr_decoded.payment_script();
        let (ext_ver, ext_script) = ext_addr.payment_script();
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let recv_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                value_in: 10_0000_0000,
                block_height: 0,
                block_index: u32::MAX,
                previous_out_point: OutPoint {
                    hash: Hash::from([0xaa; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 10_0000_0000,
                version: own_ver,
                pk_script: own_script.clone(),
            }],
            ..MsgTx::default()
        };
        let recv_hash = recv_tx.tx_hash();
        let send_tx = MsgTx {
            version: 1,
            tx_in: vec![TxIn {
                value_in: 10_0000_0000,
                block_height: 0,
                block_index: u32::MAX,
                previous_out_point: OutPoint {
                    hash: recv_hash,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: vec![
                TxOut {
                    value: 2_5000_0000,
                    version: ext_ver,
                    pk_script: ext_script,
                },
                TxOut {
                    value: 7_4999_0000,
                    version: own_ver,
                    pk_script: own_script,
                },
            ],
            ..MsgTx::default()
        };
        session
            .wallet
            .store()
            .update(|wtx| {
                let rec_recv = UdbTxRecord::from_msg_tx(recv_tx, now_ts - 3600)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mem_pool_tx(wtx, &rec_recv)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(wtx, &rec_recv, None, 0, false, 0)?;

                let rec_send = UdbTxRecord::from_msg_tx(send_tx, now_ts - 600)?;
                session
                    .wallet
                    .tx_store()
                    .insert_mem_pool_tx(wtx, &rec_send)?;
                session
                    .wallet
                    .tx_store()
                    .add_credit(wtx, &rec_send, None, 1, true, 0)?;
                Ok::<(), PurseAnyError>(())
            })
            .unwrap();

        // External address must now report prior send with unmasked + masked notices.
        let ext_repeat = session.validate_send_recipient(&ext_addr_str);
        assert_eq!(ext_repeat.state_code, 1);
        assert!(
            ext_repeat
                .notice
                .contains("Previously sent to this address")
                && ext_repeat.notice.contains("2.50 DCR"),
            "unexpected repeat notice: {}",
            ext_repeat.notice
        );
        assert!(
            ext_repeat
                .notice_masked
                .contains("Previously sent to this address")
                && !ext_repeat.notice_masked.contains("2.50 DCR"),
            "masked notice must omit DCR amount: {}",
            ext_repeat.notice_masked
        );

        // Own address must now report prior usage.
        let own_used = session.validate_send_recipient(&own_addr_str);
        assert_eq!(own_used.state_code, 3);
        assert!(
            own_used.notice.contains("used 2× before"),
            "expected own address prior-usage count, got: {}",
            own_used.notice
        );

        drop(session);
        let _ = fs::remove_dir_all(&dir);
    }
}
