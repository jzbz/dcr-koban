// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust Decred wallet engine over `purse-store`, `purse-udb`, and
//! `purse-txauthor` with zero OS-time or OS-thread dependencies.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use dcroxide_chaincfg::{Params, mainnet_params, simnet_params, testnet3_params};
use dcroxide_chainhash::{Hash, hash_b};
use dcroxide_dcrec::secp256k1::ecdsa::{recover_compact, sign_compact};
use dcroxide_dcrec::secp256k1::{PrivateKey, PublicKey};
use dcroxide_stake::{TxType as StakeTxType, addr_from_sstx_pk_scr_commitment};
use dcroxide_txscript::sign::SignatureType;
use dcroxide_txscript::stdaddr::{
    Address, decode_address, hash160, new_address_pub_key_hash_ecdsa_secp256k1_v0,
};
use dcroxide_txscript::stdscript::{extract_addrs, is_null_data_script_v0};
use dcroxide_txscript::{OP_RETURN, ScriptBuilder};
use dcroxide_wire::{
    CurrencyNet, MsgTx, OutPoint, TX_TREE_REGULAR, TX_TREE_STAKE, TxOut, TxSerializeType,
    write_var_int,
};
use purse_dcrutil::Amount;
use purse_errors::{AnyError, Kind, e};
use purse_mixclient::limits::estimate_p2pkh_v0_serialize_size;
use purse_snacl::{Limits, RandomSource, RandomSourceError};
use purse_store::{BackupInfo, BirthState, OpenOptions, StorageBackend, Store};
use purse_txauthor::{
    AuthoredTx, ChangeSource, GENERATED_TX_VERSION, SecretsSource, new_unsigned_transaction,
};
use purse_txrules::DEFAULT_RELAY_FEE_PER_KB;
use purse_udb::addrmgr::{
    ChainParams, EXTERNAL_BRANCH, IMPORTED_ADDR_ACCOUNT, INTERNAL_BRANCH, ManagedAddress, Manager,
    coin_types,
};
use purse_udb::txstore::{
    Balances, TxRecord, TxStore, birth_state, set_birth_state, verify_backup_on_backend,
};
use qrcode::{EcLevel, QrCode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::dcrtime::{encode_hex_lower, normalize_sha256_hex};
use crate::governance::{SignedPoliteiaVote, encode_ballot_signature_hex};
use crate::seeds::WalletBirthday;
use crate::storage::{MAX_MEMORY_STORAGE_BYTES, MemoryStorageBackend};

/// Maximum raw transaction hex length accepted by [`decode_raw_transaction`] (2 MiB hex = 1 MiB tx).
const MAX_RAW_TX_HEX_LEN: usize = 2 * 1_048_576;

/// Maximum Base64 signature string length accepted by [`verify_decred_message`] (65 raw bytes = 88 Base64 chars).
const MAX_SIGNATURE_B64_LEN: usize = 128;

/// Maximum standard transaction serialized size in bytes (100 KB).
const MAX_STANDARD_TX_SIZE: usize = 100_000;

/// Default public passphrase matching `dcrwallet` / `dcr-purse` (`"public"`).
pub const INSECURE_PUB_PASSPHRASE: &[u8] = b"public";

/// Initial external/internal address gap buffer derived per account.
pub const DEFAULT_ADDR_GAP_LIMIT: u32 = 20;

/// Maximum standard `OP_RETURN` data push size on Decred (`256` bytes, `MaxDataCarrierSizeV0`).
pub const MAX_OP_RETURN_BYTES: usize = dcroxide_txscript::stdscript::MAX_DATA_CARRIER_SIZE_V0;

/// Internal error bridge for `purse_store::Store::update` / `Store::view`.
#[derive(Debug)]
pub(crate) struct StoreErr(pub String);

impl From<purse_store::Error> for StoreErr {
    fn from(err: purse_store::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<AnyError> for StoreErr {
    fn from(err: AnyError) -> Self {
        Self(err.to_string())
    }
}

impl From<String> for StoreErr {
    fn from(err: String) -> Self {
        Self(err)
    }
}

impl From<StoreErr> for String {
    fn from(err: StoreErr) -> Self {
        err.0
    }
}

/// Supported Decred networks in `koban-wasm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkKind {
    /// Decred Mainnet.
    #[default]
    Mainnet,
    /// Decred Public Testnet3.
    Testnet3,
    /// Local Simnet (used in unit/integration tests).
    Simnet,
}

impl NetworkKind {
    /// Strictly parses a network identifier string (`"mainnet"`, `"testnet3"`, `"simnet"`),
    /// returning an error for unrecognized network strings instead of failing open to Mainnet.
    ///
    /// # Errors
    /// Returns an error if `raw` does not identify a supported Decred network.
    pub fn try_parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "main" | "mainnet" => Ok(Self::Mainnet),
            "test" | "testnet" | "testnet3" => Ok(Self::Testnet3),
            "sim" | "simnet" => Ok(Self::Simnet),
            other => Err(format!(
                "Unsupported Decred network \"{other}\" (expected mainnet, testnet3, or simnet)"
            )),
        }
    }

    /// Parses a network identifier string (`"mainnet"`, `"testnet3"`, `"simnet"`),
    /// defaulting unknown values to [`Self::Mainnet`]. Prefer [`Self::try_parse`]
    /// for all untrusted inputs.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        Self::try_parse(raw).unwrap_or(Self::Mainnet)
    }

    /// Short canonical string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet3 => "testnet3",
            Self::Simnet => "simnet",
        }
    }

    /// Network name expected by `purse-store` backup verification.
    #[must_use]
    pub const fn store_network_name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet3 => "testnet3",
            Self::Simnet => "simnet",
        }
    }

    /// Returns the consensus [`Params`] for this network.
    #[must_use]
    pub fn params(self) -> Params {
        match self {
            Self::Mainnet => mainnet_params(),
            Self::Testnet3 => testnet3_params(),
            Self::Simnet => simnet_params(),
        }
    }

    /// Returns the `purse-udb` [`ChainParams`] for this network.
    #[must_use]
    pub fn udb_chain_params(self) -> ChainParams {
        ChainParams::from(&self.params())
    }

    /// Returns the 4-byte wire protocol magic (`CurrencyNet`).
    #[must_use]
    pub fn currency_net(self) -> CurrencyNet {
        self.params().net
    }
}

/// Platform CSPRNG backed by `getrandom` (`crypto.getRandomValues` on `wasm32`,
/// OS CSPRNG on native).
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformRng;

impl RandomSource for PlatformRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), RandomSourceError> {
        getrandom::fill(dest).map_err(|e| RandomSourceError::new(e.to_string()))
    }
}

/// Aggregated balance summary across all accounts (in atoms).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BalanceSummary {
    /// Total confirmed + unconfirmed balance in atoms.
    pub total_atoms: i64,
    /// Immediately spendable balance in atoms.
    pub spendable_atoms: i64,
    /// Unconfirmed incoming balance in atoms.
    pub unconfirmed_atoms: i64,
    /// Immature coinbase / stake reward balance in atoms.
    pub immature_atoms: i64,
    /// Funds locked in active PoS tickets in atoms.
    pub locked_tickets_atoms: i64,
    /// Spendable balance inside the `mixed` account in atoms.
    pub mixed_atoms: i64,
    /// Spendable balance outside the `mixed` account in atoms.
    pub unmixed_atoms: i64,
}

/// Per-account summary shown in the Accounts and Send views.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    /// BIP0044 account number.
    pub number: u32,
    /// Account display name.
    pub name: String,
    /// Role hint (`default`, `mixed`, `unmixed`, `custom`).
    pub role: String,
    /// Total balance in atoms.
    pub total_atoms: i64,
    /// Spendable balance in atoms.
    pub spendable_atoms: i64,
    /// Unconfirmed balance in atoms.
    pub unconfirmed_atoms: i64,
    /// Number of external addresses derived/used.
    pub external_count: u32,
    /// Number of internal change addresses derived/used.
    pub internal_count: u32,
    /// Extended public key (`dpub...` / `tpub...`).
    pub xpub: String,
}

/// Flattened transaction row for the History table and CSV export.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxRecordView {
    /// 64-char hex transaction hash.
    pub txid: String,
    /// Classification (`received`, `sent`, `self`, `mix`, `ticket`, `vote`, `revocation`).
    pub kind: String,
    /// Net balance impact in atoms (positive = incoming, negative = outgoing).
    pub net_atoms: i64,
    /// Fee in atoms (when outgoing / authored).
    pub fee_atoms: i64,
    /// Confirmation count (`0` for unconfirmed mempool tx).
    pub confirmations: i32,
    /// Mined block height (`-1` if unconfirmed).
    pub height: i32,
    /// Unix timestamp in seconds.
    pub timestamp: i64,
    /// Account name(s) touched.
    pub account: String,
    /// Primary destination / source address if applicable.
    pub address: String,
    /// Optional decoded `OP_RETURN` payload (UTF-8 or `0x...`).
    pub op_return: String,
}

/// Fee & change preview returned before signing/broadcasting a Send transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendPreview {
    /// Validated destination address.
    pub recipient: String,
    /// Amount sent in atoms.
    pub amount_atoms: i64,
    /// Estimated transaction fee in atoms.
    pub fee_atoms: i64,
    /// Estimated change returned to internal branch in atoms.
    pub change_atoms: i64,
    /// Estimated signed transaction size in bytes.
    pub estimated_size_bytes: usize,
    /// Number of inputs selected.
    pub input_count: usize,
    /// Optional `OP_RETURN` byte length (`0` if none).
    pub op_return_bytes: usize,
}

/// Signed transaction artifact ready for broadcast over `/ws/p2p` or `/api/v1/tools/broadcast`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTxResult {
    /// 64-char hex transaction hash.
    pub txid: String,
    /// Full-serialized raw transaction hex.
    pub raw_tx_hex: String,
    /// Fee paid in atoms.
    pub fee_atoms: i64,
    /// Serialized transaction byte size.
    pub size_bytes: usize,
}

/// Parsed `decred:` payment URI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedPaymentUri {
    /// Destination address.
    pub address: String,
    /// Optional DCR amount string.
    pub amount: Option<String>,
    /// Optional `op_return` payload string.
    pub op_return: Option<String>,
    /// Optional UTF-8 text memo from `?memo=<text>`.
    pub memo: Option<String>,
    /// Optional human label.
    pub label: Option<String>,
}

/// Decoded raw transaction summary for the Tools inspector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedTxSummary {
    /// Transaction hash.
    pub txid: String,
    /// Transaction version.
    pub version: u16,
    /// Lock time.
    pub lock_time: u32,
    /// Expiry height.
    pub expiry: u32,
    /// Serialized byte size.
    pub size_bytes: usize,
    /// Decoded inputs.
    pub inputs: Vec<DecodedTxIn>,
    /// Decoded outputs.
    pub outputs: Vec<DecodedTxOut>,
}

/// Decoded transaction input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedTxIn {
    /// Funding txid.
    pub prev_txid: String,
    /// Funding vout index.
    pub prev_index: u32,
    /// Tree (`0` regular, `1` stake).
    pub tree: i8,
    /// Value in atoms (from witness).
    pub value_in: i64,
}

/// Decoded transaction output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedTxOut {
    /// Output index.
    pub index: usize,
    /// Value in atoms.
    pub value_atoms: i64,
    /// Script type label.
    pub script_type: String,
    /// Extracted Decred addresses (empty for `OP_RETURN`).
    pub addresses: Vec<String>,
    /// Decoded `OP_RETURN` hex/text if present.
    pub op_return: Option<String>,
}

/// Combined wallet snapshot read inside a single `redb` read transaction.
#[derive(Debug, Clone)]
pub struct WalletSnapshotData {
    /// Current verified main-chain tip height.
    pub tip_height: u32,
    /// Current main-chain tip block hash hex.
    pub tip_hash: String,
    /// Resolved birthday block height, if set.
    pub birthday_height: Option<u32>,
    /// Unresolved birthday Unix timestamp, if set.
    pub birthday_time: Option<i64>,
    /// Aggregate wallet balances.
    pub balances: BalanceSummary,
    /// Per-account summaries.
    pub accounts: Vec<AccountSummary>,
    /// Recent wallet transactions (unmined first, then mined newest first).
    pub transactions: Vec<TxRecordView>,
}

/// Live `purse-udb` + `purse-store` wallet session.
pub struct WasmWallet {
    network: NetworkKind,
    params: Params,
    store: Store,
    manager: Manager,
    txstore: TxStore,
    /// Kept when backed by [`MemoryStorageBackend`] so JS can snapshot bytes for IndexedDB.
    mem_backend: Option<MemoryStorageBackend>,
}

impl WasmWallet {
    /// Creates a brand-new encrypted `.redb` wallet on `backend` from `seed` and `priv_pass`.
    ///
    /// # Errors
    /// Returns an error if store initialization, passphrase, or key derivation fails.
    pub fn create_on_backend<B: StorageBackend>(
        backend: B,
        mem_mirror: Option<MemoryStorageBackend>,
        network: NetworkKind,
        seed: &[u8],
        priv_pass: &[u8],
        birthday: Option<WalletBirthday>,
        now_unix_secs: i64,
    ) -> Result<Self, String> {
        if priv_pass.is_empty() {
            return Err("Private passphrase cannot be empty".to_string());
        }
        let params = network.params();
        let chain = network.udb_chain_params();
        let limits = Limits::default();
        let mut rng = PlatformRng;

        let store = OpenOptions::new()
            .create_on_backend(backend, |_| Ok(()))
            .map_err(|err| format!("failed creating wallet store: {err}"))?;

        purse_udb::initialize(
            &store,
            &chain,
            seed,
            INSECURE_PUB_PASSPHRASE,
            priv_pass,
            &mut rng,
            &limits,
        )
        .map_err(|err| format!("failed initializing wallet: {err}"))?;

        let manager = {
            let mut r = store
                .read()
                .map_err(|err| format!("failed opening read tx: {err}"))?;
            Manager::open(
                &mut r,
                &chain,
                INSECURE_PUB_PASSPHRASE,
                Box::new(PlatformRng),
                limits,
            )
            .map_err(|err| format!("failed opening address manager: {err}"))?
        };
        let txstore =
            TxStore::new(&chain).map_err(|err| format!("failed opening txstore: {err}"))?;

        manager
            .unlock(priv_pass)
            .map_err(|err| format!("failed unlocking new wallet: {err}"))?;

        store
            .update(|tx| -> Result<(), StoreErr> {
                let (legacy, _) = coin_types(&chain);
                if manager.coin_type(tx)? == legacy {
                    let _ = manager.upgrade_to_slip0044_coin_type(tx)?;
                }
                let mixed_acct = manager.new_account(tx, b"mixed")?;
                let unmixed_acct = manager.new_account(tx, b"unmixed")?;

                for acct in [0u32, mixed_acct, unmixed_acct] {
                    manager.sync_account_to_addr_index(
                        tx,
                        acct,
                        DEFAULT_ADDR_GAP_LIMIT,
                        EXTERNAL_BRANCH,
                    )?;
                    manager.sync_account_to_addr_index(
                        tx,
                        acct,
                        DEFAULT_ADDR_GAP_LIMIT,
                        INTERNAL_BRANCH,
                    )?;
                }

                let genesis_hash = *txstore.genesis_hash();
                let birth = match birthday {
                    Some(WalletBirthday::Height(h)) => BirthState {
                        set_from_height: true,
                        set_from_time: false,
                        hash: genesis_hash,
                        height: h,
                        time: 0,
                    },
                    Some(WalletBirthday::Time(t)) => BirthState {
                        set_from_height: false,
                        set_from_time: true,
                        hash: genesis_hash,
                        height: 0,
                        time: t,
                    },
                    None => BirthState {
                        set_from_height: false,
                        set_from_time: true,
                        hash: genesis_hash,
                        height: 0,
                        time: now_unix_secs.saturating_sub(crate::seeds::NEW_WALLET_SAFETY_SECS),
                    },
                };
                set_birth_state(tx, &birth)?;
                Ok(())
            })
            .map_err(|err| format!("failed finalizing new wallet setup: {}", err.0))?;

        Ok(Self {
            network,
            params,
            store,
            manager,
            txstore,
            mem_backend: mem_mirror,
        })
    }

    /// Opens an existing `.redb` wallet on `backend`.
    ///
    /// # Errors
    /// Returns an error if the store is missing, corrupt, or incompatible with `network`.
    pub fn open_on_backend<B: StorageBackend>(
        backend: B,
        mem_mirror: Option<MemoryStorageBackend>,
        network: NetworkKind,
    ) -> Result<Self, String> {
        let params = network.params();
        let chain = network.udb_chain_params();
        let limits = Limits::default();

        let store = OpenOptions::new()
            .open_on_backend(backend)
            .map_err(|err| format!("failed opening wallet store: {err}"))?;

        let manager = {
            let mut r = store
                .read()
                .map_err(|err| format!("failed reading wallet store: {err}"))?;
            Manager::open(
                &mut r,
                &chain,
                INSECURE_PUB_PASSPHRASE,
                Box::new(PlatformRng),
                limits,
            )
            .map_err(|err| format!("failed opening address manager: {err}"))?
        };
        let txstore =
            TxStore::new(&chain).map_err(|err| format!("failed initializing txstore: {err}"))?;

        Ok(Self {
            network,
            params,
            store,
            manager,
            txstore,
            mem_backend: mem_mirror,
        })
    }

    /// Returns the active [`NetworkKind`].
    #[must_use]
    pub const fn network(&self) -> NetworkKind {
        self.network
    }

    /// Returns the consensus [`Params`].
    #[must_use]
    pub const fn params(&self) -> &Params {
        &self.params
    }

    /// Returns a reference to the underlying `purse-store` [`Store`].
    #[must_use]
    pub const fn store(&self) -> &Store {
        &self.store
    }

    /// Returns a reference to the underlying `purse-udb` [`Manager`].
    #[must_use]
    pub const fn manager(&self) -> &Manager {
        &self.manager
    }

    /// Returns a reference to the underlying `purse-udb` [`TxStore`].
    #[must_use]
    pub const fn txstore(&self) -> &TxStore {
        &self.txstore
    }

    /// Returns the raw `.redb` byte image when running on [`MemoryStorageBackend`].
    #[must_use]
    pub fn memory_snapshot(&self) -> Option<Vec<u8>> {
        self.mem_backend
            .as_ref()
            .map(MemoryStorageBackend::snapshot_bytes)
    }

    /// Borrows the raw `.redb` byte image under lock when running on [`MemoryStorageBackend`],
    /// avoiding an intermediate `Vec<u8>` clone across the JS<->WASM boundary.
    pub fn with_memory_snapshot<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.mem_backend.as_ref().map(|m| m.with_bytes(f))
    }

    /// Returns `true` if the wallet's private keys are currently locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.manager.is_locked()
    }

    /// Unlocks the wallet with its private passphrase.
    ///
    /// # Errors
    /// Returns an error on incorrect passphrase or watching-only wallets.
    pub fn unlock(&self, passphrase: &str) -> Result<(), String> {
        self.manager
            .unlock(passphrase.as_bytes())
            .map_err(|_| "Incorrect wallet passphrase".to_string())
    }

    /// Locks the wallet and wipes decrypted keys from memory.
    pub fn lock(&self) {
        let _ = self.manager.lock();
    }

    /// Changes the wallet's private passphrase atomically inside `purse-store`.
    ///
    /// # Errors
    /// Returns an error if `old_pass` is wrong or `new_pass` is empty.
    pub fn change_passphrase(&self, old_pass: &str, new_pass: &str) -> Result<(), String> {
        if new_pass.is_empty() {
            return Err("New passphrase cannot be empty".to_string());
        }
        self.manager
            .change_passphrase(&self.store, old_pass.as_bytes(), new_pass.as_bytes(), true)
            .map_err(|err| format!("Failed changing passphrase: {err}"))
    }

    /// Exports a live, atomically consistent `.redb` backup and verifies every row's
    /// BLAKE-256 digest and decoded schema in-place before returning the `.redb` bytes
    /// (avoiding redundant full-image clones in WASM linear memory).
    ///
    /// # Errors
    /// Returns an error if backup creation or post-backup verification fails.
    pub fn export_verified_backup(&self, now_unix_secs: i64) -> Result<Vec<u8>, String> {
        let mem = MemoryStorageBackend::new();
        let net_name = self.network.store_network_name();
        let info = BackupInfo {
            network: net_name,
            version: concat!("koban-wasm/", env!("CARGO_PKG_VERSION")),
            time: now_unix_secs.saturating_mul(1_000_000_000),
        };
        self.store
            .backup_to_backend(mem.clone(), &info)
            .map_err(|err| format!("live backup export failed: {err}"))?;

        verify_backup_on_backend(mem.clone(), Some(net_name))
            .map_err(|err| format!("backup verification failed: {err}"))?;
        Ok(mem.into_bytes())
    }

    /// Validates an uploaded `.redb` backup file byte buffer for `network` before
    /// importing it into browser storage.
    ///
    /// Rejects tampered backup digests, bad row counts, and network mismatches without
    /// falling back on verification errors.
    ///
    /// # Errors
    /// Returns an error if the bytes are empty, oversized, corrupt, tampered, or
    /// incompatible with `network`.
    pub fn verify_import_backup_bytes(bytes: &[u8], network: NetworkKind) -> Result<(), String> {
        if bytes.is_empty() {
            return Err("Uploaded .redb file is empty".to_string());
        }
        if bytes.len() > MAX_MEMORY_STORAGE_BYTES {
            return Err(format!(
                "Uploaded .redb file exceeds {} MiB safety limit",
                MAX_MEMORY_STORAGE_BYTES / (1024 * 1024)
            ));
        }
        Self::verify_import_backup_vec(bytes.to_vec(), network)
    }

    /// Owning variant of [`Self::verify_import_backup_bytes`] that verifies a single
    /// `Vec<u8>` without cloning the `.redb` image.
    ///
    /// # Errors
    /// Returns an error if verification fails.
    pub fn verify_import_backup_vec(bytes: Vec<u8>, network: NetworkKind) -> Result<(), String> {
        if bytes.is_empty() {
            return Err("Uploaded .redb file is empty".to_string());
        }
        let mem = MemoryStorageBackend::from_bytes_checked(bytes)?;
        let verified = verify_backup_on_backend(mem.clone(), Some(network.store_network_name()))
            .map_err(|err| format!("uploaded .redb backup verification failed: {err}"))?;

        // When no backup metadata record exists (raw wallet.redb image), additionally
        // verify that the wallet opens cleanly on `network` and matches its genesis block.
        if verified.record.is_none() {
            let w = Self::open_on_backend(mem, None, network)?;
            let mut r = w
                .store
                .read()
                .map_err(|err| format!("failed reading uploaded wallet: {err}"))?;
            let genesis_at_0 = w
                .txstore
                .get_main_chain_block_hash_for_height(&mut r, 0)
                .map_err(|err| format!("uploaded .redb missing genesis header: {err}"))?;
            if genesis_at_0 != *w.txstore.genesis_hash() {
                return Err(format!(
                    "uploaded .redb genesis block does not match {}",
                    network.as_str()
                ));
            }
        }
        Ok(())
    }

    /// Reads tip state, aggregate balances, account list, and recent transactions in a
    /// single `redb` read transaction so UI snapshots avoid redundant table scans.
    ///
    /// # Errors
    /// Returns an error if the store cannot be read.
    pub fn snapshot_data(&self, tx_limit: usize) -> Result<WalletSnapshotData, String> {
        let mut r = self
            .store
            .read()
            .map_err(|err| format!("read tx failed: {err}"))?;
        let (tip_hash32, tip_height_i32) = self
            .txstore
            .main_chain_tip(&mut r)
            .map_err(|err| format!("tip read failed: {err}"))?;
        let birth = birth_state(&mut r).map_err(|err| format!("birth read failed: {err}"))?;
        let tip_hash = Hash(tip_hash32.0).to_string();
        let (birthday_height, birthday_time) = match birth {
            Some(b) => (
                b.set_from_height.then_some(b.height),
                b.set_from_time.then_some(b.time),
            ),
            None => (None, None),
        };

        let bal_map: BTreeMap<u32, Balances> = self
            .txstore
            .account_balances(&mut r, 1)
            .map_err(|err| format!("balance query failed: {err}"))?
            .into_iter()
            .map(|b| (b.account, b))
            .collect();
        let acct_nums = self
            .manager
            .for_each_account(&mut r)
            .map_err(|err| format!("account iteration failed: {err}"))?;

        let mut summary = BalanceSummary::default();
        let mut accounts = Vec::with_capacity(acct_nums.len());
        let mut acct_names: BTreeMap<u32, String> = BTreeMap::new();

        for acct in acct_nums {
            let bal = bal_map.get(&acct).copied().unwrap_or_default();
            if acct == IMPORTED_ADDR_ACCOUNT {
                let name = String::from_utf8_lossy(
                    &self.manager.account_name(&mut r, acct).unwrap_or_default(),
                )
                .to_string();
                acct_names.insert(acct, name.clone());
                accumulate_balance(&mut summary, &name, &bal);
                continue;
            }
            let props = self
                .manager
                .account_properties(&mut r, acct)
                .map_err(|err| format!("account properties failed: {err}"))?;
            let name = String::from_utf8_lossy(&props.account_name).to_string();
            acct_names.insert(acct, name.clone());
            accumulate_balance(&mut summary, &name, &bal);

            let role = if acct == 0 {
                "default"
            } else if name.eq_ignore_ascii_case("mixed") {
                "mixed"
            } else if name.eq_ignore_ascii_case("unmixed") {
                "unmixed"
            } else {
                "custom"
            };
            let xpub = self
                .manager
                .account_extended_pub_key(&mut r, acct)
                .map(|k| (*k.string()).clone())
                .unwrap_or_default();

            let ext_count = props.last_returned_external_index.wrapping_add(1);
            let int_count = props.last_returned_internal_index.wrapping_add(1);

            accounts.push(AccountSummary {
                number: acct,
                name,
                role: role.to_string(),
                total_atoms: bal.total,
                spendable_atoms: bal.spendable,
                unconfirmed_atoms: bal.unconfirmed,
                external_count: ext_count,
                internal_count: int_count,
                xpub,
            });
        }

        let transactions =
            self.list_transactions_in_tx(&mut r, tip_height_i32, &acct_names, tx_limit)?;

        Ok(WalletSnapshotData {
            tip_height: tip_height_i32.max(0) as u32,
            tip_hash,
            birthday_height,
            birthday_time,
            balances: summary,
            accounts,
            transactions,
        })
    }

    /// Returns `(tip_height, tip_hash_hex, birthday_height, birthday_time)`.
    ///
    /// # Errors
    /// Returns an error if the store cannot be read.
    pub fn chain_state(&self) -> Result<(u32, String, Option<u32>, Option<i64>), String> {
        let mut r = self
            .store
            .read()
            .map_err(|err| format!("read tx failed: {err}"))?;
        let (tip_hash32, tip_height_i32) = self
            .txstore
            .main_chain_tip(&mut r)
            .map_err(|err| format!("tip read failed: {err}"))?;
        let birth = birth_state(&mut r).map_err(|err| format!("birth read failed: {err}"))?;
        let tip_hash = Hash(tip_hash32.0).to_string();
        let (bh, bt) = match birth {
            Some(b) => (
                b.set_from_height.then_some(b.height),
                b.set_from_time.then_some(b.time),
            ),
            None => (None, None),
        };
        Ok((tip_height_i32.max(0) as u32, tip_hash, bh, bt))
    }

    /// Computes aggregate balances across all wallet accounts.
    ///
    /// # Errors
    /// Returns an error if the store cannot be read.
    pub fn balances(&self) -> Result<BalanceSummary, String> {
        let mut r = self
            .store
            .read()
            .map_err(|err| format!("read tx failed: {err}"))?;
        let acct_nums = self
            .manager
            .for_each_account(&mut r)
            .map_err(|err| format!("account iteration failed: {err}"))?;

        let mut summary = BalanceSummary::default();
        for acct in acct_nums {
            let name = String::from_utf8_lossy(
                &self.manager.account_name(&mut r, acct).unwrap_or_default(),
            )
            .to_string();
            let bal = self
                .txstore
                .account_balance(&mut r, 1, acct)
                .map_err(|err| format!("balance query failed: {err}"))?;
            let spend = bal.spendable;
            summary.total_atoms = summary.total_atoms.saturating_add(bal.total);
            summary.spendable_atoms = summary.spendable_atoms.saturating_add(spend);
            summary.unconfirmed_atoms = summary.unconfirmed_atoms.saturating_add(bal.unconfirmed);
            summary.immature_atoms = summary
                .immature_atoms
                .saturating_add(bal.immature_coinbase_rewards)
                .saturating_add(bal.immature_stake_generation);
            summary.locked_tickets_atoms = summary
                .locked_tickets_atoms
                .saturating_add(bal.locked_by_tickets);
            if name.eq_ignore_ascii_case("mixed") {
                summary.mixed_atoms = summary.mixed_atoms.saturating_add(spend);
            } else {
                summary.unmixed_atoms = summary.unmixed_atoms.saturating_add(spend);
            }
        }
        Ok(summary)
    }

    /// Lists all wallet accounts with balances, address counts, and `dpub`/`tpub` xpubs.
    ///
    /// # Errors
    /// Returns an error if the store cannot be read.
    pub fn list_accounts(&self) -> Result<Vec<AccountSummary>, String> {
        let mut r = self
            .store
            .read()
            .map_err(|err| format!("read tx failed: {err}"))?;
        let acct_nums = self
            .manager
            .for_each_account(&mut r)
            .map_err(|err| format!("account iteration failed: {err}"))?;

        let mut out = Vec::with_capacity(acct_nums.len());
        for acct in acct_nums {
            if acct == IMPORTED_ADDR_ACCOUNT {
                continue;
            }
            let props = self
                .manager
                .account_properties(&mut r, acct)
                .map_err(|err| format!("account properties failed: {err}"))?;
            let name = String::from_utf8_lossy(&props.account_name).to_string();
            let role = if acct == 0 {
                "default"
            } else if name.eq_ignore_ascii_case("mixed") {
                "mixed"
            } else if name.eq_ignore_ascii_case("unmixed") {
                "unmixed"
            } else {
                "custom"
            };
            let bal = self
                .txstore
                .account_balance(&mut r, 1, acct)
                .map_err(|err| format!("account balance failed: {err}"))?;
            let xpub = self
                .manager
                .account_extended_pub_key(&mut r, acct)
                .map(|k| (*k.string()).clone())
                .unwrap_or_default();

            let ext_count = props.last_returned_external_index.wrapping_add(1);
            let int_count = props.last_returned_internal_index.wrapping_add(1);

            out.push(AccountSummary {
                number: acct,
                name,
                role: role.to_string(),
                total_atoms: bal.total,
                spendable_atoms: bal.spendable,
                unconfirmed_atoms: bal.unconfirmed,
                external_count: ext_count,
                internal_count: int_count,
                xpub,
            });
        }
        Ok(out)
    }

    /// Creates a new BIP0044 account (requires unlocked wallet) and derives its initial
    /// external/internal address gap buffer.
    ///
    /// # Errors
    /// Returns an error if locked, name is invalid/duplicate, or write fails.
    pub fn create_account(&self, name: &str) -> Result<u32, String> {
        let clean = name.trim();
        if clean.is_empty() {
            return Err("Account name cannot be empty".to_string());
        }
        if self.is_locked() {
            return Err("Unlock the wallet before creating an account".to_string());
        }
        let created = self
            .store
            .update(|tx| -> Result<u32, StoreErr> {
                let acct = self.manager.new_account(tx, clean.as_bytes())?;
                self.manager.sync_account_to_addr_index(
                    tx,
                    acct,
                    DEFAULT_ADDR_GAP_LIMIT,
                    EXTERNAL_BRANCH,
                )?;
                self.manager.sync_account_to_addr_index(
                    tx,
                    acct,
                    DEFAULT_ADDR_GAP_LIMIT,
                    INTERNAL_BRANCH,
                )?;
                Ok(acct)
            })
            .map_err(|err| format!("Failed creating account: {}", err.0))?;
        Ok(created)
    }

    /// Renames a BIP0044 account.
    ///
    /// # Errors
    /// Returns an error if the account doesn't exist or name is invalid/in use.
    pub fn rename_account(&self, account: u32, new_name: &str) -> Result<(), String> {
        let clean = new_name.trim();
        if clean.is_empty() {
            return Err("New account name cannot be empty".to_string());
        }
        self.store
            .update(|tx| -> Result<(), StoreErr> {
                self.manager.rename_account(tx, account, clean.as_bytes())?;
                Ok(())
            })
            .map_err(|err| format!("Failed renaming account: {}", err.0))
    }

    /// Returns the account number for `name`, if it exists.
    pub fn lookup_account(&self, name: &str) -> Option<u32> {
        let mut r = self.store.read().ok()?;
        self.manager.lookup_account(&mut r, name.as_bytes()).ok()
    }

    /// Derives the next fresh external or internal P2PKH address for `account`, advances
    /// the returned-child cursor, and extends the gap buffer.
    ///
    /// # Errors
    /// Returns an error if `account` does not exist or derivation fails.
    pub fn next_branch_address(&self, account: u32, branch: u32) -> Result<Address, String> {
        self.store
            .update(|tx| -> Result<Address, StoreErr> {
                let props = self.manager.account_properties(tx, account)?;
                let next_idx = if branch == INTERNAL_BRANCH {
                    props.last_returned_internal_index.wrapping_add(1)
                } else {
                    props.last_returned_external_index.wrapping_add(1)
                };
                let branch_key = self
                    .manager
                    .account_branch_extended_pub_key(tx, account, branch)?;
                let child_key = branch_key
                    .child(next_idx)
                    .map_err(|err| StoreErr(err.to_string()))?;
                let pub_key = child_key.serialized_pub_key();
                let h160 = hash160(pub_key);
                let addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(&h160, &self.params)
                    .map_err(|err| StoreErr(err.to_string()))?;
                self.manager
                    .record_derived_address(tx, account, branch, next_idx, pub_key)?;
                self.manager
                    .mark_returned_child_index(tx, account, branch, next_idx)?;
                self.manager.sync_account_to_addr_index(
                    tx,
                    account,
                    next_idx.saturating_add(DEFAULT_ADDR_GAP_LIMIT),
                    branch,
                )?;
                Ok(addr)
            })
            .map_err(|err| format!("Failed deriving address: {}", err.0))
    }

    /// Returns the current receive address for `account` (deriving child 0 if none returned yet),
    /// or forces a fresh address when `advance == true`.
    ///
    /// # Errors
    /// Returns an error if the account cannot be read or derived.
    pub fn receive_address(&self, account: u32, advance: bool) -> Result<String, String> {
        if advance {
            return Ok(self
                .next_branch_address(account, EXTERNAL_BRANCH)?
                .to_string());
        }
        let existing_addr = {
            let mut r = self
                .store
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            let props = self
                .manager
                .account_properties(&mut r, account)
                .map_err(|err| format!("account lookup failed: {err}"))?;
            if props.last_returned_external_index == u32::MAX {
                None
            } else {
                let idx = props.last_returned_external_index;
                let branch_key = self
                    .manager
                    .account_branch_extended_pub_key(&mut r, account, EXTERNAL_BRANCH)
                    .map_err(|err| format!("xpub failed: {err}"))?;
                let child = branch_key
                    .child(idx)
                    .map_err(|err| format!("child derivation failed: {err}"))?;
                let h160 = hash160(child.serialized_pub_key());
                let addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(&h160, &self.params)
                    .map_err(|err| format!("address encode failed: {err}"))?;
                Some(addr.to_string())
            }
        };
        match existing_addr {
            Some(addr) => Ok(addr),
            None => Ok(self
                .next_branch_address(account, EXTERNAL_BRANCH)?
                .to_string()),
        }
    }

    /// Collects all watch scripts (`P2PKH` pkScripts across every derived address in every
    /// account plus any unspent wallet output pkScripts) for local GCS v2 filter matching.
    ///
    /// # Errors
    /// Returns an error if the store cannot be read.
    pub fn collect_watch_scripts(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut r = self
            .store
            .read()
            .map_err(|err| format!("read tx failed: {err}"))?;
        let mut seen: HashSet<Vec<u8>> = HashSet::new();

        self.manager
            .for_each_active_address(&mut r, |addr| {
                let (_, script) = addr.payment_script();
                if !script.is_empty() {
                    seen.insert(script);
                }
                Ok(())
            })
            .map_err(|err| format!("active address scan failed: {err}"))?;

        if let Ok(utxos) = self.txstore.unspent_outputs(&mut r) {
            for u in utxos {
                if !u.pk_script.is_empty() {
                    seen.insert(u.pk_script);
                }
            }
        }
        Ok(seen.into_iter().collect())
    }

    /// Previews a send transaction (fee, change, byte size, selected input count) without
    /// advancing internal address cursors or mutating the database.
    ///
    /// # Errors
    /// Returns an error on invalid recipient, invalid amount/`OP_RETURN`, or insufficient funds.
    pub fn preview_send(
        &self,
        account: u32,
        recipient: &str,
        amount_atoms: i64,
        sweep_all: bool,
        op_return_input: &str,
    ) -> Result<SendPreview, String> {
        let (dest_addr, outputs, op_return_bytes) =
            self.build_send_outputs(recipient, amount_atoms, sweep_all, op_return_input)?;

        let mut r = self
            .store
            .read()
            .map_err(|err| format!("read tx failed: {err}"))?;
        let (_, sync_height) = self
            .txstore
            .main_chain_tip(&mut r)
            .map_err(|err| format!("tip failed: {err}"))?;

        if sweep_all {
            let utxos = self.spendable_account_utxos(&mut r, account, sync_height)?;
            if utxos.is_empty() {
                return Err("No confirmed spendable UTXOs in selected account".to_string());
            }
            let total_in: i64 = utxos
                .iter()
                .fold(0i64, |acc, u| acc.saturating_add(u.amount.0));
            let (est_size, fee) = sweep_size_and_fee(utxos.len(), &outputs)?;
            let send_amt = total_in.saturating_sub(fee);
            if send_amt <= 6030 {
                return Err("Spendable balance is too small to cover network fee".to_string());
            }
            return Ok(SendPreview {
                recipient: dest_addr.to_string(),
                amount_atoms: send_amt,
                fee_atoms: fee,
                change_atoms: 0,
                estimated_size_bytes: est_size,
                input_count: utxos.len(),
                op_return_bytes,
            });
        }

        let mut rng = PlatformRng;
        let mut input_src = self
            .txstore
            .make_input_source(&mut r, &mut rng, account, 1, sync_height, None)
            .map_err(|err| format!("input source failed: {err}"))?;
        let mut change_src = PlaceholderChangeSource;
        let mut fetch_inputs = |target: Amount| input_src.select_inputs(target).cloned();
        let authored = new_unsigned_transaction(
            outputs.clone(),
            DEFAULT_RELAY_FEE_PER_KB,
            &mut fetch_inputs,
            &mut change_src,
            100_000,
        )
        .map_err(|err| format!("Insufficient funds or invalid transaction: {err}"))?;

        let change_idx = usize::try_from(authored.change_index).ok();
        let change_atoms = change_idx
            .and_then(|i| authored.tx.tx_out.get(i))
            .map_or(0, |o| o.value);
        let fee = authored
            .total_input
            .0
            .saturating_sub(outputs.iter().map(|o| o.value).sum::<i64>())
            .saturating_sub(change_atoms);
        let est_size = authored.estimated_signed_serialize_size.max(0) as usize;

        Ok(SendPreview {
            recipient: dest_addr.to_string(),
            amount_atoms,
            fee_atoms: fee,
            change_atoms,
            estimated_size_bytes: est_size,
            input_count: authored.tx.tx_in.len(),
            op_return_bytes,
        })
    }

    /// Authors, signs, records as unmined in `TxStore`, and returns a signed `MsgTx` ready
    /// for broadcast over `/ws/p2p` or `/api/v1/tools/broadcast`.
    ///
    /// # Errors
    /// Returns an error if locked, invalid recipient/amount, insufficient funds, or signing fails.
    pub fn author_and_sign_send(
        &self,
        account: u32,
        recipient: &str,
        amount_atoms: i64,
        sweep_all: bool,
        op_return_input: &str,
        now_unix_secs: i64,
    ) -> Result<SignedTxResult, String> {
        if self.is_locked() {
            return Err("Unlock the wallet before signing a transaction".to_string());
        }
        let (_dest_addr, mut outputs, _) =
            self.build_send_outputs(recipient, amount_atoms, sweep_all, op_return_input)?;

        let mut pending_internal_derivation: Option<(u32, [u8; 33])> = None;

        let authored: AuthoredTx = {
            let mut r = self
                .store
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            let (_, sync_height) = self
                .txstore
                .main_chain_tip(&mut r)
                .map_err(|err| format!("tip failed: {err}"))?;

            let mut authored = if sweep_all {
                let utxos = self.spendable_account_utxos(&mut r, account, sync_height)?;
                if utxos.is_empty() {
                    return Err("No confirmed spendable UTXOs in selected account".to_string());
                }
                let total_in: i64 = utxos
                    .iter()
                    .fold(0i64, |acc, u| acc.saturating_add(u.amount.0));
                let (est_size, fee) = sweep_size_and_fee(utxos.len(), &outputs)?;
                let send_amt = total_in.saturating_sub(fee);
                if send_amt <= 6030 {
                    return Err("Spendable balance is too small to cover network fee".to_string());
                }
                outputs[0].value = send_amt;
                let mut tx = MsgTx {
                    ser_type: TxSerializeType::Full,
                    version: GENERATED_TX_VERSION,
                    tx_in: Vec::with_capacity(utxos.len()),
                    tx_out: outputs.clone(),
                    lock_time: 0,
                    expiry: 0,
                };
                let mut prev_scripts = Vec::with_capacity(utxos.len());
                for u in &utxos {
                    tx.tx_in.push(dcroxide_wire::TxIn {
                        previous_out_point: u.outpoint,
                        sequence: 0xffff_ffff,
                        value_in: u.amount.0,
                        block_height: u.block_height as u32,
                        block_index: u.block_index,
                        signature_script: Vec::new(),
                    });
                    prev_scripts.push(u.pk_script.clone());
                }
                AuthoredTx {
                    tx,
                    prev_scripts,
                    total_input: Amount(total_in),
                    change_index: -1,
                    estimated_signed_serialize_size: est_size as i64,
                }
            } else {
                // Peek the next internal change address without burning the branch cursor
                // until transaction authoring & signing succeed AND change is actually emitted.
                let (next_idx, change_pub, change_ver, change_script) =
                    self.peek_next_branch_address(&mut r, account, INTERNAL_BRANCH)?;
                let mut rng = PlatformRng;
                let mut input_src = self
                    .txstore
                    .make_input_source(&mut r, &mut rng, account, 1, sync_height, None)
                    .map_err(|err| format!("input source failed: {err}"))?;
                let mut change_src = StaticChangeSource {
                    script: change_script,
                    version: change_ver,
                };
                let mut fetch_inputs = |target: Amount| input_src.select_inputs(target).cloned();
                let mut tx = new_unsigned_transaction(
                    outputs,
                    DEFAULT_RELAY_FEE_PER_KB,
                    &mut fetch_inputs,
                    &mut change_src,
                    MAX_STANDARD_TX_SIZE as i64,
                )
                .map_err(|err| format!("Failed authoring transaction: {err}"))?;
                let _ = tx.randomize_change_position();
                if tx.change_index >= 0 {
                    pending_internal_derivation = Some((next_idx, change_pub));
                }
                tx
            };

            let mut secrets = WalletSecretsSource {
                manager: &self.manager,
                reader: &mut r,
                params: &self.params,
            };
            authored
                .add_all_input_scripts(&mut secrets)
                .map_err(|err| format!("Failed signing transaction inputs: {err}"))?;
            authored
        };

        let raw_bytes = authored.tx.serialize();
        let txid = authored.tx.tx_hash().to_string();
        let total_out: i64 = authored
            .tx
            .tx_out
            .iter()
            .fold(0i64, |acc, o| acc.saturating_add(o.value));
        let fee_atoms = authored.total_input.0.saturating_sub(total_out);
        let size_bytes = raw_bytes.len();

        let rec = TxRecord::from_msg_tx(authored.tx, now_unix_secs)
            .map_err(|err| format!("failed building TxRecord: {err}"))?;
        self.record_unmined_tx_with_internal_commit(
            &rec,
            pending_internal_derivation.map(|(idx, pub_key)| (account, idx, pub_key)),
        )?;

        Ok(SignedTxResult {
            txid,
            raw_tx_hex: encode_hex_lower(&raw_bytes),
            fee_atoms,
            size_bytes,
        })
    }

    /// Consolidates up to `max_inputs` spendable UTXOs of `account` into a single fresh
    /// internal address output.
    ///
    /// # Errors
    /// Returns an error if locked, fewer than 2 UTXOs exist, or signing fails.
    pub fn consolidate_utxos(
        &self,
        account: u32,
        max_inputs: usize,
        now_unix_secs: i64,
    ) -> Result<SignedTxResult, String> {
        if self.is_locked() {
            return Err("Unlock the wallet before consolidating UTXOs".to_string());
        }
        let cap = max_inputs.clamp(2, 200);
        let (authored, fee, next_idx, dest_pub) = {
            let mut r = self
                .store
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            let (_, sync_height) = self
                .txstore
                .main_chain_tip(&mut r)
                .map_err(|err| format!("tip failed: {err}"))?;
            let mut utxos = self.spendable_account_utxos(&mut r, account, sync_height)?;
            utxos.truncate(cap);
            if utxos.len() < 2 {
                return Err("Need at least 2 confirmed UTXOs to consolidate".to_string());
            }
            let (next_idx, dest_pub, ver, pk_script) =
                self.peek_next_branch_address(&mut r, account, INTERNAL_BRANCH)?;
            let total_in: i64 = utxos
                .iter()
                .fold(0i64, |acc, u| acc.saturating_add(u.amount.0));
            let dummy_out = [TxOut {
                value: 0,
                version: ver,
                pk_script: pk_script.clone(),
            }];
            let (est_size, fee) = sweep_size_and_fee(utxos.len(), &dummy_out)?;
            let out_val = total_in.saturating_sub(fee);
            if out_val <= 6030 {
                return Err("Combined UTXO value does not cover consolidation fee".to_string());
            }

            let mut tx = MsgTx {
                ser_type: TxSerializeType::Full,
                version: GENERATED_TX_VERSION,
                tx_in: Vec::with_capacity(utxos.len()),
                tx_out: vec![TxOut {
                    value: out_val,
                    version: ver,
                    pk_script,
                }],
                lock_time: 0,
                expiry: 0,
            };
            let mut prev_scripts = Vec::with_capacity(utxos.len());
            for u in &utxos {
                tx.tx_in.push(dcroxide_wire::TxIn {
                    previous_out_point: u.outpoint,
                    sequence: 0xffff_ffff,
                    value_in: u.amount.0,
                    block_height: u.block_height as u32,
                    block_index: u.block_index,
                    signature_script: Vec::new(),
                });
                prev_scripts.push(u.pk_script.clone());
            }
            let mut authored = AuthoredTx {
                tx,
                prev_scripts,
                total_input: Amount(total_in),
                change_index: -1,
                estimated_signed_serialize_size: est_size as i64,
            };
            let mut secrets = WalletSecretsSource {
                manager: &self.manager,
                reader: &mut r,
                params: &self.params,
            };
            authored
                .add_all_input_scripts(&mut secrets)
                .map_err(|err| format!("Failed signing consolidation tx: {err}"))?;
            (authored, fee, next_idx, dest_pub)
        };

        let raw_bytes = authored.tx.serialize();
        let txid = authored.tx.tx_hash().to_string();
        let rec = TxRecord::from_msg_tx(authored.tx, now_unix_secs)
            .map_err(|err| format!("failed building TxRecord: {err}"))?;
        self.record_unmined_tx_with_internal_commit(&rec, Some((account, next_idx, dest_pub)))?;

        Ok(SignedTxResult {
            txid,
            raw_tx_hex: encode_hex_lower(&raw_bytes),
            fee_atoms: fee,
            size_bytes: raw_bytes.len(),
        })
    }

    fn peek_next_branch_address(
        &self,
        r: &mut purse_store::ReadTx,
        account: u32,
        branch: u32,
    ) -> Result<(u32, [u8; 33], u16, Vec<u8>), String> {
        let props = self
            .manager
            .account_properties(r, account)
            .map_err(|err| format!("account lookup failed: {err}"))?;
        let next_idx = if branch == INTERNAL_BRANCH {
            props.last_returned_internal_index.wrapping_add(1)
        } else {
            props.last_returned_external_index.wrapping_add(1)
        };
        let branch_key = self
            .manager
            .account_branch_extended_pub_key(r, account, branch)
            .map_err(|err| format!("xpub derivation failed: {err}"))?;
        let child_key = branch_key
            .child(next_idx)
            .map_err(|err| format!("child derivation failed: {err}"))?;
        let pub_slice = child_key.serialized_pub_key();
        let mut pub_arr = [0u8; 33];
        if pub_slice.len() != 33 {
            return Err("unexpected serialized public key length".to_string());
        }
        pub_arr.copy_from_slice(pub_slice);
        let h160 = hash160(&pub_arr);
        let addr = new_address_pub_key_hash_ecdsa_secp256k1_v0(&h160, &self.params)
            .map_err(|err| format!("address encode failed: {err}"))?;
        let (ver, script) = addr.payment_script();
        Ok((next_idx, pub_arr, ver, script))
    }

    fn record_unmined_tx_with_internal_commit(
        &self,
        rec: &TxRecord,
        internal_commit: Option<(u32, u32, [u8; 33])>,
    ) -> Result<(), String> {
        self.store
            .update(|tx| -> Result<(), StoreErr> {
                if let Some((acct, next_idx, pub_key)) = internal_commit {
                    self.manager.record_derived_address(
                        tx,
                        acct,
                        INTERNAL_BRANCH,
                        next_idx,
                        &pub_key,
                    )?;
                    self.manager
                        .mark_returned_child_index(tx, acct, INTERNAL_BRANCH, next_idx)?;
                    self.manager.sync_account_to_addr_index(
                        tx,
                        acct,
                        next_idx.saturating_add(DEFAULT_ADDR_GAP_LIMIT),
                        INTERNAL_BRANCH,
                    )?;
                }
                self.txstore.insert_mem_pool_tx(tx, rec)?;
                for (vout, out) in rec.msg_tx().tx_out.iter().enumerate() {
                    let (_, addrs) = extract_addrs(out.version, &out.pk_script, &self.params);
                    for addr in addrs {
                        if let Ok(managed) = self.manager.address(tx, &addr) {
                            let acct = managed.account();
                            let is_change = managed.internal();
                            self.txstore
                                .add_credit(tx, rec, None, vout as u32, is_change, acct)?;
                            let _ = self.manager.mark_used(tx, &addr);
                            break;
                        }
                    }
                }
                Ok(())
            })
            .map_err(|err| format!("Failed recording unmined tx: {}", err.0))
    }

    /// Inserts an unmined transaction into `TxStore` and credits any wallet-owned outputs.
    ///
    /// # Errors
    /// Returns an error if the store write fails.
    pub fn record_unmined_tx(&self, rec: &TxRecord) -> Result<(), String> {
        self.record_unmined_tx_with_internal_commit(rec, None)
    }

    /// Lists wallet transactions (unmined mempool first, then mined newest first).
    ///
    /// # Errors
    /// Returns an error if the store cannot be read.
    pub fn list_transactions(&self, limit: usize) -> Result<Vec<TxRecordView>, String> {
        let mut r = self
            .store
            .read()
            .map_err(|err| format!("read tx failed: {err}"))?;
        let (_, tip_height) = self
            .txstore
            .main_chain_tip(&mut r)
            .map_err(|err| format!("tip failed: {err}"))?;

        let mut acct_names: BTreeMap<u32, String> = BTreeMap::new();
        if let Ok(nums) = self.manager.for_each_account(&mut r) {
            for n in nums {
                if let Ok(bytes) = self.manager.account_name(&mut r, n) {
                    acct_names.insert(n, String::from_utf8_lossy(&bytes).to_string());
                }
            }
        }
        self.list_transactions_in_tx(&mut r, tip_height, &acct_names, limit)
    }

    fn list_transactions_in_tx(
        &self,
        r: &mut purse_store::ReadTx,
        tip_height: i32,
        acct_names: &BTreeMap<u32, String>,
        limit: usize,
    ) -> Result<Vec<TxRecordView>, String> {
        let mut rows = Vec::new();
        let cap = limit.clamp(1, 500);
        // Pass `(begin = -1, end = 0)` so `range_transactions_with` visits ALL unmined
        // mempool transactions FIRST and then walks mined blocks downwards from tip to 0,
        // never dropping unmined transactions when mined history exceeds `cap`.
        self.txstore
            .range_transactions_with(r, -1, 0, |r_tx, details| {
                for detail in details {
                    rows.push(self.format_tx_detail(r_tx, detail, tip_height, acct_names));
                    if rows.len() >= cap {
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .map_err(|err| format!("transaction query failed: {err}"))?;

        rows.sort_by(|a, b| {
            let a_unconf = a.height < 0;
            let b_unconf = b.height < 0;
            b_unconf
                .cmp(&a_unconf)
                .then_with(|| b.height.cmp(&a.height))
                .then_with(|| b.timestamp.cmp(&a.timestamp))
        });
        rows.truncate(cap);
        Ok(rows)
    }

    /// Exports wallet transaction history as RFC 4180 CSV with spreadsheet formula-injection
    /// neutralization on all text columns.
    ///
    /// # Errors
    /// Returns an error if transactions cannot be read.
    pub fn export_transactions_csv(&self) -> Result<String, String> {
        let txs = self.list_transactions(500)?;
        let mut csv = String::from(
            "txid,kind,amount_dcr,fee_dcr,confirmations,height,timestamp_utc,account,address,op_return\n",
        );
        for t in txs {
            let amt = format_dcr_signed(t.net_atoms);
            let fee = format_dcr_signed(t.fee_atoms);
            let _ = writeln!(
                &mut csv,
                "{},{},{},{},{},{},{},{},{},{}",
                escape_csv_cell(&t.txid),
                escape_csv_cell(&t.kind),
                amt,
                fee,
                t.confirmations,
                t.height,
                t.timestamp,
                escape_csv_cell(&t.account),
                escape_csv_cell(&t.address),
                escape_csv_cell(&t.op_return),
            );
        }
        Ok(csv)
    }

    /// Signs a `"Decred Signed Message:\n"` message with the private key of `address_str`.
    ///
    /// # Errors
    /// Returns an error if locked, address is not owned by this wallet, or signing fails.
    pub fn sign_message(&self, address_str: &str, message: &str) -> Result<String, String> {
        if self.is_locked() {
            return Err("Unlock the wallet before signing a message".to_string());
        }
        let addr = decode_address(address_str.trim(), &self.params)
            .map_err(|_| "Invalid Decred address".to_string())?;
        let priv_key = {
            let mut r = self
                .store
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            self.manager
                .private_key(&mut r, &addr)
                .map_err(|_| "Address does not belong to this wallet".to_string())?
        };
        let key_bytes = priv_key.serialize();
        let sk = PrivateKey::from_bytes(&key_bytes)
            .ok_or_else(|| "Invalid private key scalar".to_string())?;
        let digest = decred_message_digest(message);
        let sig = sign_compact(&sk, &digest, true);
        Ok(BASE64_STD.encode(sig))
    }

    /// Signs Politeia `ticketvote/v1/castballot` votes for wallet-owned tickets present in
    /// `eligible_tickets` using each ticket's `SStx` output 1 commitment private key.
    ///
    /// # Errors
    /// Returns an error if the wallet is locked, any parameter is malformed, or the store
    /// cannot be read.
    pub fn sign_eligible_politeia_tickets(
        &self,
        token: &str,
        eligible_tickets: &[String],
        votebit_hex: &str,
    ) -> Result<Vec<SignedPoliteiaVote>, String> {
        if self.is_locked() {
            return Err("Unlock the wallet before signing Politeia ticket votes".to_string());
        }
        let clean_token = token.trim();
        if clean_token.is_empty()
            || clean_token.len() > 64
            || !clean_token.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("Invalid Politeia proposal token".to_string());
        }
        let clean_votebit = votebit_hex.trim().to_ascii_lowercase();
        let parsed_votebit = u64::from_str_radix(&clean_votebit, 16)
            .map_err(|_| "Invalid Politeia vote bit hex".to_string())?;
        if clean_votebit.is_empty() || clean_votebit.len() > 16 || parsed_votebit == 0 {
            return Err("Invalid Politeia vote bit hex".to_string());
        }

        let mut eligible_set: HashSet<String> = HashSet::with_capacity(eligible_tickets.len());
        for raw in eligible_tickets {
            let norm = normalize_sha256_hex(raw)
                .ok_or_else(|| "Invalid ticket hash in eligible_tickets list".to_string())?;
            eligible_set.insert(norm);
        }

        let mut r = self
            .store
            .read()
            .map_err(|err| format!("read tx failed: {err}"))?;
        let tickets = self
            .txstore
            .iterate_tickets(&mut r)
            .map_err(|err| format!("ticket query failed: {err}"))?;

        let mut signed = Vec::new();
        for t in tickets {
            if t.record.tx_type() != StakeTxType::SStx {
                continue;
            }
            let ticket_hex = Hash(t.record.hash().0).to_string();
            if !eligible_set.contains(&ticket_hex) {
                continue;
            }
            let msg_tx = t.record.msg_tx();
            // Decred SStx layout: output 0 is voting rights (VSP/voter), output 1 is the
            // stake commitment (`OP_RETURN` encoding commitment pubkey/script hash).
            let Some(commit_out) = msg_tx.tx_out.get(1) else {
                continue;
            };
            let Ok(commit_addr) =
                addr_from_sstx_pk_scr_commitment(&commit_out.pk_script, &self.params)
            else {
                continue;
            };
            let Ok(priv_key) = self.manager.private_key(&mut r, &commit_addr) else {
                continue;
            };
            let key_bytes = priv_key.serialize();
            let Some(sk) = PrivateKey::from_bytes(&key_bytes) else {
                continue;
            };
            let payload = format!("{clean_token}{ticket_hex}{clean_votebit}");
            let digest = decred_message_digest(&payload);
            let compact = sign_compact(&sk, &digest, true);
            signed.push(SignedPoliteiaVote {
                token: clean_token.to_string(),
                ticket: ticket_hex,
                votebit: clean_votebit.clone(),
                signature: encode_ballot_signature_hex(&compact),
            });
        }
        Ok(signed)
    }

    /// Returns spendable confirmed P2PKH UTXOs for `account`.
    pub(crate) fn spendable_account_utxos(
        &self,
        r: &mut purse_store::ReadTx,
        account: u32,
        sync_height: i32,
    ) -> Result<Vec<SpendableUtxo>, String> {
        let mut rng = PlatformRng;
        let mut src = self
            .txstore
            .make_input_source(r, &mut rng, account, 1, sync_height, None)
            .map_err(|err| format!("make_input_source failed: {err}"))?;
        let detail = src
            .select_inputs(Amount(i64::MAX / 4))
            .map_err(|err| format!("select_inputs failed: {err}"))?
            .clone();
        let mut out = Vec::with_capacity(detail.inputs.len());
        for (inp, script) in detail.inputs.into_iter().zip(detail.scripts) {
            out.push(SpendableUtxo {
                outpoint: inp.previous_out_point,
                amount: Amount(inp.value_in),
                pk_script: script,
                block_height: inp.block_height as i32,
                block_index: inp.block_index,
            });
        }
        Ok(out)
    }

    /// Looks up the decrypted secp256k1 private key bytes for a wallet P2PKH `pk_script`.
    pub(crate) fn private_key_for_script(
        &self,
        pk_script: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, String> {
        let (_, addrs) = extract_addrs(0, pk_script, &self.params);
        let addr = addrs
            .first()
            .ok_or_else(|| "cannot extract address from script".to_string())?;
        let mut r = self
            .store
            .read()
            .map_err(|err| format!("read tx failed: {err}"))?;
        let key = self
            .manager
            .private_key(&mut r, addr)
            .map_err(|err| format!("private key lookup failed: {err}"))?;
        Ok(key.serialize())
    }

    fn build_send_outputs(
        &self,
        recipient: &str,
        amount_atoms: i64,
        sweep_all: bool,
        op_return_input: &str,
    ) -> Result<(Address, Vec<TxOut>, usize), String> {
        let trimmed = recipient.trim();
        let parsed = if trimmed
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"decred:"))
        {
            Some(parse_decred_uri(trimmed))
        } else {
            None
        };
        let addr_str = parsed
            .as_ref()
            .map_or_else(|| trimmed.to_string(), |p| p.address.clone());
        let dest_addr = decode_address(&addr_str, &self.params)
            .map_err(|_| "Invalid Decred recipient address for the active network".to_string())?;
        if !sweep_all && amount_atoms <= 6030 {
            return Err("Amount must be greater than dust (0.00006030 DCR)".to_string());
        }
        let (ver, pk_script) = dest_addr.payment_script();
        let mut outputs = vec![TxOut {
            value: if sweep_all { 10_000 } else { amount_atoms },
            version: ver,
            pk_script,
        }];
        let uri_op_ret = match parsed.as_ref().and_then(|p| p.op_return.as_deref()) {
            Some(raw) if !raw.trim().is_empty() => Some(parse_op_return_input(raw)?),
            _ => None,
        };
        let uri_memo = match parsed.as_ref().and_then(|p| p.memo.as_deref()) {
            Some(raw) if !raw.trim().is_empty() => {
                let bytes = raw.trim().as_bytes().to_vec();
                if bytes.len() > MAX_OP_RETURN_BYTES {
                    return Err(format!(
                        "OP_RETURN memo exceeds {MAX_OP_RETURN_BYTES}-byte Decred standard limit ({} bytes)",
                        bytes.len()
                    ));
                }
                Some(bytes)
            }
            _ => None,
        };
        let from_uri = match (uri_op_ret, uri_memo) {
            (Some(a), Some(b)) if a != b => {
                return Err(
                    "Conflicting ?op_return= and ?memo= parameters in decred: URI".to_string(),
                );
            }
            (Some(a), _) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let from_field = if op_return_input.trim().is_empty() {
            None
        } else {
            Some(parse_op_return_input(op_return_input)?)
        };
        let resolved_payload = match (from_uri, from_field) {
            (Some(a), Some(b)) if a != b => {
                return Err(
                    "Conflicting OP_RETURN data in URI and OP_RETURN field — clear one before sending"
                        .to_string(),
                );
            }
            (_, Some(b)) => Some(b),
            (Some(a), None) => Some(a),
            (None, None) => None,
        };
        let mut op_ret_len = 0usize;
        if let Some(payload) = resolved_payload {
            op_ret_len = payload.len();
            let script = build_op_return_script(&payload)?;
            outputs.push(TxOut {
                value: 0,
                version: 0,
                pk_script: script,
            });
        }
        Ok((dest_addr, outputs, op_ret_len))
    }

    fn format_tx_detail(
        &self,
        r: &mut purse_store::ReadTx,
        d: &purse_udb::txstore::TxDetails,
        tip_height: i32,
        acct_names: &BTreeMap<u32, String>,
    ) -> TxRecordView {
        let tx = d.record.msg_tx();
        let txid = Hash(d.record.hash().0).to_string();
        let height = d.height();
        let confirmations = if height < 0 {
            0
        } else {
            tip_height.saturating_sub(height).saturating_add(1).max(0)
        };
        let total_credit: i64 = d
            .credits
            .iter()
            .fold(0i64, |acc, c| acc.saturating_add(c.amount));
        let total_debit: i64 = d
            .debits
            .iter()
            .fold(0i64, |acc, db| acc.saturating_add(db.amount));
        let net_atoms = total_credit.saturating_sub(total_debit);

        let fee_atoms = if total_debit > 0 {
            let tx_out_sum: i64 = tx
                .tx_out
                .iter()
                .fold(0i64, |acc, o| acc.saturating_add(o.value));
            let tx_in_sum: i64 = tx
                .tx_in
                .iter()
                .fold(0i64, |acc, i| acc.saturating_add(i.value_in));
            if tx_in_sum >= tx_out_sum && tx_in_sum > 0 {
                tx_in_sum.saturating_sub(tx_out_sum)
            } else {
                total_debit.saturating_sub(total_credit).max(0)
            }
        } else {
            0
        };

        let kind = match d.record.tx_type() {
            StakeTxType::SStx => "ticket",
            StakeTxType::SSGen => "vote",
            StakeTxType::SSRtx => "revocation",
            _ => {
                if is_probable_coinjoin(tx) {
                    "mix"
                } else if total_debit == 0 {
                    "received"
                } else if net_atoms.saturating_abs() <= fee_atoms {
                    "self"
                } else {
                    "sent"
                }
            }
        };

        let mut acct_num = 0u32;
        for c in &d.credits {
            if let Some(out) = tx.tx_out.get(c.index as usize) {
                let (_, addrs) = extract_addrs(out.version, &out.pk_script, &self.params);
                if let Some(addr) = addrs.first()
                    && let Ok(acct) = self.manager.addr_account(r, addr)
                {
                    acct_num = acct;
                    break;
                }
            }
        }
        let account = acct_names
            .get(&acct_num)
            .cloned()
            .unwrap_or_else(|| format!("acct-{acct_num}"));

        let mut address = String::new();
        let mut op_return = String::new();
        for out in &tx.tx_out {
            if let Some(payload) = extract_op_return_payload_v0(out.version, &out.pk_script) {
                op_return = payload;
                continue;
            }
            if address.is_empty() {
                let (_, addrs) = extract_addrs(out.version, &out.pk_script, &self.params);
                if let Some(a) = addrs.first() {
                    address = a.to_string();
                }
            }
        }

        TxRecordView {
            txid,
            kind: kind.to_string(),
            net_atoms,
            fee_atoms,
            confirmations,
            height,
            timestamp: d.record.received(),
            account,
            address,
            op_return,
        }
    }
}

/// Confirmed spendable UTXO descriptor.
#[derive(Debug, Clone)]
pub(crate) struct SpendableUtxo {
    pub outpoint: OutPoint,
    pub amount: Amount,
    pub pk_script: Vec<u8>,
    pub block_height: i32,
    pub block_index: u32,
}

struct PlaceholderChangeSource;
impl ChangeSource for PlaceholderChangeSource {
    fn script(&mut self) -> Result<(Vec<u8>, u16), AnyError> {
        let mut s = Vec::with_capacity(25);
        s.extend_from_slice(&[0x76, 0xa9, 0x14]);
        s.extend_from_slice(&[0u8; 20]);
        s.extend_from_slice(&[0x88, 0xac]);
        Ok((s, 0))
    }

    fn script_size(&self) -> i64 {
        25
    }
}

struct StaticChangeSource {
    script: Vec<u8>,
    version: u16,
}

impl ChangeSource for StaticChangeSource {
    fn script(&mut self) -> Result<(Vec<u8>, u16), AnyError> {
        Ok((self.script.clone(), self.version))
    }

    fn script_size(&self) -> i64 {
        self.script.len() as i64
    }
}

struct WalletSecretsSource<'a> {
    manager: &'a Manager,
    reader: &'a mut purse_store::ReadTx,
    params: &'a Params,
}

impl SecretsSource for WalletSecretsSource<'_> {
    fn chain_params(&self) -> &Params {
        self.params
    }

    fn get_key(&mut self, addr: &Address) -> Result<(Vec<u8>, SignatureType, bool), AnyError> {
        let priv_key = self.manager.private_key(self.reader, addr)?;
        Ok((
            priv_key.serialize().to_vec(),
            SignatureType::EcdsaSecp256k1,
            true,
        ))
    }

    fn get_script(&mut self, addr: &Address) -> Result<Vec<u8>, AnyError> {
        match self.manager.address(self.reader, addr)? {
            ManagedAddress::Script { script, .. } => Ok(script),
            ManagedAddress::PubKey { .. } => {
                Err(e!(Kind::NotExist, "no redeem script for pubkey address").into())
            }
        }
    }
}

fn accumulate_balance(summary: &mut BalanceSummary, name: &str, bal: &Balances) {
    let spend = bal.spendable;
    summary.total_atoms = summary.total_atoms.saturating_add(bal.total);
    summary.spendable_atoms = summary.spendable_atoms.saturating_add(spend);
    summary.unconfirmed_atoms = summary.unconfirmed_atoms.saturating_add(bal.unconfirmed);
    summary.immature_atoms = summary
        .immature_atoms
        .saturating_add(bal.immature_coinbase_rewards)
        .saturating_add(bal.immature_stake_generation);
    summary.locked_tickets_atoms = summary
        .locked_tickets_atoms
        .saturating_add(bal.locked_by_tickets);
    if name.eq_ignore_ascii_case("mixed") {
        summary.mixed_atoms = summary.mixed_atoms.saturating_add(spend);
    } else {
        summary.unmixed_atoms = summary.unmixed_atoms.saturating_add(spend);
    }
}

fn sweep_size_and_fee(input_count: usize, outputs: &[TxOut]) -> Result<(usize, i64), String> {
    let out_script_sizes: Vec<usize> = outputs.iter().map(|o| o.pk_script.len()).collect();
    let est_size = estimate_p2pkh_v0_serialize_size(input_count, &out_script_sizes);
    if est_size > MAX_STANDARD_TX_SIZE {
        return Err(format!(
            "Transaction size ({est_size} bytes for {input_count} inputs) exceeds {MAX_STANDARD_TX_SIZE}-byte Decred standard limit — consolidate UTXOs first"
        ));
    }
    Ok((est_size, fee_for_size(est_size)))
}

fn fee_for_size(size_bytes: usize) -> i64 {
    let kb = (size_bytes as i64).saturating_add(999) / 1000;
    kb.max(1).saturating_mul(DEFAULT_RELAY_FEE_PER_KB.0)
}

fn is_probable_coinjoin(tx: &MsgTx) -> bool {
    if tx.tx_in.len() < 3 || tx.tx_out.len() < 3 {
        return false;
    }
    let mut counts: BTreeMap<i64, usize> = BTreeMap::new();
    for out in &tx.tx_out {
        if out.value > 0 && (out.value as u64).is_power_of_two() {
            *counts.entry(out.value).or_insert(0) += 1;
        }
    }
    counts.values().any(|&c| c >= 3)
}

/// Computes `"Decred Signed Message:\n"` BLAKE-256 digest matching `dcrd`/`dcrwallet`.
#[must_use]
pub fn decred_message_digest(message: &str) -> [u8; 32] {
    const HEADER: &[u8] = b"Decred Signed Message:\n";
    let mut buf = Vec::with_capacity(HEADER.len() + message.len() + 16);
    write_var_int(&mut buf, HEADER.len() as u64);
    buf.extend_from_slice(HEADER);
    write_var_int(&mut buf, message.len() as u64);
    buf.extend_from_slice(message.as_bytes());
    hash_b(&buf)
}

/// Verifies a `"Decred Signed Message:\n"` Base64 compact ECDSA signature offline.
///
/// # Errors
/// Returns an error if the address or Base64 signature is malformed.
pub fn verify_decred_message(
    network: NetworkKind,
    address_str: &str,
    message: &str,
    signature_b64: &str,
) -> Result<bool, String> {
    let params = network.params();
    let expected_addr = decode_address(address_str.trim(), &params)
        .map_err(|_| "Invalid Decred address".to_string())?;
    let trimmed_sig = signature_b64.trim();
    if trimmed_sig.is_empty() || trimmed_sig.len() > MAX_SIGNATURE_B64_LEN {
        return Err("Signature length is invalid for a 65-byte compact signature".to_string());
    }
    let sig_bytes = BASE64_STD
        .decode(trimmed_sig)
        .map_err(|_| "Signature is not valid Base64".to_string())?;
    if sig_bytes.len() != 65 {
        return Err("Compact signature must be exactly 65 bytes".to_string());
    }
    let digest = decred_message_digest(message);
    let (pub_key, compressed): (PublicKey, bool) = recover_compact(&sig_bytes, &digest)
        .map_err(|_| "Failed recovering public key from signature".to_string())?;
    let pk_bytes = if compressed {
        pub_key.serialize_compressed().to_vec()
    } else {
        pub_key.serialize_uncompressed().to_vec()
    };
    let h160 = hash160(&pk_bytes);
    let recovered = new_address_pub_key_hash_ecdsa_secp256k1_v0(&h160, &params)
        .map_err(|err| format!("address recovery failed: {err}"))?;
    Ok(recovered.to_string() == expected_addr.to_string())
}

/// Validates a Decred address across Mainnet, Testnet, and Simnet and checks whether
/// it belongs to the currently open wallet.
#[must_use]
pub fn validate_address_info(
    wallet: Option<&WasmWallet>,
    fallback_net: NetworkKind,
    addr_str: &str,
) -> serde_json::Value {
    let trimmed = addr_str.trim();
    let active_net = wallet.map_or(fallback_net, WasmWallet::network);
    if trimmed.is_empty() {
        return serde_json::json!({
            "valid": false,
            "address": trimmed,
            "detected_network": serde_json::Value::Null,
            "matches_wallet_network": false,
            "is_mine": false,
            "account": serde_json::Value::Null,
            "error": "Enter a Decred address to validate",
        });
    }

    for candidate_net in [
        NetworkKind::Mainnet,
        NetworkKind::Testnet3,
        NetworkKind::Simnet,
    ] {
        let params = candidate_net.params();
        if let Ok(decoded) = decode_address(trimmed, &params) {
            let matches_net = candidate_net == active_net;
            let mut is_mine = false;
            let mut account_name: Option<String> = None;
            if matches_net
                && let Some(w) = wallet
                && let Ok(mut r) = w.store.read()
                && let Ok(acct_num) = w.manager.addr_account(&mut r, &decoded)
            {
                is_mine = true;
                if let Ok(name_bytes) = w.manager.account_name(&mut r, acct_num) {
                    account_name = Some(String::from_utf8_lossy(&name_bytes).to_string());
                }
            }
            return serde_json::json!({
                "valid": true,
                "address": decoded.to_string(),
                "detected_network": candidate_net.as_str(),
                "matches_wallet_network": matches_net,
                "is_mine": is_mine,
                "account": account_name,
            });
        }
    }

    serde_json::json!({
        "valid": false,
        "address": trimmed,
        "detected_network": serde_json::Value::Null,
        "matches_wallet_network": false,
        "is_mine": false,
        "account": serde_json::Value::Null,
        "error": "Invalid Decred address checksum or format",
    })
}

/// Decodes a hex-encoded Decred transaction for the Tools inspector.
///
/// # Errors
/// Returns an error if the hex or transaction wire encoding is invalid.
pub fn decode_raw_transaction(
    network: NetworkKind,
    raw_hex: &str,
) -> Result<DecodedTxSummary, String> {
    let clean = raw_hex.trim().strip_prefix("0x").unwrap_or(raw_hex.trim());
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return Err("Enter a valid hexadecimal raw transaction".to_string());
    }
    if clean.len() > MAX_RAW_TX_HEX_LEN {
        return Err(format!(
            "Raw transaction hex exceeds {} MiB safety limit",
            MAX_RAW_TX_HEX_LEN / (2 * 1024 * 1024)
        ));
    }
    let mut bytes = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "Invalid hex".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "Invalid hex".to_string())?;
        bytes.push((hi << 4) | lo);
    }
    let (tx, consumed) =
        MsgTx::from_bytes(&bytes).map_err(|err| format!("Invalid Decred MsgTx: {err}"))?;
    if consumed != bytes.len() {
        return Err("Trailing bytes after transaction".to_string());
    }
    let params = network.params();
    let inputs = tx
        .tx_in
        .iter()
        .map(|i| DecodedTxIn {
            prev_txid: i.previous_out_point.hash.to_string(),
            prev_index: i.previous_out_point.index,
            tree: i.previous_out_point.tree,
            value_in: i.value_in,
        })
        .collect();
    let outputs = tx
        .tx_out
        .iter()
        .enumerate()
        .map(|(idx, o)| {
            let (st, addrs) = extract_addrs(o.version, &o.pk_script, &params);
            DecodedTxOut {
                index: idx,
                value_atoms: o.value,
                script_type: st.to_string(),
                addresses: addrs.into_iter().map(|a| a.to_string()).collect(),
                op_return: extract_op_return_payload_v0(o.version, &o.pk_script),
            }
        })
        .collect();

    Ok(DecodedTxSummary {
        txid: tx.tx_hash().to_string(),
        version: tx.version,
        lock_time: tx.lock_time,
        expiry: tx.expiry,
        size_bytes: bytes.len(),
        inputs,
        outputs,
    })
}

/// Parses a `decred:` payment URI (`decred:<addr>?amount=<dcr>&op_return=<hex>&memo=<txt>&label=<txt>`).
#[must_use]
pub fn parse_decred_uri(raw: &str) -> ParsedPaymentUri {
    let trimmed = raw.trim();
    let without_fragment = match trimmed.split_once('#') {
        Some((before, _)) => before,
        None => trimmed,
    };
    let body = if without_fragment
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"decred:"))
    {
        let rest = &without_fragment[7..];
        rest.strip_prefix("//").unwrap_or(rest)
    } else {
        without_fragment
    };
    let (addr, query) = match body.split_once('?') {
        Some((a, q)) => (a.trim(), Some(q)),
        None => (body.trim(), None),
    };
    let mut parsed = ParsedPaymentUri {
        address: addr.to_string(),
        ..Default::default()
    };
    if let Some(q) = query {
        for pair in q.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let decoded = percent_decode(v);
            let val = decoded.trim();
            if val.is_empty() {
                continue;
            }
            match k.to_ascii_lowercase().as_str() {
                "amount" => parsed.amount = Some(val.to_string()),
                "op_return" | "opreturn" => parsed.op_return = Some(val.to_string()),
                "memo" => parsed.memo = Some(val.to_string()),
                "label" => parsed.label = Some(val.to_string()),
                _ => {}
            }
        }
    }
    parsed
}

/// Builds a `decred:` payment URI from address and optional amount / `op_return`.
#[must_use]
pub fn build_receive_payment_uri(address: &str, amount: &str, op_return: &str) -> String {
    let mut uri = format!("decred:{}", address.trim());
    let mut params = Vec::new();
    if !amount.trim().is_empty() {
        params.push(format!("amount={}", amount.trim()));
    }
    if !op_return.trim().is_empty() {
        params.push(format!("op_return={}", percent_encode(op_return.trim())));
    }
    if !params.is_empty() {
        uri.push('?');
        uri.push_str(&params.join("&"));
    }
    uri
}

/// Parses user `OP_RETURN` input (`0x...` or `hex:...` hex bytes, or plain UTF-8 text).
///
/// # Errors
/// Returns an error if the payload exceeds 256 bytes or contains invalid hex.
pub fn parse_op_return_input(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let bytes = if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .or_else(|| trimmed.strip_prefix("hex:"))
    {
        if hex_str.is_empty() {
            return Err("OP_RETURN data cannot be empty".to_string());
        }
        if hex_str.len() % 2 != 0 {
            return Err("OP_RETURN hex must have an even number of characters".to_string());
        }
        if hex_str.len() > MAX_OP_RETURN_BYTES * 2 {
            return Err(format!(
                "OP_RETURN payload exceeds {MAX_OP_RETURN_BYTES}-byte Decred standard limit ({} bytes)",
                hex_str.len() / 2
            ));
        }
        let mut out = Vec::with_capacity(hex_str.len() / 2);
        for chunk in hex_str.as_bytes().as_chunks::<2>().0 {
            let hi = hex_nibble(chunk[0]).ok_or_else(|| "Invalid OP_RETURN hex".to_string())?;
            let lo = hex_nibble(chunk[1]).ok_or_else(|| "Invalid OP_RETURN hex".to_string())?;
            out.push((hi << 4) | lo);
        }
        out
    } else {
        trimmed.as_bytes().to_vec()
    };
    if bytes.len() > MAX_OP_RETURN_BYTES {
        return Err(format!(
            "OP_RETURN payload exceeds {MAX_OP_RETURN_BYTES}-byte Decred standard limit ({} bytes)",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Builds a standard Decred `OP_RETURN <data>` script.
///
/// # Errors
/// Returns an error if `payload.len() > MAX_OP_RETURN_BYTES`.
pub fn build_op_return_script(payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_OP_RETURN_BYTES {
        return Err(format!(
            "OP_RETURN payload exceeds {MAX_OP_RETURN_BYTES} bytes"
        ));
    }
    ScriptBuilder::new()
        .add_op(OP_RETURN)
        .add_data(payload)
        .script()
        .map_err(|err| format!("failed building OP_RETURN script: {err}"))
}

/// Extracts a human-readable UTF-8 or `0x`-hex string from a version-0 standard
/// `OP_RETURN` pkScript, returning `None` for non-v0 scripts or non-null-data scripts.
#[must_use]
pub fn extract_op_return_payload_v0(script_version: u16, script: &[u8]) -> Option<String> {
    if script_version != 0 {
        return None;
    }
    extract_op_return_payload(script)
}

/// Extracts a human-readable UTF-8 or `0x`-hex string from an `OP_RETURN` pkScript.
#[must_use]
pub fn extract_op_return_payload(script: &[u8]) -> Option<String> {
    if !is_null_data_script_v0(script) {
        return None;
    }
    let payload: Vec<u8> = match script {
        [OP_RETURN] | [OP_RETURN, 0x00] => Vec::new(),
        [OP_RETURN, 0x4f] => vec![0x81],
        [OP_RETURN, op @ 0x51..=0x60] => vec![op - 0x50],
        [OP_RETURN, len @ 0x01..=0x4b, rest @ ..] if rest.len() == usize::from(*len) => {
            rest.to_vec()
        }
        [OP_RETURN, 0x4c, len, rest @ ..] if rest.len() == usize::from(*len) => rest.to_vec(),
        [OP_RETURN, 0x4d, lo, hi, rest @ ..]
            if rest.len() == usize::from(u16::from_le_bytes([*lo, *hi])) =>
        {
            rest.to_vec()
        }
        _ => return None,
    };
    if payload.is_empty() {
        return Some(String::new());
    }
    if let Ok(text) = std::str::from_utf8(&payload)
        && text.chars().all(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061C}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
    {
        return Some(text.to_string());
    }
    Some(format!("0x{}", encode_hex_lower(&payload)))
}

/// Renders a crisp inline SVG QR code (`EcLevel::H`) for `content`.
///
/// # Errors
/// Returns an error if `content` exceeds QR capacity.
pub fn render_qr_svg(content: &str) -> Result<String, String> {
    let code = QrCode::with_error_correction_level(content.as_bytes(), EcLevel::H)
        .map_err(|err| format!("QR generation failed: {err}"))?;
    let width = code.width();
    let quiet = 4usize;
    let total = width + quiet * 2;
    let mut path = String::with_capacity(width * width * 8);
    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == qrcode::Color::Dark {
                let _ = write!(&mut path, "M{},{}h1v1h-1z", x + quiet, y + quiet);
            }
        }
    }
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\"><rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/><path d=\"{path}\" fill=\"#0b101b\"/></svg>"
    ))
}

/// Escapes a CSV text cell per RFC 4180 and neutralizes spreadsheet formula injection
/// (CWE-1236) by prefixing `'` when the cell starts with `=`, `+`, `-`, `@`, `\t`, or `\r`
/// (ignoring leading ASCII spaces) and flattening CR/LF inside quoted cells.
#[must_use]
pub fn escape_csv_cell(field: &str) -> String {
    let trimmed_start = field.trim_start_matches(' ');
    let needs_prefix = matches!(field.as_bytes().first(), Some(b'\t' | b'\r'))
        || matches!(
            trimmed_start.as_bytes().first(),
            Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
        );
    let mut out = String::with_capacity(field.len() + 4);
    out.push('"');
    if needs_prefix {
        out.push('\'');
    }
    for ch in field.chars() {
        match ch {
            '"' => out.push_str("\"\""),
            '\r' | '\n' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn format_dcr_signed(atoms: i64) -> String {
    let sign = if atoms < 0 { "-" } else { "" };
    let abs = atoms.unsigned_abs();
    format!("{sign}{}.{:08}", abs / 100_000_000, abs % 100_000_000)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Regular tree constant accessor.
#[must_use]
pub const fn regular_tree() -> i8 {
    TX_TREE_REGULAR
}

/// Stake tree constant accessor.
#[must_use]
pub const fn stake_tree() -> i8 {
    TX_TREE_STAKE
}
