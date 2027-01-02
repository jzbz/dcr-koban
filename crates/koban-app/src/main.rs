// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Desktop application entrypoint (`dcr-koban`) bridging live `dcr-purse`
//! sessions (`PurseSession`), the Multi-Wallet Launcher, real QR rendering,
//! OS clipboard, SPV background notifications, and the Slint UI (`koban-ui`).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Sender, bounded};
use koban_core::{
    AccountRole, AppSettings, Atoms, BlockExplorer, CameraPreviewFrame, CompletedPoliteiaVote,
    ContactEntry, DcrtimeDigestReport, FiatCurrency, GeneratedSeed, HardwareDeviceInfo,
    HardwareNetwork, HardwareSigner, HardwareVendor, HashedTarget, MAX_MANUAL_TICKET_COUNT,
    MAX_MIXED_MANUAL_TICKET_COUNT, MixEpochStage, MockWalletEngine, NetworkKind, OpReturnInputMode,
    PassportBalancePackage, PoliteiaProposal, PreparedKeystoneSendTx, PreparedKeystoneSignMessage,
    PreparedPassportSendTx, PreparedPassportSignMessage, PreparedVspTicketSync,
    PreparedVspVoteChoiceSync, ProposalStatus, PurseSession, RecipientValidation, SeedFormat,
    SendPreview, StakingStatistics, StakingTaskCancel, SyncBackendMode, ThemeMode,
    TicketPurchaseOutcome, TicketPurchasePreview, TicketStatus, TimestampRecord, TimestampStatus,
    TorMode, TxKind, TxRecord, UrScanAccumulator, UrScanStep, UtxoConsolidationMode, UtxoRecord,
    VoteChoice, VspSyncOutcome, VspVoteChoiceSyncOutcome, WalletEntry, WalletRegistry,
    WalletSnapshot, WebcamScanUpdate, build_receive_payment_uri,
    build_receive_payment_uri_with_memo, compute_monthly_reward_bars,
    decode_qr_strings_from_image_bytes, detect_passport_airlock_dir, discover_devices,
    enumerate_devices, execute_dcrtime_submit, execute_dcrtime_verify, fetch_dcr_spot_minor_units,
    format_byte_size, format_next_vote_eta, format_op_return_input_status,
    format_relative_timestamp, format_staking_income_csv, format_timestamps_csv,
    format_timestamps_json, format_transactions_csv_with_notes, format_vote_duration_compact,
    format_vote_duration_long, format_with_commas, matches_wallet_delete_confirmation,
    normalize_sha256_hex, open_device, parse_birthday_input, parse_decred_uri,
    parse_formatted_seed_backup, parse_keystone_accounts_input, parse_passport_account_input,
    parse_ticket_count, random_token_hex_64, resolve_target_digest, resolve_uri_op_return,
    scan_qr_from_webcam, short_hex_id, split_address_for_display, try_read_proof_json_input,
    unescape_file_uri, validate_receive_memo, validate_receive_request_amount,
    validate_send_amount_input, verify_digests_chunked, write_private_file,
};
use koban_ui::{
    AccountRow, AgendaRow, ChartHoverPoint, CommandItem, ContactRow, HardwareDeviceItem,
    MainWindow, MonthlyRewardBarRow, ProposalRow, RewardChartSeries, SeedWordItem,
    StakingStatsData, TSpendRow, Theme, TicketRow, TimestampRow, TxRow, UtxoRow, VoteTimeBucketRow,
    VspFeeRow, VspRow, WalletListItem,
};
use qrcode::{Color as QrColor, EcLevel, QrCode};
use slint::winit_030::{EventResult as WinitEventResult, WinitWindowAccessor, winit};
use slint::{
    ComponentHandle, Image, Model, ModelRc, Rgb8Pixel, SharedPixelBuffer, SharedString, VecModel,
};

const TOAST_DURATION: Duration = Duration::from_millis(4000);
const TX_PAGE_SIZE: usize = 50;
const BUILD_GIT_HASH: &str = env!("KOBAN_GIT_HASH");

enum ActiveBackend {
    None,
    Demo(Box<MockWalletEngine>),
    Live(Box<PurseSession>),
}

#[derive(Debug, Clone)]
enum CommandPaletteAction {
    PrefillSendUri(String),
    SearchTx(String),
    VerifyDigest(String),
    OpenTxSubMode(i32),
    CopyFreshReceive,
    SaveReceiveQr,
    BuyTicket,
    ToggleMask,
    ToggleLock,
    RunBackup,
    ToggleRail,
    SetTheme(ThemeMode),
    OpenLauncher,
    OpenContacts,
    ToggleBuiltinTor,
    ExportStakingCsv,
    SwitchWallet(i32),
    GoRoute(i32),
}

struct CommandEntry {
    item: CommandItem,
    keywords: String,
    action: CommandPaletteAction,
}

fn looks_like_decred_address_or_uri(raw: &str) -> bool {
    let t = raw.trim();
    if t.len() >= 8
        && t.as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"decred:"))
    {
        return true;
    }
    (26..=42).contains(&t.len())
        && matches!(t.as_bytes().first(), Some(b'D' | b'T' | b'S'))
        && t.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn build_command_palette_entries_with_context(
    query: &str,
    snap: Option<&WalletSnapshot>,
    rail_collapsed: bool,
    theme: ThemeMode,
    contacts: &[ContactEntry],
    wallets: &[WalletEntry],
    active_wallet_key: Option<&str>,
) -> Vec<(CommandItem, CommandPaletteAction)> {
    let trimmed = query.trim();
    let mut dynamic: Vec<(CommandItem, CommandPaletteAction)> = Vec::new();

    if looks_like_decred_address_or_uri(trimmed) {
        let parsed = parse_decred_uri(trimmed);
        let subtitle = match &parsed.amount {
            Some(amt) => format!("To {} · {amt} DCR", parsed.address),
            None => format!("Prefill Send DCR composer for {}", parsed.address),
        };
        dynamic.push((
            CommandItem {
                id: "uri-send".into(),
                title: "Send DCR to Pasted Address / Payment URI".into(),
                subtitle: subtitle.into(),
                shortcut: "Enter".into(),
                tone: 1,
            },
            CommandPaletteAction::PrefillSendUri(trimmed.to_string()),
        ));
    } else if let Some(digest) = normalize_sha256_hex(trimmed) {
        let short = short_hex_id(&digest);
        dynamic.push((
            CommandItem {
                id: "hash-tx".into(),
                title: "Search Transaction History for Hash".into(),
                subtitle: format!("Filter Activity ledger by {short}").into(),
                shortcut: "Enter".into(),
                tone: 1,
            },
            CommandPaletteAction::SearchTx(digest.clone()),
        ));
        dynamic.push((
            CommandItem {
                id: "hash-dcrtime".into(),
                title: "Verify SHA-256 Digest on dcrtime".into(),
                subtitle: format!("Check blockchain timestamp proof for {short}").into(),
                shortcut: SharedString::new(),
                tone: 3,
            },
            CommandPaletteAction::VerifyDigest(digest),
        ));
    }

    let ticket_sub = snap.map_or_else(
        || "Choose quantity & confirm PoS ticket purchase".to_string(),
        |s| {
            if s.hide_balances {
                "Choose quantity & confirm PoS ticket purchase".to_string()
            } else {
                format!(
                    "Staking · {} DCR ticket price · confirm before buying",
                    s.staking.current_ticket_price.format_short()
                )
            }
        },
    );
    let recv_sub = snap.map_or_else(
        || "Generate & copy a fresh deposit address".to_string(),
        |s| format!("Current: {}", s.receive_address),
    );
    let locked = snap.is_some_and(|s| s.locked);

    let tor_is_arti = snap.is_some_and(|s| s.network.tor_mode == TorMode::BuiltInArti);
    let mut catalog = vec![
        CommandEntry {
            item: CommandItem {
                id: "send".into(),
                title: "Send DCR".into(),
                subtitle: "Open focused Send DCR composer".into(),
                shortcut: "^2".into(),
                tone: 1,
            },
            keywords: "send pay transfer composer uri op_return".to_string(),
            action: CommandPaletteAction::OpenTxSubMode(1),
        },
        CommandEntry {
            item: CommandItem {
                id: "receive".into(),
                title: "Receive DCR & Branded QR".into(),
                subtitle: "Open Receive QR medallion & payment request URI builder".into(),
                shortcut: SharedString::new(),
                tone: 2,
            },
            keywords: "receive qr address deposit request uri".to_string(),
            action: CommandPaletteAction::OpenTxSubMode(2),
        },
        CommandEntry {
            item: CommandItem {
                id: "contacts".into(),
                title: "Open Address Book / Contacts".into(),
                subtitle: format!("{} saved local contacts", contacts.len()).into(),
                shortcut: SharedString::new(),
                tone: 1,
            },
            keywords: "contacts address book recipient saved labels".to_string(),
            action: CommandPaletteAction::OpenContacts,
        },
        CommandEntry {
            item: CommandItem {
                id: "buy-ticket".into(),
                title: "Buy Staking Tickets".into(),
                subtitle: ticket_sub.into(),
                shortcut: SharedString::new(),
                tone: 1,
            },
            keywords: "stake ticket pos vsp vote buy".to_string(),
            action: CommandPaletteAction::BuyTicket,
        },
        CommandEntry {
            item: CommandItem {
                id: "export-staking-csv".into(),
                title: "Export Staking Income CSV".into(),
                subtitle: "Export PoS ticket vote rewards with UTC timestamps for accounting"
                    .into(),
                shortcut: SharedString::new(),
                tone: 2,
            },
            keywords: "export staking income csv tax rewards vote report".to_string(),
            action: CommandPaletteAction::ExportStakingCsv,
        },
        CommandEntry {
            item: CommandItem {
                id: "toggle-tor".into(),
                title: if tor_is_arti {
                    "Switch Tor Routing to Direct SPV".into()
                } else {
                    "Enable Built-in Tor (Arti)".into()
                },
                subtitle: "Toggle privacy routing through embedded Tor (Arti)".into(),
                shortcut: SharedString::new(),
                tone: 2,
            },
            keywords: "tor arti onion privacy network socks5 direct routing".to_string(),
            action: CommandPaletteAction::ToggleBuiltinTor,
        },
        CommandEntry {
            item: CommandItem {
                id: "copy-fresh-addr".into(),
                title: "Copy Fresh Receive Address".into(),
                subtitle: recv_sub.into(),
                shortcut: SharedString::new(),
                tone: 2,
            },
            keywords: "copy fresh new receive address clipboard".to_string(),
            action: CommandPaletteAction::CopyFreshReceive,
        },
        CommandEntry {
            item: CommandItem {
                id: "save-qr".into(),
                title: "Save Receive QR Code Image".into(),
                subtitle: "Export 768×768 branded Receive QR as PNG or SVG".into(),
                shortcut: SharedString::new(),
                tone: 2,
            },
            keywords: "save export download qr png svg image receive".to_string(),
            action: CommandPaletteAction::SaveReceiveQr,
        },
        CommandEntry {
            item: CommandItem {
                id: "mask".into(),
                title: "Toggle Hide Balances & Ticket Counts".into(),
                subtitle: "Mask or reveal all DCR figures and ticket counts".into(),
                shortcut: "^H".into(),
                tone: 0,
            },
            keywords: "hide mask eye privacy balances tickets".to_string(),
            action: CommandPaletteAction::ToggleMask,
        },
        CommandEntry {
            item: CommandItem {
                id: "backup".into(),
                title: "Run Live Verified Database Backup".into(),
                subtitle: "Compacted wallet.redb snapshot · BLAKE-256 verification".into(),
                shortcut: SharedString::new(),
                tone: 2,
            },
            keywords: "backup snapshot database redb blake verify".to_string(),
            action: CommandPaletteAction::RunBackup,
        },
        CommandEntry {
            item: CommandItem {
                id: "rail".into(),
                title: if rail_collapsed {
                    "Expand Floating Navigation Sidebar".into()
                } else {
                    "Collapse Sidebar to Icon-Only Rail".into()
                },
                subtitle: "Toggle 68px compact frosted-glass icon rail".into(),
                shortcut: "^B".into(),
                tone: 0,
            },
            keywords: "collapse expand sidebar rail compact icon".to_string(),
            action: CommandPaletteAction::ToggleRail,
        },
        CommandEntry {
            item: CommandItem {
                id: "lock".into(),
                title: if locked {
                    "Unlock Wallet".into()
                } else {
                    "Lock Wallet".into()
                },
                subtitle: "Manage spending & mixing passphrase in memory".into(),
                shortcut: "^L".into(),
                tone: 0,
            },
            keywords: "lock unlock passphrase security".to_string(),
            action: CommandPaletteAction::ToggleLock,
        },
        CommandEntry {
            item: CommandItem {
                id: "launcher".into(),
                title: "Switch Wallet / Open Launcher".into(),
                subtitle: "Open, create, restore, or pair a hardware wallet".into(),
                shortcut: SharedString::new(),
                tone: 0,
            },
            keywords: "switch wallet launcher restore trezor ledger".to_string(),
            action: CommandPaletteAction::OpenLauncher,
        },
        CommandEntry {
            item: CommandItem {
                id: "route-0".into(),
                title: "Go to Overview".into(),
                subtitle: "Portfolio summary, automation strip & staking chart".into(),
                shortcut: "^1".into(),
                tone: 1,
            },
            keywords: "overview dashboard home balance chart".to_string(),
            action: CommandPaletteAction::GoRoute(0),
        },
        CommandEntry {
            item: CommandItem {
                id: "route-1".into(),
                title: "Go to Transactions · Activity".into(),
                subtitle: "Full transaction history ledger & CSV export".into(),
                shortcut: "^2".into(),
                tone: 0,
            },
            keywords: "transactions history activity ledger csv".to_string(),
            action: CommandPaletteAction::OpenTxSubMode(0),
        },
        CommandEntry {
            item: CommandItem {
                id: "route-2".into(),
                title: "Go to Privacy · StakeShuffle".into(),
                subtitle: "CoinJoin mixer, routing pipeline & live epoch tracker".into(),
                shortcut: "^3".into(),
                tone: 2,
            },
            keywords: "privacy stakeshuffle coinjoin mix mixed unmixed".to_string(),
            action: CommandPaletteAction::GoRoute(2),
        },
        CommandEntry {
            item: CommandItem {
                id: "route-3".into(),
                title: "Go to Staking".into(),
                subtitle: "Auto-staking, Decred VSP directory & ticket ledger".into(),
                shortcut: "^4".into(),
                tone: 1,
            },
            keywords: "staking tickets vsp pos rewards".to_string(),
            action: CommandPaletteAction::GoRoute(3),
        },
        CommandEntry {
            item: CommandItem {
                id: "route-4".into(),
                title: "Go to Governance".into(),
                subtitle: "Politeia proposals, consensus agendas & treasury spends".into(),
                shortcut: "^5".into(),
                tone: 3,
            },
            keywords: "governance politeia proposals agendas treasury vote".to_string(),
            action: CommandPaletteAction::GoRoute(4),
        },
        CommandEntry {
            item: CommandItem {
                id: "route-5".into(),
                title: "Go to Accounts".into(),
                subtitle: "BIP-44 wallet accounts & extended public keys".into(),
                shortcut: "^6".into(),
                tone: 0,
            },
            keywords: "accounts bip44 xpub rename".to_string(),
            action: CommandPaletteAction::GoRoute(5),
        },
        CommandEntry {
            item: CommandItem {
                id: "route-6".into(),
                title: "Go to Timestamps · dcrtime".into(),
                subtitle: "Anchor & verify local SHA-256 file proofs on-chain".into(),
                shortcut: "^7".into(),
                tone: 3,
            },
            keywords: "timestamps dcrtime sha256 proof anchor verify".to_string(),
            action: CommandPaletteAction::GoRoute(6),
        },
        CommandEntry {
            item: CommandItem {
                id: "route-7".into(),
                title: "Go to Security & Tools".into(),
                subtitle: "Verified backups, UTXO optimizer, message signing & logs".into(),
                shortcut: "^8".into(),
                tone: 0,
            },
            keywords: "tools security utxo consolidate sign message logs diagnostics".to_string(),
            action: CommandPaletteAction::GoRoute(7),
        },
        CommandEntry {
            item: CommandItem {
                id: "route-8".into(),
                title: "Go to Settings".into(),
                subtitle: "SPV / dcroxide sync, Built-in Tor (Arti) & explorer".into(),
                shortcut: "^9".into(),
                tone: 0,
            },
            keywords: "settings tor arti socks5 dcroxide spv rpc explorer currency autolock"
                .to_string(),
            action: CommandPaletteAction::GoRoute(8),
        },
    ];

    for contact in contacts {
        let sub = if contact.note.is_empty() {
            format!("Send DCR · {}", short_hash_display(&contact.address))
        } else {
            format!(
                "Send DCR · {} · {}",
                short_hash_display(&contact.address),
                contact.note
            )
        };
        catalog.push(CommandEntry {
            item: CommandItem {
                id: format!("contact-{}", contact.address).into(),
                title: format!("Send to {}", contact.label).into(),
                subtitle: sub.into(),
                shortcut: SharedString::new(),
                tone: 1,
            },
            keywords: format!(
                "contact send pay {} {} {}",
                contact.label.to_ascii_lowercase(),
                contact.address.to_ascii_lowercase(),
                contact.note.to_ascii_lowercase()
            ),
            action: CommandPaletteAction::PrefillSendUri(contact.address.clone()),
        });
    }

    for (idx, w) in wallets.iter().enumerate() {
        let wk = w.storage_key();
        if active_wallet_key == Some(wk.as_str()) {
            continue;
        }
        if let Ok(idx_i32) = i32::try_from(idx) {
            catalog.push(CommandEntry {
                item: CommandItem {
                    id: format!("wallet-{wk}").into(),
                    title: format!("Switch Wallet to {}", w.name).into(),
                    subtitle: format!("Open {} wallet", w.network.display_name()).into(),
                    shortcut: SharedString::new(),
                    tone: 0,
                },
                keywords: format!(
                    "switch open wallet {} {}",
                    w.name.to_ascii_lowercase(),
                    w.network.display_name().to_ascii_lowercase()
                ),
                action: CommandPaletteAction::SwitchWallet(idx_i32),
            });
        }
    }

    for (target, id, title, subtitle, tone, keywords) in [
        (
            ThemeMode::ObsidianGold,
            "theme-obsidian-gold",
            "Switch Theme to Obsidian & Gold (Dark)",
            "Frosted glass over midnight obsidian with burnished Koban Gold",
            1,
            "theme dark obsidian gold appearance",
        ),
        (
            ThemeMode::WashiInk,
            "theme-washi-ink",
            "Switch Theme to Washi & Ink (Light)",
            "Luminous ceramic glass over warm Washi paper",
            1,
            "theme light washi ink appearance",
        ),
        (
            ThemeMode::DecredModern,
            "theme-decred-modern",
            "Switch Theme to Decred Modern",
            "Pure black stage with smoked glass, #2970ff electric & #2ed6a1 Teal",
            3,
            "theme decred modern black oled teal amber appearance",
        ),
        (
            ThemeMode::DecredBlue,
            "theme-decred-blue",
            "Switch Theme to Decred Blue",
            "Sapphire frosted glass over deep Decred Navy & Key Blue",
            3,
            "theme decred blue navy cobalt sapphire appearance",
        ),
        (
            ThemeMode::Stealth,
            "theme-stealth",
            "Switch Theme to Stealth",
            "Jet-black carbon glass with brushed titanium & platinum accents",
            0,
            "theme stealth jet black carbon titanium monochrome dark appearance",
        ),
    ] {
        if target != theme {
            catalog.push(CommandEntry {
                item: CommandItem {
                    id: id.into(),
                    title: title.into(),
                    subtitle: subtitle.into(),
                    shortcut: SharedString::new(),
                    tone,
                },
                keywords: keywords.to_string(),
                action: CommandPaletteAction::SetTheme(target),
            });
        }
    }

    let tokens: Vec<String> = trimmed
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .collect();

    for entry in catalog {
        if tokens.is_empty() {
            dynamic.push((entry.item, entry.action));
        } else {
            let haystack = format!(
                "{} {} {}",
                entry.item.title.as_str().to_ascii_lowercase(),
                entry.item.subtitle.as_str().to_ascii_lowercase(),
                entry.keywords
            );
            if tokens.iter().all(|tok| haystack.contains(tok)) {
                dynamic.push((entry.item, entry.action));
            }
        }
    }

    dynamic
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VspSyncPurpose {
    AutoRestore,
    ManualSync,
    SelectVsp,
    EnableAutoVsp,
    CustomVsp,
    EnableAutoStaking,
}

enum VspSyncTarget {
    Directory,
    CustomUrl(String),
    SelectIndex(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingUnlockAction {
    AutoMix,
    MixPause,
    AutoStaking,
    PreviewSend {
        recipient: String,
        amount: String,
        op_return: String,
        op_return_mode: OpReturnInputMode,
        source_account: Option<u32>,
        selected_utxos: Vec<String>,
    },
}

struct OpenedWalletSession {
    session: Box<PurseSession>,
    start_err: Option<String>,
    initial_snap: Box<WalletSnapshot>,
}

type RetireGate = Arc<(Mutex<bool>, Condvar)>;
type RetiringWalletMap = Arc<Mutex<HashMap<String, RetireGate>>>;

enum PoliteiaBgEvent {
    WalletOpenFinished {
        seq: u64,
        storage_key: String,
        name: String,
        result: Result<OpenedWalletSession, String>,
    },
    SyncFinished {
        wallet_key: String,
        result: Result<Vec<PoliteiaProposal>, String>,
    },
    VoteFinished {
        wallet_key: String,
        result: Result<CompletedPoliteiaVote, String>,
    },
    RateFinished {
        wallet_key: String,
        seq: u64,
        silent: bool,
        currency: FiatCurrency,
        result: Result<u64, String>,
    },
    TimestampPreviewHashed {
        seq: u64,
        size_str: String,
        result: Result<HashedTarget, String>,
    },
    TimestampSubmitFinished {
        wallet_key: String,
        result: Result<TimestampRecord, String>,
    },
    TimestampVerifyFinished {
        wallet_key: String,
        offline_proof: bool,
        result: Result<TimestampRecord, String>,
    },
    TimestampRefreshFinished {
        wallet_key: String,
        seq: u64,
        server_host: String,
        silent: bool,
        result: Result<Vec<DcrtimeDigestReport>, String>,
    },
    StakingStatus {
        wallet_key: String,
        seq: u64,
        status: String,
    },
    VspSyncFinished {
        wallet_key: String,
        seq: u64,
        purpose: VspSyncPurpose,
        result: Result<VspSyncOutcome, String>,
    },
    VspTicketSyncFinished {
        wallet_key: String,
        synced_count: usize,
    },
    TicketPurchaseFinished {
        wallet_key: String,
        seq: u64,
        result: Result<TicketPurchaseOutcome, String>,
    },
    TicketFeeRetryFinished {
        wallet_key: String,
        seq: u64,
        ticket_hash: String,
        result: Result<(String, Option<VspSyncOutcome>), String>,
    },
    VspVoteChoiceSyncFinished {
        wallet_key: String,
        seq: u64,
        outcome: VspVoteChoiceSyncOutcome,
    },
    SendFinished {
        wallet_key: String,
        seq: u64,
        is_hw: bool,
        result: Result<String, String>,
    },
    BackupFinished {
        wallet_key: String,
        seq: u64,
        result: Result<(String, String), String>,
    },
    WalletRescanFinished {
        wallet_key: String,
        seq: u64,
        result: Result<String, String>,
    },
    ConsolidationFinished {
        wallet_key: String,
        seq: u64,
        result: Result<String, String>,
    },
    ExportFinished {
        wallet_key: Option<String>,
        label: &'static str,
        result: Result<PathBuf, String>,
    },
    HardwareScanFinished {
        devices: Vec<HardwareDeviceInfo>,
        silent: bool,
    },
    HardwarePairXpubFinished {
        info: HardwareDeviceInfo,
        name: String,
        network: NetworkKind,
        account_index: u32,
        result: Result<String, String>,
    },
    QrImageDecoded {
        target: WebcamScanTarget,
        result: Result<String, String>,
    },
    HardwareVerifyFinished {
        wallet_key: String,
        seq: u64,
        result: Result<String, String>,
    },
    HardwareSignMsgFinished {
        wallet_key: String,
        seq: u64,
        result: Result<String, String>,
    },
    WebcamPreview {
        seq: u64,
        frame: CameraPreviewFrame,
    },
    WebcamProgress {
        seq: u64,
        percent: u8,
        hint: String,
    },
    WebcamCompleted {
        seq: u64,
        target: WebcamScanTarget,
        payload: String,
    },
    WebcamError {
        seq: u64,
        error: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WebcamScanTarget {
    PassportPair,
    KeystonePair,
    AirgapModal,
    SendComposer,
}

enum ActivePassportSession {
    None,
    SendTx {
        job: Box<PreparedPassportSendTx>,
        ur_frames: Vec<String>,
        qr_cursor: usize,
        wallet_key: String,
        seq: u64,
    },
    SignMessage {
        job: Box<PreparedPassportSignMessage>,
        ur_frames: Vec<String>,
        qr_cursor: usize,
    },
    KeystoneSendTx {
        job: Box<PreparedKeystoneSendTx>,
        ur_frames: Vec<String>,
        qr_cursor: usize,
        wallet_key: String,
        seq: u64,
    },
    KeystoneSignMessage {
        job: Box<PreparedKeystoneSignMessage>,
        ur_frames: Vec<String>,
        qr_cursor: usize,
    },
    BalanceSync {
        package: PassportBalancePackage,
    },
}

struct AppState {
    registry: WalletRegistry,
    settings: AppSettings,
    settings_warning: Option<String>,
    wallets: Vec<WalletEntry>,
    hardware_devices: Vec<HardwareDeviceInfo>,
    passport_session: ActivePassportSession,
    seed_format: SeedFormat,
    pending_seed: Option<GeneratedSeed>,
    pending_send: Option<(SendPreview, String)>,
    pending_ticket_purchase: Option<TicketPurchasePreview>,
    pending_delete_wallet: Option<WalletEntry>,
    pending_unlock_action: Option<(String, PendingUnlockAction)>,
    pending_payment_uri: Option<String>,
    wallet_open_seq: u64,
    wallet_open_in_flight: bool,
    retiring_wallets: RetiringWalletMap,
    tx_search_query: String,
    tx_active_filter: i32,
    tx_show_vsp_fees: bool,
    tx_display_limit: usize,
    tx_full_history_loaded: bool,
    selected_txid: String,
    ticket_active_filter: i32,
    models_bound: bool,
    tx_model: Rc<VecModel<TxRow>>,
    recent_tx_model: Rc<VecModel<TxRow>>,
    mix_tx_model: Rc<VecModel<TxRow>>,
    ticket_model: Rc<VecModel<TicketRow>>,
    vsp_fee_model: Rc<VecModel<VspFeeRow>>,
    receive_request_amount: String,
    receive_memo: String,
    receive_fiat_mode: bool,
    receive_account_override: Option<u32>,
    send_fiat_mode: bool,
    fiat_rate_currency: FiatCurrency,
    fiat_rate_minor: i64,
    selected_utxos: BTreeSet<String>,
    cached_utxos: Vec<UtxoRecord>,
    last_user_activity: Arc<Mutex<Instant>>,
    window_focused: Arc<AtomicBool>,
    search_debounce_timer: slint::Timer,
    pending_search_query: String,
    route_dirty: [bool; 9],
    last_qr_key: Option<(String, ThemeMode)>,
    airgap_qr_cache: HashMap<(String, i32), Image>,
    last_gauge_key: Option<(u8, ThemeMode)>,
    last_snapshot: Option<WalletSnapshot>,
    last_synced_wallet_key: Option<String>,
    last_liquid_reserve_synced: Option<Atoms>,
    command_actions: Vec<CommandPaletteAction>,
    session_epoch: u64,
    active_workers: HashMap<String, usize>,
    politeia_sync_wallet: Option<String>,
    politeia_vote_in_flight: bool,
    rate_refresh_wallet: Option<String>,
    rate_refresh_seq: u64,
    last_rate_auto_refresh: Option<(String, Instant)>,
    send_in_flight: bool,
    backup_in_flight: bool,
    rescan_in_flight: bool,
    rescan_cancel: Option<StakingTaskCancel>,
    consolidate_in_flight: bool,
    hw_op_in_flight: bool,
    vsp_sync_wallet: Option<String>,
    vsp_sync_seq: u64,
    vsp_auto_restore_tried: Option<String>,
    vsp_vote_choice_seq: u64,
    staking_op_wallet: Option<String>,
    staking_op_seq: u64,
    staking_status_text: String,
    staking_cancel: Option<StakingTaskCancel>,
    vote_notify_wallet: Option<String>,
    seen_vote_txids: HashSet<String>,
    vote_notify_armed: bool,
    pending_vote_notifications: Vec<TxRecord>,
    timestamp_preview_seq: Arc<AtomicU64>,
    timestamp_preview_busy: Arc<AtomicBool>,
    timestamp_refresh_wallet: Option<String>,
    timestamp_refresh_seq: u64,
    last_timestamp_auto_refresh: Option<(String, Instant)>,
    last_active_route: i32,
    politeia_events: Arc<Mutex<Vec<PoliteiaBgEvent>>>,
    clipboard: Option<arboard::Clipboard>,
    seed_clipboard_timer: slint::Timer,
    webcam_stop: Option<Arc<AtomicBool>>,
    webcam_handle: Option<thread::JoinHandle<()>>,
    webcam_seq: u64,
    backend: ActiveBackend,
    spv_notify_tx: Sender<()>,
}

impl AppState {
    fn new(spv_notify_tx: Sender<()>, pending_payment_uri: Option<String>) -> Self {
        let data_dir = WalletRegistry::default_data_dir();
        let _ = koban_core::init_persistent_logging(&data_dir);
        let (settings, settings_warning) = AppSettings::load_checked(&data_dir);
        let registry = WalletRegistry::new(data_dir);
        let wallets = registry.list_wallets();
        let seed_format = SeedFormat::Bip39Words24;
        Self {
            registry,
            settings,
            settings_warning,
            wallets,
            hardware_devices: Vec::new(),
            passport_session: ActivePassportSession::None,
            seed_format,
            pending_seed: None,
            pending_send: None,
            pending_ticket_purchase: None,
            pending_delete_wallet: None,
            pending_unlock_action: None,
            pending_payment_uri,
            wallet_open_seq: 0,
            wallet_open_in_flight: false,
            retiring_wallets: Arc::new(Mutex::new(HashMap::new())),
            tx_search_query: String::new(),
            tx_active_filter: 0,
            tx_show_vsp_fees: false,
            tx_display_limit: TX_PAGE_SIZE,
            tx_full_history_loaded: false,
            selected_txid: String::new(),
            ticket_active_filter: 0,
            models_bound: false,
            tx_model: Rc::new(VecModel::default()),
            recent_tx_model: Rc::new(VecModel::default()),
            mix_tx_model: Rc::new(VecModel::default()),
            ticket_model: Rc::new(VecModel::default()),
            vsp_fee_model: Rc::new(VecModel::default()),
            receive_request_amount: String::new(),
            receive_memo: String::new(),
            receive_fiat_mode: false,
            receive_account_override: None,
            send_fiat_mode: false,
            fiat_rate_currency: FiatCurrency::Usd,
            fiat_rate_minor: 0,
            selected_utxos: BTreeSet::new(),
            cached_utxos: Vec::new(),
            last_user_activity: Arc::new(Mutex::new(Instant::now())),
            window_focused: Arc::new(AtomicBool::new(true)),
            search_debounce_timer: slint::Timer::default(),
            pending_search_query: String::new(),
            route_dirty: [false; 9],
            last_qr_key: None,
            airgap_qr_cache: HashMap::new(),
            last_gauge_key: None,
            last_snapshot: None,
            last_synced_wallet_key: None,
            last_liquid_reserve_synced: None,
            command_actions: Vec::new(),
            session_epoch: 1,
            active_workers: HashMap::new(),
            politeia_sync_wallet: None,
            politeia_vote_in_flight: false,
            rate_refresh_wallet: None,
            rate_refresh_seq: 0,
            last_rate_auto_refresh: None,
            send_in_flight: false,
            backup_in_flight: false,
            rescan_in_flight: false,
            rescan_cancel: None,
            consolidate_in_flight: false,
            hw_op_in_flight: false,
            vsp_sync_wallet: None,
            vsp_sync_seq: 0,
            vsp_auto_restore_tried: None,
            vsp_vote_choice_seq: 0,
            staking_op_wallet: None,
            staking_op_seq: 0,
            staking_status_text: String::new(),
            staking_cancel: None,
            vote_notify_wallet: None,
            seen_vote_txids: HashSet::new(),
            vote_notify_armed: false,
            pending_vote_notifications: Vec::new(),
            timestamp_preview_seq: Arc::new(AtomicU64::new(0)),
            timestamp_preview_busy: Arc::new(AtomicBool::new(false)),
            timestamp_refresh_wallet: None,
            timestamp_refresh_seq: 0,
            last_timestamp_auto_refresh: None,
            last_active_route: 0,
            politeia_events: Arc::new(Mutex::new(Vec::new())),
            clipboard: None,
            seed_clipboard_timer: slint::Timer::default(),
            webcam_stop: None,
            webcam_handle: None,
            webcam_seq: 0,
            backend: ActiveBackend::None,
            spv_notify_tx,
        }
    }

    fn inc_worker(&mut self, wallet_key: &str) {
        *self
            .active_workers
            .entry(wallet_key.to_string())
            .or_insert(0) += 1;
    }

    fn dec_worker(&mut self, wallet_key: &str) {
        if let Some(cnt) = self.active_workers.get_mut(wallet_key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.active_workers.remove(wallet_key);
            }
        }
    }

    fn active_worker_count(&self, wallet_key: &str) -> usize {
        self.active_workers.get(wallet_key).copied().unwrap_or(0)
    }

    fn is_wallet_retiring(&self, wallet_key: &str) -> bool {
        self.retiring_wallets
            .lock()
            .map(|g| g.contains_key(wallet_key))
            .unwrap_or(false)
    }

    fn replace_backend_async(&mut self, next: ActiveBackend) {
        let old = std::mem::replace(&mut self.backend, next);
        retire_backend_async(&self.retiring_wallets, old);
    }

    fn active_live_wallet_key(&self) -> Option<String> {
        match &self.backend {
            ActiveBackend::Live(live) => Some(live.entry().storage_key()),
            _ => None,
        }
    }

    fn is_matching_live_wallet(&self, wallet_key: &str) -> bool {
        matches!(
            &self.backend,
            ActiveBackend::Live(live) if live.entry().storage_key() == wallet_key
        )
    }

    fn ensure_pending_seed(&mut self) {
        if self.pending_seed.is_none() {
            self.pending_seed = GeneratedSeed::generate_with_format(self.seed_format).ok();
        }
    }

    fn stop_webcam_scanner(&mut self) {
        if let Some(flag) = self.webcam_stop.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.webcam_seq = self.webcam_seq.wrapping_add(1);
        if let Some(handle) = self.webcam_handle.take() {
            let _ = handle.join();
        }
    }

    fn clear_staking_tasks(&mut self) {
        self.stop_webcam_scanner();
        if let Some(cancel) = self.staking_cancel.take() {
            cancel.cancel();
        }
        if let Some(cancel) = self.rescan_cancel.take() {
            cancel.cancel();
        }
        self.rescan_in_flight = false;
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.staking_op_seq = self.staking_op_seq.wrapping_add(1);
        self.vsp_sync_seq = self.vsp_sync_seq.wrapping_add(1);
        self.timestamp_refresh_seq = self.timestamp_refresh_seq.wrapping_add(1);
        self.vsp_vote_choice_seq = self.vsp_vote_choice_seq.wrapping_add(1);
        self.staking_op_wallet = None;
        self.vsp_sync_wallet = None;
        self.vsp_auto_restore_tried = None;
        self.staking_status_text.clear();
        self.vote_notify_wallet = None;
        self.seen_vote_txids.clear();
        self.vote_notify_armed = false;
        self.pending_vote_notifications.clear();
        self.timestamp_refresh_wallet = None;
        self.last_timestamp_auto_refresh = None;
        self.passport_session = ActivePassportSession::None;
        self.airgap_qr_cache.clear();
    }

    fn save_settings(&self) -> Result<(), String> {
        self.settings.save(self.registry.root_dir())
    }

    fn save_settings_or_toast(&self, ui: &MainWindow) {
        if let Err(err) = self.save_settings() {
            show_toast(ui, &format!("Could not save settings: {err}"), true);
        }
    }

    fn remember_active_wallet(&mut self, storage_key: String) {
        if self.settings.last_wallet != storage_key {
            self.settings.last_wallet = storage_key;
            if let Err(err) = self.save_settings() {
                eprintln!("warning: failed to persist active wallet preference: {err}");
            }
        }
    }

    fn refresh_wallet_list(&mut self) {
        self.wallets = self.registry.list_wallets();
    }

    fn snapshot(&self) -> Option<WalletSnapshot> {
        match &self.backend {
            ActiveBackend::None => None,
            ActiveBackend::Demo(mock) => Some(mock.snapshot().clone()),
            ActiveBackend::Live(live) => Some(live.snapshot()),
        }
    }

    fn all_transactions(&self) -> Option<Arc<Vec<TxRecord>>> {
        match &self.backend {
            ActiveBackend::None => None,
            ActiveBackend::Demo(mock) => Some(mock.all_transactions()),
            ActiveBackend::Live(live) => Some(live.all_transactions()),
        }
    }

    fn ensure_list_models_bound(&mut self, ui: &MainWindow) {
        if !self.models_bound {
            ui.set_transactions(ModelRc::from(Rc::clone(&self.tx_model)));
            ui.set_recent_txs(ModelRc::from(Rc::clone(&self.recent_tx_model)));
            ui.set_mix_transactions(ModelRc::from(Rc::clone(&self.mix_tx_model)));
            ui.set_tickets(ModelRc::from(Rc::clone(&self.ticket_model)));
            ui.set_vsp_fees(ModelRc::from(Rc::clone(&self.vsp_fee_model)));
            self.models_bound = true;
        }
    }
}

fn is_decred_payment_uri(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.contains('\r')
        && !trimmed.contains('\n')
        && trimmed
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"decred:"))
}

fn startup_payment_uri_from_os_args<I: IntoIterator<Item = std::ffi::OsString>>(
    args: I,
) -> Option<String> {
    args.into_iter()
        .skip(1)
        .filter_map(|arg| arg.into_string().ok())
        .find(|arg| is_decred_payment_uri(arg))
}

trait SendComposerTarget {
    fn set_recipient(&mut self, value: String);
    fn set_amount(&mut self, value: String);
    fn set_op_return(&mut self, value: String);
    fn set_op_return_mode(&mut self, mode: OpReturnInputMode);
    fn set_op_return_status(&mut self, status: String, is_error: bool);
    fn set_tx_sub_mode(&mut self, mode: i32);
    fn set_active_route(&mut self, route: i32);
    fn toast(&mut self, message: &str, is_error: bool);
}

impl SendComposerTarget for MainWindow {
    fn set_recipient(&mut self, value: String) {
        MainWindow::set_send_recipient_input(self, value.into());
    }

    fn set_amount(&mut self, value: String) {
        MainWindow::set_send_amount_input(self, value.into());
    }

    fn set_op_return(&mut self, value: String) {
        MainWindow::set_send_op_return_input(self, value.into());
    }

    fn set_op_return_mode(&mut self, mode: OpReturnInputMode) {
        MainWindow::set_send_op_return_mode(self, mode.to_ui_code());
    }

    fn set_op_return_status(&mut self, status: String, is_error: bool) {
        MainWindow::set_send_op_return_status(self, status.into());
        MainWindow::set_send_op_return_is_error(self, is_error);
    }

    fn set_tx_sub_mode(&mut self, mode: i32) {
        MainWindow::set_tx_sub_mode(self, mode);
    }

    fn set_active_route(&mut self, route: i32) {
        MainWindow::set_active_route(self, route);
    }

    fn toast(&mut self, message: &str, is_error: bool) {
        show_toast(self, message, is_error);
    }
}

fn apply_payment_uri_to_composer<T: SendComposerTarget>(
    target: &mut T,
    raw_uri: &str,
    toast_msg: &str,
) {
    let parsed = parse_decred_uri(raw_uri);
    target.set_recipient(parsed.address);
    target.set_amount(parsed.amount.unwrap_or_default());
    target.set_tx_sub_mode(1);
    target.set_active_route(1);
    if let Err(err) = resolve_uri_op_return(parsed.op_return_hex.as_deref(), parsed.memo.as_deref())
    {
        target.set_op_return(String::new());
        target.set_op_return_mode(OpReturnInputMode::Text);
        let (status, is_err) = format_op_return_input_status("", OpReturnInputMode::Text);
        target.set_op_return_status(status, is_err);
        target.toast(&err, true);
        return;
    }
    let (op_val, mode) = if let Some(memo) = parsed.memo {
        (memo, OpReturnInputMode::Text)
    } else if let Some(op_hex) = parsed.op_return_hex {
        (op_hex, OpReturnInputMode::Hex)
    } else {
        (String::new(), OpReturnInputMode::Text)
    };
    let (status, is_err) = format_op_return_input_status(&op_val, mode);
    target.set_op_return_mode(mode);
    target.set_op_return(op_val);
    target.set_op_return_status(status, is_err);
    target.toast(toast_msg, false);
}

fn take_and_apply_pending_payment_uri<T: SendComposerTarget>(
    target: &mut T,
    pending_uri: &mut Option<String>,
) -> bool {
    let Some(raw_uri) = pending_uri.take() else {
        return false;
    };
    apply_payment_uri_to_composer(
        target,
        &raw_uri,
        "Loaded decred: payment URI — review details before sending",
    );
    true
}

fn apply_pending_payment_uri(ui: &MainWindow, state: &mut AppState) -> bool {
    // `MainWindow` is a cheap `Rc`-backed Slint handle clone.
    let mut handle = ui.clone_strong();
    let applied = take_and_apply_pending_payment_uri(&mut handle, &mut state.pending_payment_uri);
    if applied {
        let recipient = ui.get_send_recipient_input();
        apply_send_recipient_validation(ui, state, recipient.as_str());
    }
    applied
}

const URI_IPC_COOKIE_FILE: &str = "uri-ipc.cookie";
const URI_IPC_LOCK_FILE: &str = "uri-ipc.lock";
const URI_IPC_MAX_BYTES: usize = 4096;
const URI_IPC_TIMEOUT: Duration = Duration::from_millis(500);

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_uri_ipc_cookie(contents: &str) -> Option<(u16, String)> {
    let line = contents.lines().next()?.trim();
    let (port_str, token) = line.split_once(' ')?;
    let port: u16 = port_str.parse().ok()?;
    if port == 0 || token.len() < 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((port, token.to_string()))
}

fn write_private_cookie(path: &Path, contents: &str) -> Result<(), String> {
    write_private_file(path, contents.as_bytes())
}

fn read_ipc_line_with_deadline(
    stream: &mut TcpStream,
    deadline: Instant,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        if remaining.is_zero() {
            return None;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_bytes {
                    return None;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.contains(&b'\n') {
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    (!buf.is_empty()).then_some(buf)
}

/// Attempts to forward a `decred:` payment URI to an already-running Decred Koban
/// instance listening on localhost via its authenticated cookie file.
fn try_forward_payment_uri(data_dir: &Path, uri: &str) -> bool {
    if !is_decred_payment_uri(uri) || uri.len() > URI_IPC_MAX_BYTES.saturating_sub(128) {
        return false;
    }
    let cookie_path = data_dir.join(URI_IPC_COOKIE_FILE);
    let Ok(cookie) = fs::read_to_string(&cookie_path) else {
        return false;
    };
    let Some((port, token)) = parse_uri_ipc_cookie(&cookie) else {
        return false;
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, URI_IPC_TIMEOUT) else {
        return false;
    };
    let deadline = Instant::now() + URI_IPC_TIMEOUT;
    let _ = stream.set_write_timeout(Some(URI_IPC_TIMEOUT));
    let payload = format!("{token} {}\n", uri.trim());
    if stream.write_all(payload.as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reply = [0u8; 16];
    let mut total = 0usize;
    while total < reply.len() {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut reply[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if reply[..total].ends_with(b"\n") {
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    &reply[..total] == b"OK\n"
}

struct PaymentUriIpcGuard {
    _lock_file: File,
    cookie_path: PathBuf,
    cookie_contents: String,
    port: u16,
    shutdown: Arc<AtomicBool>,
}

impl PaymentUriIpcGuard {
    fn start<F>(data_dir: &Path, on_uri: F) -> Option<Self>
    where
        F: Fn(String) -> bool + Send + Sync + 'static,
    {
        fs::create_dir_all(data_dir).ok()?;
        let lock_path = data_dir.join(URI_IPC_LOCK_FILE);
        let mut lock_opts = fs::OpenOptions::new();
        lock_opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            lock_opts.mode(0o600);
        }
        let lock_file = lock_opts.open(&lock_path).ok()?;
        // Hold an exclusive lock so a secondary instance without a URI argument
        // does not overwrite or delete the primary instance's active cookie.
        if lock_file.try_lock().is_err() {
            return None;
        }

        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).ok()?;
        let port = listener.local_addr().ok()?.port();
        let token = random_token_hex_64().ok()?;
        let cookie_contents = format!("{port} {}\n", token.as_str());
        let cookie_path = data_dir.join(URI_IPC_COOKIE_FILE);

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let on_uri = Arc::new(on_uri);
        thread::Builder::new()
            .name("koban-uri-ipc".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = incoming else {
                        continue;
                    };
                    let deadline = Instant::now() + URI_IPC_TIMEOUT;
                    let _ = stream.set_write_timeout(Some(URI_IPC_TIMEOUT));
                    let Some(buf) =
                        read_ipc_line_with_deadline(&mut stream, deadline, URI_IPC_MAX_BYTES)
                    else {
                        let _ = stream.write_all(b"ERR\n");
                        continue;
                    };
                    let Ok(text) = std::str::from_utf8(&buf) else {
                        let _ = stream.write_all(b"ERR\n");
                        continue;
                    };
                    let Some(line) = text.lines().next() else {
                        let _ = stream.write_all(b"ERR\n");
                        continue;
                    };
                    let Some((rx_token, rx_uri)) = line.split_once(' ') else {
                        let _ = stream.write_all(b"ERR\n");
                        continue;
                    };
                    if !constant_time_eq(rx_token.as_bytes(), token.as_bytes())
                        || !is_decred_payment_uri(rx_uri)
                    {
                        let _ = stream.write_all(b"ERR\n");
                        continue;
                    }
                    if on_uri(rx_uri.trim().to_string()) {
                        let _ = stream.write_all(b"OK\n");
                    } else {
                        let _ = stream.write_all(b"ERR\n");
                    }
                }
            })
            .ok()?;

        if write_private_cookie(&cookie_path, &cookie_contents).is_err() {
            shutdown.store(true, Ordering::Release);
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_millis(50),
            );
            return None;
        }

        Some(Self {
            _lock_file: lock_file,
            cookie_path,
            cookie_contents,
            port,
            shutdown,
        })
    }
}

impl Drop for PaymentUriIpcGuard {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.port)),
            Duration::from_millis(50),
        );
        if fs::read_to_string(&self.cookie_path).ok().as_deref()
            == Some(self.cookie_contents.as_str())
        {
            let _ = fs::remove_file(&self.cookie_path);
        }
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let startup_uri = startup_payment_uri_from_os_args(std::env::args_os());
    let data_dir = WalletRegistry::default_data_dir();
    if let Some(ref uri) = startup_uri
        && try_forward_payment_uri(&data_dir, uri)
    {
        return Ok(());
    }

    let ui = MainWindow::new()?;
    let (spv_tx, spv_rx) = bounded::<()>(8);
    let state = Rc::new(RefCell::new(AppState::new(spv_tx, startup_uri)));

    let (ipc_uri_tx, ipc_uri_rx) = bounded::<String>(16);
    let ui_weak_ipc = ui.as_weak();
    let _uri_ipc_guard = PaymentUriIpcGuard::start(&data_dir, move |uri| {
        if ipc_uri_tx.try_send(uri).is_ok() {
            let w = ui_weak_ipc.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = w.upgrade() {
                    let _ = win.show();
                }
            });
            true
        } else {
            false
        }
    });

    {
        let s = state.borrow();
        ui.global::<Theme>()
            .set_theme_mode(s.settings.theme.ui_code());
        ui.set_external_rpc_addr(s.settings.external_rpc_addr.as_str().into());
        ui.set_external_rpc_user(s.settings.external_rpc_user.as_str().into());
        ui.set_external_rpc_cert(s.settings.external_rpc_cert_path.as_str().into());
        ui.set_build_git_hash(BUILD_GIT_HASH.into());
        ui.set_sync_backend_label(sync_backend_display_label(s.settings.sync_mode).into());
        ui.set_fiat_currency_code(s.settings.fiat_currency.ui_code());
        ui.set_fiat_currency_label(s.settings.fiat_currency.code().into());
        ui.set_fiat_available(
            !s.settings.strict_privacy && s.settings.fiat_currency != FiatCurrency::Off,
        );
        ui.set_auto_lock_code(auto_lock_minutes_to_code(s.settings.auto_lock_minutes));
        ui.set_hide_on_unfocus(s.settings.hide_balances_on_unfocus);
    }
    {
        let ui_weak_win = ui.as_weak();
        let activity_ref = Arc::clone(&state.borrow().last_user_activity);
        let focused_ref = Arc::clone(&state.borrow().window_focused);
        ui.window().on_winit_window_event(move |_winit_win, event| {
            match event {
                winit::event::WindowEvent::Focused(is_focused) => {
                    focused_ref.store(*is_focused, Ordering::Release);
                    if *is_focused && let Ok(mut g) = activity_ref.lock() {
                        *g = Instant::now();
                    }
                    if let Some(win) = ui_weak_win.upgrade() {
                        let mask = !*is_focused && win.get_hide_on_unfocus();
                        if win.get_unfocus_masked() != mask {
                            win.set_unfocus_masked(mask);
                        }
                    }
                }
                winit::event::WindowEvent::CursorMoved { .. }
                | winit::event::WindowEvent::MouseInput { .. }
                | winit::event::WindowEvent::KeyboardInput { .. }
                | winit::event::WindowEvent::MouseWheel { .. } => {
                    if let Ok(mut g) = activity_ref.lock() {
                        *g = Instant::now();
                    }
                }
                _ => {}
            }
            WinitEventResult::Propagate
        });
    }
    wire_callbacks(&ui, &state);

    // Dedicated 60fps toast countdown timer (runs only while a toast is visible,
    // pauses and resets to 100% while hovered, and stops cleanly when dismissed).
    let toast_timer = Rc::new(slint::Timer::default());
    let toast_deadline: Rc<RefCell<Option<Instant>>> = Rc::new(RefCell::new(None));
    {
        let ui_weak = ui.as_weak();
        let timer = Rc::clone(&toast_timer);
        let deadline = Rc::clone(&toast_deadline);
        ui.on_notify_toast_shown(move || {
            *deadline.borrow_mut() = Some(Instant::now() + TOAST_DURATION);
            if let Some(win) = ui_weak.upgrade() {
                win.set_toast_progress(1.0);
            }
            if !timer.running() {
                let ui_tick = ui_weak.clone();
                let dl_tick = Rc::clone(&deadline);
                let timer_tick = Rc::downgrade(&timer);
                timer.start(
                    slint::TimerMode::Repeated,
                    Duration::from_millis(16),
                    move || {
                        let Some(win) = ui_tick.upgrade() else {
                            if let Some(t) = timer_tick.upgrade() {
                                t.stop();
                            }
                            return;
                        };
                        if !win.get_toast_visible() {
                            *dl_tick.borrow_mut() = None;
                            if let Some(t) = timer_tick.upgrade() {
                                t.stop();
                            }
                            return;
                        }
                        if win.get_toast_hovered() {
                            *dl_tick.borrow_mut() = Some(Instant::now() + TOAST_DURATION);
                            if (win.get_toast_progress() - 1.0).abs() > f32::EPSILON {
                                win.set_toast_progress(1.0);
                            }
                            return;
                        }
                        let remaining = {
                            let dl = *dl_tick.borrow();
                            dl.map(|d| d.saturating_duration_since(Instant::now()))
                        };
                        match remaining {
                            Some(rem) if !rem.is_zero() => {
                                let frac = (rem.as_secs_f32() / TOAST_DURATION.as_secs_f32())
                                    .clamp(0.0, 1.0);
                                win.set_toast_progress(frac);
                            }
                            _ => {
                                *dl_tick.borrow_mut() = None;
                                win.set_toast_progress(0.0);
                                win.set_toast_visible(false);
                                if let Some(t) = timer_tick.upgrade() {
                                    t.stop();
                                }
                            }
                        }
                    },
                );
            }
        });
    }

    // Auto-open the user's last active wallet (or sole existing wallet on disk)
    // so running a new build goes straight into their wallet instead of the
    // onboarding Launcher. Generate the onboarding recovery seed lazily only if
    // the Launcher stays visible after startup auto-open.
    let startup_wallet_idx = {
        let s = state.borrow();
        WalletRegistry::resolve_startup_wallet_index(&s.wallets, &s.settings.last_wallet)
    };
    if let Some(idx) = startup_wallet_idx
        && let Ok(idx_i32) = i32::try_from(idx)
    {
        ui.invoke_open_wallet(idx_i32);
    }
    if ui.get_show_launcher() {
        let mut s = state.borrow_mut();
        s.ensure_pending_seed();
        sync_launcher(&ui, &s);
    }
    if let Some(warn) = state.borrow_mut().settings_warning.take() {
        show_toast(
            &ui,
            &format!("Settings warning (fail-closed privacy defaults applied): {warn}"),
            true,
        );
    }

    let ui_weak = ui.as_weak();
    let state_weak = Rc::downgrade(&state);
    let (refresh_tx, refresh_rx) = bounded::<()>(4);
    let ui_weak_relay = ui_weak.clone();
    thread::Builder::new()
        .name("koban-ui-notify".to_string())
        .spawn(move || {
            while spv_rx.recv().is_ok() {
                let _ = refresh_tx.try_send(());
                let w = ui_weak_relay.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    let _ = w.upgrade();
                });
            }
        })
        .ok();

    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        std::time::Duration::from_millis(250),
        move || {
            let mut dirty = false;
            while refresh_rx.try_recv().is_ok() {
                dirty = true;
            }
            if let (Some(win), Some(st)) = (ui_weak.upgrade(), state_weak.upgrade()) {
                let mut s = st.borrow_mut();
                if dirty {
                    if let Some(snap) = s.snapshot() {
                        sync_ui(&win, &snap, &mut s);
                    }
                    maybe_auto_restore_vsp(&ui_weak, &win, &mut s, false);
                }
                if !s.pending_vote_notifications.is_empty() {
                    let newly_voted = std::mem::take(&mut s.pending_vote_notifications);
                    let hide_balances = s.last_snapshot.as_ref().is_some_and(|sn| sn.hide_balances);
                    if let Some(msg) = format_ticket_vote_notification(&newly_voted, hide_balances)
                    {
                        show_toast(&win, &msg, false);
                        send_desktop_notification("Decred Koban · Ticket Voted", &msg);
                    }
                }
                let route = win.get_active_route();
                let entered_staking = route == 3 && s.last_active_route != 3;
                let entered_timestamps = route == 6 && s.last_active_route != 6;
                let route_changed = route != s.last_active_route;
                s.last_active_route = route;
                if route_changed
                    && let Ok(r_idx) = usize::try_from(route)
                    && r_idx < s.route_dirty.len()
                    && s.route_dirty[r_idx]
                    && let Some(snap) = s.last_snapshot.clone()
                {
                    flush_dirty_route(&win, &snap, &mut s, r_idx);
                }
                if entered_staking {
                    maybe_auto_restore_vsp(&ui_weak, &win, &mut s, true);
                }
                maybe_auto_refresh_timestamps(&ui_weak, &mut s, entered_timestamps);
                maybe_auto_refresh_rate(&ui_weak, &mut s, false);

                // Keep unfocus masking consistent if window is minimized or setting toggled.
                let is_focused = s.window_focused.load(Ordering::Acquire);
                let should_mask = s.settings.hide_balances_on_unfocus
                    && (!is_focused || win.window().is_minimized());
                if win.get_unfocus_masked() != should_mask {
                    win.set_unfocus_masked(should_mask);
                }

                // Idle Auto-Lock: lock Live software wallet after configured inactivity
                // unless Auto-Mix or Auto-Staking is actively running.
                let idle_mins = s.settings.auto_lock_minutes;
                if idle_mins > 0 {
                    let idle_elapsed = s
                        .last_user_activity
                        .lock()
                        .map(|g| g.elapsed())
                        .unwrap_or_default();
                    let can_auto_lock = match &s.backend {
                        ActiveBackend::Live(live) => {
                            !live.is_locked()
                                && !live.is_hardware_wallet()
                                && !live.entry().watch_only
                                && !live.is_auto_staking_enabled()
                                && !s.last_snapshot.as_ref().is_some_and(|sn| sn.mix.enabled)
                        }
                        _ => false,
                    };
                    if can_auto_lock
                        && idle_elapsed >= Duration::from_secs(u64::from(idle_mins) * 60)
                    {
                        if let ActiveBackend::Live(live) = &mut s.backend {
                            let _ = live.lock();
                        }
                        s.clear_staking_tasks();
                        s.pending_send = None;
                        s.pending_ticket_purchase = None;
                        s.pending_unlock_action = None;
                        win.set_show_send_confirm(false);
                        win.set_show_ticket_confirm(false);
                        if let Some(snap) = s.snapshot() {
                            sync_ui(&win, &snap, &mut s);
                        }
                        show_toast(
                            &win,
                            &format!("Wallet auto-locked after {idle_mins}m of inactivity"),
                            false,
                        );
                    }
                }
            }
            while let Ok(uri) = ipc_uri_rx.try_recv() {
                if let (Some(win), Some(st)) = (ui_weak.upgrade(), state_weak.upgrade()) {
                    let mut s = st.borrow_mut();
                    s.pending_payment_uri = Some(uri);
                    let can_send_now = match &s.backend {
                        ActiveBackend::Demo(_) => true,
                        ActiveBackend::Live(live) => {
                            !live.entry().watch_only || live.is_hardware_wallet()
                        }
                        ActiveBackend::None => false,
                    };
                    if can_send_now && !win.get_show_launcher() {
                        let _ = apply_pending_payment_uri(&win, &mut s);
                    } else {
                        show_toast(
                            &win,
                            "Received decred: payment URI — open a wallet to review before sending",
                            false,
                        );
                    }
                    let _ = win.show();
                }
            }
        },
    );

    let res = ui.run();
    state.borrow_mut().clear_staking_tasks();
    res
}

fn is_native_wayland_session() -> bool {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let forced_x11 = std::env::var("WINIT_UNIX_BACKEND")
            .is_ok_and(|v| v.eq_ignore_ascii_case("x11"))
            || std::env::var("SLINT_BACKEND").is_ok_and(|v| v.to_ascii_lowercase().contains("x11"));
        has_wayland && !forced_x11
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        false
    }
}

fn copy_to_clipboard(w: &MainWindow, state: &mut AppState, text: &str) -> Result<(), String> {
    if text.is_empty() {
        return Err("Nothing to copy to clipboard".to_string());
    }
    // On Wayland, write through Slint's persistent native Wayland clipboard
    // (`smithay-clipboard` over core `wl_data_device`) so the very first click
    // succeeds across KDE Plasma, GNOME, wlroots, and Flatpak sandboxes without
    // opening a transient XWayland selection window.
    if is_native_wayland_session() {
        w.invoke_write_clipboard(text.into());
        return Ok(());
    }
    // On X11, macOS, and Windows, keep a single persistent `arboard::Clipboard`
    // in `AppState` for the lifetime of the process so X11 selection ownership
    // is never torn down right after writing.
    if state.clipboard.is_none() {
        match arboard::Clipboard::new() {
            Ok(cb) => state.clipboard = Some(cb),
            Err(_) => {
                w.invoke_write_clipboard(text.into());
                return Ok(());
            }
        }
    }
    if let Some(cb) = state.clipboard.as_mut() {
        if cb.set_text(Cow::Borrowed(text)).is_ok() {
            return Ok(());
        }
        state.clipboard = None;
    }
    match arboard::Clipboard::new() {
        Ok(mut cb) => {
            let res = cb
                .set_text(Cow::Borrowed(text))
                .map_err(|err| format!("Failed to write clipboard: {err}"));
            state.clipboard = Some(cb);
            res
        }
        Err(err) => Err(format!("Clipboard unavailable: {err}")),
    }
}

fn clear_clipboard_if_matching(w: &MainWindow, state: &mut AppState, expected: &str) {
    if is_native_wayland_session() {
        w.invoke_write_clipboard(SharedString::new());
        return;
    }
    if let Some(cb) = state.clipboard.as_mut()
        && let Ok(current) = cb.get_text()
        && current == expected
    {
        let _ = cb.clear();
    }
}

fn encode_qr_code(payload: &str) -> Result<QrCode, String> {
    QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::H)
        .or_else(|_| QrCode::new(payload.as_bytes()))
        .map_err(|err| format!("Failed to encode QR code: {err}"))
}

fn theme_qr_dark_rgb(theme: ThemeMode) -> Rgb8Pixel {
    match theme {
        ThemeMode::DecredBlue => Rgb8Pixel::new(6, 17, 51),
        ThemeMode::DecredModern => Rgb8Pixel::new(8, 11, 18),
        ThemeMode::Stealth => Rgb8Pixel::new(9, 10, 13),
        ThemeMode::ObsidianGold | ThemeMode::WashiInk => Rgb8Pixel::new(17, 21, 30),
    }
}

fn render_airgap_qr_image(payload: &str, theme: ThemeMode) -> Image {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Image::default();
    }
    let Ok(code) = QrCode::with_error_correction_level(trimmed.as_bytes(), EcLevel::L)
        .or_else(|_| QrCode::new(trimmed.as_bytes()))
    else {
        return Image::default();
    };
    let width = code.width();
    let quiet = 2usize;
    let modules = width + quiet * 2;
    let scale = if width > 64 { 4usize } else { 6usize };
    let total = modules * scale;
    let dark_px = theme_qr_dark_rgb(theme);
    let white_px = Rgb8Pixel::new(255, 255, 255);
    let mut buf = SharedPixelBuffer::<Rgb8Pixel>::new(total as u32, total as u32);
    let pixels = buf.make_mut_slice();
    pixels.fill(white_px);
    for my in 0..width {
        let base_row = (my + quiet) * scale;
        let first_row_start = base_row * total;
        for mx in 0..width {
            if matches!(code[(mx, my)], QrColor::Dark) {
                let col_start = first_row_start + (mx + quiet) * scale;
                pixels[col_start..col_start + scale].fill(dark_px);
            }
        }
        let (head, tail) = pixels.split_at_mut(first_row_start + total);
        let src_row = &head[first_row_start..];
        for rep in 1..scale {
            let dst_start = (rep - 1) * total;
            tail[dst_start..dst_start + total].copy_from_slice(src_row);
        }
    }
    Image::from_rgb8(buf)
}

struct PassportModalContent<'a> {
    kind: i32,
    title: &'a str,
    subtitle: &'a str,
    summary: &'a str,
    save_label: &'a str,
    first_frame: &'a str,
    total_frames: usize,
}

fn open_passport_modal(w: &MainWindow, content: PassportModalContent<'_>) {
    let theme = ThemeMode::from_ui_code(w.global::<Theme>().get_theme_mode());
    w.set_passport_modal_kind(content.kind);
    w.set_passport_modal_title(content.title.into());
    w.set_passport_modal_subtitle(content.subtitle.into());
    w.set_passport_modal_summary(content.summary.into());
    w.set_passport_save_label(content.save_label.into());
    w.set_passport_qr_image(render_airgap_qr_image(content.first_frame, theme));
    w.set_passport_qr_frame(0);
    w.set_passport_qr_total(i32::try_from(content.total_frames).unwrap_or(1));
    w.set_passport_qr_paused(false);
    w.set_passport_signed_input(SharedString::new());
    w.set_passport_modal_error(SharedString::new());
    w.set_show_passport_modal(true);
}

fn render_camera_preview_image(frame: &CameraPreviewFrame) -> Image {
    let expected = (frame.width as usize)
        .saturating_mul(frame.height as usize)
        .saturating_mul(3);
    if frame.width == 0 || frame.height == 0 || frame.rgb.len() != expected {
        return Image::default();
    }
    let buf =
        SharedPixelBuffer::<Rgb8Pixel>::clone_from_slice(&frame.rgb, frame.width, frame.height);
    Image::from_rgb8(buf)
}

fn start_webcam_qr_scanner(
    ui_weak: &slint::Weak<MainWindow>,
    w: &MainWindow,
    s: &mut AppState,
    target: WebcamScanTarget,
) {
    s.stop_webcam_scanner();
    let stop = Arc::new(AtomicBool::new(false));
    s.webcam_stop = Some(Arc::clone(&stop));
    let seq = s.webcam_seq;

    w.set_webcam_preview_image(Image::default());
    w.set_webcam_progress_pct(0);
    let start_hint = match target {
        WebcamScanTarget::PassportPair => {
            "Starting camera — hold the Passport Prime QR code steadily in front of your webcam…"
        }
        WebcamScanTarget::KeystonePair => {
            "Starting camera — hold the Keystone QR code steadily in front of your webcam…"
        }
        WebcamScanTarget::AirgapModal => {
            "Starting camera — hold the signed hardware wallet QR code steadily in front of your webcam…"
        }
        WebcamScanTarget::SendComposer => {
            "Starting camera — hold a Decred address or decred: payment QR in front of your webcam…"
        }
    };
    w.set_webcam_status_text(start_hint.into());
    w.set_show_webcam_scanner(true);

    let events = Arc::clone(&s.politeia_events);
    let ui_cb = ui_weak.clone();
    match thread::Builder::new()
        .name("koban-webcam-qr".to_string())
        .spawn(move || {
            let events_cb = Arc::clone(&events);
            let ui_update = ui_cb.clone();
            let res = scan_qr_from_webcam(stop, move |update| {
                if let Ok(mut g) = events_cb.lock() {
                    match update {
                        WebcamScanUpdate::Preview(frame) => {
                            g.retain(|ev| !matches!(ev, PoliteiaBgEvent::WebcamPreview { .. }));
                            g.push(PoliteiaBgEvent::WebcamPreview { seq, frame });
                        }
                        WebcamScanUpdate::Progress { percent, hint, .. } => {
                            g.push(PoliteiaBgEvent::WebcamProgress { seq, percent, hint });
                        }
                        WebcamScanUpdate::Completed(payload) => {
                            g.push(PoliteiaBgEvent::WebcamCompleted {
                                seq,
                                target,
                                payload,
                            });
                        }
                    }
                }
                let cb = ui_update.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = cb.upgrade() {
                        win.invoke_drain_politeia_events();
                    }
                });
            });
            if let Err(error) = res {
                if let Ok(mut g) = events.lock() {
                    g.push(PoliteiaBgEvent::WebcamError { seq, error });
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = ui_cb.upgrade() {
                        win.invoke_drain_politeia_events();
                    }
                });
            }
        }) {
        Ok(handle) => {
            s.webcam_handle = Some(handle);
        }
        Err(err) => {
            s.stop_webcam_scanner();
            w.set_show_webcam_scanner(false);
            show_toast(
                w,
                &format!("Failed to start webcam QR scanner: {err}"),
                true,
            );
        }
    }
}

fn apply_passport_pair_payload(w: &MainWindow, raw: &str) {
    match parse_passport_account_input(raw) {
        Ok(acct) => {
            w.set_launcher_error(SharedString::new());
            w.set_passport_pair_input(raw.trim().into());
            let net_code = match acct.network {
                HardwareNetwork::Mainnet => 0,
                HardwareNetwork::Testnet3 | HardwareNetwork::Simnet => 1,
            };
            w.set_passport_pair_net(net_code);
            let cur_name = w.get_passport_pair_name();
            if cur_name.trim().is_empty() || cur_name.as_str() == "Passport Prime" {
                let suggested = if acct.passphrase_active {
                    format!("Passport Prime ({} · Hidden)", acct.name)
                } else if !acct.name.is_empty() && acct.name != "Default" {
                    format!("Passport Prime ({})", acct.name)
                } else {
                    "Passport Prime".to_string()
                };
                w.set_passport_pair_name(suggested.into());
            }
            show_toast(
                w,
                &format!(
                    "Loaded Passport account \"{}\" ({}) — click Pair Passport Prime",
                    acct.name, acct.fingerprint
                ),
                false,
            );
        }
        Err(err) => {
            w.set_launcher_error(err.clone().into());
            show_toast(w, &err, true);
        }
    }
}

fn read_bounded_file(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let file = fs::File::open(path).map_err(|err| format!("Failed to open {label}: {err}"))?;
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| format!("Failed to read {label}: {err}"))?;
    if buf.len() > max_bytes {
        let mb = max_bytes / (1024 * 1024);
        if mb > 0 {
            return Err(format!("{label} exceeds {mb} MiB limit"));
        }
        return Err(format!("{label} exceeds {} KiB limit", max_bytes / 1024));
    }
    Ok(buf)
}

fn spawn_qr_image_import(
    ui_weak: &slint::Weak<MainWindow>,
    w: &MainWindow,
    s: &AppState,
    dialog_title: &str,
    target: WebcamScanTarget,
) {
    let picked = match pick_file_dialog(dialog_title) {
        Ok(Some(path)) => path,
        Ok(None) => return,
        Err(err) => {
            match target {
                WebcamScanTarget::AirgapModal => w.set_passport_modal_error(err.into()),
                WebcamScanTarget::PassportPair | WebcamScanTarget::KeystonePair => {
                    w.set_launcher_error(err.clone().into());
                    show_toast(w, &err, true);
                }
                WebcamScanTarget::SendComposer => {
                    show_toast(w, &err, true);
                }
            }
            return;
        }
    };
    let events = Arc::clone(&s.politeia_events);
    let ui_cb = ui_weak.clone();
    show_toast(w, "Decoding QR image…", false);
    if let Err(err) = thread::Builder::new()
        .name("koban-qr-image".to_string())
        .spawn(move || {
            let result =
                read_bounded_file(&picked, 16 * 1024 * 1024, "QR image").and_then(|bytes| {
                    let payloads = decode_qr_strings_from_image_bytes(&bytes)?;
                    let mut acc = UrScanAccumulator::new();
                    let mut resolved: Option<String> = None;
                    for p in &payloads {
                        if let Ok(UrScanStep::Completed(done)) = acc.push(p) {
                            resolved = Some(done);
                            break;
                        }
                    }
                    Ok(resolved.unwrap_or_else(|| payloads.join("\n")))
                });
            if let Ok(mut g) = events.lock() {
                g.push(PoliteiaBgEvent::QrImageDecoded { target, result });
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = ui_cb.upgrade() {
                    win.invoke_drain_politeia_events();
                }
            });
        })
    {
        show_toast(w, &format!("Failed to start QR image decoder: {err}"), true);
    }
}

fn apply_keystone_pair_payload(w: &MainWindow, raw: &str) {
    match parse_keystone_accounts_input(raw) {
        Ok(imported) => {
            w.set_launcher_error(SharedString::new());
            w.set_keystone_pair_input(raw.trim().into());
            let preferred = imported
                .select_account(HardwareNetwork::Mainnet, Some(0))
                .or_else(|| imported.accounts.first());
            if let Some(acct) = preferred {
                let net_code = match acct.network {
                    HardwareNetwork::Mainnet => 0,
                    HardwareNetwork::Testnet3 | HardwareNetwork::Simnet => 1,
                };
                w.set_keystone_pair_net(net_code);
                w.set_keystone_pair_account(i32::try_from(acct.account).unwrap_or(0).clamp(0, 4));
                let cur_name = w.get_keystone_pair_name();
                if cur_name.trim().is_empty() || cur_name.as_str() == "Keystone 3 Pro" {
                    let suggested = if acct.network == HardwareNetwork::Testnet3 {
                        "Keystone 3 Pro (Testnet3)".to_string()
                    } else if acct.account > 0 {
                        format!("Keystone 3 Pro (Acct #{})", acct.account)
                    } else {
                        "Keystone 3 Pro".to_string()
                    };
                    w.set_keystone_pair_name(suggested.into());
                }
            }
            let fp_suffix = imported
                .master_fingerprint
                .as_deref()
                .map_or_else(String::new, |fp| format!(" · MFP {fp}"));
            show_toast(
                w,
                &format!(
                    "Loaded {} Keystone account(s){fp_suffix} — choose Network & Account and click Pair",
                    imported.accounts.len()
                ),
                false,
            );
        }
        Err(err) => {
            w.set_launcher_error(err.clone().into());
            show_toast(w, &err, true);
        }
    }
}

fn submit_passport_signed_bytes(
    ui_weak: &slint::Weak<MainWindow>,
    w: &MainWindow,
    s: &mut AppState,
    raw_bytes: &[u8],
) {
    match &mut s.passport_session {
        ActivePassportSession::SendTx {
            job,
            wallet_key,
            seq,
            ..
        } => {
            if s.send_in_flight {
                w.set_passport_modal_error("A transaction broadcast is already in progress".into());
                return;
            }
            if let Err(err) = job.verify_signed(raw_bytes) {
                w.set_passport_modal_error(err.into());
                return;
            }
            let wallet_key = wallet_key.clone();
            let seq = *seq;
            let ActivePassportSession::SendTx { job, .. } =
                std::mem::replace(&mut s.passport_session, ActivePassportSession::None)
            else {
                return;
            };
            w.set_passport_modal_error(SharedString::new());
            w.set_passport_signed_input(SharedString::new());
            w.set_show_passport_modal(false);

            s.send_in_flight = true;
            s.inc_worker(&wallet_key);
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            let wk_spawn = wallet_key.clone();
            show_toast(
                w,
                "Passport Prime signature verified — broadcasting transaction…",
                false,
            );
            if let Err(err) = thread::Builder::new()
                .name("koban-passport-send".to_string())
                .spawn(move || {
                    let result = job.broadcast_verified();
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::SendFinished {
                            wallet_key: wk_spawn,
                            seq,
                            is_hw: false,
                            result,
                        });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                s.send_in_flight = false;
                s.dec_worker(&wallet_key);
                show_toast(
                    w,
                    &format!("Failed to start Passport broadcast worker: {err}"),
                    true,
                );
            }
        }
        ActivePassportSession::SignMessage { job, .. } => match job.verify_response(raw_bytes) {
            Ok(sig_b64) => {
                s.passport_session = ActivePassportSession::None;
                w.set_passport_modal_error(SharedString::new());
                w.set_passport_signed_input(SharedString::new());
                w.set_show_passport_modal(false);
                w.set_last_signature(sig_b64.into());
                show_toast(
                    w,
                    "Passport Prime message signature verified — click the signature to copy",
                    false,
                );
            }
            Err(err) => {
                w.set_passport_modal_error(err.into());
            }
        },
        ActivePassportSession::KeystoneSendTx {
            job,
            wallet_key,
            seq,
            ..
        } => {
            if s.send_in_flight {
                w.set_passport_modal_error("A transaction broadcast is already in progress".into());
                return;
            }
            if let Err(err) = job.verify_signed(raw_bytes) {
                w.set_passport_modal_error(err.into());
                return;
            }
            let wallet_key = wallet_key.clone();
            let seq = *seq;
            let ActivePassportSession::KeystoneSendTx { job, .. } =
                std::mem::replace(&mut s.passport_session, ActivePassportSession::None)
            else {
                return;
            };
            w.set_passport_modal_error(SharedString::new());
            w.set_passport_signed_input(SharedString::new());
            w.set_show_passport_modal(false);

            s.send_in_flight = true;
            s.inc_worker(&wallet_key);
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            let wk_spawn = wallet_key.clone();
            show_toast(
                w,
                "Keystone 3 Pro signature verified — broadcasting transaction…",
                false,
            );
            if let Err(err) = thread::Builder::new()
                .name("koban-keystone-send".to_string())
                .spawn(move || {
                    let result = job.broadcast_verified();
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::SendFinished {
                            wallet_key: wk_spawn,
                            seq,
                            is_hw: false,
                            result,
                        });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                s.send_in_flight = false;
                s.dec_worker(&wallet_key);
                show_toast(
                    w,
                    &format!("Failed to start Keystone broadcast worker: {err}"),
                    true,
                );
            }
        }
        ActivePassportSession::KeystoneSignMessage { job, .. } => {
            match job.verify_response(raw_bytes) {
                Ok(sig_b64) => {
                    s.passport_session = ActivePassportSession::None;
                    w.set_passport_modal_error(SharedString::new());
                    w.set_passport_signed_input(SharedString::new());
                    w.set_show_passport_modal(false);
                    w.set_last_signature(sig_b64.into());
                    show_toast(
                        w,
                        "Keystone 3 Pro message signature verified — click the signature to copy",
                        false,
                    );
                }
                Err(err) => {
                    w.set_passport_modal_error(err.into());
                }
            }
        }
        ActivePassportSession::BalanceSync { .. } | ActivePassportSession::None => {
            w.set_show_passport_modal(false);
        }
    }
}

fn render_qr_image(payload: &str, theme: ThemeMode) -> Image {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Image::default();
    }
    let Ok(code) = encode_qr_code(trimmed) else {
        return Image::default();
    };
    let width = code.width();
    let quiet = 2usize;
    let modules = width + quiet * 2;
    let scale = 6usize;
    let total = modules * scale;
    let dark_px = theme_qr_dark_rgb(theme);
    let white_px = Rgb8Pixel::new(255, 255, 255);
    let mut buf = SharedPixelBuffer::<Rgb8Pixel>::new(total as u32, total as u32);
    let pixels = buf.make_mut_slice();
    pixels.fill(white_px);
    for my in 0..width {
        let base_row = (my + quiet) * scale;
        let first_row_start = base_row * total;
        for mx in 0..width {
            if matches!(code[(mx, my)], QrColor::Dark) {
                let col_start = first_row_start + (mx + quiet) * scale;
                pixels[col_start..col_start + scale].fill(dark_px);
            }
        }
        let (head, tail) = pixels.split_at_mut(first_row_start + total);
        let src_row = &head[first_row_start..];
        for rep in 1..scale {
            let dst_start = (rep - 1) * total;
            tail[dst_start..dst_start + total].copy_from_slice(src_row);
        }
    }
    Image::from_rgb8(buf)
}

fn build_branded_qr_svg(payload: &str, theme: ThemeMode) -> Result<String, String> {
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err("No Receive address or payment URI is active".to_string());
    }
    let code = encode_qr_code(trimmed)?;

    let n = code.width();
    let quiet_px = 64.0_f64;
    let qr_span = 640.0_f64;
    let cell = qr_span / (n as f64);

    let mut modules_path = String::with_capacity(n * n * 28);
    for y in 0..n {
        for x in 0..n {
            if matches!(code[(x, y)], QrColor::Dark) {
                let x0 = quiet_px + (x as f64) * cell;
                let y0 = quiet_px + (y as f64) * cell;
                let x1 = quiet_px + ((x + 1) as f64) * cell;
                let y1 = quiet_px + ((y + 1) as f64) * cell;
                let _ = write!(modules_path, "M{x0:.2} {y0:.2}H{x1:.2}V{y1:.2}H{x0:.2}Z");
            }
        }
    }

    let (
        card_border,
        module_fill,
        badge_border,
        rim_0,
        rim_1,
        rim_2,
        rim_3,
        face_0,
        face_1,
        face_2,
        dcr_l0,
        dcr_l1,
        dcr_r0,
        dcr_r1,
        outer_stroke,
        inner_stroke,
        hi_line,
        recess_fill,
    ) = match theme {
        ThemeMode::DecredBlue => (
            "#D0E0FA", "#061133", "#3B82FF", "#D6E8FF", "#69A7FF", "#2970FF", "#103696", "#5C9CFF",
            "#2970FF", "#133DA6", "#FFFFFF", "#C4DCFF", "#FFFFFF", "#DCEBFF", "#E3F0FF", "#071B52",
            "#E3F0FF", "#061542",
        ),
        ThemeMode::DecredModern => (
            "#D0E0FA", "#080B12", "#3D7DFF", "#D6E8FF", "#69A7FF", "#2970FF", "#103696", "#5C9CFF",
            "#2970FF", "#133DA6", "#FFFFFF", "#C4DCFF", "#FFFFFF", "#DCEBFF", "#E3F0FF", "#071B52",
            "#E3F0FF", "#061542",
        ),
        ThemeMode::Stealth => (
            "#D4D7DF", "#090A0D", "#7A808E", "#F2F4F8", "#9AA1AF", "#454A55", "#17191F", "#2C3039",
            "#15171D", "#08090C", "#FFFFFF", "#B8C0CE", "#FFFFFF", "#D6DCE8", "#F0F2F7", "#000000",
            "#E8ECF4", "#000000",
        ),
        ThemeMode::ObsidianGold | ThemeMode::WashiInk => (
            "#E5DFD0", "#11151E", "#EAC065", "#FFF2C2", "#EAC065", "#C68E28", "#8A5E14", "#F6D585",
            "#D7A03B", "#A8741B", "#FFF7DC", "#F5D78A", "#FFFDF2", "#FFE6A3", "#FFF5D4", "#6E470C",
            "#FFF4D0", "#4A2C04",
        ),
    };

    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="768" height="768" viewBox="0 0 768 768">
  <defs>
    <linearGradient id="coin-rim" x1="0.15" y1="0.05" x2="0.85" y2="0.95">
      <stop offset="0%" stop-color="{rim_0}"/>
      <stop offset="32%" stop-color="{rim_1}"/>
      <stop offset="72%" stop-color="{rim_2}"/>
      <stop offset="100%" stop-color="{rim_3}"/>
    </linearGradient>
    <linearGradient id="coin-face" x1="0.2" y1="0.05" x2="0.8" y2="0.95">
      <stop offset="0%" stop-color="{face_0}"/>
      <stop offset="50%" stop-color="{face_1}"/>
      <stop offset="100%" stop-color="{face_2}"/>
    </linearGradient>
    <linearGradient id="coin-dcr-l" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{dcr_l0}"/>
      <stop offset="100%" stop-color="{dcr_l1}"/>
    </linearGradient>
    <linearGradient id="coin-dcr-r" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{dcr_r0}"/>
      <stop offset="100%" stop-color="{dcr_r1}"/>
    </linearGradient>
  </defs>
  <rect x="2" y="2" width="764" height="764" rx="52" ry="52" fill="#FFFFFF" stroke="{card_border}" stroke-width="4"/>
  <path d="{modules_path}" fill="{module_fill}" shape-rendering="crispEdges"/>
  <rect x="306" y="294" width="156" height="180" rx="78" ry="78" fill="#000000" fill-opacity="0.10"/>
  <rect x="310" y="296" width="148" height="172" rx="74" ry="74" fill="#FFFFFF" stroke="{badge_border}" stroke-width="6"/>
  <g transform="translate(326.4, 314.8) scale(2.4)">
    <rect x="3" y="2" width="42" height="52" rx="21" ry="21" fill="url(#coin-rim)" stroke="{outer_stroke}" stroke-opacity="0.70" stroke-width="1"/>
    <rect x="7" y="6" width="34" height="44" rx="17" ry="17" fill="url(#coin-face)" stroke="{inner_stroke}" stroke-opacity="0.46" stroke-width="1"/>
    <line x1="15" y1="11.5" x2="33" y2="11.5" stroke="{inner_stroke}" stroke-opacity="0.34" stroke-width="1" stroke-linecap="round"/>
    <line x1="13" y1="14.5" x2="35" y2="14.5" stroke="{hi_line}" stroke-opacity="0.28" stroke-width="0.8" stroke-linecap="round"/>
    <line x1="13" y1="41.5" x2="35" y2="41.5" stroke="{hi_line}" stroke-opacity="0.28" stroke-width="0.8" stroke-linecap="round"/>
    <line x1="15" y1="44.5" x2="33" y2="44.5" stroke="{inner_stroke}" stroke-opacity="0.34" stroke-width="1" stroke-linecap="round"/>
    <g transform="translate(10.46, 17.5) scale(0.096) translate(-144, -142)" fill="{recess_fill}" fill-opacity="0.55">
      <path d="M202.75,200.75,144,142h63.45l94,94H238a47,47,0,0,0,0,94h23.5l47,47H238a94,94,0,0,1-94-94C144,244.88,162.8,214.15,202.75,200.75Z"/>
      <path d="M367.25,318.25,426,377H362.55l-94-94H332a47,47,0,0,0,0-94H308.5l-47-47H332a94,94,0,0,1,94,94C426,274.12,407.2,304.85,367.25,318.25Z"/>
    </g>
    <g transform="translate(10.46, 16.72) scale(0.096) translate(-144, -142)">
      <path fill="url(#coin-dcr-l)" d="M202.75,200.75,144,142h63.45l94,94H238a47,47,0,0,0,0,94h23.5l47,47H238a94,94,0,0,1-94-94C144,244.88,162.8,214.15,202.75,200.75Z"/>
      <path fill="url(#coin-dcr-r)" d="M367.25,318.25,426,377H362.55l-94-94H332a47,47,0,0,0,0-94H308.5l-47-47H332a94,94,0,0,1,94,94C426,274.12,407.2,304.85,367.25,318.25Z"/>
    </g>
  </g>
</svg>"##
    ))
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = flate2::Crc::new();
    crc.update(chunk_type);
    crc.update(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
}

fn encode_rgba8_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    let row_bytes = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| "PNG row dimension overflow".to_string())?;
    let expected_len = row_bytes
        .checked_mul(height as usize)
        .ok_or_else(|| "PNG buffer dimension overflow".to_string())?;
    if rgba.len() != expected_len || width == 0 || height == 0 {
        return Err("Invalid RGBA8 pixel buffer dimensions for PNG export".to_string());
    }

    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    for row in rgba.chunks_exact(row_bytes) {
        zlib.write_all(&[0u8])
            .and_then(|()| zlib.write_all(row))
            .map_err(|err| format!("PNG zlib compression failed: {err}"))?;
    }
    let idat = zlib
        .finish()
        .map_err(|err| format!("PNG zlib finalize failed: {err}"))?;

    let mut out = Vec::with_capacity(64 + idat.len());
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // 8-bit depth
    ihdr[9] = 6; // RGBA truecolor with alpha
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &idat);
    write_png_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

fn render_branded_qr_png(payload: &str, theme: ThemeMode) -> Result<(Vec<u8>, String), String> {
    let svg = build_branded_qr_svg(payload, theme)?;
    let img = Image::load_from_svg_data(svg.as_bytes())
        .map_err(|_| "Failed to rasterize branded QR vector image".to_string())?;
    let rgba = img
        .to_rgba8()
        .ok_or_else(|| "Failed to extract RGBA8 buffer for QR export".to_string())?;
    let png = encode_rgba8_png(rgba.width(), rgba.height(), rgba.as_bytes())?;
    Ok((png, svg))
}

fn suggested_qr_filename(receive_address: &str, uri: &str) -> String {
    let addr: String = receive_address
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let short_addr = if addr.len() > 14 {
        format!("{}-{}", &addr[..8], &addr[addr.len() - 6..])
    } else if !addr.is_empty() {
        addr
    } else {
        "receive".to_string()
    };
    if let Some((_, amt_part)) = uri.split_once("?amount=") {
        let clean_amt: String = amt_part
            .chars()
            .take_while(|&c| c != '&')
            .filter(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if !clean_amt.is_empty() {
            return format!("decred-qr-{short_addr}-{clean_amt}dcr.png");
        }
    }
    format!("decred-qr-{short_addr}.png")
}

fn default_qr_export_dir(fallback_root: &Path) -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if let Some(h) = home {
        let downloads = h.join("Downloads");
        if downloads.is_dir() {
            return downloads;
        }
        if h.is_dir() {
            return h;
        }
    }
    fallback_root.join("qr-codes")
}

fn auto_lock_minutes_to_code(mins: u32) -> i32 {
    match mins {
        5 => 1,
        15 => 2,
        30 => 3,
        _ => 0,
    }
}

fn auto_lock_code_to_minutes(code: i32) -> u32 {
    match code {
        1 => 5,
        2 => 15,
        3 => 30,
        _ => 0,
    }
}

fn demo_rate_minor_for(currency: FiatCurrency) -> i64 {
    match currency {
        FiatCurrency::Usd => 1_500,
        FiatCurrency::Eur => 1_380,
        FiatCurrency::Gbp => 1_180,
        FiatCurrency::Cad => 2_050,
        FiatCurrency::Jpy => 2_250,
        FiatCurrency::Btc => 15_550,
        FiatCurrency::Off => 0,
    }
}

fn active_fiat_rate_minor(s: &AppState, snap: &WalletSnapshot) -> i64 {
    if snap.network.strict_privacy || s.settings.fiat_currency == FiatCurrency::Off {
        return 0;
    }
    match &s.backend {
        ActiveBackend::Demo(_) => demo_rate_minor_for(s.settings.fiat_currency),
        ActiveBackend::Live(_) => {
            if s.fiat_rate_currency == s.settings.fiat_currency && s.fiat_rate_minor > 0 {
                s.fiat_rate_minor
            } else if s.settings.fiat_currency == FiatCurrency::Usd && snap.usd_cents_per_dcr > 0 {
                snap.usd_cents_per_dcr
            } else {
                0
            }
        }
        ActiveBackend::None => 0,
    }
}

fn backend_contacts(s: &AppState) -> Vec<ContactEntry> {
    match &s.backend {
        ActiveBackend::Demo(mock) => mock.contacts(),
        ActiveBackend::Live(live) => live.contacts(),
        ActiveBackend::None => Vec::new(),
    }
}

fn backend_tx_notes(s: &AppState) -> BTreeMap<String, String> {
    match &s.backend {
        ActiveBackend::Demo(mock) => mock.all_tx_notes(),
        ActiveBackend::Live(live) => live.all_tx_notes(),
        ActiveBackend::None => BTreeMap::new(),
    }
}

fn backend_contact_map(s: &AppState) -> HashMap<String, String> {
    backend_contacts(s)
        .into_iter()
        .map(|c| (c.address, c.label))
        .collect()
}

fn backend_active_receive_address(s: &AppState) -> (String, String, u32) {
    match &s.backend {
        ActiveBackend::Demo(mock) => {
            mock.current_receive_address_for_account(s.receive_account_override)
        }
        ActiveBackend::Live(live) => {
            live.current_receive_address_for_account(s.receive_account_override)
        }
        ActiveBackend::None => (String::new(), "Default Account".to_string(), 0),
    }
}

fn contact_entry_to_row(c: &ContactEntry) -> ContactRow {
    let (addr_prefix, addr_middle, addr_suffix) = split_address_for_display(&c.address);
    ContactRow {
        label: c.label.clone().into(),
        address: c.address.clone().into(),
        short_address: short_hash_display(&c.address).into(),
        addr_prefix: addr_prefix.into(),
        addr_middle: addr_middle.into(),
        addr_suffix: addr_suffix.into(),
        note: c.note.clone().into(),
    }
}

fn sync_contacts_model(ui: &MainWindow, state: &AppState) {
    let list = backend_contacts(state);
    let rows: Vec<ContactRow> = list.iter().map(contact_entry_to_row).collect();
    ui.set_contacts(ModelRc::new(VecModel::from(rows)));
    let cur = ui.get_send_recipient_input();
    update_matched_contacts(ui, state, cur.as_str());
}

fn update_matched_contacts(ui: &MainWindow, state: &AppState, raw_recipient: &str) {
    let q = raw_recipient.trim().to_ascii_lowercase();
    if q.is_empty() || q.starts_with("decred:") {
        ui.set_matched_contacts(ModelRc::new(VecModel::<ContactRow>::default()));
        return;
    }
    let list = backend_contacts(state);
    // Hide dropdown if the user already entered an exact contact address.
    if list
        .iter()
        .any(|c| c.address.eq_ignore_ascii_case(raw_recipient.trim()))
    {
        ui.set_matched_contacts(ModelRc::new(VecModel::<ContactRow>::default()));
        return;
    }
    let matches: Vec<ContactRow> = list
        .iter()
        .filter(|c| {
            c.label.to_ascii_lowercase().contains(&q)
                || c.address.to_ascii_lowercase().contains(&q)
                || c.note.to_ascii_lowercase().contains(&q)
        })
        .take(5)
        .map(contact_entry_to_row)
        .collect();
    ui.set_matched_contacts(ModelRc::new(VecModel::from(matches)));
}

fn refresh_cached_utxos(state: &mut AppState) {
    let utxos = match &state.backend {
        ActiveBackend::Demo(mock) => mock.list_utxos(),
        ActiveBackend::Live(live) => live.list_utxos().unwrap_or_default(),
        ActiveBackend::None => Vec::new(),
    };
    let valid_keys: HashSet<String> = utxos
        .iter()
        .filter(|u| !u.frozen)
        .map(|u| u.outpoint_key.to_ascii_lowercase())
        .collect();
    state.selected_utxos.retain(|k| valid_keys.contains(k));
    state.cached_utxos = utxos;
}

fn sync_utxos_model(ui: &MainWindow, state: &mut AppState) {
    let src_acct = ui.get_send_source_account();
    let active_acct = (src_acct >= 0).then_some(src_acct as u32);
    // Drop selections that belong to a different source account.
    if let Some(acct_num) = active_acct {
        let acct_keys: HashSet<String> = state
            .cached_utxos
            .iter()
            .filter(|u| u.account_index == acct_num && !u.frozen)
            .map(|u| u.outpoint_key.to_ascii_lowercase())
            .collect();
        state.selected_utxos.retain(|k| acct_keys.contains(k));
    }
    let mut selected_sum = 0i64;
    let mut selected_count = 0i32;
    let rows: Vec<UtxoRow> = state
        .cached_utxos
        .iter()
        .filter(|u| active_acct.is_none_or(|a| u.account_index == a))
        .map(|u| {
            let key_lower = u.outpoint_key.to_ascii_lowercase();
            let is_sel = !u.frozen && state.selected_utxos.contains(&key_lower);
            if is_sel {
                selected_sum = selected_sum.saturating_add(u.amount.0);
                selected_count += 1;
            }
            let confs_label = if u.confirmations == 0 {
                "Unconfirmed".to_string()
            } else {
                format!("{} confs", format_with_commas(u64::from(u.confirmations)))
            };
            let (amt_whole, amt_frac) = u.amount.format_split_precise();
            UtxoRow {
                outpoint_key: u.outpoint_key.clone().into(),
                short_outpoint: u.short_outpoint.clone().into(),
                account_index: u.account_index as i32,
                account_name: u.account_name.clone().into(),
                address: u.address.clone().into(),
                short_address: short_hash_display(&u.address).into(),
                amount_label: format!("{} DCR", u.amount.format_precise()).into(),
                amount_whole: amt_whole.into(),
                amount_frac: amt_frac.into(),
                confirmations_label: confs_label.into(),
                is_mixed: u.is_mixed,
                frozen: u.frozen,
                selected: is_sel,
            }
        })
        .collect();
    ui.set_send_utxos(ModelRc::new(VecModel::from(rows)));
    ui.set_selected_utxo_count(selected_count);
    ui.set_selected_utxo_total_label(if selected_count > 0 {
        format!("{} DCR selected", Atoms(selected_sum).format_precise()).into()
    } else {
        SharedString::new()
    });
}

fn active_send_account_spendable(ui: &MainWindow, state: &AppState) -> Atoms {
    let Some(ref snap) = state.last_snapshot else {
        return Atoms(0);
    };
    let idx = ui.get_send_source_account();
    if idx >= 0
        && let Some(acct) = snap.accounts.iter().find(|a| a.index == idx as u32)
    {
        return acct.spendable;
    }
    snap.balances.spendable
}

fn resolve_send_amount_str_for_backend(state: &AppState, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if state.send_fiat_mode && state.settings.fiat_currency != FiatCurrency::Off {
        let rate = state
            .last_snapshot
            .as_ref()
            .map_or(0, |sn| active_fiat_rate_minor(state, sn));
        if rate <= 0 {
            return Err(format!(
                "{} exchange rate is unavailable — switch back to DCR input",
                state.settings.fiat_currency.code()
            ));
        }
        let atoms = state
            .settings
            .fiat_currency
            .parse_input_to_atoms(trimmed, rate)?;
        Ok(atoms.format_input())
    } else {
        Ok(trimmed.to_string())
    }
}

fn refresh_send_amount_and_inline_fee(ui: &MainWindow, state: &AppState) {
    let raw_amt = ui.get_send_amount_input().to_string();
    let raw_rcp = ui.get_send_recipient_input().to_string();
    let raw_op = ui.get_send_op_return_input().to_string();
    let op_mode = OpReturnInputMode::from_ui_code(ui.get_send_op_return_mode());
    let spendable = active_send_account_spendable(ui, state);
    let rate = state
        .last_snapshot
        .as_ref()
        .map_or(0, |sn| active_fiat_rate_minor(state, sn));
    let currency = state.settings.fiat_currency;
    let fiat_mode = state.send_fiat_mode && rate > 0 && currency != FiatCurrency::Off;

    let (amt_state, amt_status, amt_equiv, parsed_atoms) =
        validate_send_amount_input(&raw_amt, spendable, fiat_mode, currency, rate);
    ui.set_send_amount_state(amt_state);
    ui.set_send_amount_status(amt_status.into());
    ui.set_send_amount_equiv(amt_equiv.into());

    let selected: Vec<String> = state.selected_utxos.iter().cloned().collect();
    if raw_rcp.trim().is_empty() || raw_amt.trim().is_empty() || amt_state == 2 {
        ui.set_inline_send_fee_label(SharedString::new());
        ui.set_inline_send_fee_is_error(false);
        return;
    }
    let Some(dcr_atoms) = parsed_atoms else {
        ui.set_inline_send_fee_label(SharedString::new());
        ui.set_inline_send_fee_is_error(false);
        return;
    };
    let dcr_str = dcr_atoms.format_input();
    let src = {
        let idx = ui.get_send_source_account();
        (idx >= 0).then_some(idx as u32)
    };
    let est = match &state.backend {
        ActiveBackend::Demo(mock) => {
            mock.estimate_inline_send_fee(&raw_rcp, &dcr_str, &raw_op, op_mode, src, &selected)
        }
        ActiveBackend::Live(live) => {
            live.estimate_inline_send_fee(&raw_rcp, &dcr_str, &raw_op, op_mode, src, &selected)
        }
        ActiveBackend::None => return,
    };
    match est {
        Ok((fee, acct_name, change_label)) => {
            let fee_fiat = currency.format_compact(fee, rate);
            let fiat_part = if fee_fiat.is_empty() {
                String::new()
            } else {
                format!(" ({fee_fiat})")
            };
            let cc_part = if selected.is_empty() {
                String::new()
            } else {
                format!(" · {} selected UTXO(s)", selected.len())
            };
            ui.set_inline_send_fee_label(
                format!(
                    "Est. fee {} DCR{fiat_part} · From {acct_name} · Change -> {change_label}{cc_part}",
                    fee.format_precise()
                )
                .into(),
            );
            ui.set_inline_send_fee_is_error(false);
        }
        Err(err) => {
            ui.set_inline_send_fee_label(err.into());
            ui.set_inline_send_fee_is_error(true);
        }
    }
}

fn apply_scanned_send_payload(w: &MainWindow, s: &mut AppState, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        show_toast(w, "Scanned QR code was empty", true);
        return;
    }
    let mut handle = w.clone_strong();
    apply_payment_uri_to_composer(
        &mut handle,
        trimmed,
        "Scanned Decred payment QR into Send DCR",
    );
    s.send_fiat_mode = false;
    w.set_send_fiat_mode(false);
    let recipient = w.get_send_recipient_input();
    apply_send_recipient_validation(w, s, recipient.as_str());
    update_matched_contacts(w, s, recipient.as_str());
    refresh_send_amount_and_inline_fee(w, s);
}

fn copy_receive_qr_image_to_clipboard(w: &MainWindow, s: &mut AppState) -> Result<(), String> {
    let uri = w.get_receive_payment_uri().to_string();
    let payload = if uri.trim().is_empty() {
        w.get_receive_address().to_string()
    } else {
        uri
    };
    if payload.trim().is_empty() {
        return Err("No Receive address available to copy".to_string());
    }
    let theme = ThemeMode::from_ui_code(w.global::<Theme>().get_theme_mode());
    let svg = build_branded_qr_svg(&payload, theme)?;
    let img = Image::load_from_svg_data(svg.as_bytes())
        .map_err(|_| "Failed to rasterize Receive QR image".to_string())?;
    let rgba = img
        .to_rgba8()
        .ok_or_else(|| "Failed to extract RGBA pixels for Receive QR".to_string())?;
    if s.clipboard.is_none() {
        s.clipboard = Some(
            arboard::Clipboard::new()
                .map_err(|err| format!("Failed to access system clipboard: {err}"))?,
        );
    }
    if let Some(cb) = s.clipboard.as_mut() {
        cb.set_image(arboard::ImageData {
            width: rgba.width() as usize,
            height: rgba.height() as usize,
            bytes: Cow::Borrowed(rgba.as_bytes()),
        })
        .map_err(|err| format!("Clipboard image copy failed: {err}"))?;
    }
    Ok(())
}

fn refresh_receive_qr_and_uri(ui: &MainWindow, receive_address: &str, state: &mut AppState) {
    let currency = state.settings.fiat_currency;
    let rate = state
        .last_snapshot
        .as_ref()
        .map_or(0, |sn| active_fiat_rate_minor(state, sn));
    let fiat_mode = state.receive_fiat_mode && rate > 0 && currency != FiatCurrency::Off;

    let (amt_state, amt_status, amt_equiv, effective_dcr_amt) = if fiat_mode {
        let trimmed = state.receive_request_amount.trim();
        if trimmed.is_empty() {
            (0, String::new(), String::new(), String::new())
        } else {
            match currency.parse_input_to_atoms(trimmed, rate) {
                Ok(atoms) if atoms.0 > 0 && atoms.0 <= koban_core::MAX_DCR_ATOMS => {
                    let dcr_in = atoms.format_input();
                    (
                        1,
                        "Embedded in QR".to_string(),
                        format!("~ {} DCR", atoms.format_precise()),
                        dcr_in,
                    )
                }
                Ok(_) => (
                    2,
                    "Amount must be > 0 and <= 21,000,000 DCR".to_string(),
                    String::new(),
                    String::new(),
                ),
                Err(err) => (2, err.to_string(), String::new(), String::new()),
            }
        }
    } else {
        let (st, msg) = validate_receive_request_amount(&state.receive_request_amount);
        let equiv = if st == 1
            && let Ok(atoms) = Atoms::parse_dcr(state.receive_request_amount.trim())
        {
            currency.format_compact(atoms, rate)
        } else {
            String::new()
        };
        (st, msg, equiv, state.receive_request_amount.clone())
    };

    let (memo_state, memo_status) = validate_receive_memo(&state.receive_memo);
    let uri = build_receive_payment_uri_with_memo(
        receive_address,
        &effective_dcr_amt,
        &state.receive_memo,
    );
    let theme = ThemeMode::from_ui_code(ui.global::<Theme>().get_theme_mode());
    ui.set_receive_request_amount_state(amt_state);
    ui.set_receive_request_amount_status(amt_status.into());
    ui.set_receive_request_amount_equiv(amt_equiv.into());
    ui.set_receive_memo_state(memo_state);
    ui.set_receive_memo_status(memo_status.into());
    ui.set_has_valid_request_amount(
        uri.contains("?amount=") || uri.contains("?memo=") || uri.contains("&memo="),
    );
    ui.set_receive_payment_uri(uri.as_str().into());
    let key = (uri.clone(), theme);
    if state.last_qr_key.as_ref() != Some(&key) {
        state.last_qr_key = Some(key);
        ui.set_receive_qr(render_qr_image(&uri, theme));
    }
}

fn refresh_command_palette(ui: &MainWindow, state: &mut AppState, query: &str) {
    if state.last_snapshot.is_none()
        && let Some(snap) = state.snapshot()
    {
        state.last_snapshot = Some(snap);
    }
    let current_theme = ThemeMode::from_ui_code(ui.global::<Theme>().get_theme_mode());
    let contacts = backend_contacts(state);
    let active_wk = state.active_live_wallet_key();
    let entries = build_command_palette_entries_with_context(
        query,
        state.last_snapshot.as_ref(),
        ui.get_rail_collapsed(),
        current_theme,
        &contacts,
        &state.wallets,
        active_wk.as_deref(),
    );
    let mut items = Vec::with_capacity(entries.len());
    state.command_actions.clear();
    for (item, action) in entries {
        items.push(item);
        state.command_actions.push(action);
    }
    ui.set_command_items(ModelRc::new(VecModel::from(items)));
}

fn sync_backend_display_label(mode: SyncBackendMode) -> &'static str {
    match mode {
        SyncBackendMode::Spv => "SPV sync",
        SyncBackendMode::ManagedDcroxide => "Managed dcroxide",
        SyncBackendMode::ExternalRpc => "External RPC",
    }
}

/// Generates a scalable vector radial ring gauge rasterized by Slint's built-in
/// `resvg`/`tiny-skia` engine at exact physical DPI with analytic anti-aliasing
/// and smooth round line caps.
fn render_ring_gauge_image(percent: u8, theme: ThemeMode, stroke_units: f32) -> Image {
    let pct = percent.min(100);
    let (disc_fill, disc_alpha, track_hex, track_alpha, grad_start, grad_end, grad_alpha) =
        match theme {
            ThemeMode::WashiInk => (
                "#FFFFFF", "0.38", "#141A29", "0.10", "#15A073", "#24C792", "0.90",
            ),
            ThemeMode::DecredBlue => (
                "#5294FF", "0.08", "#8AB8FF", "0.16", "#2ED6A1", "#5796FF", "0.95",
            ),
            ThemeMode::DecredModern => (
                "#FFFFFF", "0.04", "#FFFFFF", "0.13", "#2ED6A1", "#2970FF", "0.96",
            ),
            ThemeMode::Stealth => (
                "#FFFFFF", "0.03", "#FFFFFF", "0.11", "#8E96A8", "#F2F4F8", "0.95",
            ),
            ThemeMode::ObsidianGold => (
                "#FFFFFF", "0.03", "#FFFFFF", "0.09", "#2ED6A1", "#68F0C5", "0.92",
            ),
        };
    let r = 65.0_f64;
    let cx = 80.0_f64;
    let cy = 80.0_f64;
    let progress_el = if pct == 0 {
        String::new()
    } else if pct >= 100 {
        format!(
            r#"<circle cx="{cx:.1}" cy="{cy:.1}" r="{r:.1}" fill="none" stroke="url(#g)" stroke-width="{stroke_units:.1}"/>"#
        )
    } else {
        let angle = (f64::from(pct) / 100.0) * std::f64::consts::TAU;
        let end_x = cx + r * angle.sin();
        let end_y = cy - r * angle.cos();
        let large_arc = if pct > 50 { 1 } else { 0 };
        format!(
            r#"<path d="M {cx:.3} {:.3} A {r:.1} {r:.1} 0 {large_arc} 1 {end_x:.3} {end_y:.3}" fill="none" stroke="url(#g)" stroke-width="{stroke_units:.1}" stroke-linecap="round"/>"#,
            cy - r
        )
    };
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 160"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="{grad_start}" stop-opacity="{grad_alpha}"/><stop offset="100%" stop-color="{grad_end}" stop-opacity="{grad_alpha}"/></linearGradient></defs><circle cx="80" cy="80" r="76" fill="{disc_fill}" fill-opacity="{disc_alpha}"/><circle cx="80" cy="80" r="65" fill="none" stroke="{track_hex}" stroke-opacity="{track_alpha}" stroke-width="{stroke_units:.1}"/>{progress_el}</svg>"##
    );
    Image::load_from_svg_data(svg.as_bytes()).unwrap_or_default()
}

fn set_send_recipient_validation(w: &MainWindow, res: &RecipientValidation) {
    w.set_send_recipient_state(res.state_code);
    w.set_send_recipient_status(res.status.as_str().into());
    w.set_send_recipient_notice(res.notice.as_str().into());
    w.set_send_recipient_notice_masked(res.notice_masked.as_str().into());
    w.set_send_recipient_addr_prefix(res.addr_prefix.as_str().into());
    w.set_send_recipient_addr_middle(res.addr_middle.as_str().into());
    w.set_send_recipient_addr_suffix(res.addr_suffix.as_str().into());
}

fn apply_send_recipient_validation(w: &MainWindow, s: &AppState, raw: &str) {
    let res = match &s.backend {
        ActiveBackend::Demo(mock) => mock.validate_send_recipient(raw),
        ActiveBackend::Live(live) => live.validate_send_recipient(raw),
        ActiveBackend::None => RecipientValidation::default(),
    };
    set_send_recipient_validation(w, &res);
}

fn open_send_confirm_modal(w: &MainWindow, s: &mut AppState, p: SendPreview) {
    let amt_exact = p.amount.format_exact();
    let total_atoms = Atoms(p.amount.0.saturating_add(p.estimated_fee.0));
    let (rcp_pre, rcp_mid, rcp_suf) = split_address_for_display(&p.recipient);
    w.set_confirm_send_recipient(p.recipient.as_str().into());
    w.set_confirm_send_recipient_prefix(rcp_pre.into());
    w.set_confirm_send_recipient_middle(rcp_mid.into());
    w.set_confirm_send_recipient_suffix(rcp_suf.into());
    w.set_confirm_send_amount(format!("{} DCR", p.amount.format_precise()).into());
    w.set_confirm_send_fee(format!("{} DCR", p.estimated_fee.format_precise()).into());
    w.set_confirm_send_total(format!("{} DCR", total_atoms.format_precise()).into());
    w.set_confirm_send_account(p.source_account_name.as_str().into());
    w.set_confirm_send_account_is_mixed(p.source_account_name.eq_ignore_ascii_case("mixed"));
    let contact_label = backend_contacts(s)
        .into_iter()
        .find(|c| c.address.eq_ignore_ascii_case(&p.recipient))
        .map(|c| c.label)
        .unwrap_or_default();
    w.set_confirm_send_contact_label(contact_label.into());
    let cc_label = if s.selected_utxos.is_empty() {
        String::new()
    } else {
        let count = s.selected_utxos.len();
        format!(
            "Manual Coin Control · {} selected UTXO{}",
            count,
            if count == 1 { "" } else { "s" }
        )
    };
    w.set_confirm_send_coin_control(cc_label.into());
    let (op_text_display, op_hex_display) = match (&p.op_return_text, &p.op_return_hex) {
        (Some(text), Some(hex)) => (
            text.clone(),
            format!("{} B (UTF-8) · hex {hex}", hex.len() / 2),
        ),
        (None, Some(hex)) => (String::new(), format!("{} B · {hex}", hex.len() / 2)),
        _ => (String::new(), String::new()),
    };
    w.set_confirm_send_op_return_text(op_text_display.into());
    w.set_confirm_send_op_return(op_hex_display.into());
    s.pending_send = Some((p, amt_exact));
    w.set_show_send_confirm(true);
}

fn clear_send_composer_inputs(w: &MainWindow) {
    w.set_send_recipient_input(SharedString::new());
    set_send_recipient_validation(w, &RecipientValidation::default());
    w.set_send_amount_input(SharedString::new());
    w.set_send_amount_state(0);
    w.set_send_amount_status(SharedString::new());
    w.set_send_amount_equiv(SharedString::new());
    w.set_inline_send_fee_label(SharedString::new());
    w.set_inline_send_fee_is_error(false);
    w.set_matched_contacts(ModelRc::new(VecModel::<ContactRow>::default()));
    w.set_send_op_return_input(SharedString::new());
    w.set_send_op_return_mode(OpReturnInputMode::Text.to_ui_code());
    let (status, is_err) = format_op_return_input_status("", OpReturnInputMode::Text);
    w.set_send_op_return_status(status.into());
    w.set_send_op_return_is_error(is_err);
}

fn clear_session_transient_state(s: &mut AppState, w: &MainWindow) {
    s.stop_webcam_scanner();
    s.pending_send = None;
    s.pending_ticket_purchase = None;
    s.pending_unlock_action = None;
    s.passport_session = ActivePassportSession::None;
    s.airgap_qr_cache.clear();
    s.tx_search_query.clear();
    s.pending_search_query.clear();
    s.search_debounce_timer.stop();
    s.tx_active_filter = 0;
    s.tx_show_vsp_fees = false;
    s.tx_display_limit = TX_PAGE_SIZE;
    s.tx_full_history_loaded = false;
    s.selected_txid.clear();
    s.ticket_active_filter = 0;
    s.last_liquid_reserve_synced = None;
    s.send_fiat_mode = false;
    s.receive_fiat_mode = false;
    s.receive_request_amount.clear();
    s.receive_memo.clear();
    s.receive_account_override = None;
    s.selected_utxos.clear();
    s.cached_utxos.clear();
    s.route_dirty = [false; 9];
    clear_send_composer_inputs(w);
    w.set_send_fiat_mode(false);
    w.set_receive_fiat_mode(false);
    w.set_receive_request_amount(SharedString::new());
    w.set_receive_request_amount_equiv(SharedString::new());
    w.set_receive_memo_input(SharedString::new());
    w.set_receive_memo_state(0);
    w.set_receive_memo_status(SharedString::new());
    w.set_receive_target_account(-1);
    w.set_tx_note_draft(SharedString::new());
    w.set_selected_utxo_count(0);
    w.set_selected_utxo_total_label(SharedString::new());
    w.set_show_contacts_modal(false);
    w.set_show_sync_popover(false);
    w.set_show_webcam_scanner(false);
    w.set_show_send_confirm(false);
    w.set_show_ticket_confirm(false);
    w.set_show_passport_modal(false);
    w.set_passport_signed_input(SharedString::new());
    w.set_passport_modal_error(SharedString::new());
    w.set_buy_ticket_count("1".into());
    w.set_send_source_account(-1);
    w.set_tx_active_filter(0);
    w.set_tx_show_vsp_fees(false);
    w.set_tx_list_note(SharedString::new());
    w.set_tx_has_more(false);
    w.set_selected_tx_index(-1);
    w.set_selected_txid(SharedString::new());
    w.set_ticket_active_filter(0);
    w.set_selected_ticket_index(-1);
    w.set_selected_vsp_fee_index(-1);
    w.set_last_signature(SharedString::new());
}

/// Drops a live [`PurseSession`] off the GUI thread so SPV/StakeShuffle/Arti
/// teardown and `wallet.redb` close never freeze window repaints, while
/// tracking a per-wallet completion gate so reopening the same wallet waits
/// cleanly on its worker thread instead of hitting a database lock error.
fn retire_backend_async(retiring: &RetiringWalletMap, old_backend: ActiveBackend) {
    let ActiveBackend::Live(live) = old_backend else {
        return;
    };
    let key = live.entry().storage_key();
    let gate: RetireGate = Arc::new((Mutex::new(false), Condvar::new()));
    let prev_gate = retiring
        .lock()
        .ok()
        .and_then(|mut map| map.insert(key.clone(), Arc::clone(&gate)));
    let prev_fallback = prev_gate.clone();
    let map_ref = Arc::clone(retiring);
    let gate_done = Arc::clone(&gate);
    let key_done = key.clone();
    if thread::Builder::new()
        .name("koban-wallet-retire".to_string())
        .spawn(move || {
            if let Some(prev) = prev_gate {
                wait_on_retire_gate(&prev);
            }
            drop(live);
            mark_retire_gate_done(&map_ref, &key_done, &gate_done);
        })
        .is_err()
    {
        if let Some(prev) = prev_fallback {
            wait_on_retire_gate(&prev);
        }
        // `live` was dropped when the unspawned closure was released above.
        mark_retire_gate_done(retiring, &key, &gate);
    }
}

fn wait_on_retire_gate(gate: &RetireGate) {
    let (lock, cv) = &**gate;
    let Ok(mut done) = lock.lock() else {
        return;
    };
    while !*done {
        done = match cv.wait(done) {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
    }
}

fn mark_retire_gate_done(retiring: &RetiringWalletMap, key: &str, gate: &RetireGate) {
    let (lock, cv) = &**gate;
    if let Ok(mut done) = lock.lock() {
        *done = true;
        cv.notify_all();
    }
    if let Ok(mut map) = retiring.lock()
        && map.get(key).is_some_and(|cur| Arc::ptr_eq(cur, gate))
    {
        map.remove(key);
    }
}

fn wait_for_retiring_wallets(
    retiring: &RetiringWalletMap,
    target_key: &str,
    same_network_prefix: Option<&str>,
) {
    let gates: Vec<RetireGate> = retiring
        .lock()
        .map(|map| {
            map.iter()
                .filter(|(k, _)| {
                    k.as_str() == target_key
                        || same_network_prefix.is_some_and(|p| k.starts_with(p))
                })
                .map(|(_, g)| Arc::clone(g))
                .collect()
        })
        .unwrap_or_default();
    for gate in gates {
        wait_on_retire_gate(&gate);
    }
}

struct WalletOpenUiOptions<'a> {
    err_toast: &'a str,
    ok_toast: &'a str,
    refresh_list: bool,
    auto_restore_vsp: bool,
}

fn finish_live_wallet_open(
    ui_weak: &slint::Weak<MainWindow>,
    s: &mut AppState,
    session: PurseSession,
    start_err: Option<String>,
    opts: WalletOpenUiOptions<'_>,
) {
    finish_live_wallet_open_with_snapshot(ui_weak, s, session, None, start_err, opts);
}

fn finish_live_wallet_open_with_snapshot(
    ui_weak: &slint::Weak<MainWindow>,
    s: &mut AppState,
    session: PurseSession,
    precomputed_snap: Option<WalletSnapshot>,
    start_err: Option<String>,
    opts: WalletOpenUiOptions<'_>,
) {
    s.wallet_open_seq = s.wallet_open_seq.wrapping_add(1);
    s.wallet_open_in_flight = false;
    s.replace_backend_async(ActiveBackend::Live(Box::new(session)));
    s.pending_seed = None;
    s.last_snapshot = None;
    s.last_synced_wallet_key = None;
    if opts.refresh_list {
        s.refresh_wallet_list();
    }
    if let Some(w) = ui_weak.upgrade() {
        w.set_launcher_opening_index(-1);
        clear_session_transient_state(s, &w);
        sync_launcher(&w, s);
        maybe_auto_refresh_rate(ui_weak, s, true);
        let snap = precomputed_snap.or_else(|| s.snapshot());
        if let Some(snap) = snap {
            sync_ui(&w, &snap, s);
        }
        if opts.auto_restore_vsp {
            maybe_auto_restore_vsp(ui_weak, &w, s, false);
        }
        w.set_has_active_wallet(true);
        w.set_launcher_error(SharedString::new());
        w.set_show_launcher(false);
        let loaded_uri = apply_pending_payment_uri(&w, s);
        if let Some(err) = start_err {
            show_toast(&w, &format!("{} ({err})", opts.err_toast), true);
        } else if !loaded_uri {
            show_toast(&w, opts.ok_toast, false);
        }
    }
}

fn wire_callbacks(ui: &MainWindow, state: &Rc<RefCell<AppState>>) {
    // Open Interactive Demo
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_demo(move || {
            let mut s = st.borrow_mut();
            s.clear_staking_tasks();
            s.wallet_open_seq = s.wallet_open_seq.wrapping_add(1);
            s.wallet_open_in_flight = false;
            s.replace_backend_async(ActiveBackend::Demo(Box::new(MockWalletEngine::new())));
            s.pending_seed = None;
            s.last_snapshot = None;
            s.last_synced_wallet_key = None;
            if let Some(w) = ui_weak.upgrade() {
                w.set_launcher_opening_index(-1);
                clear_session_transient_state(&mut s, &w);
                sync_seed_columns(&w, &s);
                if let Some(snap) = s.snapshot() {
                    sync_ui(&w, &snap, &mut s);
                }
                w.set_has_active_wallet(true);
                w.set_launcher_error(SharedString::new());
                w.set_show_launcher(false);
                if !apply_pending_payment_uri(&w, &mut s) {
                    show_toast(&w, "Interactive Demo loaded (mock data)", false);
                }
            }
        });
    }

    // Open Existing Real Wallet (runs teardown, redb open, activation, and initial
    // snapshot off the GUI thread so switching wallets never freezes the UI)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_wallet(move |idx| {
            let mut s = st.borrow_mut();
            if s.wallet_open_in_flight {
                return;
            }
            let entry = usize::try_from(idx)
                .ok()
                .and_then(|i| s.wallets.get(i).cloned());
            let Some(entry) = entry else {
                return;
            };
            let target_key = entry.storage_key();
            if s.is_matching_live_wallet(&target_key) {
                if let Some(w) = ui_weak.upgrade() {
                    w.set_launcher_error(SharedString::new());
                    w.set_show_launcher(false);
                }
                return;
            }

            s.clear_staking_tasks();
            s.replace_backend_async(ActiveBackend::None);
            s.last_snapshot = None;
            s.last_synced_wallet_key = None;
            s.wallet_open_seq = s.wallet_open_seq.wrapping_add(1);
            let seq = s.wallet_open_seq;
            s.wallet_open_in_flight = true;

            if let Some(w) = ui_weak.upgrade() {
                clear_session_transient_state(&mut s, &w);
                w.set_has_active_wallet(false);
                w.set_launcher_error(SharedString::new());
                w.set_launcher_opening_index(idx);
            }

            let notify = Some(s.spv_notify_tx.clone());
            let settings = s.settings.clone();
            let retiring = Arc::clone(&s.retiring_wallets);
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            let name = entry.name.clone();
            let same_network_prefix = (settings.sync_mode == SyncBackendMode::ManagedDcroxide)
                .then(|| format!("{}/", entry.network.dir_name()));

            if let Err(err) = thread::Builder::new()
                .name("koban-wallet-open".to_string())
                .spawn(move || {
                    wait_for_retiring_wallets(
                        &retiring,
                        &target_key,
                        same_network_prefix.as_deref(),
                    );
                    let result = match PurseSession::open_existing(entry, false, notify) {
                        Ok(mut session) => {
                            let start_err = activate_live_session(&mut session, &settings);
                            let snap = session.snapshot();
                            Ok(OpenedWalletSession {
                                session: Box::new(session),
                                start_err,
                                initial_snap: Box::new(snap),
                            })
                        }
                        Err(err) => Err(err),
                    };
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::WalletOpenFinished {
                            seq,
                            storage_key: target_key,
                            name,
                            result,
                        });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                s.wallet_open_in_flight = false;
                if let Some(w) = ui_weak.upgrade() {
                    w.set_launcher_opening_index(-1);
                    w.set_launcher_error(format!("Failed to start wallet opener: {err}").into());
                }
            }
        });
    }

    // Request Delete Wallet (from Launcher row)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_request_delete_wallet(move |idx| {
            let mut s = st.borrow_mut();
            let entry = usize::try_from(idx)
                .ok()
                .and_then(|i| s.wallets.get(i).cloned());
            let Some(entry) = entry else {
                return;
            };
            let is_active = matches!(
                &s.backend,
                ActiveBackend::Live(live) if live.entry().storage_key() == entry.storage_key()
            );
            s.pending_delete_wallet = Some(entry.clone());
            if let Some(w) = ui_weak.upgrade() {
                present_delete_wallet_modal(&w, &entry, is_active);
            }
        });
    }

    // Request Delete Active Wallet (from Settings Danger Zone)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_request_delete_active_wallet(move || {
            let mut s = st.borrow_mut();
            let entry = match &s.backend {
                ActiveBackend::Live(live) => live.entry().clone(),
                ActiveBackend::Demo(_) | ActiveBackend::None => return,
            };
            s.pending_delete_wallet = Some(entry.clone());
            if let Some(w) = ui_weak.upgrade() {
                present_delete_wallet_modal(&w, &entry, true);
            }
        });
    }

    // Live validation for Delete Wallet confirmation input (case-insensitive, allows quotes)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_delete_wallet_confirm_changed(move |typed| {
            let s = st.borrow();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let valid = s.pending_delete_wallet.as_ref().is_some_and(|entry| {
                matches_wallet_delete_confirmation(typed.as_str(), &entry.name)
            });
            w.set_delete_wallet_confirm_valid(valid);
        });
    }

    // Confirm Permanent Wallet Deletion (shared by Launcher and Settings modals)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_confirm_delete_wallet(move |typed| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let Some(entry) = s.pending_delete_wallet.clone() else {
                w.set_delete_wallet_confirm_input(SharedString::new());
                w.set_delete_wallet_confirm_valid(false);
                w.set_show_delete_wallet_modal(false);
                return;
            };
            if !matches_wallet_delete_confirmation(typed.as_str(), &entry.name) {
                show_toast(
                    &w,
                    &format!("Type \"{}\" to confirm deletion", entry.name),
                    true,
                );
                return;
            }
            let target_key = entry.storage_key();
            let deleting_active = s.is_matching_live_wallet(&target_key);
            if s.active_worker_count(&target_key) > 0
                || s.is_wallet_retiring(&target_key)
                || s.wallet_open_in_flight
                || s.staking_op_wallet.as_deref() == Some(target_key.as_str())
                || s.vsp_sync_wallet.as_deref() == Some(target_key.as_str())
                || s.politeia_sync_wallet.as_deref() == Some(target_key.as_str())
                || s.timestamp_refresh_wallet.as_deref() == Some(target_key.as_str())
                || (deleting_active && s.politeia_vote_in_flight)
            {
                if deleting_active
                    && let Some(cancel) = s.staking_cancel.take()
                {
                    cancel.cancel();
                }
                show_toast(
                    &w,
                    "Wait for background sync, staking, voting, or export workers on this wallet to finish before deleting",
                    true,
                );
                return;
            }
            if deleting_active {
                s.clear_staking_tasks();
                s.backend = ActiveBackend::None;
                s.last_snapshot = None;
                s.last_synced_wallet_key = None;
                clear_session_transient_state(&mut s, &w);
            }

            let res = s.registry.delete_wallet(&entry);
            s.pending_delete_wallet = None;
            w.set_delete_wallet_confirm_input(SharedString::new());
            w.set_delete_wallet_confirm_valid(false);
            w.set_show_delete_wallet_modal(false);

            match res {
                Ok(()) => {
                    if s.settings.last_wallet == target_key {
                        s.settings.last_wallet.clear();
                        s.save_settings_or_toast(&w);
                    }
                    s.refresh_wallet_list();
                    s.ensure_pending_seed();
                    sync_launcher(&w, &s);
                    if deleting_active {
                        w.set_has_active_wallet(false);
                        w.set_wallet_is_demo(false);
                        w.set_show_unlock_modal(false);
                        w.set_show_command_palette(false);
                        w.set_launcher_error(SharedString::new());
                        w.set_show_launcher(true);
                    }
                    show_toast(
                        &w,
                        &format!(
                            "Deleted wallet \"{}\" ({})",
                            entry.name,
                            entry.network.display_name()
                        ),
                        false,
                    );
                }
                Err(err) => {
                    s.refresh_wallet_list();
                    s.ensure_pending_seed();
                    sync_launcher(&w, &s);
                    if deleting_active {
                        w.set_has_active_wallet(false);
                        w.set_wallet_is_demo(false);
                        w.set_show_unlock_modal(false);
                        w.set_show_command_palette(false);
                        w.set_show_launcher(true);
                    }
                    show_toast(&w, &err, true);
                }
            }
        });
    }

    // Copy Generated Recovery Seed + UTC Birthday in 3 Columns to OS Clipboard (45s auto-clear)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_copy_generated_seed(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let Some(formatted) = s
                .pending_seed
                .as_ref()
                .map(GeneratedSeed::format_clipboard_backup)
            else {
                show_toast(&w, "Seed generator unavailable", true);
                return;
            };
            match copy_to_clipboard(&w, &mut s, formatted.as_str()) {
                Ok(()) => {
                    let ui_clear = ui_weak.clone();
                    let st_clear = Rc::downgrade(&st);
                    let expected_seed = formatted;
                    s.seed_clipboard_timer.start(
                        slint::TimerMode::SingleShot,
                        Duration::from_secs(45),
                        move || {
                            if let (Some(win), Some(st_ref)) =
                                (ui_clear.upgrade(), st_clear.upgrade())
                            {
                                let mut s = st_ref.borrow_mut();
                                clear_clipboard_if_matching(&win, &mut s, expected_seed.as_str());
                            }
                        },
                    );
                    show_toast(
                        &w,
                        "Recovery seed & birthday copied to clipboard (auto-clears in 45s)",
                        false,
                    );
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // Regenerate Recovery Seed in Active Format (24-word BIP-39 default or 33-word PGP)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_regenerate_seed(move || {
            let mut s = st.borrow_mut();
            s.pending_seed = GeneratedSeed::generate_with_format(s.seed_format).ok();
            if let Some(w) = ui_weak.upgrade() {
                sync_seed_columns(&w, &s);
            }
        });
    }

    // Switch Seed Mnemonic Format under Advanced (0 = 24-Word BIP-39, 1 = 33-Word PGP)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_seed_format(move |code| {
            let mut s = st.borrow_mut();
            let fmt = SeedFormat::from_ui_code(code);
            if s.seed_format != fmt || s.pending_seed.is_none() {
                s.seed_format = fmt;
                s.pending_seed = GeneratedSeed::generate_with_format(fmt).ok();
            }
            if let Some(w) = ui_weak.upgrade() {
                w.set_launcher_error(SharedString::new());
                sync_seed_columns(&w, &s);
            }
        });
    }

    // Create New Real Wallet
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_create_wallet(
            move |name, net_code, word1, word2, bip39_pass1, bip39_pass2, pass1, pass2| {
                let mut s = st.borrow_mut();
                let Some(seed) = s.pending_seed.take() else {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error("Seed generator unavailable".into());
                    }
                    return;
                };

                let (i1, i2) = seed.verify_indices;
                let expected1 = seed.words.get(i1 - 1).map(String::as_str).unwrap_or("");
                let expected2 = seed.words.get(i2 - 1).map(String::as_str).unwrap_or("");
                if !word1.trim().eq_ignore_ascii_case(expected1)
                    || !word2.trim().eq_ignore_ascii_case(expected2)
                {
                    s.pending_seed = Some(seed);
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error(
                            format!(
                                "Seed confirmation mismatch — double-check word #{i1} and word #{i2}"
                            )
                            .into(),
                        );
                    }
                    return;
                }
                if bip39_pass1 != bip39_pass2 {
                    s.pending_seed = Some(seed);
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error("BIP-39 seed passphrases do not match".into());
                    }
                    return;
                }
                if pass1 != pass2 {
                    s.pending_seed = Some(seed);
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error("Private passphrases do not match".into());
                    }
                    return;
                }

                let derived_seed = match seed.derive_wallet_seed(bip39_pass1.as_str()) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        s.pending_seed = Some(seed);
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_launcher_error(err.into());
                        }
                        return;
                    }
                };

                let net = NetworkKind::from_ui_code(net_code);
                let notify = Some(s.spv_notify_tx.clone());

                match PurseSession::create_new(
                    &s.registry,
                    name.as_str(),
                    net,
                    derived_seed.as_bytes(),
                    pass1.as_bytes(),
                    false,
                    notify,
                ) {
                    Ok(mut session) => {
                        drop(derived_seed);
                        drop(seed);
                        s.clear_staking_tasks();
                        s.replace_backend_async(ActiveBackend::None);
                        let start_err = activate_live_session(&mut session, &s.settings);
                        let wallet_name = session.entry().name.clone();
                        let storage_key = session.entry().storage_key();
                        s.remember_active_wallet(storage_key);
                        finish_live_wallet_open(
                            &ui_weak,
                            &mut s,
                            session,
                            start_err,
                            WalletOpenUiOptions {
                                err_toast: &format!("Created \"{wallet_name}\" — sync paused"),
                                ok_toast: &format!(
                                    "Created \"{wallet_name}\" on {} — sync active",
                                    net.display_name()
                                ),
                                refresh_list: true,
                                auto_restore_vsp: false,
                            },
                        );
                    }
                    Err(err) => {
                        drop(derived_seed);
                        s.pending_seed = Some(seed);
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_launcher_error(err.into());
                        }
                    }
                }
            },
        );
    }

    // Restore Wallet from Seed (auto-detects 12–24 word BIP-39, 33-word PGP, or hex;
    // accepts either a YYYY-MM-DD date or a block height for wallet birthday).
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_restore_wallet(
            move |name, net_code, seed_input, bip39_pass, birthday_str, pass1, pass2| {
                if pass1 != pass2 {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error("Private passphrases do not match".into());
                    }
                    return;
                }
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let inferred_bday = if birthday_str.trim().is_empty() {
                    parse_formatted_seed_backup(seed_input.as_str()).and_then(|(_, b)| b)
                } else {
                    None
                };
                let effective_bday = inferred_bday.as_deref().unwrap_or(birthday_str.as_str());
                let birthday = match parse_birthday_input(effective_bday, now_secs) {
                    Ok(b) => b,
                    Err(err) => {
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_launcher_error(err.into());
                        }
                        return;
                    }
                };

                let mut s = st.borrow_mut();
                let net = NetworkKind::from_ui_code(net_code);
                let notify = Some(s.spv_notify_tx.clone());

                match PurseSession::restore_from_seed_with_options(
                    &s.registry,
                    name.as_str(),
                    net,
                    seed_input.as_str(),
                    bip39_pass.as_str(),
                    birthday,
                    pass1.as_bytes(),
                    false,
                    notify,
                ) {
                    Ok(mut session) => {
                        s.clear_staking_tasks();
                        s.replace_backend_async(ActiveBackend::None);
                        let start_err = activate_live_session(&mut session, &s.settings);
                        let wallet_name = session.entry().name.clone();
                        let storage_key = session.entry().storage_key();
                        s.remember_active_wallet(storage_key);
                        finish_live_wallet_open(
                            &ui_weak,
                            &mut s,
                            session,
                            start_err,
                            WalletOpenUiOptions {
                                err_toast: &format!("Restored \"{wallet_name}\" — sync paused"),
                                ok_toast: &format!(
                                    "Restored \"{wallet_name}\" — discovering accounts"
                                ),
                                refresh_list: true,
                                auto_restore_vsp: false,
                            },
                        );
                    }
                    Err(err) => {
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_launcher_error(err.into());
                        }
                    }
                }
            },
        );
    }

    // Restore from Foundation Passport Prime Master Seed (reproduces KeyOS GetAppSeed HMAC-SHA256)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_restore_passport_wallet(
            move |name, net_code, seed_input, bip39_pass, birthday_str, pass1, pass2| {
                if pass1 != pass2 {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error("Private passphrases do not match".into());
                    }
                    return;
                }
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let inferred_bday = if birthday_str.trim().is_empty() {
                    parse_formatted_seed_backup(seed_input.as_str()).and_then(|(_, b)| b)
                } else {
                    None
                };
                let effective_bday = inferred_bday.as_deref().unwrap_or(birthday_str.as_str());
                let birthday = match parse_birthday_input(effective_bday, now_secs) {
                    Ok(b) => b,
                    Err(err) => {
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_launcher_error(err.into());
                        }
                        return;
                    }
                };

                let mut s = st.borrow_mut();
                let net = NetworkKind::from_ui_code(net_code);
                let notify = Some(s.spv_notify_tx.clone());

                match PurseSession::restore_from_passport_seed_with_options(
                    &s.registry,
                    name.as_str(),
                    net,
                    seed_input.as_str(),
                    bip39_pass.as_str(),
                    birthday,
                    pass1.as_bytes(),
                    false,
                    notify,
                ) {
                    Ok(mut session) => {
                        s.clear_staking_tasks();
                        s.replace_backend_async(ActiveBackend::None);
                        let start_err = activate_live_session(&mut session, &s.settings);
                        let wallet_name = session.entry().name.clone();
                        let storage_key = session.entry().storage_key();
                        s.remember_active_wallet(storage_key);
                        finish_live_wallet_open(
                            &ui_weak,
                            &mut s,
                            session,
                            start_err,
                            WalletOpenUiOptions {
                                err_toast: &format!(
                                    "Recovered Passport Prime wallet \"{wallet_name}\" — sync paused"
                                ),
                                ok_toast: &format!(
                                    "Recovered Passport Prime wallet \"{wallet_name}\" — discovering accounts"
                                ),
                                refresh_list: true,
                                auto_restore_vsp: false,
                            },
                        );
                    }
                    Err(err) => {
                        if let Some(w) = ui_weak.upgrade() {
                            w.set_launcher_error(err.into());
                        }
                    }
                }
            },
        );
    }

    // Create Watch-Only Wallet
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_create_watch_only(move |name, net_code, xpub| {
            let mut s = st.borrow_mut();
            let net = NetworkKind::from_ui_code(net_code);
            let notify = Some(s.spv_notify_tx.clone());

            match PurseSession::create_watch_only(
                &s.registry,
                name.as_str(),
                net,
                xpub.as_str(),
                false,
                notify,
            ) {
                Ok(mut session) => {
                    s.clear_staking_tasks();
                    s.replace_backend_async(ActiveBackend::None);
                    let start_err = activate_live_session(&mut session, &s.settings);
                    let wallet_name = session.entry().name.clone();
                    let storage_key = session.entry().storage_key();
                    s.remember_active_wallet(storage_key);
                    finish_live_wallet_open(
                        &ui_weak,
                        &mut s,
                        session,
                        start_err,
                        WalletOpenUiOptions {
                            err_toast: &format!(
                                "Created watch-only wallet \"{wallet_name}\" — sync paused"
                            ),
                            ok_toast: &format!("Created watch-only wallet \"{wallet_name}\""),
                            refresh_list: true,
                            auto_restore_vsp: false,
                        },
                    );
                }
                Err(err) => {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error(err.into());
                    }
                }
            }
        });
    }

    // Scan connected Keystone, Ledger, and Trezor USB hardware wallets off-thread
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_scan_hardware(move |silent| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if s.hw_op_in_flight {
                return;
            }
            s.hw_op_in_flight = true;
            w.set_hw_scanning(true);
            if !silent {
                w.set_launcher_error(SharedString::new());
            }
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            if let Err(err) = thread::Builder::new()
                .name("koban-hw-scan".to_string())
                .spawn(move || {
                    let devices = enumerate_devices();
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::HardwareScanFinished { devices, silent });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                s.hw_op_in_flight = false;
                w.set_hw_scanning(false);
                if !silent {
                    show_toast(&w, &format!("Failed to start USB scan worker: {err}"), true);
                }
            }
        });
    }

    // Pair selected Keystone 3 Pro / Ledger / Trezor USB hardware wallet (exports BIP-44 xpub off UI thread)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_pair_hardware_wallet(move |dev_idx, name, net_code| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if s.hw_op_in_flight {
                w.set_launcher_error(
                    "A hardware wallet USB operation is already in progress — please wait".into(),
                );
                return;
            }
            let account_index = u32::try_from(w.get_hw_pair_account().clamp(0, 4)).unwrap_or(0);
            let Some(info) = usize::try_from(dev_idx)
                .ok()
                .and_then(|i| s.hardware_devices.get(i))
                .cloned()
            else {
                w.set_launcher_error(
                    "Connect a Keystone 3 Pro, Ledger, or Trezor device and click Scan USB first"
                        .into(),
                );
                return;
            };
            let net = NetworkKind::from_ui_code(net_code);
            let name_str = name.to_string();
            s.hw_op_in_flight = true;
            w.set_launcher_error(SharedString::new());
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            let info_spawn = info.clone();
            show_toast(
                &w,
                &format!(
                    "Exporting {} account #{account_index} public key from {} over USB…",
                    net.display_name(),
                    info.model
                ),
                false,
            );
            if let Err(err) = thread::Builder::new()
                .name("koban-hw-pair".to_string())
                .spawn(move || {
                    let result = open_device(&info_spawn)
                        .and_then(|dev| dev.export_xpub(net.to_hw_network(), account_index, true));
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::HardwarePairXpubFinished {
                            info: info_spawn,
                            name: name_str,
                            network: net,
                            account_index,
                            result,
                        });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                s.hw_op_in_flight = false;
                w.set_launcher_error(format!("Failed to start USB pairing worker: {err}").into());
            }
        });
    }

    // Import Foundation Passport Prime `.dcracct` file from Airlock / disk
    {
        let ui_weak = ui.as_weak();
        ui.on_import_passport_account_file(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let picked = match pick_file_dialog("Select Passport Prime Account File (.dcracct)") {
                Ok(Some(path)) => path,
                Ok(None) => return,
                Err(err) => {
                    w.set_launcher_error(err.into());
                    return;
                }
            };
            let raw = match fs::metadata(&picked) {
                Ok(m) if m.len() > 512 * 1024 => {
                    w.set_launcher_error("Selected account file exceeds 512 KiB limit".into());
                    return;
                }
                Ok(_) => match fs::read_to_string(&picked) {
                    Ok(s) => s,
                    Err(err) => {
                        w.set_launcher_error(format!("Failed to read account file: {err}").into());
                        return;
                    }
                },
                Err(err) => {
                    w.set_launcher_error(format!("Failed to inspect account file: {err}").into());
                    return;
                }
            };
            apply_passport_pair_payload(&w, &raw);
        });
    }

    // Import Foundation Passport Prime pairing QR image (`.png` / `.jpg` / `.webp`)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_import_passport_account_qr_image(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let s = st.borrow();
            spawn_qr_image_import(
                &ui_weak,
                &w,
                &s,
                "Select Passport Prime Account QR Image",
                WebcamScanTarget::PassportPair,
            );
        });
    }

    // Scan Foundation Passport Prime pairing QR live via webcam
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_scan_passport_account_webcam(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            start_webcam_qr_scanner(&ui_weak, &w, &mut s, WebcamScanTarget::PassportPair);
        });
    }

    // Pair air-gapped Foundation Passport Prime watch-only wallet
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_pair_passport_wallet(move |name, net_code, account_input| {
            let mut s = st.borrow_mut();
            let net = NetworkKind::from_ui_code(net_code);
            let notify = Some(s.spv_notify_tx.clone());

            match PurseSession::create_passport_wallet(
                &s.registry,
                name.as_str(),
                net,
                account_input.as_str(),
                false,
                notify,
            ) {
                Ok(mut session) => {
                    s.clear_staking_tasks();
                    s.replace_backend_async(ActiveBackend::None);
                    let start_err = activate_live_session(&mut session, &s.settings);
                    let wallet_name = session.entry().name.clone();
                    let storage_key = session.entry().storage_key();
                    s.remember_active_wallet(storage_key);
                    finish_live_wallet_open(
                        &ui_weak,
                        &mut s,
                        session,
                        start_err,
                        WalletOpenUiOptions {
                            err_toast: &format!(
                                "Paired Passport Prime as \"{wallet_name}\" — sync paused"
                            ),
                            ok_toast: &format!(
                                "Paired Passport Prime as \"{wallet_name}\" — sync started"
                            ),
                            refresh_list: true,
                            auto_restore_vsp: false,
                        },
                    );
                }
                Err(err) => {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error(err.into());
                    }
                }
            }
        });
    }

    // Import Keystone 3 Pro pairing text file (`UR:DCR-ACCOUNTS/...` or `dpub`/`tpub`)
    {
        let ui_weak = ui.as_weak();
        ui.on_import_keystone_account_file(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let picked = match pick_file_dialog("Select Keystone 3 Pro Account File (.ur / .txt)") {
                Ok(Some(path)) => path,
                Ok(None) => return,
                Err(err) => {
                    w.set_launcher_error(err.into());
                    return;
                }
            };
            let raw = match fs::metadata(&picked) {
                Ok(m) if m.len() > 512 * 1024 => {
                    w.set_launcher_error("Selected account file exceeds 512 KiB limit".into());
                    return;
                }
                Ok(_) => match fs::read_to_string(&picked) {
                    Ok(s) => s,
                    Err(err) => {
                        w.set_launcher_error(format!("Failed to read account file: {err}").into());
                        return;
                    }
                },
                Err(err) => {
                    w.set_launcher_error(format!("Failed to inspect account file: {err}").into());
                    return;
                }
            };
            apply_keystone_pair_payload(&w, &raw);
        });
    }

    // Import Keystone 3 Pro pairing QR image (`.png` / `.jpg` / `.webp`)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_import_keystone_account_qr_image(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let s = st.borrow();
            spawn_qr_image_import(
                &ui_weak,
                &w,
                &s,
                "Select Keystone 3 Pro Account QR Image",
                WebcamScanTarget::KeystonePair,
            );
        });
    }

    // Scan Keystone 3 Pro pairing QR live via webcam
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_scan_keystone_account_webcam(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            start_webcam_qr_scanner(&ui_weak, &w, &mut s, WebcamScanTarget::KeystonePair);
        });
    }

    // Pair air-gapped Keystone 3 Pro watch-only wallet
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_pair_keystone_wallet(move |name, net_code, acct_code, account_input| {
            let mut s = st.borrow_mut();
            let net = NetworkKind::from_ui_code(net_code);
            let account_idx = u32::try_from(acct_code.clamp(0, 4)).unwrap_or(0);
            let notify = Some(s.spv_notify_tx.clone());

            match PurseSession::create_keystone_airgap_wallet(
                &s.registry,
                name.as_str(),
                net,
                account_input.as_str(),
                Some(account_idx),
                false,
                notify,
            ) {
                Ok(mut session) => {
                    s.clear_staking_tasks();
                    s.replace_backend_async(ActiveBackend::None);
                    let start_err = activate_live_session(&mut session, &s.settings);
                    let wallet_name = session.entry().name.clone();
                    let storage_key = session.entry().storage_key();
                    s.remember_active_wallet(storage_key);
                    finish_live_wallet_open(
                        &ui_weak,
                        &mut s,
                        session,
                        start_err,
                        WalletOpenUiOptions {
                            err_toast: &format!(
                                "Paired Keystone 3 Pro as \"{wallet_name}\" — sync paused"
                            ),
                            ok_toast: &format!(
                                "Paired Keystone 3 Pro as \"{wallet_name}\" — sync started"
                            ),
                            refresh_list: true,
                            auto_restore_vsp: false,
                        },
                    );
                }
                Err(err) => {
                    if let Some(w) = ui_weak.upgrade() {
                        w.set_launcher_error(err.into());
                    }
                }
            }
        });
    }

    // Copy active air-gapped BC-UR payload to clipboard
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_airgap_copy_ur(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let ur_text = match &s.passport_session {
                ActivePassportSession::KeystoneSendTx { job, .. } => {
                    Some(job.package().single_ur.clone())
                }
                ActivePassportSession::KeystoneSignMessage { job, .. } => {
                    Some(job.package().single_ur.clone())
                }
                ActivePassportSession::SendTx { ur_frames, .. }
                | ActivePassportSession::SignMessage { ur_frames, .. } => {
                    (!ur_frames.is_empty()).then(|| ur_frames.join("\n"))
                }
                ActivePassportSession::BalanceSync { package } => Some(package.ur_string.clone()),
                ActivePassportSession::None => None,
            };
            if let Some(text) = ur_text {
                match copy_to_clipboard(&w, &mut s, &text) {
                    Ok(()) => show_toast(&w, "Copied BC-UR signing request to clipboard", false),
                    Err(err) => show_toast(&w, &err, true),
                }
            }
        });
    }

    // Import signed QR image (`.png` / `.jpg` / `.webp`) in the air-gapped exchange modal
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_airgap_import_qr_image(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let s = st.borrow();
            spawn_qr_image_import(
                &ui_weak,
                &w,
                &s,
                "Select Signed Hardware Wallet QR Image",
                WebcamScanTarget::AirgapModal,
            );
        });
    }

    // Start live webcam QR scan for signed hardware wallet response
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_airgap_start_webcam_scan(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            start_webcam_qr_scanner(&ui_weak, &w, &mut s, WebcamScanTarget::AirgapModal);
        });
    }

    // Stop active webcam QR scan
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_webcam_stop_scan(move || {
            st.borrow_mut().stop_webcam_scanner();
            if let Some(w) = ui_weak.upgrade() {
                w.set_show_webcam_scanner(false);
            }
        });
    }

    // Hardware wallet PoS ticket purchase (`SStx`) via Keystone 3 Pro (air-gapped QR or USB)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_buy_hardware_ticket(move |voting_addr, reward_addr| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let reward_opt = (!reward_addr.trim().is_empty()).then_some(reward_addr.as_str());
            let s = &mut *s;
            match &s.backend {
                ActiveBackend::Live(live) if live.is_airgap_keystone_wallet() => {
                    if s.send_in_flight {
                        show_toast(&w, "A transaction broadcast is already in progress", true);
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    let prepared = match live
                        .prepare_keystone_ticket_purchase(voting_addr.as_str(), reward_opt)
                    {
                        Ok(job) => job,
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    let ur_frames = prepared.package().ur_frames.clone();
                    let first_frame = ur_frames.first().cloned().unwrap_or_default();
                    let total_frames = ur_frames.len();
                    let save_label = format!("Save {}", prepared.package().suggested_filename);
                    let summary = format!(
                        "Buy 1 SStx Ticket ({} DCR) · Voting: {}",
                        prepared.amount().format_precise(),
                        voting_addr.trim()
                    );
                    let seq = s.session_epoch;
                    s.passport_session = ActivePassportSession::KeystoneSendTx {
                        job: Box::new(prepared),
                        ur_frames,
                        qr_cursor: 0,
                        wallet_key,
                        seq,
                    };
                    open_passport_modal(
                        &w,
                        PassportModalContent {
                            kind: 0,
                            title: "Sign Ticket Purchase (SStx) on Keystone 3 Pro",
                            subtitle: "Verifies voting address, reward commitment, ticket price & stake change on-device",
                            summary: &summary,
                            save_label: &save_label,
                            first_frame: &first_frame,
                            total_frames,
                        },
                    );
                }
                ActiveBackend::Live(live)
                    if live.is_hardware_wallet() && !live.is_passport_wallet() =>
                {
                    if s.send_in_flight || s.hw_op_in_flight {
                        show_toast(
                            &w,
                            "A transaction or hardware operation is already in progress",
                            true,
                        );
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    let vendor = live.hardware_vendor().map(str::to_string);
                    let prepared = match live
                        .prepare_hardware_ticket_purchase(voting_addr.as_str(), reward_opt)
                    {
                        Ok(job) => job,
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    s.send_in_flight = true;
                    s.hw_op_in_flight = true;
                    s.inc_worker(&wallet_key);
                    let seq = s.session_epoch;
                    let events = Arc::clone(&s.politeia_events);
                    let ui_cb = ui_weak.clone();
                    let wk_spawn = wallet_key.clone();
                    show_toast(
                        &w,
                        "Confirm and sign the SStx ticket purchase on your hardware wallet…",
                        false,
                    );
                    if let Err(err) = thread::Builder::new()
                        .name("koban-hw-ticket".to_string())
                        .spawn(move || {
                            let result = connect_matching_hardware(vendor.as_deref())
                                .and_then(|dev| prepared.execute(dev.as_ref()));
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::SendFinished {
                                    wallet_key: wk_spawn,
                                    seq,
                                    is_hw: true,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.send_in_flight = false;
                        s.hw_op_in_flight = false;
                        s.dec_worker(&wallet_key);
                        show_toast(
                            &w,
                            &format!("Failed to start hardware ticket worker: {err}"),
                            true,
                        );
                    }
                }
                ActiveBackend::Live(live) if live.is_passport_wallet() => {
                    show_toast(
                        &w,
                        "Direct SStx ticket signing is currently supported on Keystone 3 Pro wallets",
                        true,
                    );
                }
                _ => {
                    show_toast(
                        &w,
                        "Open a paired hardware wallet to sign SStx ticket purchases on-device",
                        true,
                    );
                }
            }
        });
    }

    // Air-gapped Passport Prime passive companion balance sync (UR:DCR-BALANCE / balance.dcr)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_passport_balance_sync(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &s.backend {
                ActiveBackend::Live(live) if live.is_passport_wallet() => {
                    let snap = live.snapshot();
                    let rate = if snap.network.strict_privacy || snap.usd_cents_per_dcr <= 0 {
                        None
                    } else {
                        u64::try_from(snap.usd_cents_per_dcr).ok()
                    };
                    let total_fmt = snap.balances.total().format_precise();
                    live.build_passport_balance_export(rate)
                        .map(|pkg| (pkg, total_fmt))
                }
                _ => Err("Active wallet is not a Passport Prime wallet".to_string()),
            };
            match res {
                Ok((package, total_fmt)) => {
                    let ur = package.ur_string.clone();
                    let save_label = format!("Save {} to Airlock / File", package.suggested_filename);
                    s.passport_session = ActivePassportSession::BalanceSync { package };
                    open_passport_modal(
                        &w,
                        PassportModalContent {
                            kind: 2,
                            title: "Sync Balance to Passport Prime",
                            subtitle: "Display-only companion update — Passport never receives keys",
                            summary: &format!("Total Balance: {total_fmt} DCR"),
                            save_label: &save_label,
                            first_frame: &ur,
                            total_frames: 1,
                        },
                    );
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // Advance animated multi-part UR QR code in air-gapped exchange modal
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_passport_advance_qr(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let theme_code = w.global::<Theme>().get_theme_mode();
            let theme = ThemeMode::from_ui_code(theme_code);
            let next_frame = match &mut s.passport_session {
                ActivePassportSession::SendTx {
                    ur_frames,
                    qr_cursor,
                    ..
                }
                | ActivePassportSession::SignMessage {
                    ur_frames,
                    qr_cursor,
                    ..
                }
                | ActivePassportSession::KeystoneSendTx {
                    ur_frames,
                    qr_cursor,
                    ..
                }
                | ActivePassportSession::KeystoneSignMessage {
                    ur_frames,
                    qr_cursor,
                    ..
                } if ur_frames.len() > 1 => {
                    *qr_cursor = (*qr_cursor + 1) % ur_frames.len();
                    Some((*qr_cursor, ur_frames[*qr_cursor].clone()))
                }
                _ => None,
            };
            if let Some((cursor, payload)) = next_frame {
                w.set_passport_qr_frame(i32::try_from(cursor).unwrap_or(0));
                let cache_key = (payload.clone(), theme_code);
                let img = if let Some(cached) = s.airgap_qr_cache.get(&cache_key) {
                    cached.clone()
                } else {
                    if s.airgap_qr_cache.len() >= 128 {
                        s.airgap_qr_cache.clear();
                    }
                    let rendered = render_airgap_qr_image(&payload, theme);
                    s.airgap_qr_cache.insert(cache_key, rendered.clone());
                    rendered
                };
                w.set_passport_qr_image(img);
            }
        });
    }

    // Save unsigned `.dcrtx`, `.dcrmsg`, `.ur`, or `balance.dcr` file to Airlock / disk
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_passport_save_file(move || {
            let s = st.borrow();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let (title, suggested, bytes): (&str, String, Vec<u8>) = match &s.passport_session {
                ActivePassportSession::SendTx { job, .. } => (
                    "Save Unsigned Decred Transaction for Passport Prime",
                    job.package().suggested_filename.clone(),
                    job.package().cbor_bytes.clone(),
                ),
                ActivePassportSession::SignMessage { job, .. } => (
                    "Save Message Signing Request for Passport Prime",
                    job.package().suggested_filename.clone(),
                    job.package().cbor_bytes.clone(),
                ),
                ActivePassportSession::KeystoneSendTx { job, .. } => (
                    "Save Unsigned Decred Transaction UR for Keystone 3 Pro",
                    job.package().suggested_filename.clone(),
                    job.package().single_ur.as_bytes().to_vec(),
                ),
                ActivePassportSession::KeystoneSignMessage { job, .. } => (
                    "Save Message Signing Request UR for Keystone 3 Pro",
                    job.package().suggested_filename.clone(),
                    job.package().single_ur.as_bytes().to_vec(),
                ),
                ActivePassportSession::BalanceSync { package } => (
                    "Save Balance Update for Passport Prime (balance.dcr)",
                    package.suggested_filename.clone(),
                    package.text_payload.as_bytes().to_vec(),
                ),
                ActivePassportSession::None => return,
            };
            let fallback_root = s.registry.root_dir().join("passport-exchange");
            let initial_dir = detect_passport_airlock_dir()
                .unwrap_or_else(|| default_qr_export_dir(&fallback_root));
            drop(s);

            let chosen =
                match save_passport_file_dialog(title, &initial_dir, &fallback_root, &suggested) {
                    Ok(Some(path)) => path,
                    Ok(None) => return,
                    Err(err) => {
                        w.set_passport_modal_error(err.into());
                        return;
                    }
                };
            if let Some(parent) = chosen.parent()
                && !parent.as_os_str().is_empty()
                && let Err(err) = fs::create_dir_all(parent)
            {
                w.set_passport_modal_error(
                    format!("Failed to create output directory: {err}").into(),
                );
                return;
            }
            match write_private_file(&chosen, &bytes) {
                Ok(()) => {
                    w.set_passport_modal_error(SharedString::new());
                    show_toast(&w, &format!("Saved {}", chosen.display()), false);
                }
                Err(err) => {
                    w.set_passport_modal_error(format!("Failed to write file: {err}").into());
                }
            }
        });
    }

    // Import signed `*-signed.dcrtx`, `*-signed.dcrmsg`, or `.ur` file from Airlock / disk
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_passport_import_signed_file(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let title = match st.borrow().passport_session {
                ActivePassportSession::SendTx { .. } => {
                    "Select Passport Prime Signed Transaction (*-signed.dcrtx)"
                }
                ActivePassportSession::SignMessage { .. } => {
                    "Select Passport Prime Signed Message (*-signed.dcrmsg)"
                }
                ActivePassportSession::KeystoneSendTx { .. } => {
                    "Select Keystone 3 Pro Signed Transaction (.ur / .dcrtx)"
                }
                ActivePassportSession::KeystoneSignMessage { .. } => {
                    "Select Keystone 3 Pro Signed Message (.ur / .txt)"
                }
                _ => return,
            };
            let picked = match pick_file_dialog(title) {
                Ok(Some(path)) => path,
                Ok(None) => return,
                Err(err) => {
                    w.set_passport_modal_error(err.into());
                    return;
                }
            };
            let raw_bytes = match fs::metadata(&picked) {
                Ok(m) if m.len() > 512 * 1024 => {
                    w.set_passport_modal_error("Signed file exceeds 512 KiB limit".into());
                    return;
                }
                Ok(_) => match fs::read(&picked) {
                    Ok(b) => b,
                    Err(err) => {
                        w.set_passport_modal_error(
                            format!("Failed to read signed file: {err}").into(),
                        );
                        return;
                    }
                },
                Err(err) => {
                    w.set_passport_modal_error(
                        format!("Failed to inspect signed file: {err}").into(),
                    );
                    return;
                }
            };
            let mut s = st.borrow_mut();
            submit_passport_signed_bytes(&ui_weak, &w, &mut s, &raw_bytes);
        });
    }

    // Submit pasted UR:DCR-SIGNED-TX / hex / UR:DCR-SIGNATURE / Base64
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_passport_submit_signed(move |raw_text| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            submit_passport_signed_bytes(&ui_weak, &w, &mut s, raw_text.as_bytes());
        });
    }

    // Close / cancel air-gapped exchange modal
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_passport_close_modal(move || {
            let mut s = st.borrow_mut();
            s.passport_session = ActivePassportSession::None;
            s.airgap_qr_cache.clear();
            s.stop_webcam_scanner();
            if let Some(w) = ui_weak.upgrade() {
                w.set_show_webcam_scanner(false);
                w.set_passport_signed_input(SharedString::new());
                w.set_passport_modal_error(SharedString::new());
            }
        });
    }

    // Verify Receive Address on connected hardware wallet (or show air-gap verification hint)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_verify_receive_on_device(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if let ActiveBackend::Live(live) = &s.backend
                && live.is_passport_wallet()
            {
                match live.passport_receive_verification_hint() {
                    Ok(hint) => show_toast(&w, &hint, false),
                    Err(err) => show_toast(&w, &err, true),
                }
                return;
            }
            if let ActiveBackend::Live(live) = &s.backend
                && live.is_airgap_keystone_wallet()
            {
                match live.keystone_receive_verification_hint() {
                    Ok(hint) => show_toast(&w, &hint, false),
                    Err(err) => show_toast(&w, &err, true),
                }
                return;
            }
            if s.hw_op_in_flight {
                show_toast(
                    &w,
                    "A hardware wallet operation is already in progress",
                    false,
                );
                return;
            }
            let (wallet_key, vendor, job) = match &s.backend {
                ActiveBackend::Live(live) if live.is_hardware_wallet() => {
                    match live.prepare_verify_receive_on_device() {
                        Ok(job) => (
                            live.entry().storage_key(),
                            live.hardware_vendor().map(str::to_string),
                            job,
                        ),
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    }
                }
                _ => {
                    show_toast(
                        &w,
                        "Active wallet is not paired with a hardware device",
                        true,
                    );
                    return;
                }
            };
            s.hw_op_in_flight = true;
            s.inc_worker(&wallet_key);
            let seq = s.session_epoch;
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            let wk_spawn = wallet_key.clone();
            let is_keystone_usb = matches!(
                &s.backend,
                ActiveBackend::Live(live) if live.is_keystone_wallet()
            );
            show_toast(
                &w,
                if is_keystone_usb {
                    "Cross-checking Keystone 3 Pro xpub over USB…"
                } else {
                    "Check your hardware wallet screen to verify the receive address…"
                },
                false,
            );
            if let Err(err) = thread::Builder::new()
                .name("koban-hw-verify".to_string())
                .spawn(move || {
                    let result = connect_matching_hardware(vendor.as_deref())
                        .and_then(|dev| job.execute(dev.as_ref()));
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::HardwareVerifyFinished {
                            wallet_key: wk_spawn,
                            seq,
                            result,
                        });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                s.hw_op_in_flight = false;
                s.dec_worker(&wallet_key);
                show_toast(
                    &w,
                    &format!("Failed to start hardware verify worker: {err}"),
                    true,
                );
            }
        });
    }

    // Theme selector (0 = Obsidian & Gold, 1 = Washi & Ink, 2 = Decred Blue)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_theme_mode(move |code| {
            let theme = ThemeMode::from_ui_code(code);
            let mut s = st.borrow_mut();
            s.settings.theme = theme;
            match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.set_theme(theme),
                ActiveBackend::Live(live) => live.set_theme(theme),
                ActiveBackend::None => {}
            }
            if let Some(w) = ui_weak.upgrade() {
                s.save_settings_or_toast(&w);
                w.global::<Theme>().set_theme_mode(theme.ui_code());
                if let Some(ref mut snap) = s.last_snapshot {
                    snap.theme = theme;
                }
                let addr = w.get_receive_address().to_string();
                refresh_receive_qr_and_uri(&w, &addr, &mut s);
                let pct = s
                    .last_snapshot
                    .as_ref()
                    .map_or(0u8, |sn| sn.balances.privacy_percent());
                let gauge_key = (pct, theme);
                if s.last_gauge_key != Some(gauge_key) {
                    s.last_gauge_key = Some(gauge_key);
                    w.set_privacy_gauge_image(render_ring_gauge_image(pct, theme, 11.5));
                    w.set_mini_privacy_gauge_image(render_ring_gauge_image(pct, theme, 15.5));
                }
            } else {
                let _ = s.save_settings();
            }
        });
    }

    // Hide balances toggle
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_hide_balances(move || {
            let mut s = st.borrow_mut();
            match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.toggle_hide_balances(),
                ActiveBackend::Live(live) => live.toggle_hide_balances(),
                ActiveBackend::None => {}
            }
            let hidden = match &mut s.last_snapshot {
                Some(snap) => {
                    snap.hide_balances = !snap.hide_balances;
                    snap.hide_balances
                }
                None => s.snapshot().is_some_and(|sn| sn.hide_balances),
            };
            if let Some(w) = ui_weak.upgrade() {
                w.set_hide_balances(hidden);
                if let Some(preview) = s.pending_ticket_purchase.clone() {
                    apply_ticket_preview_to_ui(&w, &preview, hidden);
                }
            }
        });
    }

    // Lock / Unlock button
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_lock(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let msg = mock.toggle_lock();
                    s.pending_send = None;
                    s.pending_ticket_purchase = None;
                    w.set_show_send_confirm(false);
                    w.set_show_ticket_confirm(false);
                    if let Some(snap) = s.snapshot() {
                        sync_ui(&w, &snap, &mut s);
                    }
                    show_toast(&w, msg, false);
                }
                ActiveBackend::Live(live) => {
                    if live.is_locked() {
                        s.pending_unlock_action = None;
                        w.set_show_unlock_modal(true);
                    } else {
                        let msg = live.lock();
                        s.clear_staking_tasks();
                        s.pending_send = None;
                        s.pending_ticket_purchase = None;
                        s.pending_unlock_action = None;
                        w.set_show_send_confirm(false);
                        w.set_show_ticket_confirm(false);
                        if let Some(snap) = s.snapshot() {
                            sync_ui(&w, &snap, &mut s);
                        }
                        show_toast(&w, msg, false);
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }

    // Clear any deferred post-unlock action if the user dismisses the unlock modal
    {
        let st = Rc::clone(state);
        ui.on_unlock_modal_closed(move || {
            st.borrow_mut().pending_unlock_action = None;
        });
    }

    // Submit Passphrase Unlock Modal
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_submit_unlock(move |pass| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Live(live) => live.unlock(pass.as_str()),
                _ => return,
            };
            match res {
                Ok(msg) => {
                    let pending_action = s.pending_unlock_action.take();
                    w.set_show_unlock_modal(false);

                    // If the user triggered a locked toggle (e.g. Auto-Mix,
                    // Mix Pause, or Auto-Staking) that prompted this unlock,
                    // resume that exact action automatically.
                    let mut final_toast: Result<String, String> = Ok(msg.to_string());
                    let mut spawned_vsp_for_pending = false;
                    let active_key = s.active_live_wallet_key();
                    if let Some((pending_key, action)) = pending_action
                        && active_key.as_deref() == Some(pending_key.as_str())
                    {
                        match action {
                            PendingUnlockAction::AutoMix => {
                                if let ActiveBackend::Live(live) = &mut s.backend {
                                    match live.toggle_auto_mix() {
                                        Ok(action_msg) => {
                                            s.pending_ticket_purchase = None;
                                            w.set_show_ticket_confirm(false);
                                            final_toast = Ok(format!("{msg} · {action_msg}"));
                                        }
                                        Err(err) => final_toast = Err(err),
                                    }
                                }
                            }
                            PendingUnlockAction::MixPause => {
                                if let ActiveBackend::Live(live) = &mut s.backend {
                                    match live.toggle_mix_pause() {
                                        Ok(action_msg) => {
                                            s.pending_ticket_purchase = None;
                                            w.set_show_ticket_confirm(false);
                                            final_toast = Ok(format!("{msg} · {action_msg}"));
                                        }
                                        Err(err) => final_toast = Err(err),
                                    }
                                }
                            }
                            PendingUnlockAction::AutoStaking => {
                                let needs_bg_vsp = matches!(
                                    &s.backend,
                                    ActiveBackend::Live(live)
                                        if !live.is_auto_staking_enabled()
                                            && !live.entry().watch_only
                                            && !live.is_locked()
                                            && live.requires_vsp()
                                            && !live.has_active_vsp()
                                );
                                if needs_bg_vsp {
                                    spawned_vsp_for_pending = true;
                                    if let Some(snap) = s.snapshot() {
                                        sync_ui(&w, &snap, &mut s);
                                    }
                                    spawn_bg_vsp_sync(
                                        &ui_weak,
                                        &w,
                                        &mut s,
                                        VspSyncPurpose::EnableAutoStaking,
                                        VspSyncTarget::Directory,
                                    );
                                } else if let ActiveBackend::Live(live) = &mut s.backend {
                                    match live.toggle_auto_staking() {
                                        Ok(action_msg) => {
                                            final_toast = Ok(format!("{msg} · {action_msg}"));
                                        }
                                        Err(err) => final_toast = Err(err),
                                    }
                                }
                            }
                            PendingUnlockAction::PreviewSend {
                                recipient,
                                amount,
                                op_return,
                                op_return_mode,
                                source_account,
                                selected_utxos,
                            } => {
                                let preview_res = match &s.backend {
                                    ActiveBackend::Live(live) => live
                                        .preview_send_with_coin_control(
                                            &recipient,
                                            &amount,
                                            &op_return,
                                            op_return_mode,
                                            source_account,
                                            &selected_utxos,
                                        ),
                                    _ => Err(String::new()),
                                };
                                match preview_res {
                                    Ok(preview) => open_send_confirm_modal(&w, &mut s, preview),
                                    Err(err) if !err.is_empty() => final_toast = Err(err),
                                    Err(_) => {}
                                }
                            }
                        }
                    }

                    if let Some(snap) = s.snapshot() {
                        sync_ui(&w, &snap, &mut s);
                    }
                    // Restore saved/Auto-VSP off-thread (or sync unprocessed
                    // tickets if the VSP was already connected while locked),
                    // gating on Tor readiness so fail-closed Tor never races.
                    if !spawned_vsp_for_pending
                        && let ActiveBackend::Live(live) = &s.backend
                        && live.is_tor_ready()
                    {
                        let wallet_key = live.entry().storage_key();
                        if live.requires_vsp() && !live.has_active_vsp() {
                            s.vsp_auto_restore_tried = None;
                            spawn_bg_vsp_sync(
                                &ui_weak,
                                &w,
                                &mut s,
                                VspSyncPurpose::AutoRestore,
                                VspSyncTarget::Directory,
                            );
                        } else if let Some(ticket_sync) = live.prepare_vsp_ticket_sync() {
                            spawn_vsp_ticket_sync(&ui_weak, &w, &mut s, wallet_key, ticket_sync);
                        }
                    }
                    if !spawned_vsp_for_pending {
                        match final_toast {
                            Ok(text) => show_toast(&w, &text, false),
                            Err(err) => show_toast(&w, &err, true),
                        }
                    }
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // Select Source Account for Send DCR
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_select_send_account(move |acct_idx| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            w.set_send_source_account(acct_idx);
            if let Some(ref snap) = s.last_snapshot {
                sync_selected_send_account(&w, snap);
            }
            sync_utxos_model(&w, &mut s);
            refresh_send_amount_and_inline_fee(&w, &s);
        });
    }

    // Live recipient address & payment URI validation + contact autocomplete + inline fee
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_recipient_changed(move |raw| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let s = st.borrow();
            apply_send_recipient_validation(&w, &s, raw.as_str());
            update_matched_contacts(&w, &s, raw.as_str());
            refresh_send_amount_and_inline_fee(&w, &s);
        });
    }

    // Live Send DCR amount validation + fiat equivalent + inline pre-flight fee
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_send_amount_changed(move |_raw| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let s = st.borrow();
            refresh_send_amount_and_inline_fee(&w, &s);
        });
    }

    // Toggle DCR <-> Fiat input mode on Send DCR
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_send_fiat_mode(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let rate = s
                .last_snapshot
                .as_ref()
                .map_or(0, |sn| active_fiat_rate_minor(&s, sn));
            let currency = s.settings.fiat_currency;
            if !s.send_fiat_mode && (currency == FiatCurrency::Off || rate <= 0) {
                show_toast(&w, "Live fiat exchange rate is unavailable", true);
                return;
            }
            let cur_raw = w.get_send_amount_input().to_string();
            let trimmed = cur_raw.trim();
            let converted = if trimmed.is_empty() {
                String::new()
            } else if s.send_fiat_mode {
                currency
                    .parse_input_to_atoms(trimmed, rate)
                    .map(|a| a.format_input())
                    .unwrap_or_default()
            } else {
                Atoms::parse_dcr(trimmed)
                    .map(|a| currency.format_plain_value(a, rate))
                    .unwrap_or_default()
            };
            s.send_fiat_mode = !s.send_fiat_mode;
            w.set_send_fiat_mode(s.send_fiat_mode);
            if !trimmed.is_empty() {
                w.set_send_amount_input(converted.into());
            }
            refresh_send_amount_and_inline_fee(&w, &s);
        });
    }

    // Quick 25% / 50% fill buttons on Send DCR
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_fill_pct_send(move |pct| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let s = st.borrow();
            let pct_clamped = i64::from(pct.clamp(1, 99));
            let spendable = active_send_account_spendable(&w, &s);
            if spendable.0 <= 0 {
                show_toast(&w, "No spendable balance in selected account", true);
                return;
            }
            let target = Atoms((i128::from(spendable.0) * i128::from(pct_clamped) / 100) as i64);
            let rate = s
                .last_snapshot
                .as_ref()
                .map_or(0, |sn| active_fiat_rate_minor(&s, sn));
            let formatted =
                if s.send_fiat_mode && rate > 0 && s.settings.fiat_currency != FiatCurrency::Off {
                    s.settings.fiat_currency.format_plain_value(target, rate)
                } else {
                    target.format_input()
                };
            w.set_send_amount_input(formatted.into());
            refresh_send_amount_and_inline_fee(&w, &s);
        });
    }

    // Live OP_RETURN byte-length & validation counter
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_op_return_changed(move |raw, mode_code| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mode = OpReturnInputMode::from_ui_code(mode_code);
            let (status, is_err) = format_op_return_input_status(raw.as_str(), mode);
            w.set_send_op_return_status(status.into());
            w.set_send_op_return_is_error(is_err);
            let s = st.borrow();
            refresh_send_amount_and_inline_fee(&w, &s);
        });
    }

    // Fill Exact Fee-Subtracted Max Sendable DCR for Active Source Account
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_fill_max_send(move |addr, op_ret| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let src = {
                let idx = w.get_send_source_account();
                (idx >= 0).then_some(idx as u32)
            };
            let op_mode = OpReturnInputMode::from_ui_code(w.get_send_op_return_mode());
            let res = match &s.backend {
                ActiveBackend::Demo(mock) => {
                    mock.max_sendable_amount_with_mode(src, addr.as_str(), op_ret.as_str(), op_mode)
                }
                ActiveBackend::Live(live) => {
                    live.max_sendable_amount_with_mode(src, addr.as_str(), op_ret.as_str(), op_mode)
                }
                ActiveBackend::None => return,
            };
            match res {
                Ok((max_atoms, fee_atoms, acct_name)) => {
                    if s.send_fiat_mode {
                        s.send_fiat_mode = false;
                        w.set_send_fiat_mode(false);
                    }
                    w.set_send_amount_input(max_atoms.format_input().into());
                    refresh_send_amount_and_inline_fee(&w, &s);
                    show_toast(
                        &w,
                        &format!(
                            "Max from {acct_name}: {} DCR (after {} DCR network fee)",
                            max_atoms.format_precise(),
                            fee_atoms.format_precise()
                        ),
                        false,
                    );
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // Preview Send -> Opens Confirm Send Modal with estimated fee & Coin Control
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_preview_send(move |addr, amt, op_ret| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let amt_dcr = match resolve_send_amount_str_for_backend(&s, amt.as_str()) {
                Ok(v) => v,
                Err(err) => {
                    show_toast(&w, &err, true);
                    return;
                }
            };
            let src = {
                let idx = w.get_send_source_account();
                (idx >= 0).then_some(idx as u32)
            };
            let op_mode = OpReturnInputMode::from_ui_code(w.get_send_op_return_mode());
            let selected: Vec<String> = s.selected_utxos.iter().cloned().collect();
            let preview_res = match &s.backend {
                ActiveBackend::Demo(mock) => {
                    if !selected.is_empty()
                        && let Err(err) = mock.estimate_inline_send_fee(
                            addr.as_str(),
                            &amt_dcr,
                            op_ret.as_str(),
                            op_mode,
                            src,
                            &selected,
                        )
                    {
                        Err(err)
                    } else {
                        mock.preview_send_from_account_with_mode(
                            addr.as_str(),
                            &amt_dcr,
                            op_ret.as_str(),
                            op_mode,
                            src,
                        )
                    }
                }
                ActiveBackend::Live(live) => live.preview_send_with_coin_control(
                    addr.as_str(),
                    &amt_dcr,
                    op_ret.as_str(),
                    op_mode,
                    src,
                    &selected,
                ),
                ActiveBackend::None => return,
            };
            match preview_res {
                Ok(p) => open_send_confirm_modal(&w, &mut s, p),
                Err(err) => {
                    if err.contains("Unlock wallet")
                        && let Some(wk) = s.active_live_wallet_key()
                    {
                        s.pending_unlock_action = Some((
                            wk,
                            PendingUnlockAction::PreviewSend {
                                recipient: addr.to_string(),
                                amount: amt_dcr,
                                op_return: op_ret.to_string(),
                                op_return_mode: op_mode,
                                source_account: src,
                                selected_utxos: selected,
                            },
                        ));
                        w.set_show_unlock_modal(true);
                    }
                    show_toast(&w, &err, true);
                }
            }
        });
    }

    // Cancel Send / Ticket Confirmation Modals -> clear pending Rust state
    {
        let st = Rc::clone(state);
        ui.on_cancel_send_confirm(move || {
            st.borrow_mut().pending_send = None;
        });
    }
    {
        let st = Rc::clone(state);
        ui.on_cancel_ticket_confirm(move || {
            st.borrow_mut().pending_ticket_purchase = None;
        });
    }

    // Confirm & Broadcast Send (off-thread for live software & hardware wallets)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_confirm_send(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let Some((preview, amt_str)) = s.pending_send.take() else {
                return;
            };
            let op_hex = preview.op_return_hex.as_deref().unwrap_or("");
            let src_acct = Some(preview.source_account);
            let s = &mut *s;
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res =
                        mock.send_dcr_from_account(&preview.recipient, &amt_str, op_hex, src_acct);
                    if res.is_ok()
                        && let Some(snap) = s.snapshot()
                    {
                        sync_ui(&w, &snap, s);
                    }
                    match res {
                        Ok(msg) => {
                            s.selected_utxos.clear();
                            sync_utxos_model(&w, s);
                            clear_send_composer_inputs(&w);
                            show_toast(&w, &msg, false);
                        }
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Live(live) if live.is_passport_wallet() => {
                    if s.send_in_flight {
                        show_toast(&w, "A transaction broadcast is already in progress", true);
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    let prepared = match live.prepare_passport_send_from_account(
                        &preview.recipient,
                        &amt_str,
                        op_hex,
                        src_acct,
                        Some(preview.estimated_fee),
                    ) {
                        Ok(job) => job,
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    let ur_frames = prepared.package().ur_frames.clone();
                    let first_frame = ur_frames.first().cloned().unwrap_or_default();
                    let total_frames = ur_frames.len();
                    let save_label = format!(
                        "Save {} to Airlock / File",
                        prepared.package().suggested_filename
                    );
                    let summary = format!(
                        "Send {} DCR to {} (fee {} DCR, from {})",
                        prepared.amount().format_precise(),
                        preview.recipient,
                        preview.estimated_fee.format_precise(),
                        prepared.account_name()
                    );
                    let seq = s.session_epoch;
                    s.passport_session = ActivePassportSession::SendTx {
                        job: Box::new(prepared),
                        ur_frames,
                        qr_cursor: 0,
                        wallet_key,
                        seq,
                    };
                    open_passport_modal(
                        &w,
                        PassportModalContent {
                            kind: 0,
                            title: "Sign Transaction on Passport Prime",
                            subtitle: "Air-gapped dcr-rs v3 package — verifies inputs, outputs & fee on-device",
                            summary: &summary,
                            save_label: &save_label,
                            first_frame: &first_frame,
                            total_frames,
                        },
                    );
                }
                ActiveBackend::Live(live) if live.is_airgap_keystone_wallet() => {
                    if s.send_in_flight {
                        show_toast(&w, "A transaction broadcast is already in progress", true);
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    let prepared = match live.prepare_keystone_send_from_account(
                        &preview.recipient,
                        &amt_str,
                        op_hex,
                        src_acct,
                        Some(preview.estimated_fee),
                    ) {
                        Ok(job) => job,
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    let ur_frames = prepared.package().ur_frames.clone();
                    let first_frame = ur_frames.first().cloned().unwrap_or_default();
                    let total_frames = ur_frames.len();
                    let save_label = format!("Save {}", prepared.package().suggested_filename);
                    let summary = format!(
                        "Send {} DCR to {} (fee {} DCR, from {})",
                        prepared.amount().format_precise(),
                        preview.recipient,
                        preview.estimated_fee.format_precise(),
                        prepared.account_name()
                    );
                    let seq = s.session_epoch;
                    s.passport_session = ActivePassportSession::KeystoneSendTx {
                        job: Box::new(prepared),
                        ur_frames,
                        qr_cursor: 0,
                        wallet_key,
                        seq,
                    };
                    open_passport_modal(
                        &w,
                        PassportModalContent {
                            kind: 0,
                            title: "Sign Transaction on Keystone 3 Pro",
                            subtitle: "Air-gapped UR:DCR-SIGN-REQUEST — verifies inputs, outputs, network & fee on-device",
                            summary: &summary,
                            save_label: &save_label,
                            first_frame: &first_frame,
                            total_frames,
                        },
                    );
                }
                ActiveBackend::Live(live) if live.is_hardware_wallet() => {
                    if s.send_in_flight || s.hw_op_in_flight {
                        show_toast(
                            &w,
                            "A transaction or hardware operation is already in progress",
                            true,
                        );
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    let vendor = live.hardware_vendor().map(str::to_string);
                    let prepared = match live.prepare_hardware_send_from_account(
                        &preview.recipient,
                        &amt_str,
                        op_hex,
                        src_acct,
                        Some(preview.estimated_fee),
                    ) {
                        Ok(job) => job,
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    s.send_in_flight = true;
                    s.hw_op_in_flight = true;
                    s.inc_worker(&wallet_key);
                    let seq = s.session_epoch;
                    let events = Arc::clone(&s.politeia_events);
                    let ui_cb = ui_weak.clone();
                    let wk_spawn = wallet_key.clone();
                    show_toast(
                        &w,
                        "Confirm and sign transaction on your hardware wallet…",
                        false,
                    );
                    if let Err(err) = thread::Builder::new()
                        .name("koban-hw-send".to_string())
                        .spawn(move || {
                            let result = connect_matching_hardware(vendor.as_deref())
                                .and_then(|dev| prepared.execute(dev.as_ref()));
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::SendFinished {
                                    wallet_key: wk_spawn,
                                    seq,
                                    is_hw: true,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.send_in_flight = false;
                        s.hw_op_in_flight = false;
                        s.dec_worker(&wallet_key);
                        show_toast(
                            &w,
                            &format!("Failed to start hardware send worker: {err}"),
                            true,
                        );
                    }
                }
                ActiveBackend::Live(live) => {
                    if s.send_in_flight {
                        show_toast(&w, "A transaction broadcast is already in progress", true);
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    let selected: Vec<String> = s.selected_utxos.iter().cloned().collect();
                    let prepared = match live.prepare_send_dcr_with_coin_control(
                        &preview.recipient,
                        &amt_str,
                        op_hex,
                        src_acct,
                        Some(preview.estimated_fee),
                        &selected,
                    ) {
                        Ok(job) => job,
                        Err(err) => {
                            if err.contains("Unlock wallet") {
                                s.pending_unlock_action = Some((
                                    wallet_key,
                                    PendingUnlockAction::PreviewSend {
                                        recipient: preview.recipient,
                                        amount: amt_str,
                                        op_return: preview.op_return_hex.unwrap_or_default(),
                                        op_return_mode: OpReturnInputMode::Hex,
                                        source_account: src_acct,
                                        selected_utxos: selected,
                                    },
                                ));
                                w.set_show_unlock_modal(true);
                            }
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    s.send_in_flight = true;
                    s.inc_worker(&wallet_key);
                    let seq = s.session_epoch;
                    let events = Arc::clone(&s.politeia_events);
                    let ui_cb = ui_weak.clone();
                    let wk_spawn = wallet_key.clone();
                    show_toast(&w, "Signing and broadcasting transaction…", false);
                    if let Err(err) = thread::Builder::new()
                        .name("koban-send-tx".to_string())
                        .spawn(move || {
                            let result = prepared.execute();
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::SendFinished {
                                    wallet_key: wk_spawn,
                                    seq,
                                    is_hw: false,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.send_in_flight = false;
                        s.dec_worker(&wallet_key);
                        show_toast(&w, &format!("Failed to start send worker: {err}"), true);
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }

    // Live History Search (80ms debounced), Filter, Scroll Paging & Stable Selection
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_search_changed(move |query| {
            let mut s = st.borrow_mut();
            let next_q = query.to_string();
            s.pending_search_query.clone_from(&next_q);
            if next_q.trim().is_empty() {
                s.search_debounce_timer.stop();
                s.tx_search_query.clear();
                s.tx_display_limit = TX_PAGE_SIZE;
                if let Some(w) = ui_weak.upgrade()
                    && let Some(snap) = s.last_snapshot.take().or_else(|| s.snapshot())
                {
                    sync_transactions_model(&w, &snap, &mut s);
                    s.last_snapshot = Some(snap);
                }
                return;
            }
            let ui_deb = ui_weak.clone();
            let st_deb = Rc::clone(&st);
            s.search_debounce_timer.start(
                slint::TimerMode::SingleShot,
                Duration::from_millis(80),
                move || {
                    let mut s = st_deb.borrow_mut();
                    let pending = s.pending_search_query.clone();
                    s.tx_search_query = pending;
                    s.tx_display_limit = TX_PAGE_SIZE;
                    if let Some(w) = ui_deb.upgrade()
                        && let Some(snap) = s.last_snapshot.take().or_else(|| s.snapshot())
                    {
                        sync_transactions_model(&w, &snap, &mut s);
                        s.last_snapshot = Some(snap);
                    }
                },
            );
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_tx_filter_changed(move |filter_code| {
            let mut s = st.borrow_mut();
            s.tx_active_filter = filter_code;
            s.tx_display_limit = TX_PAGE_SIZE;
            if let Some(w) = ui_weak.upgrade()
                && let Some(snap) = s.last_snapshot.take().or_else(|| s.snapshot())
            {
                sync_transactions_model(&w, &snap, &mut s);
                s.last_snapshot = Some(snap);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_show_vsp_fees(move || {
            let mut s = st.borrow_mut();
            s.tx_show_vsp_fees = !s.tx_show_vsp_fees;
            s.tx_display_limit = TX_PAGE_SIZE;
            if let Some(w) = ui_weak.upgrade() {
                w.set_tx_show_vsp_fees(s.tx_show_vsp_fees);
                if let Some(snap) = s.last_snapshot.take().or_else(|| s.snapshot()) {
                    sync_transactions_model(&w, &snap, &mut s);
                    s.last_snapshot = Some(snap);
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_load_more_txs(move || {
            let mut s = st.borrow_mut();
            s.tx_display_limit = s.tx_display_limit.saturating_add(TX_PAGE_SIZE);
            s.tx_full_history_loaded = true;
            if let Some(w) = ui_weak.upgrade()
                && let Some(snap) = s.last_snapshot.take().or_else(|| s.snapshot())
            {
                sync_transactions_model(&w, &snap, &mut s);
                s.last_snapshot = Some(snap);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_tx_selected(move |txid| {
            let mut s = st.borrow_mut();
            s.selected_txid = txid.to_string();
            if let Some(w) = ui_weak.upgrade() {
                let note = match &s.backend {
                    ActiveBackend::Demo(mock) => mock.tx_note(txid.as_str()).unwrap_or_default(),
                    ActiveBackend::Live(live) => live.tx_note(txid.as_str()).unwrap_or_default(),
                    ActiveBackend::None => String::new(),
                };
                w.set_tx_note_draft(note.into());
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_ticket_filter_changed(move |filter_code| {
            let mut s = st.borrow_mut();
            s.ticket_active_filter = filter_code;
            if let Some(w) = ui_weak.upgrade()
                && let Some(snap) = s.last_snapshot.take().or_else(|| s.snapshot())
            {
                sync_tickets_model(&w, &snap, &mut s);
                s.last_snapshot = Some(snap);
            }
        });
    }

    // Abandon Unconfirmed Transaction
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_abandon_tx(move |txid| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.abandon_transaction(txid.as_str()),
                ActiveBackend::Live(live) => live.abandon_transaction(txid.as_str()),
                ActiveBackend::None => return,
            };
            if res.is_ok() {
                s.selected_txid.clear();
                w.set_selected_txid(SharedString::new());
                w.set_selected_tx_index(-1);
                if let Some(snap) = s.snapshot() {
                    sync_ui(&w, &snap, &mut s);
                }
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // Receive address rotation & real OS clipboard copy (honors Receive account selector)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_new_receive_address(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let acct = s.receive_account_override;
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.next_receive_address_for_account(acct),
                ActiveBackend::Live(live) => live.next_receive_address_for_account(acct),
                ActiveBackend::None => return,
            };
            match res {
                Ok((addr, label, resolved_idx)) => {
                    let (pre, mid, suf) = split_address_for_display(&addr);
                    w.set_receive_address(addr.as_str().into());
                    w.set_receive_address_prefix(pre.into());
                    w.set_receive_address_middle(mid.into());
                    w.set_receive_address_suffix(suf.into());
                    w.set_receive_account_label(label.into());
                    w.set_receive_target_account(resolved_idx as i32);
                    refresh_receive_qr_and_uri(&w, &addr, &mut s);
                    if let Some(snap) = s.snapshot() {
                        sync_ui(&w, &snap, &mut s);
                    }
                    show_toast(&w, &format!("Derived fresh address {addr}"), false);
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_copy_address(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let (addr, _, _) = backend_active_receive_address(&s);
            if addr.is_empty() {
                return;
            }
            match copy_to_clipboard(&w, &mut s, &addr) {
                Ok(()) => show_toast(&w, "Receive address copied to clipboard", false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_copy_text(move |text, toast_label| {
            if let Some(w) = ui_weak.upgrade() {
                let mut s = st.borrow_mut();
                match copy_to_clipboard(&w, &mut s, text.as_str()) {
                    Ok(()) => show_toast(&w, toast_label.as_str(), false),
                    Err(err) => show_toast(&w, &err, true),
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_in_explorer(move |txid| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let (strict_privacy, explorer, network_name) = {
                let s = st.borrow();
                match &s.backend {
                    ActiveBackend::Live(live) => {
                        let (sp, exp, net) = live.explorer_config();
                        (sp, exp, net.to_string())
                    }
                    ActiveBackend::Demo(mock) => {
                        let n = &mock.snapshot().network;
                        (n.strict_privacy, n.block_explorer, n.network_name.clone())
                    }
                    ActiveBackend::None => return,
                }
            };
            if strict_privacy {
                show_toast(
                    &w,
                    "External explorer links are disabled in Strict Privacy Mode",
                    true,
                );
                return;
            }
            match explorer.tx_url(&network_name, txid.as_str()) {
                Some(url) => match webbrowser::open(&url) {
                    Ok(()) => show_toast(
                        &w,
                        &format!("Opened transaction on {}", explorer.label()),
                        false,
                    ),
                    Err(err) => show_toast(&w, &format!("Could not open browser: {err}"), true),
                },
                None => show_toast(
                    &w,
                    "No public block explorer available for local Simnet",
                    true,
                ),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_open_homepage(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match webbrowser::open("https://koban.dcr.pw/") {
                Ok(()) => show_toast(&w, "Opened koban.dcr.pw in browser", false),
                Err(err) => show_toast(&w, &format!("Could not open browser: {err}"), true),
            }
        });
    }

    // Real Decrediton-compatible CSV Export (off-thread)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_export_csv(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            match &s.backend {
                ActiveBackend::Live(live) => {
                    let wallet_key = live.entry().storage_key();
                    let job = live.prepare_export_history_csv();
                    s.inc_worker(&wallet_key);
                    let wk_spawn = wallet_key.clone();
                    if let Err(err) = thread::Builder::new()
                        .name("koban-export-csv".to_string())
                        .spawn(move || {
                            let result = job.execute();
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::ExportFinished {
                                    wallet_key: Some(wk_spawn),
                                    label: "CSV",
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.dec_worker(&wallet_key);
                        show_toast(
                            &w,
                            &format!("Failed to start CSV export worker: {err}"),
                            true,
                        );
                    }
                }
                ActiveBackend::Demo(mock) => {
                    let dir = s.registry.root_dir().join("exports");
                    let txs = mock.snapshot().transactions.clone();
                    let notes = mock.all_tx_notes();
                    if let Err(err) = thread::Builder::new()
                        .name("koban-export-csv".to_string())
                        .spawn(move || {
                            let ts = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let path = dir.join(format!("koban-demo-history-{ts}.csv"));
                            let csv = format_transactions_csv_with_notes(&txs, &notes);
                            let result = write_private_file(&path, csv.as_bytes()).map(|()| path);
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::ExportFinished {
                                    wallet_key: None,
                                    label: "CSV",
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        show_toast(
                            &w,
                            &format!("Failed to start CSV export worker: {err}"),
                            true,
                        );
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }

    // Staking callbacks (off-thread VSP discovery/sync, manual purchases, fee retries, cancellation)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_auto_staking(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let needs_bg_vsp = matches!(
                &s.backend,
                ActiveBackend::Live(live)
                    if !live.is_auto_staking_enabled()
                        && !live.entry().watch_only
                        && !live.is_locked()
                        && live.requires_vsp()
                        && !live.has_active_vsp()
            );
            if needs_bg_vsp {
                if let Some(snap) = s.snapshot() {
                    sync_ui(&w, &snap, &mut s);
                }
                spawn_bg_vsp_sync(
                    &ui_weak,
                    &w,
                    &mut s,
                    VspSyncPurpose::EnableAutoStaking,
                    VspSyncTarget::Directory,
                );
                return;
            }
            let active_key = s.active_live_wallet_key();
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.toggle_auto_staking().to_string()),
                ActiveBackend::Live(live) => live.toggle_auto_staking(),
                ActiveBackend::None => return,
            };
            if res.is_ok()
                && let Some(snap) = s.snapshot()
            {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => {
                    if err.contains("Unlock wallet") {
                        if let Some(wk) = active_key {
                            s.pending_unlock_action = Some((wk, PendingUnlockAction::AutoStaking));
                        }
                        w.set_show_unlock_modal(true);
                    }
                    show_toast(&w, &err, true);
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_apply_liquid_reserve(move |val| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.set_liquid_reserve(val.as_str()),
                ActiveBackend::Live(live) => live.set_liquid_reserve(val.as_str()),
                ActiveBackend::None => return,
            };
            if res.is_ok() {
                s.last_liquid_reserve_synced = None;
                if let Some(snap) = s.snapshot() {
                    sync_ui(&w, &snap, &mut s);
                }
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_step_buy_ticket_count(move |delta| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let max_cap = if w.get_auto_mix_enabled() {
                MAX_MIXED_MANUAL_TICKET_COUNT
            } else {
                MAX_MANUAL_TICKET_COUNT
            };
            let next = step_ticket_count_str(w.get_buy_ticket_count().as_str(), delta, max_cap);
            w.set_buy_ticket_count(next.to_string().into());
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_preview_buy_tickets(move |raw_count| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let count = if raw_count.trim().is_empty() {
                1
            } else {
                match parse_ticket_count(raw_count.as_str()) {
                    Ok(c) => c,
                    Err(err) => {
                        show_toast(&w, &err, true);
                        return;
                    }
                }
            };
            let preview_res = match &s.backend {
                ActiveBackend::Demo(mock) => mock.preview_buy_tickets(count),
                ActiveBackend::Live(live) => live.preview_buy_tickets(count),
                ActiveBackend::None => return,
            };
            match preview_res {
                Ok(preview) => {
                    let count_str = preview.count.to_string();
                    w.set_buy_ticket_count(count_str.clone().into());
                    w.set_confirm_ticket_count_input(count_str.into());
                    apply_ticket_preview_to_ui(&w, &preview, w.get_hide_balances());
                    s.pending_ticket_purchase = Some(preview);
                    w.set_show_ticket_confirm(true);
                }
                Err(err) => {
                    if err.contains("Unlock wallet") {
                        w.set_show_unlock_modal(true);
                    }
                    show_toast(&w, &err, true);
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_update_ticket_confirm_count(move |raw| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            refresh_ticket_confirm_modal(&w, &mut s, raw.as_str());
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_step_ticket_confirm_count(move |delta| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let max_cap = if w.get_confirm_ticket_mixing() {
                MAX_MIXED_MANUAL_TICKET_COUNT
            } else {
                MAX_MANUAL_TICKET_COUNT
            };
            let next =
                step_ticket_count_str(w.get_confirm_ticket_count_input().as_str(), delta, max_cap);
            let next_str = next.to_string();
            w.set_confirm_ticket_count_input(next_str.clone().into());
            refresh_ticket_confirm_modal(&w, &mut s, &next_str);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_max_ticket_confirm(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let max_cap = if w.get_confirm_ticket_mixing() {
                MAX_MIXED_MANUAL_TICKET_COUNT
            } else {
                MAX_MANUAL_TICKET_COUNT
            };
            let max = u32::try_from(w.get_confirm_ticket_max().max(1))
                .unwrap_or(1)
                .clamp(1, max_cap);
            let max_str = max.to_string();
            w.set_confirm_ticket_count_input(max_str.clone().into());
            refresh_ticket_confirm_modal(&w, &mut s, &max_str);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_confirm_buy_tickets(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let Some(preview) = s.pending_ticket_purchase.take() else {
                return;
            };
            if let Some(err) = preview.validation_error {
                show_toast(&w, &err, true);
                return;
            }
            let op_busy = s.staking_op_wallet.is_some();
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res = mock.buy_tickets_now(preview.count);
                    if res.is_ok()
                        && let Some(snap) = s.snapshot()
                    {
                        sync_ui(&w, &snap, &mut s);
                    }
                    match res {
                        Ok(msg) => {
                            w.set_buy_ticket_count("1".into());
                            w.set_confirm_ticket_count_input("1".into());
                            show_toast(&w, &msg, false);
                        }
                        Err(err) => {
                            if err.contains("Unlock wallet") {
                                w.set_show_unlock_modal(true);
                            }
                            show_toast(&w, &err, true);
                        }
                    }
                }
                ActiveBackend::Live(live) => {
                    if op_busy {
                        show_toast(&w, "A staking operation is already in progress", true);
                        return;
                    }
                    if let Err(err) = live.check_ticket_preview_binding(&preview) {
                        show_toast(&w, &err, true);
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    match live.prepare_buy_tickets(preview.count) {
                        Ok((prepared, cancel)) => {
                            let initial_status = if preview.mixing_enabled {
                                format!(
                                    "Preparing mixed purchase of {} ticket(s) (waiting for StakeShuffle++ epoch)...",
                                    preview.count
                                )
                            } else {
                                format!("Purchasing {} staking ticket(s)...", preview.count)
                            };
                            s.staking_op_seq = s.staking_op_seq.wrapping_add(1);
                            let seq = s.staking_op_seq;
                            s.staking_op_wallet = Some(wallet_key.clone());
                            s.staking_cancel = Some(cancel);
                            s.staking_status_text = initial_status.clone();
                            s.inc_worker(&wallet_key);
                            sync_staking_status(&w, &s);
                            show_toast(&w, &initial_status, false);

                            let events = Arc::clone(&s.politeia_events);
                            let ui_cb = ui_weak.clone();
                            let wk_spawn = wallet_key.clone();
                            if let Err(err) = thread::Builder::new()
                                .name("koban-buy-tickets".to_string())
                                .spawn(move || {
                                    let events_stage = Arc::clone(&events);
                                    let ui_stage = ui_cb.clone();
                                    let wk_stage = wk_spawn.clone();
                                    let result = prepared.execute(move |stage| {
                                        if let Ok(mut g) = events_stage.lock() {
                                            g.push(PoliteiaBgEvent::StakingStatus {
                                                wallet_key: wk_stage.clone(),
                                                seq,
                                                status: stage.to_string(),
                                            });
                                        }
                                        let ui_wake = ui_stage.clone();
                                        let _ = slint::invoke_from_event_loop(move || {
                                            if let Some(win) = ui_wake.upgrade() {
                                                win.invoke_drain_politeia_events();
                                            }
                                        });
                                    });
                                    if let Ok(mut g) = events.lock() {
                                        g.push(PoliteiaBgEvent::TicketPurchaseFinished {
                                            wallet_key: wk_spawn,
                                            seq,
                                            result,
                                        });
                                    }
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(win) = ui_cb.upgrade() {
                                            win.invoke_drain_politeia_events();
                                        }
                                    });
                                })
                            {
                                s.staking_op_wallet = None;
                                s.staking_cancel = None;
                                s.staking_status_text.clear();
                                s.dec_worker(&wallet_key);
                                sync_staking_status(&w, &s);
                                show_toast(
                                    &w,
                                    &format!("Failed to start ticket purchase worker: {err}"),
                                    true,
                                );
                            }
                        }
                        Err(err) => {
                            if err.contains("Unlock wallet") {
                                w.set_show_unlock_modal(true);
                            }
                            show_toast(&w, &err, true);
                        }
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_cancel_staking_action(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if let Some(cancel) = s.staking_cancel.take() {
                cancel.cancel();
                s.staking_status_text = "Canceling staking operation...".to_string();
                sync_staking_status(&w, &s);
                show_toast(&w, "Canceling staking operation...", false);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_retry_ticket_fee(move |full_hash| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let op_busy = s.staking_op_wallet.is_some();
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res = mock.retry_ticket_fee(full_hash.as_str());
                    if res.is_ok()
                        && let Some(snap) = s.snapshot()
                    {
                        sync_ui(&w, &snap, &mut s);
                    }
                    match res {
                        Ok(msg) => show_toast(&w, &msg, false),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Live(live) => {
                    if op_busy {
                        show_toast(&w, "A staking operation is already in progress", true);
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    match live.prepare_retry_ticket_fee(full_hash.as_str()) {
                        Ok((prepared, cancel)) => {
                            let initial_status =
                                "Registering ticket & submitting VSP fee...".to_string();
                            s.staking_op_seq = s.staking_op_seq.wrapping_add(1);
                            let seq = s.staking_op_seq;
                            s.staking_op_wallet = Some(wallet_key.clone());
                            s.staking_cancel = Some(cancel);
                            s.staking_status_text = initial_status.clone();
                            s.inc_worker(&wallet_key);
                            sync_staking_status(&w, &s);
                            show_toast(&w, &initial_status, false);

                            let events = Arc::clone(&s.politeia_events);
                            let ui_cb = ui_weak.clone();
                            let wk_spawn = wallet_key.clone();
                            let hash_spawn = full_hash.to_string();
                            if let Err(err) = thread::Builder::new()
                                .name("koban-ticket-fee".to_string())
                                .spawn(move || {
                                    let events_stage = Arc::clone(&events);
                                    let ui_stage = ui_cb.clone();
                                    let wk_stage = wk_spawn.clone();
                                    let result = prepared.execute(move |stage| {
                                        if let Ok(mut g) = events_stage.lock() {
                                            g.push(PoliteiaBgEvent::StakingStatus {
                                                wallet_key: wk_stage.clone(),
                                                seq,
                                                status: stage.to_string(),
                                            });
                                        }
                                        let ui_wake = ui_stage.clone();
                                        let _ = slint::invoke_from_event_loop(move || {
                                            if let Some(win) = ui_wake.upgrade() {
                                                win.invoke_drain_politeia_events();
                                            }
                                        });
                                    });
                                    if let Ok(mut g) = events.lock() {
                                        g.push(PoliteiaBgEvent::TicketFeeRetryFinished {
                                            wallet_key: wk_spawn,
                                            seq,
                                            ticket_hash: hash_spawn,
                                            result,
                                        });
                                    }
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(win) = ui_cb.upgrade() {
                                            win.invoke_drain_politeia_events();
                                        }
                                    });
                                })
                            {
                                s.staking_op_wallet = None;
                                s.staking_cancel = None;
                                s.staking_status_text.clear();
                                s.dec_worker(&wallet_key);
                                sync_staking_status(&w, &s);
                                show_toast(
                                    &w,
                                    &format!("Failed to start VSP registration worker: {err}"),
                                    true,
                                );
                            }
                        }
                        Err(err) => {
                            if err.contains("Unlock wallet") {
                                w.set_show_unlock_modal(true);
                            }
                            show_toast(&w, &err, true);
                        }
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_release_unmined_ticket(move |full_hash| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if s.staking_op_wallet.is_some() {
                show_toast(&w, "A staking operation is already in progress", true);
                return;
            }
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.release_unmined_ticket(full_hash.as_str()),
                ActiveBackend::Live(live) => live.release_unmined_ticket(full_hash.as_str()),
                ActiveBackend::None => return,
            };
            if res.is_ok()
                && let Some(snap) = s.snapshot()
            {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_sync_vsps(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let msg = mock.sync_vsps();
                    if let Some(snap) = s.snapshot() {
                        sync_ui(&w, &snap, &mut s);
                    }
                    show_toast(&w, &msg, false);
                }
                ActiveBackend::Live(_) => {
                    spawn_bg_vsp_sync(
                        &ui_weak,
                        &w,
                        &mut s,
                        VspSyncPurpose::ManualSync,
                        VspSyncTarget::Directory,
                    );
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_select_vsp(move |idx| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let Ok(index) = usize::try_from(idx) else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res = mock.select_vsp(index);
                    if res.is_ok() {
                        s.pending_ticket_purchase = None;
                        w.set_show_ticket_confirm(false);
                        if let Some(snap) = s.snapshot() {
                            sync_ui(&w, &snap, &mut s);
                        }
                    }
                    match res {
                        Ok(msg) => show_toast(&w, &msg, false),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Live(live) => {
                    let wallet_key = live.entry().storage_key();
                    match live.select_vsp_local(index) {
                        Ok(Some((msg, ticket_sync))) => {
                            s.pending_ticket_purchase = None;
                            w.set_show_ticket_confirm(false);
                            if let Some(snap) = s.snapshot() {
                                sync_ui(&w, &snap, &mut s);
                            }
                            if let Some(job) = ticket_sync {
                                spawn_vsp_ticket_sync(&ui_weak, &w, &mut s, wallet_key, job);
                            }
                            show_toast(&w, &msg, false);
                        }
                        Ok(None) => {
                            s.pending_ticket_purchase = None;
                            w.set_show_ticket_confirm(false);
                            spawn_bg_vsp_sync(
                                &ui_weak,
                                &w,
                                &mut s,
                                VspSyncPurpose::SelectVsp,
                                VspSyncTarget::SelectIndex(index),
                            );
                        }
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_enable_auto_vsp(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let msg = mock.enable_auto_vsp();
                    s.pending_ticket_purchase = None;
                    w.set_show_ticket_confirm(false);
                    if let Some(snap) = s.snapshot() {
                        sync_ui(&w, &snap, &mut s);
                    }
                    show_toast(&w, &msg, false);
                }
                ActiveBackend::Live(live) => {
                    let wallet_key = live.entry().storage_key();
                    match live.enable_auto_vsp_local() {
                        Ok(Some((msg, ticket_sync))) => {
                            s.pending_ticket_purchase = None;
                            w.set_show_ticket_confirm(false);
                            if let Some(snap) = s.snapshot() {
                                sync_ui(&w, &snap, &mut s);
                            }
                            if let Some(job) = ticket_sync {
                                spawn_vsp_ticket_sync(&ui_weak, &w, &mut s, wallet_key, job);
                            }
                            show_toast(&w, &msg, false);
                        }
                        Ok(None) => {
                            s.pending_ticket_purchase = None;
                            w.set_show_ticket_confirm(false);
                            if let Some(snap) = s.snapshot() {
                                sync_ui(&w, &snap, &mut s);
                            }
                            spawn_bg_vsp_sync(
                                &ui_weak,
                                &w,
                                &mut s,
                                VspSyncPurpose::EnableAutoVsp,
                                VspSyncTarget::Directory,
                            );
                        }
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_custom_vsp(move |url| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            s.pending_ticket_purchase = None;
            w.set_show_ticket_confirm(false);
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res = mock.set_custom_vsp(url.as_str());
                    if res.is_ok()
                        && let Some(snap) = s.snapshot()
                    {
                        sync_ui(&w, &snap, &mut s);
                    }
                    match res {
                        Ok(msg) => show_toast(&w, &msg, false),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Live(_) => {
                    spawn_bg_vsp_sync(
                        &ui_weak,
                        &w,
                        &mut s,
                        VspSyncPurpose::CustomVsp,
                        VspSyncTarget::CustomUrl(url.to_string()),
                    );
                }
                ActiveBackend::None => {}
            }
        });
    }

    // Privacy callbacks (live one-click StakeShuffle in PurseSession + Demo)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_auto_mix(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let active_key = s.active_live_wallet_key();
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.toggle_auto_mix().to_string()),
                ActiveBackend::Live(live) => live.toggle_auto_mix(),
                ActiveBackend::None => return,
            };
            if res.is_ok() {
                s.pending_ticket_purchase = None;
                w.set_show_ticket_confirm(false);
                if let Some(snap) = s.snapshot() {
                    sync_ui(&w, &snap, &mut s);
                }
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => {
                    if err.contains("Unlock wallet") {
                        if let Some(wk) = active_key {
                            s.pending_unlock_action = Some((wk, PendingUnlockAction::AutoMix));
                        }
                        w.set_show_unlock_modal(true);
                    }
                    show_toast(&w, &err, true);
                }
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_mix_pause(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let active_key = s.active_live_wallet_key();
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.toggle_mix_pause()),
                ActiveBackend::Live(live) => live.toggle_mix_pause(),
                ActiveBackend::None => return,
            };
            if res.is_ok() {
                s.pending_ticket_purchase = None;
                w.set_show_ticket_confirm(false);
                if let Some(snap) = s.snapshot() {
                    sync_ui(&w, &snap, &mut s);
                }
            }
            match res {
                Ok(msg) => show_toast(&w, msg, false),
                Err(err) => {
                    if err.contains("Unlock wallet") {
                        if let Some(wk) = active_key {
                            s.pending_unlock_action = Some((wk, PendingUnlockAction::MixPause));
                        }
                        w.set_show_unlock_modal(true);
                    }
                    show_toast(&w, &err, true);
                }
            }
        });
    }

    // Background worker event drain (Politeia, VSP, Staking, dcrtime, Send, Backup, Hardware, Export)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_drain_politeia_events(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let pending = s
                .politeia_events
                .lock()
                .map(|mut g| std::mem::take(&mut *g))
                .unwrap_or_default();
            let strict_now = s.settings.strict_privacy;
            let mut needs_sync_ui = false;
            let mut needs_staking_status_sync = false;
            for ev in pending {
                match ev {
                    PoliteiaBgEvent::WalletOpenFinished {
                        seq,
                        storage_key,
                        name,
                        result,
                    } => {
                        if seq != s.wallet_open_seq {
                            if let Ok(opened) = result {
                                retire_backend_async(
                                    &s.retiring_wallets,
                                    ActiveBackend::Live(opened.session),
                                );
                            }
                            continue;
                        }
                        s.wallet_open_in_flight = false;
                        w.set_launcher_opening_index(-1);
                        match result {
                            Ok(opened) => {
                                s.remember_active_wallet(storage_key);
                                finish_live_wallet_open_with_snapshot(
                                    &ui_weak,
                                    &mut s,
                                    *opened.session,
                                    Some(*opened.initial_snap),
                                    opened.start_err,
                                    WalletOpenUiOptions {
                                        err_toast: &format!("Opened \"{name}\" — sync paused"),
                                        ok_toast: &format!("Opened \"{name}\" — sync started"),
                                        refresh_list: false,
                                        auto_restore_vsp: true,
                                    },
                                );
                            }
                            Err(err) => {
                                w.set_launcher_error(err.into());
                            }
                        }
                    }
                    PoliteiaBgEvent::SyncFinished { wallet_key, result } => {
                        s.dec_worker(&wallet_key);
                        if s.politeia_sync_wallet.as_deref() == Some(wallet_key.as_str()) {
                            s.politeia_sync_wallet = None;
                        }
                        if strict_now {
                            w.set_politeia_syncing(false);
                            continue;
                        }
                        if s.is_matching_live_wallet(&wallet_key) {
                            match result {
                                Ok(fetched) => {
                                    let msg = match &mut s.backend {
                                        ActiveBackend::Live(sess) => {
                                            sess.apply_politeia_proposals(fetched)
                                        }
                                        _ => continue,
                                    };
                                    needs_sync_ui = true;
                                    show_toast(&w, &msg, false);
                                }
                                Err(err) => {
                                    w.set_politeia_syncing(false);
                                    needs_sync_ui = true;
                                    show_toast(&w, &err, true);
                                }
                            }
                        } else {
                            w.set_politeia_syncing(false);
                        }
                    }
                    PoliteiaBgEvent::VoteFinished { wallet_key, result } => {
                        s.dec_worker(&wallet_key);
                        s.politeia_vote_in_flight = false;
                        if !s.is_matching_live_wallet(&wallet_key) {
                            continue;
                        }
                        match result {
                            Ok(completed) => {
                                if let ActiveBackend::Live(sess) = &mut s.backend {
                                    sess.apply_politeia_vote(&completed);
                                }
                                needs_sync_ui = true;
                                show_toast(&w, &completed.message, false);
                            }
                            Err(err) => {
                                if err.contains("Unlock wallet") {
                                    w.set_show_unlock_modal(true);
                                }
                                show_toast(&w, &err, true);
                            }
                        }
                    }
                    PoliteiaBgEvent::RateFinished {
                        wallet_key,
                        seq,
                        silent,
                        currency,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        if seq == s.rate_refresh_seq {
                            s.rate_refresh_wallet = None;
                        }
                        if strict_now
                            || !s.is_matching_live_wallet(&wallet_key)
                            || currency != s.settings.fiat_currency
                        {
                            continue;
                        }
                        match result {
                            Ok(minor_units) => {
                                s.fiat_rate_currency = currency;
                                s.fiat_rate_minor = i64::try_from(minor_units).unwrap_or(0);
                                let msg = if currency == FiatCurrency::Usd {
                                    match &mut s.backend {
                                        ActiveBackend::Live(sess) => {
                                            sess.apply_exchange_rate(minor_units)
                                        }
                                        _ => continue,
                                    }
                                } else {
                                    format!(
                                        "Updated DCR/{} spot rate: {}",
                                        currency.code(),
                                        currency.format_compact(
                                            Atoms(100_000_000),
                                            s.fiat_rate_minor
                                        )
                                    )
                                };
                                needs_sync_ui = true;
                                if !silent {
                                    show_toast(&w, &msg, false);
                                }
                            }
                            Err(err) => {
                                needs_sync_ui = true;
                                if !silent {
                                    show_toast(&w, &err, true);
                                }
                            }
                        }
                    }
                    PoliteiaBgEvent::TimestampPreviewHashed {
                        seq,
                        size_str,
                        result,
                    } => {
                        if seq != s.timestamp_preview_seq.load(Ordering::Acquire) {
                            continue;
                        }
                        match result {
                            Ok(t) => {
                                w.set_timestamp_preview_label(t.label.into());
                                w.set_timestamp_preview_size(size_str.into());
                                w.set_timestamp_preview_digest(t.digest.into());
                            }
                            Err(_) => {
                                w.set_timestamp_preview_size(
                                    format!("{size_str} · hashed on submit").into(),
                                );
                                w.set_timestamp_preview_digest(SharedString::default());
                            }
                        }
                    }
                    PoliteiaBgEvent::TimestampSubmitFinished { wallet_key, result } => {
                        s.dec_worker(&wallet_key);
                        if strict_now || !s.is_matching_live_wallet(&wallet_key) {
                            continue;
                        }
                        match result {
                            Ok(rec) => {
                                if let ActiveBackend::Live(sess) = &mut s.backend
                                    && let Err(err) = sess.apply_timestamp_record(rec.clone())
                                {
                                    show_toast(&w, &err, true);
                                    continue;
                                }
                                if rec.status != TimestampStatus::Anchored {
                                    s.last_timestamp_auto_refresh =
                                        Some((wallet_key.clone(), Instant::now()));
                                }
                                needs_sync_ui = true;
                                present_timestamp_submit_result(&w, &rec);
                            }
                            Err(err) => show_toast(&w, &err, true),
                        }
                    }
                    PoliteiaBgEvent::TimestampVerifyFinished {
                        wallet_key,
                        offline_proof,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        if !offline_proof
                            && (strict_now || !s.is_matching_live_wallet(&wallet_key))
                        {
                            continue;
                        }
                        match result {
                            Ok(rec) => {
                                if !offline_proof
                                    && let ActiveBackend::Live(sess) = &mut s.backend
                                    && let Err(err) = sess.apply_verified_timestamp(&rec)
                                {
                                    show_toast(&w, &err, true);
                                }
                                if !offline_proof {
                                    needs_sync_ui = true;
                                }
                                present_timestamp_verify_result(&w, &rec);
                            }
                            Err(err) => show_toast(&w, &err, true),
                        }
                    }
                    PoliteiaBgEvent::TimestampRefreshFinished {
                        wallet_key,
                        seq,
                        server_host,
                        silent,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        if seq == s.timestamp_refresh_seq
                            && s.timestamp_refresh_wallet.as_deref() == Some(wallet_key.as_str())
                        {
                            s.timestamp_refresh_wallet = None;
                        }
                        if strict_now
                            || seq != s.timestamp_refresh_seq
                            || !s.is_matching_live_wallet(&wallet_key)
                        {
                            continue;
                        }
                        s.last_timestamp_auto_refresh = Some((wallet_key, Instant::now()));
                        match result {
                            Ok(reports) => {
                                let res = match &mut s.backend {
                                    ActiveBackend::Live(sess) => sess
                                        .apply_refreshed_timestamps_detailed(&server_host, &reports),
                                    _ => continue,
                                };
                                match res {
                                    Ok(summary) => {
                                        if summary.changed {
                                            needs_sync_ui = true;
                                        }
                                        if silent {
                                            match summary.newly_anchored_labels.as_slice() {
                                                [] => {}
                                                [only] => show_toast(
                                                    &w,
                                                    &format!("Timestamp anchored on Decred: {only}"),
                                                    false,
                                                ),
                                                many => show_toast(
                                                    &w,
                                                    &format!(
                                                        "{} timestamps anchored on Decred",
                                                        many.len()
                                                    ),
                                                    false,
                                                ),
                                            }
                                        } else {
                                            show_toast(
                                                &w,
                                                &format!(
                                                    "Checked {} timestamp(s) · {} anchored · {} pending",
                                                    summary.checked,
                                                    summary.anchored,
                                                    summary.pending
                                                ),
                                                false,
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        if !silent {
                                            show_toast(&w, &err, true);
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                if !silent {
                                    show_toast(&w, &err, true);
                                }
                            }
                        }
                    }
                    PoliteiaBgEvent::StakingStatus {
                        wallet_key,
                        seq,
                        status,
                    } => {
                        if seq == s.staking_op_seq && s.is_matching_live_wallet(&wallet_key) {
                            s.staking_status_text = status;
                            needs_staking_status_sync = true;
                        }
                    }
                    PoliteiaBgEvent::VspSyncFinished {
                        wallet_key,
                        seq,
                        purpose,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        if seq == s.vsp_sync_seq
                            && s.vsp_sync_wallet.as_deref() == Some(wallet_key.as_str())
                        {
                            s.vsp_sync_wallet = None;
                            if s.staking_op_wallet.is_none() {
                                s.staking_status_text.clear();
                            }
                        }
                        if seq != s.vsp_sync_seq || !s.is_matching_live_wallet(&wallet_key) {
                            needs_staking_status_sync = true;
                            continue;
                        }
                        match result {
                            Ok(outcome) => {
                                let applied = match &mut s.backend {
                                    ActiveBackend::Live(sess) => sess.apply_vsp_sync(outcome),
                                    _ => continue,
                                };
                                match applied {
                                    Ok((vsp_msg, ticket_sync)) => {
                                        if let Some(job) = ticket_sync {
                                            spawn_vsp_ticket_sync(
                                                &ui_weak,
                                                &w,
                                                &mut s,
                                                wallet_key.clone(),
                                                job,
                                            );
                                        }
                                        let final_res =
                                            if purpose == VspSyncPurpose::EnableAutoStaking {
                                                match &mut s.backend {
                                                    ActiveBackend::Live(sess) => {
                                                        sess.enable_auto_staking_ready()
                                                    }
                                                    _ => Ok(vsp_msg),
                                                }
                                            } else {
                                                Ok(vsp_msg)
                                            };
                                        needs_sync_ui = true;
                                        match final_res {
                                            Ok(msg) => {
                                                if purpose != VspSyncPurpose::AutoRestore {
                                                    show_toast(&w, &msg, false);
                                                } else if matches!(
                                                    &s.backend,
                                                    ActiveBackend::Live(sess)
                                                        if sess.is_auto_staking_enabled()
                                                            && !sess.is_locked()
                                                ) {
                                                    show_toast(
                                                        &w,
                                                        &format!("{msg} · Auto-Staking active"),
                                                        false,
                                                    );
                                                }
                                            }
                                            Err(err) => show_toast(&w, &err, true),
                                        }
                                    }
                                    Err(err) => {
                                        needs_sync_ui = true;
                                        show_toast(&w, &err, true);
                                    }
                                }
                            }
                            Err(err) => {
                                needs_sync_ui = true;
                                let auto_waiting = matches!(
                                    &s.backend,
                                    ActiveBackend::Live(sess)
                                        if sess.is_auto_staking_enabled() && !sess.is_locked()
                                );
                                match purpose {
                                    VspSyncPurpose::AutoRestore if !auto_waiting => {}
                                    VspSyncPurpose::AutoRestore => show_toast(
                                        &w,
                                        &format!("Auto-Staking paused until VSP connects: {err}"),
                                        true,
                                    ),
                                    VspSyncPurpose::EnableAutoStaking => show_toast(
                                        &w,
                                        &format!(
                                            "Cannot enable Auto-Staking without a VSP — {err}"
                                        ),
                                        true,
                                    ),
                                    _ => show_toast(&w, &err, true),
                                }
                            }
                        }
                    }
                    PoliteiaBgEvent::VspTicketSyncFinished {
                        wallet_key,
                        synced_count,
                    } => {
                        s.dec_worker(&wallet_key);
                        if s.is_matching_live_wallet(&wallet_key) && synced_count > 0 {
                            needs_sync_ui = true;
                        }
                    }
                    PoliteiaBgEvent::TicketPurchaseFinished {
                        wallet_key,
                        seq,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        if seq == s.staking_op_seq
                            && s.staking_op_wallet.as_deref() == Some(wallet_key.as_str())
                        {
                            s.staking_op_wallet = None;
                            s.staking_cancel = None;
                            if s.vsp_sync_wallet.is_none() {
                                s.staking_status_text.clear();
                            }
                        }
                        if seq != s.staking_op_seq || !s.is_matching_live_wallet(&wallet_key) {
                            needs_staking_status_sync = true;
                            continue;
                        }
                        match result {
                            Ok(outcome) => {
                                let any_rejected = outcome.rejected > 0;
                                let msg = match &mut s.backend {
                                    ActiveBackend::Live(sess) => {
                                        sess.apply_ticket_purchase(outcome)
                                    }
                                    _ => continue,
                                };
                                needs_sync_ui = true;
                                w.set_buy_ticket_count("1".into());
                                w.set_confirm_ticket_count_input("1".into());
                                show_toast(&w, &msg, any_rejected);
                            }
                            Err(err) => {
                                needs_sync_ui = true;
                                if err.contains("Unlock wallet") {
                                    w.set_show_unlock_modal(true);
                                }
                                show_toast(&w, &err, !err.contains("canceled"));
                            }
                        }
                    }
                    PoliteiaBgEvent::TicketFeeRetryFinished {
                        wallet_key,
                        seq,
                        ticket_hash,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        if seq == s.staking_op_seq
                            && s.staking_op_wallet.as_deref() == Some(wallet_key.as_str())
                        {
                            s.staking_op_wallet = None;
                            s.staking_cancel = None;
                            if s.vsp_sync_wallet.is_none() {
                                s.staking_status_text.clear();
                            }
                        }
                        if seq != s.staking_op_seq || !s.is_matching_live_wallet(&wallet_key) {
                            needs_staking_status_sync = true;
                            continue;
                        }
                        match result {
                            Ok((msg, resolved_vsp)) => {
                                if let ActiveBackend::Live(sess) = &mut s.backend {
                                    sess.apply_ticket_fee_retry(resolved_vsp);
                                }
                                needs_sync_ui = true;
                                show_toast(&w, &msg, false);
                            }
                            Err(err) => {
                                if let ActiveBackend::Live(sess) = &mut s.backend {
                                    sess.note_ticket_fee_retry_error(&ticket_hash, &err);
                                }
                                needs_sync_ui = true;
                                if err.contains("Unlock wallet") {
                                    w.set_show_unlock_modal(true);
                                }
                                show_toast(&w, &err, !err.contains("canceled"));
                            }
                        }
                    }
                    PoliteiaBgEvent::VspVoteChoiceSyncFinished {
                        wallet_key,
                        seq,
                        outcome,
                    } => {
                        s.dec_worker(&wallet_key);
                        if !s.is_matching_live_wallet(&wallet_key) || seq != s.vsp_vote_choice_seq {
                            continue;
                        }
                        if outcome.synced > 0 && outcome.failed == 0 {
                            show_toast(
                                &w,
                                &format!(
                                    "Synced {} to {} VSP ticket(s)",
                                    outcome.label, outcome.synced
                                ),
                                false,
                            );
                        } else if outcome.synced > 0 {
                            show_toast(
                                &w,
                                &format!(
                                    "Synced {} to {} VSP ticket(s) ({} failed)",
                                    outcome.label, outcome.synced, outcome.failed
                                ),
                                true,
                            );
                        } else if outcome.failed > 0 {
                            show_toast(
                                &w,
                                &format!(
                                    "Saved {}, but VSP sync failed for {} ticket(s)",
                                    outcome.label, outcome.failed
                                ),
                                true,
                            );
                        }
                    }
                    PoliteiaBgEvent::SendFinished {
                        wallet_key,
                        seq,
                        is_hw,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        s.send_in_flight = false;
                        if is_hw {
                            s.hw_op_in_flight = false;
                        }
                        if seq != s.session_epoch || !s.is_matching_live_wallet(&wallet_key) {
                            continue;
                        }
                        match result {
                            Ok(msg) => {
                                if let ActiveBackend::Live(sess) = &s.backend {
                                    sess.mark_dirty();
                                }
                                s.selected_utxos.clear();
                                refresh_cached_utxos(&mut s);
                                sync_utxos_model(&w, &mut s);
                                clear_send_composer_inputs(&w);
                                needs_sync_ui = true;
                                show_toast(&w, &msg, false);
                            }
                            Err(err) => {
                                if err.contains("Unlock wallet") {
                                    w.set_show_unlock_modal(true);
                                }
                                show_toast(&w, &err, true);
                            }
                        }
                    }
                    PoliteiaBgEvent::BackupFinished {
                        wallet_key,
                        seq,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        s.backup_in_flight = false;
                        if seq != s.session_epoch || !s.is_matching_live_wallet(&wallet_key) {
                            continue;
                        }
                        match result {
                            Ok((msg, label)) => {
                                if let ActiveBackend::Live(sess) = &mut s.backend {
                                    sess.apply_verified_backup_label(label.clone());
                                }
                                w.set_last_backup_label(label.into());
                                show_toast(&w, &msg, false);
                            }
                            Err(err) => show_toast(&w, &err, true),
                        }
                    }
                    PoliteiaBgEvent::WalletRescanFinished {
                        wallet_key,
                        seq,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        if seq == s.session_epoch && s.is_matching_live_wallet(&wallet_key) {
                            s.rescan_in_flight = false;
                            s.rescan_cancel = None;
                            w.set_rescan_busy(false);
                        } else {
                            continue;
                        }
                        match result {
                            Ok(msg) => {
                                if let ActiveBackend::Live(sess) = &s.backend {
                                    sess.mark_dirty();
                                }
                                needs_sync_ui = true;
                                show_toast(&w, &msg, false);
                            }
                            Err(err) => {
                                needs_sync_ui = true;
                                show_toast(&w, &err, !err.contains("canceled"));
                            }
                        }
                    }
                    PoliteiaBgEvent::ConsolidationFinished {
                        wallet_key,
                        seq,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        s.consolidate_in_flight = false;
                        if seq != s.session_epoch || !s.is_matching_live_wallet(&wallet_key) {
                            continue;
                        }
                        match result {
                            Ok(msg) => {
                                if let ActiveBackend::Live(sess) = &s.backend {
                                    sess.mark_dirty();
                                }
                                needs_sync_ui = true;
                                show_toast(&w, &msg, false);
                            }
                            Err(err) => show_toast(&w, &err, true),
                        }
                    }
                    PoliteiaBgEvent::ExportFinished {
                        wallet_key,
                        label,
                        result,
                    } => {
                        if let Some(ref wk) = wallet_key {
                            s.dec_worker(wk);
                        }
                        match result {
                            Ok(path) => show_toast(
                                &w,
                                &format!("Exported {label} to {}", path.display()),
                                false,
                            ),
                            Err(err) => show_toast(&w, &err, true),
                        }
                    }
                    PoliteiaBgEvent::HardwareScanFinished { devices, silent } => {
                        s.hw_op_in_flight = false;
                        w.set_hw_scanning(false);
                        let count = devices.len();
                        s.hardware_devices = devices;
                        sync_hardware_list(&w, &s);
                        if !silent {
                            if count == 0 {
                                show_toast(
                                    &w,
                                    "No Keystone, Ledger, or Trezor USB device found — connect via USB and unlock your device",
                                    true,
                                );
                            } else {
                                show_toast(
                                    &w,
                                    &format!("Detected {count} USB hardware wallet(s)"),
                                    false,
                                );
                            }
                        }
                    }
                    PoliteiaBgEvent::HardwarePairXpubFinished {
                        info,
                        name,
                        network,
                        account_index,
                        result,
                    } => {
                        s.hw_op_in_flight = false;
                        match result {
                            Ok(xpub) => {
                                let notify = Some(s.spv_notify_tx.clone());
                                match PurseSession::create_hardware_wallet_from_exported_xpub(
                                    &s.registry,
                                    &name,
                                    network,
                                    &info,
                                    &xpub,
                                    account_index,
                                    false,
                                    notify,
                                ) {
                                    Ok(mut session) => {
                                        s.clear_staking_tasks();
                                        s.replace_backend_async(ActiveBackend::None);
                                        let start_err =
                                            activate_live_session(&mut session, &s.settings);
                                        let storage_key = session.entry().storage_key();
                                        s.remember_active_wallet(storage_key);
                                        let wallet_name = session.entry().name.clone();
                                        let hw_model = info.model.clone();
                                        finish_live_wallet_open(
                                            &ui_weak,
                                            &mut s,
                                            session,
                                            start_err,
                                            WalletOpenUiOptions {
                                                err_toast: &format!(
                                                    "Paired {hw_model} as \"{wallet_name}\" — sync paused"
                                                ),
                                                ok_toast: &format!(
                                                    "Paired {hw_model} as \"{wallet_name}\" — sync started"
                                                ),
                                                refresh_list: true,
                                                auto_restore_vsp: false,
                                            },
                                        );
                                    }
                                    Err(err) => {
                                        w.set_launcher_error(err.clone().into());
                                        show_toast(&w, &err, true);
                                    }
                                }
                            }
                            Err(err) => {
                                w.set_launcher_error(err.clone().into());
                                show_toast(&w, &err, true);
                            }
                        }
                    }
                    PoliteiaBgEvent::QrImageDecoded { target, result } => match result {
                        Ok(payload) => match target {
                            WebcamScanTarget::PassportPair => {
                                apply_passport_pair_payload(&w, &payload);
                            }
                            WebcamScanTarget::KeystonePair => {
                                apply_keystone_pair_payload(&w, &payload);
                            }
                            WebcamScanTarget::AirgapModal => {
                                submit_passport_signed_bytes(
                                    &ui_weak,
                                    &w,
                                    &mut s,
                                    payload.as_bytes(),
                                );
                            }
                            WebcamScanTarget::SendComposer => {
                                apply_scanned_send_payload(&w, &mut s, &payload);
                            }
                        },
                        Err(err) => match target {
                            WebcamScanTarget::AirgapModal => {
                                w.set_passport_modal_error(err.into());
                            }
                            WebcamScanTarget::PassportPair | WebcamScanTarget::KeystonePair => {
                                w.set_launcher_error(err.clone().into());
                                show_toast(&w, &err, true);
                            }
                            WebcamScanTarget::SendComposer => {
                                show_toast(&w, &err, true);
                            }
                        },
                    },
                    PoliteiaBgEvent::HardwareVerifyFinished {
                        wallet_key,
                        seq,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        s.hw_op_in_flight = false;
                        if seq != s.session_epoch || !s.is_matching_live_wallet(&wallet_key) {
                            continue;
                        }
                        match result {
                            Ok(msg) => show_toast(&w, &msg, false),
                            Err(err) => show_toast(&w, &err, true),
                        }
                    }
                    PoliteiaBgEvent::HardwareSignMsgFinished {
                        wallet_key,
                        seq,
                        result,
                    } => {
                        s.dec_worker(&wallet_key);
                        s.hw_op_in_flight = false;
                        if seq != s.session_epoch || !s.is_matching_live_wallet(&wallet_key) {
                            continue;
                        }
                        match result {
                            Ok(sig) => {
                                w.set_last_signature(sig.into());
                                show_toast(
                                    &w,
                                    "Message signed on hardware wallet — click the signature to copy",
                                    false,
                                );
                            }
                            Err(err) => show_toast(&w, &err, true),
                        }
                    }
                    PoliteiaBgEvent::WebcamPreview { seq, frame } => {
                        if seq != s.webcam_seq {
                            continue;
                        }
                        w.set_webcam_preview_image(render_camera_preview_image(&frame));
                    }
                    PoliteiaBgEvent::WebcamProgress { seq, percent, hint } => {
                        if seq != s.webcam_seq {
                            continue;
                        }
                        w.set_webcam_progress_pct(i32::from(percent));
                        w.set_webcam_status_text(hint.into());
                    }
                    PoliteiaBgEvent::WebcamCompleted {
                        seq,
                        target,
                        payload,
                    } => {
                        if seq != s.webcam_seq {
                            continue;
                        }
                        s.stop_webcam_scanner();
                        w.set_show_webcam_scanner(false);
                        match target {
                            WebcamScanTarget::PassportPair => {
                                apply_passport_pair_payload(&w, &payload);
                            }
                            WebcamScanTarget::KeystonePair => {
                                apply_keystone_pair_payload(&w, &payload);
                            }
                            WebcamScanTarget::AirgapModal => {
                                submit_passport_signed_bytes(
                                    &ui_weak,
                                    &w,
                                    &mut s,
                                    payload.as_bytes(),
                                );
                            }
                            WebcamScanTarget::SendComposer => {
                                apply_scanned_send_payload(&w, &mut s, &payload);
                            }
                        }
                    }
                    PoliteiaBgEvent::WebcamError { seq, error } => {
                        if seq != s.webcam_seq {
                            continue;
                        }
                        s.stop_webcam_scanner();
                        w.set_show_webcam_scanner(false);
                        show_toast(&w, &error, true);
                    }
                }
            }
            if needs_sync_ui {
                if let Some(snap) = s.snapshot() {
                    sync_ui(&w, &snap, &mut s);
                }
            } else if needs_staking_status_sync {
                sync_staking_status(&w, &s);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_refresh_governance(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let bg_job = {
                let mut s = st.borrow_mut();
                match &s.backend {
                    ActiveBackend::Demo(_) => {
                        if let Some(snap) = s.snapshot() {
                            sync_ui(&w, &snap, &mut s);
                        }
                        show_toast(&w, "Demo Politeia proposals are up to date", false);
                        return;
                    }
                    ActiveBackend::None => {
                        show_toast(&w, "No wallet open", true);
                        return;
                    }
                    ActiveBackend::Live(sess) => {
                        let wallet_key = sess.entry().storage_key();
                        if s.politeia_sync_wallet.as_deref() == Some(wallet_key.as_str()) {
                            show_toast(&w, "Politeia sync is already in progress...", false);
                            return;
                        }
                        match sess.prepare_politeia_sync() {
                            Ok(prepared) => {
                                s.politeia_sync_wallet = Some(wallet_key.clone());
                                s.inc_worker(&wallet_key);
                                w.set_politeia_syncing(true);
                                show_toast(&w, "Syncing Politeia proposals...", false);
                                (wallet_key, prepared, Arc::clone(&s.politeia_events))
                            }
                            Err(err) => {
                                show_toast(&w, &err, true);
                                return;
                            }
                        }
                    }
                }
            };

            let (wallet_key, prepared, events) = bg_job;
            let ui_cb = ui_weak.clone();
            let wallet_key_spawn = wallet_key.clone();
            if let Err(err) = thread::Builder::new()
                .name("koban-politeia-sync".to_string())
                .spawn(move || {
                    let result = prepared.fetch();
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::SyncFinished {
                            wallet_key: wallet_key_spawn,
                            result,
                        });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                let mut s = st.borrow_mut();
                s.dec_worker(&wallet_key);
                if s.politeia_sync_wallet.as_deref() == Some(wallet_key.as_str()) {
                    s.politeia_sync_wallet = None;
                }
                w.set_politeia_syncing(false);
                show_toast(
                    &w,
                    &format!("Failed to start Politeia sync thread: {err}"),
                    true,
                );
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_vote_proposal(move |token, choice_code| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let choice = decode_vote_choice(choice_code);
            let bg_job = {
                let mut s = st.borrow_mut();
                let vote_in_flight = s.politeia_vote_in_flight;
                match &mut s.backend {
                    ActiveBackend::Demo(mock) => {
                        let res = mock.vote_proposal_by_token(token.as_str(), choice);
                        if res.is_ok()
                            && let Some(snap) = s.snapshot()
                        {
                            sync_ui(&w, &snap, &mut s);
                        }
                        match res {
                            Ok(msg) => show_toast(&w, &msg, false),
                            Err(err) => show_toast(&w, &err, true),
                        }
                        return;
                    }
                    ActiveBackend::None => {
                        show_toast(&w, "No wallet open", true);
                        return;
                    }
                    ActiveBackend::Live(sess) => {
                        if vote_in_flight {
                            show_toast(
                                &w,
                                "Politeia ballot submission is already in progress...",
                                false,
                            );
                            return;
                        }
                        let wallet_key = sess.entry().storage_key();
                        match sess.prepare_vote_proposal_by_token(token.as_str(), choice) {
                            Ok(prepared) => {
                                s.politeia_vote_in_flight = true;
                                s.inc_worker(&wallet_key);
                                show_toast(
                                    &w,
                                    "Submitting signed Politeia ticket ballot...",
                                    false,
                                );
                                (wallet_key, prepared, Arc::clone(&s.politeia_events))
                            }
                            Err(err) => {
                                if err.contains("Unlock wallet") {
                                    w.set_show_unlock_modal(true);
                                }
                                show_toast(&w, &err, true);
                                return;
                            }
                        }
                    }
                }
            };

            let (wallet_key, prepared, events) = bg_job;
            let ui_cb = ui_weak.clone();
            let wk_spawn = wallet_key.clone();
            if let Err(err) = thread::Builder::new()
                .name("koban-politeia-vote".to_string())
                .spawn(move || {
                    let result = prepared.execute();
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::VoteFinished {
                            wallet_key: wk_spawn,
                            result,
                        });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                let mut s = st.borrow_mut();
                s.dec_worker(&wallet_key);
                s.politeia_vote_in_flight = false;
                show_toast(
                    &w,
                    &format!("Failed to start Politeia vote thread: {err}"),
                    true,
                );
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_vote_agenda(move |agenda_id, choice_code| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let choice = decode_vote_choice(choice_code);
            let mut s = st.borrow_mut();
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock
                    .vote_agenda_by_id(agenda_id.as_str(), choice)
                    .map(|msg| (msg, None, None)),
                ActiveBackend::Live(sess) => {
                    let wk = sess.entry().storage_key();
                    sess.set_agenda_vote_by_id_async(agenda_id.as_str(), choice)
                        .map(|(msg, job)| (msg, job, Some(wk)))
                }
                ActiveBackend::None => Err("No wallet open".to_string()),
            };
            if res.is_ok()
                && let Some(snap) = s.snapshot()
            {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok((msg, bg_job, wallet_key)) => {
                    show_toast(&w, &msg, false);
                    if let (Some(job), Some(wk)) = (bg_job, wallet_key) {
                        s.vsp_vote_choice_seq = s.vsp_vote_choice_seq.wrapping_add(1);
                        let seq = s.vsp_vote_choice_seq;
                        spawn_vsp_vote_choice_sync(&ui_weak, &w, &mut s, wk, seq, job);
                    }
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_vote_tspend(move |full_hash, choice_code| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let choice = decode_vote_choice(choice_code);
            let mut s = st.borrow_mut();
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock
                    .vote_tspend_by_hash(full_hash.as_str(), choice)
                    .map(|msg| (msg, None, None)),
                ActiveBackend::Live(sess) => {
                    let wk = sess.entry().storage_key();
                    sess.set_tspend_vote_by_hash_async(full_hash.as_str(), choice)
                        .map(|(msg, job)| (msg, job, Some(wk)))
                }
                ActiveBackend::None => Err("No wallet open".to_string()),
            };
            if res.is_ok()
                && let Some(snap) = s.snapshot()
            {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok((msg, bg_job, wallet_key)) => {
                    show_toast(&w, &msg, false);
                    if let (Some(job), Some(wk)) = (bg_job, wallet_key) {
                        s.vsp_vote_choice_seq = s.vsp_vote_choice_seq.wrapping_add(1);
                        let seq = s.vsp_vote_choice_seq;
                        spawn_vsp_vote_choice_sync(&ui_weak, &w, &mut s, wk, seq, job);
                    }
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // Accounts: Create, Rename, Copy Real xpub
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_create_account(move |name| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.create_account(name.as_str()),
                ActiveBackend::Live(live) => live.create_account(name.as_str()),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_rename_account(move |index, new_name| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let Ok(acct_idx) = u32::try_from(index) else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.rename_account(acct_idx, new_name.as_str()),
                ActiveBackend::Live(live) => live.rename_account(acct_idx, new_name.as_str()),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_copy_xpub(move |acct_name, xpub_full| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if xpub_full.trim().is_empty() {
                show_toast(&w, &format!("No xpub available for \"{acct_name}\""), true);
                return;
            }
            let mut s = st.borrow_mut();
            match copy_to_clipboard(&w, &mut s, xpub_full.as_str()) {
                Ok(()) => show_toast(
                    &w,
                    &format!("Copied extended public key for \"{acct_name}\" to clipboard"),
                    false,
                ),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // dcrtime File Timestamping & Cryptographic Verification callbacks
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_pick_timestamp_file(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let seq_atomic = Arc::clone(&st.borrow().timestamp_preview_seq);
            let ui_cb = ui_weak.clone();
            if let Err(err) = thread::Builder::new()
                .name("koban-pick-ts".to_string())
                .spawn(move || {
                    let res = pick_file_dialog("Choose file to timestamp on Decred (dcrtime)");
                    match res {
                        Ok(Some(path)) => {
                            let seq = seq_atomic.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
                            let path_str = path.display().to_string();
                            let meta_len = fs::metadata(&path)
                                .ok()
                                .filter(|m| m.is_file())
                                .map(|m| m.len());
                            let preview_res = if let Some(len) = meta_len
                                && len > 64 * 1024 * 1024
                            {
                                let name = path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("Selected file")
                                    .to_string();
                                Ok((
                                    name,
                                    format!("{} · hashed on submit", format_byte_size(len)),
                                    String::new(),
                                ))
                            } else {
                                resolve_target_digest(&path_str).map(|t| {
                                    (
                                        t.label,
                                        t.file_size.map(format_byte_size).unwrap_or_default(),
                                        t.digest,
                                    )
                                })
                            };
                            let seq_check = Arc::clone(&seq_atomic);
                            let _ = slint::invoke_from_event_loop(move || {
                                if seq_check.load(Ordering::Acquire) != seq {
                                    return;
                                }
                                let Some(w) = ui_cb.upgrade() else {
                                    return;
                                };
                                w.set_timestamp_input(path_str.into());
                                match preview_res {
                                    Ok((label, size_label, digest)) => {
                                        w.set_timestamp_preview_label(label.into());
                                        w.set_timestamp_preview_size(size_label.into());
                                        w.set_timestamp_preview_digest(digest.into());
                                    }
                                    Err(err) => {
                                        w.set_timestamp_preview_label(SharedString::default());
                                        w.set_timestamp_preview_size(SharedString::default());
                                        w.set_timestamp_preview_digest(SharedString::default());
                                        show_toast(&w, &err, true);
                                    }
                                }
                            });
                        }
                        Ok(None) => {}
                        Err(err) => {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = ui_cb.upgrade() {
                                    show_toast(&w, &err, true);
                                }
                            });
                        }
                    }
                })
            {
                show_toast(
                    &w,
                    &format!("Failed to open file picker worker: {err}"),
                    true,
                );
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_pick_verify_file(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let ui_cb = ui_weak.clone();
            if let Err(err) = thread::Builder::new()
                .name("koban-pick-verify".to_string())
                .spawn(move || {
                    let res = pick_file_dialog("Choose file to verify on Decred (dcrtime)");
                    match res {
                        Ok(Some(path)) => {
                            let path_str = path.display().to_string();
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = ui_cb.upgrade() {
                                    w.set_verify_input(path_str.into());
                                }
                            });
                        }
                        Ok(None) => {}
                        Err(err) => {
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(w) = ui_cb.upgrade() {
                                    show_toast(&w, &err, true);
                                }
                            });
                        }
                    }
                })
            {
                show_toast(
                    &w,
                    &format!("Failed to open file picker worker: {err}"),
                    true,
                );
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_timestamp_input_changed(move |raw| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let s = st.borrow();
            let seq = s
                .timestamp_preview_seq
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            let trimmed = raw.trim().trim_matches('"');
            if trimmed.is_empty() {
                w.set_timestamp_preview_label(SharedString::default());
                w.set_timestamp_preview_size(SharedString::default());
                w.set_timestamp_preview_digest(SharedString::default());
                return;
            }
            if let Some(hex_digest) = normalize_sha256_hex(trimmed) {
                w.set_timestamp_preview_label(
                    format!("SHA-256 · {}", short_hex_id(&hex_digest)).into(),
                );
                w.set_timestamp_preview_size("Pre-hashed SHA-256".into());
                w.set_timestamp_preview_digest(hex_digest.into());
                return;
            }
            let cleaned = unescape_file_uri(trimmed);
            let p = Path::new(cleaned.as_str());
            if let Ok(meta) = fs::metadata(p)
                && meta.is_file()
            {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("Selected file")
                    .to_string();
                let size_str = format_byte_size(meta.len());
                if meta.len() <= 64 * 1024 * 1024
                    && s.timestamp_preview_busy
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    w.set_timestamp_preview_label(name.into());
                    w.set_timestamp_preview_size(format!("{size_str} · hashing…").into());
                    w.set_timestamp_preview_digest(SharedString::default());
                    let path_owned = cleaned;
                    let events = Arc::clone(&s.politeia_events);
                    let busy_flag = Arc::clone(&s.timestamp_preview_busy);
                    let ui_bg = ui_weak.clone();
                    if thread::Builder::new()
                        .name("koban-dcrtime-hash".to_string())
                        .spawn(move || {
                            let result = resolve_target_digest(&path_owned);
                            busy_flag.store(false, Ordering::Release);
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::TimestampPreviewHashed {
                                    seq,
                                    size_str,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_bg.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                        .is_err()
                    {
                        s.timestamp_preview_busy.store(false, Ordering::Release);
                        w.set_timestamp_preview_size("Hashed on submit".into());
                    }
                } else {
                    w.set_timestamp_preview_label(name.into());
                    w.set_timestamp_preview_size(format!("{size_str} · hashed on submit").into());
                    w.set_timestamp_preview_digest(SharedString::default());
                }
            } else {
                w.set_timestamp_preview_label(SharedString::default());
                w.set_timestamp_preview_size(SharedString::default());
                w.set_timestamp_preview_digest(SharedString::default());
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_submit_timestamp(move |input| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res = mock.timestamp_target(input.as_str());
                    if res.is_ok()
                        && let Some(snap) = s.snapshot()
                    {
                        sync_ui(&w, &snap, &mut s);
                    }
                    match res {
                        Ok(rec) => present_timestamp_submit_result(&w, &rec),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Live(live) => {
                    let (server_url, server_host, dial) = match live.prepare_dcrtime_context() {
                        Ok(ctx) => ctx,
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    let wallet_key = live.entry().storage_key();
                    let input_owned = input.to_string();
                    let events = Arc::clone(&s.politeia_events);
                    let ui_bg = ui_weak.clone();
                    s.inc_worker(&wallet_key);
                    let wk_spawn = wallet_key.clone();
                    show_toast(&w, "Hashing and submitting digest to dcrtime…", false);
                    if let Err(err) = thread::Builder::new()
                        .name("koban-dcrtime-submit".to_string())
                        .spawn(move || {
                            let result = execute_dcrtime_submit(
                                &server_url,
                                server_host,
                                dial.as_ref(),
                                &input_owned,
                            );
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::TimestampSubmitFinished {
                                    wallet_key: wk_spawn,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_bg.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.dec_worker(&wallet_key);
                        show_toast(
                            &w,
                            &format!("Failed to start timestamp worker: {err}"),
                            true,
                        );
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_submit_verify(move |input| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res = mock.verify_target(input.as_str());
                    if res.is_ok()
                        && let Some(snap) = s.snapshot()
                    {
                        sync_ui(&w, &snap, &mut s);
                    }
                    match res {
                        Ok(rec) => present_timestamp_verify_result(&w, &rec),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Live(live) => {
                    let trimmed = input.trim().to_string();
                    let wallet_key = live.entry().storage_key();
                    let live_ctx = live.prepare_dcrtime_context();
                    let events = Arc::clone(&s.politeia_events);
                    let ui_bg = ui_weak.clone();
                    s.inc_worker(&wallet_key);
                    let wk_spawn = wallet_key.clone();
                    show_toast(&w, "Verifying digest / proof…", false);
                    if let Err(err) = thread::Builder::new()
                        .name("koban-dcrtime-verify".to_string())
                        .spawn(move || {
                            let (offline_proof, result) = if let Some(proof_res) =
                                try_read_proof_json_input(&trimmed)
                            {
                                let res = proof_res.map(|report| {
                                    let label =
                                        format!("Proof JSON · {}", short_hex_id(&report.digest));
                                    TimestampRecord::from_report(
                                        label,
                                        None,
                                        "Offline Proof Verification".to_string(),
                                        &report,
                                    )
                                });
                                (true, res)
                            } else {
                                let res = live_ctx.and_then(|(server_url, server_host, dial)| {
                                    execute_dcrtime_verify(
                                        &server_url,
                                        server_host,
                                        dial.as_ref(),
                                        &trimmed,
                                    )
                                });
                                (false, res)
                            };
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::TimestampVerifyFinished {
                                    wallet_key: wk_spawn,
                                    offline_proof,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_bg.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.dec_worker(&wallet_key);
                        show_toast(&w, &format!("Failed to start verify worker: {err}"), true);
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_refresh_timestamps(move || {
            let mut s_guard = st.borrow_mut();
            let s = &mut *s_guard;
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let res = mock.refresh_timestamps();
                    if res.is_ok()
                        && let Some(snap) = s.snapshot()
                    {
                        sync_ui(&w, &snap, s);
                    }
                    match res {
                        Ok(msg) => show_toast(&w, &msg, false),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Live(live) => {
                    let wallet_key = live.entry().storage_key();
                    if s.timestamp_refresh_wallet.as_deref() == Some(wallet_key.as_str()) {
                        show_toast(&w, "Timestamp refresh is already in progress…", false);
                        return;
                    }
                    let (server_url, server_host, dial) = match live.prepare_dcrtime_context() {
                        Ok(ctx) => ctx,
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    let digests = live.tracked_timestamp_digests();
                    if digests.is_empty() {
                        show_toast(&w, "No tracked timestamps to refresh", false);
                        return;
                    }
                    let events = Arc::clone(&s.politeia_events);
                    let ui_bg = ui_weak.clone();
                    s.timestamp_refresh_seq = s.timestamp_refresh_seq.wrapping_add(1);
                    let seq = s.timestamp_refresh_seq;
                    s.timestamp_refresh_wallet = Some(wallet_key.clone());
                    s.last_timestamp_auto_refresh = Some((wallet_key.clone(), Instant::now()));
                    s.inc_worker(&wallet_key);
                    let wk_spawn = wallet_key.clone();
                    show_toast(&w, "Refreshing tracked timestamps from dcrtime…", false);
                    let spawn_res = thread::Builder::new()
                        .name("koban-dcrtime-refresh".to_string())
                        .spawn(move || {
                            let result =
                                verify_digests_chunked(&server_url, &digests, dial.as_ref());
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::TimestampRefreshFinished {
                                    wallet_key: wk_spawn,
                                    seq,
                                    server_host,
                                    silent: false,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_bg.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        });
                    if let Err(err) = spawn_res {
                        s.timestamp_refresh_wallet = None;
                        s.dec_worker(&wallet_key);
                        show_toast(&w, &format!("Failed to start refresh worker: {err}"), true);
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_export_timestamp_proof(move |digest, fallback_json| {
            let s = st.borrow();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &s.backend {
                ActiveBackend::Demo(mock) => {
                    mock.export_timestamp_proof(digest.as_str(), fallback_json.as_str())
                }
                ActiveBackend::Live(live) => {
                    live.export_timestamp_proof(digest.as_str(), fallback_json.as_str())
                }
                ActiveBackend::None => return,
            };
            match res {
                Ok(path) => show_toast(
                    &w,
                    &format!(
                        "Exported dcrtime proof to {}",
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("proof.dcrtime.json")
                    ),
                    false,
                ),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_export_timestamps_csv(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let (wallet_key, dir, records) = match &s.backend {
                ActiveBackend::Demo(mock) => (
                    None,
                    s.registry.root_dir().join("exports"),
                    mock.snapshot().timestamps.clone(),
                ),
                ActiveBackend::Live(live) => (
                    Some(live.entry().storage_key()),
                    live.wallet_exports_dir(),
                    live.timestamps_snapshot(),
                ),
                ActiveBackend::None => return,
            };
            if records.is_empty() {
                show_toast(&w, "No tracked timestamps to export", true);
                return;
            }
            if let Some(ref wk) = wallet_key {
                s.inc_worker(wk);
            }
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            let wk_spawn = wallet_key.clone();
            if let Err(err) = thread::Builder::new()
                .name("koban-export-ts-csv".to_string())
                .spawn(move || {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let path = dir.join(format!("koban-dcrtime-timestamps-{ts}.csv"));
                    let csv = format_timestamps_csv(&records);
                    let result = write_private_file(&path, csv.as_bytes()).map(|()| path);
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::ExportFinished {
                            wallet_key: wk_spawn,
                            label: "timestamps CSV",
                            result,
                        });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                if let Some(ref wk) = wallet_key {
                    s.dec_worker(wk);
                }
                show_toast(&w, &format!("Failed to start export worker: {err}"), true);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_export_timestamps_json(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let (wallet_key, dir, records) = match &s.backend {
                ActiveBackend::Demo(mock) => (
                    None,
                    s.registry.root_dir().join("exports"),
                    mock.snapshot().timestamps.clone(),
                ),
                ActiveBackend::Live(live) => (
                    Some(live.entry().storage_key()),
                    live.wallet_exports_dir(),
                    live.timestamps_snapshot(),
                ),
                ActiveBackend::None => return,
            };
            if records.is_empty() {
                show_toast(&w, "No tracked timestamps to export", true);
                return;
            }
            if let Some(ref wk) = wallet_key {
                s.inc_worker(wk);
            }
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            let wk_spawn = wallet_key.clone();
            if let Err(err) = thread::Builder::new()
                .name("koban-export-ts-json".to_string())
                .spawn(move || {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let path = dir.join(format!("koban-dcrtime-timestamps-{ts}.json"));
                    let result = format_timestamps_json(&records, ts as i64)
                        .and_then(|json| write_private_file(&path, json.as_bytes()).map(|()| path));
                    if let Ok(mut g) = events.lock() {
                        g.push(PoliteiaBgEvent::ExportFinished {
                            wallet_key: wk_spawn,
                            label: "timestamps JSON",
                            result,
                        });
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = ui_cb.upgrade() {
                            win.invoke_drain_politeia_events();
                        }
                    });
                })
            {
                if let Some(ref wk) = wallet_key {
                    s.dec_worker(wk);
                }
                show_toast(&w, &format!("Failed to start export worker: {err}"), true);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_delete_timestamp(move |digest| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let prev_selected_digest = usize::try_from(w.get_selected_timestamp_index())
                .ok()
                .and_then(|idx| {
                    s.last_snapshot
                        .as_ref()
                        .and_then(|snap| snap.timestamps.get(idx))
                        .map(|r| r.digest.clone())
                });
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.delete_timestamp(digest.as_str()),
                ActiveBackend::Live(live) => live.delete_timestamp(digest.as_str()),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                let next_selected = prev_selected_digest
                    .as_deref()
                    .filter(|d| !d.eq_ignore_ascii_case(digest.as_str()))
                    .and_then(|d| {
                        snap.timestamps
                            .iter()
                            .position(|r| r.digest.eq_ignore_ascii_case(d))
                    })
                    .and_then(|idx| i32::try_from(idx).ok())
                    .unwrap_or(-1);
                w.set_selected_timestamp_index(next_selected);
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // Security & Tools: Live Verified Backup, Validate, Sign, Verify, Passphrase, Consolidate
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_run_verified_backup(move || {
            let mut s_guard = st.borrow_mut();
            let s = &mut *s_guard;
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    let msg = mock.run_verified_backup();
                    if let Some(snap) = s.snapshot() {
                        sync_ui(&w, &snap, s);
                    }
                    show_toast(&w, &msg, false);
                }
                ActiveBackend::Live(live) => {
                    if s.backup_in_flight {
                        show_toast(&w, "A verified backup is already in progress…", false);
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    let job = live.prepare_verified_backup();
                    s.backup_in_flight = true;
                    s.inc_worker(&wallet_key);
                    let seq = s.session_epoch;
                    let events = Arc::clone(&s.politeia_events);
                    let ui_cb = ui_weak.clone();
                    let wk_spawn = wallet_key.clone();
                    show_toast(&w, "Creating and verifying compacted wallet backup…", false);
                    if let Err(err) = thread::Builder::new()
                        .name("koban-backup".to_string())
                        .spawn(move || {
                            let result = job.execute();
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::BackupFinished {
                                    wallet_key: wk_spawn,
                                    seq,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.backup_in_flight = false;
                        s.dec_worker(&wallet_key);
                        show_toast(&w, &format!("Failed to start backup worker: {err}"), true);
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_rescan_wallet(move |from_input| {
            let mut s_guard = st.borrow_mut();
            let s = &mut *s_guard;
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &mut s.backend {
                ActiveBackend::Demo(mock) => match mock.rescan_wallet(from_input.as_str()) {
                    Ok(msg) => show_toast(&w, &msg, false),
                    Err(err) => show_toast(&w, &err, true),
                },
                ActiveBackend::Live(live) => {
                    if s.rescan_in_flight {
                        show_toast(&w, "A blockchain rescan is already in progress", false);
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    match live.prepare_rescan(from_input.as_str()) {
                        Ok((job, cancel)) => {
                            s.rescan_in_flight = true;
                            s.rescan_cancel = Some(cancel);
                            s.inc_worker(&wallet_key);
                            w.set_rescan_busy(true);
                            let seq = s.session_epoch;
                            let events = Arc::clone(&s.politeia_events);
                            let ui_cb = ui_weak.clone();
                            let wk_spawn = wallet_key.clone();
                            show_toast(
                                &w,
                                "Blockchain rescan started — progress is shown in the sidebar sync indicator",
                                false,
                            );
                            if let Err(err) = thread::Builder::new()
                                .name("koban-manual-rescan".to_string())
                                .spawn(move || {
                                    let result = job.execute();
                                    if let Ok(mut g) = events.lock() {
                                        g.push(PoliteiaBgEvent::WalletRescanFinished {
                                            wallet_key: wk_spawn,
                                            seq,
                                            result,
                                        });
                                    }
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(win) = ui_cb.upgrade() {
                                            win.invoke_drain_politeia_events();
                                        }
                                    });
                                })
                            {
                                s.rescan_in_flight = false;
                                s.rescan_cancel = None;
                                s.dec_worker(&wallet_key);
                                w.set_rescan_busy(false);
                                show_toast(
                                    &w,
                                    &format!("Failed to start rescan worker: {err}"),
                                    true,
                                );
                            }
                        }
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_validate_address(move |addr| {
            let s = st.borrow();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &s.backend {
                ActiveBackend::Live(live) => live.validate_address(addr.as_str()),
                ActiveBackend::Demo(_) => {
                    let trimmed = addr.trim();
                    if trimmed.len() >= 10 && trimmed.starts_with('D') {
                        Ok(format!("Valid Mainnet P2PKH Decred address ({trimmed})"))
                    } else {
                        Err("Invalid Decred address format".to_string())
                    }
                }
                ActiveBackend::None => return,
            };
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_sign_message(move |addr, msg| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &s.backend {
                ActiveBackend::Live(live) if live.is_passport_wallet() => {
                    let prepared = match live.prepare_passport_sign_message(addr.as_str(), msg.as_str()) {
                        Ok(j) => j,
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    let ur_frames = prepared.package().ur_frames.clone();
                    let first_frame = ur_frames.first().cloned().unwrap_or_default();
                    let total_frames = ur_frames.len();
                    let save_label = format!(
                        "Save {} to Airlock / File",
                        prepared.package().suggested_filename
                    );
                    let summary = format!("Signing address: {}", prepared.address());
                    s.passport_session = ActivePassportSession::SignMessage {
                        job: Box::new(prepared),
                        ur_frames,
                        qr_cursor: 0,
                    };
                    open_passport_modal(
                        &w,
                        PassportModalContent {
                            kind: 1,
                            title: "Sign Message on Passport Prime",
                            subtitle: "Air-gapped Decred message signature request (UR:DCR-SIGN-MESSAGE)",
                            summary: &summary,
                            save_label: &save_label,
                            first_frame: &first_frame,
                            total_frames,
                        },
                    );
                }
                ActiveBackend::Live(live) if live.is_airgap_keystone_wallet() => {
                    let prepared =
                        match live.prepare_keystone_sign_message(addr.as_str(), msg.as_str()) {
                            Ok(j) => j,
                            Err(err) => {
                                show_toast(&w, &err, true);
                                return;
                            }
                        };
                    let ur_frames = prepared.package().ur_frames.clone();
                    let first_frame = ur_frames.first().cloned().unwrap_or_default();
                    let total_frames = ur_frames.len();
                    let save_label = format!("Save {}", prepared.package().suggested_filename);
                    let summary = format!("Signing address: {}", prepared.address());
                    s.passport_session = ActivePassportSession::KeystoneSignMessage {
                        job: Box::new(prepared),
                        ur_frames,
                        qr_cursor: 0,
                    };
                    open_passport_modal(
                        &w,
                        PassportModalContent {
                            kind: 1,
                            title: "Sign Message on Keystone 3 Pro",
                            subtitle: "Air-gapped Decred BLAKE-256 message signature (UR:DCR-SIGN-MESSAGE)",
                            summary: &summary,
                            save_label: &save_label,
                            first_frame: &first_frame,
                            total_frames,
                        },
                    );
                }
                ActiveBackend::Live(live) if live.is_hardware_wallet() => {
                    if s.hw_op_in_flight {
                        show_toast(
                            &w,
                            "A hardware wallet operation is already in progress",
                            false,
                        );
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    let vendor = live.hardware_vendor().map(str::to_string);
                    let job = match live.prepare_sign_message_hardware(addr.as_str(), msg.as_str())
                    {
                        Ok(j) => j,
                        Err(err) => {
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    s.hw_op_in_flight = true;
                    s.inc_worker(&wallet_key);
                    let seq = s.session_epoch;
                    let events = Arc::clone(&s.politeia_events);
                    let ui_cb = ui_weak.clone();
                    let wk_spawn = wallet_key.clone();
                    show_toast(
                        &w,
                        "Confirm and sign message on your hardware wallet…",
                        false,
                    );
                    if let Err(err) = thread::Builder::new()
                        .name("koban-hw-sign-msg".to_string())
                        .spawn(move || {
                            let result = connect_matching_hardware(vendor.as_deref())
                                .and_then(|dev| job.execute(dev.as_ref()));
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::HardwareSignMsgFinished {
                                    wallet_key: wk_spawn,
                                    seq,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.hw_op_in_flight = false;
                        s.dec_worker(&wallet_key);
                        show_toast(
                            &w,
                            &format!("Failed to start hardware sign worker: {err}"),
                            true,
                        );
                    }
                }
                ActiveBackend::Live(live) => match live.sign_message(addr.as_str(), msg.as_str()) {
                    Ok(sig) => {
                        w.set_last_signature(sig.into());
                        show_toast(&w, "Message signed — click the signature to copy", false);
                    }
                    Err(err) => {
                        if err.contains("Unlock wallet") {
                            w.set_show_unlock_modal(true);
                        }
                        show_toast(&w, &err, true);
                    }
                },
                ActiveBackend::Demo(_) => {
                    if addr.trim().is_empty() || msg.trim().is_empty() {
                        show_toast(
                            &w,
                            "Enter both a wallet address and a message to sign",
                            true,
                        );
                    } else {
                        w.set_last_signature("H8DemoSignatureBase64PreviewForDecredKoban==".into());
                        show_toast(&w, "Message signed — click the signature to copy", false);
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_verify_message(move |addr, msg, sig| {
            let s = st.borrow();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match &s.backend {
                ActiveBackend::Live(live) => {
                    match live.verify_message(addr.as_str(), msg.as_str(), sig.as_str()) {
                        Ok(true) => {
                            show_toast(&w, "Valid signature — message matches address", false)
                        }
                        Ok(false) => show_toast(&w, "Signature does NOT match this address", true),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Demo(_) => {
                    if addr.trim().is_empty() || sig.trim().is_empty() {
                        show_toast(&w, "Enter address, message, and Base64 signature", true);
                    } else {
                        show_toast(&w, "Demo preview: signature syntax valid", false);
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_change_passphrase(move |old_p, new1, new2| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if new1 != new2 {
                show_toast(&w, "New passphrases do not match", true);
                return;
            }
            match &mut s.backend {
                ActiveBackend::Live(live) => {
                    match live.change_private_passphrase(old_p.as_str(), new1.as_str()) {
                        Ok(msg) => show_toast(&w, msg, false),
                        Err(err) => show_toast(&w, &err, true),
                    }
                }
                ActiveBackend::Demo(_) => {
                    if new1.len() < 4 {
                        show_toast(&w, "New passphrase must be at least 4 characters", true);
                    } else {
                        show_toast(&w, "Demo passphrase updated", false);
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_optimize_utxos(move |mode_code| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            if mode_code < 0 {
                show_toast(
                    &w,
                    "Enable the address-linkage confirmation toggle before sweeping across distinct non-mixed addresses",
                    true,
                );
                return;
            }
            let mode = UtxoConsolidationMode::from_code(mode_code);
            match &s.backend {
                ActiveBackend::Live(live) => {
                    if s.consolidate_in_flight {
                        show_toast(&w, "UTXO optimization is already in progress…", false);
                        return;
                    }
                    let wallet_key = live.entry().storage_key();
                    let job = match live.prepare_consolidate_utxos(mode, 50) {
                        Ok(j) => j,
                        Err(err) => {
                            if err.contains("Unlock wallet") {
                                w.set_show_unlock_modal(true);
                            }
                            show_toast(&w, &err, true);
                            return;
                        }
                    };
                    s.consolidate_in_flight = true;
                    s.inc_worker(&wallet_key);
                    let seq = s.session_epoch;
                    let events = Arc::clone(&s.politeia_events);
                    let ui_cb = ui_weak.clone();
                    let wk_spawn = wallet_key.clone();
                    show_toast(&w, "Consolidating qualifying non-mixed UTXOs…", false);
                    if let Err(err) = thread::Builder::new()
                        .name("koban-consolidate".to_string())
                        .spawn(move || {
                            let result = job.execute();
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::ConsolidationFinished {
                                    wallet_key: wk_spawn,
                                    seq,
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.consolidate_in_flight = false;
                        s.dec_worker(&wallet_key);
                        show_toast(
                            &w,
                            &format!("Failed to start UTXO consolidation worker: {err}"),
                            true,
                        );
                    }
                }
                ActiveBackend::Demo(_) => {
                    let msg = match mode {
                        UtxoConsolidationMode::SameAddress => {
                            "Demo: no reused-address UTXOs need consolidation (mixed StakeShuffle outputs protected)"
                        }
                        UtxoConsolidationMode::UnmixableDust => {
                            "Demo: no unmixable dust (< 0.00265 DCR) in unmixed account (mixed outputs protected)"
                        }
                        UtxoConsolidationMode::FullNonMixed => {
                            "Demo: non-mixed UTXO set is already compact (mixed StakeShuffle outputs excluded)"
                        }
                    };
                    show_toast(&w, msg, false);
                }
                ActiveBackend::None => {}
            }
        });
    }

    // Settings & Diagnostics callbacks (M6: Managed dcroxide, External RPC, Built-In Arti Tor, SOCKS5, Rates, Logs)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_sync_mode(move |code| {
            let mode = match code {
                1 => SyncBackendMode::ManagedDcroxide,
                2 => SyncBackendMode::ExternalRpc,
                _ => SyncBackendMode::Spv,
            };
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.set_sync_mode(mode).to_string()),
                ActiveBackend::Live(live) => live.set_sync_mode(mode),
                ActiveBackend::None => {
                    s.settings.sync_mode = mode;
                    w.set_sync_backend_label(sync_backend_display_label(mode).into());
                    s.save_settings_or_toast(&w);
                    return;
                }
            };
            if res.is_ok() {
                s.settings.sync_mode = mode;
                w.set_sync_backend_label(sync_backend_display_label(mode).into());
                s.save_settings_or_toast(&w);
            }
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_tor_mode(move |code| {
            let mode = match code {
                1 => TorMode::BuiltInArti,
                2 => TorMode::ExternalSocks5,
                _ => TorMode::Direct,
            };
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.set_tor_mode(mode).to_string()),
                ActiveBackend::Live(live) => live.set_tor_mode(mode),
                ActiveBackend::None => {
                    s.settings.tor_mode = mode;
                    s.save_settings_or_toast(&w);
                    return;
                }
            };
            if res.is_ok() {
                s.settings.tor_mode = mode;
                s.save_settings_or_toast(&w);
            }
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_apply_socks5_addr(move |addr| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Live(live) => live.set_socks5_addr(addr.as_str()),
                ActiveBackend::Demo(_) => Ok(format!("Demo SOCKS5 proxy set to {}", addr.trim())),
                ActiveBackend::None => Ok(format!("SOCKS5 proxy saved ({})", addr.trim())),
            };
            if res.is_ok() {
                s.settings.socks5_addr = addr.trim().to_string();
                s.save_settings_or_toast(&w);
            }
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_apply_external_rpc(move |addr, user, pass, cert| {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Live(live) => live.set_external_rpc(
                    addr.as_str(),
                    user.as_str(),
                    pass.as_str(),
                    cert.as_str(),
                ),
                ActiveBackend::Demo(_) => Ok(format!("Demo External RPC set to {}", addr.trim())),
                ActiveBackend::None => Ok(format!("External RPC saved ({})", addr.trim())),
            };
            if res.is_ok() {
                s.settings.external_rpc_addr = addr.trim().to_string();
                s.settings.external_rpc_user = user.trim().to_string();
                s.settings.external_rpc_cert_path = cert.trim().to_string();
                s.save_settings_or_toast(&w);
            }
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap, &mut s);
            }
            match res {
                Ok(msg) => show_toast(&w, &msg, false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_block_explorer(move |code| {
            let explorer = match code {
                1 => BlockExplorer::DcrdataOrg,
                _ => BlockExplorer::DataDcrPw,
            };
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            s.settings.block_explorer = explorer;
            s.save_settings_or_toast(&w);
            let msg = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.set_block_explorer(explorer),
                ActiveBackend::Live(live) => live.set_block_explorer(explorer),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                sync_ui(&w, &snap, &mut s);
            }
            show_toast(&w, msg, false);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_tor_isolation(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.toggle_tor_isolation()),
                ActiveBackend::Live(live) => live.toggle_tor_isolation(),
                ActiveBackend::None => return,
            };
            match res {
                Ok(msg) => {
                    if let Some(snap) = s.snapshot() {
                        s.settings.tor_isolation = snap.network.tor_isolation;
                        s.save_settings_or_toast(&w);
                        sync_ui(&w, &snap, &mut s);
                    }
                    show_toast(&w, msg, false);
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_strict_privacy(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let msg = match &mut s.backend {
                ActiveBackend::Demo(mock) => mock.toggle_strict_privacy(),
                ActiveBackend::Live(live) => live.toggle_strict_privacy(),
                ActiveBackend::None => return,
            };
            if let Some(snap) = s.snapshot() {
                s.settings.strict_privacy = snap.network.strict_privacy;
                s.save_settings_or_toast(&w);
                if !snap.network.strict_privacy {
                    maybe_auto_refresh_rate(&ui_weak, &mut s, true);
                }
                sync_ui(&w, &snap, &mut s);
            }
            show_toast(&w, msg, false);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_refresh_rate(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let currency = s.settings.fiat_currency;
            if currency == FiatCurrency::Off {
                show_toast(&w, "Fiat display currency is set to Off", false);
                return;
            }
            match &s.backend {
                ActiveBackend::Demo(_) => {
                    let rate = demo_rate_minor_for(currency);
                    show_toast(
                        &w,
                        &format!(
                            "Demo DCR/{} spot rate: {}",
                            currency.code(),
                            currency.format_compact(Atoms(100_000_000), rate)
                        ),
                        false,
                    );
                }
                ActiveBackend::None => {
                    show_toast(&w, "No wallet open", true);
                }
                ActiveBackend::Live(_) => match spawn_bg_rate_refresh(&ui_weak, &mut s, false) {
                    Ok(true) => show_toast(
                        &w,
                        &format!("Refreshing DCR/{} spot rate…", currency.code()),
                        false,
                    ),
                    Ok(false) => show_toast(&w, "Rate refresh already in progress…", false),
                    Err(err) => show_toast(&w, &err, true),
                },
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_refresh_logs(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let lines = match &mut s.backend {
                ActiveBackend::Live(live) => live.diagnostic_logs(),
                ActiveBackend::Demo(_) => vec![
                    "[demo] SPV mock session active (8 peers)".to_string(),
                    "[demo] Open a live wallet to inspect real SPV, Arti Tor, or dcroxide logs."
                        .to_string(),
                ],
                ActiveBackend::None => vec!["No wallet session open.".to_string()],
            };
            w.set_diagnostic_logs(lines.join("\n").into());
            show_toast(&w, "Refreshed network & node diagnostics", false);
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_dismiss_toast(move || {
            if let Some(w) = ui_weak.upgrade() {
                w.set_toast_visible(false);
            }
        });
    }

    // Live Receive Request Amount -> updates ?amount= Payment URI & Branded QR (#9A)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_receive_amount_changed(move |amt_input| {
            let mut s = st.borrow_mut();
            s.receive_request_amount = amt_input.trim().to_string();
            if let Some(w) = ui_weak.upgrade() {
                let addr = w.get_receive_address().to_string();
                refresh_receive_qr_and_uri(&w, &addr, &mut s);
            }
        });
    }

    // Export High-Resolution Branded Receive QR (768x768 PNG or scalable SVG)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_save_receive_qr(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let (addr, uri, theme, fallback_root) = {
                let s = st.borrow();
                let addr = w.get_receive_address().trim().to_string();
                let uri_prop = w.get_receive_payment_uri().trim().to_string();
                let uri = if uri_prop.is_empty() {
                    build_receive_payment_uri(&addr, &s.receive_request_amount)
                } else {
                    uri_prop
                };
                let theme = ThemeMode::from_ui_code(w.global::<Theme>().get_theme_mode());
                let fallback_root = s.registry.root_dir().to_path_buf();
                (addr, uri, theme, fallback_root)
            };
            if addr.is_empty() {
                show_toast(&w, "No Receive address available to export yet", true);
                return;
            }
            let default_name = suggested_qr_filename(&addr, &uri);
            let initial_dir = default_qr_export_dir(&fallback_root);
            let fallback_dir = fallback_root.join("qr-codes");
            let ui_cb = ui_weak.clone();

            if let Err(err) = thread::Builder::new()
                .name("koban-save-qr".to_string())
                .spawn(move || {
                    let chosen = save_file_dialog(
                        "Save Decred Receive QR Code (.png or .svg)",
                        &initial_dir,
                        &fallback_dir,
                        &default_name,
                    );
                    let outcome: Result<Option<PathBuf>, String> = match chosen {
                        Ok(Some(mut target)) => {
                            if target.extension().is_none() {
                                target.set_extension("png");
                            }
                            if let Some(parent) = target.parent()
                                && !parent.as_os_str().is_empty()
                                && let Err(err) = fs::create_dir_all(parent)
                            {
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(win) = ui_cb.upgrade() {
                                        show_toast(
                                            &win,
                                            &format!("Failed to create QR output directory: {err}"),
                                            true,
                                        );
                                    }
                                });
                                return;
                            }
                            let is_svg = target
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("svg"));
                            let render_res = if is_svg {
                                build_branded_qr_svg(&uri, theme).map(String::into_bytes)
                            } else {
                                render_branded_qr_png(&uri, theme).map(|(png, _)| png)
                            };
                            render_res.and_then(|payload| {
                                fs::write(&target, &payload)
                                    .map(|()| Some(target))
                                    .map_err(|err| format!("Failed to save QR image: {err}"))
                            })
                        }
                        Ok(None) => Ok(None),
                        Err(err) => Err(err),
                    };

                    let _ = slint::invoke_from_event_loop(move || {
                        let Some(win) = ui_cb.upgrade() else {
                            return;
                        };
                        match outcome {
                            Ok(Some(saved_path)) => {
                                let display_name = saved_path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .map(str::to_string)
                                    .unwrap_or_else(|| saved_path.display().to_string());
                                show_toast(
                                    &win,
                                    &format!("Saved Receive QR to {display_name}"),
                                    false,
                                );
                            }
                            Ok(None) => {}
                            Err(err) => show_toast(&win, &err, true),
                        }
                    });
                })
            {
                show_toast(
                    &w,
                    &format!("Failed to start QR export worker: {err}"),
                    true,
                );
            }
        });
    }

    // Ctrl+K Floating Frosted-Glass Command Palette (#5)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_command_palette(move || {
            let mut s = st.borrow_mut();
            if let Some(w) = ui_weak.upgrade() {
                refresh_command_palette(&w, &mut s, "");
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_command_query_changed(move |q| {
            let mut s = st.borrow_mut();
            if let Some(w) = ui_weak.upgrade() {
                refresh_command_palette(&w, &mut s, q.as_str());
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_execute_command(move |idx| {
            let action = {
                let s = st.borrow();
                usize::try_from(idx)
                    .ok()
                    .and_then(|i| s.command_actions.get(i).cloned())
            };
            let Some(action) = action else {
                return;
            };
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            match action {
                CommandPaletteAction::PrefillSendUri(raw) => {
                    let mut handle = w.clone_strong();
                    apply_payment_uri_to_composer(
                        &mut handle,
                        &raw,
                        "Loaded payment details into Send DCR composer",
                    );
                    let recipient = w.get_send_recipient_input();
                    let s = st.borrow();
                    apply_send_recipient_validation(&w, &s, recipient.as_str());
                }
                CommandPaletteAction::SearchTx(hash) => {
                    w.invoke_search_changed(hash.into());
                    w.set_tx_sub_mode(0);
                    w.set_active_route(1);
                }
                CommandPaletteAction::VerifyDigest(digest) => {
                    w.set_verify_input(digest.clone().into());
                    w.set_active_route(6);
                    w.invoke_submit_verify(digest.into());
                }
                CommandPaletteAction::OpenTxSubMode(mode) => {
                    w.set_tx_sub_mode(mode);
                    w.set_active_route(1);
                }
                CommandPaletteAction::CopyFreshReceive => {
                    w.invoke_new_receive_address();
                    w.invoke_copy_address();
                }
                CommandPaletteAction::SaveReceiveQr => {
                    w.set_tx_sub_mode(2);
                    w.set_active_route(1);
                    w.invoke_save_receive_qr();
                }
                CommandPaletteAction::BuyTicket => {
                    w.set_active_route(3);
                    let count_str = w.get_buy_ticket_count();
                    w.invoke_preview_buy_tickets(count_str);
                }
                CommandPaletteAction::ToggleMask => {
                    w.invoke_toggle_hide_balances();
                }
                CommandPaletteAction::ToggleLock => {
                    w.invoke_toggle_lock();
                }
                CommandPaletteAction::RunBackup => {
                    w.invoke_run_verified_backup();
                }
                CommandPaletteAction::ToggleRail => {
                    w.set_rail_collapsed(!w.get_rail_collapsed());
                }
                CommandPaletteAction::SetTheme(target) => {
                    w.invoke_set_theme_mode(target.ui_code());
                    show_toast(
                        &w,
                        &format!("Switched appearance to {}", target.display_name()),
                        false,
                    );
                }
                CommandPaletteAction::OpenLauncher => {
                    w.invoke_regenerate_seed();
                    w.set_show_launcher(true);
                }
                CommandPaletteAction::OpenContacts => {
                    w.invoke_open_contacts_modal();
                }
                CommandPaletteAction::ToggleBuiltinTor => {
                    let next_mode = if w.get_tor_mode() == 1 { 0 } else { 1 };
                    w.invoke_set_tor_mode(next_mode);
                }
                CommandPaletteAction::ExportStakingCsv => {
                    w.invoke_export_staking_income_csv();
                }
                CommandPaletteAction::SwitchWallet(wallet_idx) => {
                    w.invoke_open_wallet(wallet_idx);
                }
                CommandPaletteAction::GoRoute(route) => {
                    w.set_active_route(route);
                }
            }
        });
    }

    // Receive account selector, fiat toggle, memo builder & Copy QR Image
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_select_receive_account(move |acct_idx| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let requested = (acct_idx >= 0).then_some(acct_idx as u32);
            let targets_mixed = requested.is_some_and(|req| {
                s.last_snapshot.as_ref().is_some_and(|sn| {
                    sn.accounts.iter().any(|a| {
                        a.index == req
                            && (a.role == AccountRole::Mixed
                                || a.name.eq_ignore_ascii_case("mixed"))
                    })
                })
            });
            if targets_mixed {
                show_toast(
                    &w,
                    "Direct deposits to the mixed account are blocked to protect StakeShuffle privacy",
                    true,
                );
                return;
            }
            s.receive_account_override = requested;
            let (addr, label, resolved) = backend_active_receive_address(&s);
            let (pre, mid, suf) = split_address_for_display(&addr);
            w.set_receive_address(addr.as_str().into());
            w.set_receive_address_prefix(pre.into());
            w.set_receive_address_middle(mid.into());
            w.set_receive_address_suffix(suf.into());
            w.set_receive_account_label(label.into());
            w.set_receive_target_account(resolved as i32);
            refresh_receive_qr_and_uri(&w, &addr, &mut s);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_receive_fiat_mode(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let rate = s
                .last_snapshot
                .as_ref()
                .map_or(0, |sn| active_fiat_rate_minor(&s, sn));
            let currency = s.settings.fiat_currency;
            if !s.receive_fiat_mode && (currency == FiatCurrency::Off || rate <= 0) {
                show_toast(&w, "Live fiat exchange rate is unavailable", true);
                return;
            }
            let cur_raw = s.receive_request_amount.trim().to_string();
            let converted = if cur_raw.is_empty() {
                String::new()
            } else if s.receive_fiat_mode {
                currency
                    .parse_input_to_atoms(&cur_raw, rate)
                    .map(|a| a.format_input())
                    .unwrap_or_default()
            } else {
                Atoms::parse_dcr(&cur_raw)
                    .map(|a| currency.format_plain_value(a, rate))
                    .unwrap_or_default()
            };
            s.receive_fiat_mode = !s.receive_fiat_mode;
            w.set_receive_fiat_mode(s.receive_fiat_mode);
            if !cur_raw.is_empty() {
                s.receive_request_amount.clone_from(&converted);
                w.set_receive_request_amount(converted.into());
            }
            let addr = w.get_receive_address().to_string();
            refresh_receive_qr_and_uri(&w, &addr, &mut s);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_receive_memo_changed(move |memo| {
            let mut s = st.borrow_mut();
            s.receive_memo = memo.to_string();
            if let Some(w) = ui_weak.upgrade() {
                let addr = w.get_receive_address().to_string();
                refresh_receive_qr_and_uri(&w, &addr, &mut s);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_copy_receive_qr_image(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            match copy_receive_qr_image_to_clipboard(&w, &mut s) {
                Ok(()) => show_toast(&w, "Receive QR image copied to clipboard", false),
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }

    // Send DCR QR Scanner (webcam + QR image file fallback)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_send_qr_scanner(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            start_webcam_qr_scanner(&ui_weak, &w, &mut s, WebcamScanTarget::SendComposer);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_pick_send_qr_image(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            s.stop_webcam_scanner();
            w.set_show_webcam_scanner(false);
            spawn_qr_image_import(
                &ui_weak,
                &w,
                &s,
                "Choose Decred Payment QR Image",
                WebcamScanTarget::SendComposer,
            );
        });
    }

    // Local Address Book / Contacts
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_contacts_modal(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let s = st.borrow();
            sync_contacts_model(&w, &s);
            w.set_show_contacts_modal(true);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_upsert_contact(move |label, address, note| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => {
                    mock.upsert_contact(label.as_str(), address.as_str(), note.as_str())
                }
                ActiveBackend::Live(live) => {
                    live.upsert_contact(label.as_str(), address.as_str(), note.as_str())
                }
                ActiveBackend::None => return,
            };
            match res {
                Ok(saved) => {
                    w.set_contact_label_input(SharedString::new());
                    w.set_contact_address_input(SharedString::new());
                    w.set_contact_note_input(SharedString::new());
                    sync_contacts_model(&w, &s);
                    if let Some(snap) = s.last_snapshot.clone() {
                        sync_recent_tx_model(&snap, &mut s);
                        sync_transactions_model(&w, &snap, &mut s);
                    }
                    show_toast(&w, &format!("Saved contact \"{}\"", saved.label), false);
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_delete_contact(move |address| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.delete_contact(address.as_str())),
                ActiveBackend::Live(live) => live.delete_contact(address.as_str()),
                ActiveBackend::None => return,
            };
            match res {
                Ok(true) => {
                    sync_contacts_model(&w, &s);
                    if let Some(snap) = s.last_snapshot.clone() {
                        sync_recent_tx_model(&snap, &mut s);
                        sync_transactions_model(&w, &snap, &mut s);
                    }
                    show_toast(&w, "Removed contact from local address book", false);
                }
                Ok(false) => {}
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_pick_contact_recipient(move |address| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            w.set_send_recipient_input(address.clone());
            w.set_tx_sub_mode(1);
            w.set_active_route(1);
            w.set_matched_contacts(ModelRc::new(VecModel::<ContactRow>::default()));
            let s = st.borrow();
            apply_send_recipient_validation(&w, &s, address.as_str());
            refresh_send_amount_and_inline_fee(&w, &s);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_save_address_as_contact(move |address| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let s = st.borrow();
            let existing = backend_contacts(&s)
                .into_iter()
                .find(|c| c.address.eq_ignore_ascii_case(address.as_str()));
            if let Some(c) = existing {
                w.set_contact_label_input(c.label.into());
                w.set_contact_note_input(c.note.into());
            } else {
                w.set_contact_label_input(SharedString::new());
                w.set_contact_note_input(SharedString::new());
            }
            w.set_contact_address_input(address);
            sync_contacts_model(&w, &s);
            w.set_show_contacts_modal(true);
        });
    }

    // Coin Control UTXO Selection & Freeze
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_select_utxo(move |outpoint_key| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let key = outpoint_key.to_ascii_lowercase();
            let is_frozen = s
                .cached_utxos
                .iter()
                .any(|u| u.outpoint_key.eq_ignore_ascii_case(&key) && u.frozen);
            if is_frozen {
                show_toast(&w, "Unfreeze this UTXO before selecting it to spend", true);
                return;
            }
            if !s.selected_utxos.remove(&key) {
                s.selected_utxos.insert(key);
            }
            sync_utxos_model(&w, &mut s);
            refresh_send_amount_and_inline_fee(&w, &s);
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_freeze_utxo(move |outpoint_key| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.toggle_freeze_utxo(outpoint_key.as_str())),
                ActiveBackend::Live(live) => live.toggle_freeze_utxo(outpoint_key.as_str()),
                ActiveBackend::None => return,
            };
            match res {
                Ok(now_frozen) => {
                    if now_frozen {
                        s.selected_utxos.remove(&outpoint_key.to_ascii_lowercase());
                    }
                    refresh_cached_utxos(&mut s);
                    sync_utxos_model(&w, &mut s);
                    refresh_send_amount_and_inline_fee(&w, &s);
                    show_toast(
                        &w,
                        if now_frozen {
                            "UTXO frozen — excluded from spending until unfrozen"
                        } else {
                            "UTXO unfrozen — available for spending"
                        },
                        false,
                    );
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_clear_coin_control(move || {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            s.selected_utxos.clear();
            sync_utxos_model(&w, &mut s);
            refresh_send_amount_and_inline_fee(&w, &s);
        });
    }

    // Local Private Transaction Notes & Clickable Overview Activity -> Tx Detail
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_save_tx_note(move |txid, note| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            let res = match &mut s.backend {
                ActiveBackend::Demo(mock) => Ok(mock.set_tx_note(txid.as_str(), note.as_str())),
                ActiveBackend::Live(live) => live.set_tx_note(txid.as_str(), note.as_str()),
                ActiveBackend::None => return,
            };
            match res {
                Ok(saved) => {
                    w.set_tx_note_draft(saved.as_str().into());
                    if let Some(snap) = s.last_snapshot.clone() {
                        sync_recent_tx_model(&snap, &mut s);
                        sync_transactions_model(&w, &snap, &mut s);
                    }
                    show_toast(
                        &w,
                        if saved.is_empty() {
                            "Cleared private transaction note"
                        } else {
                            "Saved private local transaction note"
                        },
                        false,
                    );
                }
                Err(err) => show_toast(&w, &err, true),
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_tx_detail(move |txid| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let mut s = st.borrow_mut();
            s.selected_txid = txid.to_string();
            s.tx_search_query.clear();
            s.pending_search_query.clear();
            s.search_debounce_timer.stop();
            s.tx_active_filter = 0;
            w.set_tx_active_filter(0);
            w.set_selected_txid(txid.clone());
            w.set_tx_sub_mode(0);
            w.set_active_route(1);
            let note = match &s.backend {
                ActiveBackend::Demo(mock) => mock.tx_note(txid.as_str()).unwrap_or_default(),
                ActiveBackend::Live(live) => live.tx_note(txid.as_str()).unwrap_or_default(),
                ActiveBackend::None => String::new(),
            };
            w.set_tx_note_draft(note.into());
            if let Some(snap) = s.last_snapshot.clone() {
                sync_transactions_model(&w, &snap, &mut s);
            }
        });
    }

    // Overview "First 5 Minutes" onboarding dismiss
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_dismiss_onboarding(move || {
            let mut s = st.borrow_mut();
            s.settings.onboarding_dismissed = true;
            if let Some(w) = ui_weak.upgrade() {
                w.set_show_onboarding(false);
                s.save_settings_or_toast(&w);
            }
        });
    }

    // Governance proposal link on proposals.decred.org
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_open_proposal_web(move |token| {
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let strict = st.borrow().settings.strict_privacy;
            if strict {
                show_toast(
                    &w,
                    "External Politeia links are disabled in Strict Privacy Mode",
                    true,
                );
                return;
            }
            let clean = token.trim();
            if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                show_toast(&w, "Invalid Politeia proposal token", true);
                return;
            }
            let url = format!("https://proposals.decred.org/record/{clean}");
            match webbrowser::open(&url) {
                Ok(()) => show_toast(&w, "Opened proposal on proposals.decred.org", false),
                Err(err) => show_toast(&w, &format!("Could not open browser: {err}"), true),
            }
        });
    }

    // Staking Income CSV Export (off-thread)
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_export_staking_income_csv(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            let currency = s.settings.fiat_currency;
            let rate = s
                .last_snapshot
                .as_ref()
                .map_or(0, |sn| active_fiat_rate_minor(&s, sn));
            let events = Arc::clone(&s.politeia_events);
            let ui_cb = ui_weak.clone();
            match &s.backend {
                ActiveBackend::Live(live) => {
                    let wallet_key = live.entry().storage_key();
                    let job = live.prepare_export_staking_income_csv(currency, rate);
                    s.inc_worker(&wallet_key);
                    let wk_spawn = wallet_key.clone();
                    if let Err(err) = thread::Builder::new()
                        .name("koban-export-staking-csv".to_string())
                        .spawn(move || {
                            let result = job.execute();
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::ExportFinished {
                                    wallet_key: Some(wk_spawn),
                                    label: "Staking Income CSV",
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        s.dec_worker(&wallet_key);
                        show_toast(
                            &w,
                            &format!("Failed to start Staking CSV export worker: {err}"),
                            true,
                        );
                    }
                }
                ActiveBackend::Demo(mock) => {
                    let dir = s.registry.root_dir().join("exports");
                    let txs = mock.snapshot().transactions.clone();
                    if let Err(err) = thread::Builder::new()
                        .name("koban-export-staking-csv".to_string())
                        .spawn(move || {
                            let ts = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let path = dir.join(format!("koban-demo-staking-income-{ts}.csv"));
                            let csv = format_staking_income_csv(&txs, currency, rate);
                            let result = write_private_file(&path, csv.as_bytes()).map(|()| path);
                            if let Ok(mut g) = events.lock() {
                                g.push(PoliteiaBgEvent::ExportFinished {
                                    wallet_key: None,
                                    label: "Staking Income CSV",
                                    result,
                                });
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(win) = ui_cb.upgrade() {
                                    win.invoke_drain_politeia_events();
                                }
                            });
                        })
                    {
                        show_toast(
                            &w,
                            &format!("Failed to start Staking CSV export worker: {err}"),
                            true,
                        );
                    }
                }
                ActiveBackend::None => {}
            }
        });
    }

    // Quick Send / Receive shortcuts from Accounts cards
    {
        let ui_weak = ui.as_weak();
        ui.on_send_from_account(move |acct_idx| {
            if let Some(w) = ui_weak.upgrade() {
                w.invoke_select_send_account(acct_idx);
                w.set_tx_sub_mode(1);
                w.set_active_route(1);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_receive_to_account(move |acct_idx| {
            if let Some(w) = ui_weak.upgrade() {
                w.invoke_select_receive_account(acct_idx);
                w.set_tx_sub_mode(2);
                w.set_active_route(1);
            }
        });
    }

    // Settings: Display Currency, Idle Auto-Lock, Hide on Unfocus, User Activity
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_fiat_currency(move |code| {
            let currency = FiatCurrency::from_ui_code(code);
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            s.settings.fiat_currency = currency;
            if currency == FiatCurrency::Off {
                s.send_fiat_mode = false;
                s.receive_fiat_mode = false;
                w.set_send_fiat_mode(false);
                w.set_receive_fiat_mode(false);
            }
            if s.fiat_rate_currency != currency {
                s.fiat_rate_currency = currency;
                s.fiat_rate_minor = 0;
            }
            w.set_fiat_currency_code(currency.ui_code());
            w.set_fiat_currency_label(currency.code().into());
            s.save_settings_or_toast(&w);
            if currency != FiatCurrency::Off && !s.settings.strict_privacy {
                maybe_auto_refresh_rate(&ui_weak, &mut s, true);
            }
            if let Some(snap) = s.last_snapshot.clone() {
                sync_ui(&w, &snap, &mut s);
            }
            refresh_send_amount_and_inline_fee(&w, &s);
            let addr = w.get_receive_address().to_string();
            refresh_receive_qr_and_uri(&w, &addr, &mut s);
            show_toast(
                &w,
                if currency == FiatCurrency::Off {
                    "Display currency set to DCR only (fiat hidden)"
                } else {
                    "Updated display currency"
                },
                false,
            );
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_set_auto_lock(move |code| {
            let mins = auto_lock_code_to_minutes(code);
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            s.settings.auto_lock_minutes = mins;
            if let Ok(mut g) = s.last_user_activity.lock() {
                *g = Instant::now();
            }
            w.set_auto_lock_code(auto_lock_minutes_to_code(mins));
            s.save_settings_or_toast(&w);
            show_toast(
                &w,
                &if mins == 0 {
                    "Idle auto-lock disabled".to_string()
                } else {
                    format!("Idle auto-lock set to {mins} minutes")
                },
                false,
            );
        });
    }
    {
        let ui_weak = ui.as_weak();
        let st = Rc::clone(state);
        ui.on_toggle_hide_on_unfocus(move || {
            let mut s = st.borrow_mut();
            let Some(w) = ui_weak.upgrade() else {
                return;
            };
            s.settings.hide_balances_on_unfocus = !s.settings.hide_balances_on_unfocus;
            let enabled = s.settings.hide_balances_on_unfocus;
            w.set_hide_on_unfocus(enabled);
            if !enabled {
                w.set_unfocus_masked(false);
            }
            s.save_settings_or_toast(&w);
            show_toast(
                &w,
                if enabled {
                    "Balances will automatically mask when Koban loses window focus"
                } else {
                    "Auto-mask on window unfocus disabled"
                },
                false,
            );
        });
    }
    {
        let activity_ref = Arc::clone(&state.borrow().last_user_activity);
        ui.on_note_user_activity(move || {
            if let Ok(mut g) = activity_ref.lock() {
                *g = Instant::now();
            }
        });
    }
}

fn step_ticket_count_str(raw: &str, delta: i32, max_cap: u32) -> u32 {
    let cur = parse_ticket_count(raw).unwrap_or(1);
    let next = if delta < 0 {
        cur.saturating_sub(delta.unsigned_abs())
    } else {
        cur.saturating_add(delta.unsigned_abs())
    };
    next.clamp(1, max_cap.max(1))
}

fn apply_ticket_preview_to_ui(
    w: &MainWindow,
    preview: &TicketPurchasePreview,
    hide_balances: bool,
) {
    w.set_confirm_ticket_count(preview.count as i32);
    w.set_confirm_ticket_price(format!("{} DCR each", preview.ticket_price.format_short()).into());
    w.set_confirm_ticket_total(format!("{} DCR", preview.total_ticket_cost.format_short()).into());
    w.set_confirm_ticket_account(preview.source_account_name.clone().into());
    w.set_confirm_ticket_available(
        format!("{} DCR", preview.available_balance.format_short()).into(),
    );
    w.set_confirm_ticket_vsp(preview.vsp_label.clone().into());
    w.set_confirm_ticket_max(preview.max_affordable as i32);
    w.set_confirm_ticket_mixing(preview.mixing_enabled);
    if let Some(ref err_msg) = preview.validation_error {
        let displayed = if hide_balances
            && (err_msg.contains("DCR")
                || err_msg.contains("UTXO")
                || err_msg.contains("affordable")
                || err_msg.contains("spendable")
                || err_msg.contains("unmixed"))
        {
            format!(
                "Insufficient spendable funds in \"{}\" for {} ticket(s) (unhide balances to view exact figures)",
                preview.source_account_name, preview.count
            )
        } else {
            err_msg.clone()
        };
        w.set_confirm_ticket_error(displayed.into());
        w.set_confirm_ticket_valid(false);
    } else if preview.total_ticket_cost.0 > preview.available_balance.0 {
        let err_msg = if hide_balances {
            format!(
                "Insufficient spendable balance in \"{}\" for {} ticket(s) (unhide balances to view exact figures)",
                preview.source_account_name, preview.count
            )
        } else if preview.max_affordable == 0 {
            format!(
                "Insufficient spendable balance in \"{}\" ({} DCR available, {} DCR needed per ticket)",
                preview.source_account_name,
                preview.available_balance.format_short(),
                preview.ticket_price.format_short(),
            )
        } else {
            format!(
                "Insufficient spendable balance in \"{}\" for {} tickets — up to {} affordable ({} DCR available)",
                preview.source_account_name,
                preview.count,
                preview.max_affordable,
                preview.available_balance.format_short(),
            )
        };
        w.set_confirm_ticket_error(err_msg.into());
        w.set_confirm_ticket_valid(false);
    } else {
        w.set_confirm_ticket_error(SharedString::new());
        w.set_confirm_ticket_valid(true);
    }
}

fn refresh_ticket_confirm_modal(w: &MainWindow, s: &mut AppState, raw: &str) {
    let count = match parse_ticket_count(raw) {
        Ok(c) => c,
        Err(msg) => {
            w.set_confirm_ticket_count(0);
            w.set_confirm_ticket_total("—".into());
            w.set_confirm_ticket_error(msg.into());
            w.set_confirm_ticket_valid(false);
            s.pending_ticket_purchase = None;
            return;
        }
    };
    let preview_res = match &s.backend {
        ActiveBackend::Demo(mock) => mock.preview_buy_tickets(count),
        ActiveBackend::Live(live) => live.preview_buy_tickets(count),
        ActiveBackend::None => return,
    };
    match preview_res {
        Ok(preview) => {
            w.set_buy_ticket_count(preview.count.to_string().into());
            apply_ticket_preview_to_ui(w, &preview, w.get_hide_balances());
            s.pending_ticket_purchase = Some(preview);
        }
        Err(err) => {
            w.set_confirm_ticket_count(0);
            w.set_confirm_ticket_total("—".into());
            w.set_confirm_ticket_error(err.into());
            w.set_confirm_ticket_valid(false);
            s.pending_ticket_purchase = None;
        }
    }
}

fn sync_staking_status(ui: &MainWindow, state: &AppState) {
    let active_key = state.active_live_wallet_key();
    let busy = active_key.is_some()
        && (state.staking_op_wallet == active_key || state.vsp_sync_wallet == active_key);
    let can_cancel = active_key.is_some()
        && state.staking_op_wallet == active_key
        && state.staking_cancel.is_some();
    let status_text = if busy {
        state.staking_status_text.clone()
    } else if let ActiveBackend::Live(live) = &state.backend
        && live.is_auto_staking_enabled()
        && !live.is_locked()
        && live.requires_vsp()
        && !live.has_active_vsp()
    {
        "Auto-Staking is waiting for a VSP connection before buying tickets — click Refresh Directory or Choose VSP.".to_string()
    } else {
        String::new()
    };
    ui.set_staking_busy(busy);
    ui.set_staking_can_cancel(can_cancel);
    ui.set_staking_status_text(status_text.into());
}

fn spawn_vsp_vote_choice_sync(
    ui_weak: &slint::Weak<MainWindow>,
    w: &MainWindow,
    s: &mut AppState,
    wallet_key: String,
    seq: u64,
    job: PreparedVspVoteChoiceSync,
) {
    s.inc_worker(&wallet_key);
    let events = Arc::clone(&s.politeia_events);
    let ui_cb = ui_weak.clone();
    let wk_spawn = wallet_key.clone();
    if let Err(err) = thread::Builder::new()
        .name("koban-vsp-vote-choice".to_string())
        .spawn(move || {
            let outcome = job.execute();
            if let Ok(mut g) = events.lock() {
                g.push(PoliteiaBgEvent::VspVoteChoiceSyncFinished {
                    wallet_key: wk_spawn,
                    seq,
                    outcome,
                });
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = ui_cb.upgrade() {
                    win.invoke_drain_politeia_events();
                }
            });
        })
    {
        s.dec_worker(&wallet_key);
        show_toast(
            w,
            &format!("Saved locally, but failed to start VSP vote sync worker: {err}"),
            true,
        );
    }
}

fn collect_new_ticket_votes(
    wallet_key: Option<&str>,
    is_synced: bool,
    txs: &[TxRecord],
    tracked_wallet: &mut Option<String>,
    seen_vote_txids: &mut HashSet<String>,
    armed: &mut bool,
) -> Vec<TxRecord> {
    if tracked_wallet.as_deref() != wallet_key {
        *tracked_wallet = wallet_key.map(str::to_string);
        seen_vote_txids.clear();
        *armed = false;
    }
    if wallet_key.is_none() {
        return Vec::new();
    }

    if !*armed {
        for tx in txs.iter().filter(|t| t.kind == TxKind::TicketVote) {
            if !seen_vote_txids.contains(&tx.txid) {
                seen_vote_txids.insert(tx.txid.clone());
            }
        }
        if is_synced {
            *armed = true;
        }
        return Vec::new();
    }

    let mut newly_voted = Vec::new();
    for tx in txs.iter().filter(|t| t.kind == TxKind::TicketVote) {
        if !seen_vote_txids.contains(&tx.txid) {
            seen_vote_txids.insert(tx.txid.clone());
            newly_voted.push(tx.clone());
        }
    }
    newly_voted
}

fn format_ticket_vote_notification(votes: &[TxRecord], hide_balances: bool) -> Option<String> {
    match votes {
        [] => None,
        [only] => Some(if hide_balances {
            format!("Ticket voted! Reward received ({})", only.short_txid)
        } else if only.amount.0 > 0 {
            format!(
                "Ticket voted! Earned +{} DCR reward ({})",
                only.amount.format_ledger(),
                only.short_txid
            )
        } else {
            format!("Ticket voted! ({})", only.short_txid)
        }),
        many => {
            let total_reward = many
                .iter()
                .map(|t| t.amount.0.max(0))
                .fold(0i64, i64::saturating_add);
            Some(if hide_balances {
                format!("{} tickets voted! Rewards received", many.len())
            } else if total_reward > 0 {
                format!(
                    "{} tickets voted! Earned +{} DCR total reward",
                    many.len(),
                    koban_core::Atoms(total_reward).format_ledger()
                )
            } else {
                format!("{} tickets voted!", many.len())
            })
        }
    }
}

fn send_desktop_notification(title: &str, body: &str) {
    if cfg!(test) {
        return;
    }
    let title = title.to_string();
    let body = body.to_string();
    let _ = thread::Builder::new()
        .name("koban-desktop-notify".to_string())
        .spawn(move || {
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                let _ = Command::new("notify-send")
                    .args(["--app-name=Decred Koban", "--", &title, &body])
                    .status();
            }
            #[cfg(target_os = "macos")]
            {
                let _ = Command::new("osascript")
                    .args([
                        "-e",
                        "on run argv",
                        "-e",
                        "display notification (item 2 of argv) with title (item 1 of argv)",
                        "-e",
                        "end run",
                        "--",
                        &title,
                        &body,
                    ])
                    .status();
            }
            #[cfg(windows)]
            {
                let _ = (&title, &body);
            }
        });
}

fn spawn_vsp_ticket_sync(
    ui_weak: &slint::Weak<MainWindow>,
    w: &MainWindow,
    s: &mut AppState,
    wallet_key: String,
    job: PreparedVspTicketSync,
) {
    s.inc_worker(&wallet_key);
    let events = Arc::clone(&s.politeia_events);
    let ui_cb = ui_weak.clone();
    let wk_spawn = wallet_key.clone();
    if let Err(err) = thread::Builder::new()
        .name("koban-vsp-tickets".to_string())
        .spawn(move || {
            let synced_count = job.execute();
            if let Ok(mut g) = events.lock() {
                g.push(PoliteiaBgEvent::VspTicketSyncFinished {
                    wallet_key: wk_spawn,
                    synced_count,
                });
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = ui_cb.upgrade() {
                    win.invoke_drain_politeia_events();
                }
            });
        })
    {
        s.dec_worker(&wallet_key);
        show_toast(
            w,
            &format!("Failed to start VSP ticket sync worker: {err}"),
            true,
        );
    }
}

fn spawn_bg_vsp_sync(
    ui_weak: &slint::Weak<MainWindow>,
    w: &MainWindow,
    s: &mut AppState,
    purpose: VspSyncPurpose,
    target: VspSyncTarget,
) {
    let ActiveBackend::Live(live) = &s.backend else {
        return;
    };
    let wallet_key = live.entry().storage_key();
    if s.vsp_sync_wallet.as_deref() == Some(wallet_key.as_str()) {
        if purpose != VspSyncPurpose::AutoRestore {
            show_toast(w, "VSP sync is already in progress...", false);
        }
        return;
    }
    let prepared_res = match target {
        VspSyncTarget::Directory => live.prepare_vsp_sync(),
        VspSyncTarget::CustomUrl(ref url) => live.prepare_custom_vsp(url),
        VspSyncTarget::SelectIndex(idx) => live.prepare_select_vsp(idx),
    };
    let prepared = match prepared_res {
        Ok(p) => p,
        Err(err) => {
            if purpose != VspSyncPurpose::AutoRestore {
                show_toast(w, &err, true);
            }
            return;
        }
    };
    let status_msg = match purpose {
        VspSyncPurpose::AutoRestore => "Restoring VSP connection...".to_string(),
        VspSyncPurpose::ManualSync => "Refreshing Decred VSP directory...".to_string(),
        VspSyncPurpose::SelectVsp => "Connecting selected VSP...".to_string(),
        VspSyncPurpose::EnableAutoVsp => "Connecting recommended Auto-VSP...".to_string(),
        VspSyncPurpose::CustomVsp => "Connecting custom VSP endpoint...".to_string(),
        VspSyncPurpose::EnableAutoStaking => {
            "Connecting VSP before enabling Auto-Staking...".to_string()
        }
    };
    s.vsp_sync_seq = s.vsp_sync_seq.wrapping_add(1);
    let seq = s.vsp_sync_seq;
    s.vsp_sync_wallet = Some(wallet_key.clone());
    s.inc_worker(&wallet_key);
    if s.staking_op_wallet.is_none() {
        s.staking_status_text = status_msg.clone();
    }
    sync_staking_status(w, s);
    if purpose != VspSyncPurpose::AutoRestore {
        show_toast(w, &status_msg, false);
    }

    let events = Arc::clone(&s.politeia_events);
    let ui_cb = ui_weak.clone();
    let wk_spawn = wallet_key.clone();
    if let Err(err) = thread::Builder::new()
        .name("koban-vsp-sync".to_string())
        .spawn(move || {
            let result = prepared.execute();
            if let Ok(mut g) = events.lock() {
                g.push(PoliteiaBgEvent::VspSyncFinished {
                    wallet_key: wk_spawn,
                    seq,
                    purpose,
                    result,
                });
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = ui_cb.upgrade() {
                    win.invoke_drain_politeia_events();
                }
            });
        })
    {
        s.vsp_sync_wallet = None;
        s.dec_worker(&wallet_key);
        if s.staking_op_wallet.is_none() {
            s.staking_status_text.clear();
        }
        sync_staking_status(w, s);
        if purpose != VspSyncPurpose::AutoRestore {
            show_toast(w, &format!("Failed to start VSP sync worker: {err}"), true);
        }
    }
}

const AUTO_TIMESTAMP_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const TIMESTAMP_TAB_REFRESH_COOLDOWN: Duration = Duration::from_secs(15);
const AUTO_RATE_REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
const AUTO_RATE_RETRY_INTERVAL: Duration = Duration::from_secs(60);

fn storage_key_matches(key: &str, network_dir: &str, slug: &str) -> bool {
    key.strip_prefix(network_dir)
        .and_then(|rest| rest.strip_prefix('/'))
        == Some(slug)
}

fn spawn_bg_rate_refresh(
    ui_weak: &slint::Weak<MainWindow>,
    s: &mut AppState,
    silent: bool,
) -> Result<bool, String> {
    let currency = s.settings.fiat_currency;
    let Some(api_code) = currency.api_code() else {
        return Ok(false);
    };
    let (wallet_key, dial) = {
        let ActiveBackend::Live(live) = &s.backend else {
            return Err("No wallet open".to_string());
        };
        let entry = live.entry();
        if s.rate_refresh_wallet
            .as_deref()
            .is_some_and(|wk| storage_key_matches(wk, entry.network.dir_name(), &entry.slug))
        {
            return Ok(false);
        }
        let dial = live.prepare_exchange_rate_refresh()?;
        (entry.storage_key(), dial)
    };

    let events = Arc::clone(&s.politeia_events);
    let ui_bg = ui_weak.clone();
    s.rate_refresh_seq = s.rate_refresh_seq.wrapping_add(1);
    let seq = s.rate_refresh_seq;
    s.rate_refresh_wallet = Some(wallet_key.clone());
    s.last_rate_auto_refresh = Some((wallet_key.clone(), Instant::now()));
    s.inc_worker(&wallet_key);
    let wk_spawn = wallet_key.clone();
    if let Err(err) = thread::Builder::new()
        .name("koban-rate-refresh".to_string())
        .spawn(move || {
            let result = fetch_dcr_spot_minor_units(api_code, dial.as_ref());
            if let Ok(mut g) = events.lock() {
                g.push(PoliteiaBgEvent::RateFinished {
                    wallet_key: wk_spawn,
                    seq,
                    silent,
                    currency,
                    result,
                });
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = ui_bg.upgrade() {
                    win.invoke_drain_politeia_events();
                }
            });
        })
    {
        if seq == s.rate_refresh_seq {
            s.rate_refresh_wallet = None;
        }
        s.dec_worker(&wallet_key);
        return Err(format!("Failed to start rate refresh worker: {err}"));
    }
    Ok(true)
}

/// Quietly fetches and refreshes the active DCR/fiat spot price in the background on
/// wallet open and on a periodic interval, honoring Strict Privacy Mode and
/// waiting for built-in Arti Tor readiness when Tor is enabled.
fn maybe_auto_refresh_rate(ui_weak: &slint::Weak<MainWindow>, s: &mut AppState, force: bool) {
    let should_fetch = {
        let ActiveBackend::Live(live) = &s.backend else {
            return;
        };
        if s.settings.strict_privacy
            || s.settings.fiat_currency == FiatCurrency::Off
            || !live.is_tor_ready()
        {
            return;
        }
        let entry = live.entry();
        let net_dir = entry.network.dir_name();
        let slug = entry.slug.as_str();
        if s.rate_refresh_wallet
            .as_deref()
            .is_some_and(|wk| storage_key_matches(wk, net_dir, slug))
        {
            return;
        }
        let has_current_rate = (s.fiat_rate_currency == s.settings.fiat_currency
            && s.fiat_rate_minor > 0)
            || (s.settings.fiat_currency == FiatCurrency::Usd && live.has_exchange_rate());
        if force {
            true
        } else {
            let min_interval = if has_current_rate {
                AUTO_RATE_REFRESH_INTERVAL
            } else {
                AUTO_RATE_RETRY_INTERVAL
            };
            match &s.last_rate_auto_refresh {
                Some((last_wk, last_at)) if storage_key_matches(last_wk, net_dir, slug) => {
                    last_at.elapsed() >= min_interval
                }
                _ => true,
            }
        }
    };
    if should_fetch {
        let _ = spawn_bg_rate_refresh(ui_weak, s, true);
    }
}

/// Quietly polls `dcrtime` in the background for any tracked timestamps still
/// awaiting hourly anchoring or confirmations, respecting Tor readiness and
/// Strict Privacy Mode.
fn maybe_auto_refresh_timestamps(
    ui_weak: &slint::Weak<MainWindow>,
    s: &mut AppState,
    force_tab_check: bool,
) {
    let (wallet_key, server_url, server_host, dial, digests) = {
        let ActiveBackend::Live(live) = &s.backend else {
            return;
        };
        if !live.has_pending_timestamps() || !live.is_tor_ready() {
            return;
        }
        let entry = live.entry();
        let net_dir = entry.network.dir_name();
        let slug = entry.slug.as_str();
        if s.timestamp_refresh_wallet
            .as_deref()
            .is_some_and(|wk| storage_key_matches(wk, net_dir, slug))
        {
            return;
        }
        let min_interval = if force_tab_check {
            TIMESTAMP_TAB_REFRESH_COOLDOWN
        } else {
            AUTO_TIMESTAMP_REFRESH_INTERVAL
        };
        if let Some((ref last_wk, last_at)) = s.last_timestamp_auto_refresh
            && storage_key_matches(last_wk, net_dir, slug)
            && last_at.elapsed() < min_interval
        {
            return;
        }
        let Ok((server_url, server_host, dial)) = live.prepare_dcrtime_context() else {
            return;
        };
        let digests = live.pending_timestamp_digests();
        if digests.is_empty() {
            return;
        }
        (entry.storage_key(), server_url, server_host, dial, digests)
    };

    let events = Arc::clone(&s.politeia_events);
    let ui_bg = ui_weak.clone();
    s.timestamp_refresh_seq = s.timestamp_refresh_seq.wrapping_add(1);
    let seq = s.timestamp_refresh_seq;
    s.timestamp_refresh_wallet = Some(wallet_key.clone());
    s.last_timestamp_auto_refresh = Some((wallet_key.clone(), Instant::now()));
    s.inc_worker(&wallet_key);
    let wk_spawn = wallet_key.clone();
    if thread::Builder::new()
        .name("koban-dcrtime-auto-refresh".to_string())
        .spawn(move || {
            let result = verify_digests_chunked(&server_url, &digests, dial.as_ref());
            if let Ok(mut g) = events.lock() {
                g.push(PoliteiaBgEvent::TimestampRefreshFinished {
                    wallet_key: wk_spawn,
                    seq,
                    server_host,
                    silent: true,
                    result,
                });
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = ui_bg.upgrade() {
                    win.invoke_drain_politeia_events();
                }
            });
        })
        .is_err()
    {
        s.timestamp_refresh_wallet = None;
        s.dec_worker(&wallet_key);
    }
}

fn maybe_auto_restore_vsp(
    ui_weak: &slint::Weak<MainWindow>,
    w: &MainWindow,
    s: &mut AppState,
    force_retry: bool,
) {
    let should_restore = match &s.backend {
        ActiveBackend::Live(live) => {
            let wk = live.entry().storage_key();
            let needs_directory_or_vsp = !live.has_active_vsp() || !live.has_discovered_vsps();
            let not_tried_yet =
                force_retry || s.vsp_auto_restore_tried.as_deref() != Some(wk.as_str());
            if live.requires_vsp()
                && needs_directory_or_vsp
                && live.is_tor_ready()
                && s.vsp_sync_wallet.as_deref() != Some(wk.as_str())
                && not_tried_yet
            {
                Some(wk)
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(wk) = should_restore {
        s.vsp_auto_restore_tried = Some(wk);
        spawn_bg_vsp_sync(
            ui_weak,
            w,
            s,
            VspSyncPurpose::AutoRestore,
            VspSyncTarget::Directory,
        );
    }
}

fn sync_seed_columns(ui: &MainWindow, state: &AppState) {
    ui.set_seed_format(state.seed_format.ui_code());
    if let Some(ref seed) = state.pending_seed {
        ui.set_verify_idx_1(seed.verify_indices.0 as i32);
        ui.set_verify_idx_2(seed.verify_indices.1 as i32);
        let per_col = seed.words.len().div_ceil(3);
        let mut cols: [Vec<SeedWordItem>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        for (idx, word) in seed.words.iter().enumerate() {
            let col = (idx / per_col).min(2);
            cols[col].push(SeedWordItem {
                num: format!("{:02}.", idx + 1).into(),
                word: word.clone().into(),
            });
        }
        let [c1, c2, c3] = cols;
        ui.set_seed_col_1(ModelRc::new(VecModel::from(c1)));
        ui.set_seed_col_2(ModelRc::new(VecModel::from(c2)));
        ui.set_seed_col_3(ModelRc::new(VecModel::from(c3)));
        ui.set_seed_birthday(seed.birthday_date.clone().into());
    } else {
        ui.set_seed_col_1(ModelRc::new(VecModel::<SeedWordItem>::default()));
        ui.set_seed_col_2(ModelRc::new(VecModel::<SeedWordItem>::default()));
        ui.set_seed_col_3(ModelRc::new(VecModel::<SeedWordItem>::default()));
        ui.set_seed_birthday(SharedString::new());
    }
}

fn sync_launcher(ui: &MainWindow, state: &AppState) {
    let items: Vec<WalletListItem> = state
        .wallets
        .iter()
        .map(|w| WalletListItem {
            slug: w.slug.clone().into(),
            name: w.name.clone().into(),
            network_label: w.network.display_name().into(),
            network_code: w.network.ui_code(),
            watch_only: w.watch_only,
            hardware_label: w.hardware_model.clone().unwrap_or_default().into(),
        })
        .collect();
    ui.set_available_wallets(ModelRc::new(VecModel::from(items)));
    ui.set_sync_backend_label(sync_backend_display_label(state.settings.sync_mode).into());
    sync_hardware_list(ui, state);
    sync_seed_columns(ui, state);
}

fn sync_hardware_list(ui: &MainWindow, state: &AppState) {
    let mut all_items = Vec::with_capacity(state.hardware_devices.len());
    let mut keystone_items = Vec::new();
    let mut ledger_items = Vec::new();
    let mut trezor_items = Vec::new();

    for (idx, d) in state.hardware_devices.iter().enumerate() {
        let item = HardwareDeviceItem {
            id: d.id.clone().into(),
            device_index: i32::try_from(idx).unwrap_or(0),
            vendor: d.vendor.display_name().into(),
            model: d.model.clone().into(),
            label: d.label.clone().into(),
            transport: d.transport.label().into(),
            firmware: d.firmware_version.clone().into(),
        };
        match d.vendor {
            HardwareVendor::Keystone => keystone_items.push(item.clone()),
            HardwareVendor::Ledger => ledger_items.push(item.clone()),
            HardwareVendor::Trezor => trezor_items.push(item.clone()),
            HardwareVendor::Passport | HardwareVendor::VirtualMock => {}
        }
        all_items.push(item);
    }

    ui.set_hardware_devices(ModelRc::new(VecModel::from(all_items)));
    ui.set_keystone_usb_devices(ModelRc::new(VecModel::from(keystone_items)));
    ui.set_ledger_usb_devices(ModelRc::new(VecModel::from(ledger_items)));
    ui.set_trezor_usb_devices(ModelRc::new(VecModel::from(trezor_items)));
}

fn select_matching_hardware_device<'a>(
    devices: &'a [HardwareDeviceInfo],
    expected_vendor: Option<&str>,
) -> Result<&'a HardwareDeviceInfo, String> {
    match expected_vendor {
        Some(v) => devices
            .iter()
            .find(|d| d.vendor.as_str() == v)
            .ok_or_else(|| {
                let vendor_label = match v {
                    "trezor" => "Trezor",
                    "ledger" => "Ledger",
                    "keystone" => "Keystone 3 Pro",
                    other => other,
                };
                if devices.is_empty() {
                    format!(
                        "No {vendor_label} connected — plug in your {vendor_label} hardware wallet (and open the Decred app on Ledger) then retry"
                    )
                } else {
                    format!(
                        "Paired {vendor_label} hardware wallet not detected — connect your {vendor_label} device then retry"
                    )
                }
            }),
        None => devices.first().ok_or_else(|| {
            "No Trezor, Ledger, or Keystone 3 Pro connected — plug in your hardware wallet then retry"
                .to_string()
        }),
    }
}

fn discover_devices_for_expected_vendor(expected_vendor: Option<&str>) -> Vec<HardwareDeviceInfo> {
    match expected_vendor {
        Some(v) => match HardwareVendor::from_id(v) {
            Some(vendor) => discover_devices(Some(vendor)),
            None => Vec::new(),
        },
        None => discover_devices(None),
    }
}

fn connect_matching_hardware(
    expected_vendor: Option<&str>,
) -> Result<Box<dyn HardwareSigner>, String> {
    let devices = discover_devices_for_expected_vendor(expected_vendor);
    let target = select_matching_hardware_device(&devices, expected_vendor)?;
    open_device(target)
}

fn present_delete_wallet_modal(ui: &MainWindow, entry: &WalletEntry, is_active: bool) {
    ui.set_delete_wallet_name(entry.name.clone().into());
    ui.set_delete_wallet_network(entry.network.display_name().into());
    ui.set_delete_wallet_network_code(entry.network.ui_code());
    ui.set_delete_wallet_is_active(is_active);
    ui.set_delete_wallet_watch_only(entry.watch_only);
    ui.set_delete_wallet_hardware_label(entry.hardware_model.clone().unwrap_or_default().into());
    ui.set_delete_wallet_confirm_input(SharedString::new());
    ui.set_delete_wallet_confirm_valid(false);
    ui.set_show_delete_wallet_modal(true);
}

fn show_toast(ui: &MainWindow, message: &str, is_error: bool) {
    ui.set_toast_is_error(is_error);
    ui.set_toast_message(message.into());
    ui.set_toast_progress(1.0);
    ui.set_toast_visible(true);
    ui.invoke_notify_toast_shown();
}

fn decode_vote_choice(code: i32) -> VoteChoice {
    match code {
        1 => VoteChoice::Yes,
        2 => VoteChoice::No,
        _ => VoteChoice::Abstain,
    }
}

fn short_hash_display(full: &str) -> String {
    let chars: Vec<char> = full.chars().collect();
    if chars.len() > 12 {
        let head: String = chars[..6].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{head}...{tail}")
    } else {
        full.to_string()
    }
}

fn format_fee_atoms_dcr(a: Atoms) -> String {
    let abs = a.0.abs();
    if abs > 0 && abs < 10_000 {
        format!("{} DCR", Atoms(abs).format_precise())
    } else {
        format!("{} DCR", Atoms(abs).format_ledger())
    }
}

fn tx_matches_activity_filter_with_meta(
    t: &TxRecord,
    filter: i32,
    show_vsp_fees: bool,
    query_lower: &str,
    contact_label: Option<&str>,
    note: Option<&str>,
) -> bool {
    let matches_filter = match filter {
        1 => t.kind == TxKind::Sent,
        2 => t.kind == TxKind::Received,
        3 => {
            matches!(
                t.kind,
                TxKind::TicketPurchase | TxKind::TicketVote | TxKind::TicketRevocation
            ) || (t.kind == TxKind::VspFee && (show_vsp_fees || !query_lower.is_empty()))
        }
        4 => t.kind == TxKind::CoinJoinMix,
        _ => t.kind != TxKind::VspFee || show_vsp_fees || !query_lower.is_empty(),
    };
    matches_filter
        && (query_lower.is_empty()
            || t.txid.to_ascii_lowercase().contains(query_lower)
            || t.account.to_ascii_lowercase().contains(query_lower)
            || t.address.to_ascii_lowercase().contains(query_lower)
            || t.counterparty.to_ascii_lowercase().contains(query_lower)
            || contact_label.is_some_and(|l| l.to_ascii_lowercase().contains(query_lower))
            || note.is_some_and(|n| n.to_ascii_lowercase().contains(query_lower))
            || t.vsp_ticket_hash
                .as_deref()
                .is_some_and(|h| h.to_ascii_lowercase().contains(query_lower)))
}

fn sync_vec_model_in_place<T: PartialEq + Clone + 'static>(model: &VecModel<T>, desired: Vec<T>) {
    let old_len = model.row_count();
    let new_len = desired.len();
    let common = old_len.min(new_len);
    let mut iter = desired.into_iter();
    for idx in 0..common {
        let item = iter.next().expect("common <= desired.len()");
        if model.row_data(idx).as_ref() != Some(&item) {
            model.set_row_data(idx, item);
        }
    }
    for item in iter {
        model.push(item);
    }
    for idx in (new_len..old_len).rev() {
        model.remove(idx);
    }
}

fn ticket_matches_filter(status: TicketStatus, filter: i32) -> bool {
    match filter {
        0 => true,
        1 => status == TicketStatus::Live,
        2 => matches!(status, TicketStatus::Immature | TicketStatus::Unmined),
        3 => status == TicketStatus::Voted,
        4 => matches!(
            status,
            TicketStatus::Revoked
                | TicketStatus::NotAccepted
                | TicketStatus::Expired
                | TicketStatus::Missed
        ),
        _ => true,
    }
}

fn split_amount_string(s: &str) -> (String, String) {
    match s.split_once('.') {
        Some((w, f)) => (w.to_string(), format!(".{f}")),
        None => (s.to_string(), String::new()),
    }
}

fn tx_record_to_row_with_meta(
    t: &TxRecord,
    refresh_live_timestamp: bool,
    contact_label: Option<&str>,
    note: Option<&str>,
) -> TxRow {
    let (kind_label, kind_code, address_label) = match t.kind {
        TxKind::Received => ("Received", 0, "Received On Address"),
        TxKind::Sent => ("Sent", 1, "Sent To (Recipient Address)"),
        TxKind::TicketPurchase if t.ticket_immature => {
            ("Ticket Immature", 7, "Ticket Voting Address")
        }
        TxKind::TicketPurchase => ("Ticket Purchased", 2, "Ticket Voting Address"),
        TxKind::TicketVote => ("Ticket Vote", 3, "Vote Reward Address"),
        TxKind::CoinJoinMix => ("StakeShuffle Mix", 4, "Mixed Output Address"),
        TxKind::SelfTransfer => ("Internal Transfer", 5, "Destination Address"),
        TxKind::TicketRevocation => ("Ticket Revoked", 6, "Revocation Refund Address"),
        TxKind::VspFee => ("VSP Fee", 8, "VSP Fee Address"),
    };
    let (amount_label, amount_whole, amount_frac) = match t.kind {
        TxKind::CoinJoinMix => {
            let num = t.amount.format_short();
            let (w, f) = split_amount_string(&num);
            (
                format!("CoinJoin · {num} DCR"),
                format!("CoinJoin · {w}"),
                f,
            )
        }
        TxKind::SelfTransfer | TxKind::VspFee => {
            let num = t.amount.format_precise();
            let (w, f) = split_amount_string(&num);
            (format!("{num} DCR"), w, f)
        }
        _ if t.amount.0 > 0 && t.amount.0 < 10_000 => {
            let num = t.amount.format_precise();
            let (w, f) = split_amount_string(&num);
            (format!("+{num} DCR"), format!("+{w}"), f)
        }
        _ if t.amount.0 > 0 => {
            let num = t.amount.format_ledger();
            let (w, f) = split_amount_string(&num);
            (format!("+{num} DCR"), format!("+{w}"), f)
        }
        _ if t.amount.0 < 0 && t.amount.0 > -10_000 => {
            let num = t.amount.format_precise();
            let (w, f) = split_amount_string(&num);
            (format!("{num} DCR"), w, f)
        }
        _ => {
            let num = t.amount.format_ledger();
            let (w, f) = split_amount_string(&num);
            (format!("{num} DCR"), w, f)
        }
    };
    let status_label = if t.confirmations == 0 {
        "Pending (mempool)".to_string()
    } else {
        format!(
            "Confirmed · {} confs",
            format_with_commas(u64::from(t.confirmations))
        )
    };
    let short_address = if t.address.is_empty() {
        String::new()
    } else {
        let chars: Vec<char> = t.address.chars().collect();
        if chars.len() > 12 {
            let head: String = chars[..5].iter().collect();
            let tail: String = chars[chars.len() - 4..].iter().collect();
            format!("{head}...{tail}")
        } else {
            t.address.clone()
        }
    };
    let address_display = if !t.address.is_empty() && t.counterparty.starts_with(&t.address) {
        t.counterparty.clone()
    } else {
        t.address.clone()
    };
    let linked_ticket_hash = t.vsp_ticket_hash.clone().unwrap_or_default();
    let short_linked_ticket = if linked_ticket_hash.is_empty() {
        String::new()
    } else {
        short_hash_display(&linked_ticket_hash)
    };
    let timestamp = if refresh_live_timestamp && t.timestamp_unix > 0 {
        format_relative_timestamp(t.timestamp_unix)
    } else {
        t.timestamp.clone()
    };
    let (addr_prefix, addr_middle, addr_suffix) = split_address_for_display(&t.address);
    TxRow {
        txid: t.txid.clone().into(),
        short_txid: t.short_txid.clone().into(),
        kind_label: kind_label.into(),
        kind_code,
        amount_label: amount_label.into(),
        amount_whole: amount_whole.into(),
        amount_frac: amount_frac.into(),
        fee_label: format!("{} DCR", t.fee.format_precise()).into(),
        timestamp: timestamp.into(),
        account: t.account.clone().into(),
        status_label: status_label.into(),
        confirmed: t.confirmations > 0,
        block_label: t
            .block_height
            .map_or_else(
                || "Unmined".to_string(),
                |h| format!("Block #{}", format_with_commas(u64::from(h))),
            )
            .into(),
        address: t.address.clone().into(),
        short_address: short_address.into(),
        address_label: address_label.into(),
        address_display: address_display.into(),
        addr_prefix: addr_prefix.into(),
        addr_middle: addr_middle.into(),
        addr_suffix: addr_suffix.into(),
        counterparty: t.counterparty.clone().into(),
        contact_label: contact_label.unwrap_or_default().into(),
        note: note.unwrap_or_default().into(),
        linked_ticket_hash: linked_ticket_hash.into(),
        short_linked_ticket: short_linked_ticket.into(),
    }
}

fn sync_recent_tx_model(snap: &WalletSnapshot, state: &mut AppState) {
    let contacts = backend_contact_map(state);
    let notes = backend_tx_notes(state);
    let recent_rows: Vec<TxRow> = snap
        .transactions
        .iter()
        .filter(|t| t.kind != TxKind::VspFee)
        .take(5)
        .map(|t| {
            tx_record_to_row_with_meta(
                t,
                false,
                contacts.get(&t.address).map(String::as_str),
                notes.get(&t.txid).map(String::as_str),
            )
        })
        .collect();
    sync_vec_model_in_place(&state.recent_tx_model, recent_rows);
}

fn sync_transactions_model(ui: &MainWindow, snap: &WalletSnapshot, state: &mut AppState) {
    state.ensure_list_models_bound(ui);
    let q = state.tx_search_query.trim().to_ascii_lowercase();
    let filter = state.tx_active_filter;
    let show_vsp_fees = state.tx_show_vsp_fees;
    let limit = state.tx_display_limit.max(TX_PAGE_SIZE);
    let needs_full_history = !q.is_empty()
        || filter != 0
        || show_vsp_fees
        || state.tx_full_history_loaded
        || limit > TX_PAGE_SIZE;

    let full_arc = if needs_full_history {
        state.tx_full_history_loaded = true;
        state.all_transactions()
    } else {
        None
    };
    let source: &[TxRecord] = match full_arc.as_deref() {
        Some(all) => all.as_slice(),
        None => snap.transactions.as_slice(),
    };
    let refresh_ts = full_arc.is_some() && matches!(state.backend, ActiveBackend::Live(_));
    let contacts = backend_contact_map(state);
    let notes = backend_tx_notes(state);

    let mut total_matching = 0usize;
    let mut tx_rows = Vec::with_capacity(limit.min(source.len()));
    for t in source {
        let ct = contacts.get(&t.address).map(String::as_str);
        let nt = notes.get(&t.txid).map(String::as_str);
        if tx_matches_activity_filter_with_meta(t, filter, show_vsp_fees, &q, ct, nt) {
            total_matching += 1;
            if tx_rows.len() < limit {
                tx_rows.push(tx_record_to_row_with_meta(t, refresh_ts, ct, nt));
            }
        }
    }

    let snap_regular_count = snap
        .transactions
        .iter()
        .filter(|t| t.kind != TxKind::VspFee)
        .count();
    let shown = tx_rows.len();
    let has_more = if full_arc.is_some() {
        total_matching > shown
    } else {
        total_matching > shown || snap_regular_count >= 100
    };
    let tx_list_note = if full_arc.is_some() && total_matching > shown {
        format!(
            "Showing {} of {}",
            format_with_commas(shown as u64),
            format_with_commas(total_matching as u64)
        )
    } else if full_arc.is_none() && has_more {
        format!("Showing {} newest", format_with_commas(shown as u64))
    } else if total_matching > 0 && (!q.is_empty() || filter != 0 || show_vsp_fees) {
        format!("{} matching", format_with_commas(total_matching as u64))
    } else {
        String::new()
    };

    let sel_txid = ui.get_selected_txid();
    let sel_idx = if sel_txid.is_empty() {
        -1
    } else {
        tx_rows
            .iter()
            .position(|r| r.txid == sel_txid)
            .and_then(|i| i32::try_from(i).ok())
            .unwrap_or(-1)
    };
    sync_vec_model_in_place(&state.tx_model, tx_rows);
    ui.set_tx_list_note(tx_list_note.into());
    ui.set_tx_has_more(has_more);
    ui.set_selected_tx_index(sel_idx);
}

fn sync_tickets_model(ui: &MainWindow, snap: &WalletSnapshot, state: &mut AppState) {
    state.ensure_list_models_bound(ui);
    let filter = state.ticket_active_filter;
    if filter >= 5 {
        return;
    }
    let ticket_rows: Vec<TicketRow> = snap
        .tickets
        .iter()
        .filter(|tk| ticket_matches_filter(tk.status, filter))
        .map(|tk| {
            let (status_label, status_code) = match tk.status {
                TicketStatus::Live => ("Live", 0),
                TicketStatus::Immature => ("Immature", 1),
                TicketStatus::Voted => ("Voted", 2),
                TicketStatus::Revoked => ("Revoked", 3),
                TicketStatus::Unmined => ("Unmined", 4),
                TicketStatus::NotAccepted => ("Not Accepted", 5),
                TicketStatus::Expired => ("Expired", 6),
                TicketStatus::Missed => ("Missed", 7),
            };
            let is_active = matches!(
                tk.status,
                TicketStatus::Live | TicketStatus::Immature | TicketStatus::Unmined
            );
            let fee_action_label = if tk.can_release {
                "Release"
            } else if is_active && !tk.vsp_registered {
                "Register"
            } else if is_active && !tk.fee_paid {
                "Retry"
            } else {
                ""
            };
            let fee_status_label = if tk.status == TicketStatus::Expired {
                "Expired"
            } else if tk.status == TicketStatus::NotAccepted {
                "Rejected"
            } else if tk.fee_paid {
                "Paid"
            } else if !tk.vsp_registered {
                "No VSP"
            } else {
                "Unpaid"
            };
            let vsp_host = tk.status_detail.as_deref().unwrap_or(tk.vsp_host.as_str());
            let fee_txid = tk.fee_txid.clone().unwrap_or_default();
            let short_fee_txid = if fee_txid.is_empty() {
                String::new()
            } else {
                short_hash_display(&fee_txid)
            };
            let fee_amount_label = tk.fee_amount.map(format_fee_atoms_dcr).unwrap_or_default();
            TicketRow {
                short_hash: tk.short_hash.clone().into(),
                full_hash: tk.full_hash.clone().into(),
                status_label: status_label.into(),
                status_code,
                price_label: format!("{} DCR", tk.purchase_price.format_short()).into(),
                vsp_host: vsp_host.into(),
                vsp_warning: tk.can_release || !tk.vsp_registered,
                fee_paid: tk.fee_paid,
                fee_status_label: fee_status_label.into(),
                fee_action_label: fee_action_label.into(),
                release_action: tk.can_release,
                fee_txid: fee_txid.into(),
                short_fee_txid: short_fee_txid.into(),
                fee_amount_label: fee_amount_label.into(),
                age: tk.age.clone().into(),
            }
        })
        .collect();
    if ui.get_selected_ticket_index() >= ticket_rows.len() as i32 {
        ui.set_selected_ticket_index(-1);
    }
    sync_vec_model_in_place(&state.ticket_model, ticket_rows);
}

fn sync_selected_send_account(ui: &MainWindow, snap: &WalletSnapshot) {
    let cur_send_acct = ui.get_send_source_account();
    let valid_cur = cur_send_acct >= 0
        && snap.accounts.iter().any(|a| {
            !a.hidden && !a.name.eq_ignore_ascii_case("voting") && a.index == cur_send_acct as u32
        });
    let active_send_idx = if valid_cur {
        cur_send_acct as u32
    } else {
        let fallback = snap.default_send_account;
        ui.set_send_source_account(fallback as i32);
        fallback
    };
    if let Some(active_acct) = snap.accounts.iter().find(|a| a.index == active_send_idx) {
        ui.set_send_account_name(active_acct.name.clone().into());
        ui.set_send_account_spendable(active_acct.spendable.format_precise().into());
        ui.set_send_account_is_mixed(active_acct.name.eq_ignore_ascii_case("mixed"));
    } else {
        ui.set_send_account_name("default".into());
        ui.set_send_account_spendable(snap.balances.spendable.format_precise().into());
        ui.set_send_account_is_mixed(false);
    }
}

fn build_staking_stats_data(
    stats: &StakingStatistics,
    est_apy: &str,
    txs: &[TxRecord],
) -> StakingStatsData {
    let fmt_dcr = |a: Atoms| -> String {
        if a.0 > 0 && a.0 < 1_000_000 {
            a.format_ledger()
        } else {
            a.format_short()
        }
    };

    let revoked_total = stats.revoked_total();
    let total_tickets_label = format_with_commas(u64::from(stats.total_tickets));
    let voted_tickets_label = format_with_commas(u64::from(stats.voted_tickets));
    let live_tickets_label = format_with_commas(u64::from(stats.live_tickets));
    let immature_tickets_label = format_with_commas(u64::from(stats.immature_tickets));
    let revoked_tickets_label = format_with_commas(u64::from(revoked_total));

    let missed = format_with_commas(u64::from(stats.missed_tickets));
    let expired = format_with_commas(u64::from(stats.expired_tickets));
    let missed_expired_label = if stats.revoked_other_tickets > 0 {
        format!(
            "{missed} missed · {expired} expired · {} other",
            format_with_commas(u64::from(stats.revoked_other_tickets))
        )
    } else {
        format!("{missed} missed · {expired} expired")
    };

    let (vote_success_label, vote_success_tone) = match stats.vote_success_rate_tenths {
        Some(1_000) => ("100% voted".to_string(), 1),
        Some(tenths) => {
            let tone = if tenths >= 980 {
                1
            } else if tenths >= 950 {
                2
            } else {
                3
            };
            (format!("{:.1}% voted", f64::from(tenths) / 10.0), tone)
        }
        None => ("Pending".to_string(), 0),
    };

    let lifetime_rewards_label = format!("+{} DCR", fmt_dcr(stats.lifetime_rewards));
    let avg_reward_label = if stats.voted_tickets > 0 {
        format!(
            "Avg +{} DCR / vote",
            stats.avg_reward_per_vote.format_ledger()
        )
    } else {
        "No voted tickets yet".to_string()
    };
    let rewards_30d_label = format!("+{}", fmt_dcr(stats.rewards_30d));
    let rewards_1y_label = format!("+{}", fmt_dcr(stats.rewards_1y));

    let avg_vote_time_label = stats
        .avg_vote_secs
        .map_or_else(|| "—".to_string(), format_vote_duration_long);
    let (vote_speed_badge, vote_speed_tone) = match stats.avg_vote_secs {
        Some(avg) if stats.expected_vote_secs > 0 => {
            let diff = avg.abs_diff(stats.expected_vote_secs);
            let tol = (stats.expected_vote_secs / 20).max(1);
            if diff <= tol {
                ("On avg".to_string(), 0)
            } else if avg < stats.expected_vote_secs {
                (format!("{} faster", format_vote_duration_compact(diff)), 1)
            } else {
                (format!("+{} vs avg", format_vote_duration_compact(diff)), 2)
            }
        }
        _ => (String::new(), 0),
    };

    let median_vote_time_label = stats
        .median_vote_secs
        .map_or_else(|| "—".to_string(), format_vote_duration_compact);
    let fastest_slowest_label = match (stats.fastest_vote_secs, stats.slowest_vote_secs) {
        (Some(f), Some(s)) => format!(
            "{} – {}",
            format_vote_duration_compact(f),
            format_vote_duration_compact(s)
        ),
        _ => "Awaiting votes".to_string(),
    };

    let (yield_headline_label, yield_source_badge, yield_is_realized) =
        if let Some(tenths) = stats.realized_apy_tenths {
            (
                format!("{:.1}% APY", f64::from(tenths) / 10.0),
                "Realized".to_string(),
                true,
            )
        } else if !est_apy.is_empty() && est_apy != "—" {
            (format!("{est_apy} APY"), "Est. Network".to_string(), false)
        } else {
            ("—".to_string(), "Pending".to_string(), false)
        };

    let avg_return_per_ticket_label = stats.avg_return_per_ticket_bps.map_or_else(
        || "— / tkt".to_string(),
        |bps| format!("+{:.2}% / tkt", f64::from(bps) / 100.0),
    );

    let avg_ticket_price_label = if stats.avg_ticket_price.0 > 0 {
        format!("{} DCR", stats.avg_ticket_price.format_short())
    } else {
        "—".to_string()
    };
    let total_volume_label = if stats.total_staked_volume.0 > 0 {
        format!("{} DCR", stats.total_staked_volume.format_short())
    } else {
        "0.00 DCR".to_string()
    };
    let projected_monthly_label = if stats.projected_monthly_rewards.0 > 0 {
        format!("+{} DCR/mo", fmt_dcr(stats.projected_monthly_rewards))
    } else {
        "No active stake".to_string()
    };
    let projected_annual_label = if stats.projected_annual_rewards.0 > 0 {
        format!("+{} DCR / yr", fmt_dcr(stats.projected_annual_rewards))
    } else {
        "—".to_string()
    };

    let benchmark_caption = if stats.expected_vote_secs >= 5 * 86_400 {
        format!(
            "Expected mean: {} · Expiry: {}d",
            format_vote_duration_compact(stats.expected_vote_secs),
            stats.expiry_secs / 86_400
        )
    } else if stats.expected_vote_secs >= 3_600 {
        format!(
            "Expected mean: {} · Expiry: {}",
            format_vote_duration_compact(stats.expected_vote_secs),
            format_vote_duration_compact(stats.expiry_secs)
        )
    } else if stats.expected_vote_secs > 0 {
        format!(
            "Simnet · Mean {} · Expiry {}",
            format_vote_duration_compact(stats.expected_vote_secs),
            format_vote_duration_compact(stats.expiry_secs)
        )
    } else {
        "Decred PoS".to_string()
    };

    let (voted_ratio, live_ratio, immature_ratio, revoked_ratio) = if stats.total_tickets > 0 {
        let total = stats.total_tickets as f32;
        (
            (stats.voted_tickets as f32 / total).clamp(0.0, 1.0),
            (stats.live_tickets as f32 / total).clamp(0.0, 1.0),
            (stats.immature_tickets as f32 / total).clamp(0.0, 1.0),
            (revoked_total as f32 / total).clamp(0.0, 1.0),
        )
    } else {
        (0.0, 0.0, 0.0, 0.0)
    };

    let bucket_rows: Vec<VoteTimeBucketRow> = stats
        .vote_time_buckets
        .iter()
        .map(|b| {
            let share_label = if stats.timed_votes == 0 || b.count == 0 {
                "0%".to_string()
            } else if b.share_tenths < 5 {
                "<1%".to_string()
            } else {
                format!("{:.0}%", f64::from(b.share_tenths) / 10.0)
            };
            VoteTimeBucketRow {
                label: b.label.clone().into(),
                count_label: format_with_commas(u64::from(b.count)).into(),
                share_label: share_label.into(),
                height_ratio: (f32::from(b.height_ratio_thousandths) / 1000.0).clamp(0.0, 1.0),
            }
        })
        .collect();

    let total_vsp_fees_label = if stats.total_vsp_fees_paid.0 > 0 {
        format_fee_atoms_dcr(stats.total_vsp_fees_paid)
    } else {
        "0.00 DCR".to_string()
    };

    let next_vote_eta_label = format_next_vote_eta(stats.live_tickets, stats.expected_vote_secs);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let monthly_rows: Vec<MonthlyRewardBarRow> = compute_monthly_reward_bars(txs, now_unix)
        .into_iter()
        .map(|b| {
            let amt_label = if b.amount.0 > 0 {
                format!("+{}", b.amount.format_short())
            } else {
                "0".to_string()
            };
            MonthlyRewardBarRow {
                month_label: b.month_label.into(),
                amount_label: amt_label.into(),
                height_ratio: (f32::from(b.height_milli) / 1000.0).clamp(0.0, 1.0),
            }
        })
        .collect();

    StakingStatsData {
        has_tickets: stats.total_tickets > 0,
        has_timed_votes: stats.timed_votes > 0,
        total_tickets_label: total_tickets_label.into(),
        voted_tickets_label: voted_tickets_label.into(),
        live_tickets_label: live_tickets_label.into(),
        immature_tickets_label: immature_tickets_label.into(),
        revoked_tickets_label: revoked_tickets_label.into(),
        missed_expired_label: missed_expired_label.into(),
        vote_success_label: vote_success_label.into(),
        vote_success_tone,
        lifetime_rewards_label: lifetime_rewards_label.into(),
        total_vsp_fees_label: total_vsp_fees_label.into(),
        avg_reward_label: avg_reward_label.into(),
        rewards_30d_label: rewards_30d_label.into(),
        rewards_1y_label: rewards_1y_label.into(),
        avg_vote_time_label: avg_vote_time_label.into(),
        vote_speed_badge: vote_speed_badge.into(),
        vote_speed_tone,
        median_vote_time_label: median_vote_time_label.into(),
        fastest_slowest_label: fastest_slowest_label.into(),
        yield_headline_label: yield_headline_label.into(),
        yield_source_badge: yield_source_badge.into(),
        yield_is_realized,
        avg_return_per_ticket_label: avg_return_per_ticket_label.into(),
        avg_ticket_price_label: avg_ticket_price_label.into(),
        total_volume_label: total_volume_label.into(),
        projected_monthly_label: projected_monthly_label.into(),
        projected_annual_label: projected_annual_label.into(),
        benchmark_caption: benchmark_caption.into(),
        voted_ratio,
        live_ratio,
        immature_ratio,
        revoked_ratio,
        next_vote_eta_label: next_vote_eta_label.into(),
        buckets: ModelRc::new(VecModel::from(bucket_rows)),
        monthly_bars: ModelRc::new(VecModel::from(monthly_rows)),
    }
}

fn sync_vsp_fees_model(ui: &MainWindow, snap: &WalletSnapshot, state: &mut AppState) {
    let total_vsp_fees = snap.staking.total_vsp_fee_count as usize;
    let shown_vsp_fees = snap.staking.vsp_fees.len();
    let paid_str = if snap.staking.statistics.total_vsp_fees_paid.0 > 0 {
        format_fee_atoms_dcr(snap.staking.statistics.total_vsp_fees_paid)
    } else {
        String::new()
    };
    let vsp_fee_list_note = if total_vsp_fees > shown_vsp_fees {
        if paid_str.is_empty() {
            format!(
                "Showing {} of {} VSP fees",
                format_with_commas(shown_vsp_fees as u64),
                format_with_commas(total_vsp_fees as u64)
            )
        } else {
            format!(
                "Showing {} of {} VSP fees · {paid_str} total",
                format_with_commas(shown_vsp_fees as u64),
                format_with_commas(total_vsp_fees as u64)
            )
        }
    } else if shown_vsp_fees > 0 {
        let noun = if shown_vsp_fees == 1 {
            "VSP fee"
        } else {
            "VSP fees"
        };
        if paid_str.is_empty() {
            format!("{} {noun}", format_with_commas(shown_vsp_fees as u64))
        } else {
            format!(
                "{} {noun} · {paid_str} total",
                format_with_commas(shown_vsp_fees as u64)
            )
        }
    } else {
        String::new()
    };
    ui.set_vsp_fee_list_note(vsp_fee_list_note.into());

    let vsp_fee_rows: Vec<VspFeeRow> = snap
        .staking
        .vsp_fees
        .iter()
        .map(|vf| {
            let status_label = if vf.confirmations == 0 {
                "Pending".to_string()
            } else {
                format!("{} confs", format_with_commas(u64::from(vf.confirmations)))
            };
            let (fee_addr_prefix, fee_addr_middle, fee_addr_suffix) =
                split_address_for_display(&vf.fee_address);
            VspFeeRow {
                fee_txid: vf.fee_txid.clone().into(),
                short_fee_txid: vf.short_fee_txid.clone().into(),
                ticket_hash: vf.ticket_hash.clone().into(),
                short_ticket_hash: vf.short_ticket_hash.clone().into(),
                vsp_host: vf.vsp_host.clone().into(),
                amount_label: format_fee_atoms_dcr(vf.amount).into(),
                mining_fee_label: format!("{} DCR", vf.mining_fee.format_precise()).into(),
                status_label: status_label.into(),
                confirmed: vf.confirmations > 0,
                block_label: vf
                    .block_height
                    .map_or_else(
                        || "Unmined".to_string(),
                        |h| format!("Block #{}", format_with_commas(u64::from(h))),
                    )
                    .into(),
                age: vf.age.clone().into(),
                fee_address: vf.fee_address.clone().into(),
                fee_addr_prefix: fee_addr_prefix.into(),
                fee_addr_middle: fee_addr_middle.into(),
                fee_addr_suffix: fee_addr_suffix.into(),
                account: vf.account.clone().into(),
            }
        })
        .collect();
    if ui.get_selected_vsp_fee_index() >= vsp_fee_rows.len() as i32 {
        ui.set_selected_vsp_fee_index(-1);
    }
    sync_vec_model_in_place(&state.vsp_fee_model, vsp_fee_rows);
}

fn sync_governance_models(ui: &MainWindow, snap: &WalletSnapshot) {
    let prop_rows: Vec<ProposalRow> = snap
        .proposals
        .iter()
        .map(|p| {
            let (status_label, status_code) = match p.status {
                ProposalStatus::VotingActive => ("Voting Active", 0),
                ProposalStatus::Approved => ("Approved", 1),
                ProposalStatus::Rejected => ("Rejected", 2),
                ProposalStatus::PreVote => ("Pre-Vote", 3),
                ProposalStatus::Finished => ("Finished", 4),
                ProposalStatus::Unknown => ("Unknown", 5),
            };
            let yes_pct = (f32::from(p.yes_tenths) / 1000.0).clamp(0.0, 1.0);
            let no_tenths = if p.quorum_tenths == 0 && p.yes_tenths == 0 {
                0
            } else {
                1000u16.saturating_sub(p.yes_tenths)
            };
            let quorum_pct = (f32::from(p.quorum_tenths) / 1000.0).clamp(0.0, 1.0);
            let quorum_met = p.quorum_tenths >= p.quorum_required_tenths;
            ProposalRow {
                token: p.token.clone().into(),
                title: p.title.clone().into(),
                author: p.author.clone().into(),
                budget: p.budget.clone().into(),
                status_label: status_label.into(),
                status_code,
                time_label: p.time_label.clone().into(),
                summary: p.summary.clone().into(),
                yes_pct,
                yes_label: format!("{:.1}% Yes", f32::from(p.yes_tenths) / 10.0).into(),
                no_label: format!("{:.1}% No", f32::from(no_tenths) / 10.0).into(),
                quorum_pct,
                quorum_label: format!(
                    "{} · {:.1}% of {:.0}% required",
                    if quorum_met {
                        "Quorum Met"
                    } else {
                        "Pending Quorum"
                    },
                    f32::from(p.quorum_tenths) / 10.0,
                    f32::from(p.quorum_required_tenths) / 10.0
                )
                .into(),
                eligible_tickets: p.eligible_tickets as i32,
                eligible_tickets_label: format_with_commas(u64::from(p.eligible_tickets)).into(),
                user_vote: match p.user_vote {
                    VoteChoice::Abstain => 0,
                    VoteChoice::Yes => 1,
                    VoteChoice::No => 2,
                },
            }
        })
        .collect();
    ui.set_proposals(ModelRc::new(VecModel::from(prop_rows)));

    let agenda_rows: Vec<AgendaRow> = snap
        .agendas
        .iter()
        .map(|a| AgendaRow {
            id: a.id.clone().into(),
            title: a.title.clone().into(),
            description: a.description.clone().into(),
            status: a.status.clone().into(),
            choice: match a.choice {
                VoteChoice::Abstain => 0,
                VoteChoice::Yes => 1,
                VoteChoice::No => 2,
            },
        })
        .collect();
    ui.set_agendas(ModelRc::new(VecModel::from(agenda_rows)));

    let tspend_rows: Vec<TSpendRow> = snap
        .tspends
        .iter()
        .map(|ts| TSpendRow {
            hash: ts.hash.clone().into(),
            full_hash: ts.full_hash.clone().into(),
            label: ts.label.clone().into(),
            amount_label: format!("{} DCR", ts.amount.format_short()).into(),
            expires_in: ts.expires_in.clone().into(),
            choice: match ts.choice {
                VoteChoice::Abstain => 0,
                VoteChoice::Yes => 1,
                VoteChoice::No => 2,
            },
        })
        .collect();
    ui.set_tspends(ModelRc::new(VecModel::from(tspend_rows)));
}

fn sync_accounts_models(ui: &MainWindow, snap: &WalletSnapshot, state: &AppState) {
    let mut utxo_counts: HashMap<u32, i32> = HashMap::new();
    for u in &state.cached_utxos {
        *utxo_counts.entry(u.account_index).or_insert(0) += 1;
    }
    let acct_rows: Vec<AccountRow> = snap
        .accounts
        .iter()
        .map(|a| {
            let (role_label, role_code) = match a.role {
                AccountRole::Mixed => ("Mixed · Private", 0),
                AccountRole::Unmixed => ("Unmixed · Queue", 1),
                AccountRole::Standard => ("Standard", 2),
            };
            let (tot_w, tot_f) = a.total.format_split_precise();
            let spendable_ratio = if a.total.0 <= 0 {
                0.0
            } else {
                (a.spendable.0.max(0) as f32 / a.total.0 as f32).clamp(0.0, 1.0)
            };
            AccountRow {
                index: a.index as i32,
                name: a.name.clone().into(),
                role_label: role_label.into(),
                role_code,
                total_label: format!("{} DCR", a.total.format_precise()).into(),
                total_whole: tot_w.into(),
                total_frac: tot_f.into(),
                spendable_label: format!("{} DCR", a.spendable.format_precise()).into(),
                spendable_ratio,
                utxo_count: utxo_counts.get(&a.index).copied().unwrap_or(0),
                xpub_preview: a.xpub_preview.clone().into(),
                xpub_full: a.xpub_full.clone().into(),
                hidden: a.hidden,
            }
        })
        .collect();
    let send_acct_rows: Vec<AccountRow> = acct_rows
        .iter()
        .filter(|a| !a.hidden && !a.name.as_str().eq_ignore_ascii_case("voting"))
        .cloned()
        .collect();
    let receive_acct_rows: Vec<AccountRow> = send_acct_rows
        .iter()
        .filter(|a| a.role_code != 0 && !a.name.as_str().eq_ignore_ascii_case("mixed"))
        .cloned()
        .collect();
    ui.set_accounts(ModelRc::new(VecModel::from(acct_rows)));
    ui.set_send_accounts(ModelRc::new(VecModel::from(send_acct_rows)));
    ui.set_receive_accounts(ModelRc::new(VecModel::from(receive_acct_rows)));
    sync_selected_send_account(ui, snap);
}

fn sync_timestamps_model(ui: &MainWindow, snap: &WalletSnapshot) {
    let ts_rows: Vec<TimestampRow> = snap
        .timestamps
        .iter()
        .map(timestamp_record_to_row)
        .collect();
    ui.set_timestamps(ModelRc::new(VecModel::from(ts_rows)));
}

fn flush_dirty_route(
    ui: &MainWindow,
    snap: &WalletSnapshot,
    state: &mut AppState,
    route_idx: usize,
) {
    if route_idx >= state.route_dirty.len() {
        return;
    }
    state.route_dirty[route_idx] = false;
    match route_idx {
        0 => {
            sync_recent_tx_model(snap, state);
        }
        1 => {
            sync_transactions_model(ui, snap, state);
            refresh_cached_utxos(state);
            sync_accounts_models(ui, snap, state);
            sync_utxos_model(ui, state);
            sync_contacts_model(ui, state);
            refresh_send_amount_and_inline_fee(ui, state);
        }
        2 => {
            let contacts = backend_contact_map(state);
            let notes = backend_tx_notes(state);
            let mix_rows: Vec<TxRow> = snap
                .transactions
                .iter()
                .filter(|t| t.kind == TxKind::CoinJoinMix)
                .map(|t| {
                    tx_record_to_row_with_meta(
                        t,
                        false,
                        contacts.get(&t.address).map(String::as_str),
                        notes.get(&t.txid).map(String::as_str),
                    )
                })
                .collect();
            sync_vec_model_in_place(&state.mix_tx_model, mix_rows);
        }
        3 => {
            sync_tickets_model(ui, snap, state);
            sync_vsp_fees_model(ui, snap, state);
            let all_txs = state.all_transactions();
            let stats_txs: &[TxRecord] = all_txs
                .as_deref()
                .map_or(snap.transactions.as_slice(), Vec::as_slice);
            ui.set_staking_stats(build_staking_stats_data(
                &snap.staking.statistics,
                &snap.staking.est_apy,
                stats_txs,
            ));
        }
        4 => {
            sync_governance_models(ui, snap);
        }
        5 => {
            refresh_cached_utxos(state);
            sync_accounts_models(ui, snap, state);
        }
        6 => {
            sync_timestamps_model(ui, snap);
        }
        _ => {}
    }
}

fn sync_ui(ui: &MainWindow, snap: &WalletSnapshot, state: &mut AppState) {
    state.ensure_list_models_bound(ui);
    let vote_wallet_key = match &state.backend {
        ActiveBackend::Live(sess) => Some(sess.entry().storage_key()),
        ActiveBackend::Demo(_) => Some("demo".to_string()),
        ActiveBackend::None => None,
    };
    let wallet_changed = state.last_synced_wallet_key != vote_wallet_key;
    state.last_synced_wallet_key = vote_wallet_key.clone();
    let prev_snap = if wallet_changed {
        state.last_snapshot = Some(snap.clone());
        None
    } else {
        state.last_snapshot.replace(snap.clone())
    };
    let prev = prev_snap.as_ref();

    let vote_synced =
        snap.network.sync_pct >= 100 || matches!(state.backend, ActiveBackend::Demo(_));
    let newly_voted = collect_new_ticket_votes(
        vote_wallet_key.as_deref(),
        vote_synced,
        &snap.transactions,
        &mut state.vote_notify_wallet,
        &mut state.seen_vote_txids,
        &mut state.vote_notify_armed,
    );
    state.pending_vote_notifications.extend(newly_voted);
    ui.global::<Theme>().set_theme_mode(snap.theme.ui_code());

    ui.set_wallet_name(snap.wallet_name.clone().into());
    ui.set_wallet_is_demo(matches!(state.backend, ActiveBackend::Demo(_)));
    ui.set_wallet_locked(snap.locked);
    ui.set_hide_balances(snap.hide_balances);
    ui.set_hardware_device_label(
        snap.network
            .hardware_device
            .clone()
            .unwrap_or_default()
            .into(),
    );
    ui.set_is_passport_wallet(matches!(
        &state.backend,
        ActiveBackend::Live(live) if live.is_passport_wallet()
    ));
    ui.set_is_keystone_wallet(matches!(
        &state.backend,
        ActiveBackend::Live(live) if live.is_keystone_wallet()
    ));
    ui.set_is_airgap_keystone_wallet(matches!(
        &state.backend,
        ActiveBackend::Live(live) if live.is_airgap_keystone_wallet()
    ));
    let (watch_only_no_hw, receive_acct_label) = match &state.backend {
        ActiveBackend::Live(live) => (
            live.is_watch_only_without_hardware(),
            live.receive_account_display(),
        ),
        ActiveBackend::Demo(_) => (
            false,
            if snap.mix.enabled {
                "Unmixed (StakeShuffle)".to_string()
            } else {
                "Default Account".to_string()
            },
        ),
        ActiveBackend::None => (false, "Default Account".to_string()),
    };
    ui.set_watch_only_no_hw(watch_only_no_hw);

    let total = snap.balances.total();
    let (tot_w, tot_f) = total.format_split_precise();
    ui.set_total_whole(tot_w.into());
    ui.set_total_frac(tot_f.into());
    let currency = state.settings.fiat_currency;
    let rate_minor = active_fiat_rate_minor(state, snap);
    ui.set_fiat_currency_code(currency.ui_code());
    ui.set_fiat_currency_label(currency.code().into());
    ui.set_fiat_available(
        !snap.network.strict_privacy && currency != FiatCurrency::Off && rate_minor > 0,
    );
    ui.set_auto_lock_code(auto_lock_minutes_to_code(state.settings.auto_lock_minutes));
    ui.set_hide_on_unfocus(state.settings.hide_balances_on_unfocus);
    if snap.network.strict_privacy {
        ui.set_fiat_balance("Fiat rate hidden".into());
    } else if currency == FiatCurrency::Off {
        ui.set_fiat_balance(SharedString::new());
    } else if rate_minor <= 0 {
        let fetching = match &state.backend {
            ActiveBackend::Live(live) => {
                let entry = live.entry();
                state.rate_refresh_wallet.as_deref().is_some_and(|wk| {
                    storage_key_matches(wk, entry.network.dir_name(), &entry.slug)
                })
            }
            _ => false,
        };
        ui.set_fiat_balance(
            if fetching {
                format!("Fetching {} rate…", currency.code())
            } else {
                format!("{} rate unavailable", currency.code())
            }
            .into(),
        );
    } else {
        ui.set_fiat_balance(currency.format_hero_balance(total, rate_minor).into());
    }

    // Overview "First 5 Minutes" onboarding banner for newly created empty wallets
    let has_funds = total.0 > 0 || !snap.transactions.is_empty();
    let has_backup = !snap.last_backup_label.is_empty()
        && !snap
            .last_backup_label
            .to_ascii_lowercase()
            .contains("never");
    let show_onboarding = !state.settings.onboarding_dismissed
        && !matches!(state.backend, ActiveBackend::Demo(_))
        && !has_funds;
    ui.set_show_onboarding(show_onboarding);
    ui.set_onboarding_has_backup(has_backup);
    ui.set_onboarding_has_funds(has_funds);
    let (sp_w, sp_f) = snap.balances.spendable.format_split_short();
    ui.set_spendable_whole(sp_w.into());
    ui.set_spendable_frac(sp_f.into());
    let (st_w, st_f) = snap.balances.staked.format_split_short();
    ui.set_staked_whole(st_w.into());
    ui.set_staked_frac(st_f.into());
    let (mx_w, mx_f) = snap.balances.mixing_immature.format_split_short();
    ui.set_mixing_whole(mx_w.into());
    ui.set_mixing_frac(mx_f.into());

    if total.0 <= 0 {
        ui.set_spendable_ratio(0.0);
        ui.set_staked_ratio(0.0);
        ui.set_mixing_ratio(0.0);
    } else {
        let total_f = total.0 as f32;
        ui.set_spendable_ratio((snap.balances.spendable.0.max(0) as f32 / total_f).clamp(0.0, 1.0));
        ui.set_staked_ratio((snap.balances.staked.0.max(0) as f32 / total_f).clamp(0.0, 1.0));
        ui.set_mixing_ratio(
            (snap.balances.mixing_immature.0.max(0) as f32 / total_f).clamp(0.0, 1.0),
        );
    }

    // Sync & Tor rail pill
    ui.set_sync_pct(i32::from(snap.network.sync_pct));
    ui.set_peer_count(snap.network.peer_count as i32);
    ui.set_sync_backend_label(sync_backend_display_label(snap.network.sync_mode).into());
    let mix_tx_count = snap
        .transactions
        .iter()
        .filter(|t| t.kind == TxKind::CoinJoinMix)
        .count();
    ui.set_mix_tx_count(mix_tx_count as i32);
    let sync_prefix = match snap.network.sync_mode {
        SyncBackendMode::Spv => "SPV",
        SyncBackendMode::ManagedDcroxide => "dcroxide",
        SyncBackendMode::ExternalRpc => "RPC",
    };
    let tor_suffix = match snap.network.tor_mode {
        TorMode::Direct => "",
        TorMode::BuiltInArti => " · Arti",
        TorMode::ExternalSocks5 => " · SOCKS5",
    };
    ui.set_sync_status_label(
        format!(
            "{sync_prefix}{tor_suffix} · {}p · {}",
            format_with_commas(u64::from(snap.network.peer_count)),
            snap.network.sync_stage
        )
        .into(),
    );
    let block_height_label = if snap.network.block_height > 0 {
        format!(
            "#{}",
            format_with_commas(u64::from(snap.network.block_height))
        )
    } else {
        "Syncing…".to_string()
    };
    let last_block_age = match &state.backend {
        ActiveBackend::Live(live) => live.last_block_time_label(),
        ActiveBackend::Demo(mock) => mock.last_block_time_label(),
        ActiveBackend::None => "—".to_string(),
    };
    ui.set_sync_block_height_label(block_height_label.into());
    ui.set_sync_last_block_age(last_block_age.into());
    ui.set_sync_stage_detail(snap.network.sync_stage.clone().into());

    // Privacy
    ui.set_auto_mix_enabled(snap.mix.enabled);
    ui.set_mix_paused(snap.mix.paused);
    ui.set_mix_stage(match snap.mix.stage {
        MixEpochStage::Queue => 0,
        MixEpochStage::Pairings => 1,
        MixEpochStage::MixRound => 2,
        MixEpochStage::Broadcast => 3,
    });
    let privacy_pct = snap.balances.privacy_percent();
    ui.set_privacy_pct(i32::from(privacy_pct));
    let gauge_key = (privacy_pct, snap.theme);
    if state.last_gauge_key != Some(gauge_key) {
        state.last_gauge_key = Some(gauge_key);
        ui.set_privacy_gauge_image(render_ring_gauge_image(privacy_pct, snap.theme, 11.5));
        ui.set_mini_privacy_gauge_image(render_ring_gauge_image(privacy_pct, snap.theme, 15.5));
    }
    let (pm_w, pm_f) = snap.balances.mixed.format_split_short();
    ui.set_mixed_whole(pm_w.into());
    ui.set_mixed_frac(pm_f.into());
    let (pu_w, pu_f) = snap.balances.unmixed.format_split_short();
    ui.set_unmixed_whole(pu_w.into());
    ui.set_unmixed_frac(pu_f.into());
    ui.set_epoch_label(format!("Epoch #{}", format_with_commas(snap.mix.epoch_number)).into());
    ui.set_mixpool_status(
        format!(
            "P2P Mixpool · {} peers · Next epoch: {}",
            format_with_commas(u64::from(snap.mix.active_peers)),
            snap.mix.next_epoch_in
        )
        .into(),
    );

    // Staking (using true wallet-wide uncapped ticket counts)
    let live_ticket_count = snap.staking.live_ticket_count;
    let immature_ticket_count = snap.staking.immature_ticket_count;
    let active_ticket_count = live_ticket_count.saturating_add(immature_ticket_count);
    let fee_paid_count = snap.staking.active_fee_paid_count;
    let unregistered_count = snap.staking.active_unregistered_count;
    ui.set_auto_staking_enabled(snap.staking.auto_staking_enabled);
    if state.last_liquid_reserve_synced != Some(snap.staking.liquid_reserve) {
        state.last_liquid_reserve_synced = Some(snap.staking.liquid_reserve);
        ui.set_liquid_reserve_input(snap.staking.liquid_reserve.format_short().into());
    }
    ui.set_liquid_reserve_label(
        format!("{} DCR", snap.staking.liquid_reserve.format_short()).into(),
    );
    ui.set_auto_vsp(snap.staking.auto_vsp);
    ui.set_vsp_connected(snap.staking.active_vsp_connected);
    let vsp_badge = if snap.staking.active_vsp_connected {
        let vsp_prefix = if snap.staking.auto_vsp {
            format!("Auto-VSP ({})", snap.staking.active_vsp_host)
        } else {
            format!("VSP: {}", snap.staking.active_vsp_host)
        };
        format!(
            "{vsp_prefix} · {} fee · {} uptime",
            snap.staking.active_vsp_fee, snap.staking.active_vsp_uptime
        )
    } else if snap.staking.auto_vsp {
        "Auto-VSP · Click Choose VSP".to_string()
    } else {
        format!("VSP: {} (connecting...)", snap.staking.active_vsp_host)
    };
    ui.set_vsp_badge_label(vsp_badge.into());
    if prev.is_none_or(|p| p.staking.available_vsps != snap.staking.available_vsps) {
        let vsp_rows: Vec<VspRow> = snap
            .staking
            .available_vsps
            .iter()
            .map(|v| VspRow {
                url: v.url.clone().into(),
                host: v.host.clone().into(),
                fee_label: v.fee_label.clone().into(),
                uptime_label: v.uptime_label.clone().into(),
                stats_label: v.stats_label.clone().into(),
                accepting: v.accepting_tickets,
                active: v.active,
                recommended: v.recommended,
            })
            .collect();
        ui.set_vsps(ModelRc::new(VecModel::from(vsp_rows)));
    }
    let live_count_label = format_with_commas(u64::from(live_ticket_count));
    let active_count_label = format_with_commas(u64::from(active_ticket_count));
    ui.set_live_tickets_label(live_count_label.clone().into());
    ui.set_immature_tickets_note(if immature_ticket_count > 0 {
        format!(
            "{} immature · ",
            format_with_commas(u64::from(immature_ticket_count))
        )
        .into()
    } else {
        SharedString::new()
    });
    ui.set_eligible_votes_label(live_count_label.into());
    ui.set_staked_locked_label(if immature_ticket_count > 0 {
        format!(
            "+{} immature · {} DCR locked",
            format_with_commas(u64::from(immature_ticket_count)),
            snap.balances.staked.format_short()
        )
        .into()
    } else {
        format!("{} DCR locked", snap.balances.staked.format_short()).into()
    });
    ui.set_ticket_price_label(
        format!("{} DCR", snap.staking.current_ticket_price.format_short()).into(),
    );
    let (tp_w, tp_f) = snap.staking.current_ticket_price.format_split_short();
    ui.set_ticket_price_whole(tp_w.into());
    ui.set_ticket_price_frac(tp_f.into());
    ui.set_next_window_label(format!("Next window: {}", snap.staking.next_window_in).into());
    ui.set_total_rewards_label(
        format!("+{} DCR", snap.staking.total_rewards.format_short()).into(),
    );
    let (tr_w, tr_f) = snap.staking.total_rewards.format_split_short();
    ui.set_total_rewards_whole(format!("+{tr_w}").into());
    ui.set_total_rewards_frac(tr_f.into());
    if prev.is_none_or(|p| p.staking.reward_series != snap.staking.reward_series) {
        let r = &snap.staking.reward_series.ranges;
        let to_hover_model =
            |pts: &[koban_core::StakingHoverSample; 13]| -> ModelRc<ChartHoverPoint> {
                let rows: Vec<ChartHoverPoint> = pts
                    .iter()
                    .map(|pt| ChartHoverPoint {
                        date_label: pt.date_label.clone().into(),
                        value_label: format!("+{} DCR", pt.earned.format_short()).into(),
                        y_norm: f32::from(pt.y_tenths) / 1200.0,
                    })
                    .collect();
                ModelRc::new(VecModel::from(rows))
            };
        let peak_label = |earned: Atoms| -> SharedString {
            if earned.0 > 0 {
                format!("+{} DCR", earned.format_short()).into()
            } else {
                "0.00 DCR".into()
            }
        };
        ui.set_reward_chart(RewardChartSeries {
            label_30d: format!("+{} DCR", r[0].earned.format_short()).into(),
            label_90d: format!("+{} DCR", r[1].earned.format_short()).into(),
            label_1y: format!("+{} DCR", r[2].earned.format_short()).into(),
            peak_30d: peak_label(r[0].earned),
            peak_90d: peak_label(r[1].earned),
            peak_1y: peak_label(r[2].earned),
            peak_all: peak_label(r[3].earned),
            line_30d: r[0].line_svg.clone().into(),
            line_90d: r[1].line_svg.clone().into(),
            line_1y: r[2].line_svg.clone().into(),
            line_all: r[3].line_svg.clone().into(),
            area_30d: r[0].area_svg.clone().into(),
            area_90d: r[1].area_svg.clone().into(),
            area_1y: r[2].area_svg.clone().into(),
            area_all: r[3].area_svg.clone().into(),
            end_y_30d: f32::from(r[0].end_y_tenths) / 1200.0,
            end_y_90d: f32::from(r[1].end_y_tenths) / 1200.0,
            end_y_1y: f32::from(r[2].end_y_tenths) / 1200.0,
            end_y_all: f32::from(r[3].end_y_tenths) / 1200.0,
            points_30d: to_hover_model(&r[0].hover_points),
            points_90d: to_hover_model(&r[1].hover_points),
            points_1y: to_hover_model(&r[2].hover_points),
            points_all: to_hover_model(&r[3].hover_points),
        });
    }
    ui.set_est_apy_label(format!("Est. {} APY", snap.staking.est_apy).into());
    ui.set_vsp_fee_summary(
        format!(
            "{} / {active_count_label} Paid",
            format_with_commas(u64::from(fee_paid_count))
        )
        .into(),
    );
    let has_fee_warning = active_ticket_count > 0 && fee_paid_count < active_ticket_count;
    ui.set_vsp_fee_warning(has_fee_warning);
    let vsp_fee_subtitle = if active_ticket_count == 0 {
        "No active tickets".to_string()
    } else if unregistered_count > 0 {
        format!(
            "{} missing VSP — click Register below",
            format_with_commas(u64::from(unregistered_count))
        )
    } else if fee_paid_count == active_ticket_count {
        format!("All {active_count_label} active tickets fee-paid")
    } else {
        format!(
            "{} of {active_count_label} awaiting VSP fee",
            format_with_commas(u64::from(
                active_ticket_count.saturating_sub(fee_paid_count)
            ))
        )
    };
    ui.set_vsp_fee_subtitle(vsp_fee_subtitle.into());
    let total_tickets = snap.staking.total_ticket_count as usize;
    let ticket_list_note = if total_tickets > snap.tickets.len() {
        format!(
            "Showing {} of {} tickets",
            format_with_commas(snap.tickets.len() as u64),
            format_with_commas(total_tickets as u64)
        )
    } else {
        String::new()
    };
    ui.set_ticket_list_note(ticket_list_note.into());
    let active_route = ui.get_active_route();
    let sync_all_routes = wallet_changed || prev.is_none();

    if prev.is_none_or(|p| {
        p.staking.statistics != snap.staking.statistics
            || p.staking.est_apy != snap.staking.est_apy
            || p.transactions != snap.transactions
    }) {
        if sync_all_routes || active_route == 3 {
            let all_txs = state.all_transactions();
            let stats_txs: &[TxRecord] = all_txs
                .as_deref()
                .map_or(snap.transactions.as_slice(), Vec::as_slice);
            ui.set_staking_stats(build_staking_stats_data(
                &snap.staking.statistics,
                &snap.staking.est_apy,
                stats_txs,
            ));
        } else {
            state.route_dirty[3] = true;
        }
    }
    sync_staking_status(ui, state);

    // Receive address + live QR code & optional ?amount= / ?memo= URI generation
    let (active_recv_addr, active_recv_label, active_recv_idx) =
        if state.receive_account_override.is_some() {
            backend_active_receive_address(state)
        } else {
            let default_idx = snap
                .accounts
                .iter()
                .find(|a| {
                    if snap.mix.enabled {
                        a.name.eq_ignore_ascii_case("unmixed")
                    } else {
                        a.index == 0
                    }
                })
                .map_or(0, |a| a.index);
            (
                snap.receive_address.clone(),
                receive_acct_label,
                default_idx,
            )
        };
    let (recv_pre, recv_mid, recv_suf) = split_address_for_display(&active_recv_addr);
    ui.set_receive_account_label(active_recv_label.into());
    ui.set_receive_target_account(active_recv_idx as i32);
    ui.set_receive_address(active_recv_addr.as_str().into());
    ui.set_receive_address_prefix(recv_pre.into());
    ui.set_receive_address_middle(recv_mid.into());
    ui.set_receive_address_suffix(recv_suf.into());
    refresh_receive_qr_and_uri(ui, &active_recv_addr, state);

    // Governance & Settings
    ui.set_open_proposals(snap.proposals_needing_vote() as i32);
    ui.set_total_proposals(snap.proposals.len() as i32);
    let active_wallet_key = state.active_live_wallet_key();
    ui.set_politeia_syncing(
        active_wallet_key.is_some() && state.politeia_sync_wallet == active_wallet_key,
    );
    ui.set_sync_mode(match snap.network.sync_mode {
        SyncBackendMode::Spv => 0,
        SyncBackendMode::ManagedDcroxide => 1,
        SyncBackendMode::ExternalRpc => 2,
    });
    ui.set_tor_mode(match snap.network.tor_mode {
        TorMode::Direct => 0,
        TorMode::BuiltInArti => 1,
        TorMode::ExternalSocks5 => 2,
    });
    ui.set_block_explorer(match snap.network.block_explorer {
        BlockExplorer::DataDcrPw => 0,
        BlockExplorer::DcrdataOrg => 1,
    });
    ui.set_explorer_label(snap.network.block_explorer.label().into());
    ui.set_socks5_addr(snap.network.socks5_addr.clone().into());
    ui.set_arti_bootstrap_pct(i32::from(snap.network.arti_bootstrap_pct));
    ui.set_tor_isolation(snap.network.tor_isolation);
    ui.set_strict_privacy(snap.network.strict_privacy);
    ui.set_last_backup_label(snap.last_backup_label.clone().into());
    ui.set_rescan_busy(state.rescan_in_flight);

    // Route-gated list models: rebuild active route immediately, mark off-screen
    // changed routes dirty so they flush lazily when visited.
    if sync_all_routes {
        sync_contacts_model(ui, state);
    }

    if prev.is_none_or(|p| {
        p.transactions != snap.transactions
            || p.staking.total_vsp_fee_count != snap.staking.total_vsp_fee_count
    }) {
        let vsp_fee_count = snap.staking.total_vsp_fee_count.max(
            u32::try_from(
                snap.transactions
                    .iter()
                    .filter(|t| t.kind == TxKind::VspFee)
                    .count(),
            )
            .unwrap_or(u32::MAX),
        );
        ui.set_vsp_fee_count(i32::try_from(vsp_fee_count).unwrap_or(i32::MAX));

        if sync_all_routes || active_route == 0 {
            sync_recent_tx_model(snap, state);
        } else {
            state.route_dirty[0] = true;
        }

        if sync_all_routes || active_route == 2 {
            let contacts = backend_contact_map(state);
            let notes = backend_tx_notes(state);
            let mix_rows: Vec<TxRow> = snap
                .transactions
                .iter()
                .filter(|t| t.kind == TxKind::CoinJoinMix)
                .map(|t| {
                    tx_record_to_row_with_meta(
                        t,
                        false,
                        contacts.get(&t.address).map(String::as_str),
                        notes.get(&t.txid).map(String::as_str),
                    )
                })
                .collect();
            sync_vec_model_in_place(&state.mix_tx_model, mix_rows);
        } else {
            state.route_dirty[2] = true;
        }

        if sync_all_routes || active_route == 1 {
            sync_transactions_model(ui, snap, state);
        } else {
            state.route_dirty[1] = true;
        }
    }

    // VSP Fees ledger model (Staking -> Fees tab)
    if prev.is_none_or(|p| {
        p.staking.vsp_fees != snap.staking.vsp_fees
            || p.staking.total_vsp_fee_count != snap.staking.total_vsp_fee_count
            || p.staking.statistics.total_vsp_fees_paid
                != snap.staking.statistics.total_vsp_fees_paid
    }) {
        if sync_all_routes || active_route == 3 {
            sync_vsp_fees_model(ui, snap, state);
        } else {
            state.route_dirty[3] = true;
        }
    }

    // Tickets model (filtered in Rust and patched in-place for Staking's ListView)
    if prev.is_none_or(|p| p.tickets != snap.tickets) {
        if sync_all_routes || active_route == 3 {
            sync_tickets_model(ui, snap, state);
        } else {
            state.route_dirty[3] = true;
        }
    }

    // Governance models (Proposals, Agendas, TSpends)
    if prev.is_none_or(|p| {
        p.proposals != snap.proposals || p.agendas != snap.agendas || p.tspends != snap.tspends
    }) {
        if sync_all_routes || active_route == 4 {
            sync_governance_models(ui, snap);
        } else {
            state.route_dirty[4] = true;
        }
    }

    // Accounts + Coin Control UTXO models (shared across Transactions & Accounts)
    if prev.is_none_or(|p| {
        p.accounts != snap.accounts
            || p.default_send_account != snap.default_send_account
            || p.transactions != snap.transactions
            || (snap.accounts.is_empty() && p.balances.spendable != snap.balances.spendable)
    }) {
        if sync_all_routes || active_route == 1 || active_route == 5 {
            refresh_cached_utxos(state);
            sync_accounts_models(ui, snap, state);
            sync_utxos_model(ui, state);
            refresh_send_amount_and_inline_fee(ui, state);
        } else {
            state.route_dirty[1] = true;
            state.route_dirty[5] = true;
        }
    }

    // dcrtime Timestamps model
    ui.set_dcrtime_server(snap.dcrtime_server.clone().into());
    if prev.is_none_or(|p| p.timestamps != snap.timestamps) {
        if sync_all_routes || active_route == 6 {
            sync_timestamps_model(ui, snap);
        } else {
            state.route_dirty[6] = true;
        }
    }
}

fn present_timestamp_submit_result(w: &MainWindow, rec: &TimestampRecord) {
    w.set_timestamp_preview_label(rec.label.clone().into());
    w.set_timestamp_preview_size(rec.file_size_label.clone().into());
    w.set_timestamp_preview_digest(rec.digest.clone().into());
    w.set_selected_timestamp_index(0);
    let is_err = rec.status == TimestampStatus::InvalidProof;
    let msg = match rec.status {
        TimestampStatus::Anchored => format!(
            "Already anchored on Decred ({}) · Merkle proof verified",
            rec.short_txid
        ),
        TimestampStatus::UnverifiedAnchor => rec.status_detail.clone(),
        TimestampStatus::PendingAnchor => format!(
            "Timestamped {} · queued for next hourly Decred anchor",
            rec.label
        ),
        TimestampStatus::InvalidProof => rec.status_detail.clone(),
        TimestampStatus::NotFound => format!("Recorded {}", rec.label),
    };
    show_toast(w, &msg, is_err);
}

fn present_timestamp_verify_result(w: &MainWindow, rec: &TimestampRecord) {
    let is_err = rec.status == TimestampStatus::InvalidProof;
    let toast_msg = match rec.status {
        TimestampStatus::Anchored => {
            format!("Verified on Decred · {}", rec.chain_timestamp_label)
        }
        TimestampStatus::UnverifiedAnchor => {
            format!(
                "Merkle proof consistent (anchor not verified on-chain) · {}",
                rec.chain_timestamp_label
            )
        }
        TimestampStatus::PendingAnchor => {
            format!("Found on dcrtime · {}", rec.chain_timestamp_label)
        }
        TimestampStatus::NotFound => "Digest not found on dcrtime yet".to_string(),
        TimestampStatus::InvalidProof => rec.status_detail.clone(),
    };
    w.set_verify_result(timestamp_record_to_row(rec));
    w.set_has_verify_result(true);
    show_toast(w, &toast_msg, is_err);
}

fn timestamp_record_to_row(rec: &TimestampRecord) -> TimestampRow {
    let (status_label, status_code) = match rec.status {
        TimestampStatus::Anchored => ("Anchored", 0),
        TimestampStatus::PendingAnchor => ("Pending", 1),
        TimestampStatus::NotFound => ("Not Found", 2),
        TimestampStatus::InvalidProof => ("Invalid Proof", 3),
        TimestampStatus::UnverifiedAnchor => ("Unverified Anchor", 4),
    };
    let leaves_label = if rec.num_leaves == 0 {
        "—".to_string()
    } else if rec.num_leaves == 1 {
        "1 leaf".to_string()
    } else {
        format!("{} leaves", format_with_commas(u64::from(rec.num_leaves)))
    };
    TimestampRow {
        label: rec.label.clone().into(),
        digest: rec.digest.clone().into(),
        short_digest: rec.short_digest.clone().into(),
        size_label: rec.file_size_label.clone().into(),
        status_label: status_label.into(),
        status_detail: rec.status_detail.clone().into(),
        status_code,
        server_time: rec.server_timestamp_label.clone().into(),
        chain_time: rec.chain_timestamp_label.clone().into(),
        txid: rec.txid.clone().into(),
        short_txid: rec.short_txid.clone().into(),
        merkle_root: rec.merkle_root.clone().into(),
        merkle_verified: rec.merkle_verified,
        leaves_label: leaves_label.into(),
        proof_json: rec.proof_json.clone().into(),
    }
}

#[cfg(target_os = "linux")]
fn prefer_kde_dialogs() -> bool {
    std::env::var("KDE_FULL_SESSION").is_ok()
        || std::env::var("XDG_CURRENT_DESKTOP")
            .map(|d| d.to_ascii_uppercase().contains("KDE"))
            .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn run_linux_dialog_candidates(
    candidates: &[(&str, &[&str])],
) -> Result<Option<Option<PathBuf>>, String> {
    for (bin, args) in candidates {
        match Command::new(bin).args(*args).output() {
            Ok(output) => {
                if output.status.success() {
                    let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if chosen.is_empty() {
                        return Ok(Some(None));
                    }
                    return Ok(Some(Some(PathBuf::from(chosen))));
                }
                return Ok(Some(None));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("Failed to launch {bin}: {err}")),
        }
    }
    Ok(None)
}

#[cfg(target_os = "linux")]
fn pick_file_dialog(title: &str) -> Result<Option<PathBuf>, String> {
    let kdialog = ("kdialog", &["--title", title, "--getopenfilename", "."][..]);
    let zenity = ("zenity", &["--file-selection", "--title", title][..]);
    let qarma = ("qarma", &["--file-selection", "--title", title][..]);
    let yad = ("yad", &["--file", "--title", title][..]);
    let candidates = if prefer_kde_dialogs() {
        [kdialog, zenity, qarma, yad]
    } else {
        [zenity, kdialog, qarma, yad]
    };
    run_linux_dialog_candidates(&candidates)?.ok_or_else(|| {
        "No desktop file picker found — paste a file path or SHA-256 digest directly".to_string()
    })
}

#[cfg(target_os = "macos")]
fn pick_file_dialog(title: &str) -> Result<Option<PathBuf>, String> {
    let output = Command::new("osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "POSIX path of (choose file with prompt (item 1 of argv))",
            "-e",
            "end run",
            "--",
            title,
        ])
        .output()
        .map_err(|err| format!("Failed to open macOS file chooser: {err}"))?;
    if output.status.success() {
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(chosen)))
        }
    } else {
        Ok(None)
    }
}

#[cfg(target_os = "windows")]
fn pick_file_dialog(title: &str) -> Result<Option<PathBuf>, String> {
    const SCRIPT: &str = "\
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
        Add-Type -AssemblyName System.Windows.Forms; \
        $d = New-Object System.Windows.Forms.OpenFileDialog; \
        $d.Title = $env:KOBAN_DLG_TITLE; \
        if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { \
            [Console]::Out.Write($d.FileName) \
        }";
    let output = Command::new("powershell")
        .env("KOBAN_DLG_TITLE", title)
        .args(["-NoProfile", "-Sta", "-Command", SCRIPT])
        .output()
        .map_err(|err| format!("Failed to open Windows file chooser: {err}"))?;
    if output.status.success() {
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(chosen)))
        }
    } else {
        Ok(None)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn pick_file_dialog(_title: &str) -> Result<Option<PathBuf>, String> {
    Err(
        "Native file picker unavailable on this platform — paste a file path or SHA-256 digest"
            .to_string(),
    )
}

#[cfg(target_os = "linux")]
fn save_file_dialog(
    title: &str,
    initial_dir: &Path,
    fallback_dir: &Path,
    default_filename: &str,
) -> Result<Option<PathBuf>, String> {
    let default_path = initial_dir.join(default_filename).display().to_string();
    let kdialog_path = if default_path.starts_with('-') {
        format!("./{default_path}")
    } else {
        default_path.clone()
    };
    let file_arg = format!("--filename={default_path}");
    let kdialog = (
        "kdialog",
        &[
            "--title",
            title,
            "--getsavefilename",
            &kdialog_path,
            "image/png image/svg+xml",
        ][..],
    );
    let zenity = (
        "zenity",
        &[
            "--file-selection",
            "--save",
            "--confirm-overwrite",
            "--title",
            title,
            &file_arg,
        ][..],
    );
    let qarma = (
        "qarma",
        &[
            "--file-selection",
            "--save",
            "--confirm-overwrite",
            "--title",
            title,
            &file_arg,
        ][..],
    );
    let yad = (
        "yad",
        &[
            "--file",
            "--save",
            "--confirm-overwrite",
            "--title",
            title,
            &file_arg,
        ][..],
    );
    let candidates = if prefer_kde_dialogs() {
        [kdialog, zenity, qarma, yad]
    } else {
        [zenity, kdialog, qarma, yad]
    };
    match run_linux_dialog_candidates(&candidates)? {
        Some(chosen) => Ok(chosen),
        None => Ok(Some(fallback_dir.join(default_filename))),
    }
}

#[cfg(target_os = "macos")]
fn save_file_dialog(
    title: &str,
    _initial_dir: &Path,
    _fallback_dir: &Path,
    default_filename: &str,
) -> Result<Option<PathBuf>, String> {
    let output = Command::new("osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "POSIX path of (choose file name with prompt (item 1 of argv) default name (item 2 of argv))",
            "-e",
            "end run",
            "--",
            title,
            default_filename,
        ])
        .output()
        .map_err(|err| format!("Failed to open macOS save dialog: {err}"))?;
    if output.status.success() {
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(chosen)))
        }
    } else {
        Ok(None)
    }
}

#[cfg(target_os = "windows")]
fn save_file_dialog(
    title: &str,
    initial_dir: &Path,
    _fallback_dir: &Path,
    default_filename: &str,
) -> Result<Option<PathBuf>, String> {
    const SCRIPT: &str = "\
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
        Add-Type -AssemblyName System.Windows.Forms; \
        $d = New-Object System.Windows.Forms.SaveFileDialog; \
        $d.Title = $env:KOBAN_DLG_TITLE; \
        $d.InitialDirectory = $env:KOBAN_DLG_DIR; \
        $d.FileName = $env:KOBAN_DLG_NAME; \
        $d.DefaultExt = 'png'; \
        $d.Filter = 'PNG Image (*.png)|*.png|SVG Vector (*.svg)|*.svg'; \
        if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { \
            [Console]::Out.Write($d.FileName) \
        }";
    let output = Command::new("powershell")
        .env("KOBAN_DLG_TITLE", title)
        .env("KOBAN_DLG_DIR", initial_dir.as_os_str())
        .env("KOBAN_DLG_NAME", default_filename)
        .args(["-NoProfile", "-Sta", "-Command", SCRIPT])
        .output()
        .map_err(|err| format!("Failed to open Windows save dialog: {err}"))?;
    if output.status.success() {
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(chosen)))
        }
    } else {
        Ok(None)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn save_file_dialog(
    _title: &str,
    _initial_dir: &Path,
    fallback_dir: &Path,
    default_filename: &str,
) -> Result<Option<PathBuf>, String> {
    Ok(Some(fallback_dir.join(default_filename)))
}

#[cfg(target_os = "linux")]
fn save_passport_file_dialog(
    title: &str,
    initial_dir: &Path,
    fallback_dir: &Path,
    default_filename: &str,
) -> Result<Option<PathBuf>, String> {
    let default_path = initial_dir.join(default_filename).display().to_string();
    let kdialog_path = if default_path.starts_with('-') {
        format!("./{default_path}")
    } else {
        default_path.clone()
    };
    let file_arg = format!("--filename={default_path}");
    let kdialog = (
        "kdialog",
        &["--title", title, "--getsavefilename", &kdialog_path][..],
    );
    let zenity = (
        "zenity",
        &[
            "--file-selection",
            "--save",
            "--confirm-overwrite",
            "--title",
            title,
            &file_arg,
        ][..],
    );
    let qarma = (
        "qarma",
        &[
            "--file-selection",
            "--save",
            "--confirm-overwrite",
            "--title",
            title,
            &file_arg,
        ][..],
    );
    let yad = (
        "yad",
        &[
            "--file",
            "--save",
            "--confirm-overwrite",
            "--title",
            title,
            &file_arg,
        ][..],
    );
    let candidates = if prefer_kde_dialogs() {
        [kdialog, zenity, qarma, yad]
    } else {
        [zenity, kdialog, qarma, yad]
    };
    match run_linux_dialog_candidates(&candidates)? {
        Some(chosen) => Ok(chosen),
        None => Ok(Some(fallback_dir.join(default_filename))),
    }
}

#[cfg(target_os = "macos")]
fn save_passport_file_dialog(
    title: &str,
    initial_dir: &Path,
    fallback_dir: &Path,
    default_filename: &str,
) -> Result<Option<PathBuf>, String> {
    save_file_dialog(title, initial_dir, fallback_dir, default_filename)
}

#[cfg(target_os = "windows")]
fn save_passport_file_dialog(
    title: &str,
    initial_dir: &Path,
    _fallback_dir: &Path,
    default_filename: &str,
) -> Result<Option<PathBuf>, String> {
    const SCRIPT: &str = "\
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
        Add-Type -AssemblyName System.Windows.Forms; \
        $d = New-Object System.Windows.Forms.SaveFileDialog; \
        $d.Title = $env:KOBAN_DLG_TITLE; \
        $d.InitialDirectory = $env:KOBAN_DLG_DIR; \
        $d.FileName = $env:KOBAN_DLG_NAME; \
        $d.Filter = 'Passport Files (*.dcrtx;*.dcrmsg;*.dcr;*.dcracct)|*.dcrtx;*.dcrmsg;*.dcr;*.dcracct|All Files (*.*)|*.*'; \
        if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { \
            [Console]::Out.Write($d.FileName) \
        }";
    let output = Command::new("powershell")
        .env("KOBAN_DLG_TITLE", title)
        .env("KOBAN_DLG_DIR", initial_dir.as_os_str())
        .env("KOBAN_DLG_NAME", default_filename)
        .args(["-NoProfile", "-Sta", "-Command", SCRIPT])
        .output()
        .map_err(|err| format!("Failed to open Windows save dialog: {err}"))?;
    if output.status.success() {
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(chosen)))
        }
    } else {
        Ok(None)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn save_passport_file_dialog(
    _title: &str,
    _initial_dir: &Path,
    fallback_dir: &Path,
    default_filename: &str,
) -> Result<Option<PathBuf>, String> {
    Ok(Some(fallback_dir.join(default_filename)))
}

fn activate_live_session(session: &mut PurseSession, settings: &AppSettings) -> Option<String> {
    session.activate_with_settings(settings).err()
}

#[cfg(test)]
mod tests {
    fn build_command_palette_entries(
        query: &str,
        snap: Option<&super::WalletSnapshot>,
        rail_collapsed: bool,
        theme: super::ThemeMode,
    ) -> Vec<(super::CommandItem, super::CommandPaletteAction)> {
        super::build_command_palette_entries_with_context(
            query,
            snap,
            rail_collapsed,
            theme,
            &[],
            &[],
            None,
        )
    }

    fn tx_matches_activity_filter(
        t: &super::TxRecord,
        filter: i32,
        show_vsp_fees: bool,
        query_lower: &str,
    ) -> bool {
        super::tx_matches_activity_filter_with_meta(
            t,
            filter,
            show_vsp_fees,
            query_lower,
            None,
            None,
        )
    }

    fn tx_record_to_row(t: &super::TxRecord) -> super::TxRow {
        super::tx_record_to_row_with_meta(t, false, None, None)
    }

    #[test]
    fn all_wallet_constructors_apply_settings_before_starting_sync() {
        let src = include_str!("main.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        let constructors = [
            "PurseSession::open_existing(",
            "PurseSession::create_new(",
            "PurseSession::restore_from_seed_with_options(",
            "PurseSession::restore_from_passport_seed_with_options(",
            "PurseSession::create_watch_only(",
            "PurseSession::create_hardware_wallet_from_exported_xpub(",
            "PurseSession::create_passport_wallet(",
            "PurseSession::create_keystone_airgap_wallet(",
        ];
        for ctor in constructors {
            let start = code
                .find(ctor)
                .unwrap_or_else(|| panic!("missing constructor call {ctor}"));
            let call_end = code[start..].find(") {").expect("call block");
            let call_snippet = &code[start..start + call_end];
            assert!(
                !call_snippet.contains("true,"),
                "{ctor} must pass start_spv=false before applying saved settings: {call_snippet}"
            );
            let arm_snippet = &code[start + call_end..code.len().min(start + call_end + 640)];
            assert!(
                arm_snippet.contains("activate_live_session("),
                "{ctor} must activate via shared activate_live_session helper: {arm_snippet}"
            );
            if ctor != "PurseSession::open_existing(" {
                assert!(
                    arm_snippet.contains("remember_active_wallet("),
                    "{ctor} must persist last_wallet via remember_active_wallet: {arm_snippet}"
                );
            }
        }
        assert!(
            code.contains("PoliteiaBgEvent::WalletOpenFinished")
                && code.contains("retire_backend_async(")
                && code.contains("wait_for_retiring_wallets(")
                && code.contains("PendingUnlockAction::AutoMix")
                && code.contains("on_unlock_modal_closed("),
            "main.rs must open/retire wallets off the GUI thread and resume Auto-Mix after unlock"
        );
        let open_fin = code
            .rfind("PoliteiaBgEvent::WalletOpenFinished {")
            .expect("WalletOpenFinished handler");
        let open_fin_snippet = &code[open_fin..code.len().min(open_fin + 1200)];
        assert!(
            open_fin_snippet.contains("remember_active_wallet("),
            "WalletOpenFinished must persist last_wallet via remember_active_wallet"
        );
        assert!(
            code.contains("WalletRegistry::resolve_startup_wallet_index(")
                && code.contains("ui.invoke_open_wallet("),
            "main() must auto-open the persisted or sole wallet on startup"
        );
    }

    #[test]
    fn preview_send_preserves_full_eight_decimal_precision() {
        let src = include_str!("main.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        let modal_start = code
            .find("fn open_send_confirm_modal(")
            .expect("open_send_confirm_modal");
        let modal_snippet = &code[modal_start..code.len().min(modal_start + 1800)];
        assert!(
            modal_snippet.contains("p.amount.format_precise()")
                && modal_snippet.contains("p.estimated_fee.format_precise()"),
            "open_send_confirm_modal must format send amount and fee with full 8-decimal precision: {modal_snippet}"
        );
        assert!(
            !modal_snippet.contains("p.amount.format_ledger()")
                && !modal_snippet.contains("p.estimated_fee.format_ledger()"),
            "open_send_confirm_modal must not truncate send amount or fee via format_ledger(): {modal_snippet}"
        );
        let start = code.find("ui.on_preview_send(").expect("on_preview_send");
        let end = code[start..]
            .find("ui.on_cancel_send_confirm(")
            .map_or(code.len(), |off| start + off);
        let snippet = &code[start..end];
        assert!(
            snippet.contains("open_send_confirm_modal(")
                && snippet.contains("PendingUnlockAction::PreviewSend")
                && snippet.contains("w.set_show_unlock_modal(true)"),
            "on_preview_send must open Confirm Send via open_send_confirm_modal and prompt unlock modal when locked: {snippet}"
        );
    }

    #[test]
    fn overview_rewards_are_bound_live_and_tx_drawer_masks_balances() {
        let overview = include_str!("../../koban-ui/ui/views/overview.slint");
        assert!(
            !overview.contains("+18.42 DCR") && !overview.contains("+342.85 DCR"),
            "OverviewView must bind live total-rewards-label instead of hardcoded demo rewards"
        );
        assert!(
            overview.contains("in property <string> total-rewards-label"),
            "OverviewView must expose total-rewards-label property"
        );
        let txs = include_str!("../../koban-ui/ui/views/transactions.slint");
        let drawer_idx = txs
            .find("Amount / Fee")
            .expect("Amount / Fee drawer section");
        let drawer_snippet = &txs[drawer_idx..txs.len().min(drawer_idx + 260)];
        assert!(
            drawer_snippet.contains("hide-balances"),
            "TransactionsView detail drawer must mask amount and fee when hide-balances is true: {drawer_snippet}"
        );
    }

    #[test]
    fn generated_seed_implements_drop_zeroize_and_main_avoids_unzeroized_seed_vec() {
        let wallets_src = include_str!("../../koban-core/src/wallets.rs");
        assert!(
            wallets_src.contains("impl Drop for GeneratedSeed"),
            "GeneratedSeed must implement Drop to zeroize mnemonic and word strings"
        );
        let main_src = include_str!("main.rs");
        let code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);
        assert!(
            !code.contains("seed.bytes.as_bytes().to_vec()"),
            "on_create_wallet must pass seed.bytes.as_bytes() directly without un-zeroized Vec<u8> clone"
        );
    }

    #[test]
    fn tor_isolation_toggle_is_wired_end_to_end() {
        let settings_rs = include_str!("../../koban-core/src/settings.rs");
        assert!(
            settings_rs.contains("pub tor_isolation: bool"),
            "AppSettings must persist tor_isolation"
        );
        let app_slint = include_str!("../../koban-ui/ui/app.slint");
        assert!(
            app_slint.contains("tor-isolation <=> root.tor-isolation"),
            "MainWindow must bind SettingsView.tor-isolation"
        );
        assert!(
            app_slint.contains("toggle-tor-isolation"),
            "MainWindow must wire toggle-tor-isolation callback"
        );
    }

    #[test]
    fn keyboard_shortcuts_pulsing_indicators_and_reward_series_are_wired() {
        let app_slint = include_str!("../../koban-ui/ui/app.slint");
        assert!(
            app_slint.contains("capture-key-pressed") && app_slint.contains("Key.Escape"),
            "MainWindow must handle Escape and keyboard shortcuts via FocusScope"
        );
        let components_slint = include_str!("../../koban-ui/ui/components.slint");
        assert!(
            components_slint.contains("export component PulsingDot")
                && components_slint.contains("root.pulsing")
                && components_slint.contains("animation-tick()"),
            "PulsingDot must gate animation-tick() behind root.pulsing"
        );
        let overview_slint = include_str!("../../koban-ui/ui/views/overview.slint");
        assert!(
            overview_slint.contains("in property <RewardChartSeries> reward-chart"),
            "OverviewView must bind live RewardChartSeries"
        );
    }

    #[test]
    fn no_slint_for_loop_uses_unsized_rectangle_wrapper() {
        let views = [
            (
                "accounts.slint",
                include_str!("../../koban-ui/ui/views/accounts.slint"),
            ),
            (
                "dcrtime.slint",
                include_str!("../../koban-ui/ui/views/dcrtime.slint"),
            ),
            (
                "governance.slint",
                include_str!("../../koban-ui/ui/views/governance.slint"),
            ),
            (
                "launcher.slint",
                include_str!("../../koban-ui/ui/views/launcher.slint"),
            ),
            (
                "overview.slint",
                include_str!("../../koban-ui/ui/views/overview.slint"),
            ),
            (
                "privacy.slint",
                include_str!("../../koban-ui/ui/views/privacy.slint"),
            ),
            (
                "settings.slint",
                include_str!("../../koban-ui/ui/views/settings.slint"),
            ),
            (
                "staking.slint",
                include_str!("../../koban-ui/ui/views/staking.slint"),
            ),
            (
                "tools.slint",
                include_str!("../../koban-ui/ui/views/tools.slint"),
            ),
            (
                "transactions.slint",
                include_str!("../../koban-ui/ui/views/transactions.slint"),
            ),
        ];

        for (name, src) in views {
            let lines: Vec<&str> = src.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("for ") && trimmed.ends_with(": Rectangle {") {
                    let mut found_height = false;
                    for next in &lines[idx + 1..] {
                        let nt = next.trim();
                        if nt.starts_with("height:") {
                            found_height = true;
                            break;
                        }
                        if nt.ends_with('{') || nt == "}" {
                            break;
                        }
                    }
                    assert!(
                        found_height,
                        "{name}:{} has a `for ... : Rectangle` without an explicit `height:`, which collapses rows in VerticalLayout",
                        idx + 1
                    );
                }
            }
        }

        let gov = include_str!("../../koban-ui/ui/views/governance.slint");
        let sub_idx = gov
            .find("Participate in Politeia proposals")
            .expect("governance subtitle");
        let tabs_idx = gov.find("Politeia Proposals").expect("governance sub-tabs");
        let between = &gov[sub_idx..tabs_idx];
        assert!(
            between.contains("HorizontalLayout {"),
            "GovernanceView sub-tab bar must live in its own HorizontalLayout row below the subtitle"
        );
    }

    #[test]
    fn ring_gauge_svg_renders_for_all_percentages_and_themes() {
        for theme in [
            super::ThemeMode::ObsidianGold,
            super::ThemeMode::WashiInk,
            super::ThemeMode::DecredBlue,
            super::ThemeMode::DecredModern,
            super::ThemeMode::Stealth,
        ] {
            for pct in [0u8, 1, 50, 94, 100] {
                let img = super::render_ring_gauge_image(pct, theme, 11.5);
                assert!(
                    img.size().width > 0 && img.size().height > 0,
                    "ring gauge SVG must decode cleanly for pct={pct}, theme={theme:?}"
                );
            }
        }
    }

    #[test]
    fn toast_hover_countdown_governance_spacing_and_vsp_selector_are_wired() {
        let app = include_str!("../../koban-ui/ui/app.slint");
        assert!(
            app.contains("out property <bool> toast-hovered")
                && app.contains("in-out property <float> toast-progress")
                && app.contains("callback notify-toast-shown()"),
            "MainWindow must wire toast hover-pause, countdown progress bar, and reset callback"
        );
        assert!(
            app.contains("public function write-clipboard(value: string)")
                && app.contains("clipboard-helper := TextInput")
                && app.contains("single-line: false;")
                && app.contains("clipboard-helper.text = \"\";"),
            "MainWindow must expose a multiline hidden clipboard bridge that clears secret text after copying"
        );
        let main_src = include_str!("main.rs");
        let main_code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);
        assert!(
            main_code.contains("clipboard: Option<arboard::Clipboard>")
                && main_code.contains("invoke_write_clipboard"),
            "koban-app must keep arboard::Clipboard persistent on AppState and route Wayland through Slint's native clipboard"
        );

        let gov = include_str!("../../koban-ui/ui/views/governance.slint");
        let action_idx = gov
            .find("\"Action Needed\"")
            .expect("Action Needed label in GovernanceView");
        let header_window = &gov[action_idx.saturating_sub(1400)..action_idx];
        assert!(
            header_window.contains("spacing: 12px;"),
            "GovernanceView proposal card header row must enforce spacing between Action Needed and the time pill"
        );

        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        assert!(
            staking.contains("in property <[VspRow]> vsps")
                && staking.contains("callback select-vsp(int)")
                && staking.contains("callback enable-auto-vsp()")
                && staking.contains("in-out property <string> buy-ticket-count")
                && staking.contains("callback preview-buy-tickets(string)")
                && staking.contains("callback step-buy-ticket-count(int)"),
            "StakingView must expose the Decred VSP directory picker and manual ticket count/confirmation callbacks"
        );
        assert!(
            app.contains("in-out property <bool> show-ticket-confirm")
                && app.contains("callback preview-buy-tickets(string)")
                && app.contains("callback confirm-buy-tickets()")
                && app.contains("Confirm Ticket Purchase"),
            "MainWindow must wire the Confirm Ticket Purchase modal and callbacks"
        );

        let launcher = include_str!("../../koban-ui/ui/views/launcher.slint");
        assert!(
            launcher.contains("seed-col-1")
                && launcher.contains("seed-col-2")
                && launcher.contains("seed-col-3")
                && launcher.contains("seed-birthday")
                && launcher.contains("callback copy-generated-seed()")
                && launcher.contains("create-bip39-pass")
                && launcher.contains("restore-bip39-pass")
                && launcher.contains("YYYY-MM-DD"),
            "LauncherView must render 3 numbered seed columns, seed birthday, copy-seed button, BIP-39 passphrase fields, and flexible date/height birthday input"
        );
    }

    #[test]
    fn dcrtime_timestamps_route_appears_directly_below_accounts_and_is_wired() {
        let app = include_str!("../../koban-ui/ui/app.slint");
        let accounts_pos = app.find("label: \"Accounts\";").expect("Accounts nav row");
        let timestamps_pos = app
            .find("label: \"Timestamps\";")
            .expect("Timestamps nav row");
        let tools_pos = app.find("label: \"Tools\";").expect("Tools nav row");
        let settings_pos = app.find("label: \"Settings\";").expect("Settings nav row");

        assert!(
            accounts_pos < timestamps_pos && timestamps_pos < tools_pos && tools_pos < settings_pos,
            "Timestamps must appear directly below Accounts and above Tools/Settings in the sidebar"
        );
        assert!(
            app.contains("if event.text == \"9\" { root.active-route = 8; return accept; }")
                && app.contains("active-route == 6 ? \"Timestamps · dcrtime\"")
                && app.contains("DcrtimeView {"),
            "MainWindow must wire Ctrl/Cmd+9, header title, and DcrtimeView at route 6"
        );

        let dcrtime_view = include_str!("../../koban-ui/ui/views/dcrtime.slint");
        let main_src = include_str!("main.rs");
        let main_rs = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);
        assert!(
            dcrtime_view.contains("callback submit-timestamp(string)")
                && dcrtime_view.contains("callback submit-verify(string)")
                && dcrtime_view.contains("callback pick-timestamp-file()")
                && dcrtime_view.contains("callback pick-verify-file()")
                && dcrtime_view.contains("callback refresh-timestamps()")
                && dcrtime_view.contains("callback export-timestamp-proof(string, string)")
                && dcrtime_view.contains("callback export-timestamps-csv()")
                && dcrtime_view.contains("callback export-timestamps-json()")
                && dcrtime_view.contains("label: \"Export CSV\"")
                && dcrtime_view.contains("label: \"Export JSON\"")
                && dcrtime_view.contains("callback delete-timestamp(string)")
                && app.contains("callback export-timestamps-csv()")
                && app.contains("callback export-timestamps-json()")
                && app.contains("callback delete-timestamp(string)")
                && main_rs.contains("ui.on_export_timestamps_csv")
                && main_rs.contains("ui.on_export_timestamps_json")
                && main_rs.contains("maybe_auto_refresh_timestamps")
                && main_rs.contains("pending_timestamp_digests")
                && main_rs.contains("apply_refreshed_timestamps_detailed")
                && main_rs.contains("\"koban-dcrtime-auto-refresh\""),
            "DcrtimeView, MainWindow, and main.rs must wire file picker, timestamp, verify, refresh, automatic pending refresh, proof export, CSV/JSON list export, and delete callbacks"
        );
    }

    #[test]
    fn op_return_and_payment_uri_deep_link_are_wired() {
        let uri = super::startup_payment_uri_from_os_args(
            [
                "dcr-koban",
                "--demo",
                "decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x?amount=1.5&op_return=00cafe",
            ]
            .into_iter()
            .map(std::ffi::OsString::from),
        );
        assert_eq!(
            uri.as_deref(),
            Some("decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x?amount=1.5&op_return=00cafe")
        );
        assert_eq!(
            super::startup_payment_uri_from_os_args(
                ["dcr-koban", "Decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x"]
                    .into_iter()
                    .map(std::ffi::OsString::from)
            )
            .as_deref(),
            Some("Decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x")
        );
        assert_eq!(
            super::startup_payment_uri_from_os_args(
                ["dcr-koban", "--demo"]
                    .into_iter()
                    .map(std::ffi::OsString::from)
            ),
            None
        );

        let app = include_str!("../../koban-ui/ui/app.slint");
        assert!(
            app.contains("in property <string> confirm-send-op-return")
                && app.contains("in property <string> confirm-send-op-return-text")
                && app.contains("in-out property <string> send-op-return-input")
                && app.contains("in-out property <int> send-op-return-mode")
                && app.contains("Attached OP_RETURN Data (0 DCR)"),
            "MainWindow must wire OP_RETURN send input, mode, and confirmation modal display"
        );
        let txs = include_str!("../../koban-ui/ui/views/transactions.slint");
        assert!(
            txs.contains("callback preview-send(string, string, string)")
                && txs.contains("in-out property <string> op-return-input")
                && txs.contains("in-out property <int> op-return-mode")
                && txs.contains("Text Memo")
                && txs.contains("OP_RETURN Data"),
            "TransactionsView must expose the 3-arg preview-send callback, Text Memo toggle, and OP_RETURN field"
        );

        // Behavioral tests for SendComposerTarget prefill, mode selection, conflict handling, and stale-field clearing.
        #[derive(Default)]
        struct MockComposerTarget {
            recipient: String,
            amount: String,
            op_return: String,
            op_return_mode: koban_core::OpReturnInputMode,
            op_return_status: String,
            op_return_is_error: bool,
            tx_sub_mode: i32,
            active_route: i32,
            toasts: Vec<(String, bool)>,
        }
        impl super::SendComposerTarget for MockComposerTarget {
            fn set_recipient(&mut self, value: String) {
                self.recipient = value;
            }
            fn set_amount(&mut self, value: String) {
                self.amount = value;
            }
            fn set_op_return(&mut self, value: String) {
                self.op_return = value;
            }
            fn set_op_return_mode(&mut self, mode: koban_core::OpReturnInputMode) {
                self.op_return_mode = mode;
            }
            fn set_op_return_status(&mut self, status: String, is_error: bool) {
                self.op_return_status = status;
                self.op_return_is_error = is_error;
            }
            fn set_tx_sub_mode(&mut self, mode: i32) {
                self.tx_sub_mode = mode;
            }
            fn set_active_route(&mut self, route: i32) {
                self.active_route = route;
            }
            fn toast(&mut self, message: &str, is_error: bool) {
                self.toasts.push((message.to_string(), is_error));
            }
        }

        let mut target = MockComposerTarget::default();
        let mut pending: Option<String> = None;
        assert!(!super::take_and_apply_pending_payment_uri(
            &mut target,
            &mut pending
        ));
        assert!(target.toasts.is_empty());

        pending = Some(
            "decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x?amount=1.5&op_return=00cafe".to_string(),
        );
        assert!(super::take_and_apply_pending_payment_uri(
            &mut target,
            &mut pending
        ));
        assert!(pending.is_none());
        assert_eq!(target.recipient, "Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x");
        assert_eq!(target.amount, "1.5");
        assert_eq!(target.op_return, "00cafe");
        assert_eq!(target.op_return_mode, koban_core::OpReturnInputMode::Hex);
        assert_eq!(target.op_return_status, "3 / 256 B");
        assert!(!target.op_return_is_error);
        assert_eq!(target.tx_sub_mode, 1);
        assert_eq!(target.active_route, 1);

        // Maya / THORChain ?memo= URI automatically selects Text mode and populates byte counter.
        super::apply_payment_uri_to_composer(
            &mut target,
            "decred:DsVaultAddr1111111111111111111111?amount=5&memo==:BTC.BTC:bc1qtest",
            "Loaded",
        );
        assert_eq!(target.recipient, "DsVaultAddr1111111111111111111111");
        assert_eq!(target.amount, "5");
        assert_eq!(target.op_return, "=:BTC.BTC:bc1qtest");
        assert_eq!(target.op_return_mode, koban_core::OpReturnInputMode::Text);
        assert_eq!(target.op_return_status, "18 / 256 B");
        assert!(!target.op_return_is_error);

        // Conflicting ?op_return= and ?memo= in the same URI must clear payload and emit error toast.
        super::apply_payment_uri_to_composer(
            &mut target,
            "decred:DsVaultAddr1111111111111111111111?op_return=00cafe&memo==:BTC.BTC:bc1qtest",
            "Loaded",
        );
        assert_eq!(target.op_return, "");
        assert!(target.toasts.last().is_some_and(|(_, is_err)| *is_err));

        // Subsequent partial URI omitting amount and op_return must clear both stale fields.
        super::apply_payment_uri_to_composer(
            &mut target,
            "decred:DsSecondAddressOnly111111111111111111",
            "Loaded",
        );
        assert_eq!(target.recipient, "DsSecondAddressOnly111111111111111111");
        assert_eq!(target.amount, "");
        assert_eq!(target.op_return, "");
        assert_eq!(target.op_return_status, "0 / 256 B");
    }

    #[test]
    fn payment_uri_ipc_forwards_authenticated_uri_and_rejects_bad_requests() {
        use std::io::{Read as _, Write as _};
        use std::net::{SocketAddr, TcpStream};
        use std::sync::{Arc, Mutex};

        struct TempDir(super::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = super::fs::remove_dir_all(&self.0);
            }
        }

        let tmp = TempDir(std::env::temp_dir().join(format!(
            "koban-uri-ipc-test-{}-{}",
            std::process::id(),
            super::SystemTime::now()
                .duration_since(super::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        )));
        let dir = &tmp.0;
        let _ = super::fs::remove_dir_all(dir);
        super::fs::create_dir_all(dir).unwrap();

        let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let received_bg = Arc::clone(&received);
        let guard = super::PaymentUriIpcGuard::start(dir, move |uri| {
            received_bg.lock().unwrap().push(uri);
            true
        })
        .expect("start URI IPC guard");

        // 1. Valid authenticated forwarding round-trip succeeds.
        let valid_uri = "decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x?amount=2.25";
        assert!(super::try_forward_payment_uri(dir, valid_uri));
        assert_eq!(
            received.lock().unwrap().as_slice(),
            &[valid_uri.to_string()]
        );

        // 2. Wrong token is rejected.
        let addr = SocketAddr::from(([127, 0, 0, 1], guard.port));
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(format!("{} {valid_uri}\n", "0".repeat(64)).as_bytes())
            .unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut resp = [0u8; 16];
        let n = s.read(&mut resp).unwrap();
        assert_eq!(&resp[..n], b"ERR\n");

        // 3. Non-decred: URI with valid token is rejected.
        let cookie = super::fs::read_to_string(dir.join(super::URI_IPC_COOKIE_FILE)).unwrap();
        let (_, token) = super::parse_uri_ipc_cookie(&cookie).unwrap();
        let mut s2 = TcpStream::connect(addr).unwrap();
        s2.write_all(format!("{token} https://example.com\n").as_bytes())
            .unwrap();
        s2.shutdown(std::net::Shutdown::Write).unwrap();
        let n2 = s2.read(&mut resp).unwrap();
        assert_eq!(&resp[..n2], b"ERR\n");

        // 4. Oversized payload (> 4 KiB) is rejected.
        let mut s3 = TcpStream::connect(addr).unwrap();
        let huge = format!("{token} decred:{}\n", "a".repeat(5000));
        let _ = s3.write_all(huge.as_bytes());
        let _ = s3.shutdown(std::net::Shutdown::Write);
        let n3 = s3.read(&mut resp).unwrap_or(0);
        assert_ne!(&resp[..n3], b"OK\n");

        assert_eq!(
            received.lock().unwrap().len(),
            1,
            "rejected IPC payloads must not invoke URI callback"
        );

        // 5. After drop, cookie is cleaned up and stale cookie falls back cleanly.
        drop(guard);
        assert!(!dir.join(super::URI_IPC_COOKIE_FILE).exists());
        super::fs::write(
            dir.join(super::URI_IPC_COOKIE_FILE),
            format!("1 {}\n", "a".repeat(64)),
        )
        .unwrap();
        assert!(!super::try_forward_payment_uri(dir, valid_uri));

        // 6. Unknown hardware vendor discovery returns empty without touching buses.
        assert!(super::discover_devices_for_expected_vendor(Some("unknown")).is_empty());
    }

    #[test]
    fn utxo_optimizer_privacy_modes_are_wired() {
        let tools = include_str!("../../koban-ui/ui/views/tools.slint");
        let components = include_str!("../../koban-ui/ui/components.slint");
        assert!(
            tools.contains("Mixed Protected")
                && tools.contains("consolidation-mode")
                && tools.contains("confirm-link-addresses")
                && tools.contains("callback optimize-utxos(int)")
                && tools.contains("shrinkable: true;")
                && components.contains("in property <bool> shrinkable: false;"),
            "ToolsView must expose privacy-safe UTXO consolidation modes, CIOH toggle, and shrinkable segmented bars"
        );
        let app = include_str!("../../koban-ui/ui/app.slint");
        assert!(
            app.contains("callback optimize-utxos(int)")
                && app.contains("optimize-utxos(mode) => { root.optimize-utxos(mode); }"),
            "MainWindow must forward optimize-utxos(int) from ToolsView"
        );
    }

    #[test]
    fn send_account_picker_max_sweep_copy_logs_and_wrapped_toast_are_wired() {
        let txs = include_str!("../../koban-ui/ui/views/transactions.slint");
        assert!(
            txs.contains("From Account")
                && txs.contains("in property <[AccountRow]> send-accounts")
                && txs.contains("callback select-send-account(int)")
                && txs.contains("callback fill-max-send(string, string)"),
            "TransactionsView must wire From Account selector and fee-subtracted Max callback"
        );
        let tools = include_str!("../../koban-ui/ui/views/tools.slint");
        assert!(
            tools.contains("callback copy-logs()")
                && tools.contains("label: \"Copy Logs\"")
                && tools.contains("log-scroll := ScrollView")
                && tools.contains("clip: true;"),
            "ToolsView must expose Copy Logs button and clip diagnostic logs inside a bounded ScrollView"
        );
        let app = include_str!("../../koban-ui/ui/app.slint");
        let toast_section = app
            .split("toast-row := HorizontalLayout")
            .nth(1)
            .expect("toast-row in app.slint");
        assert!(
            toast_section.contains("wrap: word-wrap;")
                && !toast_section.contains("overflow: elide;"),
            "Toast overlay must wrap multi-clause error messages instead of eliding"
        );
    }

    #[test]
    fn streamlined_nine_ui_upgrades_and_command_palette_work() {
        // #1, #5, #8: Floating collapsible rail, borderless header (no top-right light/dark pill),
        // route-reactive ambient glow, and Ctrl+K Command Palette
        let app = include_str!("../../koban-ui/ui/app.slint");
        assert!(
            app.contains("in-out property <bool> rail-collapsed")
                && app.contains("in-out property <bool> show-command-palette")
                && app.contains("aura-mint")
                && app.contains("aura-cobalt")
                && app.contains("aura-gold")
                && !app.contains("Theme quick toggle pill"),
            "MainWindow must wire collapsible floating rail, Ctrl+K palette, route-reactive ambient glow, and omit top-right theme pill"
        );

        // #6 & #7: SplitBalanceText, KobanWatermark, and KobanSegmentedBar
        let components = include_str!("../../koban-ui/ui/components.slint");
        assert!(
            components.contains("export component KobanSegmentedBar")
                && components.contains("export component SplitBalanceText"),
            "components.slint must define KobanSegmentedBar and SplitBalanceText"
        );
        let overview = include_str!("../../koban-ui/ui/views/overview.slint");
        assert!(
            overview.contains("KobanWatermark")
                && overview.contains("SplitBalanceText")
                && overview.contains("has-scrub")
                && overview.contains("tx.kind-code == 1 ? Theme.accent-danger-soft")
                && overview.contains("tx.kind-code == 1 ? Theme.accent-danger"),
            "OverviewView must render KobanWatermark, SplitBalanceText, chart scrubbing, and red Sent highlights"
        );

        // #2 & #9A: Focused Transactions modes + branded Koban QR medallion, Save QR, & request URI builder
        let txs = include_str!("../../koban-ui/ui/views/transactions.slint");
        assert!(
            txs.contains("options: [\"Activity\", \"Send DCR\", \"Receive DCR\"]")
                && txs.contains("request-amount-changed")
                && txs.contains("Payment URI copied to clipboard")
                && txs.contains("Save QR…")
                && txs.contains("callback save-receive-qr()")
                && txs.contains("tx.address-display")
                && txs.contains("tx.address-label")
                && txs.contains("CopyableField")
                && txs.contains("CopyableMeta")
                && txs.contains("tx.kind-code == 1 ? Theme.accent-danger")
                && txs.contains(
                    "Theme.stealth-mode ? #7A808E : (Theme.blue-brand ? #3B82FF : #EAC065)"
                )
                && txs.contains("KobanLogo"),
            "TransactionsView must wire Activity/Send/Receive modes, click-to-copy fields, Save QR…, themed QR medallions, and request URI builder"
        );
        let staking_slint = include_str!("../../koban-ui/ui/views/staking.slint");
        let dcrtime_slint = include_str!("../../koban-ui/ui/views/dcrtime.slint");
        let tools_slint = include_str!("../../koban-ui/ui/views/tools.slint");
        assert!(
            components.contains("export component CopyableField")
                && components.contains("export component CopyableMeta")
                && components.contains("vertical-stretch: 0;")
                && components.contains("IconCopy")
                && components.contains("IconCheck")
                && staking_slint.contains("CopyableField")
                && staking_slint.contains("CopyableMeta")
                && dcrtime_slint.contains("CopyableField")
                && dcrtime_slint.contains("CopyableMeta")
                && tools_slint.contains("CopyableField")
                && !txs.contains("label: \"Copy Address\"")
                && !txs.contains("label: \"Copy TxID\"")
                && !staking_slint.contains("label: \"Copy Ticket Hash\"")
                && !staking_slint.contains("label: \"Copy Fee TxID\"")
                && !dcrtime_slint.contains("label: \"Copy TxID\"")
                && !tools_slint.contains("label: \"Copy Signature\""),
            "All detail drawers, Receive DCR, Timestamps, and Tools must use CopyableField/CopyableMeta instead of redundant Copy buttons"
        );
        let icons_slint = include_str!("../../koban-ui/ui/icons.slint");
        assert!(
            icons_slint.contains("koban-logo-blue.svg")
                && icons_slint.contains("koban-logo-stealth.svg")
                && icons_slint.contains("Theme.blue-brand")
                && icons_slint.contains("Theme.stealth-mode"),
            "KobanLogo must switch between gold, Key Blue, and Stealth titanium SVGs by theme"
        );
        let qr_img = super::render_qr_image(
            "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=25.00",
            super::ThemeMode::ObsidianGold,
        );
        assert!(qr_img.size().width >= 150 && qr_img.size().height >= 150);
        for theme in [
            super::ThemeMode::DecredBlue,
            super::ThemeMode::DecredModern,
            super::ThemeMode::Stealth,
        ] {
            let themed_qr = super::render_qr_image(
                "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=25.00",
                theme,
            );
            assert_eq!(qr_img.size(), themed_qr.size());
        }

        for theme in [
            super::ThemeMode::ObsidianGold,
            super::ThemeMode::DecredBlue,
            super::ThemeMode::DecredModern,
            super::ThemeMode::Stealth,
        ] {
            let (png_bytes, svg_text) = super::render_branded_qr_png(
                "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=25.00",
                theme,
            )
            .expect("render branded 768x768 QR PNG");
            assert_eq!(&png_bytes[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
            assert_eq!(&png_bytes[12..16], b"IHDR");
            assert_eq!(
                u32::from_be_bytes(png_bytes[16..20].try_into().unwrap()),
                768
            );
            assert_eq!(
                u32::from_be_bytes(png_bytes[20..24].try_into().unwrap()),
                768
            );
            assert_eq!(
                &png_bytes[png_bytes.len() - 8..png_bytes.len() - 4],
                b"IEND"
            );
            assert!(png_bytes.len() > 2_000);
            match theme {
                super::ThemeMode::DecredBlue => {
                    assert!(svg_text.contains("#2970FF") && svg_text.contains("#3B82FF"));
                }
                super::ThemeMode::DecredModern => {
                    assert!(svg_text.contains("#2970FF") && svg_text.contains("#3D7DFF"));
                }
                super::ThemeMode::Stealth => {
                    assert!(svg_text.contains("#7A808E") && svg_text.contains("#15171D"));
                }
                _ => {
                    assert!(svg_text.contains("#EAC065"));
                }
            }
        }
        assert_eq!(
            super::suggested_qr_filename(
                "Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx",
                "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=25.5"
            ),
            "decred-qr-Dcur2mcG-3Qeqkx-25.5dcr.png"
        );

        // #3 & #4: Horizontal CoinJoin routing pipeline & sub-tabbed Tools
        let privacy = include_str!("../../koban-ui/ui/views/privacy.slint");
        assert!(
            privacy.contains("COINJOIN ROUTING") && privacy.contains("Unmixed #2"),
            "PrivacyView must render the horizontal CoinJoin routing pipeline"
        );
        let tools = include_str!("../../koban-ui/ui/views/tools.slint");
        assert!(
            tools.contains("\"Maintenance & Backup\", \"Message Signing\", \"Diagnostics & Logs\""),
            "ToolsView must organize utilities into three zero-scroll sub-tabs"
        );

        // #5: Command Palette filtering, Decred Blue theme switching, URI detection, and SHA-256 detection
        let all_cmds =
            build_command_palette_entries("", None, false, super::ThemeMode::ObsidianGold);
        assert!(all_cmds.len() >= 15);
        let blue_cmds = build_command_palette_entries(
            "decred blue",
            None,
            false,
            super::ThemeMode::ObsidianGold,
        );
        assert_eq!(blue_cmds[0].0.id.as_str(), "theme-decred-blue");
        let modern_cmds = build_command_palette_entries(
            "decred modern",
            None,
            false,
            super::ThemeMode::ObsidianGold,
        );
        assert_eq!(modern_cmds[0].0.id.as_str(), "theme-decred-modern");
        let stealth_cmds =
            build_command_palette_entries("stealth", None, false, super::ThemeMode::ObsidianGold);
        assert_eq!(stealth_cmds[0].0.id.as_str(), "theme-stealth");
        let ticket_cmds = build_command_palette_entries(
            "ticket buy",
            None,
            false,
            super::ThemeMode::ObsidianGold,
        );
        assert_eq!(ticket_cmds[0].0.id.as_str(), "buy-ticket");
        let uri_cmds = build_command_palette_entries(
            "decred:Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx?amount=12.5",
            None,
            false,
            super::ThemeMode::ObsidianGold,
        );
        assert_eq!(uri_cmds[0].0.id.as_str(), "uri-send");
        let hash_cmds = build_command_palette_entries(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            None,
            false,
            super::ThemeMode::ObsidianGold,
        );
        assert_eq!(hash_cmds[0].0.id.as_str(), "hash-tx");
        assert_eq!(hash_cmds[1].0.id.as_str(), "hash-dcrtime");

        let settings_slint = include_str!("../../koban-ui/ui/views/settings.slint");
        let p_obs = settings_slint
            .find("\"Obsidian & Gold\"")
            .expect("Obsidian & Gold swatch");
        let p_washi = settings_slint
            .find("\"Washi & Ink\"")
            .expect("Washi & Ink swatch");
        let p_modern = settings_slint
            .find("\"Decred Modern\"")
            .expect("Decred Modern swatch");
        let p_blue = settings_slint
            .find("\"Decred Blue\"")
            .expect("Decred Blue swatch");
        let p_stealth = settings_slint.find("\"Stealth\"").expect("Stealth swatch");
        assert!(
            settings_slint.contains("ThemeSwatchCard")
                && p_obs < p_washi
                && p_washi < p_modern
                && p_modern < p_blue
                && p_blue < p_stealth,
            "SettingsView must expose all five theme swatch cards in display order"
        );

        let demo_contacts = vec![koban_core::ContactEntry {
            label: "Cold Vault".to_string(),
            address: "Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx".to_string(),
            note: "Hardware".to_string(),
            created_at: 1,
        }];
        let contact_cmds = super::build_command_palette_entries_with_context(
            "cold vault",
            None,
            false,
            super::ThemeMode::ObsidianGold,
            &demo_contacts,
            &[],
            None,
        );
        assert!(
            contact_cmds
                .iter()
                .any(|(item, _)| item.title.as_str().contains("Cold Vault")),
            "Command palette must surface matching local address book contacts"
        );
        let tor_cmds = super::build_command_palette_entries_with_context(
            "arti",
            None,
            false,
            super::ThemeMode::ObsidianGold,
            &[],
            &[],
            None,
        );
        assert!(
            tor_cmds
                .iter()
                .any(|(item, _)| item.id.as_str() == "toggle-tor"),
            "Command palette must include built-in Tor toggle action"
        );
        let csv_cmds = super::build_command_palette_entries_with_context(
            "staking income",
            None,
            false,
            super::ThemeMode::ObsidianGold,
            &[],
            &[],
            None,
        );
        assert!(
            csv_cmds
                .iter()
                .any(|(item, _)| item.id.as_str() == "export-staking-csv"),
            "Command palette must include Staking Income CSV export action"
        );

        // Paired hardware vendor selection must never fall back to a different vendor's device
        let ledger_dev = super::HardwareDeviceInfo {
            id: "ledger-hid-0".to_string(),
            vendor: koban_core::HardwareVendor::Ledger,
            transport: koban_core::HardwareTransportKind::UsbHid,
            model: "Ledger Nano X".to_string(),
            label: "Ledger".to_string(),
            firmware_version: "2.2.0".to_string(),
            initialized: true,
        };
        assert_eq!(
            super::select_matching_hardware_device(
                std::slice::from_ref(&ledger_dev),
                Some("ledger")
            )
            .unwrap()
            .id,
            "ledger-hid-0"
        );
        assert!(
            super::select_matching_hardware_device(
                std::slice::from_ref(&ledger_dev),
                Some("trezor")
            )
            .is_err(),
            "expecting trezor must not fall back to a connected ledger device"
        );
        assert_eq!(
            super::select_matching_hardware_device(std::slice::from_ref(&ledger_dev), None)
                .unwrap()
                .id,
            "ledger-hid-0"
        );

        let keystone_dev = super::HardwareDeviceInfo {
            id: "keystone-usb:1:4".to_string(),
            vendor: koban_core::HardwareVendor::Keystone,
            transport: koban_core::HardwareTransportKind::KeystoneUsb,
            model: "Keystone 3 Pro".to_string(),
            label: "Keystone 3 Pro".to_string(),
            firmware_version: "4.0.6".to_string(),
            initialized: true,
        };
        assert_eq!(
            super::select_matching_hardware_device(
                &[ledger_dev.clone(), keystone_dev.clone()],
                Some("keystone")
            )
            .unwrap()
            .id,
            "keystone-usb:1:4"
        );
        assert!(
            super::select_matching_hardware_device(
                std::slice::from_ref(&keystone_dev),
                Some("ledger")
            )
            .is_err()
        );

        // Verify Hardware Wallet showcase order (Passport → Keystone → Ledger → Trezor),
        // Keystone & Passport pairing, webcam QR scanner, and hardware SStx ticket purchase
        let app_slint = include_str!("../../koban-ui/ui/app.slint");
        let icons_slint = include_str!("../../koban-ui/ui/icons.slint");
        let launcher_slint = include_str!("../../koban-ui/ui/views/launcher.slint");
        let staking_slint = include_str!("../../koban-ui/ui/views/staking.slint");
        assert!(
            app_slint.contains("callback pair-keystone-wallet(string, int, int, string);")
                && app_slint.contains("callback scan-passport-account-webcam();")
                && app_slint.contains("callback import-passport-account-qr-image();")
                && app_slint.contains("callback airgap-start-webcam-scan();")
                && app_slint.contains("callback buy-hardware-ticket(string, string);")
                && icons_slint.contains("export component IconHwPassport")
                && icons_slint.contains("export component IconHwKeystone")
                && icons_slint.contains("export component IconHwLedger")
                && icons_slint.contains("export component IconHwTrezor")
                && launcher_slint.contains("in-out property <int> hw-vendor: 0;")
                && launcher_slint.contains("hw-stage-body := VerticalLayout {")
                && launcher_slint.contains("preferred-height: hw-stage-body.preferred-height;")
                && staking_slint.contains("Hardware Ticket Purchase (SStx)"),
            "Slint UI must expose Passport/Keystone pairing, custom hardware icons, webcam QR scanner, and hardware SStx ticket purchase"
        );
        let showcase_start = launcher_slint
            .find("// 4-Vendor Showcase Selector:")
            .expect("LauncherView must define the 4-Vendor Showcase Selector");
        let showcase = &launcher_slint[showcase_start..];
        let passport_pos = showcase
            .find("title: \"Passport Prime\";")
            .expect("Passport Prime card missing");
        let keystone_pos = showcase
            .find("title: \"Keystone 3 Pro\";")
            .expect("Keystone 3 Pro card missing");
        let ledger_pos = showcase
            .find("title: \"Ledger\";")
            .expect("Ledger card missing");
        let trezor_pos = showcase
            .find("title: \"Trezor\";")
            .expect("Trezor card missing");
        assert!(
            passport_pos < keystone_pos && keystone_pos < ledger_pos && ledger_pos < trezor_pos,
            "Hardware vendor cards must be ordered Passport Prime -> Keystone 3 Pro -> Ledger -> Trezor"
        );

        // Verify rendered air-gapped QR luma round-trips back through rqrr decoder
        let ur_sample = "UR:DCR-ACCOUNTS/OEADAEGDCXIAIHJTIHJTIHJTIHJT";
        let code =
            qrcode::QrCode::with_error_correction_level(ur_sample.as_bytes(), qrcode::EcLevel::L)
                .expect("encode sample QR");
        let w = code.width();
        let quiet = 4usize;
        let scale = 4usize;
        let side = (w + quiet * 2) * scale;
        let mut luma = vec![255u8; side * side];
        for my in 0..w {
            for mx in 0..w {
                if matches!(code[(mx, my)], qrcode::Color::Dark) {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let py = (my + quiet) * scale + dy;
                            let px = (mx + quiet) * scale + dx;
                            luma[py * side + px] = 0;
                        }
                    }
                }
            }
        }
        let decoded = koban_core::decode_qr_strings_from_luma(side as u32, side as u32, &luma);
        assert!(
            decoded.iter().any(|s| s == ur_sample),
            "rendered QR must decode back to exact UR string, got {decoded:?}"
        );
    }

    #[test]
    fn politeia_sync_and_vote_dispatch_off_ui_thread_and_render_status_labels() {
        let gov = include_str!("../../koban-ui/ui/views/governance.slint");
        assert!(
            gov.contains("in property <bool> politeia-syncing: false;")
                && gov.contains("root.politeia-syncing ? \"Syncing...\" : \"Sync Politeia\"")
                && gov.contains("enabled: !root.politeia-syncing && !root.strict-privacy;")
                && gov.contains("clamp(root.selected-proposal, 0, proposals.length - 1)")
                && gov.contains("(p.user-vote == 2 ? \"Voted No\" : p.status-label)"),
            "GovernanceView must wire politeia-syncing loading state, clamped master selection, and p.status-label fallback"
        );
        let telemetry_idx = gov
            .find("// Voting Telemetry Card")
            .expect("Voting Telemetry Card in GovernanceView");
        let telemetry_snippet = &gov[telemetry_idx..gov.len().min(telemetry_idx + 800)];
        assert!(
            telemetry_snippet.contains("vertical-stretch: 0;")
                && telemetry_snippet.contains("alignment: start;"),
            "Voting Telemetry Card must disable vertical stretch and align content at start so long proposal lists cannot oversize it"
        );

        let app = include_str!("../../koban-ui/ui/app.slint");
        assert!(
            app.contains("in property <bool> politeia-syncing: false;")
                && app.contains("politeia-syncing: root.politeia-syncing;")
                && app.contains("callback drain-politeia-events();"),
            "MainWindow must wire politeia-syncing and drain-politeia-events callback"
        );

        let main_src = include_str!("main.rs");
        let code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);
        assert!(
            code.contains("\"koban-politeia-sync\"")
                && code.contains("\"koban-politeia-vote\"")
                && code.contains("invoke_drain_politeia_events()"),
            "main.rs must execute Politeia sync and voting off the GUI thread and marshal completions back via invoke_from_event_loop"
        );
    }

    #[test]
    #[ignore = "renders live Slint Decred Blue window snapshots to KOBAN_PREVIEW_OUT_DIR"]
    fn capture_decred_blue_theme_previews() {
        use slint::ComponentHandle as _;
        use std::cell::Cell;

        let Some(out_dir) = std::env::var_os("KOBAN_PREVIEW_OUT_DIR").map(super::PathBuf::from)
        else {
            return;
        };
        super::fs::create_dir_all(&out_dir).expect("create preview dir");

        let (qr_png, _) = super::render_branded_qr_png(
            "decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x?amount=25.00",
            super::ThemeMode::DecredBlue,
        )
        .expect("render Decred Blue exported QR PNG");
        super::fs::write(out_dir.join("decred_blue_exported_qr.png"), qr_png)
            .expect("write exported qr png");

        let ui = super::MainWindow::new().expect("create MainWindow");
        ui.window().set_size(slint::LogicalSize::new(1340.0, 860.0));

        let (spv_tx, _spv_rx) = super::bounded::<()>(2);
        let tmp_reg = std::env::temp_dir().join("koban-preview-reg");
        let mut mock = super::MockWalletEngine::new();
        mock.set_theme(super::ThemeMode::DecredBlue);
        let settings = super::AppSettings {
            theme: super::ThemeMode::DecredBlue,
            ..Default::default()
        };

        let mut app_state = super::AppState::new(spv_tx, None);
        app_state.registry = super::WalletRegistry::new(tmp_reg);
        app_state.settings = settings;
        app_state.wallets = Vec::new();
        app_state.receive_request_amount = "25.00".to_string();
        app_state.backend = super::ActiveBackend::Demo(Box::new(mock));
        let state = super::Rc::new(super::RefCell::new(app_state));

        {
            let mut s = state.borrow_mut();
            let snap = s.snapshot().expect("demo snapshot");
            super::sync_ui(&ui, &snap, &mut s);
            ui.set_receive_request_amount("25.00".into());
            ui.set_has_active_wallet(true);
            ui.set_show_launcher(false);
            ui.set_active_route(0);
        }

        ui.show().expect("show window");

        let step = super::Rc::new(Cell::new(0usize));
        let timer = slint::Timer::default();
        let ui_weak = ui.as_weak();
        let st_ref = super::Rc::clone(&state);
        let step_ref = super::Rc::clone(&step);
        timer.start(
            slint::TimerMode::Repeated,
            super::Duration::from_millis(700),
            move || {
                let Some(w) = ui_weak.upgrade() else {
                    let _ = slint::quit_event_loop();
                    return;
                };
                let cur = step_ref.get();
                let save_snap = |name: &str| {
                    if let Ok(buf) = w.window().take_snapshot()
                        && let Ok(png) =
                            super::encode_rgba8_png(buf.width(), buf.height(), buf.as_bytes())
                    {
                        let _ = super::fs::write(out_dir.join(name), png);
                    }
                };
                match cur {
                    0 => {
                        save_snap("decred_blue_overview.png");
                        w.set_tx_sub_mode(2);
                        w.set_active_route(1);
                        let mut s = st_ref.borrow_mut();
                        let addr = w.get_receive_address().to_string();
                        super::refresh_receive_qr_and_uri(&w, &addr, &mut s);
                        step_ref.set(1);
                    }
                    1 => {
                        save_snap("decred_blue_receive_qr.png");
                        w.set_active_route(2);
                        step_ref.set(2);
                    }
                    2 => {
                        save_snap("decred_blue_privacy.png");
                        w.set_active_route(8);
                        step_ref.set(3);
                    }
                    _ => {
                        save_snap("decred_blue_settings.png");
                        let _ = w.hide();
                        let _ = slint::quit_event_loop();
                    }
                }
            },
        );
        slint::run_event_loop().expect("run preview loop");
    }

    #[test]
    fn staking_vsp_and_ticket_purchase_run_off_ui_thread_with_status_and_retry_button() {
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        assert!(
            !staking.contains("Est. 6.4% APY"),
            "StakingView must not hardcode Est. 6.4% APY"
        );
        assert!(
            staking.contains("in property <bool> staking-busy")
                && staking.contains("in property <string> staking-status-text")
                && staking.contains("in property <bool> staking-can-cancel")
                && staking.contains("callback cancel-staking-action()")
                && staking.contains("callback retry-ticket-fee(string)")
                && staking.contains("callback release-unmined-ticket(string)")
                && staking.contains("t.release-action")
                && staking.contains("fee-btn-ta := TouchArea")
                && staking.contains("t.vsp-warning"),
            "StakingView must expose progress banner, cancel action, No VSP warning, clickable Register/Retry button, and unmined Release action"
        );

        let main_src = include_str!("main.rs");
        let main_code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);
        assert!(
            main_code.contains("\"koban-buy-tickets\"")
                && main_code.contains("\"koban-ticket-fee\"")
                && main_code.contains("\"koban-vsp-sync\"")
                && main_code.contains("\"koban-vsp-tickets\"")
                && main_code.contains("on_release_unmined_ticket")
                && main_code.contains("note_ticket_fee_retry_error")
                && main_code.contains("\"Not Accepted\"")
                && main_code.contains("\"Unmined\"")
                && main_code.contains("\"Expired\"")
                && main_code.contains("\"Release\"")
                && main_code.contains("maybe_auto_restore_vsp")
                && main_code.contains(".live_ticket_count")
                && main_code.contains(".immature_ticket_count")
                && main_code.contains(".active_fee_paid_count")
                && main_code.contains(".active_unregistered_count"),
            "koban-app must offload ticket buying, VSP sync, and fee retries off the UI thread, expose Unmined/Not Accepted/Expired/Release handling, and use uncapped wallet-wide ticket counts"
        );
        assert!(
            !main_code.contains("live.buy_tickets_now(")
                && !main_code.contains("live.sync_vsps()")
                && !main_code.contains("live.select_vsp(")
                && !main_code.contains("live.set_custom_vsp("),
            "koban-app must never call blocking live ticket/VSP methods synchronously on the GUI thread"
        );
        let tools = include_str!("../../koban-ui/ui/views/tools.slint");
        let app = include_str!("../../koban-ui/ui/app.slint");
        assert!(
            tools.contains("in property <bool> rescan-busy")
                && tools.contains("callback rescan-wallet(string)")
                && tools.contains("Rescan Blockchain")
                && app.contains("callback rescan-wallet(string)")
                && app.contains("rescan-wallet(from) => { root.rescan-wallet(from); }")
                && main_code.contains("\"koban-manual-rescan\"")
                && main_code.contains("on_rescan_wallet"),
            "ToolsView and MainWindow must wire off-thread Rescan Blockchain action"
        );
    }

    #[test]
    fn inputs_expose_context_menu_and_inline_paste_button() {
        let components = include_str!("../../koban-ui/ui/components.slint");
        let app = include_str!("../../koban-ui/ui/app.slint");
        let icons = include_str!("../../koban-ui/ui/icons.slint");
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        let launcher = include_str!("../../koban-ui/ui/views/launcher.slint");

        assert!(
            icons.contains("export component IconPaste")
                && icons.contains("../assets/icons/paste.svg"),
            "icons.slint must export IconPaste backed by paste.svg"
        );
        assert!(
            components.contains("in property <bool> show-paste: true;")
                && components.contains("ContextMenuArea {")
                && components.contains("enabled: ti.has-selection && !root.password;")
                && components.contains("ti.paste();")
                && components.contains("ti.cut();")
                && components.contains("ti.copy();")
                && components.contains("ti.select-all();")
                && components.contains("IconPaste {"),
            "KobanInput must provide a right-click ContextMenuArea (protecting password fields from cut/copy) and inline IconPaste button"
        );
        assert!(
            app.contains("Palette.color-scheme =")
                && app.contains("cmd-ti.paste();")
                && app.contains("cmd-paste-ta := TouchArea"),
            "MainWindow must sync Palette.color-scheme for context menus and wire paste on the Ctrl+K command palette input"
        );
        assert!(
            staking.contains("show-paste: false;")
                && launcher.contains("show-paste: false;")
                && app.contains("show-paste: false;"),
            "Narrow ticket-count inputs and seed verification quiz boxes must opt out of the inline paste button while keeping right-click menus"
        );
    }

    #[test]
    fn all_modal_dialogs_absorb_interior_clicks_while_scrim_dismisses() {
        let app = include_str!("../../koban-ui/ui/app.slint");
        let scrim_sections: Vec<&str> = app.split("background: Theme.bg-scrim;").skip(1).collect();
        assert_eq!(
            scrim_sections.len(),
            8,
            "expected 8 modal scrim overlays in app.slint (send confirm, air-gapped exchange, webcam scanner, contacts, ticket confirm, unlock, delete wallet, command palette)"
        );
        for (idx, section) in scrim_sections.iter().enumerate() {
            let Some((_, after_card)) = section.split_once("KobanCard {") else {
                panic!("modal #{idx} must contain a KobanCard");
            };
            let card_head = &after_card[..after_card.len().min(600)];
            assert!(
                card_head.contains("TouchArea {"),
                "modal #{idx} KobanCard must include an interior TouchArea so clicks inside the modal do not fall through to the dismiss scrim"
            );
        }
    }

    #[test]
    fn wallet_deletion_is_wired_from_launcher_and_settings_with_name_confirmation() {
        let launcher = include_str!("../../koban-ui/ui/views/launcher.slint");
        let settings = include_str!("../../koban-ui/ui/views/settings.slint");
        let app = include_str!("../../koban-ui/ui/app.slint");
        let icons = include_str!("../../koban-ui/ui/icons.slint");
        let main_src = include_str!("main.rs");
        let main_rs = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);

        assert!(
            icons.contains("export component IconTrash")
                && icons.contains("../assets/icons/trash.svg"),
            "icons.slint must export IconTrash backed by trash.svg"
        );
        assert!(
            launcher.contains("callback request-delete-wallet(int)")
                && launcher.contains("IconTrash {")
                && launcher.contains("root.request-delete-wallet(idx);"),
            "LauncherView must expose a per-wallet delete button wired to request-delete-wallet(idx)"
        );
        assert!(
            settings.contains("callback request-delete-active-wallet()")
                && settings.contains("Danger Zone · Delete Wallet")
                && settings.contains("if !root.is-demo && root.wallet-name != \"\"")
                && settings.contains("root.request-delete-active-wallet();"),
            "SettingsView must expose a Danger Zone delete card hidden in Demo Mode"
        );
        assert!(
            app.contains("show-delete-wallet-modal")
                && app.contains("delete-wallet-input := KobanInput")
                && app.contains(
                    "enabled: root.show-delete-wallet-modal && root.delete-wallet-confirm-valid;"
                )
                && app.contains("Delete Permanently")
                && main_rs.contains("ui.on_request_delete_wallet")
                && main_rs.contains("ui.on_request_delete_active_wallet")
                && main_rs.contains("ui.on_delete_wallet_confirm_changed")
                && main_rs.contains("ui.on_confirm_delete_wallet")
                && main_rs.contains("matches_wallet_delete_confirmation")
                && main_rs.contains("s.registry.delete_wallet(&entry)"),
            "MainWindow and main.rs must wire both entry points into the type-name confirmation modal and WalletRegistry::delete_wallet"
        );
    }

    #[test]
    fn ticket_vote_notifications_suppress_initial_sync_and_format_live_votes() {
        let mk_vote = |txid: &str, short: &str, reward_atoms: i64| super::TxRecord {
            txid: txid.to_string(),
            short_txid: short.to_string(),
            kind: super::TxKind::TicketVote,
            amount: koban_core::Atoms(reward_atoms),
            fee: koban_core::Atoms::ZERO,
            timestamp: "Just now".to_string(),
            timestamp_unix: 1_798_000_000,
            account: "mixed".to_string(),
            confirmations: 1,
            block_height: Some(2_075_000),
            address: String::new(),
            counterparty: String::new(),
            ticket_immature: false,
            vsp_ticket_hash: None,
        };

        let mut tracked = None;
        let mut seen = super::HashSet::new();
        let mut armed = false;

        let hist_vote = mk_vote("hist1", "hist...0001", 14_250_000);
        // While still syncing (<100%), historical votes are absorbed silently.
        assert!(
            super::collect_new_ticket_votes(
                Some("testnet3/w1"),
                false,
                std::slice::from_ref(&hist_vote),
                &mut tracked,
                &mut seen,
                &mut armed,
            )
            .is_empty()
        );
        assert!(!armed);

        // First synced snapshot arms notifications without firing for historical votes.
        assert!(
            super::collect_new_ticket_votes(
                Some("testnet3/w1"),
                true,
                std::slice::from_ref(&hist_vote),
                &mut tracked,
                &mut seen,
                &mut armed,
            )
            .is_empty()
        );
        assert!(armed);

        // A live vote arriving afterwards fires once and is deduplicated on repeat polls.
        let live_vote = mk_vote("live1", "live...0001", 14_250_000);
        let first = super::collect_new_ticket_votes(
            Some("testnet3/w1"),
            true,
            &[live_vote.clone(), hist_vote.clone()],
            &mut tracked,
            &mut seen,
            &mut armed,
        );
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].txid, "live1");

        let dup = super::collect_new_ticket_votes(
            Some("testnet3/w1"),
            true,
            &[live_vote.clone(), hist_vote.clone()],
            &mut tracked,
            &mut seen,
            &mut armed,
        );
        assert!(dup.is_empty());

        let msg_single = super::format_ticket_vote_notification(&first, false).unwrap();
        assert!(msg_single.contains("+0.1425 DCR") && msg_single.contains("live...0001"));
        let msg_hidden = super::format_ticket_vote_notification(&first, true).unwrap();
        assert!(!msg_hidden.contains("0.1425") && msg_hidden.contains("Reward received"));

        let live_vote_2 = mk_vote("live2", "live...0002", 15_750_000);
        let msg_multi =
            super::format_ticket_vote_notification(&[live_vote, live_vote_2], false).unwrap();
        assert!(msg_multi.contains("2 tickets voted!") && msg_multi.contains("+0.3000 DCR"));

        // Switching wallets resets armed/seen state so the new wallet's history doesn't spam.
        let other_hist = mk_vote("other1", "othr...0001", 10_000_000);
        assert!(
            super::collect_new_ticket_votes(
                Some("testnet3/w2"),
                true,
                &[other_hist],
                &mut tracked,
                &mut seen,
                &mut armed,
            )
            .is_empty()
        );
        assert!(armed);
    }

    #[test]
    fn about_build_hash_governance_async_and_staking_privacy_copy_are_wired() {
        let settings = include_str!("../../koban-ui/ui/views/settings.slint");
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        let app = include_str!("../../koban-ui/ui/app.slint");
        let main_src = include_str!("main.rs");
        let main_code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);
        let session_src = include_str!("../../koban-core/src/session.rs");
        let session_code = session_src
            .split("#[cfg(test)]")
            .next()
            .unwrap_or(session_src);

        assert!(
            !super::BUILD_GIT_HASH.is_empty()
                && super::BUILD_GIT_HASH.len() >= 7
                && super::BUILD_GIT_HASH.len() <= 12
                && super::BUILD_GIT_HASH.chars().all(|c| c.is_ascii_hexdigit()),
            "BUILD_GIT_HASH must embed a short git commit hash, got {:?}",
            super::BUILD_GIT_HASH
        );
        assert!(
            settings.contains("in property <string> build-git-hash")
                && settings.contains("\"Version 0.1.0 (\" + root.build-git-hash")
                && settings.contains("label: \"koban.dcr.pw\";")
                && settings.contains("root.open-homepage();")
                && app.contains("build-git-hash: root.build-git-hash;")
                && app.contains("open-homepage => { root.open-homepage(); }")
                && main_code.contains("ui.set_build_git_hash(BUILD_GIT_HASH.into())")
                && main_code.contains("webbrowser::open(\"https://koban.dcr.pw/\")"),
            "Settings -> About Decred Koban must display the clickable koban.dcr.pw pill and embedded short build git hash"
        );
        let hp_pos = settings
            .find("label: \"koban.dcr.pw\";")
            .expect("koban.dcr.pw pill missing");
        let build_pos = settings
            .find("label: \"build \" + root.build-git-hash;")
            .expect("build pill missing");
        assert!(
            hp_pos < build_pos,
            "koban.dcr.pw pill must appear before the build pill"
        );
        assert!(
            main_code.contains("sess.set_agenda_vote_by_id_async")
                && main_code.contains("sess.set_tspend_vote_by_hash_async")
                && main_code.contains("spawn_vsp_vote_choice_sync")
                && main_code.contains("PoliteiaBgEvent::VspVoteChoiceSyncFinished")
                && !main_code.contains("sess.set_agenda_vote(")
                && !main_code.contains("sess.set_tspend_vote("),
            "Governance agenda and tspend choice updates must push VSP setvotechoice off the UI thread"
        );
        let overview = include_str!("../../koban-ui/ui/views/overview.slint");
        let components = include_str!("../../koban-ui/ui/components.slint");
        assert!(
            staking.contains("in property <bool> auto-mix-enabled")
                && staking.contains("disable Auto-Privacy to buy unmixed tickets")
                && staking.contains("centered: true;")
                && overview.contains("in property <bool> auto-mix-enabled")
                && overview.contains("Automatic StakeShuffle is off")
                && components.contains("in property <bool> centered: false;")
                && app.contains("auto-mix-enabled: root.auto-mix-enabled;")
                && app.contains("Standard (unmixed · Auto-Mix Off)")
                && app.contains("centered: true;")
                && session_code.contains("WalletRegistry::reload_entry"),
            "StakingView, OverviewView, and Confirm Ticket Purchase modal must reflect mixed vs unmixed routing clearly"
        );
    }

    #[test]
    fn staking_statistics_tab_and_formatting_are_wired() {
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        let app = include_str!("../../koban-ui/ui/app.slint");
        let main_src = include_str!("main.rs");
        let main_code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);

        assert!(
            staking.contains(
                "options: [\"All\", \"Live\", \"Immature\", \"Voted\", \"Revoked\", \"Fees\", \"Stats\"];"
            ) && staking.contains("in property <StakingStatsData> staking-stats;")
                && staking.contains("if root.ticket-filter == 5")
                && staking.contains("if root.ticket-filter == 6")
                && staking.contains("if root.ticket-filter < 5")
                && staking.contains("Vote Time Distribution")
                && staking.contains("Ticket Lifecycle")
                && staking.contains("Total VSP Fees Paid")
                && staking.contains("hide-balances ? \"+•••• DCR\" : root.staking-stats.lifetime-rewards-label")
                && app.contains("in property <StakingStatsData> staking-stats;")
                && app.contains("staking-stats: root.staking-stats;")
                && main_code.contains("ui.set_staking_stats(build_staking_stats_data("),
            "StakingView, MainWindow, and main.rs must wire the Fees & Stats tabs with privacy masking"
        );

        let empty =
            super::build_staking_stats_data(&koban_core::StakingStatistics::empty(), "6.4%", &[]);
        assert!(!empty.has_tickets);
        assert!(!empty.has_timed_votes);
        assert_eq!(empty.vote_success_label.as_str(), "Pending");
        assert_eq!(empty.yield_source_badge.as_str(), "Est. Network");
        assert_eq!(empty.yield_headline_label.as_str(), "6.4% APY");

        let demo = koban_core::MockWalletEngine::new();
        let snap = demo.snapshot();
        let ui_stats = super::build_staking_stats_data(
            &snap.staking.statistics,
            &snap.staking.est_apy,
            &snap.transactions,
        );
        assert!(!ui_stats.next_vote_eta_label.is_empty());
        assert_eq!(slint::Model::row_count(&ui_stats.monthly_bars), 6);
        assert!(ui_stats.has_tickets);
        assert!(ui_stats.has_timed_votes);
        assert_eq!(ui_stats.voted_tickets_label.as_str(), "72");
        assert_eq!(ui_stats.vote_success_tone, 1);
        assert!(ui_stats.yield_is_realized);
        assert_eq!(ui_stats.yield_source_badge.as_str(), "Realized");
        assert!(ui_stats.yield_headline_label.as_str().ends_with("% APY"));
        assert!(ui_stats.lifetime_rewards_label.as_str().contains("DCR"));
        assert!(
            ui_stats
                .missed_expired_label
                .as_str()
                .contains("0 missed · 1 expired")
        );
        assert!(ui_stats.voted_ratio > 0.8 && ui_stats.live_ratio > 0.0);
    }

    /// Parses Unicode BMP/full-repertoire codepoints from a TrueType font's `cmap` table.
    fn ttf_cmap_codepoints(data: &[u8]) -> std::collections::BTreeSet<u32> {
        let u16_be = |off: usize| u16::from_be_bytes([data[off], data[off + 1]]);
        let i16_be = |off: usize| i16::from_be_bytes([data[off], data[off + 1]]);
        let u32_be = |off: usize| {
            u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
        };

        let num_tables = usize::from(u16_be(4));
        let mut cmap_off = None;
        for i in 0..num_tables {
            let off = 12 + i * 16;
            if &data[off..off + 4] == b"cmap" {
                cmap_off = Some(u32_be(off + 8) as usize);
                break;
            }
        }
        let cmap_off = cmap_off.expect("bundled TTF font must contain a cmap table");
        let num_sub = usize::from(u16_be(cmap_off + 2));
        let mut codepoints = std::collections::BTreeSet::new();

        for i in 0..num_sub {
            let rec = cmap_off + 4 + i * 8;
            let pid = u16_be(rec);
            let eid = u16_be(rec + 2);
            if !matches!((pid, eid), (3, 1) | (3, 10) | (0, 3) | (0, 4)) {
                continue;
            }
            let p = cmap_off + u32_be(rec + 4) as usize;
            match u16_be(p) {
                4 => {
                    let seg_count = usize::from(u16_be(p + 6)) / 2;
                    let end_base = p + 14;
                    let start_base = p + 16 + 2 * seg_count;
                    let delta_base = p + 16 + 4 * seg_count;
                    let ro_base = p + 16 + 6 * seg_count;
                    for s in 0..seg_count {
                        let sc = u16_be(start_base + 2 * s);
                        let ec = u16_be(end_base + 2 * s);
                        let delta = i16_be(delta_base + 2 * s);
                        let ro = u16_be(ro_base + 2 * s);
                        if sc == 0xFFFF {
                            continue;
                        }
                        for cp in sc..=ec {
                            let gid = if ro == 0 {
                                cp.wrapping_add_signed(delta)
                            } else {
                                let addr =
                                    ro_base + 2 * s + usize::from(ro) + 2 * usize::from(cp - sc);
                                let raw = u16_be(addr);
                                if raw == 0 {
                                    0
                                } else {
                                    raw.wrapping_add_signed(delta)
                                }
                            };
                            if gid != 0 {
                                codepoints.insert(u32::from(cp));
                            }
                        }
                    }
                }
                12 => {
                    let n_groups = u32_be(p + 12) as usize;
                    for g in 0..n_groups {
                        let base = p + 16 + g * 12;
                        let sc = u32_be(base);
                        let ec = u32_be(base + 4);
                        for cp in sc..=ec {
                            codepoints.insert(cp);
                        }
                    }
                }
                _ => {}
            }
        }
        codepoints
    }

    #[test]
    fn all_ui_glyphs_are_covered_by_bundled_sora_font() {
        let sora_regular = include_bytes!("../../koban-ui/assets/fonts/Sora-Regular.ttf");
        let covered = ttf_cmap_codepoints(sora_regular);
        assert!(
            covered.len() >= 300,
            "expected Sora-Regular.ttf to expose >= 300 glyphs, got {}",
            covered.len()
        );

        let ui_files: &[(&str, &str)] = &[
            ("app.slint", include_str!("../../koban-ui/ui/app.slint")),
            (
                "components.slint",
                include_str!("../../koban-ui/ui/components.slint"),
            ),
            ("icons.slint", include_str!("../../koban-ui/ui/icons.slint")),
            (
                "tokens.slint",
                include_str!("../../koban-ui/ui/tokens.slint"),
            ),
            ("types.slint", include_str!("../../koban-ui/ui/types.slint")),
            (
                "views/accounts.slint",
                include_str!("../../koban-ui/ui/views/accounts.slint"),
            ),
            (
                "views/dcrtime.slint",
                include_str!("../../koban-ui/ui/views/dcrtime.slint"),
            ),
            (
                "views/governance.slint",
                include_str!("../../koban-ui/ui/views/governance.slint"),
            ),
            (
                "views/launcher.slint",
                include_str!("../../koban-ui/ui/views/launcher.slint"),
            ),
            (
                "views/overview.slint",
                include_str!("../../koban-ui/ui/views/overview.slint"),
            ),
            (
                "views/privacy.slint",
                include_str!("../../koban-ui/ui/views/privacy.slint"),
            ),
            (
                "views/settings.slint",
                include_str!("../../koban-ui/ui/views/settings.slint"),
            ),
            (
                "views/staking.slint",
                include_str!("../../koban-ui/ui/views/staking.slint"),
            ),
            (
                "views/tools.slint",
                include_str!("../../koban-ui/ui/views/tools.slint"),
            ),
            (
                "views/transactions.slint",
                include_str!("../../koban-ui/ui/views/transactions.slint"),
            ),
        ];

        let mut missing = Vec::new();
        for &(name, src) in ui_files {
            for (idx, line) in src.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for ch in line.chars() {
                    let cp = u32::from(ch);
                    if cp > 127 && !covered.contains(&cp) {
                        missing.push(format!("{name}:{} U+{cp:04X} ({ch})", idx + 1));
                    }
                }
            }
        }

        let main_code = include_str!("main.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap_or("");
        for (idx, line) in main_code.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for ch in line.chars() {
                let cp = u32::from(ch);
                if cp > 127 && !covered.contains(&cp) {
                    missing.push(format!("main.rs:{} U+{cp:04X} ({ch})", idx + 1));
                }
            }
        }

        assert!(
            missing.is_empty(),
            "UI sources contain characters missing from bundled Sora-Regular.ttf (would render as [?] on Windows); use bundled SVG icons or Sora-covered characters instead:\n{}",
            missing.join("\n")
        );
    }

    #[test]
    fn dcrdata_price_api_and_auto_fiat_refresh_are_wired() {
        let rates_src = include_str!("../../koban-services/src/rates.rs");
        let main_src = include_str!("main.rs");
        let main_code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);

        assert!(
            rates_src.contains("https://data.dcr.pw/api/v1/price")
                && rates_src.contains("https://api.coingecko.com/api/v3/simple/price")
                && !rates_src.contains("coinbase.com"),
            "rates.rs must use dcrdata-rs price API as primary with CoinGecko fallback and no Coinbase endpoint"
        );
        assert!(
            main_code.contains("maybe_auto_refresh_rate(ui_weak, s, true);")
                && main_code.contains("maybe_auto_refresh_rate(&ui_weak, &mut s, false);")
                && main_code.contains("maybe_auto_refresh_rate(&ui_weak, &mut s, true);"),
            "main.rs must auto-refresh DCR/USD on wallet open, on the periodic timer, and when Strict Privacy Mode is turned off"
        );
    }

    #[test]
    fn narrow_window_cards_and_activity_rows_stay_bounded() {
        let app = include_str!("../../koban-ui/ui/app.slint");
        let components = include_str!("../../koban-ui/ui/components.slint");
        let overview = include_str!("../../koban-ui/ui/views/overview.slint");
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        let privacy = include_str!("../../koban-ui/ui/views/privacy.slint");
        let accounts = include_str!("../../koban-ui/ui/views/accounts.slint");

        let card_def = components
            .split("export component KobanCard")
            .nth(1)
            .expect("KobanCard definition");
        assert!(
            card_def
                .lines()
                .take(12)
                .any(|l| l.contains("min-width: 0px;")),
            "KobanCard must allow shrinking via min-width: 0px so horizontal card strips stay inside narrow windows"
        );
        let kpi_def = components
            .split("export component KpiCard")
            .nth(1)
            .expect("KpiCard definition");
        assert!(
            kpi_def.contains("min-width: 0px;") && kpi_def.matches("overflow: elide;").count() >= 3,
            "KpiCard must allow shrinking and elide title/value/subtitle on narrow widths"
        );
        assert!(
            overview.contains("row-box := Rectangle")
                && overview.contains("clip: true;")
                && (overview.contains("max-width: max(90px, row-box.width * 0.48);")
                    || overview.contains("max-width: max(96px, row-box.width * 0.48);"))
                && overview.contains("max(276px, (root.visible-width - 72px) * 0.50)")
                && overview.matches("min-width: 0px;").count() >= 14,
            "OverviewView bento cards and Recent Activity rows must shrink, clip, elide, and scale 50/50 cleanly across narrow and wide windows"
        );
        let accounts_lines: Vec<&str> = accounts.lines().map(str::trim).collect();
        assert!(
            staking.matches("min-width: 0px;").count() >= 8
                && privacy.matches("min-width: 0px;").count() >= 6
                && accounts_lines
                    .windows(2)
                    .any(|pair| pair == ["horizontal-stretch: 1;", "min-width: 0px;"]),
            "Staking, Privacy, and Accounts multi-column cards must allow shrinking on narrow windows"
        );
        let header_actions = app
            .split("// Ctrl+K Quick Command Palette Pill")
            .nth(1)
            .and_then(|s| s.split("// Active Route Content").next())
            .expect("header action pills section in app.slint");
        assert!(
            header_actions.matches("horizontal-stretch: 0;").count() >= 4,
            "Header Quick Actions, ^K badge, hardware badge, and Lock/Unlock pills must keep horizontal-stretch: 0 so they do not stretch wider than their content"
        );
        let gov = include_str!("../../koban-ui/ui/views/governance.slint");
        let dcrtime = include_str!("../../koban-ui/ui/views/dcrtime.slint");
        assert!(
            components.contains("in property <bool> shrinkable: false;")
                && gov.contains("min-width: 292px;")
                && gov.contains("shrinkable: true;")
                && dcrtime.contains("shrinkable: true;")
                && dcrtime.contains("Only the 32-byte SHA-256 digest is sent."),
            "GovernanceView and DcrtimeView must keep narrow-window shrinkable pills/bars and bounded card footers"
        );
    }

    #[test]
    fn ticket_lifecycle_icons_colors_and_revocation_rows_are_wired() {
        let mk_tx =
            |kind: super::TxKind, amount_atoms: i64, ticket_immature: bool| super::TxRecord {
                txid: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
                    .to_string(),
                short_txid: "abcdef...6789".to_string(),
                kind,
                amount: koban_core::Atoms(amount_atoms),
                fee: koban_core::Atoms(29_900),
                timestamp: "Just now".to_string(),
                timestamp_unix: 1_798_000_000,
                account: "mixed".to_string(),
                confirmations: 1,
                block_height: Some(2_075_000),
                address: "Tsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x".to_string(),
                counterparty: "Tsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x".to_string(),
                ticket_immature,
                vsp_ticket_hash: (kind == super::TxKind::VspFee).then(|| {
                    "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff".to_string()
                }),
            };

        let imm_row =
            tx_record_to_row(&mk_tx(super::TxKind::TicketPurchase, -22_435_000_000, true));
        assert_eq!(imm_row.kind_label.as_str(), "Ticket Immature");
        assert_eq!(imm_row.kind_code, 7);
        assert_eq!(imm_row.address_label.as_str(), "Ticket Voting Address");

        let live_row = tx_record_to_row(&mk_tx(
            super::TxKind::TicketPurchase,
            -22_435_000_000,
            false,
        ));
        assert_eq!(live_row.kind_label.as_str(), "Ticket Purchased");
        assert_eq!(live_row.kind_code, 2);

        let vote_row = tx_record_to_row(&mk_tx(super::TxKind::TicketVote, 14_250_000, false));
        assert_eq!(vote_row.kind_label.as_str(), "Ticket Vote");
        assert_eq!(vote_row.kind_code, 3);
        assert!(vote_row.amount_label.as_str().starts_with('+'));

        let rev_row = tx_record_to_row(&mk_tx(
            super::TxKind::TicketRevocation,
            22_434_970_100,
            false,
        ));
        assert_eq!(rev_row.kind_label.as_str(), "Ticket Revoked");
        assert_eq!(rev_row.kind_code, 6);
        assert_eq!(rev_row.address_label.as_str(), "Revocation Refund Address");
        assert!(rev_row.amount_label.as_str().starts_with('+'));

        let self_row = tx_record_to_row(&mk_tx(super::TxKind::SelfTransfer, -2_530, false));
        assert_eq!(self_row.kind_label.as_str(), "Internal Transfer");
        assert_eq!(self_row.kind_code, 5);
        assert_eq!(self_row.amount_label.as_str(), "-0.0000253 DCR");

        let icons = include_str!("../../koban-ui/ui/icons.slint");
        let tokens = include_str!("../../koban-ui/ui/tokens.slint");
        let components = include_str!("../../koban-ui/ui/components.slint");
        let overview = include_str!("../../koban-ui/ui/views/overview.slint");
        let transactions = include_str!("../../koban-ui/ui/views/transactions.slint");
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        let main_src = include_str!("main.rs");
        let main_code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);

        assert!(
            icons.contains("export component IconTicketVoted")
                && icons.contains("export component IconTicketImmature")
                && icons.contains("export component IconTicketMissed")
                && icons.contains("export component IconTicketRevoked"),
            "icons.slint must export all four ticket lifecycle Lucide icons"
        );
        assert!(
            tokens.contains("out property <color> ticket-voted:")
                && tokens.contains("out property <color> ticket-immature:")
                && tokens.contains("out property <color> ticket-missed:")
                && tokens.contains("out property <color> ticket-revoked:"),
            "tokens.slint must define dedicated semantic ticket-lifecycle color tokens"
        );
        assert!(
            components.contains("in property <int> leading-icon: 0;")
                && components.contains("if leading-icon == 3 : IconTicketVoted")
                && components.contains("if leading-icon == 4 : IconTicketMissed")
                && components.contains("if leading-icon == 5 : IconTicketRevoked"),
            "KobanPill must support leading ticket lifecycle icons"
        );
        assert!(
            overview.contains("IconTicketVoted")
                && overview.contains("IconTicketImmature")
                && overview.contains("IconTicketRevoked")
                && overview.contains("\"Pending · \"")
                && overview.contains("tx.kind-code == 3 ? Theme.ticket-voted")
                && overview.contains("tx.kind-code == 6 ? Theme.ticket-revoked")
                && overview.contains("tx.kind-code == 7 ? Theme.ticket-immature"),
            "OverviewView must render dedicated icons, pending indicator, and colors for voted, immature, and revoked tickets"
        );
        assert!(
            transactions.contains("IconTicketVoted")
                && transactions.contains("IconTicketImmature")
                && transactions.contains("IconTicketRevoked")
                && transactions.contains("tx.kind-code == 3 ? Theme.ticket-voted")
                && transactions.contains("tx.kind-code == 6 ? Theme.ticket-revoked")
                && transactions.contains("tx.kind-code == 7 ? Theme.ticket-immature"),
            "TransactionsView must render dedicated icons and colors for voted, immature, and revoked tickets"
        );
        assert!(
            staking.contains("t.status-code == 7")
                && staking.contains("leading-icon:")
                && staking.contains("Theme.ticket-voted")
                && staking.contains("Theme.ticket-immature")
                && staking.contains("Theme.ticket-revoked")
                && main_code.contains("TxKind::TicketRevocation")
                && main_code.contains("TicketStatus::Missed => (\"Missed\", 7)"),
            "StakingView and main.rs must wire Missed status, pill icons, and Staking filter inclusion for revocations"
        );
    }

    #[test]
    fn vsp_fees_filtering_live_ticket_counts_and_snug_pills_are_wired() {
        let mk_tx = |kind: super::TxKind, amount_atoms: i64| super::TxRecord {
            txid: "feef0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab".to_string(),
            short_txid: "feef01...89ab".to_string(),
            kind,
            amount: koban_core::Atoms(amount_atoms),
            fee: koban_core::Atoms(2_530),
            timestamp: "4m ago".to_string(),
            timestamp_unix: 1_798_000_000,
            account: "mixed".to_string(),
            confirmations: 0,
            block_height: None,
            address: "TsWSF2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mo2a3".to_string(),
            counterparty: "testnet-vsp.jholdstock.uk".to_string(),
            ticket_immature: false,
            vsp_ticket_hash: (kind == super::TxKind::VspFee).then(|| {
                "91a16c0123456789abcdef0123456789abcdef0123456789abcdef0123456068".to_string()
            }),
        };

        let vsp_fee = mk_tx(super::TxKind::VspFee, -2_654);
        let sent = mk_tx(super::TxKind::Sent, -500_000_000);
        let ticket = mk_tx(super::TxKind::TicketPurchase, -5_973_180_000);

        let vsp_row = tx_record_to_row(&vsp_fee);
        assert_eq!(vsp_row.kind_label.as_str(), "VSP Fee");
        assert_eq!(vsp_row.kind_code, 8);
        assert_eq!(vsp_row.amount_label.as_str(), "-0.00002654 DCR");
        assert_eq!(vsp_row.address_label.as_str(), "VSP Fee Address");
        assert_eq!(
            vsp_row.linked_ticket_hash.as_str(),
            "91a16c0123456789abcdef0123456789abcdef0123456789abcdef0123456068"
        );
        assert_eq!(vsp_row.short_linked_ticket.as_str(), "91a16c...6068");

        // Hidden by default in All & Staking, never shown in Sent, revealed by toggle or search.
        assert!(!tx_matches_activity_filter(&vsp_fee, 0, false, ""));
        assert!(tx_matches_activity_filter(&sent, 0, false, ""));
        assert!(tx_matches_activity_filter(&ticket, 0, false, ""));
        assert!(tx_matches_activity_filter(&vsp_fee, 0, true, ""));
        assert!(!tx_matches_activity_filter(&vsp_fee, 1, false, ""));
        assert!(!tx_matches_activity_filter(&vsp_fee, 1, true, ""));
        assert!(!tx_matches_activity_filter(&vsp_fee, 3, false, ""));
        assert!(tx_matches_activity_filter(&vsp_fee, 3, true, ""));
        assert!(tx_matches_activity_filter(&ticket, 3, false, ""));
        // Search finds VSP fees by fee txid, VSP host, or linked ticket hash even when hidden.
        assert!(tx_matches_activity_filter(&vsp_fee, 0, false, "feef01"));
        assert!(tx_matches_activity_filter(&vsp_fee, 0, false, "jholdstock"));
        assert!(tx_matches_activity_filter(&vsp_fee, 0, false, "91a16c"));

        let overview = include_str!("../../koban-ui/ui/views/overview.slint");
        let transactions = include_str!("../../koban-ui/ui/views/transactions.slint");
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        let privacy = include_str!("../../koban-ui/ui/views/privacy.slint");
        let dcrtime = include_str!("../../koban-ui/ui/views/dcrtime.slint");
        let main_src = include_str!("main.rs");
        let main_code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);

        // Live Tickets card must show true live count (not live + immature), with immature surfaced in subtitle.
        assert!(
            main_code.contains("ui.set_live_tickets_label(live_count_label.clone().into())")
                && main_code.contains("ui.set_immature_tickets_note(")
                && main_code.contains("filter(|t| t.kind != TxKind::VspFee)")
                && overview.contains("immature-tickets-note"),
            "Overview and Staking must display true live ticket counts separately from immature tickets and exclude VSP fees from Recent Activity"
        );
        // Transactions toggle + Staking Fees ledger + Ticket Detail Drawer wiring.
        assert!(
            transactions.contains("label: \"VSP Fees (\" + root.vsp-fee-count + \")\"")
                && transactions.contains("Linked Staking Ticket")
                && staking.contains("Ticket Details")
                && staking.contains("VSP Fee · Transaction Details")
                && staking.contains("Linked VSP Fee Transaction")
                && staking.contains("if root.ticket-filter == 5"),
            "Transactions and Staking must wire VSP fee toggle, ticket detail drawer, and dedicated Fees tab"
        );
        // All 4 table-cell KobanPills must sit inside a HorizontalLayout with shrinkable: true so they never stretch to 100% column width.
        for (name, src) in [
            ("staking.slint", staking),
            ("transactions.slint", transactions),
            ("privacy.slint", privacy),
            ("dcrtime.slint", dcrtime),
        ] {
            let lines: Vec<&str> = src.lines().collect();
            let mut found_table_pill = false;
            for (idx, line) in lines.iter().enumerate() {
                if line.contains("KobanPill {") {
                    let prev_non_empty = lines[..idx]
                        .iter()
                        .rev()
                        .copied()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("");
                    if prev_non_empty.contains("alignment: start;")
                        || prev_non_empty.contains("alignment: end;")
                    {
                        found_table_pill = true;
                    }
                    assert!(
                        !prev_non_empty.contains("clip: true;")
                            && !prev_non_empty.contains("height: parent.height;"),
                        "{name}:{} KobanPill must not sit directly inside a non-layout Rectangle (causes full-column width stretch)",
                        idx + 1
                    );
                }
            }
            assert!(
                found_table_pill,
                "{name} must wrap its table-cell KobanPill inside a start/end-aligned HorizontalLayout"
            );
        }
    }

    #[test]
    fn transactions_and_staking_use_virtualized_listview_paging_and_in_place_model_diff() {
        use slint::{Model, VecModel};

        let model: VecModel<i32> = VecModel::from(vec![10, 20, 30]);
        super::sync_vec_model_in_place(&model, vec![10, 25, 30, 40, 50]);
        assert_eq!(model.row_count(), 5);
        assert_eq!(model.row_data(0), Some(10));
        assert_eq!(model.row_data(1), Some(25));
        assert_eq!(model.row_data(4), Some(50));

        super::sync_vec_model_in_place(&model, vec![10, 25]);
        assert_eq!(model.row_count(), 2);
        assert_eq!(model.row_data(0), Some(10));
        assert_eq!(model.row_data(1), Some(25));

        assert!(super::ticket_matches_filter(super::TicketStatus::Live, 0));
        assert!(super::ticket_matches_filter(super::TicketStatus::Live, 1));
        assert!(!super::ticket_matches_filter(
            super::TicketStatus::Immature,
            1
        ));
        assert!(super::ticket_matches_filter(
            super::TicketStatus::Immature,
            2
        ));
        assert!(super::ticket_matches_filter(
            super::TicketStatus::Unmined,
            2
        ));
        assert!(super::ticket_matches_filter(super::TicketStatus::Voted, 3));
        assert!(super::ticket_matches_filter(super::TicketStatus::Missed, 4));
        assert!(super::ticket_matches_filter(
            super::TicketStatus::Revoked,
            4
        ));

        let transactions = include_str!("../../koban-ui/ui/views/transactions.slint");
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        let main_src = include_str!("main.rs");
        let main_code = main_src.split("#[cfg(test)]").next().unwrap_or(main_src);

        assert!(
            transactions.contains("import { ListView, ScrollView }")
                && transactions.contains("tx-list := ListView")
                && transactions.contains("root.load-more-txs()")
                && transactions.contains("vertical-stretch: 1;"),
            "TransactionsView must virtualize rows with ListView and trigger scroll paging"
        );
        assert!(
            staking.contains("import { ListView, ScrollView }")
                && staking.contains("height: min(500px, max(50px, tickets.length * 50px));")
                && staking.contains("height: min(500px, max(48px, vsp-fees.length * 48px));")
                && staking.contains("root.ticket-filter-changed("),
            "StakingView must virtualize My Tickets and Fees tables in bounded ListViews"
        );
        assert!(
            main_code.contains("const TX_PAGE_SIZE: usize = 50;")
                && main_code.contains("on_load_more_txs")
                && main_code.contains("on_ticket_filter_changed")
                && main_code.contains("sync_vec_model_in_place(&state.tx_model")
                && main_code.contains("sync_vec_model_in_place(&state.ticket_model"),
            "main.rs must paginate by 50 rows, patch persistent VecModels in-place, and filter Staking tickets in Rust"
        );
    }

    #[test]
    #[ignore = "renders headless software MainWindow snapshots at narrow widths into KOBAN_NARROW_PREVIEW_OUT_DIR"]
    fn render_narrow_overview_software_preview() {
        use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
        use slint::platform::{Platform, WindowAdapter};
        use std::rc::Rc;

        let clock_ms = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        struct HeadlessPlatform {
            window: Rc<MinimalSoftwareWindow>,
            clock_ms: std::sync::Arc<std::sync::atomic::AtomicU64>,
        }
        impl Platform for HeadlessPlatform {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(Rc::clone(&self.window) as Rc<dyn WindowAdapter>)
            }
            fn duration_since_start(&self) -> std::time::Duration {
                std::time::Duration::from_millis(
                    self.clock_ms.load(std::sync::atomic::Ordering::Relaxed),
                )
            }
        }

        let Some(out_dir) =
            std::env::var_os("KOBAN_NARROW_PREVIEW_OUT_DIR").map(super::PathBuf::from)
        else {
            return;
        };
        super::fs::create_dir_all(&out_dir).expect("create narrow preview dir");

        let sw_window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(HeadlessPlatform {
            window: Rc::clone(&sw_window),
            clock_ms: std::sync::Arc::clone(&clock_ms),
        }))
        .expect("install headless software platform");

        let ui = super::MainWindow::new().expect("create MainWindow");
        let (spv_tx, _spv_rx) = super::bounded::<()>(2);
        let mut mock = super::MockWalletEngine::new();
        mock.set_theme(super::ThemeMode::Stealth);
        let mut app_state = super::AppState::new(spv_tx, None);
        app_state.registry =
            super::WalletRegistry::new(std::env::temp_dir().join("koban-narrow-preview-reg"));
        app_state.settings = super::AppSettings {
            theme: super::ThemeMode::Stealth,
            ..Default::default()
        };
        app_state.backend = super::ActiveBackend::Demo(Box::new(mock));
        let snap = app_state.snapshot().expect("demo snapshot");
        super::sync_ui(&ui, &snap, &mut app_state);
        ui.set_wallet_name("Restored Wallet (Mainnet)".into());
        ui.set_has_active_wallet(true);
        ui.set_show_launcher(false);
        ui.set_active_route(0);

        let demo_rows = vec![
            super::TxRow {
                txid: "0e02b2a3fc".into(),
                short_txid: "0e02b2…a3fc".into(),
                kind_label: "Received".into(),
                kind_code: 0,
                amount_label: "+0.1000 DCR".into(),
                amount_whole: "+0".into(),
                amount_frac: ".1000".into(),
                timestamp: "3h ago".into(),
                confirmed: true,
                ..Default::default()
            },
            super::TxRow {
                txid: "9dfb691cab".into(),
                short_txid: "9dfb69…1cab".into(),
                kind_label: "StakeShuffle Mix".into(),
                kind_code: 4,
                amount_label: "CoinJoin · 0.08 DCR".into(),
                amount_whole: "CoinJoin · 0".into(),
                amount_frac: ".08".into(),
                timestamp: "1d ago".into(),
                confirmed: true,
                ..Default::default()
            },
        ];
        ui.set_recent_txs(super::ModelRc::new(super::VecModel::from(demo_rows)));

        for (w, h, fname) in [
            (960u32, 700u32, "overview_960x700.png"),
            (1080u32, 700u32, "overview_1080x700.png"),
            (1600u32, 900u32, "overview_1600x900.png"),
        ] {
            sw_window.set_size(slint::PhysicalSize::new(w, h));
            let mut pixels = vec![
                    slint::platform::software_renderer::PremultipliedRgbaColor::default();
                    (w * h) as usize
                ];
            sw_window.draw_if_needed(|renderer| {
                renderer.render(&mut pixels, w as usize);
            });
            let mut rgba = Vec::with_capacity((w * h * 4) as usize);
            for p in pixels {
                rgba.extend_from_slice(&[p.red, p.green, p.blue, p.alpha]);
            }
            let png = super::encode_rgba8_png(w, h, &rgba).expect("encode png");
            super::fs::write(out_dir.join(fname), png).expect("write narrow preview png");
        }

        // Also capture every route at narrow 960px width to audit overflow across views.
        let mut tick_ms = 1000u64;
        for (route, w, h, fname) in [
            (1, 960u32, 760u32, "transactions_960x760.png"),
            (2, 960u32, 760u32, "privacy_960x760.png"),
            (3, 960u32, 820u32, "staking_960x820.png"),
            (4, 960u32, 820u32, "governance_960x820.png"),
            (5, 960u32, 760u32, "accounts_960x760.png"),
            (6, 960u32, 820u32, "dcrtime_960x820.png"),
            (7, 960u32, 820u32, "tools_960x820.png"),
            (8, 960u32, 860u32, "settings_960x860.png"),
            (4, 1400u32, 860u32, "governance_1400x860.png"),
        ] {
            ui.set_active_route(route);
            slint::platform::update_timers_and_animations();
            tick_ms += 1000;
            clock_ms.store(tick_ms, std::sync::atomic::Ordering::Relaxed);
            slint::platform::update_timers_and_animations();
            sw_window.set_size(slint::PhysicalSize::new(w, h));
            let mut pixels = vec![
                slint::platform::software_renderer::PremultipliedRgbaColor::default();
                (w * h) as usize
            ];
            sw_window.draw_if_needed(|renderer| {
                renderer.render(&mut pixels, w as usize);
            });
            let mut rgba = Vec::with_capacity((w * h * 4) as usize);
            for p in pixels {
                rgba.extend_from_slice(&[p.red, p.green, p.blue, p.alpha]);
            }
            let png = super::encode_rgba8_png(w, h, &rgba).expect("encode png");
            super::fs::write(out_dir.join(fname), png).expect("write route preview png");
        }

        // Also capture Transaction Detail drawer, Receive DCR, and Staking Ticket drawer at desktop width.
        let render_snap = |fname: &str, w: u32, h: u32, tick: &mut u64| {
            slint::platform::update_timers_and_animations();
            *tick += 1000;
            clock_ms.store(*tick, std::sync::atomic::Ordering::Relaxed);
            slint::platform::update_timers_and_animations();
            sw_window.set_size(slint::PhysicalSize::new(w, h));
            let mut pixels = vec![
                slint::platform::software_renderer::PremultipliedRgbaColor::default();
                (w * h) as usize
            ];
            sw_window.draw_if_needed(|renderer| {
                renderer.render(&mut pixels, w as usize);
            });
            let mut rgba = Vec::with_capacity((w * h * 4) as usize);
            for p in pixels {
                rgba.extend_from_slice(&[p.red, p.green, p.blue, p.alpha]);
            }
            let png = super::encode_rgba8_png(w, h, &rgba).expect("encode png");
            super::fs::write(out_dir.join(fname), png).expect("write detail preview png");
        };

        ui.set_active_route(1);
        ui.set_tx_sub_mode(0);
        ui.set_selected_tx_index(0);
        render_snap("tx_detail_drawer_1400x820.png", 1400, 820, &mut tick_ms);

        ui.set_selected_tx_index(-1);
        ui.set_tx_sub_mode(2);
        render_snap("receive_dcr_1400x820.png", 1400, 820, &mut tick_ms);
        render_snap("receive_dcr_1080x760.png", 1080, 760, &mut tick_ms);

        ui.set_active_route(3);
        ui.set_selected_ticket_index(0);
        render_snap(
            "staking_ticket_drawer_1400x820.png",
            1400,
            820,
            &mut tick_ms,
        );

        // Send DCR live recipient validation states (own wallet, invalid, previously-sent external)
        let demo_engine = super::MockWalletEngine::new();
        ui.set_active_route(1);
        ui.set_tx_sub_mode(1);

        let own_addr = snap.receive_address.clone();
        ui.set_send_recipient_input(own_addr.as_str().into());
        super::set_send_recipient_validation(&ui, &demo_engine.validate_send_recipient(&own_addr));
        render_snap("send_recipient_own_1400x820.png", 1400, 820, &mut tick_ms);

        let bad_addr = "not-a-valid-address";
        ui.set_send_recipient_input(bad_addr.into());
        super::set_send_recipient_validation(&ui, &demo_engine.validate_send_recipient(bad_addr));
        render_snap(
            "send_recipient_invalid_1400x820.png",
            1400,
            820,
            &mut tick_ms,
        );

        if let Some(prev_sent) = snap
            .transactions
            .iter()
            .find(|t| t.kind == super::TxKind::Sent && !t.address.is_empty())
        {
            ui.set_send_recipient_input(prev_sent.address.as_str().into());
            super::set_send_recipient_validation(
                &ui,
                &demo_engine.validate_send_recipient(&prev_sent.address),
            );
            render_snap(
                "send_recipient_repeat_1400x820.png",
                1400,
                820,
                &mut tick_ms,
            );
        }

        // Capture Staking Stats tab, Accounts desktop, Settings theme swatches, and Contacts modal
        ui.set_active_route(3);
        ui.set_selected_ticket_index(-1);
        ui.set_ticket_active_filter(6);
        render_snap("staking_stats_1400x900.png", 1400, 900, &mut tick_ms);

        ui.set_active_route(5);
        render_snap("accounts_1400x820.png", 1400, 820, &mut tick_ms);

        ui.set_active_route(8);
        render_snap("settings_1400x900.png", 1400, 900, &mut tick_ms);

        ui.set_active_route(0);
        ui.set_show_contacts_modal(true);
        render_snap("contacts_modal_1400x820.png", 1400, 820, &mut tick_ms);
        ui.set_show_contacts_modal(false);
        ui.set_show_sync_popover(true);
        render_snap("sync_popover_1400x820.png", 1400, 820, &mut tick_ms);
        ui.set_show_sync_popover(false);

        // Capture nested scroll containers when overflowing to verify scrollbar clearance.
        let many_utxos: Vec<super::UtxoRow> = (0..7)
            .map(|i| super::UtxoRow {
                outpoint_key: format!("deadbeef{i:02}:0").into(),
                short_outpoint: format!("deadbeef…{i:02}:0").into(),
                amount_label: "0.00259491 DCR".into(),
                amount_whole: "0".into(),
                amount_frac: ".00259491".into(),
                confirmations_label: format!("{} confs", 12 + i).into(),
                is_mixed: true,
                selected: i == 0,
                frozen: i == 2,
                ..Default::default()
            })
            .collect();
        ui.set_send_utxos(super::ModelRc::new(super::VecModel::from(many_utxos)));
        ui.set_active_route(1);
        ui.set_tx_sub_mode(1);
        ui.set_send_show_advanced(true);
        render_snap(
            "send_coin_control_scroll_1400x820.png",
            1400,
            820,
            &mut tick_ms,
        );
        ui.set_send_show_advanced(false);

        let many_txs: Vec<super::TxRow> = (0..15)
            .map(|i| super::TxRow {
                txid: format!("txhash{i:060x}").into(),
                short_txid: format!("txhash…{i:04x}").into(),
                kind_label: if i % 2 == 0 { "Received" } else { "Sent" }.into(),
                kind_code: if i % 2 == 0 { 0 } else { 1 },
                amount_label: if i % 2 == 0 {
                    "+12.3456 DCR".into()
                } else {
                    "-4.5000 DCR".into()
                },
                amount_whole: if i % 2 == 0 { "+12" } else { "-4" }.into(),
                amount_frac: if i % 2 == 0 { ".3456" } else { ".5000" }.into(),
                timestamp: format!("{}h ago", i + 1).into(),
                account: "mixed".into(),
                status_label: "Confirmed".into(),
                confirmed: true,
                ..Default::default()
            })
            .collect();
        ui.set_transactions(super::ModelRc::new(super::VecModel::from(many_txs)));
        ui.set_tx_sub_mode(0);
        ui.set_selected_tx_index(-1);
        render_snap("tx_history_scroll_1400x760.png", 1400, 760, &mut tick_ms);

        let many_tickets: Vec<super::TicketRow> = (0..14)
            .map(|i| super::TicketRow {
                full_hash: format!("tickethash{i:054x}").into(),
                short_hash: format!("ticket…{i:04x}").into(),
                status_label: "Live".into(),
                status_code: 0,
                price_label: "224.35 DCR".into(),
                vsp_host: "vsp.example.org".into(),
                fee_paid: true,
                fee_status_label: "Paid".into(),
                age: format!("{}d", i + 1).into(),
                ..Default::default()
            })
            .collect();
        ui.set_tickets(super::ModelRc::new(super::VecModel::from(many_tickets)));
        ui.set_active_route(3);
        ui.set_ticket_active_filter(0);
        ui.set_selected_ticket_index(-1);
        render_snap(
            "staking_tickets_scroll_1400x820.png",
            1400,
            820,
            &mut tick_ms,
        );
    }

    #[test]
    fn send_recipient_validation_and_mainnet_only_placeholders_are_wired() {
        let components = include_str!("../../koban-ui/ui/components.slint");
        let txs = include_str!("../../koban-ui/ui/views/transactions.slint");
        let tools = include_str!("../../koban-ui/ui/views/tools.slint");
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        let app = include_str!("../../koban-ui/ui/app.slint");

        assert!(
            components.contains("in property <int> validation-state: 0;")
                && components.contains("export component ChunkedAddress")
                && txs.contains("callback recipient-changed(string);")
                && txs.contains("validation-state:")
                && txs.contains("recipient-notice-masked")
                && txs.contains("request-amount-state")
                && txs.contains("for acct in root.receive-accounts")
                && txs.contains("ChunkedAddress")
                && app.contains("callback recipient-changed(string);")
                && app.contains("receive-request-amount-state")
                && app.contains("receive-accounts: root.receive-accounts;")
                && app.contains("ChunkedAddress"),
            "Send DCR recipient input, confirmation modal, and Receive DCR request amount must wire live validation-state rings, non-mixed receive accounts, and chunked address review"
        );
        let accounts_slint = include_str!("../../koban-ui/ui/views/accounts.slint");
        assert!(
            accounts_slint.contains("acct.role-code != 0 : KobanButton")
                && !txs.contains("for acct in root.send-accounts : FilterChip {\n                                    label: acct.name;"),
            "Mixed account must never be exposed as a Receive deposit destination"
        );
        assert_eq!(
            super::split_address_for_display("DscUJcXSPzZh2tBuNHtGVfC4N12QDvegtMZ"),
            (
                "DscUJ".to_string(),
                "cXSPz Zh2tB uNHtG VfC4N 12QDv".to_string(),
                "egtMZ".to_string(),
            )
        );
        for (name, src) in [
            ("transactions.slint", txs),
            ("tools.slint", tools),
            ("staking.slint", staking),
        ] {
            assert!(
                !src.contains("Ts...") && !src.contains("Ss...") && !src.contains("Tc..."),
                "{name} must not expose Testnet/Simnet address prefixes in UI placeholders"
            );
        }
        let main_src = include_str!("main.rs");
        assert!(
            main_src.contains("PendingUnlockAction::PreviewSend")
                && main_src.contains("fn open_send_confirm_modal("),
            "Locked Review & Send must prompt the unlock modal and resume into Confirm Send"
        );
    }

    #[test]
    fn nested_scroll_containers_reserve_scrollbar_clearance() {
        let txs = include_str!("../../koban-ui/ui/views/transactions.slint");
        let staking = include_str!("../../koban-ui/ui/views/staking.slint");
        let tools = include_str!("../../koban-ui/ui/views/tools.slint");

        assert!(
            txs.contains("send-scroll := ScrollView")
                && txs.contains("recv-scroll := ScrollView")
                && txs.contains(
                    "width: parent.width - (root.send-utxos.length * 40px > 176px ? 18px : 0px);"
                )
                && txs.contains("tx-list-area := Rectangle")
                && txs.contains(
                    "property <length> sb-pad: transactions.length * 54px > self.height ? 18px : 0px;"
                )
                && txs.contains("property <length> w: self.width - tx-list-area.sb-pad - 24px;")
                && txs.contains("width: parent.width - tx-list-area.sb-pad;"),
            "TransactionsView nested scroll containers must reserve clearance for the 14px overlay scrollbar"
        );
        assert!(
            staking.contains(
                "property <length> w: self.width - (vsp-fees.length * 48px > 500px ? 18px : 0px) - 24px;"
            ) && staking.contains(
                "width: parent.width - (vsp-fees.length * 48px > 500px ? 18px : 0px);"
            ) && staking.contains(
                "property <length> w: self.width - (tickets.length * 50px > 500px ? 18px : 0px) - 24px;"
            ) && staking.contains(
                "width: parent.width - (tickets.length * 50px > 500px ? 18px : 0px);"
            ),
            "StakingView VSP Fees and My Tickets tables must reserve scrollbar clearance in both headers and rows"
        );
        assert!(
            tools.contains("padding-right: 24px;")
                && tools.contains("width: max(0px, log-scroll.visible-width - 38px);"),
            "ToolsView diagnostic log ScrollView must keep wrapped text clear of the overlay scrollbar"
        );
        let settings = include_str!("../../koban-ui/ui/views/settings.slint");
        let privacy = include_str!("../../koban-ui/ui/views/privacy.slint");
        assert!(
            settings.contains("horizontal-stretch: 1;\n    min-width: 0px;\n    preferred-width: 0px;\n    height: 92px;"),
            "ThemeSwatchCard must pin preferred-width: 0px so all 5 theme boxes share equal widths regardless of label length"
        );
        assert!(
            privacy.matches("preferred-width: 0px;").count() >= 8,
            "PrivacyView CoinJoin Routing stages must pin preferred-width: 0px for equal column widths"
        );
    }
}
