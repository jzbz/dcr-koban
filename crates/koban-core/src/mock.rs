// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Stateful deterministic mock wallet engine powering the Milestone M0
//! interactive desktop prototype and headless UI test suites.
//!
//! Replaced for live wallets by `PurseSession` backed directly by
//! `dcr-purse` (`purse-wallet`, `purse-spv`, `purse-rpcsync`, `purse-mixclient`,
//! `purse-vsp`, `purse-ticketbuyer`).

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use koban_services::dcrtime::{
    DCRTIME_MAINNET_HOST, DcrtimeAnchorState, DcrtimeChainInfo, DcrtimeDigestReport,
    DcrtimeVerifyDigest, RESULT_OK, build_single_leaf_branch, decode_sha256_hex,
    evaluate_verify_digest, parse_and_verify_proof_json, resolve_target_digest, short_hex_id,
    try_read_proof_json_input,
};

use crate::metadata::WalletMetadataStore;
use crate::types::{
    AccountRole, AccountSummary, AddressHistorySummary, Atoms, BalanceSummary, BlockExplorer,
    ConsensusAgenda, ContactEntry, FiatCurrency, GovernanceProposal, MAX_MANUAL_TICKET_COUNT,
    MAX_MIXED_MANUAL_TICKET_COUNT, MixEpochStage, MixStatus, NetworkPrivacyConfig, ProposalStatus,
    RecipientValidation, StakingConfig, StakingRewardSeries, StakingStatistics,
    StakingStatisticsInput, SyncBackendMode, ThemeMode, TicketPurchasePreview, TicketRecord,
    TicketStatus, TimestampRecord, TimestampStatus, TorMode, TreasurySpend, TxKind, TxRecord,
    UtxoRecord, VoteChoice, VspFeeRecord, VspOption, WalletSnapshot,
    format_external_address_validation, format_own_address_validation, format_staking_income_csv,
    format_timestamps_csv, format_timestamps_json, is_payment_uri_syntax,
    validate_payment_uri_extras,
};

const RECEIVE_ADDR_POOL: &[&str] = &[
    "Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x",
    "Dsb4n9K7vC2qH5wM8zY1fA6dE3rU7tX2qN9k",
    "Dsh7m3P5xF9tB2cL6wQ4yV8nR1kG5jZ9eW2a",
    "Dsk2r8V4nJ6pT9mC3xH7bW5fY2qL8dN4cS6v",
];

/// Interactive mock engine implementing every user action surfaced in the M0 UI.
#[derive(Debug, Clone)]
pub struct MockWalletEngine {
    snapshot: WalletSnapshot,
    addr_cursor: usize,
    tx_counter: u32,
    metadata: WalletMetadataStore,
}

impl Default for MockWalletEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MockWalletEngine {
    /// Creates a new mock engine pre-populated with realistic Decred Koban data.
    #[must_use]
    pub fn new() -> Self {
        let snapshot = WalletSnapshot {
            wallet_name: "Main Wallet".to_string(),
            locked: false,
            hide_balances: false,
            theme: ThemeMode::ObsidianGold,
            usd_cents_per_dcr: 1500,
            balances: BalanceSummary {
                spendable: Atoms::from_dcr_cents(1120, 40),
                staked: Atoms::from_dcr_cents(3140, 0),
                mixing_immature: Atoms::from_dcr_cents(25, 0),
                mixed: Atoms::from_dcr_cents(4028, 20),
                unmixed: Atoms::from_dcr_cents(257, 20),
            },
            receive_address: RECEIVE_ADDR_POOL[0].to_string(),
            mix: MixStatus {
                enabled: true,
                paused: false,
                epoch_number: 492_014,
                stage: MixEpochStage::MixRound,
                active_peers: 18,
                next_epoch_in: "02:14".to_string(),
                mixed_account: "mixed".to_string(),
                unmixed_account: "unmixed".to_string(),
                mix_change: true,
            },
            staking: StakingConfig {
                auto_staking_enabled: true,
                liquid_reserve: Atoms::from_dcr_cents(500, 0),
                current_ticket_price: Atoms::from_dcr_cents(224, 35),
                next_window_in: "4h 12m".to_string(),
                total_rewards: Atoms::from_dcr_cents(84, 62),
                est_apy: "6.4%".to_string(),
                active_vsp_host: "dcrvsp.com".to_string(),
                active_vsp_fee: "1.5%".to_string(),
                active_vsp_uptime: "99.98%".to_string(),
                active_vsp_connected: true,
                auto_vsp: true,
                live_ticket_count: 3,
                immature_ticket_count: 1,
                active_fee_paid_count: 4,
                active_unregistered_count: 0,
                total_ticket_count: 5,
                available_vsps: vec![
                    VspOption {
                        url: "https://dcrvsp.com".to_string(),
                        host: "dcrvsp.com".to_string(),
                        fee_label: "1.5%".to_string(),
                        uptime_label: "99.98%".to_string(),
                        stats_label: "1,840 voting · 4.5% share".to_string(),
                        accepting_tickets: true,
                        active: true,
                        recommended: true,
                    },
                    VspOption {
                        url: "https://stakey.net".to_string(),
                        host: "stakey.net".to_string(),
                        fee_label: "1.0%".to_string(),
                        uptime_label: "99.95%".to_string(),
                        stats_label: "2,410 voting · 5.9% share".to_string(),
                        accepting_tickets: true,
                        active: false,
                        recommended: false,
                    },
                    VspOption {
                        url: "https://dcrpool.io".to_string(),
                        host: "dcrpool.io".to_string(),
                        fee_label: "1.2%".to_string(),
                        uptime_label: "99.94%".to_string(),
                        stats_label: "1,620 voting · 4.0% share".to_string(),
                        accepting_tickets: true,
                        active: false,
                        recommended: false,
                    },
                    VspOption {
                        url: "https://decredvoting.com".to_string(),
                        host: "decredvoting.com".to_string(),
                        fee_label: "2.0%".to_string(),
                        uptime_label: "99.99%".to_string(),
                        stats_label: "3,120 voting · 7.6% share".to_string(),
                        accepting_tickets: true,
                        active: false,
                        recommended: false,
                    },
                    VspOption {
                        url: "https://ultrapool.eu".to_string(),
                        host: "ultrapool.eu".to_string(),
                        fee_label: "1.8%".to_string(),
                        uptime_label: "99.91%".to_string(),
                        stats_label: "1,190 voting · 2.9% share".to_string(),
                        accepting_tickets: true,
                        active: false,
                        recommended: false,
                    },
                    VspOption {
                        url: "https://vsp.stakedcr.org".to_string(),
                        host: "vsp.stakedcr.org".to_string(),
                        fee_label: "2.5%".to_string(),
                        uptime_label: "99.88%".to_string(),
                        stats_label: "840 voting · 2.1% share".to_string(),
                        accepting_tickets: true,
                        active: false,
                        recommended: false,
                    },
                ],
                reward_series: {
                    let now = 1_800_000_000i64;
                    let day = 86_400i64;
                    StakingRewardSeries::from_events(
                        &[
                            (now - 420 * day, Atoms::from_dcr_cents(11, 20).0),
                            (now - 380 * day, Atoms::from_dcr_cents(9, 40).0),
                            (now - 310 * day, Atoms::from_dcr_cents(8, 60).0),
                            (now - 245 * day, Atoms::from_dcr_cents(10, 30).0),
                            (now - 175 * day, Atoms::from_dcr_cents(9, 80).0),
                            (now - 110 * day, Atoms::from_dcr_cents(8, 40).0),
                            (now - 74 * day, Atoms::from_dcr_cents(7, 12).0),
                            (now - 48 * day, Atoms::from_dcr_cents(6, 90).0),
                            (now - 22 * day, Atoms::from_dcr_cents(4, 30).0),
                            (now - 13 * day, Atoms::from_dcr_cents(4, 50).0),
                            (now - 4 * day, Atoms::from_dcr_cents(4, 10).0),
                        ],
                        now,
                    )
                },
                statistics: {
                    const DAY: u64 = 86_400;
                    // Realistic Mainnet vote-duration spread across 72 historical demo votes
                    // (mean ~26.4d, median ~19.5d, range 1.5d–114.0d, 1 natural expiry).
                    let demo_durations: [u64; 72] = [
                        DAY + 43_200,
                        2 * DAY,
                        3 * DAY,
                        4 * DAY,
                        4 * DAY + 43_200,
                        5 * DAY,
                        5 * DAY,
                        6 * DAY,
                        6 * DAY,
                        6 * DAY + 43_200,
                        6 * DAY + 43_200,
                        7 * DAY + 21_600,
                        8 * DAY,
                        8 * DAY,
                        9 * DAY,
                        10 * DAY,
                        10 * DAY,
                        11 * DAY,
                        11 * DAY + 43_200,
                        12 * DAY,
                        12 * DAY,
                        13 * DAY,
                        13 * DAY,
                        13 * DAY + 43_200,
                        14 * DAY + 43_200,
                        15 * DAY,
                        15 * DAY,
                        16 * DAY,
                        16 * DAY,
                        17 * DAY,
                        17 * DAY + 43_200,
                        18 * DAY,
                        18 * DAY,
                        19 * DAY,
                        19 * DAY,
                        19 * DAY + 43_200,
                        20 * DAY,
                        21 * DAY,
                        22 * DAY,
                        22 * DAY,
                        23 * DAY,
                        24 * DAY,
                        25 * DAY,
                        26 * DAY,
                        27 * DAY,
                        28 * DAY + 43_200,
                        30 * DAY,
                        31 * DAY,
                        32 * DAY,
                        34 * DAY,
                        36 * DAY,
                        37 * DAY,
                        39 * DAY,
                        41 * DAY,
                        43 * DAY,
                        45 * DAY,
                        47 * DAY,
                        50 * DAY,
                        52 * DAY,
                        54 * DAY,
                        58 * DAY,
                        62 * DAY,
                        66 * DAY,
                        71 * DAY,
                        76 * DAY,
                        81 * DAY,
                        86 * DAY,
                        92 * DAY,
                        98 * DAY,
                        104 * DAY,
                        109 * DAY,
                        114 * DAY,
                    ];
                    let avg_price = Atoms::from_dcr_cents(221, 50).0;
                    let total_rewards = Atoms::from_dcr_cents(84, 62);
                    StakingStatistics::compute(StakingStatisticsInput {
                        live_tickets: 3,
                        immature_tickets: 1,
                        voted_tickets: 72,
                        missed_tickets: 0,
                        expired_tickets: 1,
                        revoked_other_tickets: 0,
                        lifetime_rewards: total_rewards,
                        total_vsp_fees_paid: Atoms::from_dcr_cents(1, 27),
                        rewards_30d: Atoms::from_dcr_cents(12, 90),
                        rewards_1y: Atoms::from_dcr_cents(64, 2),
                        all_prices_sum_atoms: 77 * i128::from(avg_price),
                        all_prices_count: 77,
                        voted_prices_sum_atoms: 72 * i128::from(avg_price),
                        voted_rewards_sum_atoms: i128::from(total_rewards.0),
                        vote_durations_secs: &demo_durations,
                        active_staked: Atoms::from_dcr_cents(3140, 0),
                        est_apy_pct: Some(6.4),
                        expected_vote_secs: (8_192 + 256) * 300,
                        expiry_secs: 40_960 * 300,
                    })
                },
                vsp_fees: vec![
                    VspFeeRecord {
                        fee_txid: "6d21f8a4c9e3b507a1d4f6e8b2c9a3d5e7f1b4c6a8d0e2f4b6c8d0a2e4f681b2"
                            .to_string(),
                        short_fee_txid: "6d21f8...81b2".to_string(),
                        ticket_hash:
                            "c71d045e8ab1c4d7e0f3a6b9c2d5e8f1a4b7c0d3e6f9a2b5c8d1e4f7a0b35e8a"
                                .to_string(),
                        short_ticket_hash: "c71d04...5e8a".to_string(),
                        vsp_host: "dcrvsp.com".to_string(),
                        amount: Atoms(1_750_000),
                        mining_fee: Atoms(2_530),
                        confirmations: 112,
                        block_height: Some(1_126_296),
                        age: "1d ago".to_string(),
                        timestamp_unix: 1_766_327_000,
                        fee_address: "DsVspF3eK9mP4xN2vR7wL8qT1bC6yH5aJ2dM".to_string(),
                        account: "Mixed".to_string(),
                    },
                    VspFeeRecord {
                        fee_txid: "4a89c3e1f5b7d204a6c8e0f2b4d6a8c0e2f4b6d8a0c2e4f6b8d0a2c4e6f893c4"
                            .to_string(),
                        short_fee_txid: "4a89c3...93c4".to_string(),
                        ticket_hash:
                            "8f4b2c91d0a4e7f2b5c8d1e4a7f0b3c6d9e2f5a8b1c4d7e0f3a6b9c2d5e891d0"
                                .to_string(),
                        short_ticket_hash: "8f4b2c...91d0".to_string(),
                        vsp_host: "dcrvsp.com".to_string(),
                        amount: Atoms(1_745_000),
                        mining_fee: Atoms(2_530),
                        confirmations: 1_152,
                        block_height: Some(1_125_256),
                        age: "4d ago".to_string(),
                        timestamp_unix: 1_766_068_000,
                        fee_address: "DsVspG8mQ2nR5xP3vK9wL4tB7cY1hF6dN8aS".to_string(),
                        account: "Mixed".to_string(),
                    },
                ],
                total_vsp_fee_count: 2,
            },
            network: NetworkPrivacyConfig {
                sync_mode: SyncBackendMode::Spv,
                tor_mode: TorMode::Direct,
                block_explorer: BlockExplorer::DataDcrPw,
                arti_bootstrap_pct: 100,
                socks5_addr: "127.0.0.1:9050".to_string(),
                tor_isolation: true,
                strict_privacy: false,
                network_name: "Mainnet".to_string(),
                peer_count: 8,
                block_height: 1_126_408,
                sync_pct: 100,
                sync_stage: "Synced".to_string(),
                watch_only: false,
                hardware_device: None,
            },
            transactions: vec![
                TxRecord {
                    txid: "9a4f7c2b1e8d3a5f6c9b0e4d2a8c1f7e5b3d9a6c8e2f4b1a7d3c5e9f0b2a8f3a"
                        .to_string(),
                    short_txid: "9a4f...8f3a".to_string(),
                    kind: TxKind::Received,
                    amount: Atoms::from_dcr_cents(125, 0),
                    fee: Atoms(11_400),
                    timestamp: "Today, 14:22".to_string(),
                    timestamp_unix: 1_766_413_320,
                    account: "Unmixed".to_string(),
                    confirmations: 14,
                    block_height: Some(1_126_394),
                    address: "Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x".to_string(),
                    counterparty: "Dsf8k2...9mP4x".to_string(),
                    ticket_immature: false,
                    vsp_ticket_hash: None,
                },
                TxRecord {
                    txid: "3b71e4c92a5d8f0b1c4e7a2d9f6b3c8e5a1d4f7b9c2e6a8d0f3b5c7e1a4d0219"
                        .to_string(),
                    short_txid: "3b71...4d02".to_string(),
                    kind: TxKind::TicketVote,
                    amount: Atoms::from_dcr_cents(0, 48),
                    fee: Atoms::ZERO,
                    timestamp: "Today, 09:15".to_string(),
                    timestamp_unix: 1_766_394_900,
                    account: "Staking".to_string(),
                    confirmations: 62,
                    block_height: Some(1_126_346),
                    address: "DsVote7mK4pR9vN2xW6yB8cT1hJ5kP3qL9a".to_string(),
                    counterparty: "Block #1,126,346".to_string(),
                    ticket_immature: false,
                    vsp_ticket_hash: None,
                },
                TxRecord {
                    txid: "7c19b5e24f8a0d3c6e9b2f5a8d1c4e7b0a3d6f9c2e5b8a1d4f7c0e3b6a9e52a1"
                        .to_string(),
                    short_txid: "7c19...e52a".to_string(),
                    kind: TxKind::CoinJoinMix,
                    amount: Atoms::from_dcr_cents(64, 0),
                    fee: Atoms(18_200),
                    timestamp: "Yesterday, 21:04".to_string(),
                    timestamp_unix: 1_766_351_040,
                    account: "Mixed".to_string(),
                    confirmations: 218,
                    block_height: Some(1_126_190),
                    address: "DsMix9k2Q4mL8pR7vN3xW6yB2cT5hJ8kP1x".to_string(),
                    counterparty: "4 outputs · 18 peers".to_string(),
                    ticket_immature: false,
                    vsp_ticket_hash: None,
                },
                TxRecord {
                    txid: "6d21f8a4c9e3b507a1d4f6e8b2c9a3d5e7f1b4c6a8d0e2f4b6c8d0a2e4f681b2"
                        .to_string(),
                    short_txid: "6d21f8...81b2".to_string(),
                    kind: TxKind::VspFee,
                    amount: Atoms(-1_750_000),
                    fee: Atoms(2_530),
                    timestamp: "1d ago".to_string(),
                    timestamp_unix: 1_766_327_000,
                    account: "Mixed".to_string(),
                    confirmations: 112,
                    block_height: Some(1_126_296),
                    address: "DsVspF3eK9mP4xN2vR7wL8qT1bC6yH5aJ2dM".to_string(),
                    counterparty: "dcrvsp.com".to_string(),
                    ticket_immature: false,
                    vsp_ticket_hash: Some(
                        "c71d045e8ab1c4d7e0f3a6b9c2d5e8f1a4b7c0d3e6f9a2b5c8d1e4f7a0b35e8a"
                            .to_string(),
                    ),
                },
                TxRecord {
                    txid: "5e80a3d69b2f5c8e1a4d7b0f3c6e9a2d5b8f1c4e7a0d3b6f9c2e5a8d1b4f1b94"
                        .to_string(),
                    short_txid: "5e80...b4f1".to_string(),
                    kind: TxKind::TicketPurchase,
                    amount: Atoms(-Atoms::from_dcr_cents(224, 30).0),
                    fee: Atoms(32_000),
                    timestamp: "Yesterday, 11:40".to_string(),
                    timestamp_unix: 1_766_317_200,
                    account: "Mixed".to_string(),
                    confirmations: 312,
                    block_height: Some(1_126_096),
                    address: String::new(),
                    counterparty: "VSP: dcrvsp.com".to_string(),
                    ticket_immature: false,
                    vsp_ticket_hash: None,
                },
                TxRecord {
                    txid: "2d48c9f15a7e3b0d6f2c8a4e9b1d5f7c3a6e0b8d4f2c9a5e1b7d3f6c8a2e90c4"
                        .to_string(),
                    short_txid: "2d48...90c4".to_string(),
                    kind: TxKind::Sent,
                    amount: Atoms(-Atoms::from_dcr_cents(25, 0).0),
                    fee: Atoms(12_000),
                    timestamp: "Dec 10, 19:40".to_string(),
                    timestamp_unix: 1_765_395_600,
                    account: "Mixed".to_string(),
                    confirmations: 540,
                    block_height: Some(1_125_868),
                    address: "Dsk9v4M2pT8wL5nR3cX7fJ6bQ1yH4mK3aQ8z".to_string(),
                    counterparty: "Dsk9v4...3aQ8z".to_string(),
                    ticket_immature: false,
                    vsp_ticket_hash: None,
                },
            ],
            tickets: vec![
                TicketRecord {
                    short_hash: "8f4b2c...91d0".to_string(),
                    full_hash: "8f4b2c91d0a4e7f2b5c8d1e4a7f0b3c6d9e2f5a8b1c4d7e0f3a6b9c2d5e891d0"
                        .to_string(),
                    status: TicketStatus::Live,
                    purchase_price: Atoms::from_dcr_cents(224, 30),
                    vsp_host: "dcrvsp.com".to_string(),
                    vsp_registered: true,
                    fee_paid: true,
                    fee_txid: Some(
                        "4a89c3e1f5b7d204a6c8e0f2b4d6a8c0e2f4b6d8a0c2e4f6b8d0a2c4e6f893c4"
                            .to_string(),
                    ),
                    fee_amount: Some(Atoms(1_745_000)),
                    can_release: false,
                    status_detail: None,
                    age: "4d".to_string(),
                },
                TicketRecord {
                    short_hash: "3a9e1f...7b24".to_string(),
                    full_hash: "3a9e1f7b24c8d1e4f7a0b3c6d9e2f5a8b1c4d7e0f3a6b9c2d5e8f1a4b7c07b24"
                        .to_string(),
                    status: TicketStatus::Live,
                    purchase_price: Atoms::from_dcr_cents(224, 30),
                    vsp_host: "stakey.net".to_string(),
                    vsp_registered: true,
                    fee_paid: true,
                    fee_txid: None,
                    fee_amount: None,
                    can_release: false,
                    status_detail: None,
                    age: "12d".to_string(),
                },
                TicketRecord {
                    short_hash: "c71d04...5e8a".to_string(),
                    full_hash: "c71d045e8ab1c4d7e0f3a6b9c2d5e8f1a4b7c0d3e6f9a2b5c8d1e4f7a0b35e8a"
                        .to_string(),
                    status: TicketStatus::Immature,
                    purchase_price: Atoms::from_dcr_cents(224, 35),
                    vsp_host: "dcrvsp.com".to_string(),
                    vsp_registered: true,
                    fee_paid: true,
                    fee_txid: Some(
                        "6d21f8a4c9e3b507a1d4f6e8b2c9a3d5e7f1b4c6a8d0e2f4b6c8d0a2e4f681b2"
                            .to_string(),
                    ),
                    fee_amount: Some(Atoms(1_750_000)),
                    can_release: false,
                    status_detail: None,
                    age: "1d".to_string(),
                },
                TicketRecord {
                    short_hash: "5b20a8...3f19".to_string(),
                    full_hash: "5b20a83f19d2e5f8a1b4c7d0e3f6a9b2c5d8e1f4a7b0c3d6e9f2a5b8c1d43f19"
                        .to_string(),
                    status: TicketStatus::Live,
                    purchase_price: Atoms::from_dcr_cents(223, 85),
                    vsp_host: "dcrpool.io".to_string(),
                    vsp_registered: true,
                    fee_paid: true,
                    fee_txid: None,
                    fee_amount: None,
                    can_release: false,
                    status_detail: None,
                    age: "28d".to_string(),
                },
                TicketRecord {
                    short_hash: "9e64d2...0a7c".to_string(),
                    full_hash: "9e64d20a7cf3a6b9c2d5e8f1a4b7c0d3e6f9a2b5c8d1e4f7a0b3c6d9e2f50a7c"
                        .to_string(),
                    status: TicketStatus::Voted,
                    purchase_price: Atoms::from_dcr_cents(221, 90),
                    vsp_host: "stakey.net".to_string(),
                    vsp_registered: true,
                    fee_paid: true,
                    fee_txid: None,
                    fee_amount: None,
                    can_release: false,
                    status_detail: None,
                    age: "35d".to_string(),
                },
            ],
            proposals: vec![
                GovernanceProposal {
                    token: "7a9f...c21e".to_string(),
                    title: "Rust Core Stack & Wallet Infrastructure Phase 2".to_string(),
                    author: "decred-rust".to_string(),
                    budget: "$85,000".to_string(),
                    status: ProposalStatus::VotingActive,
                    time_label: "Voting Active · 4d left".to_string(),
                    summary: "Extends the pure-Rust Decred consensus, SPV, and StakeShuffle wallet stack with independent cryptographic audits, reproducible release infrastructure, and cross-platform native desktop wallet integration.\n\nAll deliverables are tracked with public milestone verification on testnet3 prior to mainnet activation.".to_string(),
                    yes_tenths: 784,
                    quorum_tenths: 342,
                    quorum_required_tenths: 200,
                    eligible_tickets: 14,
                    user_vote: VoteChoice::Abstain,
                },
                GovernanceProposal {
                    token: "4c12...9b80".to_string(),
                    title: "Decred Research & Security Audits 2027".to_string(),
                    author: "dcr-sec".to_string(),
                    budget: "$62,000".to_string(),
                    status: ProposalStatus::VotingActive,
                    time_label: "Voting Active · 6d left".to_string(),
                    summary: "Funds continuous formal verification, differential fuzzing campaigns, and external third-party security audits covering consensus rules, VSP protocols, and post-quantum mixing primitives.".to_string(),
                    yes_tenths: 841,
                    quorum_tenths: 295,
                    quorum_required_tenths: 200,
                    eligible_tickets: 14,
                    user_vote: VoteChoice::Abstain,
                },
                GovernanceProposal {
                    token: "1f88...3e41".to_string(),
                    title: "StakeShuffle P2P Mixpool Scalability Upgrade".to_string(),
                    author: "privacy-wg".to_string(),
                    budget: "$48,000".to_string(),
                    status: ProposalStatus::Approved,
                    time_label: "Approved".to_string(),
                    summary: "Optimizes P2P StakeShuffle epoch relay latency and root-solving throughput to increase anonymity set sizes on low-bandwidth SPV and Tor connections.".to_string(),
                    yes_tenths: 912,
                    quorum_tenths: 418,
                    quorum_required_tenths: 200,
                    eligible_tickets: 14,
                    user_vote: VoteChoice::Yes,
                },
                GovernanceProposal {
                    token: "9d03...a71c".to_string(),
                    title: "Treasury Policy Automation Standards".to_string(),
                    author: "gov-research".to_string(),
                    budget: "$24,000".to_string(),
                    status: ProposalStatus::PreVote,
                    time_label: "In Discussion".to_string(),
                    summary: "Defines standardized metadata and wallet UX guidelines for reviewing on-chain treasury spends (tspend) and Pi-key policy updates.".to_string(),
                    yes_tenths: 0,
                    quorum_tenths: 0,
                    quorum_required_tenths: 200,
                    eligible_tickets: 0,
                    user_vote: VoteChoice::Abstain,
                },
            ],
            agendas: vec![
                ConsensusAgenda {
                    id: "DCP0012".to_string(),
                    title: "Revert Treasury Expenditure Policy".to_string(),
                    description: "Updates treasury expenditure limits and approval windows according to DCP-0012 specification.".to_string(),
                    status: "Active".to_string(),
                    choice: VoteChoice::Yes,
                },
                ConsensusAgenda {
                    id: "DCP0013".to_string(),
                    title: "StakeShuffle Protocol Optimization".to_string(),
                    description: "Signals stakeholder support for upgraded mixing commitment verification parameters.".to_string(),
                    status: "Voting".to_string(),
                    choice: VoteChoice::Abstain,
                },
            ],
            tspends: vec![TreasurySpend {
                full_hash: "4b81e2c9a1034f567890abcdef1234567890abcdef1234567890abcdef1290f4"
                    .to_string(),
                hash: "4b81e2...90f4".to_string(),
                label: "Q4 Core Engineering & Operations Treasury Spend".to_string(),
                amount: Atoms::from_dcr_cents(14_250, 0),
                expires_in: "9d left".to_string(),
                choice: VoteChoice::Abstain,
            }],
            accounts: vec![
                AccountSummary {
                    index: 1,
                    name: "mixed".to_string(),
                    role: AccountRole::Mixed,
                    total: Atoms::from_dcr_cents(4028, 20),
                    spendable: Atoms::from_dcr_cents(888, 20),
                    xpub_preview: "dpubZ9169KDAEU...8kR4mN".to_string(),
                    xpub_full: "dpubZ9169KDAEUMixedDemoExtendedPublicKey8kR4mN".to_string(),
                    hidden: false,
                },
                AccountSummary {
                    index: 2,
                    name: "unmixed".to_string(),
                    role: AccountRole::Unmixed,
                    total: Atoms::from_dcr_cents(257, 20),
                    spendable: Atoms::from_dcr_cents(232, 20),
                    xpub_preview: "dpubZ9169KDAEU...3vT9qP".to_string(),
                    xpub_full: "dpubZ9169KDAEUUnmixedDemoExtendedPublicKey3vT9qP".to_string(),
                    hidden: false,
                },
                AccountSummary {
                    index: 0,
                    name: "default".to_string(),
                    role: AccountRole::Standard,
                    total: Atoms::ZERO,
                    spendable: Atoms::ZERO,
                    xpub_preview: "dpubZ9169KDAEU...1aW7cK".to_string(),
                    xpub_full: "dpubZ9169KDAEUDefaultDemoExtendedPublicKey1aW7cK".to_string(),
                    hidden: false,
                },
            ],
            timestamps: Self::seed_demo_timestamps(),
            dcrtime_server: DCRTIME_MAINNET_HOST.to_string(),
            last_backup_label: "Verified today · BLAKE-256 OK".to_string(),
            default_send_account: 1,
        };

        let mut metadata = WalletMetadataStore::default();
        let _ = metadata.upsert_contact(
            "Cold Vault",
            "Dsk9v4M2pT8wL5nR3cX7fJ6bQ1yH4mK3aQ8z",
            "Hardware storage reserve",
        );
        let _ = metadata.upsert_contact(
            "Contractor Payout",
            "Dcur2mcGjmENx4DhNqDctW5wJCVyT3Qeqkx",
            "Monthly Decred contributor invoice",
        );
        metadata.set_tx_note(
            "9a4f7c2b1e8d3a5f6c9b0e4d2a8c1f7e5b3d9a6c8e2f4b1a7d3c5e9f0b2a8f3a",
            "Incoming transfer from cold wallet",
        );

        Self {
            snapshot,
            addr_cursor: 0,
            tx_counter: 100,
            metadata,
        }
    }

    /// Returns a read-only reference to the current wallet state snapshot.
    #[must_use]
    pub fn snapshot(&self) -> &WalletSnapshot {
        &self.snapshot
    }

    /// Returns all transactions in the demo wallet (matching `PurseSession::all_transactions`).
    #[must_use]
    pub fn all_transactions(&self) -> std::sync::Arc<Vec<TxRecord>> {
        std::sync::Arc::new(self.snapshot.transactions.clone())
    }

    /// Toggles the active theme between Obsidian & Koban Gold and Washi & Ink.
    pub fn set_theme(&mut self, theme: ThemeMode) {
        self.snapshot.theme = theme;
    }

    /// Toggles UI balance privacy masking.
    pub fn toggle_hide_balances(&mut self) {
        self.snapshot.hide_balances = !self.snapshot.hide_balances;
    }

    /// Toggles wallet lock state (pausing background mixing when locked).
    pub fn toggle_lock(&mut self) -> &'static str {
        self.snapshot.locked = !self.snapshot.locked;
        if self.snapshot.locked {
            self.snapshot.mix.paused = true;
            "Wallet locked — mixing and auto-staking paused"
        } else {
            self.snapshot.mix.paused = false;
            "Wallet unlocked — background automation resumed"
        }
    }

    /// Generates the next fresh receive address.
    pub fn next_receive_address(&mut self) -> String {
        self.addr_cursor = (self.addr_cursor + 1) % RECEIVE_ADDR_POOL.len();
        let addr = RECEIVE_ADDR_POOL[self.addr_cursor].to_string();
        self.snapshot.receive_address.clone_from(&addr);
        addr
    }

    fn is_mixed_account(&self, account: u32) -> bool {
        self.snapshot.accounts.iter().any(|a| {
            a.index == account
                && (a.role == AccountRole::Mixed || a.name.eq_ignore_ascii_case("mixed"))
        })
    }

    /// Returns `(address, account_display_label, resolved_account_index)` for an
    /// explicit `account` (or the default receive account when `None`).
    ///
    /// Never returns a deposit address for the StakeShuffle `mixed` account;
    /// requests targeting `mixed` fall back to the default receive account.
    #[must_use]
    pub fn current_receive_address_for_account(
        &self,
        account: Option<u32>,
    ) -> (String, String, u32) {
        let default_idx = if self.snapshot.mix.enabled { 2 } else { 0 };
        let idx = match account {
            Some(a) if !self.is_mixed_account(a) => a,
            _ => default_idx,
        };
        let label = self
            .snapshot
            .accounts
            .iter()
            .find(|a| a.index == idx)
            .map(|a| {
                if a.name.eq_ignore_ascii_case("unmixed") && self.snapshot.mix.enabled {
                    "Unmixed (StakeShuffle)".to_string()
                } else {
                    a.name.clone()
                }
            })
            .unwrap_or_else(|| "Default Account".to_string());
        let addr = RECEIVE_ADDR_POOL[(self.addr_cursor + idx as usize) % RECEIVE_ADDR_POOL.len()]
            .to_string();
        (addr, label, idx)
    }

    /// Rotates and returns a fresh receive address for `account`.
    ///
    /// # Errors
    /// Returns an error if `account` targets the StakeShuffle `mixed` account.
    pub fn next_receive_address_for_account(
        &mut self,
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
        self.addr_cursor = (self.addr_cursor + 1) % RECEIVE_ADDR_POOL.len();
        let (addr, label, idx) = self.current_receive_address_for_account(account);
        self.snapshot.receive_address.clone_from(&addr);
        Ok((addr, label, idx))
    }

    /// Relative age of the simulated tip block header.
    #[must_use]
    pub fn last_block_time_label(&self) -> String {
        "2m ago".to_string()
    }

    /// Returns all locally saved contacts in demo mode.
    #[must_use]
    pub fn contacts(&self) -> Vec<ContactEntry> {
        self.metadata.contacts.clone()
    }

    /// Creates or updates a contact in demo mode.
    ///
    /// # Errors
    /// Returns an error if the label is empty or address format is invalid.
    pub fn upsert_contact(
        &mut self,
        label: &str,
        address: &str,
        note: &str,
    ) -> Result<ContactEntry, String> {
        let trimmed = address.trim();
        if trimmed.len() < 10
            || !trimmed.starts_with('D')
            || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("Enter a valid Decred Mainnet address starting with 'D'".to_string());
        }
        self.metadata.upsert_contact(label, trimmed, note)
    }

    /// Removes a contact by exact address.
    pub fn delete_contact(&mut self, address: &str) -> bool {
        self.metadata.remove_contact(address)
    }

    /// Returns the local private note for `txid`, if any.
    #[must_use]
    pub fn tx_note(&self, txid: &str) -> Option<String> {
        self.metadata.tx_note(txid).map(str::to_string)
    }

    /// Returns all local private transaction notes.
    #[must_use]
    pub fn all_tx_notes(&self) -> std::collections::BTreeMap<String, String> {
        self.metadata.tx_notes.clone()
    }

    /// Sets or clears a local private note for `txid`.
    pub fn set_tx_note(&mut self, txid: &str, note: &str) -> String {
        self.metadata.set_tx_note(txid, note)
    }

    /// Toggles freeze state on a simulated UTXO outpoint key.
    pub fn toggle_freeze_utxo(&mut self, outpoint_key: &str) -> bool {
        self.metadata.toggle_freeze_outpoint(outpoint_key)
    }

    /// Returns realistic simulated UTXOs across accounts for Coin Control previews.
    #[must_use]
    pub fn list_utxos(&self) -> Vec<UtxoRecord> {
        let seeds = [
            (
                "7c19e4a2b8d0f13c5e7a9b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a1c3e5b7de52a",
                0u32,
                1u32,
                "mixed",
                "Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x",
                Atoms::from_dcr_cents(512, 0),
                218u32,
                true,
            ),
            (
                "7c19e4a2b8d0f13c5e7a9b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a1c3e5b7de52a",
                1u32,
                1u32,
                "mixed",
                "Dsb4n9K7vC2qH5wM8zY1fA6dE3rU7tX2qN9k",
                Atoms::from_dcr_cents(256, 0),
                218u32,
                true,
            ),
            (
                "5e80a1c3d5f7b9e2a4c6d8f0b2e4a6c8d0f2b4e6a8c0d2f4b6e8a0c2d4f6b4f1",
                2u32,
                1u32,
                "mixed",
                "Dsh7m3P5xF9tB2cL6wQ4yV8nR1kG5jZ9eW2a",
                Atoms::from_dcr_cents(120, 20),
                312u32,
                true,
            ),
            (
                "9a4f7c2b1e8d3a5f6c9b0e4d2a8c1f7e5b3d9a6c8e2f4b1a7d3c5e9f0b2a8f3a",
                0u32,
                2u32,
                "unmixed",
                "Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x",
                Atoms::from_dcr_cents(125, 0),
                14u32,
                false,
            ),
            (
                "2d48f6e1a9c3b7d5e2f4a8c0b6d1e3f5a7c9b2d4e6f8a0c1b3d5e7f9a2c498c4",
                1u32,
                2u32,
                "unmixed",
                "Dsk2r8V4nJ6pT9mC3xH7bW5fY2qL8dN4cS6v",
                Atoms::from_dcr_cents(107, 20),
                540u32,
                false,
            ),
        ];
        seeds
            .into_iter()
            .map(
                |(
                    txid,
                    vout,
                    account_index,
                    account_name,
                    address,
                    amount,
                    confirmations,
                    is_mixed,
                )| {
                    let key = format!("{txid}:{vout}");
                    let short = format!("{}...{}:{vout}", &txid[..8], &txid[txid.len() - 6..]);
                    UtxoRecord {
                        frozen: self.metadata.is_outpoint_frozen(&key),
                        outpoint_key: key,
                        txid: txid.to_string(),
                        short_outpoint: short,
                        vout,
                        account_index,
                        account_name: account_name.to_string(),
                        address: address.to_string(),
                        amount,
                        confirmations,
                        is_mixed,
                    }
                },
            )
            .collect()
    }

    /// Lightweight inline fee and change-routing preview for Demo mode Send DCR.
    ///
    /// # Errors
    /// Returns an error if address, amount, or selected UTXOs are invalid.
    pub fn estimate_inline_send_fee(
        &self,
        recipient: &str,
        amount_str: &str,
        op_return_raw: &str,
        op_return_mode: crate::OpReturnInputMode,
        source_account: Option<u32>,
        selected_outpoints: &[String],
    ) -> Result<(Atoms, String, String), String> {
        let parsed = crate::parse_decred_uri(recipient);
        if parsed.address.len() < 10 || !parsed.address.starts_with('D') {
            return Err("Invalid Decred address".to_string());
        }
        let amount = crate::resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let op_return = crate::resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;
        let extra_fee = op_return
            .as_ref()
            .map_or(0, |d| ((12 + d.len()) as i64) * 10);
        let input_count = selected_outpoints.len().max(1) as i64;
        let fee = Atoms(12_000 + extra_fee + (input_count - 1) * 1_800);
        let (_, acct_name, spendable) = self.resolve_demo_spend_account(source_account)?;
        if !selected_outpoints.is_empty() {
            let utxos = self.list_utxos();
            let sel_sum: i64 = utxos
                .iter()
                .filter(|u| {
                    selected_outpoints
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(&u.outpoint_key))
                })
                .map(|u| u.amount.0)
                .sum();
            if amount.0.saturating_add(fee.0) > sel_sum {
                return Err("Selected UTXOs do not cover amount + fee".to_string());
            }
        } else if amount.0.saturating_add(fee.0) > spendable.0 {
            return Err("Exceeds available balance".to_string());
        }
        let change_label = if self.snapshot.mix.enabled {
            "Unmixed (StakeShuffle)".to_string()
        } else {
            acct_name.clone()
        };
        Ok((fee, acct_name, change_label))
    }

    /// Formats the simulated staking vote rewards as an RFC-4180 CSV string.
    #[must_use]
    pub fn export_staking_income_csv(&self, currency: FiatCurrency, rate_minor: i64) -> String {
        format_staking_income_csv(&self.snapshot.transactions, currency, rate_minor)
    }

    /// Simulates sending DCR from the smart default source account.
    ///
    /// # Errors
    /// Returns a user-facing validation error if the address or amount is
    /// invalid, the wallet is locked, or funds are insufficient.
    pub fn send_dcr(&mut self, recipient: &str, amount_str: &str) -> Result<String, String> {
        self.send_dcr_with_op_return(recipient, amount_str, "")
    }

    /// Simulates sending DCR with an optional `OP_RETURN` hex payload.
    ///
    /// # Errors
    /// Returns a user-facing validation error if the address, amount, or
    /// `OP_RETURN` hex is invalid, the wallet is locked, or funds are insufficient.
    pub fn send_dcr_with_op_return(
        &mut self,
        recipient: &str,
        amount_str: &str,
        op_return_raw: &str,
    ) -> Result<String, String> {
        self.send_dcr_from_account(recipient, amount_str, op_return_raw, None)
    }

    fn resolve_demo_spend_account(
        &self,
        source_account: Option<u32>,
    ) -> Result<(u32, String, Atoms), String> {
        if let Some(idx) = source_account {
            let Some(acct) = self.snapshot.accounts.iter().find(|a| a.index == idx) else {
                return Err(format!("Account #{idx} does not exist"));
            };
            return Ok((acct.index, acct.name.clone(), acct.spendable));
        }
        let pref = if self.snapshot.mix.enabled {
            self.snapshot
                .accounts
                .iter()
                .find(|a| a.role == AccountRole::Mixed && a.spendable.0 > 0)
        } else {
            self.snapshot
                .accounts
                .iter()
                .find(|a| a.index == 0 && a.spendable.0 > 0)
                .or_else(|| {
                    self.snapshot
                        .accounts
                        .iter()
                        .find(|a| a.role == AccountRole::Unmixed && a.spendable.0 > 0)
                })
        }
        .or_else(|| self.snapshot.accounts.iter().find(|a| a.spendable.0 > 0))
        .or_else(|| self.snapshot.accounts.first());
        match pref {
            Some(a) => Ok((a.index, a.name.clone(), a.spendable)),
            None => Ok((0, "default".to_string(), self.snapshot.balances.spendable)),
        }
    }

    /// Computes the exact maximum spendable DCR amount after network fee in Demo Mode.
    ///
    /// # Errors
    /// Returns an error if the `OP_RETURN` hex is invalid or the chosen account
    /// has insufficient spendable funds to cover the network fee.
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
            crate::OpReturnInputMode::Hex,
        )
    }

    /// Computes the exact maximum spendable DCR amount after network fee in Demo
    /// Mode with `op_return_raw` parsed according to `op_return_mode`.
    ///
    /// # Errors
    /// Returns an error if the `OP_RETURN` payload is invalid or the chosen
    /// account has insufficient spendable funds to cover the network fee.
    pub fn max_sendable_amount_with_mode(
        &self,
        source_account: Option<u32>,
        recipient_raw: &str,
        op_return_raw: &str,
        op_return_mode: crate::OpReturnInputMode,
    ) -> Result<(Atoms, Atoms, String), String> {
        let parsed = crate::parse_decred_uri(recipient_raw);
        let op_return = crate::resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;
        let extra_fee = op_return
            .as_ref()
            .map_or(0, |d| ((12 + d.len()) as i64) * 10);
        let fee = Atoms(12_000 + extra_fee);
        let (_, acct_name, spendable) = self.resolve_demo_spend_account(source_account)?;
        let max_val = spendable.0.saturating_sub(fee.0);
        if max_val <= 0 {
            return Err(format!(
                "Account \"{acct_name}\" has no confirmed spendable funds above the network fee"
            ));
        }
        Ok((Atoms(max_val), fee, acct_name))
    }

    /// Simulates sending DCR from a specific source account with an optional `OP_RETURN`.
    ///
    /// # Errors
    /// Returns a user-facing validation error if locked, invalid, or insufficient balance.
    pub fn send_dcr_from_account(
        &mut self,
        recipient: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
    ) -> Result<String, String> {
        self.send_dcr_from_account_with_mode(
            recipient,
            amount_str,
            op_return_raw,
            crate::OpReturnInputMode::Hex,
            source_account,
        )
    }

    /// Simulates sending DCR from a specific source account with an optional
    /// `OP_RETURN` parsed according to `op_return_mode`.
    ///
    /// # Errors
    /// Returns a user-facing validation error if locked, invalid, or insufficient balance.
    pub fn send_dcr_from_account_with_mode(
        &mut self,
        recipient: &str,
        amount_str: &str,
        op_return_raw: &str,
        op_return_mode: crate::OpReturnInputMode,
        source_account: Option<u32>,
    ) -> Result<String, String> {
        if self.snapshot.locked {
            return Err("Unlock wallet before sending DCR".to_string());
        }
        let parsed = crate::parse_decred_uri(recipient);
        let recipient = parsed.address.as_str();
        if recipient.len() < 10
            || !recipient.starts_with('D')
            || !recipient.is_ascii()
            || !recipient.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("Enter a valid Decred address starting with 'D'".to_string());
        }
        let amount = crate::resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let op_return = crate::resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;
        let extra_fee = op_return
            .as_ref()
            .map_or(0, |d| ((12 + d.len()) as i64) * 10);
        let fee = Atoms(12_000 + extra_fee);
        let (acct_idx, acct_name, acct_spendable) =
            self.resolve_demo_spend_account(source_account)?;
        let total_needed = amount.0.saturating_add(fee.0);
        if total_needed > acct_spendable.0 {
            let max_send = acct_spendable.0.saturating_sub(fee.0);
            if max_send > 0 && amount.0 <= acct_spendable.0 {
                return Err(format!(
                    "Insufficient balance in \"{acct_name}\" after {} DCR network fee — max sendable is {} DCR (click Max)",
                    fee.format_precise(),
                    Atoms(max_send).format_precise()
                ));
            }
            return Err(format!(
                "Insufficient spendable balance in \"{acct_name}\" ({} DCR available)",
                acct_spendable.format_precise()
            ));
        }

        self.snapshot.balances.spendable.0 =
            (self.snapshot.balances.spendable.0 - total_needed).max(0);
        if acct_name.eq_ignore_ascii_case("mixed") {
            self.snapshot.balances.mixed.0 = (self.snapshot.balances.mixed.0 - total_needed).max(0);
        } else {
            self.snapshot.balances.unmixed.0 =
                (self.snapshot.balances.unmixed.0 - total_needed).max(0);
        }
        if let Some(acct) = self
            .snapshot
            .accounts
            .iter_mut()
            .find(|a| a.index == acct_idx)
        {
            acct.spendable.0 = (acct.spendable.0 - total_needed).max(0);
            acct.total.0 = (acct.total.0 - total_needed).max(0);
        }

        self.tx_counter += 1;
        let short_recip = if recipient.chars().count() > 12 {
            let prefix: String = recipient.chars().take(6).collect();
            let suffix: String = recipient
                .chars()
                .rev()
                .take(5)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!("{prefix}...{suffix}")
        } else {
            recipient.to_string()
        };
        let counterparty = match &op_return {
            Some(d) => format!("{short_recip} · OP_RETURN ({} B)", d.len()),
            None => short_recip,
        };
        let short_txid = format!("a{:03x}...{:04x}", self.tx_counter, self.tx_counter * 17);
        self.snapshot.transactions.insert(
            0,
            TxRecord {
                txid: format!("{short_txid}000000000000000000000000000000000000000000000000"),
                short_txid: short_txid.clone(),
                kind: TxKind::Sent,
                amount: Atoms(-amount.0),
                fee,
                timestamp: "Just now".to_string(),
                timestamp_unix: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
                account: acct_name.clone(),
                confirmations: 0,
                block_height: None,
                address: recipient.to_string(),
                counterparty,
                ticket_immature: false,
                vsp_ticket_hash: None,
            },
        );
        if op_return.is_some() {
            Ok(format!(
                "Broadcast {} DCR with OP_RETURN from {acct_name} ({short_txid})",
                amount.format_input()
            ))
        } else {
            Ok(format!(
                "Broadcast {} DCR from {acct_name} ({short_txid})",
                amount.format_input()
            ))
        }
    }

    /// Toggles automatic StakeShuffle privacy mixing.
    pub fn toggle_auto_mix(&mut self) -> &'static str {
        self.snapshot.mix.enabled = !self.snapshot.mix.enabled;
        if let Ok((acct_idx, _, _)) = self.resolve_demo_spend_account(None) {
            self.snapshot.default_send_account = acct_idx;
        }
        if self.snapshot.mix.enabled {
            self.snapshot.mix.paused = false;
            "Automatic StakeShuffle privacy enabled"
        } else {
            self.snapshot.mix.paused = true;
            "Automatic StakeShuffle privacy disabled"
        }
    }

    /// Pauses or resumes the active StakeShuffle mix epoch.
    pub fn toggle_mix_pause(&mut self) -> &'static str {
        if !self.snapshot.mix.enabled {
            self.snapshot.mix.enabled = true;
            self.snapshot.mix.paused = false;
            return "StakeShuffle mixing started";
        }
        self.snapshot.mix.paused = !self.snapshot.mix.paused;
        if self.snapshot.mix.paused {
            "StakeShuffle mixing paused"
        } else {
            "StakeShuffle mixing resumed"
        }
    }

    /// Toggles automatic ticket buying.
    pub fn toggle_auto_staking(&mut self) -> &'static str {
        self.snapshot.staking.auto_staking_enabled = !self.snapshot.staking.auto_staking_enabled;
        if self.snapshot.staking.auto_staking_enabled {
            "Auto-Staking enabled with Auto-VSP"
        } else {
            "Auto-Staking paused"
        }
    }

    /// Updates the liquid reserve kept spendable by Auto-Staking.
    ///
    /// # Errors
    /// Returns an error message if the entered DCR value is invalid.
    pub fn set_liquid_reserve(&mut self, value: &str) -> Result<String, String> {
        let atoms = Atoms::parse_dcr(value).map_err(str::to_string)?;
        self.snapshot.staking.liquid_reserve = atoms;
        Ok(format!(
            "Liquid reserve updated to {} DCR",
            atoms.format_short()
        ))
    }

    /// Selects a specific Voting Service Provider from the directory in Demo Mode.
    ///
    /// # Errors
    /// Returns an error if the index is out of range or the VSP is closed.
    pub fn select_vsp(&mut self, index: usize) -> Result<String, String> {
        let Some(chosen) = self.snapshot.staking.available_vsps.get(index).cloned() else {
            return Err("Selected VSP not found".to_string());
        };
        if !chosen.accepting_tickets {
            return Err(format!(
                "VSP {} is currently closed to new tickets",
                chosen.host
            ));
        }
        for v in &mut self.snapshot.staking.available_vsps {
            v.active = v.url == chosen.url;
        }
        self.snapshot.staking.auto_vsp = false;
        self.snapshot.staking.active_vsp_host = chosen.host.clone();
        self.snapshot.staking.active_vsp_fee = chosen.fee_label.clone();
        self.snapshot.staking.active_vsp_uptime = chosen.uptime_label.clone();
        Ok(format!(
            "Selected VSP {} ({} fee · {} uptime)",
            chosen.host, chosen.fee_label, chosen.uptime_label
        ))
    }

    /// Re-enables Koban's automatic recommended VSP selection in Demo Mode.
    pub fn enable_auto_vsp(&mut self) -> String {
        let best_idx = self
            .snapshot
            .staking
            .available_vsps
            .iter()
            .position(|v| v.recommended)
            .unwrap_or(0);
        if let Some(best) = self.snapshot.staking.available_vsps.get(best_idx).cloned() {
            for v in &mut self.snapshot.staking.available_vsps {
                v.active = v.url == best.url;
            }
            self.snapshot.staking.auto_vsp = true;
            self.snapshot.staking.active_vsp_host = best.host.clone();
            self.snapshot.staking.active_vsp_fee = best.fee_label.clone();
            self.snapshot.staking.active_vsp_uptime = best.uptime_label.clone();
            return format!(
                "Auto-VSP enabled: {} ({} fee · {} uptime)",
                best.host, best.fee_label, best.uptime_label
            );
        }
        self.snapshot.staking.auto_vsp = true;
        "Auto-VSP enabled".to_string()
    }

    /// Refreshes the Demo Mode VSP directory summary.
    pub fn sync_vsps(&self) -> String {
        let count = self.snapshot.staking.available_vsps.len();
        format!(
            "Loaded {count} Decred VSPs · Active: {} ({} fee · {} uptime)",
            self.snapshot.staking.active_vsp_host,
            self.snapshot.staking.active_vsp_fee,
            self.snapshot.staking.active_vsp_uptime
        )
    }

    /// Connects a custom VSP URL in Demo Mode and adds it to the directory list.
    ///
    /// # Errors
    /// Returns an error if the URL is empty.
    pub fn set_custom_vsp(&mut self, raw_url: &str) -> Result<String, String> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("Enter a VSP URL (e.g. https://dcrvsp.com)".to_string());
        }
        let full_url = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            trimmed.to_string()
        } else {
            format!("https://{trimmed}")
        };
        let host = full_url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .to_string();
        for v in &mut self.snapshot.staking.available_vsps {
            v.active = false;
        }
        if let Some(existing) = self
            .snapshot
            .staking
            .available_vsps
            .iter_mut()
            .find(|v| v.host.eq_ignore_ascii_case(&host))
        {
            existing.active = true;
            self.snapshot.staking.active_vsp_host = existing.host.clone();
            self.snapshot.staking.active_vsp_fee = existing.fee_label.clone();
            self.snapshot.staking.active_vsp_uptime = existing.uptime_label.clone();
        } else {
            self.snapshot.staking.available_vsps.push(VspOption {
                url: full_url,
                host: host.clone(),
                fee_label: "1.5%".to_string(),
                uptime_label: "100.00%".to_string(),
                stats_label: "Custom VSP".to_string(),
                accepting_tickets: true,
                active: true,
                recommended: false,
            });
            self.snapshot.staking.active_vsp_host = host.clone();
            self.snapshot.staking.active_vsp_fee = "1.5%".to_string();
            self.snapshot.staking.active_vsp_uptime = "100.00%".to_string();
        }
        self.snapshot.staking.auto_vsp = false;
        Ok(format!("Configured custom VSP {host} (1.5% fee)"))
    }

    /// Builds a confirmation preview for purchasing `count` staking tickets in
    /// the interactive demo engine.
    ///
    /// # Errors
    /// Returns an error if the wallet is locked or `count` is out of range.
    pub fn preview_buy_tickets(&self, count: u32) -> Result<TicketPurchasePreview, String> {
        if self.snapshot.locked {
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
        let ticket_price = self.snapshot.staking.current_ticket_price;
        if ticket_price.0 <= 0 {
            return Err("Current ticket price is unavailable".to_string());
        }
        let total_ticket_cost = Atoms(
            ticket_price
                .0
                .checked_mul(i64::from(count))
                .ok_or_else(|| "Total ticket cost overflows range".to_string())?,
        );
        let mixing_enabled = self.snapshot.mix.enabled;
        let max_limit = if mixing_enabled {
            MAX_MIXED_MANUAL_TICKET_COUNT
        } else {
            MAX_MANUAL_TICKET_COUNT
        };
        let available_balance = Atoms(self.snapshot.balances.spendable.0.max(0));
        let max_affordable = u32::try_from(available_balance.0 / ticket_price.0)
            .unwrap_or(max_limit)
            .min(max_limit);
        let source_account_name = if mixing_enabled {
            "Mixed".to_string()
        } else {
            "default".to_string()
        };
        let validation_error = if count > max_limit {
            Some(format!(
                "Maximum {MAX_MIXED_MANUAL_TICKET_COUNT} tickets per StakeShuffle mixed purchase"
            ))
        } else if total_ticket_cost.0 > available_balance.0 {
            if max_affordable == 0 {
                Some(format!(
                    "Insufficient spendable balance in \"{source_account_name}\" ({} DCR available, {} DCR needed per ticket)",
                    available_balance.format_short(),
                    ticket_price.format_short(),
                ))
            } else {
                Some(format!(
                    "Insufficient spendable balance in \"{source_account_name}\" for {count} tickets — up to {max_affordable} affordable ({} DCR available)",
                    available_balance.format_short(),
                ))
            }
        } else {
            None
        };
        let vsp_label = format!(
            "{} ({} fee)",
            self.snapshot.staking.active_vsp_host, self.snapshot.staking.active_vsp_fee
        );
        Ok(TicketPurchasePreview {
            count,
            ticket_price,
            total_ticket_cost,
            source_account: 1,
            source_account_name,
            available_balance,
            max_affordable,
            vsp_label,
            mixing_enabled,
            validation_error,
        })
    }

    /// Simulates purchasing one staking ticket immediately.
    ///
    /// # Errors
    /// Returns an error if the wallet is locked or spendable balance is below
    /// the current ticket price.
    pub fn buy_ticket_now(&mut self) -> Result<String, String> {
        self.buy_tickets_now(1)
    }

    /// Simulates purchasing `count` staking tickets immediately.
    ///
    /// # Errors
    /// Returns an error if the wallet is locked, `count` is invalid, or
    /// spendable balance is below the total ticket cost.
    pub fn buy_tickets_now(&mut self, count: u32) -> Result<String, String> {
        if self.snapshot.locked {
            return Err("Unlock wallet to purchase tickets".to_string());
        }
        if count == 0 {
            return Err("Ticket count must be at least 1".to_string());
        }
        let max_limit = if self.snapshot.mix.enabled {
            MAX_MIXED_MANUAL_TICKET_COUNT
        } else {
            MAX_MANUAL_TICKET_COUNT
        };
        if count > max_limit {
            return Err(if self.snapshot.mix.enabled {
                format!(
                    "Maximum {MAX_MIXED_MANUAL_TICKET_COUNT} tickets per StakeShuffle mixed purchase"
                )
            } else {
                format!("Maximum {MAX_MANUAL_TICKET_COUNT} tickets per manual purchase")
            });
        }
        let price = self.snapshot.staking.current_ticket_price;
        let total = Atoms(
            price
                .0
                .checked_mul(i64::from(count))
                .ok_or_else(|| "Total ticket cost overflows range".to_string())?,
        );
        if self.snapshot.balances.spendable.0 < total.0 {
            let max_aff = if price.0 > 0 {
                (self.snapshot.balances.spendable.0.max(0) / price.0) as u32
            } else {
                0
            };
            return Err(if count == 1 {
                "Spendable balance is below current ticket price".to_string()
            } else {
                format!(
                    "Insufficient spendable balance for {count} tickets ({} DCR needed, {} DCR available — max {max_aff})",
                    total.format_short(),
                    self.snapshot.balances.spendable.format_short()
                )
            });
        }
        self.snapshot.balances.spendable.0 -= total.0;
        self.snapshot.balances.staked.0 += total.0;
        for _ in 0..count {
            self.tx_counter += 1;
            let short_hash = format!("f{:03x}a2...{:04x}", self.tx_counter, self.tx_counter * 13);
            self.snapshot.tickets.insert(
                0,
                TicketRecord {
                    short_hash: short_hash.clone(),
                    full_hash: format!(
                        "{short_hash}0000000000000000000000000000000000000000000000"
                    ),
                    status: TicketStatus::Immature,
                    purchase_price: price,
                    vsp_host: self.snapshot.staking.active_vsp_host.clone(),
                    vsp_registered: true,
                    fee_paid: true,
                    fee_txid: None,
                    fee_amount: None,
                    can_release: false,
                    status_detail: None,
                    age: "Just now".to_string(),
                },
            );
            self.snapshot.staking.immature_ticket_count = self
                .snapshot
                .staking
                .immature_ticket_count
                .saturating_add(1);
            self.snapshot.staking.active_fee_paid_count = self
                .snapshot
                .staking
                .active_fee_paid_count
                .saturating_add(1);
            self.snapshot.staking.total_ticket_count =
                self.snapshot.staking.total_ticket_count.saturating_add(1);
            let st = &mut self.snapshot.staking.statistics;
            st.immature_tickets = st.immature_tickets.saturating_add(1);
            st.total_tickets = st.total_tickets.saturating_add(1);
            st.total_staked_volume = Atoms(st.total_staked_volume.0.saturating_add(price.0));
            let annual = (self.snapshot.balances.staked.0 as f64) * 0.064;
            st.projected_annual_rewards = Atoms(annual.round().clamp(0.0, i64::MAX as f64) as i64);
            st.projected_monthly_rewards =
                Atoms((annual / 12.0).round().clamp(0.0, i64::MAX as f64) as i64);
            self.snapshot.transactions.insert(
                0,
                TxRecord {
                    txid: format!("{short_hash}0000000000000000000000000000000000000000000000"),
                    short_txid: short_hash.clone(),
                    kind: TxKind::TicketPurchase,
                    amount: Atoms(-price.0),
                    fee: Atoms(32_000),
                    timestamp: "Just now".to_string(),
                    timestamp_unix: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0),
                    account: if self.snapshot.mix.enabled {
                        "Mixed".to_string()
                    } else {
                        "default".to_string()
                    },
                    confirmations: 0,
                    block_height: None,
                    address: String::new(),
                    counterparty: format!("VSP: {}", self.snapshot.staking.active_vsp_host),
                    ticket_immature: true,
                    vsp_ticket_hash: None,
                },
            );
        }
        if count == 1 {
            Ok(format!(
                "Ticket purchased for {} DCR via {}",
                price.format_short(),
                self.snapshot.staking.active_vsp_host
            ))
        } else {
            Ok(format!(
                "Purchased {count} tickets for {} DCR via {}",
                total.format_short(),
                self.snapshot.staking.active_vsp_host
            ))
        }
    }

    /// Simulates registering or retrying VSP fee payment for a ticket.
    ///
    /// # Errors
    /// Returns an error if the wallet is locked or the ticket hash is not found.
    pub fn retry_ticket_fee(&mut self, full_hash: &str) -> Result<String, String> {
        if self.snapshot.locked {
            return Err("Unlock wallet before registering or retrying a VSP fee".to_string());
        }
        let active_vsp = self.snapshot.staking.active_vsp_host.clone();
        let Some(ticket) = self
            .snapshot
            .tickets
            .iter_mut()
            .find(|t| t.full_hash.eq_ignore_ascii_case(full_hash))
        else {
            return Err("Ticket not found in wallet".to_string());
        };
        let was_unregistered = !ticket.vsp_registered;
        let was_unpaid = !ticket.fee_paid;
        ticket.vsp_host = active_vsp.clone();
        ticket.vsp_registered = true;
        ticket.fee_paid = true;
        let short = ticket.short_hash.clone();
        if was_unregistered {
            self.snapshot.staking.active_unregistered_count = self
                .snapshot
                .staking
                .active_unregistered_count
                .saturating_sub(1);
        }
        if was_unpaid {
            self.snapshot.staking.active_fee_paid_count = self
                .snapshot
                .staking
                .active_fee_paid_count
                .saturating_add(1);
        }
        Ok(format!(
            "Registered ticket {short} with {active_vsp} (fee paid)"
        ))
    }

    /// Simulates abandoning an expired or network-rejected unmined ticket.
    ///
    /// # Errors
    /// Returns an error if the ticket is not found or is not releasable.
    pub fn release_unmined_ticket(&mut self, full_hash: &str) -> Result<String, String> {
        let Some(pos) = self
            .snapshot
            .tickets
            .iter()
            .position(|t| t.full_hash.eq_ignore_ascii_case(full_hash))
        else {
            return Err("Ticket not found in wallet".to_string());
        };
        if !self.snapshot.tickets[pos].can_release {
            return Err(
                "Only expired or network-rejected unmined tickets can be released".to_string(),
            );
        }
        let removed = self.snapshot.tickets.remove(pos);
        self.snapshot.balances.spendable.0 = self
            .snapshot
            .balances
            .spendable
            .0
            .saturating_add(removed.purchase_price.0);
        self.snapshot.balances.staked.0 = self
            .snapshot
            .balances
            .staked
            .0
            .saturating_sub(removed.purchase_price.0);
        Ok(format!(
            "Released unmined ticket {} — funds returned to spendable balance",
            removed.short_hash
        ))
    }

    /// Casts a vote across all eligible tickets for the selected Politeia proposal by index.
    pub fn vote_proposal(&mut self, index: usize, choice: VoteChoice) -> Result<String, String> {
        let Some(token) = self.snapshot.proposals.get(index).map(|p| p.token.clone()) else {
            return Err("Proposal not found".to_string());
        };
        self.vote_proposal_by_token(&token, choice)
    }

    /// Casts a vote across all eligible tickets for the Politeia proposal identified by `token`.
    pub fn vote_proposal_by_token(
        &mut self,
        token: &str,
        choice: VoteChoice,
    ) -> Result<String, String> {
        let Some(prop) = self
            .snapshot
            .proposals
            .iter_mut()
            .find(|p| p.token == token.trim())
        else {
            return Err("Proposal not found".to_string());
        };
        if prop.status != ProposalStatus::VotingActive {
            return Err("Voting is not currently active for this proposal".to_string());
        }
        prop.user_vote = choice;
        let label = match choice {
            VoteChoice::Yes => "Yes",
            VoteChoice::No => "No",
            VoteChoice::Abstain => "Abstain",
        };
        Ok(format!(
            "Cast {label} across {} eligible tickets on \"{}\"",
            prop.eligible_tickets, prop.title
        ))
    }

    /// Sets the wallet's consensus agenda vote choice by index.
    pub fn vote_agenda(&mut self, index: usize, choice: VoteChoice) -> Result<String, String> {
        let Some(id) = self.snapshot.agendas.get(index).map(|a| a.id.clone()) else {
            return Err("Consensus agenda not found".to_string());
        };
        self.vote_agenda_by_id(&id, choice)
    }

    /// Sets the wallet's consensus agenda vote choice by stable agenda ID.
    pub fn vote_agenda_by_id(
        &mut self,
        agenda_id: &str,
        choice: VoteChoice,
    ) -> Result<String, String> {
        let Some(agenda) = self
            .snapshot
            .agendas
            .iter_mut()
            .find(|a| a.id == agenda_id.trim())
        else {
            return Err("Consensus agenda not found".to_string());
        };
        agenda.choice = choice;
        let label = match choice {
            VoteChoice::Yes => "Yes",
            VoteChoice::No => "No",
            VoteChoice::Abstain => "Abstain",
        };
        Ok(format!(
            "Agenda {} set to {label} and synced to active VSPs",
            agenda.id
        ))
    }

    /// Sets the wallet's treasury spend (`tspend`) vote choice by index.
    pub fn vote_tspend(&mut self, index: usize, choice: VoteChoice) -> Result<String, String> {
        let Some(hash) = self
            .snapshot
            .tspends
            .get(index)
            .map(|t| t.full_hash.clone())
        else {
            return Err("Treasury spend not found".to_string());
        };
        self.vote_tspend_by_hash(&hash, choice)
    }

    /// Sets the wallet's treasury spend (`tspend`) vote choice by immutable transaction hash.
    pub fn vote_tspend_by_hash(
        &mut self,
        tx_hash: &str,
        choice: VoteChoice,
    ) -> Result<String, String> {
        let needle = tx_hash.trim();
        let Some(ts) = self
            .snapshot
            .tspends
            .iter_mut()
            .find(|t| t.full_hash.eq_ignore_ascii_case(needle) || t.hash == needle)
        else {
            return Err("Treasury spend not found".to_string());
        };
        ts.choice = choice;
        let label = match choice {
            VoteChoice::Yes => "Yes",
            VoteChoice::No => "No",
            VoteChoice::Abstain => "Abstain",
        };
        Ok(format!("Treasury spend {} set to {label}", ts.hash))
    }

    /// Creates a new BIP0044 account.
    ///
    /// # Errors
    /// Returns an error if the name is empty or already exists.
    pub fn create_account(&mut self, name: &str) -> Result<String, String> {
        let clean = name.trim();
        if clean.is_empty() {
            return Err("Account name cannot be empty".to_string());
        }
        if self
            .snapshot
            .accounts
            .iter()
            .any(|a| a.name.eq_ignore_ascii_case(clean))
        {
            return Err(format!("Account \"{clean}\" already exists"));
        }
        let next_idx = self
            .snapshot
            .accounts
            .iter()
            .map(|a| a.index)
            .max()
            .unwrap_or(0)
            + 1;
        self.snapshot.accounts.push(AccountSummary {
            index: next_idx,
            name: clean.to_string(),
            role: AccountRole::Standard,
            total: Atoms::ZERO,
            spendable: Atoms::ZERO,
            xpub_preview: format!("dpubZ9169KDAEU...{next_idx}xK8pQ"),
            xpub_full: format!("dpubZ9169KDAEUCustomAccount{next_idx}ExtendedKey{next_idx}xK8pQ"),
            hidden: false,
        });
        Ok(format!("Created account \"{clean}\" (#{next_idx})"))
    }

    /// Renames an existing account in demo mode.
    ///
    /// # Errors
    /// Returns an error if the name is empty, duplicate, or account index is invalid.
    pub fn rename_account(&mut self, index: u32, new_name: &str) -> Result<String, String> {
        let clean = new_name.trim();
        if clean.is_empty() {
            return Err("New account name cannot be empty".to_string());
        }
        if self
            .snapshot
            .accounts
            .iter()
            .any(|a| a.index != index && a.name.eq_ignore_ascii_case(clean))
        {
            return Err(format!("Account \"{clean}\" already exists"));
        }
        let Some(acct) = self.snapshot.accounts.iter_mut().find(|a| a.index == index) else {
            return Err("Account not found".to_string());
        };
        let old = acct.name.clone();
        acct.name = clean.to_string();
        Ok(format!("Renamed account \"{old}\" to \"{clean}\""))
    }

    /// Abandons an unconfirmed demo transaction.
    ///
    /// # Errors
    /// Returns an error if the transaction is missing or already confirmed.
    pub fn abandon_transaction(&mut self, txid: &str) -> Result<String, String> {
        let Some(pos) = self
            .snapshot
            .transactions
            .iter()
            .position(|t| t.txid == txid)
        else {
            return Err("Transaction not found".to_string());
        };
        if self.snapshot.transactions[pos].confirmations > 0 {
            return Err("Only unconfirmed transactions can be abandoned".to_string());
        }
        let removed = self.snapshot.transactions.remove(pos);
        if removed.amount.0 < 0 {
            let refund = removed.amount.0.abs().saturating_add(removed.fee.0);
            self.snapshot.balances.spendable.0 += refund;
        }
        Ok(format!("Abandoned unconfirmed tx {}", removed.short_txid))
    }

    /// Validates the live Send DCR recipient input in Demo mode, recognizing
    /// real Mainnet addresses, demo receive addresses (as own-wallet), wrong-network
    /// addresses, prior demo transaction history, and `decred:` payment URIs.
    #[must_use]
    pub fn validate_send_recipient(&self, raw: &str) -> RecipientValidation {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return RecipientValidation::default();
        }
        let is_uri = is_payment_uri_syntax(trimmed);
        let parsed = crate::parse_decred_uri(trimmed);
        if parsed.address.is_empty() {
            return RecipientValidation {
                state_code: 2,
                status: "Missing address in payment URI".to_string(),
                ..RecipientValidation::default()
            };
        }
        let is_own_demo = RECEIVE_ADDR_POOL.contains(&parsed.address.as_str());
        let is_real_mainnet = dcroxide_txscript::stdaddr::decode_address(
            &parsed.address,
            &crate::NetworkKind::Mainnet.chain_params(),
        )
        .is_ok();
        let is_demo_shape = parsed.address.len() >= 25
            && parsed.address.starts_with('D')
            && parsed.address.is_ascii()
            && parsed.address.bytes().all(|b| b.is_ascii_alphanumeric());

        if !is_own_demo && !is_real_mainnet && !is_demo_shape {
            for other in [crate::NetworkKind::Testnet3, crate::NetworkKind::Simnet] {
                if dcroxide_txscript::stdaddr::decode_address(
                    &parsed.address,
                    &other.chain_params(),
                )
                .is_ok()
                {
                    return RecipientValidation {
                        state_code: 2,
                        status: format!(
                            "Wrong network ({} address on Mainnet)",
                            other.display_name()
                        ),
                        ..RecipientValidation::default()
                    };
                }
            }
            return RecipientValidation {
                state_code: 2,
                status: "Invalid Mainnet address".to_string(),
                ..RecipientValidation::default()
            };
        }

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

        let mut hist = AddressHistorySummary::default();
        let mut last_rel = String::new();
        for tx in &self.snapshot.transactions {
            if tx.address == parsed.address {
                let is_sent = matches!(tx.kind, TxKind::Sent | TxKind::VspFee);
                let amt = Atoms(tx.amount.0.abs());
                if hist.total_count() == 0 || tx.timestamp_unix >= hist.last_timestamp_unix {
                    last_rel.clone_from(&tx.timestamp);
                }
                hist.record_tx(is_sent, tx.timestamp_unix, amt);
            }
        }
        let hist_ref = (hist.total_count() > 0).then_some((hist, last_rel.as_str()));

        if is_own_demo {
            let acct = if self.snapshot.mix.enabled {
                "unmixed"
            } else {
                "default"
            };
            return format_own_address_validation(&parsed.address, acct, false, is_uri, hist_ref);
        }

        format_external_address_validation(
            &parsed.address,
            "Mainnet",
            is_uri,
            uri_amt.as_deref(),
            hist_ref,
        )
    }

    /// Builds a send preview for demo confirmation.
    ///
    /// # Errors
    /// Returns a validation error if locked, address invalid, or insufficient balance.
    pub fn preview_send(
        &self,
        recipient: &str,
        amount_str: &str,
    ) -> Result<crate::SendPreview, String> {
        self.preview_send_with_op_return(recipient, amount_str, "")
    }

    /// Builds a send preview with an optional `OP_RETURN` hex payload.
    ///
    /// # Errors
    /// Returns a validation error if locked, address/`OP_RETURN` invalid, or insufficient balance.
    pub fn preview_send_with_op_return(
        &self,
        recipient: &str,
        amount_str: &str,
        op_return_raw: &str,
    ) -> Result<crate::SendPreview, String> {
        self.preview_send_from_account(recipient, amount_str, op_return_raw, None)
    }

    /// Builds a send preview from `source_account` (or smart default when `None`).
    ///
    /// # Errors
    /// Returns a validation error if locked, address/`OP_RETURN` invalid, or insufficient balance.
    pub fn preview_send_from_account(
        &self,
        recipient: &str,
        amount_str: &str,
        op_return_raw: &str,
        source_account: Option<u32>,
    ) -> Result<crate::SendPreview, String> {
        self.preview_send_from_account_with_mode(
            recipient,
            amount_str,
            op_return_raw,
            crate::OpReturnInputMode::Hex,
            source_account,
        )
    }

    /// Builds a send preview from `source_account` with `op_return_raw` parsed
    /// according to `op_return_mode` (`Hex` or `Text`).
    ///
    /// # Errors
    /// Returns a validation error if locked, address/`OP_RETURN` invalid, or insufficient balance.
    pub fn preview_send_from_account_with_mode(
        &self,
        recipient: &str,
        amount_str: &str,
        op_return_raw: &str,
        op_return_mode: crate::OpReturnInputMode,
        source_account: Option<u32>,
    ) -> Result<crate::SendPreview, String> {
        if self.snapshot.locked {
            return Err("Unlock wallet before sending DCR".to_string());
        }
        let parsed = crate::parse_decred_uri(recipient);
        if parsed.address.len() < 10
            || !parsed.address.starts_with('D')
            || !parsed.address.is_ascii()
            || !parsed.address.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err("Enter a valid Decred address starting with 'D'".to_string());
        }
        let amount = crate::resolve_send_amount(parsed.amount.as_deref(), amount_str)?;
        if amount.0 <= 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let op_return = crate::resolve_op_return_payload_with_mode(
            parsed.op_return_hex.as_deref(),
            parsed.memo.as_deref(),
            op_return_raw,
            op_return_mode,
        )?;
        let extra_fee = op_return
            .as_ref()
            .map_or(0, |d| ((12 + d.len()) as i64) * 10);
        let fee = Atoms(12_000 + extra_fee);
        let (source_account, source_account_name, acct_spendable) =
            self.resolve_demo_spend_account(source_account)?;
        if amount.0.saturating_add(fee.0) > acct_spendable.0 {
            let max_send = acct_spendable.0.saturating_sub(fee.0);
            if max_send > 0 && amount.0 <= acct_spendable.0 {
                return Err(format!(
                    "Insufficient balance in \"{source_account_name}\" after {} DCR network fee — max sendable is {} DCR (click Max)",
                    fee.format_precise(),
                    Atoms(max_send).format_precise()
                ));
            }
            return Err(format!(
                "Insufficient spendable balance in \"{source_account_name}\" ({} DCR available)",
                acct_spendable.format_precise()
            ));
        }
        Ok(crate::SendPreview {
            recipient: parsed.address,
            amount,
            estimated_fee: fee,
            source_account,
            source_account_name,
            op_return_hex: op_return.as_deref().map(crate::encode_hex_lower),
            op_return_text: op_return
                .as_deref()
                .and_then(crate::decode_printable_op_return_utf8),
        })
    }

    /// Updates sync backend (`SPV`, `ManagedDcroxide`, or `ExternalRpc`).
    pub fn set_sync_mode(&mut self, mode: SyncBackendMode) -> &'static str {
        self.snapshot.network.sync_mode = mode;
        match mode {
            SyncBackendMode::Spv => {
                self.snapshot.network.peer_count = 8;
                "Switched to lightweight SPV sync (purse-spv)"
            }
            SyncBackendMode::ManagedDcroxide => {
                self.snapshot.network.peer_count = 16;
                "Switched to managed local dcroxide Full Node"
            }
            SyncBackendMode::ExternalRpc => {
                self.snapshot.network.peer_count = 1;
                "Switched to external dcroxide / dcrd RPC node"
            }
        }
    }

    /// Switches network privacy transport (`Direct`, `BuiltInArti`, or `ExternalSocks5`).
    pub fn set_tor_mode(&mut self, mode: TorMode) -> &'static str {
        self.snapshot.network.tor_mode = mode;
        match mode {
            TorMode::Direct => "Network routing set to Direct",
            TorMode::BuiltInArti => {
                self.snapshot.network.arti_bootstrap_pct = 100;
                "Built-in Tor (Arti) active — all traffic stream-isolated"
            }
            TorMode::ExternalSocks5 => "Routing traffic via external SOCKS5 proxy",
        }
    }

    /// Selects the external block explorer (`data.dcr.pw` default or `dcrdata.org`).
    pub fn set_block_explorer(&mut self, explorer: BlockExplorer) -> &'static str {
        self.snapshot.network.block_explorer = explorer;
        match explorer {
            BlockExplorer::DataDcrPw => "Block explorer set to data.dcr.pw",
            BlockExplorer::DcrdataOrg => "Block explorer set to dcrdata.org",
        }
    }

    /// Toggles Strict Privacy mode (disables fiat tickers and external explorers).
    pub fn toggle_strict_privacy(&mut self) -> &'static str {
        self.snapshot.network.strict_privacy = !self.snapshot.network.strict_privacy;
        if self.snapshot.network.strict_privacy {
            "Strict Privacy enabled — external price & explorer APIs off"
        } else {
            "Strict Privacy disabled — optional price ticker restored"
        }
    }

    /// Toggles Tor Stream Isolation in Demo Mode.
    pub fn toggle_tor_isolation(&mut self) -> &'static str {
        self.snapshot.network.tor_isolation = !self.snapshot.network.tor_isolation;
        if self.snapshot.network.tor_isolation {
            "Tor Stream Isolation enabled"
        } else {
            "Tor Stream Isolation disabled"
        }
    }

    /// Runs a simulated atomic verified `.redb` snapshot backup.
    pub fn run_verified_backup(&mut self) -> String {
        self.snapshot.last_backup_label = "Verified just now · BLAKE-256 digest OK".to_string();
        "Atomic wallet.redb backup created and verified (BLAKE-256 OK)".to_string()
    }

    /// Simulates rescanning compact block filters from a block height, date, or birthday.
    ///
    /// # Errors
    /// Returns an error if the demo wallet height is unavailable.
    pub fn rescan_wallet(&self, from_input: &str) -> Result<String, String> {
        let trimmed = from_input.trim();
        let from_label = if trimmed.is_empty() {
            "wallet birthday".to_string()
        } else {
            trimmed.to_string()
        };
        Ok(format!(
            "Demo rescan from {from_label} complete through block #{}",
            crate::types::format_with_commas(u64::from(self.snapshot.network.block_height))
        ))
    }

    fn seed_demo_timestamps() -> Vec<TimestampRecord> {
        // Real verified Mainnet dcrtime proofs for Demo Mode so offline JSON proof
        // export/verification works cryptographically end-to-end.
        let proof_one_json = r#"{
            "digest":"895add4eda41133087d7e302cbd1ccaaa4904e575193f1c0d70e20bb6a5dae0f",
            "servertimestamp":1797138000,
            "flushtimestamp":1797141610,
            "result":1,
            "chaininformation":{
                "chaintimestamp":1797141783,
                "transaction":"5e1d062156c7220e0f6021cbcc32cb82b5ef21a7fab58c69015cad9c0960d160",
                "merkleroot":"9261ddc89de8da1ff920ce3759def02d4f3833729ec069aab1265fc55f5f3a5c",
                "merklepath":{
                    "NumLeaves":3,
                    "Hashes":[
                        [137,90,221,78,218,65,19,48,135,215,227,2,203,209,204,170,164,144,78,87,81,147,241,192,215,14,32,187,106,93,174,15],
                        [211,69,58,196,73,200,160,198,231,125,249,107,158,143,0,136,160,205,95,171,1,142,234,253,160,221,172,26,211,65,22,155],
                        [151,22,25,120,201,217,205,20,123,145,137,98,11,1,134,121,6,23,130,255,127,22,39,198,154,20,143,136,103,203,221,83]
                    ],
                    "Flags":"Bw=="
                }
            }
        }"#;
        let proof_two_digest = "8b6bc22e1b7a861a02a56900d216c2d5e2985401ab1d0f09de53f814b8917c3b";
        let proof_two_bytes = decode_sha256_hex(proof_two_digest).unwrap_or([0u8; 32]);
        let proof_two_vd = DcrtimeVerifyDigest {
            digest: proof_two_digest.to_string(),
            server_timestamp: 1_797_134_400,
            flush_timestamp: 1_797_138_010,
            result: RESULT_OK,
            chain_information: DcrtimeChainInfo {
                chain_timestamp: 1_797_138_778,
                confirmations: None,
                min_confirmations: 0,
                transaction: "9d4054de2fb5ca92d42b547f830b948fb7f09bb18ecaaa315b0fe5471a19d092"
                    .to_string(),
                merkle_root: proof_two_digest.to_string(),
                merkle_path: build_single_leaf_branch(proof_two_bytes),
            },
        };

        let mut list = Vec::new();
        if let Ok(mut r1) = parse_and_verify_proof_json(proof_one_json) {
            r1.anchor_verified = true;
            list.push(TimestampRecord::from_report(
                "decred-research-audit-2026.pdf".to_string(),
                Some(1_887_436),
                DCRTIME_MAINNET_HOST.to_string(),
                &r1,
            ));
        }
        if let Ok(mut r2) = evaluate_verify_digest(&proof_two_vd) {
            r2.anchor_verified = true;
            list.push(TimestampRecord::from_report(
                "release-SHA256SUMS.asc".to_string(),
                Some(4_312),
                DCRTIME_MAINNET_HOST.to_string(),
                &r2,
            ));
        }
        let pending_report = DcrtimeDigestReport {
            digest: "d7ceb688ac8dcc8e130f038fe6c8968540454b8c933037343fb91a3b39acba46".to_string(),
            state: DcrtimeAnchorState::PendingServerFlush,
            server_timestamp: 1_797_141_600,
            flush_timestamp: 0,
            chain_timestamp: 0,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            anchor_verified: false,
            num_leaves: 0,
            proof_json: String::new(),
        };
        list.push(TimestampRecord::from_report(
            "treasury-proposal-draft.md".to_string(),
            Some(19_046),
            DCRTIME_MAINNET_HOST.to_string(),
            &pending_report,
        ));
        list
    }

    /// Hashes a real local file or validates a 64-char SHA-256 digest and queues
    /// a simulated `dcrtime` timestamp entry in Demo Mode.
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode or if the input is not a valid file or digest.
    pub fn timestamp_target(&mut self, input: &str) -> Result<TimestampRecord, String> {
        if self.snapshot.network.strict_privacy {
            return Err("dcrtime requests are disabled in Strict Privacy Mode".to_string());
        }
        let target = resolve_target_digest(input)?;
        if let Some(existing) = self
            .snapshot
            .timestamps
            .iter()
            .find(|r| r.digest == target.digest)
            .cloned()
        {
            return Ok(existing);
        }
        let report = DcrtimeDigestReport {
            digest: target.digest,
            state: DcrtimeAnchorState::PendingServerFlush,
            server_timestamp: 1_797_145_200,
            flush_timestamp: 0,
            chain_timestamp: 0,
            transaction: String::new(),
            merkle_root: String::new(),
            merkle_verified: false,
            anchor_verified: false,
            num_leaves: 0,
            proof_json: String::new(),
        };
        let record = TimestampRecord::from_report(
            target.label,
            target.file_size,
            DCRTIME_MAINNET_HOST.to_string(),
            &report,
        );
        self.snapshot.timestamps.insert(0, record.clone());
        Ok(record)
    }

    /// Verifies a local file, raw SHA-256 digest, or offline `dcrtime` JSON proof
    /// in Demo Mode (using real SHA-256 hashing and real cryptographic Merkle verification).
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode (for non-JSON lookups) or on invalid input.
    pub fn verify_target(&mut self, input: &str) -> Result<TimestampRecord, String> {
        let trimmed = input.trim();
        if let Some(proof_res) = try_read_proof_json_input(trimmed) {
            let report = proof_res?;
            let label = format!("Proof JSON · {}", short_hex_id(&report.digest));
            return Ok(TimestampRecord::from_report(
                label,
                None,
                "Offline Proof Verification".to_string(),
                &report,
            ));
        }
        if self.snapshot.network.strict_privacy {
            return Err("dcrtime requests are disabled in Strict Privacy Mode".to_string());
        }
        let target = resolve_target_digest(trimmed)?;
        if let Some(existing) = self
            .snapshot
            .timestamps
            .iter()
            .find(|r| r.digest == target.digest)
            .cloned()
        {
            return Ok(existing);
        }
        let not_found = DcrtimeDigestReport {
            digest: target.digest,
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
        Ok(TimestampRecord::from_report(
            target.label,
            target.file_size,
            DCRTIME_MAINNET_HOST.to_string(),
            &not_found,
        ))
    }

    /// Promotes pending Demo Mode timestamps to `UnverifiedAnchor` with simulated
    /// single-leaf SHA-256 Merkle proofs so users can preview the post-anchor
    /// workflow without ever impersonating a live Mainnet blockchain confirmation.
    ///
    /// # Errors
    /// Returns an error in Strict Privacy Mode.
    pub fn refresh_timestamps(&mut self) -> Result<String, String> {
        if self.snapshot.network.strict_privacy {
            return Err("dcrtime requests are disabled in Strict Privacy Mode".to_string());
        }
        let mut promoted = 0usize;
        for rec in &mut self.snapshot.timestamps {
            if rec.status == TimestampStatus::PendingAnchor {
                let bytes = decode_sha256_hex(&rec.digest).unwrap_or([0u8; 32]);
                let vd = DcrtimeVerifyDigest {
                    digest: rec.digest.clone(),
                    server_timestamp: 1_797_141_600,
                    flush_timestamp: 1_797_145_210,
                    result: RESULT_OK,
                    chain_information: DcrtimeChainInfo {
                        chain_timestamp: 1_797_145_490,
                        confirmations: None,
                        min_confirmations: 0,
                        // Clearly simulated placeholder (never a real Mainnet TxID).
                        transaction: "d".repeat(64),
                        merkle_root: rec.digest.clone(),
                        merkle_path: build_single_leaf_branch(bytes),
                    },
                };
                if let Ok(report) = evaluate_verify_digest(&vd) {
                    // Never mark simulated Demo Mode proofs as live on-chain verified anchors.
                    debug_assert!(!report.anchor_verified);
                    let label = rec.label.clone();
                    let size_label = rec.file_size_label.clone();
                    let mut updated = TimestampRecord::from_report(
                        label,
                        None,
                        "Demo Mode (Simulated)".to_string(),
                        &report,
                    );
                    updated.file_size_label = size_label;
                    *rec = updated;
                    promoted += 1;
                }
            }
        }
        if promoted > 0 {
            Ok(format!(
                "Simulated Demo timestamps · {promoted} pending item(s) previewed with unverified local Merkle proofs (not anchored on Mainnet)"
            ))
        } else {
            Ok(format!(
                "All {} Demo timestamp(s) are up to date",
                self.snapshot.timestamps.len()
            ))
        }
    }

    /// Removes a tracked `dcrtime` entry by SHA-256 digest in Demo Mode.
    ///
    /// # Errors
    /// Returns an error if the digest is not found in the ledger.
    pub fn delete_timestamp(&mut self, digest: &str) -> Result<String, String> {
        let needle = digest.trim();
        let Some(pos) = self
            .snapshot
            .timestamps
            .iter()
            .position(|r| r.digest.eq_ignore_ascii_case(needle))
        else {
            return Err("Timestamp entry not found in ledger".to_string());
        };
        let removed = self.snapshot.timestamps.remove(pos);
        Ok(format!("Removed \"{}\" from timestamp list", removed.label))
    }

    /// Exports a `dcrtime` JSON proof file to the system temp directory in Demo Mode.
    ///
    /// # Errors
    /// Returns an error if no proof JSON is available or the file cannot be written.
    pub fn export_timestamp_proof(
        &self,
        digest: &str,
        fallback_json: &str,
    ) -> Result<PathBuf, String> {
        let proof = self
            .snapshot
            .timestamps
            .iter()
            .find(|r| r.digest.eq_ignore_ascii_case(digest.trim()))
            .map(|r| r.proof_json.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| fallback_json.trim());
        if proof.is_empty() {
            return Err("No proof JSON is available yet for this pending entry".to_string());
        }
        let prefix: String = digest
            .trim()
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(16)
            .collect();
        let stem = if prefix.is_empty() {
            "demo-proof".to_string()
        } else {
            prefix.to_ascii_lowercase()
        };
        let dir = crate::WalletRegistry::default_data_dir().join("demo-proofs");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(&dir)
                .map_err(|err| format!("Failed to create demo proof directory: {err}"))?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&dir)
            .map_err(|err| format!("Failed to create demo proof directory: {err}"))?;

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        for attempt in 0u32..1000 {
            let file_name = if attempt == 0 {
                format!("{stem}.dcrtime.json")
            } else {
                format!("{stem}-{attempt}.dcrtime.json")
            };
            let dest = dir.join(file_name);
            match opts.open(&dest) {
                Ok(mut file) => {
                    use std::io::Write as _;
                    file.write_all(proof.as_bytes())
                        .map_err(|err| format!("Failed to write proof file: {err}"))?;
                    return Ok(dest);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(format!("Failed to write proof file: {err}")),
            }
        }
        Err("Failed to allocate a unique demo proof export filename".to_string())
    }

    /// Exports the Demo Mode tracked `dcrtime` timestamp list as CSV into `exports_dir`.
    ///
    /// # Errors
    /// Returns an error if no timestamps are tracked or the file cannot be written.
    pub fn export_timestamps_csv(&self, exports_dir: &std::path::Path) -> Result<PathBuf, String> {
        if self.snapshot.timestamps.is_empty() {
            return Err("No tracked timestamps to export".to_string());
        }
        std::fs::create_dir_all(exports_dir)
            .map_err(|err| format!("Failed to create exports directory: {err}"))?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let path = exports_dir.join(format!("koban-demo-timestamps-{now_secs}.csv"));
        let csv = format_timestamps_csv(&self.snapshot.timestamps);
        std::fs::write(&path, csv)
            .map_err(|err| format!("Failed to write timestamps CSV export: {err}"))?;
        Ok(path)
    }

    /// Exports the Demo Mode tracked `dcrtime` timestamp list (with embedded proofs)
    /// as JSON into `exports_dir`.
    ///
    /// # Errors
    /// Returns an error if no timestamps are tracked or the file cannot be written.
    pub fn export_timestamps_json(&self, exports_dir: &std::path::Path) -> Result<PathBuf, String> {
        if self.snapshot.timestamps.is_empty() {
            return Err("No tracked timestamps to export".to_string());
        }
        std::fs::create_dir_all(exports_dir)
            .map_err(|err| format!("Failed to create exports directory: {err}"))?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let path = exports_dir.join(format!("koban-demo-timestamps-{now_secs}.json"));
        let json = format_timestamps_json(&self.snapshot.timestamps, now_secs as i64)?;
        std::fs::write(&path, json)
            .map_err(|err| format!("Failed to write timestamps JSON export: {err}"))?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_send_and_governance_update_state() {
        let mut engine = MockWalletEngine::new();
        assert_eq!(engine.snapshot().proposals_needing_vote(), 2);

        let initial_spendable = engine.snapshot().balances.spendable;
        let msg = engine
            .send_dcr("Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x", "10.00")
            .unwrap();
        assert!(msg.contains("10.00 DCR"));
        assert!(engine.snapshot().balances.spendable < initial_spendable);

        engine.vote_proposal(0, VoteChoice::Yes).unwrap();
        assert_eq!(engine.snapshot().proposals_needing_vote(), 1);
    }

    #[test]
    fn mock_buy_ticket_and_tor_switch() {
        let mut engine = MockWalletEngine::new();
        let before_tickets = engine.snapshot().tickets.len();
        let preview = engine.preview_buy_tickets(3).unwrap();
        assert_eq!(preview.count, 3);
        assert_eq!(preview.total_ticket_cost.0, preview.ticket_price.0 * 3);
        assert!(preview.max_affordable >= 3);
        assert!(preview.validation_error.is_none());

        let over_mix_preview = engine
            .preview_buy_tickets(MAX_MIXED_MANUAL_TICKET_COUNT + 1)
            .unwrap();
        assert_eq!(
            over_mix_preview.max_affordable,
            over_mix_preview
                .max_affordable
                .min(MAX_MIXED_MANUAL_TICKET_COUNT)
        );
        assert!(over_mix_preview.validation_error.is_some());
        assert!(
            engine
                .buy_tickets_now(MAX_MIXED_MANUAL_TICKET_COUNT + 1)
                .is_err()
        );

        let multi_msg = engine.buy_tickets_now(3).unwrap();
        assert!(multi_msg.contains("3 tickets"));
        assert_eq!(engine.snapshot().tickets.len(), before_tickets + 3);

        engine.buy_ticket_now().unwrap();
        assert_eq!(engine.snapshot().tickets.len(), before_tickets + 4);

        assert!(engine.buy_tickets_now(0).is_err());
        assert!(engine.buy_tickets_now(MAX_MANUAL_TICKET_COUNT + 1).is_err());
        assert!(engine.buy_tickets_now(50).is_err());

        let tor_msg = engine.set_tor_mode(TorMode::BuiltInArti);
        assert!(tor_msg.contains("Arti"));
        assert_eq!(engine.snapshot().network.tor_mode, TorMode::BuiltInArti);
    }

    #[test]
    fn mock_send_rejects_multibyte_utf8_without_panic_and_honors_uri_amount() {
        let mut engine = MockWalletEngine::new();
        assert!(
            engine
                .send_dcr("D1234\u{00e9}\u{00e9}\u{00e9}\u{00e9}\u{00e9}", "1.0")
                .is_err(),
            "non-ASCII recipient must return Err instead of panicking on UTF-8 byte slicing"
        );
        let preview = engine
            .preview_send(
                "decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x?amount=1.25",
                "",
            )
            .expect("preview_send must adopt URI amount when amount input is empty");
        assert_eq!(preview.amount, Atoms(125_000_000));
        let sent = engine
            .send_dcr(
                "decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x?amount=1.25",
                "",
            )
            .expect("send_dcr must parse decred: URI and adopt URI amount");
        assert!(sent.contains("1.25 DCR"));
    }

    #[test]
    fn mock_vsp_selector_switches_between_directory_custom_and_auto() {
        let mut engine = MockWalletEngine::new();
        assert!(engine.snapshot().staking.available_vsps.len() >= 5);
        assert!(engine.snapshot().staking.auto_vsp);

        let sel_msg = engine.select_vsp(1).expect("select stakey.net");
        assert!(sel_msg.contains("stakey.net"));
        assert!(!engine.snapshot().staking.auto_vsp);
        assert_eq!(engine.snapshot().staking.active_vsp_host, "stakey.net");
        assert!(engine.snapshot().staking.available_vsps[1].active);
        assert!(!engine.snapshot().staking.available_vsps[0].active);

        let custom_msg = engine
            .set_custom_vsp("vsp.example.org")
            .expect("custom vsp");
        assert!(custom_msg.contains("vsp.example.org"));
        assert_eq!(engine.snapshot().staking.active_vsp_host, "vsp.example.org");

        let auto_msg = engine.enable_auto_vsp();
        assert!(auto_msg.contains("dcrvsp.com"));
        assert!(engine.snapshot().staking.auto_vsp);
        assert_eq!(engine.snapshot().staking.active_vsp_host, "dcrvsp.com");
    }

    #[test]
    fn mock_dcrtime_timestamps_verifies_and_promotes_pending() {
        let mut engine = MockWalletEngine::new();
        assert_eq!(engine.snapshot().timestamps.len(), 3);
        assert!(engine.snapshot().timestamps[0].merkle_verified);

        let digest = "1".repeat(64);
        let not_found = engine.verify_target(&digest).expect("verify missing");
        assert_eq!(not_found.status, TimestampStatus::NotFound);

        let queued = engine.timestamp_target(&digest).expect("queue timestamp");
        assert_eq!(queued.status, TimestampStatus::PendingAnchor);
        assert_eq!(engine.snapshot().timestamps.len(), 4);

        let refresh = engine.refresh_timestamps().expect("refresh demo");
        assert!(refresh.contains("Simulated"));
        let verified = engine.verify_target(&digest).expect("verify simulated");
        assert_eq!(verified.status, TimestampStatus::UnverifiedAnchor);
        assert!(verified.merkle_verified);
        assert!(!verified.proof_json.is_empty());

        // Offline JSON proof verification works even in Strict Privacy Mode.
        engine.toggle_strict_privacy();
        assert!(engine.timestamp_target(&"2".repeat(64)).is_err());
        let offline = engine
            .verify_target(&verified.proof_json)
            .expect("offline json verify");
        assert_eq!(offline.status, TimestampStatus::UnverifiedAnchor);
        assert!(offline.merkle_verified);
        assert!(offline.status_detail.contains("not verified on-chain"));

        // Deleting a tracked timestamp removes it from the ledger.
        let del_msg = engine.delete_timestamp(&digest).expect("delete timestamp");
        assert!(del_msg.contains("Removed"));
        assert_eq!(engine.snapshot().timestamps.len(), 3);
        assert!(engine.delete_timestamp(&digest).is_err());

        // Exporting the demo timestamps list works in both CSV and JSON formats.
        let export_dir =
            std::env::temp_dir().join(format!("koban-mock-ts-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&export_dir);
        let csv_path = engine
            .export_timestamps_csv(&export_dir)
            .expect("export demo timestamps csv");
        let csv = std::fs::read_to_string(&csv_path).unwrap();
        assert_eq!(csv.lines().count(), 4);
        assert!(csv.contains("decred-research-audit-2026.pdf"));
        assert!(csv.contains("2026-12-13T06:03:03Z"));

        let json_path = engine
            .export_timestamps_json(&export_dir)
            .expect("export demo timestamps json");
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(json["count"], 3);
        assert!(json["timestamps"][0]["proof"]["digests"][0]["chaininformation"].is_object());
        let _ = std::fs::remove_dir_all(&export_dir);
    }

    #[test]
    fn mock_send_with_op_return_supports_uri_explicit_and_rejects_conflict() {
        let mut engine = MockWalletEngine::new();
        let uri = "decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x?amount=2.5&op_return=00deadbeef";
        let preview = engine
            .preview_send_with_op_return(uri, "", "")
            .expect("preview URI with op_return");
        assert_eq!(preview.recipient, "Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x");
        assert_eq!(preview.amount, Atoms(250_000_000));
        assert_eq!(preview.op_return_hex.as_deref(), Some("00deadbeef"));

        // Matching explicit op_return is accepted; conflicting op_return is rejected.
        let matching = engine
            .preview_send_with_op_return(uri, "2.5", "0x00DEADBEEF")
            .expect("matching explicit op_return should succeed");
        assert_eq!(matching.op_return_hex.as_deref(), Some("00deadbeef"));
        assert!(
            engine
                .preview_send_with_op_return(uri, "2.5", "cafebabe")
                .is_err(),
            "conflicting URI and explicit op_return must be rejected"
        );

        let sent = engine
            .send_dcr_with_op_return(uri, "", "")
            .expect("send with op_return");
        assert!(sent.contains("2.50 DCR"));
        assert!(sent.contains("OP_RETURN"));
        assert!(
            engine.snapshot().transactions[0]
                .counterparty
                .contains("OP_RETURN")
        );

        // UTF-8 ?memo= URI and Text mode preview must expose decoded op_return_text and canonical hex.
        let memo_uri =
            "decred:Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x?amount=1.25&memo==:BTC.BTC:bc1qtest";
        let memo_preview = engine
            .preview_send_from_account_with_mode(
                memo_uri,
                "",
                "",
                crate::OpReturnInputMode::Text,
                None,
            )
            .expect("preview URI with ?memo=");
        assert_eq!(
            memo_preview.op_return_text.as_deref(),
            Some("=:BTC.BTC:bc1qtest")
        );
        assert_eq!(
            memo_preview.op_return_hex.as_deref(),
            Some(crate::encode_hex_lower(b"=:BTC.BTC:bc1qtest").as_str())
        );

        // Explicit text memo in Text mode encodes identically and computes adjusted max sendable.
        let text_preview = engine
            .preview_send_from_account_with_mode(
                "Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x",
                "1.0",
                "=:ETH.ETH:0x1234",
                crate::OpReturnInputMode::Text,
                None,
            )
            .expect("preview explicit UTF-8 memo");
        assert_eq!(
            text_preview.op_return_text.as_deref(),
            Some("=:ETH.ETH:0x1234")
        );

        // Receiving directly into the StakeShuffle `mixed` account (index 1) must be blocked.
        let (_, recv_label, recv_idx) = engine.current_receive_address_for_account(Some(1));
        assert_ne!(
            recv_idx, 1,
            "mixed account must never be selected for receive"
        );
        assert!(
            recv_label.to_ascii_lowercase().contains("unmixed"),
            "mixed receive target should redirect to unmixed, got {recv_label}"
        );
        assert!(
            engine.next_receive_address_for_account(Some(1)).is_err(),
            "rotating a receive address on the mixed account must return an error"
        );
        assert!(
            engine.next_receive_address_for_account(Some(2)).is_ok(),
            "unmixed account must allow fresh receive address derivation"
        );
        let (_, fee_with_memo, _) = engine
            .max_sendable_amount_with_mode(
                None,
                "Dsf8k2Q9mL4pR7vN3xW6yB8cT2hJ5kP9mP4x",
                "=:ETH.ETH:0x1234",
                crate::OpReturnInputMode::Text,
            )
            .expect("max_sendable_amount_with_mode text");
        assert!(fee_with_memo.0 > 12_000);
    }
}
