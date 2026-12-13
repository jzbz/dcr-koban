// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-ISC core domain types, multi-wallet registry, live `dcr-purse`
//! session/SPV orchestration, and mock backend for Decred Koban.
//!
//! This crate intentionally carries zero GUI (`slint`) or async runtime
//! dependencies so the wallet logic remains cleanly testable, deterministic,
//! and strictly aligned with `dcr-purse`'s synchronous OS-thread architecture.

pub mod mock;
pub mod session;
pub mod settings;
pub mod types;
pub mod wallets;

pub use koban_hw::{
    DerivationPath, HardwareDeviceInfo, HardwareNetwork, HardwareSignTxRequest, HardwareSignedTx,
    HardwareSigner, HardwareTransportKind, HardwareVendor, enumerate_devices, open_device,
};
pub use mock::MockWalletEngine;
pub use session::PurseSession;
pub use settings::AppSettings;
pub use types::{
    AccountRole, AccountSummary, Atoms, BalanceSummary, BlockExplorer, ConsensusAgenda,
    GovernanceProposal, MixEpochStage, MixStatus, NetworkPrivacyConfig, ParsedPaymentUri,
    ProposalStatus, SendPreview, StakingConfig, StakingRangeChart, StakingRewardSeries,
    SyncBackendMode, ThemeMode, TicketRecord, TicketStatus, TorMode, TreasurySpend, TxKind,
    TxRecord, VoteChoice, WalletSnapshot, format_transactions_csv, format_with_commas,
    parse_decred_uri,
};
pub use wallets::{GeneratedSeed, NetworkKind, WalletEntry, WalletRegistry, decode_seed_input};
