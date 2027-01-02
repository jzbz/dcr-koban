// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-ISC core domain types, multi-wallet registry, live `dcr-purse`
//! session/SPV orchestration, and mock backend for Decred Koban.
//!
//! This crate intentionally carries zero GUI (`slint`) or async runtime
//! dependencies so the wallet logic remains cleanly testable, deterministic,
//! and strictly aligned with `dcr-purse`'s synchronous OS-thread architecture.

pub mod bip39;
mod bip39_english;
pub mod metadata;
pub mod mock;
pub mod session;
pub mod settings;
pub mod types;
pub mod wallets;

pub use bip39::{
    SeedFormat, derive_passport_recovery_seed, entropy_to_bip39_words, extract_bip39_entropy,
    validate_and_derive_bip39_seed,
};
pub use koban_hw::keystone::{
    DEFAULT_QR_FRAGMENT_BYTES, KEYSTONE_USB_PID, KEYSTONE_USB_VID, KeystoneAccount,
    KeystoneAccountsImport, KeystoneSignMessagePackage, KeystoneSignTxPackage,
    KeystoneSignedMessage, build_keystone_sign_message_package, build_keystone_sign_tx_package,
    build_sstx_ticket_outputs, parse_keystone_accounts_input, parse_keystone_signed_message,
    parse_keystone_signed_tx,
};
pub use koban_hw::passport::{
    PASSPORT_APP_ID, PASSPORT_APP_ID_HEX, PassportBalancePackage, PassportImportedAccount,
    PassportSignMessagePackage, PassportSignTxPackage, PassportSignedMessage,
    build_passport_balance_package, detect_passport_airlock_dir, parse_passport_account_input,
};
pub use koban_hw::qr_scan::{
    CameraPreviewFrame, UrScanAccumulator, UrScanStep, WebcamScanUpdate,
    decode_qr_strings_from_image_bytes, decode_qr_strings_from_luma, list_webcam_devices,
    scan_qr_from_webcam,
};
pub use koban_hw::{
    DerivationPath, HardwareDeviceInfo, HardwareNetwork, HardwareSignTxRequest, HardwareSignedTx,
    HardwareSigner, HardwareTransportKind, HardwareVendor, discover_devices, enumerate_devices,
    open_device,
};
pub use koban_services::dcrtime::{
    DcrtimeAnchorState, DcrtimeDigestReport, HashedTarget, normalize_sha256_hex,
    resolve_target_digest, short_hex_id, timestamp_digests, try_read_proof_json_input,
    unescape_file_uri, verify_digests,
};
pub use koban_services::politeia::PoliteiaProposal;
pub use koban_services::rates::{fetch_dcr_spot_minor_units, fetch_dcr_usd_cents};
pub use metadata::WalletMetadataStore;
pub use mock::MockWalletEngine;
pub use session::{
    CompletedPoliteiaVote, PreparedHardwareSendTx, PreparedHardwareSignMessage,
    PreparedHardwareVerifyAddress, PreparedHistoryCsvExport, PreparedKeystoneSendTx,
    PreparedKeystoneSignMessage, PreparedPassportSendTx, PreparedPassportSignMessage,
    PreparedPoliteiaSync, PreparedPoliteiaVote, PreparedSendTx, PreparedStakingCsvExport,
    PreparedTicketFeeRetry, PreparedTicketPurchase, PreparedUtxoConsolidation,
    PreparedVerifiedBackup, PreparedVspSync, PreparedVspTicketSync, PreparedVspVoteChoiceSync,
    PreparedWalletRescan, PurseSession, StakingTaskCancel, TicketPurchaseOutcome,
    TimestampRefreshSummary, VspSyncOutcome, VspVoteChoiceSyncOutcome, estimate_staking_apy,
    execute_dcrtime_submit, execute_dcrtime_verify, format_relative_timestamp,
    init_persistent_logging, log_file_path, verify_digests_chunked,
};
pub use settings::{AppSettings, random_token_hex_64, write_private_file};
pub use types::{
    AccountRole, AccountSummary, AddressHistorySummary, Atoms, BalanceSummary, BlockExplorer,
    ConsensusAgenda, ContactEntry, FiatCurrency, GovernanceProposal, MAX_DCR_ATOMS,
    MAX_MANUAL_TICKET_COUNT, MAX_MIXED_MANUAL_TICKET_COUNT, MixEpochStage, MixStatus,
    MonthlyRewardBar, NetworkPrivacyConfig, OpReturnInputMode, ParsedPaymentUri, ProposalStatus,
    RecipientValidation, SendPreview, StakingConfig, StakingHoverSample, StakingRangeChart,
    StakingRewardSeries, StakingStatistics, StakingStatisticsInput, SyncBackendMode, ThemeMode,
    TicketPurchasePreview, TicketRecord, TicketStatus, TimestampRecord, TimestampStatus, TorMode,
    TreasurySpend, TxKind, TxRecord, UtxoConsolidationMode, UtxoRecord, VoteChoice, VoteTimeBucket,
    VspFeeRecord, VspOption, WalletSnapshot, build_op_return_script, build_receive_payment_uri,
    build_receive_payment_uri_with_memo, compute_monthly_reward_bars,
    decode_printable_op_return_utf8, encode_hex_lower, extract_op_return_payload, format_byte_size,
    format_external_address_validation, format_next_vote_eta, format_op_return_input_status,
    format_own_address_validation, format_short_utc_date, format_staking_income_csv,
    format_timestamps_csv, format_timestamps_json, format_transactions_csv,
    format_transactions_csv_with_notes, format_utc_iso_date, format_utc_iso8601,
    format_utc_timestamp, format_vote_duration_compact, format_vote_duration_long,
    format_with_commas, is_payment_uri_syntax, parse_decred_uri, parse_op_return_hex,
    parse_op_return_input, parse_op_return_text, parse_ticket_count, resolve_op_return_payload,
    resolve_op_return_payload_with_mode, resolve_send_amount, resolve_uri_op_return,
    split_address_for_display, validate_payment_uri_extras, validate_receive_memo,
    validate_receive_request_amount, validate_send_amount_input,
};
pub use wallets::{
    BIRTHDAY_DATE_SAFETY_SECS, BIRTHDAY_HEIGHT_SAFETY_BLOCKS, GeneratedSeed,
    NEW_WALLET_SAFETY_SECS, NetworkKind, WalletBirthday, WalletEntry, WalletRegistry,
    current_utc_date, decode_restore_seed_input, decode_seed_input, format_seed_clipboard_backup,
    matches_wallet_delete_confirmation, parse_birthday_input, parse_formatted_seed_backup,
};
