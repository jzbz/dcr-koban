// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! End-to-end integration, security, and privacy-leak tests for `koban-core`
//! running against real in-process `dcr-purse` (`wallet.redb`) databases.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use koban_core::{
    AppSettings, BlockExplorer, GeneratedSeed, NetworkKind, PurseSession, SyncBackendMode,
    ThemeMode, TorMode, VoteChoice, WalletRegistry,
};

fn unique_test_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("koban-m7-{tag}-{}-{nanos}", std::process::id()))
}

#[test]
fn end_to_end_wallet_xpub_watch_only_and_security_boundaries() {
    let dir = unique_test_dir("watch-only");
    let registry = WalletRegistry::new(dir.clone());
    let seed = GeneratedSeed::generate().expect("generate 33-word PGP seed");

    // 1. Create a real Simnet wallet, unlock, export real BIP0044 xpub, sign & verify.
    let mut full = PurseSession::create_new(
        &registry,
        "Sovereign Primary",
        NetworkKind::Simnet,
        seed.bytes.as_bytes(),
        b"alpha-passphrase-99",
        false,
        None,
    )
    .expect("create primary wallet");
    full.unlock("alpha-passphrase-99").expect("unlock primary");

    let addr = full
        .next_receive_address()
        .expect("derive fresh simnet address");
    assert!(addr.starts_with('S'));
    let sig = full
        .sign_message(&addr, "Decred Koban M7 integration check")
        .expect("sign message");
    assert!(
        full.verify_message(&addr, "Decred Koban M7 integration check", &sig)
            .expect("verify valid sig")
    );
    assert!(
        !full
            .verify_message(&addr, "tampered payload", &sig)
            .expect("verify tampered sig")
    );

    let snap = full.snapshot();
    let default_xpub = snap
        .accounts
        .iter()
        .find(|a| a.index == 0)
        .map(|a| a.xpub_full.clone())
        .expect("default account present");
    assert!(
        !default_xpub.is_empty(),
        "default account must expose real extended public key"
    );

    // 2. Import that xpub as a watch-only wallet and verify all private-key operations fail safely.
    let mut watch = PurseSession::create_watch_only(
        &registry,
        "Cold Watch Mirror",
        NetworkKind::Simnet,
        &default_xpub,
        false,
        None,
    )
    .expect("create watch-only wallet from xpub");

    assert!(watch.snapshot().network.watch_only);
    assert!(watch.unlock("alpha-passphrase-99").is_err());
    assert!(watch.toggle_auto_mix().is_err());
    assert!(watch.toggle_auto_staking().is_err());
    assert!(watch.buy_ticket_now().is_err());
    assert!(watch.vote_proposal(0, VoteChoice::Yes).is_err());

    // Watch-only can still derive valid receive addresses on the same network.
    let watch_addr = watch
        .next_receive_address()
        .expect("derive watch-only addr");
    assert!(watch_addr.starts_with('S'));

    drop(watch);
    drop(full);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn strict_privacy_mode_blocks_all_optional_external_services() {
    let dir = unique_test_dir("strict-privacy");
    let registry = WalletRegistry::new(dir.clone());
    let seed = GeneratedSeed::generate().expect("generate seed");

    let mut sess = PurseSession::create_new(
        &registry,
        "Strict Privacy Vault",
        NetworkKind::Mainnet,
        seed.bytes.as_bytes(),
        b"strict-pass-1234",
        false,
        None,
    )
    .expect("create mainnet wallet");

    sess.toggle_strict_privacy();
    let snap = sess.snapshot();
    assert!(snap.network.strict_privacy);
    assert_eq!(snap.usd_cents_per_dcr, 0);

    // Politeia sync, Politeia voting, and DCR/USD spot price must all refuse immediately.
    let pi_err = sess.sync_politeia().unwrap_err();
    assert!(pi_err.contains("Strict Privacy"));

    let rate_err = sess.refresh_exchange_rate().unwrap_err();
    assert!(rate_err.contains("Strict Privacy"));

    sess.unlock("strict-pass-1234").expect("unlock");
    let vote_err = sess.vote_proposal(0, VoteChoice::Yes).unwrap_err();
    assert!(vote_err.contains("Strict Privacy"));

    // dcrtime network lookups must also refuse immediately in Strict Privacy Mode.
    let ts_err = sess.timestamp_target(&"a".repeat(64)).unwrap_err();
    assert!(ts_err.contains("Strict Privacy"));
    let verify_err = sess.verify_target(&"a".repeat(64)).unwrap_err();
    assert!(verify_err.contains("Strict Privacy"));

    // Offline cryptographic Merkle proof JSON verification still works without network.
    let valid_proof = r#"{
        "digest":"d7ceb688ac8dcc8e130f038fe6c8968540454b8c933037343fb91a3b39acba46",
        "servertimestamp":1797141600,
        "flushtimestamp":1797145210,
        "result":1,
        "chaininformation":{
            "chaintimestamp":1797145490,
            "transaction":"2a8cc24e74e865532be0a2a1e7398b297cfb4ea9c895d8faf0dd5d4c9fdda790",
            "merkleroot":"d7ceb688ac8dcc8e130f038fe6c8968540454b8c933037343fb91a3b39acba46",
            "merklepath":{
                "NumLeaves":1,
                "Hashes":[[215,206,182,136,172,141,204,142,19,15,3,143,230,200,150,133,64,69,75,140,147,48,55,52,63,185,26,59,57,172,186,70]],
                "Flags":"AQ=="
            }
        }
    }"#;
    let offline = sess
        .verify_target(valid_proof)
        .expect("offline JSON proof must verify even in Strict Privacy Mode");
    assert_eq!(
        offline.status,
        koban_core::TimestampStatus::UnverifiedAnchor
    );
    assert!(offline.merkle_verified);
    assert!(
        offline.status_detail.contains("not verified on-chain"),
        "offline proof must warn that on-chain anchor was not verified: {}",
        offline.status_detail
    );

    // A fabricated offline proof with an arbitrary txid and self-consistent single-leaf
    // Merkle root must never be reported as Anchored.
    let fabricated_proof = r#"{
        "digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "servertimestamp":1700000000,
        "flushtimestamp":1700000010,
        "result":1,
        "chaininformation":{
            "chaintimestamp":1700000020,
            "transaction":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "merkleroot":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "merklepath":{
                "NumLeaves":1,
                "Hashes":[[170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170,170]],
                "Flags":"AQ=="
            }
        }
    }"#;
    let fabricated = sess
        .verify_target(fabricated_proof)
        .expect("fabricated offline proof evaluates locally");
    assert_ne!(fabricated.status, koban_core::TimestampStatus::Anchored);
    assert_eq!(
        fabricated.status,
        koban_core::TimestampStatus::UnverifiedAnchor
    );

    let tampered = valid_proof.replace(
        "d7ceb688ac8dcc8e130f038fe6c8968540454b8c933037343fb91a3b39acba46",
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    let invalid = sess
        .verify_target(&tampered)
        .expect("tampered proof returns InvalidProof verdict");
    assert_eq!(invalid.status, koban_core::TimestampStatus::InvalidProof);
    assert!(!invalid.merkle_verified);

    drop(sess);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn settings_persistence_and_external_socks5_dialer_routing() {
    let dir = unique_test_dir("settings-socks5");
    let registry = WalletRegistry::new(dir.clone());
    let seed = GeneratedSeed::generate().expect("generate seed");

    let saved = AppSettings {
        theme: ThemeMode::WashiInk,
        sync_mode: SyncBackendMode::Spv,
        tor_mode: TorMode::ExternalSocks5,
        block_explorer: BlockExplorer::DcrdataOrg,
        socks5_addr: "127.0.0.1:19991".to_string(),
        tor_isolation: false,
        strict_privacy: false,
        external_rpc_addr: "127.0.0.1:19109".to_string(),
        external_rpc_user: "koban".to_string(),
        external_rpc_cert_path: String::new(),
        last_wallet: "testnet3/proxy-routed-wallet".to_string(),
        ..AppSettings::default()
    };
    saved.save(registry.root_dir()).expect("save settings.toml");
    let reloaded = AppSettings::load(registry.root_dir());
    assert_eq!(reloaded, saved);

    let mut sess = PurseSession::create_new(
        &registry,
        "Proxy Routed Wallet",
        NetworkKind::Testnet3,
        seed.bytes.as_bytes(),
        b"proxy-pass-1234",
        false,
        None,
    )
    .expect("create wallet");
    sess.apply_settings(&reloaded)
        .expect("apply reloaded settings");

    let snap = sess.snapshot();
    assert_eq!(snap.theme, ThemeMode::WashiInk);
    assert_eq!(snap.network.tor_mode, TorMode::ExternalSocks5);
    assert_eq!(snap.network.block_explorer, BlockExplorer::DcrdataOrg);
    assert_eq!(snap.network.socks5_addr, "127.0.0.1:19991");
    assert!(!snap.network.tor_isolation);

    // Attempting an outbound dial with a closed local SOCKS5 port must fail through the proxy
    // rather than falling back to clearnet.
    let dial = sess
        .active_dial_fn()
        .expect("build socks5 dial fn")
        .expect("socks5 dial fn present");
    let ctx = purse_ctx::Ctx::background();
    let err = dial(&ctx, "api.decred.org:443").unwrap_err();
    assert!(
        err.to_string().contains("proxy dial"),
        "expected proxy dial error without clearnet fallback, got: {err}"
    );

    // Rejects malformed proxy addresses cleanly.
    assert!(sess.set_socks5_addr("missing-port").is_err());

    drop(sess);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backup_verification_and_restore_from_seed_roundtrip() {
    let dir = unique_test_dir("backup-restore");
    let registry = WalletRegistry::new(dir.clone());
    let seed = GeneratedSeed::generate().expect("generate seed");
    let master_seed = seed.derive_wallet_seed("").expect("derive master seed");
    let mnemonic = seed.mnemonic.clone();

    let orig = PurseSession::create_new(
        &registry,
        "Original Wallet",
        NetworkKind::Simnet,
        master_seed.as_bytes(),
        b"backup-pass-123",
        false,
        None,
    )
    .expect("create original");
    let first_addr = orig.next_receive_address().expect("derive addr 0");
    let mut orig = orig;
    let backup_msg = orig.run_verified_backup().expect("run verified backup");
    assert!(backup_msg.contains("BLAKE-256"));
    drop(orig);

    // Restore from the 24-word BIP-39 mnemonic into a second wallet and verify identical deterministic address.
    let restored = PurseSession::restore_from_seed(
        &registry,
        "Restored Wallet",
        NetworkKind::Simnet,
        &mnemonic,
        b"restored-pass-456",
        None,
        false,
        None,
    )
    .expect("restore from mnemonic");
    let restored_addr = restored
        .next_receive_address()
        .expect("derive restored addr 0");
    assert_eq!(first_addr, restored_addr);

    drop(restored);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hardware_wallet_pairing_address_verification_and_message_signing() {
    let dir = unique_test_dir("hw-wallet");
    let registry = WalletRegistry::new(dir.clone());
    let hw = koban_hw::mock::MockHardwareSigner::new_test_device();

    let sess = PurseSession::create_hardware_wallet(
        &registry,
        "Trezor Vault",
        NetworkKind::Simnet,
        &hw,
        false,
        None,
    )
    .expect("pair hardware wallet");

    assert!(sess.is_hardware_wallet());
    assert_eq!(sess.hardware_vendor(), Some("mock"));
    assert_eq!(sess.hardware_model(), Some("Trezor Model T (Virtual)"));

    let snap = sess.snapshot();
    assert!(snap.network.watch_only);
    assert_eq!(
        snap.network.hardware_device.as_deref(),
        Some("Trezor Model T (Virtual)")
    );

    // Hardware device must independently derive and confirm the exact same receive address.
    let verified = sess
        .verify_receive_address_on_device(&hw)
        .expect("verify receive address on device");
    assert!(verified.contains("Verified "));

    // Sign a message on the hardware device and verify it through dcr-purse's verifier.
    let addr = snap.receive_address.clone();
    let sig_b64 = sess
        .sign_message_hardware(&addr, "Decred Koban M8 hardware signing", &hw)
        .expect("sign message on hardware device");
    let valid = sess
        .verify_message(&addr, "Decred Koban M8 hardware signing", &sig_b64)
        .expect("verify hardware signature");
    assert!(valid, "hardware wallet signature must verify cleanly");

    // Reopening from registry preserves hardware wallet pairing metadata.
    drop(sess);
    let wallets = registry.list_wallets();
    assert_eq!(wallets.len(), 1);
    assert_eq!(wallets[0].hardware_vendor.as_deref(), Some("mock"));
    assert_eq!(
        wallets[0].hardware_model.as_deref(),
        Some("Trezor Model T (Virtual)")
    );
    let reopened = PurseSession::open_existing(wallets[0].clone(), false, None)
        .expect("reopen paired hardware wallet");
    assert!(reopened.is_hardware_wallet());
    drop(reopened);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn activate_with_settings_installs_socks5_dialer_before_starting_sync() {
    let dir = unique_test_dir("activate-settings");
    let registry = WalletRegistry::new(dir.clone());
    let seed = GeneratedSeed::generate().expect("generate seed");

    let mut sess = PurseSession::create_new(
        &registry,
        "No Leak Wallet",
        NetworkKind::Simnet,
        seed.bytes.as_bytes(),
        b"no-leak-pass-123",
        false,
        None,
    )
    .expect("create offline wallet");
    assert_eq!(sess.snapshot().network.tor_mode, TorMode::Direct);
    assert!(sess.snapshot().network.sync_stage.contains("Offline"));

    let settings = AppSettings {
        tor_mode: TorMode::ExternalSocks5,
        socks5_addr: "127.0.0.1:19992".to_string(),
        strict_privacy: true,
        ..AppSettings::default()
    };
    sess.activate_with_settings(&settings)
        .expect("activate with socks5 settings");

    let snap = sess.snapshot();
    assert_eq!(snap.network.tor_mode, TorMode::ExternalSocks5);
    assert!(snap.network.strict_privacy);
    assert!(
        snap.network.sync_stage.contains("SOCKS5 (127.0.0.1:19992)"),
        "expected SOCKS5 sync stage without clearnet start, got: {}",
        snap.network.sync_stage
    );

    drop(sess);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mock_hardware_signer_signs_and_verifies_300_byte_message() {
    let dir = unique_test_dir("hw-long-msg");
    let registry = WalletRegistry::new(dir.clone());
    let hw = koban_hw::mock::MockHardwareSigner::new_test_device();
    let sess = PurseSession::create_hardware_wallet(
        &registry,
        "Long Msg Vault",
        NetworkKind::Simnet,
        &hw,
        false,
        None,
    )
    .expect("pair hardware wallet");

    let addr = sess.snapshot().receive_address;
    let long_msg = "D".repeat(300);
    let sig_b64 = sess
        .sign_message_hardware(&addr, &long_msg, &hw)
        .expect("sign 300-byte message");
    let valid = sess
        .verify_message(&addr, &long_msg, &sig_b64)
        .expect("verify 300-byte signature");
    assert!(
        valid,
        "300-byte message signed by MockHardwareSigner must verify with CompactSize encoding"
    );

    drop(sess);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn persist_meta_preserves_hardware_wallet_pairing_metadata() {
    let dir = unique_test_dir("hw-persist-meta");
    let registry = WalletRegistry::new(dir.clone());
    let hw = koban_hw::mock::MockHardwareSigner::new_test_device();
    let mut sess = PurseSession::create_hardware_wallet(
        &registry,
        "Trezor Meta Vault",
        NetworkKind::Simnet,
        &hw,
        false,
        None,
    )
    .expect("pair hardware wallet");

    sess.set_liquid_reserve("100.00")
        .expect("update liquid reserve triggers persist_meta");
    drop(sess);

    let wallets = registry.list_wallets();
    assert_eq!(wallets.len(), 1);
    assert_eq!(
        wallets[0].hardware_vendor.as_deref(),
        Some("mock"),
        "persist_meta must preserve hardware_vendor"
    );
    assert_eq!(
        wallets[0].hardware_model.as_deref(),
        Some("Trezor Model T (Virtual)"),
        "persist_meta must preserve hardware_model"
    );
    let reopened = PurseSession::open_existing(wallets[0].clone(), false, None)
        .expect("reopen hardware wallet");
    assert!(reopened.is_hardware_wallet());
    drop(reopened);

    let _ = fs::remove_dir_all(&dir);
}
