// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Built-in interactive Demo Wallet engine for `koban.dcr.pw/w`.
//!
//! Lets visitors explore every view (Overview, Transactions, Send/Receive,
//! StakeShuffle 6-stage CoinJoin pipeline, Politeia/Agendas/Treasury Governance,
//! Accounts, `dcrtime` Merkle proofs, Message Sign/Verify, and `Ctrl+K` Command
//! Palette) immediately without creating or funding a real wallet.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::dcrtime::{
    DcrtimeChainInfo, DcrtimeVerifyDigest, build_single_leaf_branch, encode_hex_lower,
    evaluate_verify_digest,
};
use crate::governance::GovernanceProposal;
use crate::stakeshuffle::{MixStage, MixStatusSnapshot};
use crate::wallet::{
    AccountSummary, BalanceSummary, NetworkKind, SendPreview, SignedTxResult, TxRecordView,
    build_receive_payment_uri, render_qr_svg,
};

/// Persisted demo timestamp ledger item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoTimestampItem {
    /// Display label or filename.
    pub label: String,
    /// Lowercase 64-char SHA-256 hex digest.
    pub digest: String,
    /// File size in bytes (`0` for raw digest).
    pub size_bytes: u64,
    /// Status string (`anchored`, `confirming`, `pending`).
    pub status: String,
    /// Anchor txid.
    pub txid: String,
    /// Anchored Merkle root.
    pub merkle_root: String,
    /// Timestamp (Unix seconds).
    pub timestamp: i64,
    /// Exportable `.dcrtime.json` proof JSON.
    pub proof_json: String,
    /// Local Merkle verification status.
    pub merkle_verified: bool,
}

/// Interactive Demo Wallet state machine.
pub struct DemoWallet {
    /// Whether the demo wallet is locked.
    pub locked: bool,
    /// Simulated block tip height.
    pub tip_height: u32,
    /// Accounts.
    pub accounts: Vec<AccountSummary>,
    /// Transactions.
    pub transactions: Vec<TxRecordView>,
    /// Proposals.
    pub proposals: Vec<GovernanceProposal>,
    /// Demo `dcrtime` ledger.
    pub timestamps: Vec<DemoTimestampItem>,
    /// Simulated StakeShuffle state.
    pub mix_enabled: bool,
    /// Current demo StakeShuffle stage index (`0..=5`).
    pub mix_stage_idx: usize,
    /// Completed simulated StakeShuffle rounds.
    pub mix_rounds: u32,
    /// Fresh receive address counter.
    pub receive_counter: u32,
}

impl Default for DemoWallet {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoWallet {
    /// Creates a pre-populated Demo Wallet mirroring desktop Koban's realistic state.
    #[must_use]
    pub fn new() -> Self {
        let mut h = Sha256::new();
        h.update(b"Decred Koban WebAssembly Demo Document");
        let digest_bytes: [u8; 32] = h.finalize().into();
        let digest_hex = encode_hex_lower(&digest_bytes);
        let branch = build_single_leaf_branch(digest_bytes);
        let vd = DcrtimeVerifyDigest {
            digest: digest_hex.clone(),
            server_timestamp: 1_765_840_000,
            flush_timestamp: 1_765_843_200,
            result: 1,
            chain_information: DcrtimeChainInfo {
                chain_timestamp: 1_765_843_612,
                confirmations: Some(148),
                min_confirmations: 6,
                transaction: "7f4a9e3b6c1d2e8f0a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f"
                    .to_string(),
                merkle_root: digest_hex.clone(),
                merkle_path: branch,
            },
        };
        let report = evaluate_verify_digest(&vd).expect("valid demo single-leaf proof");

        Self {
            locked: false,
            tip_height: 1_142_850,
            accounts: vec![
                AccountSummary {
                    number: 0,
                    name: "default".to_string(),
                    role: "default".to_string(),
                    total_atoms: 12_4500_0000,
                    spendable_atoms: 12_4500_0000,
                    unconfirmed_atoms: 0,
                    external_count: 8,
                    internal_count: 5,
                    xpub: "dpubZFUmmG3186mDemoDefaultAccountKey11111111111111111111111111111111111111"
                        .to_string(),
                },
                AccountSummary {
                    number: 1,
                    name: "mixed".to_string(),
                    role: "mixed".to_string(),
                    total_atoms: 248_6200_0000,
                    spendable_atoms: 248_6200_0000,
                    unconfirmed_atoms: 0,
                    external_count: 34,
                    internal_count: 19,
                    xpub: "dpubZFUmmG3186mDemoMixedAccountKey2222222222222222222222222222222222222222"
                        .to_string(),
                },
                AccountSummary {
                    number: 2,
                    name: "unmixed".to_string(),
                    role: "unmixed".to_string(),
                    total_atoms: 18_2500_0000,
                    spendable_atoms: 18_2500_0000,
                    unconfirmed_atoms: 0,
                    external_count: 6,
                    internal_count: 3,
                    xpub: "dpubZFUmmG3186mDemoUnmixedAccountKey33333333333333333333333333333333333333"
                        .to_string(),
                },
            ],
            transactions: vec![
                TxRecordView {
                    txid: "a4e8c1d9f0b234567890abcdef1234567890abcdef1234567890abcdef123401"
                        .to_string(),
                    kind: "mix".to_string(),
                    net_atoms: -12_000,
                    fee_atoms: 12_000,
                    confirmations: 4,
                    height: 1_142_847,
                    timestamp: 1_765_928_400,
                    account: "mixed".to_string(),
                    address: "DsQdemoMixedOutputAddr111111111111111".to_string(),
                    op_return: String::new(),
                },
                TxRecordView {
                    txid: "b91f20e3a7c456789012bcdefa2345678901bcdefa2345678901bcdefa234502"
                        .to_string(),
                    kind: "received".to_string(),
                    net_atoms: 45_0000_0000,
                    fee_atoms: 0,
                    confirmations: 38,
                    height: 1_142_813,
                    timestamp: 1_765_917_200,
                    account: "unmixed".to_string(),
                    address: "DsQdemoReceiveAddr222222222222222222".to_string(),
                    op_return: String::new(),
                },
                TxRecordView {
                    txid: "c73d41a5e8f678901234cdefab3456789012cdefab3456789012cdefab345603"
                        .to_string(),
                    kind: "sent".to_string(),
                    net_atoms: -8_5000_0000,
                    fee_atoms: 3_420,
                    confirmations: 112,
                    height: 1_142_739,
                    timestamp: 1_765_894_100,
                    account: "mixed".to_string(),
                    address: "DsQdemoRecipientAddr3333333333333333".to_string(),
                    op_return: "rosen-bridge:dcr-demo".to_string(),
                },
            ],
            proposals: vec![
                GovernanceProposal {
                    token: "6a8f2c9e1b4d70a3".to_string(),
                    title: "Decred Rust Ecosystem & Web-SPV Infrastructure".to_string(),
                    author: "decred-dev".to_string(),
                    budget: "$42,000".to_string(),
                    status: "voting".to_string(),
                    time_label: "4 days left".to_string(),
                    summary: "Maintain pure-Rust SPV, compact-filter relay endpoints, and self-custodial WebAssembly tooling for Decred.".to_string(),
                    yes_votes: 11_420,
                    no_votes: 840,
                    eligible_tickets: 40_960,
                    quorum_percentage: 20,
                    pass_percentage: 60,
                    yes_bit: 2,
                    no_bit: 1,
                },
                GovernanceProposal {
                    token: "3d19b7f4c820e512".to_string(),
                    title: "StakeShuffle Post-Quantum Mixing Research".to_string(),
                    author: "privacy-wg".to_string(),
                    budget: "$28,500".to_string(),
                    status: "approved".to_string(),
                    time_label: "Approved".to_string(),
                    summary: "Formal verification and performance improvements for sntrup4591761 + DiceMix Light across desktop and web wallets.".to_string(),
                    yes_votes: 16_890,
                    no_votes: 1_120,
                    eligible_tickets: 40_960,
                    quorum_percentage: 20,
                    pass_percentage: 60,
                    yes_bit: 2,
                    no_bit: 1,
                },
            ],
            timestamps: vec![DemoTimestampItem {
                label: "koban-release-manifest.txt".to_string(),
                digest: digest_hex,
                size_bytes: 38,
                status: "anchored".to_string(),
                txid: report.transaction,
                merkle_root: report.merkle_root,
                timestamp: report.chain_timestamp,
                proof_json: report.proof_json,
                merkle_verified: report.merkle_verified,
            }],
            mix_enabled: true,
            mix_stage_idx: 2,
            mix_rounds: 14,
            receive_counter: 0,
        }
    }

    /// Computes aggregate demo balances.
    #[must_use]
    pub fn balances(&self) -> BalanceSummary {
        let mut b = BalanceSummary::default();
        for a in &self.accounts {
            b.total_atoms += a.total_atoms;
            b.spendable_atoms += a.spendable_atoms;
            b.unconfirmed_atoms += a.unconfirmed_atoms;
            if a.name == "mixed" {
                b.mixed_atoms += a.spendable_atoms;
            } else {
                b.unmixed_atoms += a.spendable_atoms;
            }
        }
        b
    }

    /// Returns the current deterministic demo receive address without rendering a QR SVG.
    ///
    /// # Errors
    /// Returns an error if address encoding fails.
    pub fn demo_address(&self) -> Result<String, String> {
        let idx = self.receive_counter % 16;
        let digest = Sha256::digest(format!("decred-koban-demo-addr-{idx}").as_bytes());
        let mut h160 = [0u8; 20];
        h160.copy_from_slice(&digest[..20]);
        let params = NetworkKind::Mainnet.params();
        let addr =
            dcroxide_txscript::stdaddr::new_address_pub_key_hash_ecdsa_secp256k1_v0(&h160, &params)
                .map_err(|err| format!("demo address encode failed: {err}"))?
                .to_string();
        Ok(addr)
    }

    /// Returns a demo receive address, payment URI, and real SVG QR code.
    ///
    /// # Errors
    /// Returns an error if QR generation fails.
    pub fn receive_info(
        &mut self,
        advance: bool,
        amount: &str,
        op_return: &str,
    ) -> Result<(String, String, String), String> {
        if advance {
            self.receive_counter = self.receive_counter.wrapping_add(1);
        }
        let addr = self.demo_address()?;
        let uri = build_receive_payment_uri(&addr, amount, op_return);
        let qr_svg = render_qr_svg(&uri)?;
        Ok((addr, uri, qr_svg))
    }

    /// Previews a simulated send transaction.
    ///
    /// # Errors
    /// Returns an error if inputs are invalid or balance is insufficient.
    pub fn preview_send(
        &self,
        account: u32,
        recipient: &str,
        amount_atoms: i64,
        sweep_all: bool,
        op_return: &str,
    ) -> Result<SendPreview, String> {
        let trimmed = recipient.trim();
        if trimmed.len() < 26 {
            return Err("Enter a valid Decred address".to_string());
        }
        let op_ret_trimmed = op_return.trim();
        let op_return_bytes = if op_ret_trimmed.is_empty() {
            0
        } else {
            crate::wallet::parse_op_return_input(op_ret_trimmed)?.len()
        };
        let acct = self
            .accounts
            .iter()
            .find(|a| a.number == account)
            .ok_or_else(|| "Account not found".to_string())?;
        let fee = 2_540i64;
        let send_amt = if sweep_all {
            acct.spendable_atoms.saturating_sub(fee)
        } else {
            amount_atoms
        };
        let total_needed = send_amt
            .checked_add(fee)
            .ok_or_else(|| "Send amount overflows maximum balance".to_string())?;
        if send_amt <= 6_030 || total_needed > acct.spendable_atoms {
            return Err("Insufficient demo account balance".to_string());
        }
        let change = acct.spendable_atoms - total_needed;
        Ok(SendPreview {
            recipient: trimmed.to_string(),
            amount_atoms: send_amt,
            fee_atoms: fee,
            change_atoms: change,
            estimated_size_bytes: 254 + op_return_bytes,
            input_count: 1,
            op_return_bytes,
        })
    }

    /// Executes a simulated send transaction in the Demo Wallet.
    ///
    /// # Errors
    /// Returns an error if locked or preview fails.
    pub fn send_demo(
        &mut self,
        account: u32,
        recipient: &str,
        amount_atoms: i64,
        sweep_all: bool,
        op_return: &str,
        now_unix_secs: i64,
    ) -> Result<SignedTxResult, String> {
        if self.locked {
            return Err("Unlock Demo Wallet before sending".to_string());
        }
        let preview = self.preview_send(account, recipient, amount_atoms, sweep_all, op_return)?;
        let total_debit = preview
            .amount_atoms
            .checked_add(preview.fee_atoms)
            .ok_or_else(|| "Send amount overflows maximum balance".to_string())?;
        let acct_name = if let Some(a) = self.accounts.iter_mut().find(|a| a.number == account) {
            a.total_atoms = a.total_atoms.saturating_sub(total_debit);
            a.spendable_atoms = a.spendable_atoms.saturating_sub(total_debit);
            a.name.clone()
        } else {
            "default".to_string()
        };
        let mut h = Sha256::new();
        h.update(recipient.as_bytes());
        h.update(now_unix_secs.to_le_bytes());
        h.update(preview.amount_atoms.to_le_bytes());
        let txid = encode_hex_lower(&h.finalize());
        self.transactions.insert(
            0,
            TxRecordView {
                txid: txid.clone(),
                kind: "sent".to_string(),
                net_atoms: total_debit.saturating_neg(),
                fee_atoms: preview.fee_atoms,
                confirmations: 0,
                height: -1,
                timestamp: now_unix_secs,
                account: acct_name,
                address: preview.recipient,
                op_return: op_return.trim().to_string(),
            },
        );
        Ok(SignedTxResult {
            txid,
            raw_tx_hex: "01000000demo0000".to_string(),
            fee_atoms: preview.fee_atoms,
            size_bytes: preview.estimated_size_bytes,
        })
    }

    /// Advances the demo StakeShuffle stage animation by one step.
    pub fn step_mix(&mut self, now_ms: u64) -> MixStatusSnapshot {
        const STAGES: &[MixStage] = &[
            MixStage::Queue,
            MixStage::KeyExchange,
            MixStage::Ciphertexts,
            MixStage::SlotReserve,
            MixStage::DcNet,
            MixStage::Confirm,
        ];
        if !self.mix_enabled {
            return MixStatusSnapshot {
                enabled: false,
                stage: MixStage::Idle,
                peer_count: 0,
                min_peers: 4,
                denomination_atoms: 0,
                rounds_completed: self.mix_rounds,
                next_epoch_ms: 0,
                status_note: "Demo StakeShuffle paused".to_string(),
                last_mix_txid: None,
            };
        }
        self.mix_stage_idx = (self.mix_stage_idx + 1) % STAGES.len();
        if self.mix_stage_idx == 0 {
            self.mix_rounds += 1;
            // Shift a simulated 2.68435456 DCR (2^28 atoms) from unmixed -> mixed
            // only when both accounts exist and unmixed has enough spendable balance.
            let chunk = 1i64 << 28;
            let unmixed_idx = self
                .accounts
                .iter()
                .position(|a| a.name == "unmixed" && a.spendable_atoms >= chunk);
            let mixed_idx = self.accounts.iter().position(|a| a.name == "mixed");
            if let (Some(u_idx), Some(m_idx)) = (unmixed_idx, mixed_idx) {
                self.accounts[u_idx].spendable_atoms -= chunk;
                self.accounts[u_idx].total_atoms -= chunk;
                self.accounts[m_idx].spendable_atoms += chunk;
                self.accounts[m_idx].total_atoms += chunk;
            }
        }
        let stage = STAGES[self.mix_stage_idx];
        let note = match stage {
            MixStage::Queue => "Demo epoch queued — 6/4 peers ready (2.68435456 DCR)",
            MixStage::KeyExchange => "Stage 1/5 exchanging sntrup4591761 + ECDH public keys",
            MixStage::Ciphertexts => "Stage 2/5 encapsulating post-quantum shared secrets",
            MixStage::SlotReserve => "Stage 3/5 anonymous finite-field slot reservation",
            MixStage::DcNet => "Stage 4/5 solving DC-net mixed output slots",
            MixStage::Confirm => "Stage 5/5 signing & broadcasting CoinJoin",
            _ => "Demo mixing",
        };
        MixStatusSnapshot {
            enabled: true,
            stage,
            peer_count: 6,
            min_peers: 4,
            denomination_atoms: 1i64 << 28,
            rounds_completed: self.mix_rounds,
            next_epoch_ms: 180_000 - (now_ms % 180_000),
            status_note: note.to_string(),
            last_mix_txid: Some(
                "a4e8c1d9f0b234567890abcdef1234567890abcdef1234567890abcdef123401".to_string(),
            ),
        }
    }

    /// Demo network accessor.
    #[must_use]
    pub const fn network(&self) -> NetworkKind {
        NetworkKind::Mainnet
    }
}
