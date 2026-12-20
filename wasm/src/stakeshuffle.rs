// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Single-threaded, time-parameterized StakeShuffle (CoinShuffle++ / DiceMix Light)
//! mixing session driver for WebAssembly.

use std::collections::{BTreeMap, BTreeSet};

use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_dcrec::secp256k1::{PrivateKey, PublicKey};
use dcroxide_mixing::{
    ChaCha20Prng, FieldInt, MIN_PEERS, SCRIPT_CLASS_P2PKH_V0, Secp256k1KeyPair, add_vectors,
    coefficients, dc_mix, dc_mix_pads, int_vectors_from_bytes, int_vectors_to_bytes, max_expiry,
    sign_message, sort_prs_for_session, sr_mix, sr_mix_pads, verify_signed_message, xor_vectors,
};
use dcroxide_txscript::SIG_HASH_ALL;
use dcroxide_txscript::sign::{SignatureType, signature_script};
use dcroxide_wire::{
    CurrencyNet, InvType, Message as WireMessage, MixPairReqUTXO, MsgGetData, MsgMixCiphertexts,
    MsgMixConfirm, MsgMixDCNet, MsgMixKeyExchange, MsgMixPairReq, MsgMixSecrets, MsgMixSlotReserve,
    MsgTx, OutPoint, PROTOCOL_VERSION, TxOut, read_message, write_message,
};
use purse_mixclient::blame::BlamedIdentities;
use purse_mixclient::coinjoin::{
    CoinJoin, CoinJoinSigner, MSIZE, const_time_slot_search, constant_time_output_search,
    p2pkh_script, secrets_commitment, validate_merged_coinjoin,
};
use purse_mixclient::keyagreement::{Kx, PqCiphertext, PqPublicKey, RevealedKeys};
use purse_mixclient::{PAIRING_VERSION, PAIRING_VERSION_TESTNET};
use purse_udb::addrmgr::EXTERNAL_BRANCH;
use purse_udb::txstore::TxRecord;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::dcrtime::encode_hex_lower;
use crate::wallet::{NetworkKind, WasmWallet};

/// Standard StakeShuffle epoch length in milliseconds (3 minutes on mainnet, matching `dcrd`).
pub const DEFAULT_EPOCH_MS: u64 = 180_000;
/// Stage timeout per DiceMix round in milliseconds (15 seconds).
pub const DEFAULT_STAGE_TIMEOUT_MS: u64 = 15_000;

/// Live StakeShuffle stage shown in the Privacy view's 6-stage pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MixStage {
    /// Idle (mixing stopped).
    #[default]
    Idle,
    /// Queued and broadcasting `MsgMixPairReq` awaiting epoch peers.
    Queue,
    /// Stage 1: Exchanging post-quantum `sntrup4591761` + ECDH keys (`MsgMixKeyExchange`).
    KeyExchange,
    /// Stage 2: Exchanging encapsulated PQ ciphertexts (`MsgMixCiphertexts`).
    Ciphertexts,
    /// Stage 3: Anonymous slot reservation power-sums (`MsgMixSlotReserve`).
    SlotReserve,
    /// Stage 4: DC-net anonymous output broadcast & root solving (`MsgMixDCNet`).
    DcNet,
    /// Stage 5: Constant-time verification & CoinJoin input signing (`MsgMixConfirm`).
    Confirm,
    /// Stage 6: Blame recovery (`MsgMixSecrets`) excluding unresponsive/disruptive peers.
    BlameRecovery,
}

/// Telemetry snapshot for the StakeShuffle Privacy UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MixStatusSnapshot {
    /// Whether continuous mixing is enabled.
    pub enabled: bool,
    /// Active stage in the 6-stage DiceMix pipeline.
    pub stage: MixStage,
    /// Current session peer count (including self).
    pub peer_count: usize,
    /// Minimum peers required to form a mix session (`MIN_PEERS`).
    pub min_peers: usize,
    /// Active mix denomination in atoms (`0` when idle).
    pub denomination_atoms: i64,
    /// Completed CoinJoin rounds in this session.
    pub rounds_completed: u32,
    /// Next epoch countdown in milliseconds (`0` when mid-session or idle).
    pub next_epoch_ms: u64,
    /// Human-readable status note.
    pub status_note: String,
    /// Last completed CoinJoin txid hex, if any.
    pub last_mix_txid: Option<String>,
}

/// Outbound P2P frames & completed CoinJoin transactions emitted by [`WasmMixDriver::tick`].
#[derive(Debug, Default)]
pub struct MixTickOutput {
    /// Binary Decred P2P wire frames to transmit immediately over `/ws/p2p`.
    pub outbound_wire_frames: Vec<Vec<u8>>,
    /// Completed & fully signed CoinJoin transaction.
    pub completed_tx: Option<(String, MsgTx)>,
}

/// Contributed UTXO input with its signing key for an active mixing session.
#[derive(Clone)]
pub struct MixInputSpec {
    /// Outpoint being mixed.
    pub outpoint: OutPoint,
    /// UTXO value in atoms.
    pub value: i64,
    /// Block height of the funding tx.
    pub block_height: u32,
    /// Block index of the funding tx.
    pub block_index: u32,
    /// Previous P2PKH pkScript.
    pub pk_script: Vec<u8>,
    /// Compressed secp256k1 public key (33 bytes).
    pub pub_key: [u8; 33],
    /// Private key scalar bytes (wiped on drop).
    pub priv_key: Zeroizing<[u8; 32]>,
}

struct ActiveSession {
    sid: [u8; 32],
    epoch_secs: u64,
    run: u32,
    stage: MixStage,
    stage_deadline_ms: u64,
    prs: Vec<MsgMixPairReq>,
    my_pos: usize,
    id_priv: Zeroizing<[u8; 32]>,
    id_pub: [u8; 33],
    inputs: Vec<MixInputSpec>,
    my_mixed_hashes: Vec<[u8; MSIZE]>,
    mix_amount: i64,
    seed: Zeroizing<[u8; 32]>,
    kx: Option<Kx>,
    kes: BTreeMap<usize, MsgMixKeyExchange>,
    cts: BTreeMap<usize, MsgMixCiphertexts>,
    srs: BTreeMap<usize, MsgMixSlotReserve>,
    dcs: BTreeMap<usize, MsgMixDCNet>,
    cms: BTreeMap<usize, MsgMixConfirm>,
    secrets: BTreeMap<usize, MsgMixSecrets>,
    sr_keys: Vec<Vec<Vec<u8>>>,
    dc_keys: Vec<Vec<Vec<[u8; 20]>>>,
    sr_secrets: Vec<FieldInt>,
    my_slots: Vec<u32>,
    coinjoin: Option<CoinJoin>,
    blamed: BlamedIdentities,
}

type QueuedPairRequest = (
    MsgMixPairReq,
    Zeroizing<[u8; 32]>,
    Vec<MixInputSpec>,
    Vec<[u8; MSIZE]>,
);

/// Single-threaded event-driven StakeShuffle mixing driver.
pub struct WasmMixDriver {
    network: NetworkKind,
    params: Params,
    enabled: bool,
    epoch_ms: u64,
    stage_timeout_ms: u64,
    rounds_completed: u32,
    last_mix_txid: Option<String>,
    status_note: String,
    queued_pr: Option<QueuedPairRequest>,
    observed_prs: BTreeMap<[u8; 33], MsgMixPairReq>,
    session: Option<ActiveSession>,
    seen_inv: BTreeSet<Hash>,
    last_epoch_secs: u64,
}

impl WasmMixDriver {
    /// Creates a new idle StakeShuffle driver for `network`.
    #[must_use]
    pub fn new(network: NetworkKind) -> Self {
        Self {
            network,
            params: network.params(),
            enabled: false,
            epoch_ms: DEFAULT_EPOCH_MS,
            stage_timeout_ms: DEFAULT_STAGE_TIMEOUT_MS,
            rounds_completed: 0,
            last_mix_txid: None,
            status_note: "Idle — enable StakeShuffle to queue unmixed outputs for CoinJoin mixing"
                .to_string(),
            queued_pr: None,
            observed_prs: BTreeMap::new(),
            session: None,
            seen_inv: BTreeSet::new(),
            last_epoch_secs: 0,
        }
    }

    /// Configures custom epoch / stage timings (used in deterministic multi-peer tests).
    pub fn set_timings(&mut self, epoch_ms: u64, stage_timeout_ms: u64) {
        self.epoch_ms = epoch_ms.max(1_000);
        self.stage_timeout_ms = stage_timeout_ms.max(1_000);
    }

    /// Enables or disables continuous StakeShuffle mixing.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.queued_pr = None;
            self.session = None;
            self.observed_prs.clear();
            self.status_note = "Mixing paused".to_string();
        } else {
            self.status_note = "Scanning wallet for eligible unmixed outputs...".to_string();
        }
    }

    /// Returns whether StakeShuffle mixing is currently enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns a UI-friendly status snapshot at `now_ms`.
    #[must_use]
    pub fn status(&self, now_ms: u64) -> MixStatusSnapshot {
        let (stage, peer_count, denom) = if let Some(ref s) = self.session {
            (s.stage, s.prs.len(), s.mix_amount)
        } else if let Some((ref pr, _, _, _)) = self.queued_pr {
            let compatible = self
                .observed_prs
                .values()
                .filter(|p| p.mix_amount == pr.mix_amount && p.script_class == pr.script_class)
                .count();
            (MixStage::Queue, compatible + 1, pr.mix_amount)
        } else if self.enabled {
            (MixStage::Queue, 0, 0)
        } else {
            (MixStage::Idle, 0, 0)
        };

        let next_epoch_ms = if self.enabled && self.session.is_none() && self.epoch_ms > 0 {
            self.epoch_ms - (now_ms % self.epoch_ms)
        } else {
            0
        };

        MixStatusSnapshot {
            enabled: self.enabled,
            stage,
            peer_count,
            min_peers: MIN_PEERS as usize,
            denomination_atoms: denom,
            rounds_completed: self.rounds_completed,
            next_epoch_ms,
            status_note: self.status_note.clone(),
            last_mix_txid: self.last_mix_txid.clone(),
        }
    }

    /// Queues an explicit [`MixInputSpec`] and destination `hash160`, returning the encoded
    /// `MsgMixPairReq` wire frame.
    ///
    /// # Errors
    /// Returns an error if cryptographic signing or wire encoding fails.
    pub fn queue_manual_mix(
        &mut self,
        input: MixInputSpec,
        mix_amount: i64,
        mixed_hash160: [u8; MSIZE],
        change_out: Option<TxOut>,
        tip_height: u32,
        pver: u32,
    ) -> Result<Vec<u8>, String> {
        let mut id_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *id_bytes).map_err(|err| format!("CSPRNG failed: {err}"))?;
        let id_sk = PrivateKey::from_bytes(&id_bytes)
            .ok_or_else(|| "invalid ephemeral secp256k1 identity".to_string())?;
        let id_pub = id_sk.public_key().serialize_compressed();

        let expiry = max_expiry(tip_height, &self.params);
        let input_sk = PrivateKey::from_bytes(&input.priv_key)
            .ok_or_else(|| "invalid UTXO private key".to_string())?;
        let kp = Secp256k1KeyPair {
            pub_key: input.pub_key.to_vec(),
            priv_key: input_sk,
        };
        let utxo_proof = kp
            .sign_utxo_proof(expiry)
            .map_err(|err| format!("UTXO ownership proof signing failed: {err}"))?;

        let pairing_flags = if self.network == NetworkKind::Mainnet {
            PAIRING_VERSION
        } else {
            PAIRING_VERSION_TESTNET
        };

        let mut pr = MsgMixPairReq {
            signature: [0u8; 64],
            identity: id_pub,
            expiry,
            mix_amount,
            script_class: SCRIPT_CLASS_P2PKH_V0.to_string(),
            tx_version: 1,
            lock_time: 0,
            message_count: 1,
            input_value: input.value,
            utxos: vec![MixPairReqUTXO {
                out_point: input.outpoint,
                script: Vec::new(),
                pub_key: input.pub_key.to_vec(),
                signature: utxo_proof,
                opcode: 0,
            }],
            change: change_out,
            flags: 0,
            pairing_flags,
        };
        sign_message(&mut pr, &id_sk).map_err(|err| format!("failed signing MixPairReq: {err}"))?;

        let wire = encode_wire(
            &WireMessage::MixPairReq(pr.clone()),
            pver,
            self.network.currency_net(),
        )?;
        self.enabled = true;
        self.queued_pr = Some((pr, id_bytes, vec![input], vec![mixed_hash160]));
        self.status_note = format!(
            "Queued {} DCR denomination — awaiting {MIN_PEERS}+ peers at next epoch",
            format_atoms_short(mix_amount)
        );
        Ok(wire)
    }

    /// Ingests an inbound binary P2P wire frame from `/ws/p2p` and returns any immediate
    /// reply frames.
    ///
    /// # Errors
    /// Returns an error if the wire frame is malformed.
    pub fn on_wire_frame(&mut self, wire_frame: &[u8], pver: u32) -> Result<Vec<Vec<u8>>, String> {
        if !self.enabled {
            return Ok(Vec::new());
        }
        let net = self.network.currency_net();
        let (msg, _) = read_message(wire_frame, pver.min(PROTOCOL_VERSION), net)
            .map_err(|err| format!("invalid mix wire frame: {err}"))?;
        self.on_wire_message(msg, pver)
    }

    /// Processes a decoded Decred wire [`WireMessage`] for StakeShuffle.
    ///
    /// # Errors
    /// Returns an error if encoding an outbound reply fails.
    pub fn on_wire_message(&mut self, msg: WireMessage, pver: u32) -> Result<Vec<Vec<u8>>, String> {
        if !self.enabled {
            return Ok(Vec::new());
        }
        let mut replies = Vec::new();
        match msg {
            WireMessage::Inv(inv) => {
                let mut want = Vec::new();
                for iv in inv.inv_list {
                    if iv.inv_type == InvType::MIX && self.seen_inv.insert(iv.hash) {
                        want.push(iv);
                    }
                }
                if !want.is_empty() {
                    if self.seen_inv.len() > 8_192 {
                        self.seen_inv.clear();
                    }
                    replies.push(encode_wire(
                        &WireMessage::GetData(MsgGetData { inv_list: want }),
                        pver,
                        self.network.currency_net(),
                    )?);
                }
            }
            WireMessage::MixPairReq(pr) => {
                if verify_signed_message(&pr) {
                    let is_mine = self
                        .queued_pr
                        .as_ref()
                        .is_some_and(|(mine, _, _, _)| mine.identity == pr.identity);
                    if !is_mine {
                        self.observed_prs.insert(pr.identity, pr);
                    }
                }
            }
            WireMessage::MixKeyExchange(ke) => {
                if let Some(ref mut s) = self.session
                    && ke.session_id == s.sid
                    && ke.run == s.run
                    && verify_signed_message(&*ke)
                    && let Some(pos) = s.prs.iter().position(|p| p.identity == ke.identity)
                {
                    s.kes.insert(pos, *ke);
                }
            }
            WireMessage::MixCiphertexts(ct) => {
                if let Some(ref mut s) = self.session
                    && ct.session_id == s.sid
                    && ct.run == s.run
                    && verify_signed_message(&ct)
                    && let Some(pos) = s.prs.iter().position(|p| p.identity == ct.identity)
                {
                    s.cts.insert(pos, ct);
                }
            }
            WireMessage::MixSlotReserve(sr) => {
                if let Some(ref mut s) = self.session
                    && sr.session_id == s.sid
                    && sr.run == s.run
                    && verify_signed_message(&sr)
                    && let Some(pos) = s.prs.iter().position(|p| p.identity == sr.identity)
                {
                    s.srs.insert(pos, sr);
                }
            }
            WireMessage::MixDCNet(dc) => {
                if let Some(ref mut s) = self.session
                    && dc.session_id == s.sid
                    && dc.run == s.run
                    && verify_signed_message(&dc)
                    && let Some(pos) = s.prs.iter().position(|p| p.identity == dc.identity)
                {
                    s.dcs.insert(pos, dc);
                }
            }
            WireMessage::MixConfirm(cm) => {
                if let Some(ref mut s) = self.session
                    && cm.session_id == s.sid
                    && cm.run == s.run
                    && verify_signed_message(&cm)
                    && let Some(pos) = s.prs.iter().position(|p| p.identity == cm.identity)
                {
                    s.cms.insert(pos, cm);
                }
            }
            WireMessage::MixSecrets(rs) => {
                if let Some(ref mut s) = self.session
                    && rs.session_id == s.sid
                    && rs.run == s.run
                    && verify_signed_message(&rs)
                    && let Some(pos) = s.prs.iter().position(|p| p.identity == rs.identity)
                {
                    s.secrets.insert(pos, rs);
                }
            }
            _ => {}
        }
        Ok(replies)
    }

    /// Advances the StakeShuffle state machine using explicit wall-clock milliseconds `now_ms`.
    ///
    /// # Errors
    /// Returns an error on fatal cryptographic or encoding errors.
    pub fn tick(
        &mut self,
        wallet: Option<&WasmWallet>,
        now_ms: u64,
        pver: u32,
    ) -> Result<MixTickOutput, String> {
        let mut out = MixTickOutput::default();
        if !self.enabled {
            return Ok(out);
        }

        if self.session.is_none()
            && self.queued_pr.is_none()
            && let Some(w) = wallet
        {
            if w.is_locked() {
                self.status_note = "Unlock wallet to sign and mix unmixed outputs".to_string();
                return Ok(out);
            }
            if let Some(frame) = self.try_auto_queue_from_wallet(w, pver)? {
                out.outbound_wire_frames.push(frame);
            } else {
                self.status_note =
                    "All confirmed spendable funds are already mixed (or below minimum 0.00262144 DCR mix denomination)"
                        .to_string();
                return Ok(out);
            }
        }

        if self.session.is_none()
            && let Some((ref my_pr, _, _, _)) = self.queued_pr
        {
            let epoch_secs = (now_ms / self.epoch_ms) * (self.epoch_ms / 1000).max(1);
            let mut compatible: Vec<MsgMixPairReq> = self
                .observed_prs
                .values()
                .filter(|p| {
                    p.mix_amount == my_pr.mix_amount
                        && p.script_class == my_pr.script_class
                        && p.tx_version == my_pr.tx_version
                        && p.lock_time == my_pr.lock_time
                })
                .cloned()
                .collect();
            let total_peers = compatible.len() + 1;
            if total_peers < MIN_PEERS as usize {
                self.status_note = format!(
                    "Queued {} DCR — {total_peers}/{MIN_PEERS} peers in epoch pool",
                    format_atoms_short(my_pr.mix_amount)
                );
                return Ok(out);
            }
            if epoch_secs > self.last_epoch_secs {
                self.last_epoch_secs = epoch_secs;
                let (my_pr, id_priv, inputs, mixed_hashes) = self.queued_pr.take().unwrap();
                compatible.push(my_pr.clone());
                let sid = sort_prs_for_session(&mut compatible, epoch_secs);
                let my_pos = compatible
                    .iter()
                    .position(|p| p.identity == my_pr.identity)
                    .ok_or_else(|| "own identity missing after session sort".to_string())?;
                let mut sess = ActiveSession {
                    sid,
                    epoch_secs,
                    run: 0,
                    stage: MixStage::KeyExchange,
                    stage_deadline_ms: now_ms.saturating_add(self.stage_timeout_ms),
                    prs: compatible,
                    my_pos,
                    id_priv,
                    id_pub: my_pr.identity,
                    inputs,
                    my_mixed_hashes: mixed_hashes,
                    mix_amount: my_pr.mix_amount,
                    seed: Zeroizing::new([0u8; 32]),
                    kx: None,
                    kes: BTreeMap::new(),
                    cts: BTreeMap::new(),
                    srs: BTreeMap::new(),
                    dcs: BTreeMap::new(),
                    cms: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    sr_keys: Vec::new(),
                    dc_keys: Vec::new(),
                    sr_secrets: Vec::new(),
                    my_slots: Vec::new(),
                    coinjoin: None,
                    blamed: BlamedIdentities(Vec::new()),
                };
                let ke_frame = self.start_run_ke(&mut sess, pver)?;
                out.outbound_wire_frames.push(ke_frame);
                self.status_note = format!(
                    "Stage 1/5 Key Exchange (sntrup4591761 + ECDH) with {} peers",
                    sess.prs.len()
                );
                self.session = Some(sess);
                return Ok(out);
            }
        }

        let Some(mut sess) = self.session.take() else {
            return Ok(out);
        };
        let n_peers = sess.prs.len();
        let timed_out = now_ms >= sess.stage_deadline_ms;

        match sess.stage {
            MixStage::KeyExchange => {
                if sess.kes.len() == n_peers {
                    let ct_frame = self.advance_to_ct(&mut sess, now_ms, pver)?;
                    out.outbound_wire_frames.push(ct_frame);
                    self.status_note =
                        format!("Stage 2/5 Post-Quantum Ciphertexts ({n_peers} peers)");
                } else if timed_out {
                    self.enter_blame_or_abort(&mut sess, now_ms, pver, &mut out)?;
                }
            }
            MixStage::Ciphertexts => {
                if sess.cts.len() == n_peers {
                    let sr_frame = self.advance_to_sr(&mut sess, now_ms, pver)?;
                    out.outbound_wire_frames.push(sr_frame);
                    self.status_note =
                        format!("Stage 3/5 Anonymous Slot Reserve ({n_peers} peers)");
                } else if timed_out {
                    self.enter_blame_or_abort(&mut sess, now_ms, pver, &mut out)?;
                }
            }
            MixStage::SlotReserve => {
                if sess.srs.len() == n_peers {
                    match self.advance_to_dc(&mut sess, now_ms, pver) {
                        Ok(dc_frame) => {
                            out.outbound_wire_frames.push(dc_frame);
                            self.status_note =
                                format!("Stage 4/5 DC-Net Anonymous Broadcast ({n_peers} peers)");
                        }
                        Err(err) => {
                            self.status_note =
                                format!("Slot solve disruption ({err}) — blame recovery");
                            self.enter_blame_or_abort(&mut sess, now_ms, pver, &mut out)?;
                        }
                    }
                } else if timed_out {
                    self.enter_blame_or_abort(&mut sess, now_ms, pver, &mut out)?;
                }
            }
            MixStage::DcNet => {
                if sess.dcs.len() == n_peers {
                    match self.advance_to_confirm(&mut sess, now_ms, pver) {
                        Ok(cm_frame) => {
                            out.outbound_wire_frames.push(cm_frame);
                            self.status_note =
                                format!("Stage 5/5 Signing CoinJoin ({n_peers} peers)");
                        }
                        Err(err) => {
                            self.status_note = format!("DC-net mismatch ({err}) — blame recovery");
                            self.enter_blame_or_abort(&mut sess, now_ms, pver, &mut out)?;
                        }
                    }
                } else if timed_out {
                    self.enter_blame_or_abort(&mut sess, now_ms, pver, &mut out)?;
                }
            }
            MixStage::Confirm => {
                if sess.cms.len() == n_peers {
                    match self.finalize_coinjoin(&mut sess, wallet, now_ms, pver) {
                        Ok((txid, tx, tx_frame)) => {
                            out.outbound_wire_frames.push(tx_frame);
                            out.completed_tx = Some((txid.clone(), tx));
                            self.rounds_completed = self.rounds_completed.saturating_add(1);
                            self.last_mix_txid = Some(txid.clone());
                            self.observed_prs.clear();
                            self.status_note = format!(
                                "Completed CoinJoin round #{} ({}…)",
                                self.rounds_completed,
                                &txid[..12.min(txid.len())]
                            );
                            return Ok(out);
                        }
                        Err(err) => {
                            self.status_note = format!("Confirm failed ({err}) — blame recovery");
                            self.enter_blame_or_abort(&mut sess, now_ms, pver, &mut out)?;
                        }
                    }
                } else if timed_out {
                    self.enter_blame_or_abort(&mut sess, now_ms, pver, &mut out)?;
                }
            }
            MixStage::BlameRecovery => {
                if sess.secrets.len() == n_peers || timed_out {
                    let remaining: Vec<MsgMixPairReq> = sess
                        .prs
                        .iter()
                        .enumerate()
                        .filter(|(i, p)| {
                            *i == sess.my_pos
                                || (sess.secrets.contains_key(i)
                                    && !sess.blamed.0.contains(&p.identity))
                        })
                        .map(|(_, p)| p.clone())
                        .collect();
                    if remaining.len() >= MIN_PEERS as usize && sess.run < 4 {
                        sess.prs = remaining;
                        sess.my_pos = sess
                            .prs
                            .iter()
                            .position(|p| p.identity == sess.id_pub)
                            .unwrap_or(0);
                        sess.run += 1;
                        sess.kes.clear();
                        sess.cts.clear();
                        sess.srs.clear();
                        sess.dcs.clear();
                        sess.cms.clear();
                        sess.secrets.clear();
                        sess.stage = MixStage::KeyExchange;
                        sess.stage_deadline_ms = now_ms.saturating_add(self.stage_timeout_ms);
                        let ke_frame = self.start_run_ke(&mut sess, pver)?;
                        out.outbound_wire_frames.push(ke_frame);
                        self.status_note = format!(
                            "Blame rerun #{} with {} remaining honest peers",
                            sess.run,
                            sess.prs.len()
                        );
                    } else {
                        self.status_note =
                            "Session ended after peer timeout — re-queuing for next epoch"
                                .to_string();
                        self.observed_prs.clear();
                        return Ok(out);
                    }
                }
            }
            MixStage::Idle | MixStage::Queue => {}
        }

        self.session = Some(sess);
        Ok(out)
    }

    fn try_auto_queue_from_wallet(
        &mut self,
        wallet: &WasmWallet,
        pver: u32,
    ) -> Result<Option<Vec<u8>>, String> {
        let source_acct = wallet.lookup_account("unmixed").unwrap_or(0);
        let mixed_acct = wallet.lookup_account("mixed").unwrap_or(0);
        let (tip_height, utxos) = {
            let mut r = wallet
                .store()
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            let (_, tip_h_i32) = wallet
                .txstore()
                .main_chain_tip(&mut r)
                .map_err(|err| format!("tip failed: {err}"))?;
            let list = wallet.spendable_account_utxos(&mut r, source_acct, tip_h_i32)?;
            (tip_h_i32.max(0) as u32, list)
        };

        const MIN_MIX_DENOM: i64 = 1 << 18;
        let Some(chosen) = utxos
            .into_iter()
            .find(|u| u.amount.0 >= MIN_MIX_DENOM + 5_000)
        else {
            return Ok(None);
        };

        let avail = (chosen.amount.0 - 5_000) as u64;
        let exp = 63 - avail.leading_zeros();
        let mix_amount = (1i64 << exp).min(dcroxide_mixing::MAX_MIX_AMOUNT);
        let change_val = chosen.amount.0 - mix_amount - 5_000;

        let priv_key = wallet.private_key_for_script(&chosen.pk_script)?;
        let sk = PrivateKey::from_bytes(&priv_key)
            .ok_or_else(|| "invalid UTXO private key".to_string())?;
        let pub_key = sk.public_key().serialize_compressed();

        let mixed_addr = wallet.next_branch_address(mixed_acct, EXTERNAL_BRANCH)?;
        let mixed_h160 = *mixed_addr
            .hash160()
            .ok_or_else(|| "mixed address missing hash160".to_string())?;

        let change_out = if change_val > 6_030 {
            let ch_addr = wallet.next_branch_address(source_acct, EXTERNAL_BRANCH)?;
            let (ver, script) = ch_addr.payment_script();
            Some(TxOut {
                value: change_val,
                version: ver,
                pk_script: script,
            })
        } else {
            None
        };

        let spec = MixInputSpec {
            outpoint: chosen.outpoint,
            value: chosen.amount.0,
            block_height: chosen.block_height as u32,
            block_index: chosen.block_index,
            pk_script: chosen.pk_script,
            pub_key,
            priv_key,
        };
        let frame =
            self.queue_manual_mix(spec, mix_amount, mixed_h160, change_out, tip_height, pver)?;
        Ok(Some(frame))
    }

    fn start_run_ke(&self, sess: &mut ActiveSession, pver: u32) -> Result<Vec<u8>, String> {
        getrandom::fill(&mut *sess.seed).map_err(|err| format!("CSPRNG failed: {err}"))?;
        let mut prng = ChaCha20Prng::new(&*sess.seed, sess.run);
        let kx = Kx::from_prng(&mut prng).map_err(|err| format!("Kx keygen failed: {err}"))?;

        let seen_prs: Vec<Hash> = sess.prs.iter().filter_map(|p| p.mix_hash().ok()).collect();
        let commitment = secrets_commitment(
            sess.id_pub,
            sess.sid,
            sess.run,
            *sess.seed,
            Vec::new(),
            Vec::new(),
        )
        .0;

        let mut ke = MsgMixKeyExchange {
            signature: [0u8; 64],
            identity: sess.id_pub,
            session_id: sess.sid,
            epoch: sess.epoch_secs,
            run: sess.run,
            pos: sess.my_pos as u32,
            ecdh: kx.ecdh_public_key.serialize_compressed(),
            pqpk: *kx.pq_public_key,
            commitment,
            seen_prs,
        };
        let id_sk =
            PrivateKey::from_bytes(&sess.id_priv).ok_or_else(|| "invalid id key".to_string())?;
        sign_message(&mut ke, &id_sk).map_err(|err| format!("sign KE failed: {err}"))?;

        sess.kx = Some(kx);
        sess.kes.insert(sess.my_pos, ke.clone());
        encode_wire(
            &WireMessage::MixKeyExchange(Box::new(ke)),
            pver,
            self.network.currency_net(),
        )
    }

    fn advance_to_ct(
        &self,
        sess: &mut ActiveSession,
        now_ms: u64,
        pver: u32,
    ) -> Result<Vec<u8>, String> {
        let pqpks: Vec<PqPublicKey> = (0..sess.prs.len()).map(|i| sess.kes[&i].pqpk).collect();
        let pk_refs: Vec<&PqPublicKey> = pqpks.iter().collect();

        let mut prng = ChaCha20Prng::new(&*sess.seed, sess.run.wrapping_add(100));
        let kx = sess
            .kx
            .as_mut()
            .ok_or_else(|| "missing Kx state".to_string())?;
        let cts: Vec<PqCiphertext> = kx
            .encapsulate_prng(&mut prng, &pk_refs)
            .map_err(|err| format!("PQ encapsulate failed: {err}"))?;

        let seen_key_exchanges: Vec<Hash> = (0..sess.prs.len())
            .filter_map(|i| sess.kes[&i].mix_hash().ok())
            .collect();
        let mut ct_msg = MsgMixCiphertexts {
            signature: [0u8; 64],
            identity: sess.id_pub,
            session_id: sess.sid,
            run: sess.run,
            ciphertexts: cts,
            seen_key_exchanges,
        };
        let id_sk =
            PrivateKey::from_bytes(&sess.id_priv).ok_or_else(|| "invalid id key".to_string())?;
        sign_message(&mut ct_msg, &id_sk).map_err(|err| format!("sign CT failed: {err}"))?;

        sess.cts.insert(sess.my_pos, ct_msg.clone());
        sess.stage = MixStage::Ciphertexts;
        sess.stage_deadline_ms = now_ms.saturating_add(self.stage_timeout_ms);
        encode_wire(
            &WireMessage::MixCiphertexts(ct_msg),
            pver,
            self.network.currency_net(),
        )
    }

    fn advance_to_sr(
        &self,
        sess: &mut ActiveSession,
        now_ms: u64,
        pver: u32,
    ) -> Result<Vec<u8>, String> {
        let n = sess.prs.len();
        let mcounts: Vec<u32> = sess.prs.iter().map(|p| p.message_count).collect();

        let mut ecdh_pks = Vec::with_capacity(n);
        for i in 0..n {
            let pk = PublicKey::parse(&sess.kes[&i].ecdh)
                .map_err(|_| format!("peer {i} provided invalid ECDH public key"))?;
            ecdh_pks.push(pk);
        }
        let mut my_cts = Vec::with_capacity(n);
        for i in 0..n {
            let ct_arr = *sess.cts[&i]
                .ciphertexts
                .get(sess.my_pos)
                .ok_or_else(|| format!("peer {i} missing ciphertext for our position"))?;
            my_cts.push(ct_arr);
        }

        let revealed = RevealedKeys {
            my_index: sess.my_pos as u32,
            ecdh_public_keys: ecdh_pks,
            ciphertexts: my_cts,
        };
        let kx = sess.kx.as_ref().ok_or_else(|| "missing Kx".to_string())?;
        let shared = kx
            .shared_secrets(&revealed, &sess.sid, &mcounts)
            .map_err(|err| format!("shared_secrets failed: {err}"))?;
        sess.sr_keys = shared.sr_secrets.clone();
        sess.dc_keys = shared.dc_secrets.clone();

        let mut prng = ChaCha20Prng::new(&*sess.seed, sess.run.wrapping_add(200));
        let mut my_sr_secrets = Vec::with_capacity(sess.my_mixed_hashes.len());
        let mut dcmix = Vec::with_capacity(sess.my_mixed_hashes.len());
        for sr_k in &sess.sr_keys {
            let mut raw = [0u8; 16];
            prng.read(&mut raw);
            let m_val = FieldInt::from_be_bytes(&raw);
            let pads = sr_mix_pads(sr_k, sess.my_pos as u32);
            let vec_m = sr_mix(&m_val, &pads);
            my_sr_secrets.push(m_val);
            dcmix.push(vec_m);
        }
        sess.sr_secrets = my_sr_secrets;

        let seen_ciphertexts: Vec<Hash> = (0..n)
            .filter_map(|i| sess.cts[&i].mix_hash().ok())
            .collect();
        let mut sr_msg = MsgMixSlotReserve {
            signature: [0u8; 64],
            identity: sess.id_pub,
            session_id: sess.sid,
            run: sess.run,
            dc_mix: int_vectors_to_bytes(&dcmix),
            seen_ciphertexts,
        };
        let id_sk =
            PrivateKey::from_bytes(&sess.id_priv).ok_or_else(|| "invalid id key".to_string())?;
        sign_message(&mut sr_msg, &id_sk).map_err(|err| format!("sign SR failed: {err}"))?;

        sess.srs.insert(sess.my_pos, sr_msg.clone());
        sess.stage = MixStage::SlotReserve;
        sess.stage_deadline_ms = now_ms.saturating_add(self.stage_timeout_ms);
        encode_wire(
            &WireMessage::MixSlotReserve(sr_msg),
            pver,
            self.network.currency_net(),
        )
    }

    fn advance_to_dc(
        &self,
        sess: &mut ActiveSession,
        now_ms: u64,
        pver: u32,
    ) -> Result<Vec<u8>, String> {
        let n = sess.prs.len();
        let mut all_sr_vecs = Vec::new();
        for i in 0..n {
            let parsed = int_vectors_from_bytes(&sess.srs[&i].dc_mix);
            all_sr_vecs.extend(parsed);
        }
        let sums = add_vectors(&all_sr_vecs);
        let coeffs = coefficients(&sums);
        let coeffs_u128: Vec<u128> = coeffs
            .iter()
            .map(|c| {
                let bytes = c.to_be_bytes();
                let mut arr = [0u8; 16];
                let start = 16usize.saturating_sub(bytes.len());
                arr[start..].copy_from_slice(&bytes[bytes.len().saturating_sub(16)..]);
                u128::from_be_bytes(arr)
            })
            .collect();
        let solved_roots = purse_mixsolver::roots(&coeffs_u128)
            .map_err(|err| format!("mixsolver polynomial root solving failed: {err}"))?;

        let root_bytes: Vec<Vec<u8>> = solved_roots
            .iter()
            .map(|r| FieldInt::from_be_bytes(&r.to_be_bytes()).to_be_bytes())
            .collect();

        let mut my_slots = Vec::with_capacity(sess.sr_secrets.len());
        for secret in &sess.sr_secrets {
            let idx = const_time_slot_search(&secret.to_be_bytes(), &root_bytes);
            if idx < 0 {
                return Err("own slot reservation root missing from solved slots".to_string());
            }
            my_slots.push(idx as u32);
        }
        sess.my_slots = my_slots;

        let mut dc_net_vecs = Vec::with_capacity(sess.my_mixed_hashes.len());
        for ((dc_k, hash160), &slot) in sess
            .dc_keys
            .iter()
            .zip(sess.my_mixed_hashes.iter())
            .zip(sess.my_slots.iter())
        {
            let pads = dc_mix_pads(dc_k, sess.my_pos as u32);
            let v = dc_mix(&pads, hash160, slot);
            dc_net_vecs.push(v);
        }

        let seen_slot_reserves: Vec<Hash> = (0..n)
            .filter_map(|i| sess.srs[&i].mix_hash().ok())
            .collect();
        let mut dc_msg = MsgMixDCNet {
            signature: [0u8; 64],
            identity: sess.id_pub,
            session_id: sess.sid,
            run: sess.run,
            dc_net: dc_net_vecs,
            seen_slot_reserves,
        };
        let id_sk =
            PrivateKey::from_bytes(&sess.id_priv).ok_or_else(|| "invalid id key".to_string())?;
        sign_message(&mut dc_msg, &id_sk).map_err(|err| format!("sign DC failed: {err}"))?;

        sess.dcs.insert(sess.my_pos, dc_msg.clone());
        sess.stage = MixStage::DcNet;
        sess.stage_deadline_ms = now_ms.saturating_add(self.stage_timeout_ms);
        encode_wire(
            &WireMessage::MixDCNet(dc_msg),
            pver,
            self.network.currency_net(),
        )
    }

    fn advance_to_confirm(
        &self,
        sess: &mut ActiveSession,
        now_ms: u64,
        pver: u32,
    ) -> Result<Vec<u8>, String> {
        let n = sess.prs.len();
        let mut all_dc_vecs = Vec::new();
        for i in 0..n {
            all_dc_vecs.extend(sess.dcs[&i].dc_net.iter().cloned());
        }
        let mixed_outputs = xor_vectors(&all_dc_vecs);

        let my_hashes_clone = sess.my_mixed_hashes.clone();
        let mut cj = CoinJoin::new(
            Box::new(move |_| Ok(my_hashes_clone.clone())),
            sess.prs[sess.my_pos].change.clone(),
            sess.mix_amount,
            sess.prs[sess.my_pos].expiry,
            sess.my_mixed_hashes.len() as u32,
        );
        // Populate contributed prev_scripts so `CoinJoin::confirm` invokes our signer on our inputs.
        for inp in &sess.inputs {
            let sk = PrivateKey::from_bytes(&inp.priv_key)
                .ok_or_else(|| "invalid UTXO private key".to_string())?;
            let _ = cj.add_input(inp.outpoint, inp.value, &inp.pk_script, &sk);
        }

        cj.reset_unmixed(&sess.prs);
        for h in &mixed_outputs {
            cj.add_mixed_message(h);
        }
        cj.sort();

        let expected_scripts: Vec<Vec<u8>> =
            sess.my_mixed_hashes.iter().map(p2pkh_script).collect();
        constant_time_output_search(cj.tx(), sess.mix_amount, 0, &expected_scripts)
            .map_err(|err| format!("own mixed output missing from CoinJoin: {err}"))?;

        let signer = LocalMixSigner {
            inputs: &sess.inputs,
        };
        cj.confirm(&signer)
            .map_err(|err| format!("CoinJoin input signing failed: {err}"))?;

        let seen_dc_nets: Vec<Hash> = (0..n)
            .filter_map(|i| sess.dcs[&i].mix_hash().ok())
            .collect();
        let mut cm_msg = MsgMixConfirm {
            signature: [0u8; 64],
            identity: sess.id_pub,
            session_id: sess.sid,
            run: sess.run,
            mix: cj.tx().clone(),
            seen_dc_nets,
        };
        let id_sk =
            PrivateKey::from_bytes(&sess.id_priv).ok_or_else(|| "invalid id key".to_string())?;
        sign_message(&mut cm_msg, &id_sk).map_err(|err| format!("sign CM failed: {err}"))?;

        sess.coinjoin = Some(cj);
        sess.cms.insert(sess.my_pos, cm_msg.clone());
        sess.stage = MixStage::Confirm;
        sess.stage_deadline_ms = now_ms.saturating_add(self.stage_timeout_ms);
        encode_wire(
            &WireMessage::MixConfirm(cm_msg),
            pver,
            self.network.currency_net(),
        )
    }

    fn finalize_coinjoin(
        &self,
        sess: &mut ActiveSession,
        wallet: Option<&WasmWallet>,
        now_ms: u64,
        pver: u32,
    ) -> Result<(String, MsgTx, Vec<u8>), String> {
        let cj = sess
            .coinjoin
            .as_mut()
            .ok_or_else(|| "missing CoinJoin builder".to_string())?;
        for i in 0..sess.prs.len() {
            if i == sess.my_pos {
                continue;
            }
            cj.merge_signatures(&sess.cms[&i])
                .map_err(|err| format!("failed merging peer {i} signature: {err}"))?;
        }
        let final_tx = cj.tx().clone();
        validate_merged_coinjoin(&final_tx, &sess.prs)
            .map_err(|err| format!("merged CoinJoin validation failed: {err}"))?;

        let txid = final_tx.tx_hash().to_string();
        if let Some(w) = wallet {
            let rec = TxRecord::from_msg_tx(final_tx.clone(), (now_ms / 1000) as i64)
                .map_err(|err| format!("failed building CoinJoin TxRecord: {err}"))?;
            let _ = w.record_unmined_tx(&rec);
        }
        let tx_frame = encode_wire(
            &WireMessage::Tx(final_tx.clone()),
            pver,
            self.network.currency_net(),
        )?;
        Ok((txid, final_tx, tx_frame))
    }

    fn enter_blame_or_abort(
        &mut self,
        sess: &mut ActiveSession,
        now_ms: u64,
        pver: u32,
        out: &mut MixTickOutput,
    ) -> Result<(), String> {
        let mut rs = MsgMixSecrets {
            signature: [0u8; 64],
            identity: sess.id_pub,
            session_id: sess.sid,
            run: sess.run,
            seed: *sess.seed,
            slot_reserve_msgs: sess.sr_secrets.iter().map(|f| f.to_be_bytes()).collect(),
            dc_net_msgs: sess.my_mixed_hashes.clone(),
            seen_secrets: Vec::new(),
        };
        let id_sk =
            PrivateKey::from_bytes(&sess.id_priv).ok_or_else(|| "invalid id key".to_string())?;
        sign_message(&mut rs, &id_sk).map_err(|err| format!("sign RS failed: {err}"))?;
        sess.secrets.insert(sess.my_pos, rs.clone());
        sess.stage = MixStage::BlameRecovery;
        sess.stage_deadline_ms = now_ms.saturating_add(self.stage_timeout_ms);
        out.outbound_wire_frames.push(encode_wire(
            &WireMessage::MixSecrets(rs),
            pver,
            self.network.currency_net(),
        )?);
        Ok(())
    }
}

struct LocalMixSigner<'a> {
    inputs: &'a [MixInputSpec],
}

impl CoinJoinSigner for LocalMixSigner<'_> {
    fn sign_input(&self, tx: &mut MsgTx, index: usize, prev_script: &[u8]) -> Result<(), String> {
        let outpoint = tx
            .tx_in
            .get(index)
            .ok_or_else(|| "input index out of bounds".to_string())?
            .previous_out_point;
        let mine = self
            .inputs
            .iter()
            .find(|inp| inp.outpoint == outpoint)
            .ok_or_else(|| "sign_input called for unowned input".to_string())?;
        let sig_script = signature_script(
            tx,
            index,
            prev_script,
            SIG_HASH_ALL,
            &*mine.priv_key,
            SignatureType::EcdsaSecp256k1,
            true,
        )
        .map_err(|err| err.to_string())?;
        tx.tx_in[index].signature_script = sig_script;
        tx.tx_in[index].value_in = mine.value;
        tx.tx_in[index].block_height = mine.block_height;
        tx.tx_in[index].block_index = mine.block_index;
        Ok(())
    }
}

fn encode_wire(msg: &WireMessage, pver: u32, net: CurrencyNet) -> Result<Vec<u8>, String> {
    write_message(msg, pver.min(PROTOCOL_VERSION), net)
        .map_err(|err| format!("failed encoding wire {}: {err}", msg.command()))
}

fn format_atoms_short(atoms: i64) -> String {
    let whole = atoms / 100_000_000;
    let frac = (atoms % 100_000_000).unsigned_abs();
    format!("{whole}.{frac:08}")
}

/// Encodes a CoinJoin transaction as lowercase hex for debugging/tests.
#[must_use]
pub fn coinjoin_tx_hex(tx: &MsgTx) -> String {
    encode_hex_lower(&tx.serialize())
}
