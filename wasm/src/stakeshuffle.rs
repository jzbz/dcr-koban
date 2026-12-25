// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Single-threaded, time-parameterized StakeShuffle (CoinShuffle++ / DiceMix Light)
//! mixing session driver for WebAssembly.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_dcrec::secp256k1::{PrivateKey, PublicKey};
use dcroxide_mixing::{
    ChaCha20Prng, FieldInt, MAX_MCOUNT, MAX_MIX_AMOUNT, MAX_MIX_TX_SERIALIZE_SIZE, MAX_MTOT,
    MIN_PEERS, SCRIPT_CLASS_P2PKH_V0, Secp256k1KeyPair, add_vectors, coefficients, dc_mix,
    dc_mix_pads, in_field_be_bytes, int_vectors_from_bytes, int_vectors_to_bytes, max_expiry,
    sign_message, sort_prs_for_session, sr_mix, sr_mix_pads, validate_secp256k1_p2pkh,
    verify_signed_message, xor_vectors,
};
use dcroxide_txscript::sign::{SignatureType, signature_script};
use dcroxide_txscript::stdscript::{is_pub_key_hash_script_v0, is_script_hash_script_v0};
use dcroxide_txscript::{OP_SSGEN, OP_SSRTX, OP_TGEN, SIG_HASH_ALL};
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
use purse_mixclient::limits::{
    P2PKH_V0_PK_SCRIPT_SIZE, estimate_p2pkh_v0_serialize_size, size_limit_prs,
};
use purse_mixclient::{PAIRING_VERSION, PAIRING_VERSION_TESTNET};
use purse_txrules::DEFAULT_RELAY_FEE_PER_KB;
use purse_udb::addrmgr::{EXTERNAL_BRANCH, INTERNAL_BRANCH};
use purse_udb::txstore::TxRecord;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::dcrtime::encode_hex_lower;
use crate::wallet::{NetworkKind, WasmWallet};

/// Standard StakeShuffle epoch length in milliseconds (3 minutes on mainnet, matching `dcrd`).
pub const DEFAULT_EPOCH_MS: u64 = 180_000;
/// Stage timeout per DiceMix round in milliseconds (15 seconds).
pub const DEFAULT_STAGE_TIMEOUT_MS: u64 = 15_000;
/// Maximum number of remote `MsgMixPairReq` entries cached in memory.
pub const MAX_OBSERVED_PRS: usize = 256;
/// Maximum number of `Inv` hashes retained in the deduplication set.
const MAX_SEEN_INV: usize = 8_192;
/// Maximum number of `Inv` items requested in a single `getdata` reply.
const MAX_INV_BATCH: usize = 512;
/// Maximum UTXO inputs accepted in a single peer `MsgMixPairReq`.
const MAX_PR_UTXOS: usize = 64;
/// Minimum non-dust output amount in atoms (Decred standard P2PKH dust floor).
const MIN_NON_DUST_ATOMS: i64 = 6_030;
/// Maximum fee multiplier relative to minimum relay fee accepted per PR (matching `dcrd`).
const MAX_RELAY_FEE_MULTIPLIER: i64 = 10_000;
/// Backoff interval between idle wallet UTXO scans when no mixable output is found.
const IDLE_UTXO_SCAN_BACKOFF_MS: u64 = 5_000;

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
    pos_by_id: HashMap<[u8; 33], usize>,
    my_pos: usize,
    id_priv: Zeroizing<[u8; 32]>,
    id_pub: [u8; 33],
    inputs: Vec<MixInputSpec>,
    my_mixed_hashes: Vec<[u8; MSIZE]>,
    mix_amount: i64,
    seed: Zeroizing<[u8; 32]>,
    kx_prng_offset: usize,
    kx: Option<Kx>,
    kes: BTreeMap<usize, MsgMixKeyExchange>,
    cts: BTreeMap<usize, MsgMixCiphertexts>,
    srs: BTreeMap<usize, MsgMixSlotReserve>,
    dcs: BTreeMap<usize, MsgMixDCNet>,
    cms: BTreeMap<usize, MsgMixConfirm>,
    secrets: BTreeMap<usize, MsgMixSecrets>,
    expected_pr_hashes: BTreeSet<Hash>,
    expected_ke_hashes: BTreeSet<Hash>,
    expected_ct_hashes: BTreeSet<Hash>,
    expected_sr_hashes: BTreeSet<Hash>,
    expected_dc_hashes: BTreeSet<Hash>,
    sr_keys: Vec<Vec<Vec<u8>>>,
    dc_keys: Vec<Vec<Vec<[u8; 20]>>>,
    sr_secrets: Vec<FieldInt>,
    my_slots: Vec<u32>,
    coinjoin: Option<CoinJoin>,
    blamed: BlamedIdentities,
    secrets_revealed: bool,
    equivocation_detected: bool,
}

impl ActiveSession {
    fn clear_sr_keys(&mut self) {
        for row in &mut self.sr_keys {
            for cell in row {
                cell.zeroize();
            }
        }
        self.sr_keys.clear();
    }

    fn clear_dc_keys(&mut self) {
        for row in &mut self.dc_keys {
            for vec in row {
                for elem in vec {
                    elem.zeroize();
                }
            }
        }
        self.dc_keys.clear();
    }
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.clear_sr_keys();
        self.clear_dc_keys();
        for f in &mut self.sr_secrets {
            *f = FieldInt::from_u64(0);
        }
        self.sr_secrets.clear();
        for h in &mut self.my_mixed_hashes {
            h.zeroize();
        }
        self.my_mixed_hashes.clear();
        self.kx = None;
    }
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
    next_auto_scan_ms: u64,
    last_known_tip: Option<u32>,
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
            next_auto_scan_ms: 0,
            last_known_tip: None,
        }
    }

    /// Configures custom epoch / stage timings (used in deterministic multi-peer tests).
    pub fn set_timings(&mut self, epoch_ms: u64, stage_timeout_ms: u64) {
        self.epoch_ms = epoch_ms.max(1_000);
        self.stage_timeout_ms = stage_timeout_ms.max(1_000);
    }

    /// Notifies the driver that wallet balances/UTXOs or lock state changed so idle
    /// auto-queue scanning runs immediately on the next tick.
    pub fn notify_wallet_changed(&mut self) {
        self.next_auto_scan_ms = 0;
    }

    /// Enables or disables continuous StakeShuffle mixing.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        self.next_auto_scan_ms = 0;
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

    /// Returns the number of currently cached remote `MsgMixPairReq` entries.
    #[must_use]
    pub fn observed_pr_count(&self) -> usize {
        self.observed_prs.len()
    }

    /// Returns the active session's blamed identities (empty if no active session).
    #[must_use]
    pub fn blamed_identities(&self) -> &[[u8; 33]] {
        self.session.as_ref().map_or(&[], |s| s.blamed.0.as_slice())
    }

    const fn expected_pairing_flags(&self) -> u8 {
        if matches!(self.network, NetworkKind::Mainnet) {
            PAIRING_VERSION
        } else {
            PAIRING_VERSION_TESTNET
        }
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
                .filter(|p| is_compatible_pr(pr, p))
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

        let pairing_flags = self.expected_pairing_flags();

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
        self.last_known_tip = Some(tip_height);
        self.enabled = true;
        self.queued_pr = Some((pr, id_bytes, vec![input], vec![mixed_hash160]));
        self.status_note = format!(
            "Queued {} DCR denomination — awaiting {MIN_PEERS}+ peers at next epoch",
            format_atoms_short(mix_amount)
        );
        Ok(wire)
    }

    fn validate_pair_req(&self, pr: &MsgMixPairReq) -> Result<(), &'static str> {
        if pr.message_count == 0 || pr.message_count > MAX_MCOUNT {
            return Err("invalid message_count");
        }
        if pr.utxos.is_empty() || pr.utxos.len() > MAX_PR_UTXOS {
            return Err("invalid utxo count");
        }
        if pr.mix_amount <= MIN_NON_DUST_ATOMS
            || pr.mix_amount > MAX_MIX_AMOUNT
            || !(pr.mix_amount as u64).is_power_of_two()
        {
            return Err("invalid mix_amount");
        }
        if pr.script_class != SCRIPT_CLASS_P2PKH_V0 {
            return Err("unsupported script_class");
        }
        if pr.tx_version != 1 || pr.lock_time != 0 {
            return Err("unsupported tx version or lock_time");
        }
        if pr.pairing_flags != self.expected_pairing_flags() {
            return Err("mismatched pairing_flags");
        }
        if pr.expiry == 0 {
            return Err("zero expiry");
        }
        if let Some(tip) = self.last_known_tip
            && (pr.expiry <= tip || pr.expiry > max_expiry(tip, &self.params))
        {
            return Err("expiry out of valid window");
        }
        if pr.input_value <= 0 {
            return Err("non-positive input_value");
        }

        let mut change_val = 0i64;
        let mut out_script_sizes =
            Vec::with_capacity(pr.message_count as usize + usize::from(pr.change.is_some()));
        out_script_sizes.resize(pr.message_count as usize, P2PKH_V0_PK_SCRIPT_SIZE);
        if let Some(ch) = &pr.change {
            if ch.value <= MIN_NON_DUST_ATOMS {
                return Err("dust or negative change output");
            }
            if ch.version != 0
                || (!is_pub_key_hash_script_v0(&ch.pk_script)
                    && !is_script_hash_script_v0(&ch.pk_script))
            {
                return Err("invalid change script");
            }
            change_val = ch.value;
            out_script_sizes.push(ch.pk_script.len());
        }

        let total_mix = i64::from(pr.message_count)
            .checked_mul(pr.mix_amount)
            .ok_or("total mix amount overflow")?;
        let after_mix = pr
            .input_value
            .checked_sub(total_mix)
            .ok_or("input_value underflow")?;
        let fee = after_mix
            .checked_sub(change_val)
            .ok_or("fee underflow after change")?;
        let est_size = estimate_p2pkh_v0_serialize_size(pr.utxos.len(), &out_script_sizes);
        if est_size >= MAX_MIX_TX_SERIALIZE_SIZE as usize {
            return Err("PR exceeds max mix transaction size");
        }
        let min_fee = fee_for_serialize_size(est_size);
        let max_fee = min_fee.saturating_mul(MAX_RELAY_FEE_MULTIPLIER);
        if fee < min_fee || fee > max_fee {
            return Err("PR fee out of bounds");
        }

        let mut seen_ops: HashSet<(Hash, u32, i8)> = HashSet::with_capacity(pr.utxos.len());
        for u in &pr.utxos {
            if !seen_ops.insert((u.out_point.hash, u.out_point.index, u.out_point.tree)) {
                return Err("duplicate UTXO outpoint in PR");
            }
            if !u.script.is_empty() {
                return Err("P2SH PR inputs unsupported");
            }
            if !matches!(u.opcode, 0 | OP_SSGEN | OP_SSRTX | OP_TGEN) {
                return Err("unsupported UTXO opcode");
            }
            if !validate_secp256k1_p2pkh(&u.pub_key, &u.signature, pr.expiry) {
                return Err("invalid UTXO ownership proof");
            }
        }
        Ok(())
    }

    fn insert_observed_pr(&mut self, pr: MsgMixPairReq) {
        if self.observed_prs.contains_key(&pr.identity) {
            return;
        }
        // Reject PRs that conflict with an existing PR's outpoint unless this PR has a strictly
        // higher expiry (in which case evict the older conflicting PR).
        let new_ops: HashSet<(Hash, u32, i8)> = pr
            .utxos
            .iter()
            .map(|u| (u.out_point.hash, u.out_point.index, u.out_point.tree))
            .collect();
        let mut conflicting_ids = Vec::new();
        for (id, existing) in &self.observed_prs {
            let overlaps = existing.utxos.iter().any(|u| {
                new_ops.contains(&(u.out_point.hash, u.out_point.index, u.out_point.tree))
            });
            if overlaps {
                if pr.expiry <= existing.expiry {
                    return;
                }
                conflicting_ids.push(*id);
            }
        }
        for id in conflicting_ids {
            self.observed_prs.remove(&id);
        }

        if self.observed_prs.len() >= MAX_OBSERVED_PRS {
            let lowest = self
                .observed_prs
                .iter()
                .min_by_key(|(_, p)| p.expiry)
                .map(|(k, p)| (*k, p.expiry));
            if let Some((evict_id, min_exp)) = lowest {
                if pr.expiry <= min_exp {
                    return;
                }
                self.observed_prs.remove(&evict_id);
            }
        }
        self.observed_prs.insert(pr.identity, pr);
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
    /// Enforces stage gating, participant membership, duplicate/equivocation protection,
    /// and `seen_*` commitment verification BEFORE running ECDSA signature verification.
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
                    if iv.inv_type != InvType::MIX {
                        continue;
                    }
                    if self.seen_inv.len() >= MAX_SEEN_INV {
                        self.seen_inv.clear();
                    }
                    if self.seen_inv.insert(iv.hash) {
                        want.push(iv);
                        if want.len() >= MAX_INV_BATCH {
                            break;
                        }
                    }
                }
                if !want.is_empty() {
                    replies.push(encode_wire(
                        &WireMessage::GetData(MsgGetData { inv_list: want }),
                        pver,
                        self.network.currency_net(),
                    )?);
                }
            }
            WireMessage::MixPairReq(pr) => {
                let is_mine = self
                    .queued_pr
                    .as_ref()
                    .is_some_and(|(mine, _, _, _)| mine.identity == pr.identity);
                if !is_mine
                    && !self.observed_prs.contains_key(&pr.identity)
                    && self.validate_pair_req(&pr).is_ok()
                    && verify_signed_message(&pr)
                {
                    self.insert_observed_pr(pr);
                }
            }
            WireMessage::MixKeyExchange(ke) => {
                if let Some(ref mut s) = self.session
                    && s.stage == MixStage::KeyExchange
                    && ke.session_id == s.sid
                    && ke.run == s.run
                    && ke.epoch == s.epoch_secs
                    && let Some(&pos) = s.pos_by_id.get(&ke.identity)
                    && ke.pos == pos as u32
                {
                    if let Some(existing) = s.kes.get(&pos) {
                        if verify_signed_message(&*ke)
                            && existing.mix_hash().ok() != ke.mix_hash().ok()
                        {
                            s.equivocation_detected = true;
                            push_unique_blamed(&mut s.blamed, ke.identity);
                        }
                    } else if seen_hashes_match(&ke.seen_prs, &s.expected_pr_hashes)
                        && verify_signed_message(&*ke)
                    {
                        s.kes.insert(pos, *ke);
                    }
                }
            }
            WireMessage::MixCiphertexts(ct) => {
                if let Some(ref mut s) = self.session
                    && s.stage == MixStage::Ciphertexts
                    && ct.session_id == s.sid
                    && ct.run == s.run
                    && ct.ciphertexts.len() == s.prs.len()
                    && let Some(&pos) = s.pos_by_id.get(&ct.identity)
                {
                    if let Some(existing) = s.cts.get(&pos) {
                        if verify_signed_message(&ct)
                            && existing.mix_hash().ok() != ct.mix_hash().ok()
                        {
                            s.equivocation_detected = true;
                            push_unique_blamed(&mut s.blamed, ct.identity);
                        }
                    } else if seen_hashes_match(&ct.seen_key_exchanges, &s.expected_ke_hashes)
                        && verify_signed_message(&ct)
                    {
                        s.cts.insert(pos, ct);
                    }
                }
            }
            WireMessage::MixSlotReserve(sr) => {
                if let Some(ref mut s) = self.session
                    && s.stage == MixStage::SlotReserve
                    && sr.session_id == s.sid
                    && sr.run == s.run
                    && let Some(&pos) = s.pos_by_id.get(&sr.identity)
                {
                    if let Some(existing) = s.srs.get(&pos) {
                        if verify_signed_message(&sr)
                            && existing.mix_hash().ok() != sr.mix_hash().ok()
                        {
                            s.equivocation_detected = true;
                            push_unique_blamed(&mut s.blamed, sr.identity);
                        }
                    } else if seen_hashes_match(&sr.seen_ciphertexts, &s.expected_ct_hashes)
                        && verify_signed_message(&sr)
                    {
                        s.srs.insert(pos, sr);
                    }
                }
            }
            WireMessage::MixDCNet(dc) => {
                if let Some(ref mut s) = self.session
                    && s.stage == MixStage::DcNet
                    && dc.session_id == s.sid
                    && dc.run == s.run
                    && let Some(&pos) = s.pos_by_id.get(&dc.identity)
                {
                    if let Some(existing) = s.dcs.get(&pos) {
                        if verify_signed_message(&dc)
                            && existing.mix_hash().ok() != dc.mix_hash().ok()
                        {
                            s.equivocation_detected = true;
                            push_unique_blamed(&mut s.blamed, dc.identity);
                        }
                    } else if seen_hashes_match(&dc.seen_slot_reserves, &s.expected_sr_hashes)
                        && verify_signed_message(&dc)
                    {
                        s.dcs.insert(pos, dc);
                    }
                }
            }
            WireMessage::MixConfirm(cm) => {
                if let Some(ref mut s) = self.session
                    && s.stage == MixStage::Confirm
                    && cm.session_id == s.sid
                    && cm.run == s.run
                    && let Some(&pos) = s.pos_by_id.get(&cm.identity)
                {
                    if let Some(existing) = s.cms.get(&pos) {
                        if verify_signed_message(&cm)
                            && existing.mix_hash().ok() != cm.mix_hash().ok()
                        {
                            s.equivocation_detected = true;
                            push_unique_blamed(&mut s.blamed, cm.identity);
                        }
                    } else if seen_hashes_match(&cm.seen_dc_nets, &s.expected_dc_hashes)
                        && verify_signed_message(&cm)
                    {
                        s.cms.insert(pos, cm);
                    }
                }
            }
            WireMessage::MixSecrets(rs) => {
                if let Some(ref mut s) = self.session
                    && matches!(
                        s.stage,
                        MixStage::SlotReserve
                            | MixStage::DcNet
                            | MixStage::Confirm
                            | MixStage::BlameRecovery
                    )
                    && rs.session_id == s.sid
                    && rs.run == s.run
                    && let Some(&pos) = s.pos_by_id.get(&rs.identity)
                    && !s.secrets.contains_key(&pos)
                    && verify_signed_message(&rs)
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

        // Never advance or sign StakeShuffle sessions while the wallet is locked.
        if let Some(w) = wallet
            && w.is_locked()
        {
            self.set_enabled(false);
            self.status_note = "Unlock wallet to sign and mix unmixed outputs".to_string();
            return Ok(out);
        }

        if self.session.is_none()
            && self.queued_pr.is_none()
            && let Some(w) = wallet
        {
            if now_ms < self.next_auto_scan_ms {
                return Ok(out);
            }
            match self.try_auto_queue_from_wallet(w, pver)? {
                Some(frame) => {
                    out.outbound_wire_frames.push(frame);
                }
                None => {
                    self.next_auto_scan_ms = now_ms.saturating_add(IDLE_UTXO_SCAN_BACKOFF_MS);
                    self.status_note =
                        "All confirmed spendable funds are already mixed (or below minimum 0.00262144 DCR mix denomination)"
                            .to_string();
                    return Ok(out);
                }
            }
        }

        if self.session.is_none()
            && let Some((ref my_pr, _, _, _)) = self.queued_pr
        {
            let epoch_secs = (now_ms / self.epoch_ms) * (self.epoch_ms / 1000).max(1);
            let compatible_count = self
                .observed_prs
                .values()
                .filter(|p| is_compatible_pr(my_pr, p))
                .count();
            let total_peers = compatible_count + 1;
            if total_peers < MIN_PEERS as usize {
                self.status_note = format!(
                    "Queued {} DCR — {total_peers}/{MIN_PEERS} peers in epoch pool",
                    format_atoms_short(my_pr.mix_amount)
                );
                return Ok(out);
            }
            if epoch_secs > self.last_epoch_secs {
                let mut compatible: Vec<MsgMixPairReq> = self
                    .observed_prs
                    .values()
                    .filter(|p| is_compatible_pr(my_pr, p))
                    .cloned()
                    .collect();
                let (my_pr, id_priv, inputs, mixed_hashes) = self.queued_pr.take().unwrap();
                compatible.push(my_pr.clone());
                let mut sid = sort_prs_for_session(&mut compatible, epoch_secs);
                if let Some((kept, _excluded)) = size_limit_prs(&compatible) {
                    if kept.len() < MIN_PEERS as usize
                        || !kept.iter().any(|p| p.identity == my_pr.identity)
                    {
                        self.queued_pr = Some((my_pr, id_priv, inputs, mixed_hashes));
                        self.status_note =
                            "Waiting for next epoch after session size limit".to_string();
                        return Ok(out);
                    }
                    compatible = kept;
                    sid = sort_prs_for_session(&mut compatible, epoch_secs);
                }
                self.last_epoch_secs = epoch_secs;
                let pos_by_id: HashMap<[u8; 33], usize> = compatible
                    .iter()
                    .enumerate()
                    .map(|(i, p)| (p.identity, i))
                    .collect();
                let my_pos = *pos_by_id
                    .get(&my_pr.identity)
                    .ok_or_else(|| "own identity missing after session sort".to_string())?;
                let mut sess = ActiveSession {
                    sid,
                    epoch_secs,
                    run: 0,
                    stage: MixStage::KeyExchange,
                    stage_deadline_ms: now_ms.saturating_add(self.stage_timeout_ms),
                    prs: compatible,
                    pos_by_id,
                    my_pos,
                    id_priv,
                    id_pub: my_pr.identity,
                    inputs,
                    my_mixed_hashes: mixed_hashes,
                    mix_amount: my_pr.mix_amount,
                    seed: Zeroizing::new([0u8; 32]),
                    kx_prng_offset: 0,
                    kx: None,
                    kes: BTreeMap::new(),
                    cts: BTreeMap::new(),
                    srs: BTreeMap::new(),
                    dcs: BTreeMap::new(),
                    cms: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    expected_pr_hashes: BTreeSet::new(),
                    expected_ke_hashes: BTreeSet::new(),
                    expected_ct_hashes: BTreeSet::new(),
                    expected_sr_hashes: BTreeSet::new(),
                    expected_dc_hashes: BTreeSet::new(),
                    sr_keys: Vec::new(),
                    dc_keys: Vec::new(),
                    sr_secrets: Vec::new(),
                    my_slots: Vec::new(),
                    coinjoin: None,
                    blamed: BlamedIdentities(Vec::new()),
                    secrets_revealed: false,
                    equivocation_detected: false,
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

        if sess.equivocation_detected {
            for id in &sess.blamed.0 {
                self.observed_prs.remove(id);
            }
            self.status_note =
                "Peer equivocation detected — aborted cleanly without revealing mixed outputs"
                    .to_string();
            return Ok(out);
        }

        match sess.stage {
            MixStage::KeyExchange => {
                if sess.kes.len() == n_peers {
                    match self.advance_to_ct(&mut sess, now_ms, pver) {
                        Ok(ct_frame) => {
                            out.outbound_wire_frames.push(ct_frame);
                            self.status_note =
                                format!("Stage 2/5 Post-Quantum Ciphertexts ({n_peers} peers)");
                        }
                        Err(err) => {
                            // Abort cleanly prior to DC-net — NEVER reveal my_mixed_hashes!
                            self.status_note =
                                format!("Key exchange aborted ({err}) — awaiting next epoch");
                            self.observed_prs.clear();
                            return Ok(out);
                        }
                    }
                } else if timed_out {
                    // Never reveal secrets on KeyExchange timeout: unresponsive peers are
                    // already publicly known by absence.
                    self.evict_missing_peers(&sess, |i| sess.kes.contains_key(&i));
                    self.status_note =
                        "Key exchange timed out — aborted cleanly without revealing outputs"
                            .to_string();
                    return Ok(out);
                }
            }
            MixStage::Ciphertexts => {
                if sess.cts.len() == n_peers {
                    match self.advance_to_sr(&mut sess, now_ms, pver) {
                        Ok(sr_frame) => {
                            out.outbound_wire_frames.push(sr_frame);
                            self.status_note =
                                format!("Stage 3/5 Anonymous Slot Reserve ({n_peers} peers)");
                        }
                        Err(err) => {
                            // Abort cleanly prior to SR/DC disruption — NEVER reveal my_mixed_hashes!
                            self.status_note =
                                format!("Ciphertexts stage aborted ({err}) — awaiting next epoch");
                            self.observed_prs.clear();
                            return Ok(out);
                        }
                    }
                } else if timed_out {
                    self.evict_missing_peers(&sess, |i| sess.cts.contains_key(&i));
                    self.status_note =
                        "Ciphertexts timed out — aborted cleanly without revealing outputs"
                            .to_string();
                    return Ok(out);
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
                            self.enter_blame_recovery(&mut sess, now_ms, pver, &mut out)?;
                        }
                    }
                } else if timed_out {
                    self.evict_missing_peers(&sess, |i| sess.srs.contains_key(&i));
                    self.status_note =
                        "Slot reserve timed out — aborted cleanly without revealing outputs"
                            .to_string();
                    return Ok(out);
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
                            self.enter_blame_recovery(&mut sess, now_ms, pver, &mut out)?;
                        }
                    }
                } else if timed_out {
                    self.evict_missing_peers(&sess, |i| sess.dcs.contains_key(&i));
                    self.status_note =
                        "DC-net timed out — aborted cleanly without revealing outputs".to_string();
                    return Ok(out);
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
                            self.next_auto_scan_ms = 0;
                            self.status_note = format!(
                                "Completed CoinJoin round #{} ({}…)",
                                self.rounds_completed,
                                &txid[..12.min(txid.len())]
                            );
                            return Ok(out);
                        }
                        Err(err) => {
                            self.status_note = format!("Confirm failed ({err}) — blame recovery");
                            self.enter_blame_recovery(&mut sess, now_ms, pver, &mut out)?;
                        }
                    }
                } else if timed_out {
                    self.evict_missing_peers(&sess, |i| sess.cms.contains_key(&i));
                    self.status_note =
                        "Confirm timed out — aborted cleanly without revealing outputs".to_string();
                    return Ok(out);
                }
            }
            MixStage::BlameRecovery => {
                if sess.secrets.len() == n_peers || timed_out {
                    verify_blame_secrets(&mut sess);
                    for blamed_id in &sess.blamed.0 {
                        self.observed_prs.remove(blamed_id);
                    }
                    // SECURITY (RV-142): Once `my_mixed_hashes` have been revealed in
                    // `MsgMixSecrets`, NEVER reuse them in a subsequent run. Abort cleanly
                    // so the next epoch derives fresh mixed output addresses & identity.
                    self.status_note = format!(
                        "Blame recovery identified {} misbehaving peer(s) — session closed to derive fresh outputs",
                        sess.blamed.len()
                    );
                    self.next_auto_scan_ms = 0;
                    return Ok(out);
                }
            }
            MixStage::Idle | MixStage::Queue => {}
        }

        self.session = Some(sess);
        Ok(out)
    }

    fn evict_missing_peers(&mut self, sess: &ActiveSession, has_msg: impl Fn(usize) -> bool) {
        for (i, pr) in sess.prs.iter().enumerate() {
            if i != sess.my_pos && !has_msg(i) {
                self.observed_prs.remove(&pr.identity);
            }
        }
    }

    fn try_auto_queue_from_wallet(
        &mut self,
        wallet: &WasmWallet,
        pver: u32,
    ) -> Result<Option<Vec<u8>>, String> {
        let source_acct = wallet.lookup_account("unmixed").ok_or_else(|| {
            "Required \"unmixed\" privacy account not found — refusing to fall back to default account".to_string()
        })?;
        let mixed_acct = wallet.lookup_account("mixed").ok_or_else(|| {
            "Required \"mixed\" privacy account not found — refusing to mix into default account"
                .to_string()
        })?;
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
        self.last_known_tip = Some(tip_height);

        const MIN_MIX_DENOM: i64 = 1 << 18;
        let Some(chosen) = utxos
            .into_iter()
            .find(|u| u.amount.0 >= MIN_MIX_DENOM + 10_000)
        else {
            return Ok(None);
        };

        let avail = (chosen.amount.0 - 10_000) as u64;
        let exp = 63 - avail.leading_zeros();
        let mix_amount = (1i64 << exp).min(MAX_MIX_AMOUNT);
        let change_val = chosen.amount.0 - mix_amount - 10_000;

        let priv_key = wallet.private_key_for_script(&chosen.pk_script)?;
        let sk = PrivateKey::from_bytes(&priv_key)
            .ok_or_else(|| "invalid UTXO private key".to_string())?;
        let pub_key = sk.public_key().serialize_compressed();

        let mixed_addr = wallet.next_branch_address(mixed_acct, EXTERNAL_BRANCH)?;
        let mixed_h160 = *mixed_addr
            .hash160()
            .ok_or_else(|| "mixed address missing hash160".to_string())?;

        let change_out = if change_val > MIN_NON_DUST_ATOMS {
            let ch_addr = wallet.next_branch_address(source_acct, INTERNAL_BRANCH)?;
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
        let mut prng = ChaCha20Prng::new(&*sess.seed, 0);
        let (kx, offset) =
            Kx::from_prng_counting(&mut prng).map_err(|err| format!("Kx keygen failed: {err}"))?;

        // Generate canonical slot-reservation secrets BEFORE KE so `secrets_commitment`
        // commits to the exact non-empty `sr_secrets` and `my_mixed_hashes` vectors
        // (matching `purse-mixclient` and DiceMix++ blame recovery).
        let mcount = sess.my_mixed_hashes.len();
        let mut sr_secrets = Vec::with_capacity(mcount);
        for _ in 0..mcount {
            sr_secrets.push(random_in_field()?);
        }
        let sr_msg_bytes: Vec<Vec<u8>> = sr_secrets.iter().map(|v| v.to_be_bytes()).collect();
        sess.sr_secrets = sr_secrets;

        let seen_prs: Vec<Hash> = sess.prs.iter().filter_map(|p| p.mix_hash().ok()).collect();
        sess.expected_pr_hashes = seen_prs.iter().copied().collect();

        let commitment = secrets_commitment(
            sess.id_pub,
            sess.sid,
            sess.run,
            *sess.seed,
            sr_msg_bytes,
            sess.my_mixed_hashes.clone(),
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

        sess.kx_prng_offset = offset;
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
        let n = sess.prs.len();
        let pk_refs: Vec<&PqPublicKey> = (0..n).map(|i| &sess.kes[&i].pqpk).collect();

        // Advance ChaCha20 PRNG to the exact post-KX stream offset so blame verification
        // reproduces identical ciphertexts deterministically from `rs.seed`.
        let mut prng = ChaCha20Prng::new(&*sess.seed, 0);
        advance_prng(&mut prng, sess.kx_prng_offset);

        let kx = sess
            .kx
            .as_mut()
            .ok_or_else(|| "missing Kx state".to_string())?;
        let cts: Vec<PqCiphertext> = kx
            .encapsulate_prng(&mut prng, &pk_refs)
            .map_err(|err| format!("PQ encapsulate failed: {err}"))?;

        let seen_key_exchanges: Vec<Hash> = (0..n)
            .filter_map(|i| sess.kes[&i].mix_hash().ok())
            .collect();
        sess.expected_ke_hashes = seen_key_exchanges.iter().copied().collect();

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
        let mut shared = kx
            .shared_secrets(&revealed, &sess.sid, &mcounts)
            .map_err(|err| format!("shared_secrets failed: {err}"))?;
        // Move matrices without deep cloning (`SharedSecrets` implements `Drop`).
        sess.sr_keys = std::mem::take(&mut shared.sr_secrets);
        sess.dc_keys = std::mem::take(&mut shared.dc_secrets);
        // Drop Kx secret material now that shared secrets are derived.
        sess.kx = None;

        if sess.sr_keys.len() != sess.sr_secrets.len() {
            return Err("sr_keys count mismatch with committed sr_secrets".to_string());
        }
        let mut dcmix = Vec::with_capacity(sess.sr_secrets.len());
        for (sr_k, m_val) in sess.sr_keys.iter().zip(sess.sr_secrets.iter()) {
            let pads = sr_mix_pads(sr_k, sess.my_pos as u32);
            let vec_m = sr_mix(m_val, &pads);
            dcmix.push(vec_m);
        }
        // Wipe and release spent SR pad keys immediately.
        sess.clear_sr_keys();

        let seen_ciphertexts: Vec<Hash> = (0..n)
            .filter_map(|i| sess.cts[&i].mix_hash().ok())
            .collect();
        sess.expected_ct_hashes = seen_ciphertexts.iter().copied().collect();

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
        let mtot = compute_mtot(&sess.prs)?;

        let mut all_sr_vecs = Vec::with_capacity(mtot);
        for i in 0..n {
            let expected_rows = sess.prs[i].message_count as usize;
            let raw_mix = &sess.srs[&i].dc_mix;
            if raw_mix.len() != expected_rows {
                return Err(format!(
                    "peer {i} dc_mix row count {} != expected {expected_rows}",
                    raw_mix.len()
                ));
            }
            for row in raw_mix {
                if row.len() != mtot {
                    return Err(format!(
                        "peer {i} dc_mix row width {} != expected {mtot}",
                        row.len()
                    ));
                }
                for cell in row {
                    if !in_field_be_bytes(cell) {
                        return Err(format!("peer {i} dc_mix element outside prime field"));
                    }
                }
            }
            let parsed = int_vectors_from_bytes(raw_mix);
            all_sr_vecs.extend(parsed);
        }
        if all_sr_vecs.is_empty() || all_sr_vecs.len() != mtot {
            return Err("invalid aggregated SR vector count".to_string());
        }

        let sums = add_vectors(&all_sr_vecs);
        let coeffs = coefficients(&sums);
        let mut coeffs_u128 = Vec::with_capacity(coeffs.len());
        for c in &coeffs {
            let bytes = c.to_be_bytes();
            if bytes.len() > 16 {
                return Err("polynomial coefficient exceeds 128-bit field width".to_string());
            }
            let mut arr = [0u8; 16];
            arr[16 - bytes.len()..].copy_from_slice(&bytes);
            coeffs_u128.push(u128::from_be_bytes(arr));
        }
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
        // Wipe and release spent DC-net pad keys immediately.
        sess.clear_dc_keys();

        let seen_slot_reserves: Vec<Hash> = (0..n)
            .filter_map(|i| sess.srs[&i].mix_hash().ok())
            .collect();
        sess.expected_sr_hashes = seen_slot_reserves.iter().copied().collect();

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
        let mtot = compute_mtot(&sess.prs)?;

        let mut all_dc_vecs = Vec::with_capacity(mtot);
        for i in 0..n {
            let expected_rows = sess.prs[i].message_count as usize;
            let peer_dc = &sess.dcs[&i].dc_net;
            if peer_dc.len() != expected_rows {
                return Err(format!(
                    "peer {i} dc_net row count {} != expected {expected_rows}",
                    peer_dc.len()
                ));
            }
            for row in peer_dc {
                if row.len() != mtot {
                    return Err(format!(
                        "peer {i} dc_net vector width {} != expected {mtot}",
                        row.len()
                    ));
                }
            }
            all_dc_vecs.extend(peer_dc.iter().cloned());
        }
        if all_dc_vecs.is_empty() || all_dc_vecs.len() != mtot {
            return Err("invalid aggregated DC-net vector count".to_string());
        }

        let mixed_outputs = xor_vectors(&all_dc_vecs);
        if mixed_outputs.len() != mtot {
            return Err(format!(
                "mixed output count {} != expected {mtot}",
                mixed_outputs.len()
            ));
        }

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
            cj.add_input(inp.outpoint, inp.value, &inp.pk_script, &sk)
                .map_err(|err| format!("failed adding CoinJoin input: {err}"))?;
        }

        cj.reset_unmixed(&sess.prs);
        for h in &mixed_outputs {
            cj.add_mixed_message(h);
        }
        cj.sort();

        // Validate every CoinJoin invariant (inputs, duplicate outpoints, mixed outputs,
        // peer change outputs, total fee, and transaction size) BEFORE signing SIG_HASH_ALL.
        verify_coinjoin_before_signing(cj.tx(), &sess.prs, sess.mix_amount, mtot)?;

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
        sess.expected_dc_hashes = seen_dc_nets.iter().copied().collect();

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
            w.record_unmined_tx(&rec)?;
        }
        let tx_frame = encode_wire(
            &WireMessage::Tx(final_tx.clone()),
            pver,
            self.network.currency_net(),
        )?;
        Ok((txid, final_tx, tx_frame))
    }

    fn enter_blame_recovery(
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
        sess.secrets_revealed = true;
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

fn verify_blame_secrets(sess: &mut ActiveSession) {
    let n = sess.prs.len();
    let pq_pubs: Option<Vec<&PqPublicKey>> = (0..n)
        .map(|i| sess.kes.get(&i).map(|ke| &ke.pqpk))
        .collect();
    let mut recovered_kxs: Vec<Option<Kx>> = Vec::with_capacity(n);
    let mut peer_sr_msgs: Vec<Vec<FieldInt>> = Vec::with_capacity(n);
    let mut ecdh_pubs: Vec<Option<PublicKey>> = Vec::with_capacity(n);

    for i in 0..n {
        recovered_kxs.push(None);
        peer_sr_msgs.push(Vec::new());
        ecdh_pubs.push(None);
        let id = sess.prs[i].identity;
        let Some(ke) = sess.kes.get(&i) else {
            if i != sess.my_pos {
                push_unique_blamed(&mut sess.blamed, id);
            }
            continue;
        };
        if let Ok(pk) = PublicKey::parse(&ke.ecdh) {
            ecdh_pubs[i] = Some(pk);
        } else if i != sess.my_pos {
            push_unique_blamed(&mut sess.blamed, id);
            continue;
        }
        let Some(rs) = sess.secrets.get(&i) else {
            if i != sess.my_pos {
                push_unique_blamed(&mut sess.blamed, id);
            }
            continue;
        };
        let cm = secrets_commitment(
            rs.identity,
            rs.session_id,
            rs.run,
            rs.seed,
            rs.slot_reserve_msgs.clone(),
            rs.dc_net_msgs.clone(),
        );
        if cm.0 != ke.commitment {
            if i != sess.my_pos {
                push_unique_blamed(&mut sess.blamed, id);
            }
            continue;
        }
        let mcount = sess.prs[i].message_count as usize;
        if rs.slot_reserve_msgs.len() != mcount
            || rs.dc_net_msgs.len() != mcount
            || rs.slot_reserve_msgs.iter().any(|m| !in_field_be_bytes(m))
        {
            if i != sess.my_pos {
                push_unique_blamed(&mut sess.blamed, id);
            }
            continue;
        }
        let mut prng = ChaCha20Prng::new(&rs.seed, 0);
        let Ok(mut kx) = Kx::from_prng(&mut prng) else {
            if i != sess.my_pos {
                push_unique_blamed(&mut sess.blamed, id);
            }
            continue;
        };
        if ke.ecdh != kx.ecdh_public_key.serialize_compressed() || ke.pqpk != *kx.pq_public_key {
            if i != sess.my_pos {
                push_unique_blamed(&mut sess.blamed, id);
            }
            continue;
        }
        if let (Some(ct), Some(pqs)) = (sess.cts.get(&i), &pq_pubs) {
            match kx.encapsulate_prng(&mut prng, pqs) {
                Ok(expected_cts) if expected_cts == ct.ciphertexts => {}
                _ => {
                    if i != sess.my_pos {
                        push_unique_blamed(&mut sess.blamed, id);
                    }
                    continue;
                }
            }
        }
        peer_sr_msgs[i] = rs
            .slot_reserve_msgs
            .iter()
            .map(|m| FieldInt::from_be_bytes(m))
            .collect();
        recovered_kxs[i] = Some(kx);
    }

    if !sess.blamed.is_empty() {
        return;
    }

    // Verify each peer's published SR `dc_mix` matrix matches its committed `sr_msgs` + shared keys.
    let Some(all_ecdh): Option<Vec<PublicKey>> = ecdh_pubs.into_iter().collect() else {
        return;
    };
    let mcounts: Vec<u32> = sess.prs.iter().map(|p| p.message_count).collect();
    for i in 0..n {
        if i == sess.my_pos {
            continue;
        }
        let Some(sr) = sess.srs.get(&i) else {
            push_unique_blamed(&mut sess.blamed, sess.prs[i].identity);
            continue;
        };
        let Some(ref kx) = recovered_kxs[i] else {
            continue;
        };
        let mut peer_cts = Vec::with_capacity(n);
        let mut ok_cts = true;
        for j in 0..n {
            if let Some(ct_j) = sess.cts.get(&j).and_then(|c| c.ciphertexts.get(i)) {
                peer_cts.push(*ct_j);
            } else {
                ok_cts = false;
                break;
            }
        }
        if !ok_cts {
            continue;
        }
        let revealed = RevealedKeys {
            my_index: i as u32,
            ecdh_public_keys: all_ecdh.clone(),
            ciphertexts: peer_cts,
        };
        let Ok(shared) = kx.shared_secrets(&revealed, &sess.sid, &mcounts) else {
            push_unique_blamed(&mut sess.blamed, sess.prs[i].identity);
            continue;
        };
        let expected_mix: Vec<Vec<FieldInt>> = shared
            .sr_secrets
            .iter()
            .zip(peer_sr_msgs[i].iter())
            .map(|(sr_k, m_val)| {
                let pads = sr_mix_pads(sr_k, i as u32);
                sr_mix(m_val, &pads)
            })
            .collect();
        let expected_bytes = int_vectors_to_bytes(&expected_mix);
        if sr.dc_mix != expected_bytes {
            push_unique_blamed(&mut sess.blamed, sess.prs[i].identity);
        }
    }
}

fn push_unique_blamed(blamed: &mut BlamedIdentities, id: [u8; 33]) {
    if !blamed.0.contains(&id) {
        blamed.0.push(id);
    }
}

fn is_compatible_pr(my_pr: &MsgMixPairReq, other: &MsgMixPairReq) -> bool {
    if other.mix_amount != my_pr.mix_amount
        || other.script_class != my_pr.script_class
        || other.tx_version != my_pr.tx_version
        || other.lock_time != my_pr.lock_time
        || other.pairing_flags != my_pr.pairing_flags
        || other.expiry == 0
    {
        return false;
    }
    !other
        .utxos
        .iter()
        .any(|ou| my_pr.utxos.iter().any(|mu| mu.out_point == ou.out_point))
}

fn seen_hashes_match(received: &[Hash], expected: &BTreeSet<Hash>) -> bool {
    if received.len() != expected.len() {
        return false;
    }
    let received_set: BTreeSet<Hash> = received.iter().copied().collect();
    received_set == *expected
}

fn compute_mtot(prs: &[MsgMixPairReq]) -> Result<usize, String> {
    let mut mtot = 0usize;
    for pr in prs {
        if pr.message_count == 0 || pr.message_count > MAX_MCOUNT {
            return Err("invalid peer message_count".to_string());
        }
        mtot = mtot
            .checked_add(pr.message_count as usize)
            .ok_or_else(|| "session mtot overflow".to_string())?;
    }
    if mtot == 0 || mtot > MAX_MTOT as usize {
        return Err(format!("session mtot {mtot} out of bounds"));
    }
    Ok(mtot)
}

fn verify_coinjoin_before_signing(
    tx: &MsgTx,
    prs: &[MsgMixPairReq],
    mix_amount: i64,
    mtot: usize,
) -> Result<(), String> {
    if tx.version != 1 || tx.lock_time != 0 || tx.expiry != 0 {
        return Err("unexpected CoinJoin tx header fields".to_string());
    }

    let mut expected_inputs: HashSet<(Hash, u32, i8)> = HashSet::new();
    let mut total_in_value = 0i64;
    let mut expected_changes: Vec<(i64, u16, &[u8])> = Vec::new();
    let mut expected_out_script_sizes: Vec<usize> = Vec::with_capacity(mtot + prs.len());
    expected_out_script_sizes.resize(mtot, P2PKH_V0_PK_SCRIPT_SIZE);

    for pr in prs {
        total_in_value = total_in_value
            .checked_add(pr.input_value)
            .ok_or_else(|| "CoinJoin total input value overflow".to_string())?;
        for u in &pr.utxos {
            let key = (u.out_point.hash, u.out_point.index, u.out_point.tree);
            if !expected_inputs.insert(key) {
                return Err("duplicate outpoint across CoinJoin participants".to_string());
            }
        }
        if let Some(ch) = &pr.change {
            if ch.value <= MIN_NON_DUST_ATOMS || ch.version != 0 {
                return Err("invalid peer change output in CoinJoin".to_string());
            }
            expected_changes.push((ch.value, ch.version, ch.pk_script.as_slice()));
            expected_out_script_sizes.push(ch.pk_script.len());
        }
    }

    if tx.tx_in.len() != expected_inputs.len() {
        return Err("CoinJoin input count mismatch".to_string());
    }
    let mut seen_tx_inputs: HashSet<(Hash, u32, i8)> = HashSet::with_capacity(tx.tx_in.len());
    for inp in &tx.tx_in {
        let key = (
            inp.previous_out_point.hash,
            inp.previous_out_point.index,
            inp.previous_out_point.tree,
        );
        if !expected_inputs.contains(&key) || !seen_tx_inputs.insert(key) {
            return Err("unexpected or duplicate input in CoinJoin".to_string());
        }
    }

    let expected_out_count = mtot
        .checked_add(expected_changes.len())
        .ok_or_else(|| "CoinJoin output count overflow".to_string())?;
    if tx.tx_out.len() != expected_out_count {
        return Err("CoinJoin output count mismatch".to_string());
    }

    let mut remaining_changes = expected_changes;
    let mut mixed_out_count = 0usize;
    let mut total_out_value = 0i64;
    for out in &tx.tx_out {
        if out.value <= MIN_NON_DUST_ATOMS || out.version != 0 {
            return Err("dust or non-v0 output in CoinJoin".to_string());
        }
        total_out_value = total_out_value
            .checked_add(out.value)
            .ok_or_else(|| "CoinJoin total output value overflow".to_string())?;
        if let Some(pos) = remaining_changes.iter().position(|&(v, ver, scr)| {
            v == out.value && ver == out.version && scr == out.pk_script.as_slice()
        }) {
            remaining_changes.swap_remove(pos);
        } else if out.value == mix_amount && is_pub_key_hash_script_v0(&out.pk_script) {
            mixed_out_count += 1;
        } else {
            return Err("unexpected output in CoinJoin transaction".to_string());
        }
    }
    if !remaining_changes.is_empty() || mixed_out_count != mtot {
        return Err("CoinJoin outputs do not match expected mixed + change set".to_string());
    }

    let total_fee = total_in_value
        .checked_sub(total_out_value)
        .ok_or_else(|| "CoinJoin outputs exceed inputs".to_string())?;
    let est_size = estimate_p2pkh_v0_serialize_size(tx.tx_in.len(), &expected_out_script_sizes);
    if est_size >= MAX_MIX_TX_SERIALIZE_SIZE as usize {
        return Err("CoinJoin exceeds standard transaction size limit".to_string());
    }
    let min_fee = fee_for_serialize_size(est_size);
    let max_fee = min_fee
        .saturating_mul(MAX_RELAY_FEE_MULTIPLIER)
        .min(total_in_value / 2 + min_fee);
    if total_fee < min_fee || total_fee > max_fee {
        return Err(format!(
            "CoinJoin fee {total_fee} outside safe range [{min_fee}, {max_fee}]"
        ));
    }

    Ok(())
}

fn fee_for_serialize_size(size_bytes: usize) -> i64 {
    let kb = (size_bytes as i64).saturating_add(999) / 1000;
    kb.max(1).saturating_mul(DEFAULT_RELAY_FEE_PER_KB.0)
}

fn random_in_field() -> Result<FieldInt, String> {
    let mut raw = Zeroizing::new([0u8; 16]);
    loop {
        getrandom::fill(&mut *raw).map_err(|err| format!("CSPRNG failed: {err}"))?;
        // Mask top bit so value is strictly in [0, 2^127 - 1]; reject 0 and 2^127 - 1.
        raw[0] &= 0x7f;
        if in_field_be_bytes(&*raw) {
            let v = FieldInt::from_be_bytes(&*raw);
            if !v.is_zero() {
                return Ok(v);
            }
        }
    }
}

fn advance_prng(prng: &mut ChaCha20Prng, mut remaining: usize) {
    let mut discard = Zeroizing::new([0u8; 256]);
    while remaining > 0 {
        let step = remaining.min(discard.len());
        prng.read(&mut discard[..step]);
        remaining -= step;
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
