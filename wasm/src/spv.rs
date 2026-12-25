// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Zero-address-leakage compact-filter Web-SPV synchronizer.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet, VecDeque};

use dcroxide_chaincfg::Params;
use dcroxide_chainhash::{Hash, hash_array_x8, hash_h};
use dcroxide_gcs::{FilterV2, blockcf2};
use dcroxide_stake::TxType as StakeTxType;
use dcroxide_txscript::stdscript::extract_addrs;
use dcroxide_wire::{
    BlockHeader, BlockLocator, InvType, InvVect, MAX_BLOCK_HEADER_PAYLOAD, Message as WireMessage,
    MsgBlock, MsgGetCFsV2, MsgGetData, MsgGetHeaders, PROTOCOL_VERSION, read_message,
    write_message,
};
use purse_chain::{
    DCP0005_ACTIVE_HEIGHT_MAINNET, DCP0005_ACTIVE_HEIGHT_TESTNET3, bad_checkpoint,
    cfilter_v2_header_commitments_batch, dcp0005_merkle_root, merkle_roots,
};
use purse_store::{BirthState, Hash32, HeaderBytes};
use purse_udb::addrmgr::{EXTERNAL_BRANCH, INTERNAL_BRANCH};
use purse_udb::txstore::{
    BlockMeta, TxRecord, birth_state, extract_block_header_height, set_birth_state,
};
use serde::{Deserialize, Serialize};

use crate::wallet::{DEFAULT_ADDR_GAP_LIMIT, NetworkKind, StoreErr, WasmWallet};

/// Maximum number of block headers accepted in a single P2P `headers` message
/// (matching Decred consensus `MaxBlockHeadersPerMsg`).
pub const MAX_HEADERS_PER_MSG: usize = 2_000;

/// Maximum number of post-birthday headers staged in memory awaiting `cfiltersv2`
/// before callers must drain cfilters (prevents unbounded WASM linear-memory growth).
pub const MAX_STAGED_HEADERS: usize = 8_192;

/// Number of preceding block timestamps used to compute Median-Time-Past (MTP).
const MEDIAN_TIME_BLOCKS: usize = 11;

/// Maximum allowed block timestamp ahead of wall-clock time (2 hours, matching
/// Decred consensus `MaxTimeOffsetSeconds`).
const MAX_FUTURE_BLOCK_TIME_SECS: i64 = 2 * 60 * 60;

/// Result of ingesting a contiguous batch of 180-byte raw wire headers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderIngestResult {
    /// Number of new headers accepted and verified.
    pub accepted: usize,
    /// Updated main-chain tip height in `purse-store`.
    pub store_tip_height: u32,
    /// Highest verified header height (including headers staged awaiting `cfiltersv2`).
    pub verified_height: u32,
    /// Resolved birthday height (if resolved).
    pub birthday_height: Option<u32>,
    /// Number of staged headers awaiting GCS v2 committed filters (`>= birthday`).
    pub pending_cfilter_count: usize,
}

/// Matched block returned after local GCS v2 filter scanning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedBlock {
    /// Block height.
    pub height: u32,
    /// Display-order 64-char block hash hex.
    pub hash: String,
}

/// Result of verifying & locally scanning a `MsgCFiltersV2` batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CFilterIngestResult {
    /// Number of filters cryptographically verified and connected to `TxStore`.
    pub verified_filters: usize,
    /// Updated main-chain tip height in `TxStore`.
    pub store_tip_height: u32,
    /// Remaining staged headers still awaiting `cfiltersv2`.
    pub pending_cfilter_count: usize,
    /// Blocks whose GCS v2 filter matched a local wallet script and must be fetched.
    pub matched_blocks: Vec<MatchedBlock>,
}

/// Result of verifying & scanning a matched full consensus `MsgBlock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockScanResult {
    /// Block height.
    pub height: u32,
    /// Block hash hex.
    pub hash: String,
    /// Number of wallet-relevant transactions recorded from this block.
    pub relevant_txs: usize,
    /// Whether any account gap buffer expanded during scanning.
    pub expanded_gap: bool,
}

/// Stateful SPV coordinator holding staged post-birthday PoW-verified headers awaiting
/// their `MsgCFiltersV2` proofs from `/ws/p2p`.
#[derive(Debug)]
pub struct SpvCoordinator {
    staged_headers: BTreeMap<u32, (BlockHeader, Hash)>,
    staged_by_hash: BTreeMap<Hash, u32>,
    cfilter_cursor_height: u32,
    pending_matched_blocks: BTreeMap<u32, Hash>,
    cached_watch_scripts: Option<Vec<Vec<u8>>>,
    watch_scripts_dirty: bool,
}

impl Default for SpvCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl SpvCoordinator {
    /// Creates an empty SPV coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self {
            staged_headers: BTreeMap::new(),
            staged_by_hash: BTreeMap::new(),
            cfilter_cursor_height: 0,
            pending_matched_blocks: BTreeMap::new(),
            cached_watch_scripts: None,
            watch_scripts_dirty: true,
        }
    }

    /// Clears staged headers, pending matched blocks, watch-script cache, and resets the
    /// pipelined `getcfsv2` cursor.
    pub fn reset(&mut self) {
        self.staged_headers.clear();
        self.staged_by_hash.clear();
        self.cfilter_cursor_height = 0;
        self.pending_matched_blocks.clear();
        self.cached_watch_scripts = None;
        self.watch_scripts_dirty = true;
    }

    /// Marks the cached watch-script set dirty so the next `cfiltersv2` batch refreshes it.
    pub fn invalidate_watch_scripts(&mut self) {
        self.watch_scripts_dirty = true;
        self.cached_watch_scripts = None;
    }

    /// Resets the in-flight `getcfsv2` pipeline cursor so subsequent requests resume
    /// from the lowest unverified staged header (used on `/ws/p2p` reconnect or timeout).
    pub fn reset_cfilter_pipeline(&mut self) {
        self.cfilter_cursor_height = 0;
    }

    /// Returns the number of verified headers waiting for `MsgCFiltersV2` proofs.
    #[must_use]
    pub fn pending_cfilter_count(&self) -> usize {
        self.staged_headers.len()
    }

    /// Encodes a Decred wire `MsgGetHeaders` frame starting from `wallet`'s current tip
    /// (or highest staged verified header).
    ///
    /// # Errors
    /// Returns an error if the store cannot be read or wire encoding fails.
    pub fn encode_get_headers(&self, wallet: &WasmWallet, pver: u32) -> Result<Vec<u8>, String> {
        let mut locator = Vec::new();
        if let Some((_, (_, hash))) = self.staged_headers.iter().next_back() {
            locator.push(*hash);
        }
        {
            let mut r = wallet
                .store()
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            let (_, tip_height_i32) = wallet
                .txstore()
                .main_chain_tip(&mut r)
                .map_err(|err| format!("tip failed: {err}"))?;
            let mut h = tip_height_i32.max(0) as u32;
            let mut step = 1u32;
            for _ in 0..32 {
                if let Ok(h_i32) = i32::try_from(h)
                    && let Ok(hash32) = wallet
                        .txstore()
                        .get_main_chain_block_hash_for_height(&mut r, h_i32)
                {
                    let hash = Hash(hash32.0);
                    if !locator.contains(&hash) {
                        locator.push(hash);
                    }
                }
                if h == 0 {
                    break;
                }
                h = h.saturating_sub(step);
                if locator.len() >= 10 {
                    step = step.saturating_mul(2);
                }
            }
        }
        let msg = WireMessage::GetHeaders(MsgGetHeaders(BlockLocator {
            protocol_version: pver.min(PROTOCOL_VERSION),
            block_locator_hashes: locator,
            hash_stop: Hash::ZERO,
        }));
        write_message(
            &msg,
            pver.min(PROTOCOL_VERSION),
            wallet.network().currency_net(),
        )
        .map_err(|err| format!("failed encoding getheaders: {err}"))
    }

    /// Encodes the next `MsgGetCFsV2` batch request (up to `max_batch <= 100` staged
    /// headers, matching `dcrd`'s `MaxCFiltersV2PerBatch = 100`) starting after the
    /// pipelined cursor `cfilter_cursor_height`, advancing the cursor so callers can
    /// keep multiple non-overlapping `getcfsv2` requests in flight over `/ws/p2p`.
    /// Returns `Ok(None)` when all currently staged headers are already requested.
    ///
    /// # Errors
    /// Returns an error if wire encoding fails.
    pub fn encode_next_getcfilters_v2(
        &mut self,
        wallet: &WasmWallet,
        pver: u32,
        max_batch: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        if self.staged_headers.is_empty() {
            return Ok(None);
        }
        let cap = max_batch.clamp(1, 100);
        let start_min = self.cfilter_cursor_height.saturating_add(1);
        let mut iter = self.staged_headers.range(start_min..);
        let Some((&first_h, &(_, start_hash))) = iter.next() else {
            return Ok(None);
        };
        let mut end_h = first_h;
        let mut end_hash = start_hash;
        for (&h, &(_, hash)) in iter.take(cap - 1) {
            end_h = h;
            end_hash = hash;
        }
        let msg = WireMessage::GetCFsV2(MsgGetCFsV2 {
            start_hash,
            end_hash,
        });
        let raw = write_message(
            &msg,
            pver.min(PROTOCOL_VERSION),
            wallet.network().currency_net(),
        )
        .map_err(|err| format!("failed encoding getcfsv2: {err}"))?;
        self.cfilter_cursor_height = end_h;
        Ok(Some(raw))
    }

    /// Encodes a `MsgGetData` frame requesting full blocks for `block_hashes`.
    ///
    /// # Errors
    /// Returns an error if any hash hex is invalid or wire encoding fails.
    pub fn encode_getdata_blocks(
        wallet: &WasmWallet,
        pver: u32,
        block_hashes: &[String],
    ) -> Result<Vec<u8>, String> {
        let mut inv_list = Vec::with_capacity(block_hashes.len());
        for hex_str in block_hashes {
            let hash: Hash = hex_str
                .parse()
                .map_err(|_| format!("invalid block hash hex: {hex_str}"))?;
            inv_list.push(InvVect {
                inv_type: InvType::BLOCK,
                hash,
            });
        }
        let msg = WireMessage::GetData(MsgGetData { inv_list });
        write_message(
            &msg,
            pver.min(PROTOCOL_VERSION),
            wallet.network().currency_net(),
        )
        .map_err(|err| format!("failed encoding getdata: {err}"))
    }

    /// Verifies and ingests a contiguous buffer of `N * 180`-byte raw wire block headers.
    ///
    /// # Errors
    /// Returns an error if the batch exceeds [`MAX_HEADERS_PER_MSG`], the staged buffer
    /// exceeds [`MAX_STAGED_HEADERS`], or any header fails decoding, PoW, timestamp,
    /// checkpoint, or chain linkage checks.
    pub fn ingest_raw_headers(
        &mut self,
        wallet: &WasmWallet,
        raw_bytes: &[u8],
    ) -> Result<HeaderIngestResult, String> {
        self.ingest_raw_headers_with_now(wallet, raw_bytes, None)
    }

    /// Verifies and ingests a contiguous buffer of `N * 180`-byte raw wire block headers,
    /// additionally enforcing the `+2h` future timestamp bound when `now_unix_secs` is `Some`.
    ///
    /// # Errors
    /// Returns an error on size cap, decoding, PoW, timestamp, checkpoint, or linkage violation.
    pub fn ingest_raw_headers_with_now(
        &mut self,
        wallet: &WasmWallet,
        raw_bytes: &[u8],
        now_unix_secs: Option<i64>,
    ) -> Result<HeaderIngestResult, String> {
        if !raw_bytes.len().is_multiple_of(MAX_BLOCK_HEADER_PAYLOAD) {
            return Err(format!(
                "raw headers length {} is not a multiple of {MAX_BLOCK_HEADER_PAYLOAD}",
                raw_bytes.len()
            ));
        }
        let count = raw_bytes.len() / MAX_BLOCK_HEADER_PAYLOAD;
        if count > MAX_HEADERS_PER_MSG {
            return Err(format!(
                "header batch exceeds maximum ({count} > {MAX_HEADERS_PER_MSG})"
            ));
        }
        let mut parsed = Vec::with_capacity(count);
        for chunk in raw_bytes.as_chunks::<MAX_BLOCK_HEADER_PAYLOAD>().0 {
            let (hdr, _) = BlockHeader::from_bytes(chunk)
                .map_err(|err| format!("invalid 180-byte block header: {err}"))?;
            parsed.push((hdr, *chunk));
        }
        self.ingest_headers_with_raw(wallet, &parsed, now_unix_secs)
    }

    /// Verifies and ingests a decoded slice of [`BlockHeader`]s.
    ///
    /// # Errors
    /// Returns an error on batch cap, PoW, timestamp, checkpoint, or linkage violation.
    pub fn ingest_headers_slice(
        &mut self,
        wallet: &WasmWallet,
        headers: &[BlockHeader],
    ) -> Result<HeaderIngestResult, String> {
        self.ingest_headers_slice_with_now(wallet, headers, None)
    }

    /// Verifies and ingests a decoded slice of [`BlockHeader`]s, enforcing the `+2h`
    /// future timestamp bound when `now_unix_secs` is `Some`.
    ///
    /// # Errors
    /// Returns an error on batch cap, PoW, timestamp, checkpoint, or linkage violation.
    pub fn ingest_headers_slice_with_now(
        &mut self,
        wallet: &WasmWallet,
        headers: &[BlockHeader],
        now_unix_secs: Option<i64>,
    ) -> Result<HeaderIngestResult, String> {
        if headers.len() > MAX_HEADERS_PER_MSG {
            return Err(format!(
                "header batch exceeds maximum ({} > {MAX_HEADERS_PER_MSG})",
                headers.len()
            ));
        }
        let items: Vec<(BlockHeader, [u8; MAX_BLOCK_HEADER_PAYLOAD])> =
            headers.iter().map(|hdr| (*hdr, hdr.serialize())).collect();
        self.ingest_headers_with_raw(wallet, &items, now_unix_secs)
    }

    fn ingest_headers_with_raw(
        &mut self,
        wallet: &WasmWallet,
        headers: &[(BlockHeader, [u8; MAX_BLOCK_HEADER_PAYLOAD])],
        now_unix_secs: Option<i64>,
    ) -> Result<HeaderIngestResult, String> {
        let net = wallet.network().currency_net();
        let blake3_height = blake3_activation_height(wallet.network());
        let pow_limit_u256 = pow_limit_u256_le(wallet.params());

        let (
            mut store_tip_height,
            mut expected_height,
            mut expected_prev,
            mut birth,
            mut recent_timestamps,
        ) = {
            let mut r = wallet
                .store()
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            let (tip_hash32, tip_height_i32) = wallet
                .txstore()
                .main_chain_tip(&mut r)
                .map_err(|err| format!("tip failed: {err}"))?;
            let store_tip = tip_height_i32.max(0) as u32;
            let birth = birth_state(&mut r).map_err(|err| format!("birth read failed: {err}"))?;
            let (exp_h, exp_prev) = if let Some((&staged_h, (_, staged_hash))) =
                self.staged_headers.iter().next_back()
            {
                (staged_h.saturating_add(1), *staged_hash)
            } else {
                (store_tip.saturating_add(1), Hash(tip_hash32.0))
            };

            // Seed rolling Median-Time-Past window with up to 11 preceding timestamps.
            let mut window = VecDeque::with_capacity(MEDIAN_TIME_BLOCKS);
            if exp_h > 0 {
                let last_parent = exp_h - 1;
                let first_parent = last_parent.saturating_sub((MEDIAN_TIME_BLOCKS - 1) as u32);
                for h in first_parent..=last_parent {
                    if let Some((staged_hdr, _)) = self.staged_headers.get(&h) {
                        window.push_back(i64::from(staged_hdr.timestamp));
                    } else if let Ok(h_i32) = i32::try_from(h)
                        && let Ok(ts) = wallet
                            .txstore()
                            .get_main_chain_block_header_time_for_height(&mut r, h_i32)
                    {
                        window.push_back(ts);
                    }
                }
            }
            (store_tip, exp_h, exp_prev, birth, window)
        };

        let mut accepted = 0usize;
        let mut pre_birthday_batch: Vec<([u8; MAX_BLOCK_HEADER_PAYLOAD], Hash)> = Vec::new();
        let mut resolved_birth_update: Option<BirthState> = None;

        // Filter candidates >= expected_height and compute block hashes 8 at a time
        // with multi-buffer BLAKE-256 directly from the raw 180-byte headers.
        let candidates: Vec<&(BlockHeader, [u8; MAX_BLOCK_HEADER_PAYLOAD])> = headers
            .iter()
            .filter(|(hdr, _)| hdr.height >= expected_height)
            .collect();
        let raw_headers: Vec<[u8; MAX_BLOCK_HEADER_PAYLOAD]> =
            candidates.iter().map(|(_, raw)| *raw).collect();
        let mut block_hashes = Vec::with_capacity(raw_headers.len());
        let (chunks, rem) = raw_headers.as_chunks::<8>();
        for chunk in chunks {
            block_hashes.extend_from_slice(&hash_array_x8(chunk));
        }
        for raw in rem {
            block_hashes.push(hash_h(raw));
        }

        for ((hdr, raw), block_hash) in candidates
            .into_iter()
            .map(|(h, _)| h)
            .zip(raw_headers)
            .zip(block_hashes)
        {
            if hdr.height != expected_height {
                return Err(format!(
                    "non-contiguous header height {} (expected {expected_height})",
                    hdr.height
                ));
            }
            if hdr.prev_block != expected_prev {
                return Err(format!(
                    "header {} prev_block {} does not link to tip {expected_prev}",
                    hdr.height, hdr.prev_block
                ));
            }

            if bad_checkpoint(
                net,
                &block_hash,
                i32::try_from(hdr.height).map_err(|_| "header height overflow".to_string())?,
            ) {
                return Err(format!(
                    "header {} ({block_hash}) violated hardcoded checkpoint",
                    hdr.height
                ));
            }
            verify_header_pow(
                hdr,
                &raw,
                block_hash,
                wallet.network(),
                blake3_height,
                pow_limit_u256,
            )?;

            if hdr.height > 0 {
                let ts = i64::from(hdr.timestamp);
                if ts <= 0 {
                    return Err(format!("header {} has invalid zero timestamp", hdr.height));
                }
                if let Some(mtp) = median_timestamp(&recent_timestamps)
                    && ts <= mtp
                {
                    return Err(format!(
                        "header {} timestamp {ts} is not greater than median-time-past {mtp}",
                        hdr.height
                    ));
                }
                if let Some(now) = now_unix_secs
                    && ts > now.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS)
                {
                    return Err(format!(
                        "header {} timestamp {ts} is more than 2 hours in the future",
                        hdr.height
                    ));
                }
                if recent_timestamps.len() >= MEDIAN_TIME_BLOCKS {
                    recent_timestamps.pop_front();
                }
                recent_timestamps.push_back(ts);
            }

            if let Some(ref mut b) = birth
                && b.set_from_time
                && !b.set_from_height
                && i64::from(hdr.timestamp) >= b.time
            {
                b.set_from_height = true;
                b.set_from_time = false;
                b.height = hdr.height;
                b.hash = Hash32(block_hash.0);
                resolved_birth_update = Some(*b);
            }

            let is_below_birthday = match birth {
                Some(b) if b.set_from_height => hdr.height < b.height,
                Some(b) if b.set_from_time => i64::from(hdr.timestamp) < b.time,
                _ => false,
            };

            if is_below_birthday && self.staged_headers.is_empty() {
                pre_birthday_batch.push((raw, block_hash));
                store_tip_height = hdr.height;
            } else {
                if self.staged_headers.len() >= MAX_STAGED_HEADERS {
                    if accepted == 0 {
                        return Err(format!(
                            "staged header buffer full ({MAX_STAGED_HEADERS}); ingest cfilters before sending more headers"
                        ));
                    }
                    break;
                }
                self.staged_headers.insert(hdr.height, (*hdr, block_hash));
                self.staged_by_hash.insert(block_hash, hdr.height);
            }

            expected_prev = block_hash;
            expected_height = expected_height.saturating_add(1);
            accepted += 1;
        }

        if !pre_birthday_batch.is_empty() || resolved_birth_update.is_some() {
            wallet
                .store()
                .update(|tx| -> Result<(), StoreErr> {
                    for (raw_bytes, hash) in &pre_birthday_batch {
                        let raw = HeaderBytes(*raw_bytes);
                        let h32 = Hash32(hash.0);
                        wallet.txstore().extend_main_chain(tx, &raw, &h32, None)?;
                    }
                    if let Some((_, last_hash)) = pre_birthday_batch.last() {
                        let h32 = Hash32(last_hash.0);
                        wallet
                            .txstore()
                            .update_processed_txs_block_marker(tx, &h32)?;
                    }
                    if let Some(ref b) = resolved_birth_update {
                        set_birth_state(tx, b)?;
                    }
                    Ok(())
                })
                .map_err(|err| format!("failed committing verified header batch: {}", err.0))?;
        }

        let birthday_height = birth.and_then(|b| b.set_from_height.then_some(b.height));
        let verified_height = self
            .staged_headers
            .keys()
            .next_back()
            .copied()
            .unwrap_or(store_tip_height);

        Ok(HeaderIngestResult {
            accepted,
            store_tip_height,
            verified_height,
            birthday_height,
            pending_cfilter_count: self.staged_headers.len(),
        })
    }

    /// Decodes a binary Decred P2P `CFiltersV2` or `CFilterV2` wire frame, verifies every
    /// filter's Merkle header commitment proof against the PoW-verified `BlockHeader`,
    /// connects verified `(header, filter)` pairs to `TxStore`, and matches the wallet's
    /// local watch scripts inside WASM.
    ///
    /// # Errors
    /// Returns an error if decoding fails or any filter fails cryptographic header
    /// commitment verification.
    pub fn ingest_cfilters_wire(
        &mut self,
        wallet: &WasmWallet,
        wire_frame: &[u8],
        pver: u32,
    ) -> Result<CFilterIngestResult, String> {
        let net = wallet.network().currency_net();
        let (msg, _) = read_message(wire_frame, pver.min(PROTOCOL_VERSION), net)
            .map_err(|err| format!("invalid cfilters wire frame: {err}"))?;
        let cf_list = match msg {
            WireMessage::CFiltersV2(batch) => batch.cfilters,
            WireMessage::CFilterV2(single) => vec![single],
            other => {
                return Err(format!(
                    "expected cfiltersv2/cfilterv2 wire message, got {}",
                    other.command()
                ));
            }
        };
        self.ingest_cfilters_slice(wallet, &cf_list)
    }

    /// Verifies and locally scans decoded `MsgCFilterV2` entries against staged headers.
    ///
    /// # Errors
    /// Returns an error if any filter proof is invalid or database updates fail.
    pub fn ingest_cfilters_slice(
        &mut self,
        wallet: &WasmWallet,
        cfilters: &[dcroxide_wire::MsgCFilterV2],
    ) -> Result<CFilterIngestResult, String> {
        let net = wallet.network().currency_net();

        let mut seen_heights: HashSet<u32> = HashSet::with_capacity(cfilters.len());
        let mut decoded: Vec<(u32, BlockHeader, &dcroxide_wire::MsgCFilterV2, FilterV2)> =
            Vec::with_capacity(cfilters.len());

        for cf in cfilters {
            let Some(&height) = self.staged_by_hash.get(&cf.block_hash) else {
                continue;
            };
            if !seen_heights.insert(height) {
                continue;
            }
            let Some((hdr, _)) = self.staged_headers.get(&height).copied() else {
                continue;
            };

            let filter = FilterV2::from_bytes(blockcf2::B, blockcf2::M, &cf.data)
                .map_err(|err| format!("corrupt GCS v2 filter at height {height}: {err}"))?;
            decoded.push((height, hdr, cf, filter));
        }

        if decoded.is_empty() {
            let mut r = wallet
                .store()
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            let (_, tip_h_i32) = wallet
                .txstore()
                .main_chain_tip(&mut r)
                .map_err(|err| format!("tip failed: {err}"))?;
            return Ok(CFilterIngestResult {
                verified_filters: 0,
                store_tip_height: tip_h_i32.max(0) as u32,
                pending_cfilter_count: self.staged_headers.len(),
                matched_blocks: Vec::new(),
            });
        }

        let commitment_items: Vec<(&BlockHeader, &FilterV2, u32, &[Hash])> = decoded
            .iter()
            .map(|(_, hdr, cf, filter)| (hdr, filter, cf.proof_index, cf.proof_hashes.as_slice()))
            .collect();
        if let Err((idx, err)) = cfilter_v2_header_commitments_batch(net, &commitment_items) {
            let height = decoded[idx].0;
            return Err(format!(
                "SECURITY: cfilter v2 header commitment proof failed at height {height}: {err}"
            ));
        }

        if self.watch_scripts_dirty || self.cached_watch_scripts.is_none() {
            self.cached_watch_scripts = Some(wallet.collect_watch_scripts()?);
            self.watch_scripts_dirty = false;
        }
        let watch_scripts = self.cached_watch_scripts.as_deref().unwrap_or(&[]);
        let script_slices: Vec<&[u8]> = watch_scripts.iter().map(Vec::as_slice).collect();

        let mut verified_entries: Vec<(u32, BlockHeader, Hash, FilterV2, bool)> =
            Vec::with_capacity(decoded.len());
        for (height, hdr, cf, filter) in decoded {
            let key = blockcf2::key(&hdr.merkle_root);
            let matched = !script_slices.is_empty() && filter.matches_any(key, &script_slices);
            verified_entries.push((height, hdr, cf.block_hash, filter, matched));
        }

        verified_entries.sort_by_key(|(h, _, _, _, _)| *h);

        let mut matched_blocks = Vec::new();
        let mut connected_entries: Vec<(u32, Hash)> = Vec::new();
        let mut newly_matched: Vec<(u32, Hash)> = Vec::new();
        let has_prior_pending_matched = !self.pending_matched_blocks.is_empty();
        let mut final_tip_height = 0u32;

        wallet
            .store()
            .update(|tx| -> Result<(), StoreErr> {
                let (_, mut tip_h_i32) = wallet.txstore().main_chain_tip(tx)?;
                for (height, hdr, hash, filter, matched) in &verified_entries {
                    if *height != (tip_h_i32.max(0) as u32).saturating_add(1) {
                        continue;
                    }
                    let raw = HeaderBytes(hdr.serialize());
                    let h32 = Hash32(hash.0);
                    wallet
                        .txstore()
                        .extend_main_chain(tx, &raw, &h32, Some(filter.bytes()))?;
                    if !*matched && !has_prior_pending_matched && matched_blocks.is_empty() {
                        wallet
                            .txstore()
                            .update_processed_txs_block_marker(tx, &h32)?;
                    }
                    if *matched {
                        newly_matched.push((*height, *hash));
                        matched_blocks.push(MatchedBlock {
                            height: *height,
                            hash: hash.to_string(),
                        });
                    }
                    tip_h_i32 = i32::try_from(*height)
                        .map_err(|_| StoreErr("block height exceeds i32::MAX".to_string()))?;
                    connected_entries.push((*height, *hash));
                }
                final_tip_height = tip_h_i32.max(0) as u32;
                Ok(())
            })
            .map_err(|err| format!("failed connecting verified cfilters: {}", err.0))?;

        let connected = connected_entries.len();
        for (height, hash) in connected_entries {
            self.staged_headers.remove(&height);
            self.staged_by_hash.remove(&hash);
        }
        for (height, hash) in newly_matched {
            self.pending_matched_blocks.insert(height, hash);
        }

        Ok(CFilterIngestResult {
            verified_filters: connected,
            store_tip_height: final_tip_height,
            pending_cfilter_count: self.staged_headers.len(),
            matched_blocks,
        })
    }

    /// Verifies and scans a matched full consensus `MsgBlock` byte buffer using coordinator
    /// tracking so out-of-order blocks never jump `processed_txs_block_marker` past earlier
    /// unfetched matched blocks and watch scripts invalidate on gap expansion.
    ///
    /// # Errors
    /// Returns an error if the block is malformed, not on the verified main chain, fails
    /// Merkle root verification, or database updates fail.
    pub fn ingest_matched_block_bytes_tracked(
        &mut self,
        wallet: &WasmWallet,
        raw_block_bytes: &[u8],
    ) -> Result<BlockScanResult, String> {
        let (block, consumed) = MsgBlock::from_bytes(raw_block_bytes)
            .map_err(|err| format!("invalid raw MsgBlock bytes: {err}"))?;
        if consumed != raw_block_bytes.len() {
            return Err("trailing bytes after MsgBlock".to_string());
        }
        self.ingest_matched_block_tracked(wallet, &block)
    }

    /// Verifies and scans a decoded [`MsgBlock`] using coordinator state.
    ///
    /// # Errors
    /// Returns an error if the block is not in the verified main chain, fails Merkle
    /// verification, or database updates fail.
    pub fn ingest_matched_block_tracked(
        &mut self,
        wallet: &WasmWallet,
        block: &MsgBlock,
    ) -> Result<BlockScanResult, String> {
        let height = block.header.height;
        let block_hash = block.header.block_hash();
        let next_earliest_pending = self
            .pending_matched_blocks
            .keys()
            .copied()
            .find(|&h| h != height);

        let res = Self::ingest_matched_block_inner(
            wallet,
            block,
            block_hash,
            Some(next_earliest_pending),
        )?;
        self.pending_matched_blocks.remove(&height);
        if res.expanded_gap || res.relevant_txs > 0 {
            self.invalidate_watch_scripts();
        }
        Ok(res)
    }

    /// Verifies and scans a matched full consensus `MsgBlock` byte buffer.
    ///
    /// # Errors
    /// Returns an error if the block is malformed, not in the wallet's main chain, fails
    /// Merkle root verification against its header, or database updates fail.
    pub fn ingest_matched_block_bytes(
        wallet: &WasmWallet,
        raw_block_bytes: &[u8],
    ) -> Result<BlockScanResult, String> {
        let (block, consumed) = MsgBlock::from_bytes(raw_block_bytes)
            .map_err(|err| format!("invalid raw MsgBlock bytes: {err}"))?;
        if consumed != raw_block_bytes.len() {
            return Err("trailing bytes after MsgBlock".to_string());
        }
        Self::ingest_matched_block(wallet, &block)
    }

    /// Verifies and scans a decoded [`MsgBlock`] against `wallet`.
    ///
    /// # Errors
    /// Returns an error if the block is not in the wallet's main chain, fails Merkle
    /// verification, or store updates fail.
    pub fn ingest_matched_block(
        wallet: &WasmWallet,
        block: &MsgBlock,
    ) -> Result<BlockScanResult, String> {
        let block_hash = block.header.block_hash();
        Self::ingest_matched_block_inner(wallet, block, block_hash, None)
    }

    fn ingest_matched_block_inner(
        wallet: &WasmWallet,
        block: &MsgBlock,
        block_hash: Hash,
        tracked_next_pending: Option<Option<u32>>,
    ) -> Result<BlockScanResult, String> {
        let height = block.header.height;
        let height_i32 =
            i32::try_from(height).map_err(|_| format!("block height {height} exceeds i32::MAX"))?;
        let h32 = Hash32(block_hash.0);

        // Verify main-chain membership BEFORE performing expensive Merkle verification
        // or opening a write transaction.
        {
            let mut r = wallet
                .store()
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            let main_hash = wallet
                .txstore()
                .get_main_chain_block_hash_for_height(&mut r, height_i32)
                .map_err(|_| {
                    format!("block {height} ({block_hash}) is not in wallet main chain")
                })?;
            if main_hash != h32 {
                return Err(format!(
                    "block {height} hash {block_hash} does not match verified main chain"
                ));
            }
        }

        let dcp0005_height = match wallet.network() {
            NetworkKind::Mainnet => DCP0005_ACTIVE_HEIGHT_MAINNET,
            NetworkKind::Testnet3 => DCP0005_ACTIVE_HEIGHT_TESTNET3,
            NetworkKind::Simnet => 0,
        };
        if i64::from(height) >= i64::from(dcp0005_height) {
            dcp0005_merkle_root(block).map_err(|err| {
                format!("block {height} failed DCP-0005 merkle verification: {err}")
            })?;
        } else {
            merkle_roots(block)
                .map_err(|err| format!("block {height} failed merkle root verification: {err}"))?;
        }

        let header_bytes = HeaderBytes(block.header.serialize());
        let block_meta = BlockMeta::from_header(&h32, &header_bytes);
        let received_ts = i64::from(block.header.timestamp);

        let mut relevant_txs = 0usize;
        let mut expanded_gap = false;

        wallet
            .store()
            .update(|tx| -> Result<(), StoreErr> {
                let mut unspent_ops: HashSet<(Hash, u32, i8)> = wallet
                    .txstore()
                    .unspent_outputs(tx)?
                    .into_iter()
                    .map(|c| (Hash(c.outpoint.hash.0), c.outpoint.index, c.outpoint.tree))
                    .collect();

                // Scan regular transactions BEFORE stake transactions (matching Decred
                // consensus execution semantics so same-block stake spends see regular outputs).
                let all_txs = block.transactions.iter().chain(block.stransactions.iter());
                let mut gap_targets: BTreeMap<(u32, u32), u32> = BTreeMap::new();

                for msg_tx in all_txs {
                    let spends_mine = msg_tx.tx_in.iter().any(|inp| {
                        unspent_ops.contains(&(
                            inp.previous_out_point.hash,
                            inp.previous_out_point.index,
                            inp.previous_out_point.tree,
                        ))
                    });

                    let mut matching_outputs: Vec<(
                        u32,
                        u32,
                        bool,
                        Option<u32>,
                        dcroxide_txscript::stdaddr::Address,
                    )> = Vec::new();
                    for (vout, out) in msg_tx.tx_out.iter().enumerate() {
                        let (_, addrs) =
                            extract_addrs(out.version, &out.pk_script, wallet.params());
                        for addr in addrs {
                            if let Ok(managed) = wallet.manager().address(tx, &addr) {
                                matching_outputs.push((
                                    vout as u32,
                                    managed.account(),
                                    managed.internal(),
                                    managed.index(),
                                    addr,
                                ));
                                break;
                            }
                        }
                    }

                    if !spends_mine && matching_outputs.is_empty() {
                        continue;
                    }

                    let rec = TxRecord::from_msg_tx(msg_tx.clone(), received_ts)?;
                    wallet.txstore().insert_mined_tx(tx, &rec, &h32)?;

                    for inp in &msg_tx.tx_in {
                        unspent_ops.remove(&(
                            inp.previous_out_point.hash,
                            inp.previous_out_point.index,
                            inp.previous_out_point.tree,
                        ));
                    }

                    for (vout, acct, is_change, idx_opt, addr) in matching_outputs {
                        wallet.txstore().add_credit(
                            tx,
                            &rec,
                            Some(&block_meta),
                            vout,
                            is_change,
                            acct,
                        )?;
                        let tree = if rec.tx_type() == StakeTxType::Regular {
                            dcroxide_wire::TX_TREE_REGULAR
                        } else {
                            dcroxide_wire::TX_TREE_STAKE
                        };
                        unspent_ops.insert((Hash(rec.hash().0), vout, tree));

                        let _ = wallet.manager().mark_used(tx, &addr);
                        if let Some(idx) = idx_opt {
                            let branch = if is_change {
                                INTERNAL_BRANCH
                            } else {
                                EXTERNAL_BRANCH
                            };
                            let target_idx = idx.saturating_add(DEFAULT_ADDR_GAP_LIMIT);
                            gap_targets
                                .entry((acct, branch))
                                .and_modify(|cur| *cur = (*cur).max(target_idx))
                                .or_insert(target_idx);
                        }
                    }
                    relevant_txs += 1;
                }

                for ((acct, branch), target_idx) in gap_targets {
                    let _ = wallet
                        .manager()
                        .sync_account_to_addr_index(tx, acct, target_idx, branch);
                    expanded_gap = true;
                }

                // Never jump `processed_txs_block_marker` past an earlier unfetched matched block.
                match tracked_next_pending {
                    Some(None) => {
                        let (tip_hash32, _) = wallet.txstore().main_chain_tip(tx)?;
                        wallet
                            .txstore()
                            .update_processed_txs_block_marker(tx, &tip_hash32)?;
                    }
                    Some(Some(earliest_other)) => {
                        if earliest_other > height {
                            let safe_h = i32::try_from(earliest_other - 1).unwrap_or(height_i32);
                            if let Ok(safe_hash) = wallet
                                .txstore()
                                .get_main_chain_block_hash_for_height(tx, safe_h)
                            {
                                wallet
                                    .txstore()
                                    .update_processed_txs_block_marker(tx, &safe_hash)?;
                            }
                        }
                    }
                    None => {
                        let marker_hash = wallet.txstore().processed_txs_block_marker(tx)?;
                        let marker_height = wallet
                            .txstore()
                            .get_block_header(tx, &marker_hash)
                            .map(|hdr| extract_block_header_height(&hdr))
                            .unwrap_or(-1);
                        if height_i32 == marker_height.saturating_add(1) {
                            wallet
                                .txstore()
                                .update_processed_txs_block_marker(tx, &h32)?;
                        }
                    }
                }
                Ok(())
            })
            .map_err(|err| format!("failed scanning matched block {height}: {}", err.0))?;

        Ok(BlockScanResult {
            height,
            hash: block_hash.to_string(),
            relevant_txs,
            expanded_gap,
        })
    }

    /// Rolls the wallet's main chain back to `keep_height`.
    ///
    /// # Errors
    /// Returns an error if `keep_height` overflows `i32` or the store rollback fails.
    pub fn rollback_to(&mut self, wallet: &WasmWallet, keep_height: u32) -> Result<(), String> {
        let target = keep_height
            .checked_add(1)
            .and_then(|h| i32::try_from(h).ok())
            .ok_or_else(|| format!("rollback height {keep_height} is out of range"))?;
        self.reset();
        wallet
            .store()
            .update(|tx| -> Result<(), StoreErr> {
                let _ = wallet.txstore().rollback(tx, target)?;
                Ok(())
            })
            .map_err(|err| format!("rollback to height {keep_height} failed: {}", err.0))
    }
}

fn blake3_activation_height(network: NetworkKind) -> u32 {
    match network {
        NetworkKind::Mainnet => 794_368,
        NetworkKind::Testnet3 => 1_319_488,
        NetworkKind::Simnet => u32::MAX,
    }
}

fn median_timestamp(window: &VecDeque<i64>) -> Option<i64> {
    if window.is_empty() {
        return None;
    }
    let mut sorted: Vec<i64> = window.iter().copied().collect();
    sorted.sort_unstable();
    Some(sorted[sorted.len() / 2])
}

fn pow_limit_u256_le(params: &Params) -> [u64; 4] {
    let mut be = [0u8; 32];
    let src = params.pow_limit.to_be_bytes();
    let copy_len = src.len().min(32);
    be[32 - copy_len..].copy_from_slice(&src[src.len() - copy_len..]);
    let mut le = [0u8; 32];
    for i in 0..32 {
        le[i] = be[31 - i];
    }
    [
        u64::from_le_bytes([le[0], le[1], le[2], le[3], le[4], le[5], le[6], le[7]]),
        u64::from_le_bytes([le[8], le[9], le[10], le[11], le[12], le[13], le[14], le[15]]),
        u64::from_le_bytes([
            le[16], le[17], le[18], le[19], le[20], le[21], le[22], le[23],
        ]),
        u64::from_le_bytes([
            le[24], le[25], le[26], le[27], le[28], le[29], le[30], le[31],
        ]),
    ]
}

fn verify_header_pow(
    hdr: &BlockHeader,
    raw_header: &[u8; MAX_BLOCK_HEADER_PAYLOAD],
    block_hash: Hash,
    network: NetworkKind,
    blake3_height: u32,
    pow_limit_u256: [u64; 4],
) -> Result<(), String> {
    if hdr.height == 0 {
        return Ok(());
    }
    let target = compact_to_u256_le(hdr.bits).ok_or_else(|| {
        format!(
            "header {} has invalid or out-of-range PoW target bits 0x{:08x}",
            hdr.height, hdr.bits
        )
    })?;
    if u256_le_cmp(target, pow_limit_u256) == Ordering::Greater {
        return Err(format!(
            "header {} PoW target bits 0x{:08x} exceed network pow_limit",
            hdr.height, hdr.bits
        ));
    }
    if network == NetworkKind::Simnet {
        return Ok(());
    }
    let pow_hash = if hdr.height >= blake3_height {
        BlockHeader::pow_hash_v2_of(raw_header)
    } else {
        block_hash
    };
    if u256_le_cmp(hash_to_u256_le(&pow_hash), target) == Ordering::Greater {
        return Err(format!(
            "header {} PoW hash {pow_hash} exceeds target bits 0x{:08x}",
            hdr.height, hdr.bits
        ));
    }
    Ok(())
}

#[inline]
fn hash_to_u256_le(hash: &Hash) -> [u64; 4] {
    let b = &hash.0;
    [
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

#[inline]
fn u256_le_cmp(a: [u64; 4], b: [u64; 4]) -> Ordering {
    a[3].cmp(&b[3])
        .then_with(|| a[2].cmp(&b[2]))
        .then_with(|| a[1].cmp(&b[1]))
        .then_with(|| a[0].cmp(&b[0]))
}

#[inline]
fn compact_to_u256_le(compact: u32) -> Option<[u64; 4]> {
    if compact & 0x0080_0000 != 0 {
        return None;
    }
    let mantissa = compact & 0x007f_ffff;
    if mantissa == 0 {
        return None;
    }
    let exponent = compact >> 24;
    if exponent <= 3 {
        let shift = 8u32.wrapping_mul(3u32.wrapping_sub(exponent));
        let val = mantissa >> shift;
        if val == 0 {
            return None;
        }
        return Some([u64::from(val), 0, 0, 0]);
    }
    if exponent > 32 {
        return None;
    }
    let bit_shift = 8u32.wrapping_mul(exponent.wrapping_sub(3));
    let word = (bit_shift >> 6) as usize;
    let rem = bit_shift & 63;
    let mut out = [0u64; 4];
    let m = u64::from(mantissa);
    out[word] = m << rem;
    if rem > 41 && word < 3 {
        out[word.wrapping_add(1)] = m >> (64u32.wrapping_sub(rem));
    }
    Some(out)
}
