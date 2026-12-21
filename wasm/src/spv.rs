// Copyright (c) 2026 The Decred Koban developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Zero-address-leakage compact-filter Web-SPV synchronizer.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use dcroxide_chainhash::{Hash, hash_array_x8, hash_h};
use dcroxide_gcs::{FilterV2, blockcf2};
use dcroxide_stake::TxType as StakeTxType;
use dcroxide_standalone::{compact_to_big, hash_to_big};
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
use purse_udb::txstore::{BlockMeta, TxRecord, birth_state, set_birth_state};
use serde::{Deserialize, Serialize};

use crate::wallet::{DEFAULT_ADDR_GAP_LIMIT, NetworkKind, StoreErr, WasmWallet};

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
#[derive(Debug, Default)]
pub struct SpvCoordinator {
    staged_headers: BTreeMap<u32, (BlockHeader, Hash)>,
    staged_by_hash: BTreeMap<Hash, u32>,
    cfilter_cursor_height: u32,
}

impl SpvCoordinator {
    /// Creates an empty SPV coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears staged headers and resets the pipelined `getcfsv2` cursor.
    pub fn reset(&mut self) {
        self.staged_headers.clear();
        self.staged_by_hash.clear();
        self.cfilter_cursor_height = 0;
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
                if let Ok(hash32) = wallet
                    .txstore()
                    .get_main_chain_block_hash_for_height(&mut r, h as i32)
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
    /// Returns an error if any header fails decoding, PoW verification, checkpoint checks,
    /// or chain linkage.
    pub fn ingest_raw_headers(
        &mut self,
        wallet: &WasmWallet,
        raw_bytes: &[u8],
    ) -> Result<HeaderIngestResult, String> {
        if !raw_bytes.len().is_multiple_of(MAX_BLOCK_HEADER_PAYLOAD) {
            return Err(format!(
                "raw headers length {} is not a multiple of {MAX_BLOCK_HEADER_PAYLOAD}",
                raw_bytes.len()
            ));
        }
        let mut parsed = Vec::with_capacity(raw_bytes.len() / MAX_BLOCK_HEADER_PAYLOAD);
        for chunk in raw_bytes.as_chunks::<MAX_BLOCK_HEADER_PAYLOAD>().0 {
            let (hdr, _) = BlockHeader::from_bytes(chunk)
                .map_err(|err| format!("invalid 180-byte block header: {err}"))?;
            parsed.push(hdr);
        }
        self.ingest_headers_slice(wallet, &parsed)
    }

    /// Verifies and ingests a decoded slice of [`BlockHeader`]s.
    ///
    /// # Errors
    /// Returns an error on PoW, checkpoint, or linkage violation.
    pub fn ingest_headers_slice(
        &mut self,
        wallet: &WasmWallet,
        headers: &[BlockHeader],
    ) -> Result<HeaderIngestResult, String> {
        let net = wallet.network().currency_net();
        let blake3_height = blake3_activation_height(wallet.network());

        let (mut expected_height, mut expected_prev, mut birth) = {
            let mut r = wallet
                .store()
                .read()
                .map_err(|err| format!("read tx failed: {err}"))?;
            let (tip_hash32, tip_height_i32) = wallet
                .txstore()
                .main_chain_tip(&mut r)
                .map_err(|err| format!("tip failed: {err}"))?;
            let birth = birth_state(&mut r).map_err(|err| format!("birth read failed: {err}"))?;
            if let Some((&staged_h, (_, staged_hash))) = self.staged_headers.iter().next_back() {
                (staged_h.saturating_add(1), *staged_hash, birth)
            } else {
                (
                    (tip_height_i32.max(0) as u32).saturating_add(1),
                    Hash(tip_hash32.0),
                    birth,
                )
            }
        };

        let mut accepted = 0usize;
        let mut pre_birthday_batch: Vec<([u8; MAX_BLOCK_HEADER_PAYLOAD], Hash)> = Vec::new();
        let mut resolved_birth_update: Option<BirthState> = None;

        // Collect candidate headers >= expected_height, serialize each once, and compute
        // block hashes 8 at a time with multi-buffer BLAKE-256.
        let candidates: Vec<&BlockHeader> = headers
            .iter()
            .filter(|hdr| hdr.height >= expected_height)
            .collect();
        let raw_headers: Vec<[u8; MAX_BLOCK_HEADER_PAYLOAD]> =
            candidates.iter().map(|hdr| hdr.serialize()).collect();
        let mut block_hashes = Vec::with_capacity(raw_headers.len());
        let (chunks, rem) = raw_headers.as_chunks::<8>();
        for chunk in chunks {
            block_hashes.extend_from_slice(&hash_array_x8(chunk));
        }
        for raw in rem {
            block_hashes.push(hash_h(raw));
        }

        for ((hdr, raw), block_hash) in candidates.into_iter().zip(raw_headers).zip(block_hashes) {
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

            if bad_checkpoint(net, &block_hash, hdr.height as i32) {
                return Err(format!(
                    "header {} ({block_hash}) violated hardcoded checkpoint",
                    hdr.height
                ));
            }
            verify_header_pow(hdr, &raw, block_hash, wallet.network(), blake3_height)?;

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
            } else {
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

        let (store_tip_height, _, birthday_height, _) = wallet.chain_state()?;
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
    /// Returns an error if any filter proof is invalid or out of sequence.
    pub fn ingest_cfilters_slice(
        &mut self,
        wallet: &WasmWallet,
        cfilters: &[dcroxide_wire::MsgCFilterV2],
    ) -> Result<CFilterIngestResult, String> {
        let net = wallet.network().currency_net();
        let watch_scripts = wallet.collect_watch_scripts()?;
        let script_slices: Vec<&[u8]> = watch_scripts.iter().map(Vec::as_slice).collect();

        let mut decoded: Vec<(u32, BlockHeader, &dcroxide_wire::MsgCFilterV2, FilterV2)> =
            Vec::with_capacity(cfilters.len());

        for cf in cfilters {
            let Some(&height) = self.staged_by_hash.get(&cf.block_hash) else {
                continue;
            };
            let Some((hdr, _)) = self.staged_headers.get(&height).copied() else {
                continue;
            };

            let filter = FilterV2::from_bytes(blockcf2::B, blockcf2::M, &cf.data)
                .map_err(|err| format!("corrupt GCS v2 filter at height {height}: {err}"))?;
            decoded.push((height, hdr, cf, filter));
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

        let mut verified_entries: Vec<(u32, BlockHeader, Hash, Vec<u8>, bool)> =
            Vec::with_capacity(decoded.len());
        for (height, hdr, cf, filter) in decoded {
            let key = blockcf2::key(&hdr.merkle_root);
            let matched = !script_slices.is_empty() && filter.matches_any(key, &script_slices);
            verified_entries.push((height, hdr, cf.block_hash, cf.data.clone(), matched));
        }

        verified_entries.sort_by_key(|(h, _, _, _, _)| *h);

        let mut matched_blocks = Vec::new();
        let mut connected = 0usize;

        if !verified_entries.is_empty() {
            wallet
                .store()
                .update(|tx| -> Result<(), StoreErr> {
                    let (_, mut tip_h_i32) = wallet.txstore().main_chain_tip(tx)?;
                    for (height, hdr, hash, filter_bytes, matched) in &verified_entries {
                        if *height != (tip_h_i32.max(0) as u32).saturating_add(1) {
                            continue;
                        }
                        let raw = HeaderBytes(hdr.serialize());
                        let h32 = Hash32(hash.0);
                        wallet.txstore().extend_main_chain(
                            tx,
                            &raw,
                            &h32,
                            Some(filter_bytes.as_slice()),
                        )?;
                        if !*matched && matched_blocks.is_empty() {
                            wallet
                                .txstore()
                                .update_processed_txs_block_marker(tx, &h32)?;
                        }
                        if *matched {
                            matched_blocks.push(MatchedBlock {
                                height: *height,
                                hash: hash.to_string(),
                            });
                        }
                        tip_h_i32 = *height as i32;
                        connected += 1;
                    }
                    Ok(())
                })
                .map_err(|err| format!("failed connecting verified cfilters: {}", err.0))?;

            for (height, _, hash, _, _) in verified_entries.into_iter().take(connected) {
                self.staged_headers.remove(&height);
                self.staged_by_hash.remove(&hash);
            }
        }

        let (store_tip_height, _, _, _) = wallet.chain_state()?;
        Ok(CFilterIngestResult {
            verified_filters: connected,
            store_tip_height,
            pending_cfilter_count: self.staged_headers.len(),
            matched_blocks,
        })
    }

    /// Verifies and scans a matched full consensus `MsgBlock` byte buffer.
    ///
    /// # Errors
    /// Returns an error if the block is malformed, fails Merkle root verification against
    /// its header, or database updates fail.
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
    /// Returns an error if Merkle verification or store updates fail.
    pub fn ingest_matched_block(
        wallet: &WasmWallet,
        block: &MsgBlock,
    ) -> Result<BlockScanResult, String> {
        let height = block.header.height;
        let block_hash = block.header.block_hash();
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
        let h32 = Hash32(block_hash.0);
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

                let all_txs = block.stransactions.iter().chain(block.transactions.iter());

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
                        dcroxide_txscript::stdaddr::Address,
                    )> = Vec::new();
                    for (vout, out) in msg_tx.tx_out.iter().enumerate() {
                        let (_, addrs) =
                            extract_addrs(out.version, &out.pk_script, wallet.params());
                        for addr in addrs {
                            if let Ok(acct) = wallet.manager().addr_account(tx, &addr) {
                                let is_change = wallet
                                    .manager()
                                    .address(tx, &addr)
                                    .map(|m| m.internal())
                                    .unwrap_or(false);
                                matching_outputs.push((vout as u32, acct, is_change, addr));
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

                    for (vout, acct, is_change, addr) in matching_outputs {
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
                        if let Ok(managed) = wallet.manager().address(tx, &addr)
                            && let Some(idx) = managed.index()
                        {
                            let branch = if is_change {
                                INTERNAL_BRANCH
                            } else {
                                EXTERNAL_BRANCH
                            };
                            let target_idx = idx.saturating_add(DEFAULT_ADDR_GAP_LIMIT);
                            let _ = wallet
                                .manager()
                                .sync_account_to_addr_index(tx, acct, target_idx, branch);
                            expanded_gap = true;
                        }
                    }
                    relevant_txs += 1;
                }

                wallet
                    .txstore()
                    .update_processed_txs_block_marker(tx, &h32)?;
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
    /// Returns an error if the store rollback fails.
    pub fn rollback_to(&mut self, wallet: &WasmWallet, keep_height: u32) -> Result<(), String> {
        self.reset();
        wallet
            .store()
            .update(|tx| -> Result<(), StoreErr> {
                let target = keep_height.saturating_add(1) as i32;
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

fn verify_header_pow(
    hdr: &BlockHeader,
    raw_header: &[u8; MAX_BLOCK_HEADER_PAYLOAD],
    block_hash: Hash,
    network: NetworkKind,
    blake3_height: u32,
) -> Result<(), String> {
    if hdr.height == 0 || network == NetworkKind::Simnet {
        return Ok(());
    }
    let pow_hash = if hdr.height >= blake3_height {
        BlockHeader::pow_hash_v2_of(raw_header)
    } else {
        block_hash
    };
    if let Some(target) = compact_to_u256_le(hdr.bits) {
        if u256_le_cmp(hash_to_u256_le(&pow_hash), target) == Ordering::Greater {
            return Err(format!(
                "header {} PoW hash {pow_hash} exceeds target bits 0x{:08x}",
                hdr.height, hdr.bits
            ));
        }
        return Ok(());
    }
    let target = compact_to_big(hdr.bits);
    if target.sign() != num_bigint::Sign::Plus {
        return Err(format!("header {} has non-positive PoW target", hdr.height));
    }
    if hash_to_big(&pow_hash) > target {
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
